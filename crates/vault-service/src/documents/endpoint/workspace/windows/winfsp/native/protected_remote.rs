//! Recipient-side projection of an authenticated shared document.

use std::{
    collections::BTreeMap,
    ffi::c_void,
    fs::File,
    io,
    path::Path,
    ptr::{NonNull, null, null_mut},
    slice,
    sync::{Arc, Mutex},
};

use windows_sys::{
    Wdk::Storage::FileSystem::{FILE_OPEN, FILE_OPEN_FOR_FREE_SPACE_QUERY, FILE_OPEN_NO_RECALL},
    Win32::{
        Foundation::{
            NTSTATUS, STATUS_ACCESS_DENIED, STATUS_CANCELLED, STATUS_END_OF_FILE,
            STATUS_INVALID_HANDLE, STATUS_INVALID_PARAMETER, STATUS_IO_DEVICE_ERROR,
            STATUS_NOT_SUPPORTED, STATUS_OBJECT_NAME_COLLISION, STATUS_OBJECT_NAME_NOT_FOUND,
            STATUS_SUCCESS, STATUS_TOO_MANY_OPENED_FILES,
        },
        Storage::FileSystem::{FILE_LIST_DIRECTORY, FILE_WRITE_DATA, WRITE_DAC, WRITE_OWNER},
    },
};

use crate::{
    coordinator::Coordinator,
    documents::endpoint::workspace::{
        FileHandle, Mutation, MutationEffect, NamedWorkspace, WriteOffset,
        protected_folder_admission::ProgramAdmission,
        windows::{
            Error, NativeOpen, OpenResult,
            shared_edit::{SharedStaging, SharedWorkspace},
        },
    },
    ipc::windows::{LaunchIdentity, NativeLogon, service_user_sid},
    sessions::ExecutionIdentity,
    sharing::StagedSharedSnapshot,
    windows_security::{pin_fixed_ancestors, wide_local_path},
};

use super::{
    DIRECTORY_PAGE_ENTRIES, DirectoryEntry, Progress, Request, ResultData, mx_winfsp_alive,
    mx_winfsp_start, mx_winfsp_stop, next_volume_serial,
    protected_origin::{OpenAccess, ProtectedOrigin},
    require_runtime, root_workspace_file, status,
};

const MAX_HANDLES: usize = 256;
const LOOKUP: u32 = 0;
const OPEN: u32 = 1;
const INSPECT: u32 = 2;
const READ: u32 = 3;
const WRITE: u32 = 4;
const RESIZE: u32 = 5;
const RENAME: u32 = 6;
const SET_DELETE: u32 = 7;
const FLUSH: u32 = 8;
const CLOSE: u32 = 9;
const LIST: u32 = 10;
const CLEANUP: u32 = 11;
const GET_SECURITY: u32 = 12;
const KEEP_SECURITY: u32 = 13;

pub(crate) struct ProtectedRemoteMount {
    native: NonNull<c_void>,
    _state: Arc<Mutex<MountedRemote>>,
    _volume_directory: Vec<u16>,
    _ancestors: Vec<File>,
    operator: LaunchIdentity,
    authority: Arc<Coordinator>,
    owner: ExecutionIdentity,
    target: crate::coordinator::DocumentTarget,
}

// SAFETY: The unique handle retains the callback allocation. Stopping joins all callbacks.
unsafe impl Send for ProtectedRemoteMount {}

#[derive(Clone, Copy)]
enum Handle {
    Root {
        readable: bool,
    },
    File {
        file: FileHandle,
        access: OpenAccess,
        preserve_security: bool,
    },
}

struct MountedRemote {
    authority: Arc<Coordinator>,
    owner: ExecutionIdentity,
    origin: ProtectedOrigin,
    workspace: NamedWorkspace,
    shared: SharedWorkspace,
    capacity: u64,
    next: u64,
    handles: BTreeMap<u64, Handle>,
}

impl ProtectedRemoteMount {
    pub(crate) fn start(
        authority: Arc<Coordinator>,
        operator: LaunchIdentity,
        path: &Path,
        name: &str,
        snapshot: StagedSharedSnapshot,
        programs: ProgramAdmission,
    ) -> Result<Self, NTSTATUS> {
        require_runtime().map_err(|(_, status)| status)?;
        let owner = operator.execution();
        if owner != snapshot.caller {
            return Err(STATUS_ACCESS_DENIED);
        }
        let logon =
            NativeLogon::from_primary(operator.token()).map_err(|_| STATUS_ACCESS_DENIED)?;
        let reopened = operator
            .for_profile(owner.profile)
            .map_err(|_| STATUS_ACCESS_DENIED)?;
        let ancestors = reopened
            .with_operator(|| {
                let parents = pin_fixed_ancestors(path).map_err(|_| STATUS_ACCESS_DENIED)?;
                match std::fs::symlink_metadata(path) {
                    Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(parents),
                    Err(_) => Err(STATUS_ACCESS_DENIED),
                    Ok(_) => Err(STATUS_OBJECT_NAME_COLLISION),
                }
            })
            .map_err(|_| STATUS_ACCESS_DENIED)??;
        let volume = super::volume_root(path).map_err(|_| STATUS_INVALID_PARAMETER)?;
        let path = wide_local_path(path).map_err(|_| STATUS_INVALID_PARAMETER)?;
        let service = service_user_sid().map_err(|_| STATUS_ACCESS_DENIED)?;
        let user = operator.user_sid();
        let access: Vec<_> = format!("O:{service}G:SYD:P(A;;FA;;;{service})(A;;FA;;;{user})")
            .encode_utf16()
            .chain([0])
            .collect();
        let mount_point: Vec<_> = format!("O:{user}D:P(A;;FA;;;{service})(A;;FRFX;;;{user})")
            .encode_utf16()
            .chain([0])
            .collect();
        let serial = next_volume_serial().map_err(|_| STATUS_IO_DEVICE_ERROR)?;
        let version = snapshot.metadata.version;
        let target = snapshot.target;
        let SharedStaging {
            workspace,
            shared,
            capacity,
            ..
        } = SharedWorkspace::prepare(name, snapshot, false).map_err(status)?;
        let state = Arc::new(Mutex::new(MountedRemote {
            authority: Arc::clone(&authority),
            owner,
            origin: ProtectedOrigin::new(programs, logon, operator),
            workspace,
            shared,
            capacity,
            next: 1,
            handles: BTreeMap::new(),
        }));
        let mut native = null_mut();
        let mut stage = 0;
        // SAFETY: All temporary descriptors are consumed during start. State and parent
        // are retained until the dispatcher has been joined.
        let result = reopened
            .with_operator(|| unsafe {
                mx_winfsp_start(
                    path.as_ptr(),
                    null(),
                    access.as_ptr(),
                    mount_point.as_ptr(),
                    volume.as_ptr(),
                    serial,
                    callback,
                    Arc::as_ptr(&state).cast(),
                    0,
                    &mut native,
                    &mut stage,
                )
            })
            .map_err(|_| STATUS_ACCESS_DENIED)?;
        if result != STATUS_SUCCESS {
            return Err(result);
        }
        let mount = Self {
            native: NonNull::new(native).ok_or(STATUS_IO_DEVICE_ERROR)?,
            _state: state,
            _volume_directory: volume,
            _ancestors: ancestors,
            operator: reopened,
            authority: Arc::clone(&authority),
            owner,
            target,
        };
        mount
            ._state
            .lock()
            .map_err(|_| STATUS_ACCESS_DENIED)?
            .shared
            .monitor
            .confirm_workspace_delivery(&authority, owner, target, version)
            .map_err(|_| STATUS_ACCESS_DENIED)?;
        Ok(mount)
    }

    pub(crate) fn require_current(&self) -> Result<(), crate::coordinator::Error> {
        self.authority
            .authorize_view(self.owner, self.target)
            .map(|_| ())
    }

    pub(crate) fn is_alive(&self) -> bool {
        // SAFETY: the dispatcher flag lives as long as this handle.
        unsafe { mx_winfsp_alive(self.native.as_ptr()) != 0 }
    }
}

impl Drop for ProtectedRemoteMount {
    fn drop(&mut self) {
        // SAFETY: The unique owner retains context until the stop has joined the dispatcher.
        let stop = || unsafe { mx_winfsp_stop(self.native.as_ptr()) };
        if self.operator.with_operator(stop).is_err() {
            stop();
        }
        if let Ok(state) = self._state.lock() {
            report_discarded_changes(&self.authority, &state.workspace);
        }
    }
}

fn report_discarded_changes(authority: &Coordinator, workspace: &NamedWorkspace) {
    if workspace.has_uncheckpointed_changes() {
        let _ = authority.report_discarded_workspace_changes(workspace.target.session);
    }
}

unsafe extern "C" fn callback(
    context: *const c_void,
    request: *const Request,
    response: *mut ResultData,
    progress: Progress,
    progress_context: *mut c_void,
) -> NTSTATUS {
    if context.is_null() || request.is_null() || response.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: The provider owns each request and writable reply for this callback.
    let (state, request, response) = unsafe {
        (
            &*context.cast::<Mutex<MountedRemote>>(),
            &*request,
            &mut *response,
        )
    };
    let arrival = crate::documents::endpoint::workspace::admission::request_arrival();
    let Ok(mut state) = state.lock() else {
        return STATUS_ACCESS_DENIED;
    };
    let check_progress = || {
        if let Some(progress) = progress {
            // SAFETY: the shim retains the request-local context until this call returns.
            if unsafe { progress(progress_context) } == 0 {
                return Err(io::ErrorKind::Interrupted.into());
            }
        }
        Ok(())
    };
    match state.run(request, response, arrival, &check_progress) {
        Ok(()) => STATUS_SUCCESS,
        Err(error) => error,
    }
}

impl MountedRemote {
    fn run(
        &mut self,
        req: &Request,
        reply: &mut ResultData,
        arrival: u64,
        progress: &dyn Fn() -> io::Result<()>,
    ) -> Result<(), NTSTATUS> {
        if req.operation == CLOSE {
            if let Some(Handle::File { file, .. }) = self.handles.remove(&req.handle) {
                self.workspace
                    .close_file(self.owner, file)
                    .map_err(workspace_error)?;
            }
            return Ok(());
        }
        self.authority
            .authorize_view(self.owner, self.workspace.target)
            .map_err(|_| STATUS_ACCESS_DENIED)?;
        progress().map_err(|_| STATUS_CANCELLED)?;
        if matches!(req.operation, LOOKUP | OPEN) {
            return self.open(req, reply, arrival);
        }
        let entry = self
            .handles
            .get(&req.handle)
            .copied()
            .ok_or(STATUS_INVALID_HANDLE)?;
        match entry {
            Handle::Root { readable } => self.root(req, reply, readable),
            Handle::File {
                file,
                access,
                preserve_security,
            } => self.file(
                req,
                reply,
                (arrival, progress),
                (file, access, preserve_security),
            ),
        }
    }

    fn open(
        &mut self,
        req: &Request,
        reply: &mut ResultData,
        arrival: u64,
    ) -> Result<(), NTSTATUS> {
        let path = req.path()?;
        let root = path == "\\";
        let admitted = self.origin.open_in_sign_in(req, arrival, root)?;
        if req.operation == LOOKUP {
            if !root {
                let name = root_workspace_file(&path).ok_or(STATUS_OBJECT_NAME_NOT_FOUND)?;
                let exists = self
                    .workspace
                    .edit
                    .as_ref()
                    .is_some_and(|edit| edit.stream_id(name).is_ok());
                if !exists {
                    return Err(STATUS_OBJECT_NAME_NOT_FOUND);
                }
            }
            reply.directory = u32::from(root);
            return Ok(());
        }
        if self.handles.len() >= MAX_HANDLES {
            return Err(STATUS_TOO_MANY_OPENED_FILES);
        }
        let number = self.next;
        let next = number.checked_add(1).ok_or(STATUS_TOO_MANY_OPENED_FILES)?;
        let handle = if root {
            if req.options >> 24 != FILE_OPEN {
                return Err(STATUS_ACCESS_DENIED);
            }
            reply.directory = 1;
            Handle::Root {
                readable: req.access & FILE_LIST_DIRECTORY != 0,
            }
        } else {
            if !matches!(admitted, OpenAccess::Program { .. }) {
                return Err(STATUS_ACCESS_DENIED);
            }
            let preserve = WRITE_DAC | WRITE_OWNER;
            if req.access & preserve != 0 {
                use windows_sys::Wdk::Storage::FileSystem::FILE_CREATE;
                let disposition = req.options >> 24;
                let replacement_draft = disposition == FILE_CREATE
                    && req.access & (FILE_WRITE_DATA | WRITE_OWNER) == FILE_WRITE_DATA;
                if disposition != FILE_OPEN && !replacement_draft {
                    return Err(STATUS_ACCESS_DENIED);
                }
                self.authority
                    .authorize_edit(self.owner, self.workspace.target)
                    .map_err(|_| STATUS_ACCESS_DENIED)?;
            }
            let native = NativeOpen {
                path: &path,
                desired_access: req.access & !(WRITE_DAC | WRITE_OWNER),
                share_access: req.share,
                disposition: req.options >> 24,
                create_options: (req.options & 0x00ff_ffff)
                    & !(FILE_OPEN_NO_RECALL | FILE_OPEN_FOR_FREE_SPACE_QUERY),
                custom_security: false,
            };
            let decoded = native.decode().map_err(status)?;
            if self.shared.directory.is_none() && !decoded.is_read_only_open() {
                return Err(STATUS_ACCESS_DENIED);
            }
            let opened = decoded
                .apply(
                    &mut self.workspace,
                    &self.authority,
                    self.owner,
                    self.capacity,
                    None,
                )
                .map_err(workspace_error)?;
            let crate::documents::endpoint::workspace::windows::Reply::Opened { file, outcome } =
                opened
            else {
                return Err(STATUS_IO_DEVICE_ERROR);
            };
            if let Err(error) = self.inspect(file, reply) {
                let _ = self.workspace.close_file(self.owner, file);
                return Err(error);
            }
            reply.transferred = u32::from(matches!(
                outcome,
                OpenResult::Created | OpenResult::Overwritten
            ));
            Handle::File {
                file,
                access: admitted,
                preserve_security: req.access & preserve != 0,
            }
        };
        self.handles.insert(number, handle);
        self.next = next;
        reply.handle = number;
        Ok(())
    }

    fn root(&self, req: &Request, reply: &mut ResultData, readable: bool) -> Result<(), NTSTATUS> {
        match req.operation {
            INSPECT | GET_SECURITY => {
                reply.directory = 1;
                Ok(())
            }
            CLEANUP if req.options == 0 => Ok(()),
            LIST if readable
                && !req.buffer.is_null()
                && (1..=DIRECTORY_PAGE_ENTRIES).contains(&req.length) =>
            {
                let skip = usize::try_from(req.offset).map_err(|_| STATUS_INVALID_PARAMETER)?;
                self.workspace
                    .list_files_page(
                        &self.authority,
                        self.owner,
                        skip,
                        req.length as usize,
                        |files| {
                            // SAFETY: the shim supplies this many aligned writable directory entries.
                            let entries = req.buffer.cast::<DirectoryEntry>();
                            for (index, file) in files.iter().enumerate() {
                                let mut name = [0; 256];
                                for (dest, unit) in
                                    name[..255].iter_mut().zip(file.name.encode_utf16())
                                {
                                    *dest = unit;
                                }
                                // SAFETY: the list is limited to the supplied page capacity.
                                unsafe {
                                    entries.add(index).write(DirectoryEntry {
                                        id: u32::from_le_bytes(file.id.to_le_bytes()),
                                        directory: 0,
                                        length: file.length,
                                        revision_time: 0,
                                        name,
                                    });
                                }
                            }
                            reply.transferred = files.len() as u32;
                            Ok(())
                        },
                    )
                    .map_err(workspace_error)
            }
            _ => Err(STATUS_ACCESS_DENIED),
        }
    }

    fn inspect(&self, file: FileHandle, reply: &mut ResultData) -> Result<(), NTSTATUS> {
        self.workspace
            .inspect_file(&self.authority, self.owner, file, |info| {
                reply.id = u32::from_le_bytes(info.id.to_le_bytes());
                reply.length = info.length;
                Ok(())
            })
            .map_err(workspace_error)
    }

    fn file(
        &mut self,
        req: &Request,
        reply: &mut ResultData,
        request: (u64, &dyn Fn() -> io::Result<()>),
        handle: (FileHandle, OpenAccess, bool),
    ) -> Result<(), NTSTATUS> {
        let (arrival, progress) = request;
        let (file, access, preserve_security) = handle;
        reply.handle = req.handle;
        match req.operation {
            INSPECT | GET_SECURITY => self.inspect(file, reply),
            KEEP_SECURITY if preserve_security && self.shared.directory.is_some() => {
                self.authority
                    .authorize_edit(self.owner, self.workspace.target)
                    .map_err(|_| STATUS_ACCESS_DENIED)?;
                self.inspect(file, reply)
            }
            READ => {
                if req.length == 0 {
                    return Ok(());
                }
                if req.buffer.is_null() {
                    return Err(STATUS_INVALID_PARAMETER);
                }
                let result = self
                    .workspace
                    .read_range(
                        &self.authority,
                        self.owner,
                        file,
                        req.offset,
                        req.length as usize,
                        |read| {
                            if read.len() > req.length as usize {
                                return Err(io::ErrorKind::InvalidData.into());
                            }
                            // SAFETY: the provider supplied the exclusive output buffer for this callback.
                            unsafe {
                                std::ptr::copy_nonoverlapping(read.as_ptr(), req.buffer, read.len())
                            };
                            reply.transferred = read.len() as u32;
                            Ok(())
                        },
                    )
                    .map_err(workspace_error);
                if result.is_err() {
                    // SAFETY: this prefix was initialized by the callback above.
                    unsafe { std::ptr::write_bytes(req.buffer, 0, reply.transferred as usize) };
                    reply.transferred = 0;
                }
                result?;
                if reply.transferred == 0 {
                    return Err(STATUS_END_OF_FILE);
                }
                Ok(())
            }
            WRITE | RESIZE | RENAME | SET_DELETE | FLUSH | CLEANUP => {
                if req.operation == CLEANUP && req.options == 0 {
                    return Ok(());
                }
                if self.shared.directory.is_none() {
                    return Err(STATUS_ACCESS_DENIED);
                }
                if matches!(req.operation, RENAME | SET_DELETE | CLEANUP) {
                    self.origin.mutation_in_sign_in(req, arrival, access)?;
                }
                let authority = &self.authority;
                let owner = self.owner;
                let target = self.workspace.target;
                let current = || {
                    progress()?;
                    authority
                        .authorize_view(owner, target)
                        .map_err(|_| io::ErrorKind::PermissionDenied.into())
                };
                if req.operation == FLUSH {
                    self.shared
                        .flush(authority, owner, &mut self.workspace, file, &current)
                        .map_err(workspace_error)?;
                    return self.inspect(file, reply);
                }
                let destination;
                let mutation = match req.operation {
                    WRITE => {
                        if req.length == 0 {
                            return Ok(());
                        }
                        if req.buffer.is_null() {
                            return Err(STATUS_INVALID_PARAMETER);
                        }
                        let mut amount = req.length;
                        if req.options != 0 {
                            self.inspect(file, reply)?;
                            amount = u64::from(amount).min(reply.length.saturating_sub(req.offset))
                                as u32;
                        }
                        if amount == 0 {
                            return Ok(());
                        }
                        // SAFETY: the provider supplies this many readable bytes.
                        let bytes = unsafe { slice::from_raw_parts(req.buffer, amount as usize) };
                        reply.transferred = amount;
                        Mutation::Write {
                            handle: file,
                            offset: if req.offset == u64::MAX {
                                WriteOffset::End
                            } else {
                                WriteOffset::At(req.offset)
                            },
                            bytes,
                        }
                    }
                    RESIZE => {
                        if req.options != 0 {
                            self.inspect(file, reply)?;
                            if req.offset >= reply.length {
                                return (req.offset <= self.capacity)
                                    .then_some(())
                                    .ok_or(windows_sys::Win32::Foundation::STATUS_FILE_TOO_LARGE);
                            }
                        }
                        Mutation::Resize {
                            handle: file,
                            length: req.offset,
                        }
                    }
                    RENAME if req.options <= 1 => {
                        destination = req.path()?;
                        let name =
                            root_workspace_file(&destination).ok_or(STATUS_INVALID_PARAMETER)?;
                        Mutation::RenameTemporary {
                            handle: file,
                            destination: name,
                            replace_existing: req.options == 1,
                        }
                    }
                    SET_DELETE if req.options <= 1 => Mutation::SetTemporaryDisposition {
                        handle: file,
                        delete: req.options == 1,
                    },
                    CLEANUP if req.options == 1 => {
                        return self
                            .workspace
                            .cleanup_file(file, true)
                            .map_err(workspace_error);
                    }
                    _ => return Err(STATUS_NOT_SUPPORTED),
                };
                let result = self
                    .workspace
                    .mutate_operation(authority, owner, mutation)
                    .map_err(workspace_error)?;
                if let MutationEffect::ReplacePrimary(replacement) = result {
                    if replacement.retain_target.is_some() {
                        return Err(STATUS_NOT_SUPPORTED);
                    }
                    self.shared
                        .replace(
                            authority,
                            owner,
                            &mut self.workspace,
                            replacement.source,
                            &current,
                        )
                        .map_err(workspace_error)?;
                }
                self.inspect(file, reply)
            }
            _ => Err(STATUS_NOT_SUPPORTED),
        }
    }
}

fn workspace_error(error: crate::documents::endpoint::workspace::WorkspaceError) -> NTSTATUS {
    status(Error::Workspace(error))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        coordinator::{ApprovalIntent, AuthenticationEvidence, DocumentTarget},
        sessions::{PresenceProfile, RevokeReason},
    };
    use vault_core::policy::{Grant, PrincipalId};
    use vault_protocol::{
        Operation, ProfileId, ResourceId, VaultId, VersionId, broker::OpenState,
        document::edit_workspace::EditWorkspace,
    };

    #[test]
    fn protected_share_teardown_reports_discarded_edits() {
        let caller = ExecutionIdentity {
            principal: PrincipalId([1; 16]),
            logon: 1,
            windows_session: 2,
            process_instance: [2; 16],
            profile: ProfileId([3; 16]),
        };
        let vault = VaultId([4; 16]);
        let resource = ResourceId([5; 16]);
        let credential = [6; 16];
        let operations = vec![Operation::View, Operation::Edit];
        for (reason, dirty, expected) in [
            (
                RevokeReason::ShareAccessRevoked,
                true,
                OpenState::ShareAccessRevokedWithUnsavedChanges,
            ),
            (
                RevokeReason::ShareAccessRevoked,
                false,
                OpenState::ShareAccessRevoked,
            ),
            (
                RevokeReason::SharedHostUnavailable,
                false,
                OpenState::SharedHostUnavailable,
            ),
        ] {
            let authority = Coordinator::new(
                [7; 8],
                1,
                vec![Grant {
                    principal: caller.principal,
                    vault,
                    resources: vec![resource],
                    operations: operations.clone(),
                }],
            );
            let attempt = authority
                .begin_authentication(
                    u64::MAX,
                    ApprovalIntent {
                        execution: caller,
                        vault,
                        resources: vec![resource],
                        operations: operations.clone(),
                        credential,
                        presence_profile: PresenceProfile::ConnectionMonitored,
                        expires_at: u64::MAX,
                    },
                )
                .unwrap();
            let target = DocumentTarget {
                session: attempt.session,
                vault,
                resource,
            };
            authority
                .activate(
                    target.session,
                    AuthenticationEvidence {
                        challenge: attempt.challenge,
                        credential,
                        execution: caller,
                        presence_profile: PresenceProfile::ConnectionMonitored,
                        presence_valid_until: u64::MAX,
                    },
                )
                .unwrap();
            let edit = EditWorkspace::new(target.session, VersionId([8; 16]), "draft.txt", 128)
                .unwrap();
            let mut workspace = NamedWorkspace::from_edit(target, caller, edit).unwrap();
            workspace.dirty = dirty;

            authority.revoke(target.session, reason).unwrap();
            report_discarded_changes(&authority, &workspace);
            authority.finish_cleanup(target.session).unwrap();
            assert_eq!(authority.observed_open_state(target.session), Ok(expected));
        }
    }
}
