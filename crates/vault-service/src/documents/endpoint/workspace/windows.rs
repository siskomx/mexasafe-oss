//! Dispatch trusted Windows filesystem callbacks to one document worker.

use std::{
    io,
    os::windows::io::BorrowedHandle,
    sync::Arc,
    time::{Duration, Instant},
};

#[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
use super::ProviderReadBuffer;

use vault_core::storage::manifest::Target;
#[cfg(test)]
use vault_protocol::document::edit_workspace::EditWorkspace;
use vault_protocol::{VersionId, document::edit_workspace::StreamInfo};

use super::{
    Coordinator, DocumentError, DocumentTarget, ExecutionIdentity, FileHandle, FileOpen,
    FileRights, Mutation, NamedWorkspace, OpenError, ReadTarget, SavedVersion, SessionDocument,
    WorkspaceError, WriteOffset,
};
use crate::{
    ipc::windows::Error as PeerError,
    isolation::windows::{InitialModuleCheck, WorkspacePeer},
    sessions::RevokeReason,
    sharing::StagedSharedSnapshot,
};
use shared_edit::SharedWorkspace;

const CHECKPOINT_INTERVAL: Duration = Duration::from_secs(30);
const CHECKPOINT_WINDOW: Duration = Duration::from_secs(2);

#[allow(unsafe_code)]
pub mod filter_port;
pub mod frames;
pub mod lifecycle;
mod open;
pub mod pool;
#[allow(unsafe_code)]
pub mod reply_slot;
mod shared_edit;
#[allow(unsafe_code)]
pub mod volume;
pub use open::{NativeOpen, OpenResult};
#[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
pub mod winfsp;

/// Kernel process and effective-token handles from the same native callback.
pub struct Origin<'a> {
    pub process: BorrowedHandle<'a>,
    pub effective_token: BorrowedHandle<'a>,
}

pub enum Request<'a> {
    Open(NativeOpen<'a>),
    Read {
        file: FileHandle,
        offset: u64,
        length: usize,
    },
    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    ReadNative {
        file: FileHandle,
        offset: u64,
        buffer: ProviderReadBuffer<'a>,
    },
    Write {
        file: FileHandle,
        offset: i64,
        bytes: &'a [u8],
        return_position: bool,
    },
    CheckWriteRange {
        file: FileHandle,
        offset: i64,
        length: u64,
    },
    Inspect {
        file: FileHandle,
    },
    InspectState {
        file: FileHandle,
    },
    ListRoot,
    ListRootPage {
        offset: usize,
        limit: usize,
    },
    CheckRoot,
    RenameTarget(&'a str),
    Mutate(Mutation<'a>),
    Flush {
        file: FileHandle,
    },
}

pub enum Data<'a> {
    Bytes(&'a [u8]),
    WritePosition(u64),
    File(StreamInfo<'a>),
    FileState(StreamInfo<'a>, bool),
    Root(&'a [StreamInfo<'a>]),
    TargetExists(bool),
}

pub enum Reply {
    Opened {
        file: FileHandle,
        outcome: OpenResult,
    },
    Complete,
    Flushed(Option<VersionId>),
}

#[derive(Debug)]
pub enum Error {
    Origin(PeerError),
    Workspace(WorkspaceError),
    InvalidBinding,
    InvalidOpen,
    InvalidNativeOpen(InvalidNativeOpenReason),
    MissingParentDirectory,
    UnsupportedOpen,
    RequiredModuleUnavailable,
    InvalidWriteOffset,
    NotOpened,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InvalidNativeOpenReason {
    Path,
    NamedStreamPath,
    FileIsDirectory,
    NotADirectory,
    DeleteOnCloseAccess,
    OverwriteAccess,
}

/// The provider retains this controller for the lifetime of its one mounted
/// session. Dropping it drops the workspace and the document worker.
pub struct WindowsWorkspace {
    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    pub(crate) launch_observation:
        Option<crate::isolation::windows::named_workspace::WorkspaceLaunchObservation>,
    peer: Arc<WorkspacePeer>,
    target: DocumentTarget,
    worker: Option<SessionDocument>,
    shared: Option<SharedWorkspace>,
    version: VersionId,
    capacity: u64,
    budget: u64,
    view_scratch: bool,
    workspace: Option<NamedWorkspace>,
    initial_modules: Option<InitialModuleCheck>,
    acknowledged_version: Option<(ExecutionIdentity, VersionId)>,
    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    initial_durable_delivery: Option<VersionId>,
    delivered: bool,
    next_checkpoint: Instant,
}

impl WindowsWorkspace {
    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    pub(crate) fn retain_peer(&self) -> Arc<WorkspacePeer> {
        Arc::clone(&self.peer)
    }

    /// The service supplies the approved source version and budgets. A first
    /// verified file open stages the source after authorization.
    pub fn new(
        peer: WorkspacePeer,
        worker: SessionDocument,
        version: VersionId,
        capacity: u64,
        budget: u64,
    ) -> Result<Self, Error> {
        if peer.session() != worker.target().session || version.0 == [0; 16] {
            return Err(Error::InvalidBinding);
        }
        Ok(Self {
            #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
            launch_observation: None,
            peer: Arc::new(peer),
            target: worker.target(),
            worker: Some(worker),
            shared: None,
            version,
            capacity,
            budget,
            view_scratch: false,
            workspace: None,
            initial_modules: None,
            acknowledged_version: None,
            #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
            initial_durable_delivery: None,
            delivered: false,
            next_checkpoint: Instant::now() + CHECKPOINT_INTERVAL,
        })
    }

    pub(crate) fn enable_view_scratch(&mut self) {
        self.view_scratch = true;
    }

    fn has_directory_namespace(&self) -> bool {
        self.view_scratch
            || self
                .worker
                .as_ref()
                .is_some_and(|worker| worker.collection_workspace_root.is_some())
    }

    pub(crate) fn new_shared(
        peer: WorkspacePeer,
        name: &str,
        snapshot: StagedSharedSnapshot,
        startup_scratch: bool,
    ) -> Result<Self, Error> {
        if peer.session() != snapshot.target.session {
            return Err(Error::InvalidBinding);
        }
        let shared_edit::SharedStaging {
            workspace,
            shared,
            version,
            capacity,
            budget,
        } = SharedWorkspace::prepare(name, snapshot, startup_scratch)?;
        let target = workspace.target;
        Ok(Self {
            #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
            launch_observation: None,
            peer: Arc::new(peer),
            target,
            worker: None,
            shared: Some(shared),
            version,
            capacity,
            budget,
            view_scratch: false,
            workspace: Some(workspace),
            initial_modules: None,
            acknowledged_version: None,
            #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
            initial_durable_delivery: None,
            delivered: false,
            next_checkpoint: Instant::now() + CHECKPOINT_INTERVAL,
        })
    }

    fn checkpoint_when_idle(
        &mut self,
        authority: &Coordinator,
        caller: ExecutionIdentity,
        idle: &dyn Fn() -> io::Result<()>,
    ) {
        let now = Instant::now();
        if !self.delivered || now < self.next_checkpoint {
            return;
        }
        let (Some(worker), Some(workspace)) = (&mut self.worker, &mut self.workspace) else {
            return;
        };
        if !workspace.has_uncheckpointed_changes() || idle().is_err() {
            return;
        }

        self.next_checkpoint = now + CHECKPOINT_INTERVAL;
        let deadline = now + CHECKPOINT_WINDOW;
        let check = || {
            if Instant::now() >= deadline {
                return Err(io::ErrorKind::TimedOut.into());
            }
            idle()
        };
        let result = worker.checkpoint_named_workspace(authority, caller, workspace, &check);
        if let Err(OpenError::Document(DocumentError::Storage(
            vault_core::storage::sqlite::Error::Object(vault_core::storage::object::Error::Io(
                ref error,
            )),
        ))) = result
        {
            workspace.fence_scratch_failure(authority, error);
        }
    }

    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    fn settle_collection(
        &mut self,
        authority: &Coordinator,
        caller: ExecutionIdentity,
        check: &dyn Fn() -> io::Result<()>,
    ) -> Result<(), WorkspaceError> {
        let (Some(worker), Some(workspace)) = (&mut self.worker, &mut self.workspace) else {
            return Ok(());
        };
        if let Some(edits) = &workspace.collection_edits
            && !workspace.view_scratch
            && (self.delivered
                || self.shared.is_none()
                    && (edits.has_pending_metadata()
                        || workspace
                            .edit
                            .as_ref()
                            .is_some_and(|edit| edits.has_pending_removal(edit))))
        {
            worker.publish_workspace_primary(authority, caller, workspace, check)?;
        }
        Ok(())
    }

    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    fn retry_held_collection_save(
        &mut self,
        authority: &Coordinator,
        caller: ExecutionIdentity,
        check: &dyn Fn() -> io::Result<()>,
    ) -> Result<(), WorkspaceError> {
        if self.delivered
            && let (Some(worker), Some(workspace)) = (&mut self.worker, &mut self.workspace)
        {
            worker.retry_held_collection_save(authority, caller, workspace, check)?;
        }
        Ok(())
    }

    pub(crate) fn target(&self) -> DocumentTarget {
        self.target
    }

    pub(crate) fn shared_request_timeout_ms(&self) -> u32 {
        if self
            .shared
            .as_ref()
            .is_some_and(|shared| shared.directory.is_some())
        {
            45_000
        } else {
            5_000
        }
    }

    fn acknowledge_delivery(
        &mut self,
        authority: &Coordinator,
        caller: ExecutionIdentity,
        version: VersionId,
    ) -> Result<(), crate::coordinator::Error> {
        if let Some(shared) = &self.shared {
            if version != self.version {
                return Err(crate::coordinator::Error::Denied(
                    crate::sessions::Denied::OutOfScope,
                ));
            }
            return shared.monitor.confirm_workspace_delivery(
                authority,
                caller,
                self.target,
                version,
            );
        }
        if let Some(workspace) = self.workspace.as_mut()
            && workspace.initial_checkpoint_delivery
        {
            authority.acknowledge_checkpoint(caller, self.target, version)?;
            workspace.initial_checkpoint_delivery = false;
            workspace.recovered_streams.clear();
            return Ok(());
        }
        let length = self
            .workspace
            .as_ref()
            .and_then(|workspace| workspace.confirmed_primary_length(version))
            .ok_or(crate::coordinator::Error::Denied(
                crate::sessions::Denied::OutOfScope,
            ))?;
        authority.acknowledge_sized_document(caller, self.target, version, length)?;
        #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
        if !self.delivered {
            self.initial_durable_delivery = Some(version);
        }
        Ok(())
    }

    pub(crate) fn require_initial_modules(&mut self, check: InitialModuleCheck) {
        self.initial_modules = Some(check);
    }

    fn verify_initial_modules(&mut self, authority: &Coordinator) -> Result<(), Error> {
        if self
            .initial_modules
            .take()
            .is_some_and(|check| !check.verify())
        {
            let _ = authority.revoke(
                self.target.session,
                RevokeReason::ApplicationModuleUnavailable,
            );
            return Err(Error::RequiredModuleUnavailable);
        }
        Ok(())
    }

    /// Complete reads and metadata operations through the nonblocking callback.
    /// Other requests return without calling it. Origin handles come from trusted
    /// provider code, and the application selects only the file operation.
    fn dispatch(
        &mut self,
        authority: &Coordinator,
        origin: Origin<'_>,
        request: Request<'_>,
        check_request: &dyn Fn() -> io::Result<()>,
        send: impl FnOnce(Data<'_>) -> io::Result<()>,
    ) -> Result<Reply, Error> {
        check_request().map_err(|error| Error::Workspace(OpenError::Delivery(error)))?;
        let caller = self
            .peer
            .identify_request(self.target.session, origin.process, origin.effective_token)
            .map_err(Error::Origin)?;
        self.dispatch_bound(authority, caller, request, check_request, send)
    }

    fn dispatch_bound(
        &mut self,
        authority: &Coordinator,
        caller: ExecutionIdentity,
        request: Request<'_>,
        check_request: &dyn Fn() -> io::Result<()>,
        send: impl FnOnce(Data<'_>) -> io::Result<()>,
    ) -> Result<Reply, Error> {
        self.verify_initial_modules(authority)?;
        if let Some(shared) = &self.shared
            && matches!(
                &request,
                Request::Write { .. }
                    | Request::CheckWriteRange { .. }
                    | Request::Mutate(_)
                    | Request::Flush { .. }
                    | Request::RenameTarget(_)
            )
            && (shared.directory.is_none()
                || !(self.delivered
                    || shared.startup_scratch
                        && self.workspace.as_ref().is_some_and(|workspace| {
                            startup_temporary_request(workspace, &request)
                        })))
        {
            return Err(Error::Workspace(OpenError::Delivery(
                io::ErrorKind::PermissionDenied.into(),
            )));
        }
        let checkpoint_pending = !self.delivered
            && self
                .worker
                .as_ref()
                .is_some_and(|worker| worker.resume_checkpoint.is_some());
        if checkpoint_pending
            && matches!(
                &request,
                Request::Write { .. }
                    | Request::CheckWriteRange { .. }
                    | Request::Mutate(_)
                    | Request::Flush { .. }
                    | Request::RenameTarget(_)
            )
            && !self
                .workspace
                .as_ref()
                .is_some_and(|workspace| startup_temporary_request(workspace, &request))
        {
            return Err(Error::Workspace(OpenError::Delivery(
                io::ErrorKind::PermissionDenied.into(),
            )));
        }
        match request {
            Request::Open(native) => {
                let request = if self.has_directory_namespace() {
                    let request = native.decode_collection(false)?;
                    if !self.view_scratch || request.name().contains('\\') {
                        self.collection_parent(authority, caller, request.name())?;
                    }
                    if self.staged_directory(request.name()).is_some() {
                        return Err(Error::Workspace(OpenError::Delivery(
                            io::ErrorKind::AlreadyExists.into(),
                        )));
                    }
                    request
                } else {
                    native.decode()?
                };
                if self.shared.as_ref().is_some_and(|shared| {
                    if shared.directory.is_none() {
                        return !request.is_read_only_open();
                    }
                    !(self.delivered
                        || request.is_existing_open()
                        || shared.startup_scratch
                            && self.workspace.as_ref().is_some_and(|workspace| {
                                is_temporary_name(workspace, request.name())
                            }))
                }) {
                    return Err(Error::Workspace(OpenError::Delivery(
                        io::ErrorKind::PermissionDenied.into(),
                    )));
                }
                let capacity = self.capacity;
                let checkpoint_fallback = (self.shared.is_none()
                    && !self.view_scratch
                    && !super::is_collection_temp_path(request.name())
                    && (!checkpoint_pending || request.preserves_existing_stream()))
                .then(|| {
                    if cfg!(all(feature = "winfsp-pilot", mexasafe_native_workspace))
                        && self
                            .worker
                            .as_ref()
                            .is_some_and(|worker| worker.folder_wide_edit)
                    {
                        super::WriteDurability::CollectionCheckpoint
                    } else {
                        super::WriteDurability::Checkpoint
                    }
                });
                let workspace = self.prepare_if_needed(authority, caller, check_request)?;
                if checkpoint_pending
                    && !request.preserves_existing_stream()
                    && !is_temporary_name(workspace, request.name())
                {
                    return Err(Error::Workspace(OpenError::Delivery(
                        io::ErrorKind::PermissionDenied.into(),
                    )));
                }
                let reply = request
                    .apply(workspace, authority, caller, capacity, checkpoint_fallback)
                    .map_err(Error::Workspace)?;
                if let Reply::Opened {
                    file,
                    outcome: OpenResult::Created | OpenResult::Overwritten,
                } = &reply
                {
                    self.sync_write_through_checkpoint(authority, caller, *file, check_request)?;
                }
                Ok(reply)
            }
            Request::Read {
                file,
                offset,
                length,
            } => {
                return self.read(
                    authority,
                    caller,
                    file,
                    offset,
                    ReadTarget {
                        length,
                        provider_buffer: None,
                    },
                    send,
                );
            }
            #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
            Request::ReadNative {
                file,
                offset,
                buffer,
            } => {
                return self.read(
                    authority,
                    caller,
                    file,
                    offset,
                    ReadTarget {
                        length: buffer.storage.len(),
                        provider_buffer: Some(buffer),
                    },
                    send,
                );
            }
            Request::Write {
                file,
                offset,
                bytes,
                return_position,
            } => {
                let workspace = self.workspace()?;
                let position = workspace
                    .mutate_operation(
                        authority,
                        caller,
                        Mutation::Write {
                            handle: file,
                            offset: native_write_offset(offset)?,
                            bytes,
                        },
                    )
                    .map_err(Error::Workspace)?;
                if !bytes.is_empty() {
                    self.sync_write_through_checkpoint(authority, caller, file, check_request)?;
                }
                if return_position {
                    let super::MutationEffect::WritePosition(position) = position else {
                        return Err(Error::InvalidWriteOffset);
                    };
                    self.workspace()?
                        .deliver_position(authority, caller, || send(Data::WritePosition(position)))
                        .map_err(Error::Workspace)?;
                }
                Ok(Reply::Complete)
            }
            Request::CheckWriteRange {
                file,
                offset,
                length,
            } => self
                .workspace()?
                .check_write_range(
                    authority,
                    caller,
                    file,
                    native_write_offset(offset)?,
                    length,
                )
                .map(|()| Reply::Complete),
            Request::Inspect { file } => self
                .workspace()?
                .inspect_file(authority, caller, file, |info| send(Data::File(info)))
                .map(|()| Reply::Complete),
            Request::InspectState { file } => {
                let mut delivery = None;
                self.workspace()?
                    .inspect_file_state(authority, caller, file, |info, delete_pending, version| {
                        send(Data::FileState(info, delete_pending))?;
                        delivery = version.map(|version| (caller, version));
                        Ok(())
                    })
                    .map_err(Error::Workspace)?;
                if !self.delivered {
                    self.acknowledged_version = delivery;
                }
                Ok(Reply::Complete)
            }
            Request::ListRoot => {
                return self.list_root(authority, caller, (0, usize::MAX), check_request, send);
            }
            Request::ListRootPage { offset, limit } => {
                return self.list_root(authority, caller, (offset, limit), check_request, send);
            }
            Request::CheckRoot => authority
                .authorize_view(caller, self.target)
                .map_err(|error| OpenError::Document(DocumentError::Authority(error)))
                .map(|()| Reply::Complete),
            Request::RenameTarget(name) => self
                .workspace()?
                .inspect_rename_target(authority, caller, name, |exists| {
                    send(Data::TargetExists(exists))
                })
                .map(|()| Reply::Complete),
            Request::Mutate(operation) => {
                if self.view_scratch
                    && let Mutation::RenameTemporary { destination, .. } = &operation
                {
                    if destination.contains('\\') {
                        self.collection_parent(authority, caller, destination)?;
                    }
                    if self.staged_directory(destination).is_some() {
                        return Err(Error::Workspace(OpenError::Delivery(
                            io::ErrorKind::AlreadyExists.into(),
                        )));
                    }
                }
                let edited_file = match &operation {
                    Mutation::Write { handle, .. } | Mutation::Resize { handle, .. } => {
                        Some(*handle)
                    }
                    Mutation::RenameTemporary { handle, .. }
                    | Mutation::ReplaceRetainingTarget { handle, .. } => Some(*handle),
                    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
                    Mutation::StagePrimaryBackup { handle, .. }
                    | Mutation::SetLastWriteTime { handle, .. } => Some(*handle),
                    _ => None,
                };
                let workspace = self.workspace.as_mut().ok_or(Error::NotOpened)?;
                let outcome = workspace
                    .mutate_operation(authority, caller, operation)
                    .map_err(Error::Workspace)?;
                if let super::MutationEffect::ReplacePrimary(request) = outcome {
                    if let Some(shared) = &self.shared {
                        if request.retain_target.is_some() {
                            return Err(Error::UnsupportedOpen);
                        }
                        if !self.delivered {
                            return Err(Error::Workspace(OpenError::Delivery(
                                io::ErrorKind::PermissionDenied.into(),
                            )));
                        }
                        shared
                            .replace(authority, caller, workspace, request.source, check_request)
                            .map_err(Error::Workspace)?;
                    } else {
                        let saved = self
                            .worker
                            .as_mut()
                            .ok_or(Error::NotOpened)?
                            .publish_workspace_replacement(
                                authority,
                                caller,
                                workspace,
                                request,
                                check_request,
                            )
                            .map_err(Error::Workspace)?;
                        self.remember_saved_version(caller, Some(saved));
                    }
                } else if let Some(file) = edited_file {
                    self.sync_write_through_checkpoint(authority, caller, file, check_request)?;
                }
                Ok(Reply::Complete)
            }
            Request::Flush { file } => {
                let workspace = self.workspace.as_mut().ok_or(Error::NotOpened)?;
                if let Some(shared) = &self.shared {
                    shared
                        .flush(authority, caller, workspace, file, check_request)
                        .map(Reply::Flushed)
                } else {
                    self.worker
                        .as_mut()
                        .ok_or(Error::NotOpened)?
                        .flush_workspace(authority, caller, workspace, file, true, check_request)
                        .map(|saved| {
                            self.remember_saved_version(caller, saved);
                            Reply::Flushed(saved.map(|saved| saved.version))
                        })
                }
            }
        }
        .map_err(Error::Workspace)
    }

    fn sync_write_through_checkpoint(
        &mut self,
        authority: &Coordinator,
        caller: ExecutionIdentity,
        file: FileHandle,
        check: &dyn Fn() -> io::Result<()>,
    ) -> Result<(), Error> {
        use super::{WriteDurability, resolve};

        let workspace = self.workspace.as_mut().ok_or(Error::NotOpened)?;
        let file = resolve(&workspace.open_files, workspace.namespace, file)
            .map_err(|error| Error::Workspace(OpenError::Delivery(error)))?;
        match file.durability {
            WriteDurability::CollectionCheckpoint => {}
            WriteDurability::Checkpoint if workspace.has_uncheckpointed_changes() => {}
            _ => return Ok(()),
        }
        let worker = self.worker.as_mut().ok_or(Error::NotOpened)?;
        let result = worker.checkpoint_named_workspace(authority, caller, workspace, check);
        if let Err(error) = &result {
            let reason = if matches!(error, OpenError::Document(error) if error.storage_full()) {
                RevokeReason::WorkspaceStorageFull
            } else {
                RevokeReason::IsolationFailed
            };
            workspace.fence_workspace(authority, reason);
        }
        result.map_err(Error::Workspace)
    }

    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    fn remove_empty_directory(
        &mut self,
        authority: &Coordinator,
        caller: ExecutionIdentity,
        path: &str,
        id: [u8; 16],
    ) -> Result<(), Error> {
        self.prepare_if_needed(authority, caller, &|| Ok(()))?;
        let workspace = self.workspace.as_mut().ok_or(Error::NotOpened)?;
        workspace
            .check_owner(caller)
            .map_err(|error| Error::Workspace(error.into()))?;
        if self.view_scratch || super::is_collection_temp_path(path) {
            authority
                .authorize_view(caller, self.target)
                .map_err(DocumentError::Authority)
                .map_err(|error| Error::Workspace(error.into()))?;
            return workspace
                .collection_edits
                .as_mut()
                .ok_or(Error::NotOpened)?
                .remove_scratch_directory(path, id)
                .map_err(Error::Workspace);
        }
        if self
            .worker
            .as_ref()
            .is_none_or(|worker| !worker.folder_wide_edit)
        {
            return Err(Error::Workspace(DocumentError::InvalidLocation.into()));
        }
        // Settle every protected buffer and its checkpoint before the metadata-only commit.
        let saved = self
            .worker
            .as_mut()
            .ok_or(Error::NotOpened)?
            .publish_workspace_primary(authority, caller, workspace, &|| Ok(()))
            .map_err(Error::Workspace)?;
        self.remember_saved_version(caller, saved);
        let workspace = self.workspace.as_mut().ok_or(Error::NotOpened)?;
        let base = workspace.edit.as_ref().ok_or(Error::NotOpened)?.binding().1;
        let saved = workspace
            .collection_edits
            .as_mut()
            .ok_or(Error::NotOpened)?
            .remove_empty_directory(
                self.worker.as_mut().ok_or(Error::NotOpened)?,
                (authority, caller),
                base,
                path,
                id,
                &|| Ok(()),
            )
            .map_err(Error::Workspace)?;
        self.remember_saved_version(caller, Some(saved));
        Ok(())
    }

    fn remember_saved_version(&mut self, caller: ExecutionIdentity, saved: Option<SavedVersion>) {
        if self.delivered
            && let Some(saved) = saved
        {
            self.acknowledged_version = Some((caller, saved.version));
        }
    }

    fn read(
        &mut self,
        authority: &Coordinator,
        caller: ExecutionIdentity,
        file: FileHandle,
        offset: u64,
        target: ReadTarget<'_>,
        send: impl FnOnce(Data<'_>) -> io::Result<()>,
    ) -> Result<Reply, Error> {
        let mut delivery = None;
        #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
        let revision = self.workspace()?.durable_resource_revision(file);
        #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
        let mut content_read = false;
        self.workspace()?
            .read_range_with_delivery(authority, caller, file, offset, target, |bytes, version| {
                send(Data::Bytes(bytes))?;
                #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
                {
                    content_read = !bytes.is_empty();
                }
                delivery = version.map(|version| (caller, version));
                Ok(())
            })
            .map_err(Error::Workspace)?;
        #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
        if content_read
            && let Some((resource, version)) = revision
            && let Some(worker) = &self.worker
        {
            worker.observe_resource_read(resource, version);
        }
        if !self.delivered {
            self.acknowledged_version = delivery;
        }
        Ok(Reply::Complete)
    }

    fn workspace(&mut self) -> Result<&mut NamedWorkspace, Error> {
        self.workspace.as_mut().ok_or(Error::NotOpened)
    }

    fn list_root(
        &mut self,
        authority: &Coordinator,
        caller: ExecutionIdentity,
        (offset, limit): (usize, usize),
        check: &dyn Fn() -> io::Result<()>,
        send: impl FnOnce(Data<'_>) -> io::Result<()>,
    ) -> Result<Reply, Error> {
        if self.workspace.is_some()
            || self
                .worker
                .as_ref()
                .is_some_and(|worker| worker.resume_checkpoint.is_some())
        {
            return self
                .prepare_if_needed(authority, caller, check)?
                .list_files_page(authority, caller, offset, limit, |files| {
                    send(Data::Root(files))
                })
                .map(|()| Reply::Complete)
                .map_err(Error::Workspace);
        }

        let worker = self.worker.as_ref().ok_or(Error::NotOpened)?;
        let entry = worker
            .workspace_primary_entry(authority, caller, self.version)
            .map_err(|error| {
                error.revoke_on_open_failure(authority, self.target);
                Error::Workspace(error.into())
            })?;
        let Target::File { length, .. } = entry.target else {
            return Err(Error::Workspace(DocumentError::MissingDocument.into()));
        };
        if length > self.capacity {
            let _ = authority.revoke(self.target.session, RevokeReason::DocumentOverProfileLimit);
            return Err(Error::Workspace(DocumentError::TooLarge.into()));
        }
        let metadata = super::super::AdapterDocument {
            name: entry.name.as_str(),
            version: self.version,
            length,
        };
        let planned = worker
            .workspace_streams(self.target, metadata, self.capacity, self.budget)
            .map_err(|error| Error::Workspace(OpenError::Delivery(error)))?;
        let primary = [planned
            .initial_primary_info(length, self.capacity)
            .map_err(|error| Error::Workspace(OpenError::Delivery(error)))?];
        authority
            .deliver_document(caller, self.target, self.version, false, || {
                check()?;
                let page = if offset == 0 && limit > 0 {
                    &primary[..]
                } else {
                    &[]
                };
                send(Data::Root(page))
            })
            .map_err(|error| Error::Workspace(DocumentError::Authority(error).into()))?
            .map_err(|error| Error::Workspace(OpenError::Delivery(error)))?;
        Ok(Reply::Complete)
    }

    fn collection_parent(
        &self,
        authority: &Coordinator,
        caller: ExecutionIdentity,
        path: &str,
    ) -> Result<[u8; 16], Error> {
        use vault_core::storage::manifest::Target;

        let worker = self.worker.as_ref().ok_or(Error::NotOpened)?;
        let temp_folder = worker.collection_workspace_root.is_some();
        let Some((parent, _)) = path.rsplit_once('\\') else {
            // The synthetic temp folder already exists and cannot be recreated.
            if temp_folder && super::is_collection_temp_root(path) {
                return Err(Error::Workspace(OpenError::Delivery(
                    io::ErrorKind::AlreadyExists.into(),
                )));
            }
            if self.view_scratch {
                return Ok(self.workspace.as_ref().ok_or(Error::NotOpened)?.namespace);
            }
            return worker
                .collection_workspace_root
                .map(|id| id.directory)
                .ok_or(Error::NotOpened);
        };
        if temp_folder && super::is_collection_temp_path(parent) {
            // A real vault folder with the reserved name stays read-only here: new entries
            // under it would be classified as temp and never committed.
            if worker
                .workspace_collection_named_entry(
                    authority,
                    caller,
                    super::COLLECTION_TEMP_DIRECTORY,
                )
                .map_err(|error| Error::Workspace(error.into()))?
                .is_some()
            {
                return Err(Error::Workspace(OpenError::Delivery(
                    io::ErrorKind::PermissionDenied.into(),
                )));
            }
            if super::is_collection_temp_root(parent) {
                return Ok(super::COLLECTION_TEMP_ID);
            }
        }
        if let Some(id) = self.staged_directory(parent) {
            return Ok(id);
        }
        if self.view_scratch {
            return Err(Error::MissingParentDirectory);
        }
        let entry = worker
            .workspace_collection_named_entry(authority, caller, parent)
            .map_err(|error| Error::Workspace(error.into()))?;
        if let Some(Target::Directory(id)) = entry.map(|entry| entry.target) {
            return Ok(id.directory);
        }
        Err(Error::MissingParentDirectory)
    }

    fn staged_directory(&self, path: &str) -> Option<[u8; 16]> {
        self.workspace
            .as_ref()?
            .collection_edits
            .as_ref()?
            .directory_at(path)
    }

    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    fn stage_directory(
        &mut self,
        authority: &Coordinator,
        caller: ExecutionIdentity,
        path: &str,
        check: &dyn Fn() -> io::Result<()>,
    ) -> Result<[u8; 16], Error> {
        let worker = self.worker.as_ref().ok_or(Error::NotOpened)?;
        if !self.delivered && (self.shared.is_some() || worker.resume_checkpoint.is_some()) {
            return Err(Error::Workspace(OpenError::Delivery(
                io::ErrorKind::PermissionDenied.into(),
            )));
        }
        if worker.endpoint.directories.len() + path.split('\\').count()
            > crate::documents::MAX_DIRECTORY_DEPTH
        {
            return Err(Error::InvalidOpen);
        }
        if self.view_scratch {
            self.prepare_if_needed(authority, caller, check)?;
        }
        let parent = self.collection_parent(authority, caller, path)?;
        let workspace = self.prepare_if_needed(authority, caller, check)?;
        workspace
            .check_owner(caller)
            .map_err(|error| Error::Workspace(error.into()))?;
        workspace
            .require_collection_write()
            .map_err(Error::Workspace)?;
        let edit = workspace
            .edit
            .as_ref()
            .ok_or_else(|| Error::Workspace(DocumentError::StaleVersion.into()))?;
        super::authorize_workspace_write(
            authority,
            caller,
            workspace.target,
            edit.binding().1,
            workspace.view_scratch,
        )
        .map_err(Error::Workspace)?;
        if edit.stream_id(path).is_ok() {
            return Err(Error::Workspace(OpenError::Delivery(
                io::ErrorKind::AlreadyExists.into(),
            )));
        }
        check().map_err(|error| Error::Workspace(OpenError::Delivery(error)))?;
        workspace
            .collection_edits
            .as_mut()
            .ok_or(Error::NotOpened)?
            .stage_directory(path, parent)
            .map_err(Error::Workspace)
    }

    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    fn stage_folder_file(
        &mut self,
        authority: &Coordinator,
        caller: ExecutionIdentity,
        path: &str,
        entry: &vault_core::storage::manifest::Entry,
    ) -> Result<(), Error> {
        self.prepare_if_needed(authority, caller, &|| Ok(()))?;
        let worker = self.worker.as_ref().ok_or(Error::NotOpened)?;
        let workspace = self.workspace.as_mut().ok_or(Error::NotOpened)?;
        worker
            .stage_folder_file(authority, caller, workspace, path, entry, self.capacity)
            .map_err(|error| {
                if let OpenError::Document(failure) = &error {
                    failure.revoke_on_integrity_failure(authority, worker.target());
                }
                Error::Workspace(error)
            })
    }

    fn prepare_if_needed(
        &mut self,
        authority: &Coordinator,
        caller: ExecutionIdentity,
        check_request: &dyn Fn() -> io::Result<()>,
    ) -> Result<&mut NamedWorkspace, Error> {
        if self.workspace.is_none() {
            match self
                .worker
                .as_ref()
                .ok_or(Error::NotOpened)?
                .prepare_named_workspace_checked(
                    authority,
                    caller,
                    self.version,
                    self.capacity,
                    self.budget,
                    check_request,
                ) {
                Ok(mut workspace) => {
                    workspace.view_scratch = self.view_scratch;
                    if workspace.view_scratch {
                        workspace.edit = workspace
                            .edit
                            .take()
                            .map(|edit| edit.with_collection_paths())
                            .transpose()
                            .map_err(OpenError::Delivery)
                            .map_err(Error::Workspace)?;
                        workspace.collection_edits.get_or_insert_default();
                    }
                    self.workspace = Some(workspace);
                }
                Err(error) => {
                    if let OpenError::Document(failure) = &error {
                        failure.revoke_on_open_failure(authority, self.target);
                    }
                    let reason = if matches!(
                        &error,
                        OpenError::Document(DocumentError::CheckpointUnavailable)
                    ) {
                        Some(RevokeReason::CheckpointUnavailable)
                    } else if matches!(&error, OpenError::Document(DocumentError::TooLarge)) {
                        Some(RevokeReason::DocumentOverProfileLimit)
                    } else if matches!(&error, OpenError::Document(error) if error.storage_full())
                        || matches!(&error, OpenError::Delivery(error) if error.kind() == io::ErrorKind::StorageFull)
                    {
                        Some(RevokeReason::WorkspaceStorageFull)
                    } else if check_request()
                        .is_err_and(|failure| failure.kind() == io::ErrorKind::TimedOut)
                    {
                        Some(RevokeReason::DocumentDeliveryTimedOut)
                    } else {
                        None
                    };
                    if let Some(reason) = reason {
                        let _ = authority.revoke(self.target.session, reason);
                    }
                    return Err(Error::Workspace(error));
                }
            }
        }
        self.workspace()
    }

    /// Use only when the kernel closes the provider-owned context. Releasing
    /// a handle can run after revocation and has no data or publication side effects.
    pub fn release_file(&mut self, file: FileHandle) -> Result<(), Error> {
        self.workspace()?
            .remove_file(file)
            .map_err(Error::Workspace)
    }
}

fn is_temporary_name(workspace: &NamedWorkspace, name: &str) -> bool {
    workspace.edit.as_ref().is_some_and(|edit| {
        matches!(edit.is_primary_name(name), Ok(false))
            && edit
                .stream_id(name)
                .ok()
                .is_none_or(|id| !workspace.recovered_streams.contains(&id))
    })
}

fn startup_temporary_request(workspace: &NamedWorkspace, request: &Request<'_>) -> bool {
    let handle = match request {
        Request::Write { file, .. }
        | Request::CheckWriteRange { file, .. }
        | Request::Flush { file } => *file,
        Request::Mutate(
            Mutation::Write { handle, .. }
            | Mutation::Resize { handle, .. }
            | Mutation::DiscardTemporary { handle }
            | Mutation::SetTemporaryDisposition { handle, .. },
        ) => *handle,
        Request::Mutate(Mutation::RenameTemporary {
            handle,
            destination,
            ..
        }) if is_temporary_name(workspace, destination) => *handle,
        Request::RenameTarget(name) => return is_temporary_name(workspace, name),
        _ => return false,
    };
    let Ok(file) = super::resolve(&workspace.open_files, workspace.namespace, handle) else {
        return false;
    };
    workspace.edit.as_ref().is_some_and(|edit| {
        edit.primary_stream_id()
            .is_some_and(|primary| primary != file.stream)
            && !workspace.recovered_streams.contains(&file.stream)
            && edit.stream_info(file.stream).is_ok()
    })
}

fn native_write_offset(offset: i64) -> Result<WriteOffset, Error> {
    match offset {
        // NT FILE_WRITE_TO_END_OF_FILE is -1 in the complete LARGE_INTEGER.
        -1 => Ok(WriteOffset::End),
        0.. => Ok(WriteOffset::At(offset as u64)),
        _ => Err(Error::InvalidWriteOffset),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn startup_scratch_is_scoped_to_temporary_streams() {
        use vault_core::policy::PrincipalId;
        use vault_protocol::{ProfileId, ResourceId, SessionId, VaultId};

        let target = DocumentTarget {
            session: SessionId([1; 16]),
            vault: VaultId([2; 16]),
            resource: ResourceId([3; 16]),
        };
        let caller = ExecutionIdentity {
            principal: PrincipalId([4; 16]),
            logon: 5,
            windows_session: 6,
            process_instance: [7; 16],
            profile: ProfileId([8; 16]),
        };
        let budget = super::super::edit_workspace_budget(32, true);
        let mut edit =
            EditWorkspace::new(target.session, VersionId([9; 16]), "Original", budget).unwrap();
        edit.stage_primary(0, 32, io::empty()).unwrap();
        let primary = edit.primary_stream_id().unwrap();
        let temporary = edit.create_temporary_stream("Scratch", 32).unwrap();
        edit.create_temporary_stream("Replacement", 32).unwrap();
        assert_eq!(
            edit.create_temporary_stream("Extra", 32)
                .unwrap_err()
                .kind(),
            io::ErrorKind::StorageFull,
        );
        let mut workspace = NamedWorkspace::from_edit(target, caller, edit).unwrap();
        let options = FileOpen {
            access: FileRights::ALL,
            share: FileRights::ALL,
            append_only: false,
            delete_on_close: false,
        };
        let primary = workspace.register_file(
            1,
            primary,
            options,
            super::super::WriteDurability::Buffered,
            false,
        );
        let scratch = workspace.register_file(
            2,
            temporary,
            options,
            super::super::WriteDurability::Buffered,
            false,
        );
        assert!(startup_temporary_request(
            &workspace,
            &Request::Flush { file: scratch }
        ));
        assert!(!startup_temporary_request(
            &workspace,
            &Request::Flush { file: primary }
        ));
        let rename = |handle, destination| {
            Request::Mutate(Mutation::RenameTemporary {
                handle,
                destination,
                replace_existing: true,
            })
        };
        assert!(startup_temporary_request(
            &workspace,
            &rename(scratch, "Other")
        ));
        assert!(!startup_temporary_request(
            &workspace,
            &rename(primary, "Other")
        ));
        assert!(!startup_temporary_request(
            &workspace,
            &rename(scratch, "ORIGINAL")
        ));
    }

    #[test]
    fn native_offset_minus_one_appends_and_other_negative_offsets_fail() {
        assert!(matches!(native_write_offset(-1), Ok(WriteOffset::End)));
        assert!(matches!(native_write_offset(7), Ok(WriteOffset::At(7))));
        assert!(matches!(
            native_write_offset(-2),
            Err(Error::InvalidWriteOffset)
        ));
    }
}
