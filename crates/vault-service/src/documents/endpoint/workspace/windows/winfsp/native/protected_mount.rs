//! WinFsp callbacks for an unlocked protected folder on the normal desktop.

mod hosting;
mod upkeep;
pub(crate) use hosting::MountedShare;
use upkeep::{Room, Upkeep, lock_briefly, sealed_bytes, unsaved_bytes};

use std::{
    collections::BTreeMap,
    ffi::c_void,
    fs::File,
    io::{self, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    ptr::{NonNull, null, null_mut},
    slice,
    sync::{Arc, Mutex},
};

use vault_core::storage::{
    manifest::{LastWriteTime, Target},
    sqlite::{Head, PreparedCommit, VersionWrite},
};
use vault_protocol::document::{MAX_NAMED_WORKSPACE_STREAM_BYTES, edit_buffer::EditBuffer};
use windows_sys::{
    Wdk::Storage::FileSystem::{
        FILE_CREATE, FILE_DELETE_ON_CLOSE, FILE_DIRECTORY_FILE, FILE_NON_DIRECTORY_FILE, FILE_OPEN,
        FILE_OPEN_FOR_FREE_SPACE_QUERY, FILE_OPEN_NO_RECALL,
    },
    Win32::{
        Foundation::{
            NTSTATUS, STATUS_ACCESS_DENIED, STATUS_DELETE_PENDING, STATUS_DIRECTORY_NOT_EMPTY,
            STATUS_DISK_FULL, STATUS_FILE_IS_A_DIRECTORY, STATUS_INVALID_HANDLE,
            STATUS_INVALID_PARAMETER, STATUS_IO_DEVICE_ERROR, STATUS_NOT_A_DIRECTORY,
            STATUS_NOT_SUPPORTED, STATUS_OBJECT_NAME_COLLISION, STATUS_OBJECT_NAME_NOT_FOUND,
            STATUS_SUCCESS, STATUS_TOO_MANY_OPENED_FILES,
        },
        Storage::FileSystem::{
            FILE_APPEND_DATA, FILE_READ_DATA, FILE_WRITE_ATTRIBUTES, FILE_WRITE_DATA, WRITE_DAC,
            WRITE_OWNER,
        },
    },
};
use zeroize::Zeroizing;

use crate::{
    coordinator::{Coordinator, DocumentTarget, FolderMetadataTarget, ProtectedRestoreScope},
    documents::{
        DocumentError,
        endpoint::private_encrypted_stage,
        folder::SessionFolder,
        protected_folder::{Change, FileRestoreReview, ProtectedStore, StopSpaceError, StopTree},
    },
    ipc::windows::{LaunchIdentity, NativeLogon, service_user_sid},
    sessions::ExecutionIdentity,
    windows_security::{pin_fixed_ancestors, wide_local_path},
};

use super::super::super::super::protected_folder_admission::ProgramAdmission;
use super::{
    DIRECTORY_PAGE_ENTRIES, DirectoryEntry, Progress, Request, ResultData, mx_winfsp_alive,
    mx_winfsp_start, mx_winfsp_stop, next_volume_serial,
    protected_origin::{OpenAccess, ProtectedOrigin},
    relative_workspace_path, require_runtime, revision_file_time,
    unsupported_collection_open_options,
};

const MAX_OPEN_HANDLES: usize = 256;
/// Any program of the owner may list names, so those handles get their own
/// share and cannot use up the ones that approved programs need.
const MAX_NAMES_HANDLES: usize = 64;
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
const SET_BASIC_INFO: u32 = 15;

pub(crate) struct ProtectedMount {
    mount: NonNull<c_void>,
    _state: Arc<Mutex<MountedFolder>>,
    unsaved: Arc<std::sync::atomic::AtomicBool>,
    /// Set once the owner asked to lock. Programs are refused from then on.
    locking: Arc<std::sync::OnceLock<std::time::Instant>>,
    upkeep: Option<Upkeep>,
    share_lifetime: Arc<std::sync::atomic::AtomicBool>,
    _volume: Vec<u16>,
    _ancestors: Vec<File>,
    path_operator: LaunchIdentity,
    original_path: PathBuf,
}

// SAFETY: the unique native mount owner retains the callback state;
// stopping the mount joins outstanding callbacks before the state is dropped.
unsafe impl Send for ProtectedMount {}

pub(crate) struct MountedFileRestore {
    pub(crate) scope: ProtectedRestoreScope,
    pub(crate) review: FileRestoreReview,
    pub(crate) path: PathBuf,
    state: Arc<Mutex<MountedFolder>>,
}

pub(crate) struct MountedStopReview {
    pub(crate) source: ProtectedRestoreScope,
    pub(crate) tree: StopTree,
    pub(crate) path: PathBuf,
    state: Arc<Mutex<MountedFolder>>,
}

#[derive(Debug)]
pub(crate) enum StopReviewError {
    Folder(DocumentError),
    Space(StopSpaceError),
}

pub(crate) struct StopMountHold(Arc<Mutex<MountedFolder>>);

impl Drop for StopMountHold {
    fn drop(&mut self) {
        if let Ok(mut mount) = self.0.lock() {
            mount.stop_hold = false;
        }
    }
}

impl MountedStopReview {
    pub(crate) fn hold(&self) -> Result<StopMountHold, DocumentError> {
        let mut mount =
            lock_briefly(&self.state).ok_or(vault_core::storage::sqlite::Error::CollectionBusy)?;
        mount.require_stop_idle()?;
        if mount.folder.mounted_store().1.review_stop_tree()? != self.tree {
            return Err(DocumentError::StaleVersion);
        }
        mount.stop_hold = true;
        Ok(StopMountHold(Arc::clone(&self.state)))
    }

    pub(crate) fn with_store<T>(
        &self,
        hold: &StopMountHold,
        build: impl FnOnce(ProtectedStore<'_>) -> Result<T, DocumentError>,
    ) -> Result<T, DocumentError> {
        if !Arc::ptr_eq(&hold.0, &self.state) {
            return Err(DocumentError::InvalidLocation);
        }
        let mut mount = self
            .state
            .lock()
            .map_err(|_| DocumentError::InvalidLocation)?;
        if !mount.stop_hold {
            return Err(DocumentError::InvalidLocation);
        }
        build(mount.folder.mounted_store().1)
    }
}

impl MountedFileRestore {
    pub(crate) fn apply_folder(
        &self,
        current: impl Fn() -> bool,
        publish: impl FnOnce(
            crate::documents::protected_folder::FolderPublication<'_>,
        ) -> Result<Head, DocumentError>,
    ) -> Result<Head, DocumentError> {
        let mut mount = self
            .state
            .lock()
            .map_err(|_| DocumentError::InvalidLocation)?;
        if !self.review.whole_folder() || mount.stop_hold || !mount.only_names_open() {
            return Err(vault_core::storage::sqlite::Error::CollectionBusy.into());
        }
        let (_, mut store) = mount.folder.mounted_store();
        if !store.route.is_empty() || store.key.identity() != self.scope.collection {
            return Err(DocumentError::InvalidLocation);
        }
        let prepared = store.prepare_folder_recovery(&self.review, current)?;
        let head = publish(prepared)?;
        // Handles that list names still show the replaced folders.
        mount.handles.clear();
        mount.nodes.clear();
        Ok(head)
    }

    pub(crate) fn apply(
        &self,
        check: impl FnMut() -> io::Result<()>,
        publish: impl FnOnce(VersionWrite<'_>, PreparedCommit) -> Result<Head, DocumentError>,
    ) -> Result<crate::documents::SavedVersion, DocumentError> {
        let mut mount = self
            .state
            .lock()
            .map_err(|_| DocumentError::InvalidLocation)?;
        let path_key = vault_protocol::document::edit_workspace::workspace_stream_key;
        let target = path_key(&self.review.path);
        if mount.nodes.values().any(|node| {
            node.path
                .as_ref()
                .is_some_and(|path| path_key(path) == target)
        }) {
            return Err(vault_core::storage::sqlite::Error::CollectionBusy.into());
        }
        mount
            .folder
            .mounted_store()
            .1
            .restore_file(&self.review, check, publish)
    }
}

impl ProtectedMount {
    pub(crate) fn holds_release_source(&self, review: &MountedStopReview) -> bool {
        Arc::ptr_eq(&self._state, &review.state)
    }

    pub(crate) fn start(
        authority: Arc<Coordinator>,
        folder: SessionFolder,
        programs: ProgramAdmission,
        operator: LaunchIdentity,
        path: &Path,
        staging: PathBuf,
    ) -> Result<Self, (&'static str, NTSTATUS)> {
        require_runtime()?;
        let execution = operator.execution();
        let user_sid = operator.user_sid();
        let logon = NativeLogon::from_primary(operator.token())
            .map_err(|_| ("winfsp-protected-operator", STATUS_ACCESS_DENIED))?;
        let path_operator = operator
            .for_profile(execution.profile)
            .map_err(|_| ("winfsp-protected-operator", STATUS_ACCESS_DENIED))?;
        let ancestors = path_operator
            .with_operator(|| {
                let ancestors = pin_fixed_ancestors(path)
                    .map_err(|_| ("winfsp-protected-parent", STATUS_ACCESS_DENIED))?;
                match std::fs::symlink_metadata(path) {
                    Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(ancestors),
                    Err(_) => Err(("winfsp-protected-mount-path", STATUS_ACCESS_DENIED)),
                    Ok(_) => Err(("winfsp-protected-mount-path", STATUS_OBJECT_NAME_COLLISION)),
                }
            })
            .map_err(|_| ("winfsp-protected-operator", STATUS_ACCESS_DENIED))??;
        let volume = super::volume_root(path)
            .map_err(|_| ("winfsp-protected-parent", STATUS_INVALID_PARAMETER))?;
        let original_path = path.to_owned();
        let path = wide_local_path(path)
            .map_err(|_| ("winfsp-protected-path", STATUS_INVALID_PARAMETER))?;
        let service = service_user_sid()
            .map_err(|_| ("winfsp-protected-service-sid", STATUS_ACCESS_DENIED))?;
        let objects: Vec<_> = format!("O:{service}G:SYD:P(A;;FA;;;{service})(A;;FA;;;{user_sid})")
            .encode_utf16()
            .chain([0])
            .collect();
        let mount_point: Vec<_> =
            format!("O:{user_sid}D:P(A;;FA;;;{service})(A;;FRFX;;;{user_sid})")
                .encode_utf16()
                .chain([0])
                .collect();
        let volume_serial =
            next_volume_serial().map_err(|_| ("winfsp-volume-serial", STATUS_IO_DEVICE_ERROR))?;
        let unsaved = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let locking = Arc::new(std::sync::OnceLock::new());
        let state = Arc::new(Mutex::new(MountedFolder {
            locking: Arc::clone(&locking),
            unsaved: Arc::clone(&unsaved),
            room: Room::default(),
            authority,
            execution,
            origin: ProtectedOrigin::new(programs, logon, operator),
            folder,
            staging,
            handles: BTreeMap::new(),
            nodes: BTreeMap::new(),
            ids: BTreeMap::new(),
            next_handle: 1,
            changes: RecentChanges::default(),
            stop_hold: false,
        }));
        let mut mount = null_mut();
        let mut stage = 0;
        // SAFETY: start copies the descriptors and retains the state and parent
        // buffers, which are allocated until after the dispatcher joins.
        let status = path_operator
            .with_operator(|| unsafe {
                mx_winfsp_start(
                    path.as_ptr(),
                    null(),
                    objects.as_ptr(),
                    mount_point.as_ptr(),
                    volume.as_ptr(),
                    volume_serial,
                    callback,
                    Arc::as_ptr(&state).cast(),
                    0,
                    &mut mount,
                    &mut stage,
                )
            })
            .map_err(|_| ("winfsp-protected-operator", STATUS_ACCESS_DENIED))?;
        if status != STATUS_SUCCESS {
            return Err((
                match stage {
                    1 => "winfsp-create-filesystem",
                    2 => "winfsp-set-mount-point",
                    3 => "winfsp-start-dispatcher",
                    _ => "winfsp-configuration",
                },
                status,
            ));
        }
        let mut mounted = Self {
            mount: NonNull::new(mount).ok_or(("winfsp-mount-handle", STATUS_IO_DEVICE_ERROR))?,
            _state: state,
            locking,
            unsaved,
            upkeep: None,
            share_lifetime: Arc::new(std::sync::atomic::AtomicBool::new(true)),
            _volume: volume,
            _ancestors: ancestors,
            path_operator,
            original_path,
        };
        // Dropping `mounted` on failure removes the mount again.
        mounted.upkeep = Some(
            Upkeep::start(Arc::clone(&mounted._state))
                .map_err(|_| ("protected-folder-upkeep", STATUS_IO_DEVICE_ERROR))?,
        );
        Ok(mounted)
    }

    /// Refuse programs now, but let files they already finished writing be
    /// sealed before the caller ends the session. Removing the key still ends
    /// the session at once.
    pub(crate) fn begin_lock(&self) {
        self.locking.get_or_init(std::time::Instant::now);
        if let Some(upkeep) = &self.upkeep {
            upkeep.wake();
        }
    }

    pub(crate) fn locking(&self) -> bool {
        self.locking.get().is_some()
    }

    /// Whether a lock that began can end the session. A program that keeps a
    /// changed file open delays it for 10 seconds. Sealing one large file may
    /// take longer, because stopping it would lose that file.
    pub(crate) fn saves_finished(&self) -> bool {
        let Some(waited) = self.locking.get().map(std::time::Instant::elapsed) else {
            return true;
        };
        match self._state.try_lock() {
            Ok(folder) => waited.as_secs() >= 10 || !folder.has_unsealed(),
            Err(std::sync::TryLockError::WouldBlock) => waited.as_secs() >= 300,
            Err(std::sync::TryLockError::Poisoned(_)) => true,
        }
    }

    pub(crate) fn belongs_to(&self, caller: ExecutionIdentity) -> bool {
        self.path_operator.execution().same_sign_in(caller)
    }

    /// An app closed a file whose changes are not sealed yet.
    pub(crate) fn unsaved_changes(&self) -> bool {
        self.unsaved.load(std::sync::atomic::Ordering::Acquire)
    }

    pub(crate) fn review_file_restore(
        &self,
        caller: ExecutionIdentity,
        path: &str,
        current: u64,
        retained: u64,
    ) -> Result<MountedFileRestore, DocumentError> {
        let mut mount =
            lock_briefly(&self._state).ok_or(vault_core::storage::sqlite::Error::CollectionBusy)?;
        let execution = mount.execution;
        if !caller.same_sign_in(execution) {
            return Err(DocumentError::InvalidLocation);
        }
        let authority = Arc::clone(&mount.authority);
        let (target, store) = mount.folder.mounted_store();
        let [anchor] = target.resources else {
            return Err(DocumentError::InvalidLocation);
        };
        let current_mount = || {
            authority
                .deliver_folder_metadata(execution, target, || ())
                .map_err(DocumentError::Authority)
        };
        current_mount()?;
        let review = store.review_file_restore(path, current, retained)?;
        let collection = store.key.identity();
        let credential = authority
            .protected_mount_credential(execution, target, collection)
            .map_err(DocumentError::Authority)?;
        Ok(MountedFileRestore {
            scope: ProtectedRestoreScope {
                mount: DocumentTarget {
                    session: target.session,
                    vault: target.vault,
                    resource: *anchor,
                },
                mount_execution: execution,
                collection,
                credential,
                review: review.digest(),
            },
            path: if review.whole_folder() {
                self.original_path.clone()
            } else {
                self.original_path.join(path)
            },
            review,
            state: Arc::clone(&self._state),
        })
    }

    pub(crate) fn review_stop_folder(
        &self,
        caller: ExecutionIdentity,
    ) -> Result<MountedStopReview, StopReviewError> {
        let review = (|| {
            let mut mount = lock_briefly(&self._state)
                .ok_or(vault_core::storage::sqlite::Error::CollectionBusy)?;
            let execution = mount.execution;
            if !caller.same_sign_in(execution) {
                return Err(DocumentError::InvalidLocation);
            }
            mount.require_stop_idle()?;
            let authority = Arc::clone(&mount.authority);
            let (target, store) = mount.folder.mounted_store();
            let [anchor] = target.resources else {
                return Err(DocumentError::InvalidLocation);
            };
            let collection = store.key.identity();
            let credential = authority
                .protected_mount_credential(execution, target, collection)
                .map_err(DocumentError::Authority)?;
            let tree = store.review_stop_tree()?;
            let path = self
                .original_path
                .to_str()
                .ok_or(DocumentError::InvalidLocation)?;
            Ok(MountedStopReview {
                source: ProtectedRestoreScope {
                    mount: DocumentTarget {
                        session: target.session,
                        vault: target.vault,
                        resource: *anchor,
                    },
                    mount_execution: execution,
                    collection,
                    credential,
                    review: tree.digest(path),
                },
                tree,
                path: self.original_path.clone(),
                state: Arc::clone(&self._state),
            })
        })()
        .map_err(StopReviewError::Folder)?;
        let parent = review
            .path
            .parent()
            .ok_or(StopReviewError::Folder(DocumentError::InvalidLocation))?;
        self.path_operator
            .with_operator(|| review.tree.check_space(parent))
            .map_err(|_| {
                StopReviewError::Space(StopSpaceError::Io(io::ErrorKind::PermissionDenied.into()))
            })?
            .map_err(StopReviewError::Space)?;
        Ok(review)
    }

    pub(crate) fn history_contents(
        &self,
        caller: ExecutionIdentity,
        path: &str,
        retained: u64,
        offset: u32,
    ) -> Result<vault_protocol::broker::protected_history::Contents, DocumentError> {
        let mut mount =
            lock_briefly(&self._state).ok_or(vault_core::storage::sqlite::Error::CollectionBusy)?;
        let execution = mount.execution;
        if !caller.same_sign_in(execution) {
            return Err(DocumentError::InvalidLocation);
        }
        let authority = Arc::clone(&mount.authority);
        let (target, store) = mount.folder.mounted_store();
        let check = || {
            authority
                .deliver_folder_metadata(execution, target, || ())
                .map_err(DocumentError::Authority)
        };
        check()?;
        let page = store.history_contents(path, retained, offset)?;
        check()?;
        Ok(page)
    }

    pub(crate) fn file_history(
        &self,
        caller: ExecutionIdentity,
        path: &str,
        before: Option<u64>,
    ) -> Result<vault_protocol::broker::protected_history::Page, DocumentError> {
        let mut mount =
            lock_briefly(&self._state).ok_or(vault_core::storage::sqlite::Error::CollectionBusy)?;
        let execution = mount.execution;
        if !caller.same_sign_in(execution) {
            return Err(DocumentError::InvalidLocation);
        }
        let authority = Arc::clone(&mount.authority);
        let (target, store) = mount.folder.mounted_store();
        let check = || {
            authority
                .deliver_folder_metadata(execution, target, || ())
                .map_err(DocumentError::Authority)
        };
        check()?;
        let page = store.file_history(path, before)?;
        check()?;
        Ok(page)
    }

    pub(crate) fn low_capacity(&self, caller: ExecutionIdentity) -> bool {
        let Ok(mut mount) = self._state.try_lock() else {
            return false;
        };
        let execution = mount.execution;
        if !caller.same_sign_in(execution) {
            return false;
        }
        let authority = Arc::clone(&mount.authority);
        let (target, store) = mount.folder.mounted_store();
        if authority
            .deliver_folder_metadata(execution, target, || ())
            .is_err()
        {
            return false;
        }
        let Ok(usage) = store.store.quota_usage() else {
            return false;
        };
        let low = [usage.objects, usage.manifests, usage.commits]
            .iter()
            .any(|budget| budget.limit.saturating_sub(budget.used) <= budget.limit / 10);
        low && authority
            .deliver_folder_metadata(execution, target, || ())
            .is_ok()
    }

    pub(crate) fn recently_blocked(
        &self,
    ) -> Option<super::super::super::super::protected_folder_admission::Blocked> {
        self._state.try_lock().ok()?.origin.recently_blocked()
    }

    pub(crate) fn recent_bulk_change(&self) -> bool {
        self._state.try_lock().is_ok_and(|mount| {
            mount
                .changes
                .last_burst
                .is_some_and(|seen| seen.elapsed().as_secs() < 60)
        })
    }

    pub(crate) fn is_alive(&self) -> bool {
        // SAFETY: the native pointer remains live while self is borrowed.
        unsafe { mx_winfsp_alive(self.mount.as_ptr()) != 0 }
    }
}

impl Drop for ProtectedMount {
    fn drop(&mut self) {
        drop(self.upkeep.take());
        if let Ok(mut folder) = self._state.lock()
            && folder.has_unsealed()
        {
            // A lock already ended access, but another kind of stop may not have.
            folder.save_waiting();
            if folder.has_unsealed() {
                crate::host::publish_protected_storage(
                    folder.folder.session(),
                    "save-lost",
                    "locked-before-saving",
                );
            }
        }
        self.share_lifetime
            .store(false, std::sync::atomic::Ordering::Release);
        // SAFETY: the unique owner stops and joins dispatch before dropping state.
        let stop = || unsafe { mx_winfsp_stop(self.mount.as_ptr()) };
        if self.path_operator.with_operator(stop).is_err() {
            stop();
        }
    }
}

unsafe extern "C" fn callback(
    state: *const c_void,
    request: *const Request,
    result: *mut ResultData,
    _: Progress,
    _: *mut c_void,
) -> NTSTATUS {
    let arrival = super::super::super::super::admission::request_arrival();
    // SAFETY: the shim supplies a live boxed mutex and distinct request/result records.
    let (state, request, result) = unsafe {
        (
            &*state.cast::<Mutex<MountedFolder>>(),
            &*request,
            &mut *result,
        )
    };
    let Ok(mut state) = state.lock() else {
        return STATUS_IO_DEVICE_ERROR;
    };
    let status = state
        .run(request, result, arrival)
        .err()
        .unwrap_or(STATUS_SUCCESS);
    if status == STATUS_SUCCESS
        && counts_as_change(request.operation, request.options)
        && let Some(handle) = state.handles.get(&request.handle).copied()
    {
        state.changes.observe(handle.id, std::time::Instant::now());
    }
    if !matches!(request.operation, LOOKUP | INSPECT | READ | WRITE | LIST) {
        state.room.forget();
    }
    if matches!(request.operation, FLUSH | CLEANUP | CLOSE) {
        state.note_unsaved((status != STATUS_SUCCESS).then_some(status));
    }
    #[cfg(test)]
    if std::env::var_os("MEXASAFE_PROTECTED_TRACE").is_some() {
        eprintln!(
            "protected WinFsp op={} context={} pid={} access={:#x} options={:#x} request={} status={status:#010x} result={} transferred={}",
            request.operation,
            request.handle,
            request.pid,
            request.access,
            request.options,
            request.length,
            result.length,
            result.transferred,
        );
    }
    status
}

#[derive(Clone, Copy)]
struct Handle {
    id: u32,
    access: u32,
    origin: OpenAccess,
}

struct Node {
    path: Option<Zeroizing<String>>,
    target: Option<Target>,
    buffer: Option<EditBuffer>,
    modified: bool,
    /// A write was refused by a lock, so the staged contents are incomplete.
    interrupted: bool,
    time: Option<LastWriteTime>,
    delete_pending: bool,
}

impl Node {
    fn directory(&self) -> bool {
        !matches!(self.target, Some(Target::File { .. }))
    }

    fn length(&self) -> u64 {
        self.buffer
            .as_ref()
            .map_or_else(|| length(self.target.as_ref()), EditBuffer::len)
    }

    fn info(&self, request: &Request, response: &mut ResultData, handle: u64, id: u32) {
        response.handle = handle;
        response.id = id;
        response.directory = self.directory().into();
        response.length = self.length();
        request.write_revision_time(self.time.map_or_else(
            || last_write_time(self.target.as_ref()),
            LastWriteTime::ticks,
        ));
    }

    fn stage(
        &mut self,
        store: &ProtectedStore<'_>,
        staging: &Path,
        current: impl Fn() -> Result<(), NTSTATUS>,
    ) -> Result<&mut EditBuffer, NTSTATUS> {
        if self.buffer.is_none() {
            let file = self
                .target
                .as_ref()
                .filter(|target| matches!(target, Target::File { .. }))
                .ok_or(STATUS_FILE_IS_A_DIRECTORY)?;
            let mut buffer = EditBuffer::with_storage(
                MAX_NAMED_WORKSPACE_STREAM_BYTES,
                private_encrypted_stage(staging).map_err(io_status)?,
            )
            .map_err(io_status)?;
            let mut sink = CheckedWrite {
                buffer: &mut buffer,
                current,
            };
            store.read(file, &mut sink).map_err(document_status)?;
            self.buffer = Some(buffer);
        }
        self.buffer.as_mut().ok_or(STATUS_IO_DEVICE_ERROR)
    }
}

/// Count distinct nodes, not write calls. Large sequential writes to one
/// document should not trigger a bulk change warning.
/// Operations that ransomware needs. Cleanup with option 1 deletes a file that
/// was opened with delete-on-close, which never sends `SET_DELETE`.
fn counts_as_change(operation: u32, options: u32) -> bool {
    matches!(operation, WRITE | RESIZE | RENAME | SET_DELETE)
        || operation == CLEANUP && options == 1
}

#[derive(Default)]
struct RecentChanges {
    nodes: std::collections::BTreeMap<u32, std::time::Instant>,
    last_burst: Option<std::time::Instant>,
}

impl RecentChanges {
    fn observe(&mut self, id: u32, now: std::time::Instant) {
        self.nodes
            .retain(|_, seen| now.duration_since(*seen).as_secs() < 30);
        self.nodes.insert(id, now);
        if self.nodes.len() >= 50 {
            self.last_burst = Some(now);
            self.nodes.clear();
        }
    }
}

struct MountedFolder {
    authority: Arc<Coordinator>,
    execution: ExecutionIdentity,
    origin: ProtectedOrigin,
    folder: SessionFolder,
    staging: PathBuf,
    handles: BTreeMap<u64, Handle>,
    nodes: BTreeMap<u32, Node>,
    ids: BTreeMap<[u8; 16], u32>,
    next_handle: u64,
    changes: RecentChanges,
    stop_hold: bool,
    room: Room,
    unsaved: Arc<std::sync::atomic::AtomicBool>,
    locking: Arc<std::sync::OnceLock<std::time::Instant>>,
}

impl MountedFolder {
    fn has_unsealed(&self) -> bool {
        self.nodes
            .values()
            .any(|node| node.modified && node.path.is_some())
    }

    /// After a lock began, only finishing what was already written is allowed.
    /// A refused write means the program was not done, so its partial changes
    /// are dropped and the last complete version stays current.
    fn admit_while_locking(&mut self, request: &Request) -> Result<(), NTSTATUS> {
        let node = self
            .handles
            .get(&request.handle)
            .and_then(|handle| self.nodes.get_mut(&handle.id));
        match (request.operation, node) {
            (INSPECT | GET_SECURITY | FLUSH | CLEANUP | KEEP_SECURITY, _) => Ok(()),
            (SET_BASIC_INFO, Some(node)) if !node.interrupted => Ok(()),
            (WRITE | RESIZE, Some(node)) => {
                node.interrupted = true;
                node.modified = false;
                Err(STATUS_ACCESS_DENIED)
            }
            _ => Err(STATUS_ACCESS_DENIED),
        }
    }

    /// Whether nothing is open but folders whose names a program lists. Any
    /// program can hold those, so they must not block recovery.
    fn only_names_open(&self) -> bool {
        self.handles
            .values()
            .all(|handle| handle.origin == OpenAccess::NamesOnly)
            && self
                .nodes
                .values()
                .all(|node| node.directory() && !node.modified && !node.delete_pending)
    }

    fn require_stop_idle(&self) -> Result<(), DocumentError> {
        if self.stop_hold
            || self
                .nodes
                .values()
                .any(|node| !node.directory() || node.modified || node.delete_pending)
        {
            return Err(vault_core::storage::sqlite::Error::CollectionBusy.into());
        }
        Ok(())
    }

    fn run(
        &mut self,
        request: &Request,
        response: &mut ResultData,
        arrival: u64,
    ) -> Result<(), NTSTATUS> {
        if request.operation == CLOSE {
            self.close(request.handle);
            return Ok(());
        }
        if self.stop_hold {
            return Err(STATUS_ACCESS_DENIED);
        }
        if self.locking.get().is_some() {
            self.admit_while_locking(request)?;
        }
        let authority = Arc::clone(&self.authority);
        let execution = self.execution;
        let (target, mut store) = self.folder.mounted_store();
        let current = || {
            authority
                .deliver_folder_metadata(execution, target, || ())
                .map_err(|_| STATUS_ACCESS_DENIED)
        };
        current()?;

        if matches!(request.operation, LOOKUP | OPEN) {
            let name = request.path()?;
            let path = if name == "\\" {
                ""
            } else {
                relative_workspace_path(&name).ok_or(STATUS_INVALID_PARAMETER)?
            };
            let entry = if path.is_empty() {
                None
            } else {
                store.entry(path).map_err(document_status)?
            };
            let directory = path.is_empty()
                || entry
                    .as_ref()
                    .is_some_and(|entry| matches!(entry.target, Target::Directory(_)));
            let mut origin = self
                .origin
                .open(&authority, target, request, arrival, directory)?;
            if request.operation == LOOKUP {
                if entry.is_none() && !path.is_empty() {
                    return Err(STATUS_OBJECT_NAME_NOT_FOUND);
                }
                return authority
                    .deliver_folder_metadata(execution, target, || {
                        response.directory = directory.into()
                    })
                    .map_err(|_| STATUS_ACCESS_DENIED);
            }
            if self.handles.len() >= MAX_OPEN_HANDLES {
                return Err(STATUS_TOO_MANY_OPENED_FILES);
            }
            let names = |handle: &&Handle| handle.origin == OpenAccess::NamesOnly;
            if origin == OpenAccess::NamesOnly
                && self.handles.values().filter(names).count() >= MAX_NAMES_HANDLES
            {
                // An approved program lists names too, and still can.
                if !self.origin.admit_program(request, arrival) {
                    return Err(STATUS_TOO_MANY_OPENED_FILES);
                }
                origin = OpenAccess::Program { delete: false };
            }
            let disposition = request.options >> 24;
            let options = request.options & 0x00ff_ffff;
            // Office requests no-recall on temporary files. The encrypted
            // collection is already local, so these opens never recall data.
            // Windows marks the folder open of a free-space check.
            let ignored = FILE_OPEN_NO_RECALL | FILE_OPEN_FOR_FREE_SPACE_QUERY;
            if unsupported_collection_open_options(options & !ignored) != 0 {
                return Err(STATUS_NOT_SUPPORTED);
            }
            if options & FILE_DELETE_ON_CLOSE != 0
                && origin != (OpenAccess::Program { delete: true })
            {
                return Err(STATUS_ACCESS_DENIED);
            }
            let node_target = match (disposition, path.is_empty(), entry) {
                (FILE_OPEN, true, _) => None,
                (FILE_OPEN, false, Some(entry)) => Some(entry.target),
                (FILE_OPEN, false, None) => return Err(STATUS_OBJECT_NAME_NOT_FOUND),
                (FILE_CREATE, false, None) => {
                    let needed = unsaved_bytes(&self.nodes, None).saturating_add(1);
                    self.room.require(&store, needed)?;
                    let change = if options & FILE_DIRECTORY_FILE != 0 {
                        Change::NewDirectory(path)
                    } else {
                        Change::NewFile(path)
                    };
                    store
                        .change(change, publish(&authority, execution, target))
                        .map_err(document_status)?
                }
                (FILE_CREATE, _, _) => return Err(STATUS_OBJECT_NAME_COLLISION),
                _ => return Err(STATUS_NOT_SUPPORTED),
            };
            let directory = !matches!(node_target, Some(Target::File { .. }));
            if directory && options & FILE_NON_DIRECTORY_FILE != 0 {
                return Err(STATUS_FILE_IS_A_DIRECTORY);
            }
            if !directory && options & FILE_DIRECTORY_FILE != 0 {
                return Err(STATUS_NOT_A_DIRECTORY);
            }
            let id = node_target
                .as_ref()
                .map(|target| index(&mut self.ids, target))
                .transpose()?
                .unwrap_or(0);
            let node = self.nodes.entry(id).or_insert_with(|| Node {
                path: Some(Zeroizing::new(path.to_owned())),
                target: node_target,
                buffer: None,
                modified: false,
                interrupted: false,
                time: None,
                delete_pending: false,
            });
            if node.delete_pending {
                return Err(STATUS_DELETE_PENDING);
            }
            let handle = self.next_handle;
            let next = handle.checked_add(1).ok_or(STATUS_TOO_MANY_OPENED_FILES)?;
            return authority
                .deliver_folder_metadata(execution, target, || {
                    self.handles.insert(
                        handle,
                        Handle {
                            id,
                            access: request.access,
                            origin,
                        },
                    );
                    self.next_handle = next;
                    node.info(request, response, handle, id);
                })
                .map_err(|_| STATUS_ACCESS_DENIED);
        }

        if request.operation == FLUSH && request.handle == 0 {
            // A volume flush has no per-file context.
            for node in self.nodes.values_mut() {
                flush(node, &mut store, &authority, execution, target)?;
            }
            return Ok(());
        }
        let handle = *self
            .handles
            .get(&request.handle)
            .ok_or(STATUS_INVALID_HANDLE)?;
        // Changes that apps have written but the vault has not sealed.
        let others = match request.operation {
            WRITE | RESIZE | SET_BASIC_INFO => unsaved_bytes(&self.nodes, Some(handle.id)),
            RENAME => unsaved_bytes(&self.nodes, None),
            _ => 0,
        };
        let node = self
            .nodes
            .get_mut(&handle.id)
            .ok_or(STATUS_INVALID_HANDLE)?;
        // Every save writes a complete new version, so reserve all of it.
        let version = |length: u64| others.saturating_add(sealed_bytes(length));
        match request.operation {
            INSPECT | GET_SECURITY => authority
                .deliver_folder_metadata(execution, target, || {
                    node.info(request, response, request.handle, handle.id);
                })
                .map_err(|_| STATUS_ACCESS_DENIED),
            LIST => {
                if !node.directory() || handle.access & FILE_READ_DATA == 0 {
                    return Err(STATUS_ACCESS_DENIED);
                }
                let path = node.path.as_deref().ok_or(STATUS_OBJECT_NAME_NOT_FOUND)?;
                let entries = store.entries(path).map_err(document_status)?;
                if request.buffer.is_null()
                    || !(1..=DIRECTORY_PAGE_ENTRIES).contains(&request.length)
                {
                    return Err(STATUS_INVALID_PARAMETER);
                }
                let skip = usize::try_from(request.offset).map_err(|_| STATUS_INVALID_PARAMETER)?;
                authority
                    .deliver_folder_metadata(execution, target, || {
                        // SAFETY: WinFsp supplies the aligned writable page and slot count.
                        let output = unsafe {
                            slice::from_raw_parts_mut(
                                request.buffer.cast::<DirectoryEntry>(),
                                request.length as usize,
                            )
                        };
                        for (slot, entry) in output.iter_mut().zip(entries.iter().skip(skip)) {
                            let mut name = [0; 256];
                            let mut units = entry.name.as_str().encode_utf16();
                            for slot in &mut name[..255] {
                                let Some(unit) = units.next() else { break };
                                *slot = unit;
                            }
                            if units.next().is_some() {
                                return Err(STATUS_INVALID_PARAMETER);
                            }
                            *slot = DirectoryEntry {
                                id: index(&mut self.ids, &entry.target)?,
                                directory: matches!(entry.target, Target::Directory(_)).into(),
                                length: length(Some(&entry.target)),
                                revision_time: last_write_time(Some(&entry.target)),
                                name,
                            };
                            response.transferred += 1;
                        }
                        Ok(())
                    })
                    .map_err(|_| STATUS_ACCESS_DENIED)?
            }
            READ => {
                require_access(handle, FILE_READ_DATA)?;
                if request.length == 0 {
                    return Ok(());
                }
                if request.buffer.is_null() {
                    return Err(STATUS_INVALID_PARAMETER);
                }
                let buffer = node.stage(&store, &self.staging, current)?;
                buffer
                    .seek(SeekFrom::Start(request.offset))
                    .map_err(io_status)?;
                // SAFETY: the active callback supplies this many writable bytes.
                let output =
                    unsafe { slice::from_raw_parts_mut(request.buffer, request.length as usize) };
                let delivered = authority
                    .deliver_folder_metadata(execution, target, || buffer.read(output))
                    .map_err(|_| STATUS_ACCESS_DENIED)
                    .and_then(|result| result.map_err(io_status));
                match delivered {
                    Ok(amount) => {
                        response.transferred = amount as u32;
                        Ok(())
                    }
                    Err(status) => {
                        output.fill(0);
                        Err(status)
                    }
                }
            }
            WRITE => {
                require_access(handle, FILE_WRITE_DATA | FILE_APPEND_DATA)?;
                if request.length == 0 {
                    return Ok(());
                }
                if request.buffer.is_null() {
                    return Err(STATUS_INVALID_PARAMETER);
                }
                let buffer = node.stage(&store, &self.staging, current)?;
                let offset = if request.offset == u64::MAX || handle.access & FILE_WRITE_DATA == 0 {
                    buffer.len()
                } else {
                    request.offset
                };
                let amount = if request.options == 1 {
                    u64::from(request.length).min(buffer.len().saturating_sub(offset)) as usize
                } else {
                    request.length as usize
                };
                // SAFETY: the provider supplies the synchronous transfer input.
                let bytes = unsafe { slice::from_raw_parts(request.buffer, amount) };
                let end = offset.saturating_add(amount as u64).max(buffer.len());
                self.room.require(&store, version(end))?;
                buffer.seek(SeekFrom::Start(offset)).map_err(io_status)?;
                buffer.write_all(bytes).map_err(io_status)?;
                node.modified |= amount != 0;
                node.time = None;
                response.transferred = amount as u32;
                node.info(request, response, request.handle, handle.id);
                Ok(())
            }
            RESIZE => {
                require_access(handle, FILE_WRITE_DATA)?;
                let buffer = node.stage(&store, &self.staging, current)?;
                // Apps empty a file before writing it again. Ask for the old
                // size too, so that a full vault refuses before the file is empty.
                self.room
                    .require(&store, version(request.offset.max(buffer.len())))?;
                if request.options == 0 || request.offset < buffer.len() {
                    buffer.set_len(request.offset).map_err(io_status)?;
                    node.modified = true;
                    node.time = None;
                } else {
                    buffer.reserve_length(request.offset).map_err(io_status)?;
                }
                node.info(request, response, request.handle, handle.id);
                Ok(())
            }
            FLUSH => {
                flush(node, &mut store, &authority, execution, target)?;
                node.info(request, response, request.handle, handle.id);
                Ok(())
            }
            RENAME => {
                self.origin
                    .mutation(&authority, target, request, arrival, handle.origin)?;
                let name = request.path()?;
                let destination = relative_workspace_path(&name).ok_or(STATUS_INVALID_PARAMETER)?;
                if request.options > 1 {
                    return Err(STATUS_NOT_SUPPORTED);
                }
                self.room.require(&store, others.saturating_add(1))?;
                flush(node, &mut store, &authority, execution, target)?;
                let source = node
                    .path
                    .as_ref()
                    .ok_or(STATUS_OBJECT_NAME_NOT_FOUND)?
                    .clone();
                let expected = node.target.as_ref().ok_or(STATUS_ACCESS_DENIED)?;
                let displaced = store
                    .entry(destination)
                    .map_err(document_status)?
                    .and_then(|entry| self.ids.get(&identity(&entry.target)).copied())
                    .filter(|id| *id != handle.id);
                store
                    .change(
                        Change::Rename {
                            source: &source,
                            expected,
                            destination,
                            replace: request.options == 1,
                        },
                        publish(&authority, execution, target),
                    )
                    .map_err(document_status)?;
                if let Some(id) = displaced
                    && let Some(other) = self.nodes.get_mut(&id)
                {
                    other.path = None;
                }
                for node in self.nodes.values_mut() {
                    if let Some(path) = node.path.as_ref()
                        && let Some(replacement) = renamed_path(path, &source, destination)
                    {
                        node.path = Some(Zeroizing::new(replacement));
                    }
                }
                Ok(())
            }
            SET_DELETE => {
                self.origin
                    .mutation(&authority, target, request, arrival, handle.origin)?;
                if request.options > 1 {
                    return Err(STATUS_NOT_SUPPORTED);
                }
                let path = node
                    .path
                    .as_ref()
                    .filter(|path| !path.is_empty())
                    .ok_or(STATUS_ACCESS_DENIED)?;
                if request.options == 1
                    && node.directory()
                    && !store.entries(path).map_err(document_status)?.is_empty()
                {
                    return Err(STATUS_DIRECTORY_NOT_EMPTY);
                }
                node.delete_pending = request.options == 1;
                Ok(())
            }
            CLEANUP => {
                if request.options == 1 {
                    self.origin
                        .mutation(&authority, target, request, arrival, handle.origin)?;
                    let path = node.path.as_deref().ok_or(STATUS_OBJECT_NAME_NOT_FOUND)?;
                    let expected = node.target.as_ref().ok_or(STATUS_ACCESS_DENIED)?;
                    store
                        .change(
                            Change::Delete { path, expected },
                            publish(&authority, execution, target),
                        )
                        .map_err(document_status)?;
                    node.path = None;
                    node.modified = false;
                } else {
                    flush(node, &mut store, &authority, execution, target)?;
                }
                Ok(())
            }
            KEEP_SECURITY => require_access(handle, WRITE_DAC | WRITE_OWNER),
            SET_BASIC_INFO => {
                require_access(handle, FILE_WRITE_ATTRIBUTES)?;
                let time =
                    LastWriteTime::from_ticks(request.offset).ok_or(STATUS_INVALID_PARAMETER)?;
                let length = node.stage(&store, &self.staging, current)?.len();
                self.room.require(&store, version(length))?;
                node.time = Some(time);
                node.modified = true;
                node.info(request, response, request.handle, handle.id);
                Ok(())
            }
            _ => Err(STATUS_NOT_SUPPORTED),
        }
    }

    fn close(&mut self, id: u64) {
        if let Some(handle) = self.handles.remove(&id)
            && !self.handles.values().any(|other| other.id == handle.id)
            && self
                .nodes
                .get(&handle.id)
                .is_some_and(|node| !node.modified || node.path.is_none())
        {
            self.nodes.remove(&handle.id);
        }
    }
}

fn require_access(handle: Handle, mask: u32) -> Result<(), NTSTATUS> {
    if handle.access & mask == 0 || !matches!(handle.origin, OpenAccess::Program { .. }) {
        return Err(STATUS_ACCESS_DENIED);
    }
    Ok(())
}

fn flush(
    node: &mut Node,
    store: &mut ProtectedStore<'_>,
    authority: &Coordinator,
    execution: ExecutionIdentity,
    target: FolderMetadataTarget<'_>,
) -> Result<(), NTSTATUS> {
    if !node.modified || node.path.is_none() {
        return Ok(());
    }
    let path = node.path.as_deref().ok_or(STATUS_OBJECT_NAME_NOT_FOUND)?;
    let expected = node.target.as_ref().ok_or(STATUS_ACCESS_DENIED)?;
    let buffer = node.buffer.as_ref().ok_or(STATUS_IO_DEVICE_ERROR)?;
    let mut reader = CheckedRead {
        input: buffer.reader(),
        current: || {
            authority
                .deliver_folder_metadata(execution, target, || ())
                .map_err(|_| STATUS_ACCESS_DENIED)
        },
    };
    node.target = store
        .change(
            Change::Save {
                path,
                expected,
                length: buffer.len(),
                plaintext: &mut reader,
                last_write_time: node.time,
            },
            publish(authority, execution, target),
        )
        .map_err(document_status)?;
    node.modified = false;
    Ok(())
}

fn publish<'a>(
    authority: &'a Coordinator,
    execution: ExecutionIdentity,
    target: FolderMetadataTarget<'a>,
) -> impl for<'store> FnOnce(
    vault_core::storage::sqlite::VersionWrite<'store>,
    vault_core::storage::sqlite::PreparedCommit,
) -> Result<vault_core::storage::sqlite::Head, DocumentError>
+ 'a {
    move |write, commit| {
        authority
            .deliver_folder_metadata(execution, target, || write.publish(commit))
            .map_err(DocumentError::Authority)?
            .map_err(DocumentError::Storage)
    }
}

struct CheckedWrite<'a, F> {
    buffer: &'a mut EditBuffer,
    current: F,
}

impl<F: Fn() -> Result<(), NTSTATUS>> Write for CheckedWrite<'_, F> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        (self.current)().map_err(|_| io::ErrorKind::PermissionDenied)?;
        self.buffer.write(bytes)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.buffer.flush()
    }
}

struct CheckedRead<R, F> {
    input: R,
    current: F,
}

impl<R: Read, F: Fn() -> Result<(), NTSTATUS>> Read for CheckedRead<R, F> {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        (self.current)().map_err(|_| io::ErrorKind::PermissionDenied)?;
        self.input.read(bytes)
    }
}

fn identity(target: &Target) -> [u8; 16] {
    match target {
        Target::File { object, .. } => object.0,
        Target::Directory(id) => id.directory,
    }
}

fn index(ids: &mut BTreeMap<[u8; 16], u32>, target: &Target) -> Result<u32, NTSTATUS> {
    let next = u32::try_from(ids.len() + 1).map_err(|_| STATUS_TOO_MANY_OPENED_FILES)?;
    Ok(*ids.entry(identity(target)).or_insert(next))
}

fn length(target: Option<&Target>) -> u64 {
    match target {
        Some(Target::File { length, .. }) => *length,
        _ => 0,
    }
}

fn last_write_time(target: Option<&Target>) -> u64 {
    match target {
        Some(Target::File {
            created_at,
            last_write_time,
            ..
        }) => last_write_time.map_or_else(|| revision_file_time(*created_at), LastWriteTime::ticks),
        _ => 0,
    }
}

fn renamed_path(path: &str, source: &str, destination: &str) -> Option<String> {
    use vault_protocol::document::edit_workspace::workspace_stream_key as key;
    let components = source.split('\\').count();
    let separator = path
        .match_indices('\\')
        .nth(components - 1)
        .map(|(index, _)| index)
        .unwrap_or(path.len());
    let (prefix, suffix) = path.split_at(separator);
    (key(prefix) == key(source)).then(|| format!("{destination}{suffix}"))
}

fn io_status(error: io::Error) -> NTSTATUS {
    match error.kind() {
        io::ErrorKind::PermissionDenied => STATUS_ACCESS_DENIED,
        io::ErrorKind::StorageFull => STATUS_DISK_FULL,
        _ => STATUS_IO_DEVICE_ERROR,
    }
}

fn document_status(error: DocumentError) -> NTSTATUS {
    match error {
        DocumentError::Authority(_) | DocumentError::StaleVersion => STATUS_ACCESS_DENIED,
        DocumentError::MissingDocument => STATUS_OBJECT_NAME_NOT_FOUND,
        DocumentError::NameOccupied => STATUS_OBJECT_NAME_COLLISION,
        DocumentError::DirectoryNotEmpty => STATUS_DIRECTORY_NOT_EMPTY,
        DocumentError::InvalidLocation => STATUS_INVALID_PARAMETER,
        DocumentError::Storage(vault_core::storage::sqlite::Error::QuotaExceeded(_)) => {
            STATUS_DISK_FULL
        }
        error if error.storage_full() => STATUS_DISK_FULL,
        _ => STATUS_IO_DEVICE_ERROR,
    }
}

#[cfg(test)]
mod tests {
    use std::{fs, process::Command};

    #[test]
    fn delete_on_close_counts_as_a_change() {
        use super::*;

        assert!(counts_as_change(CLEANUP, 1));
        assert!(!counts_as_change(CLEANUP, 0));
        assert!(!counts_as_change(READ, 1));
    }

    use vault_core::{
        policy::{Grant, PrincipalId},
        storage::{
            envelope::{CollectionIdentity, CollectionKey, RecipientIdentity, RecipientKind},
            manifest::ManifestId,
            sqlite::Store,
        },
    };
    use vault_protocol::{Operation, ResourceId, VaultId};

    use super::*;
    use crate::{
        auth::{
            ledger::{Ledger, LedgerKey},
            software_authenticator::SoftwareAuthenticator,
        },
        coordinator::{ApprovalIntent, AuthenticationEvidence},
        documents::{fresh_id, protected_folder::protect_windows_folder},
        installed_policy::ProtectedFolderProgram,
        sessions::{PresenceProfile, RevokeReason},
        windows_security::{create_service_directory, pin_application_image},
    };

    struct Scratch(PathBuf);

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    #[ignore = "requires WinFsp, a normal interactive sign-in, and signed Node.js in Program Files"]
    fn native_folder_mount_checks_callers_and_locks_on_software_key_removal() {
        let scratch = Scratch(std::env::temp_dir().join(format!(
            "mexasafe-protected-mount-{:032x}",
            u128::from_be_bytes(fresh_id().unwrap())
        )));
        fs::create_dir(&scratch.0).unwrap();
        let system = PathBuf::from(std::env::var_os("SystemRoot").unwrap()).join("System32");
        let curl = system.join("curl.exe");
        let node =
            PathBuf::from(std::env::var_os("ProgramFiles").unwrap()).join(r"nodejs\node.exe");
        let office = std::env::var_os("MEXASAFE_NATIVE_OFFICE_FIXTURE").is_some();
        let mut images = vec![curl.clone(), node.clone()];
        if office {
            let office_path = PathBuf::from(std::env::var_os("ProgramFiles").unwrap())
                .join(r"Microsoft Office\root\Office16");
            images.extend([
                office_path.join("WINWORD.EXE"),
                office_path.join("EXCEL.EXE"),
            ]);
            images
                .push(PathBuf::from(std::env::var_os("SystemRoot").unwrap()).join("explorer.exe"));
        }
        let programs = ProgramAdmission::new(
            images
                .iter()
                .map(|path| {
                    let signer_sha256 = pin_application_image(path, None)
                        .unwrap()
                        .authenticode_signer()
                        .unwrap_or_else(|error| panic!("{path:?}: {error:?}"))
                        .unwrap_or_else(|| panic!("{path:?} has no trusted signer"));
                    (
                        path.to_str().unwrap().to_ascii_lowercase(),
                        ProtectedFolderProgram {
                            path: path.clone(),
                            signer_sha256,
                        },
                    )
                })
                .collect(),
        );
        let operator =
            LaunchIdentity::interactive_fixture(Some(std::process::id()), PrincipalId([1; 16]))
                .expect("interactive operator token");
        let execution = operator.execution();
        let vault = VaultId([2; 16]);
        let anchor = ResourceId([3; 16]);
        let recipient = RecipientIdentity {
            vault,
            kind: RecipientKind::Credential,
            principal: execution.principal,
            record_id: [4; 16],
            key_id: [5; 16],
        };
        let mut fixture = SoftwareAuthenticator::new(recipient, "protected-mount.test");
        let collection = CollectionIdentity {
            vault,
            collection: [6; 16],
            key_id: [7; 16],
        };
        let key = CollectionKey::generate(collection).unwrap();
        let mut ledger = Ledger::create(
            &scratch.0.join("ledger.db"),
            LedgerKey::from_protected_storage(vault, Zeroizing::new([8; 32])),
        )
        .unwrap();
        ledger.insert(fixture.enrollment([9; 32])).unwrap();
        let authority = Arc::new(Coordinator::new(
            [10; 8],
            4,
            vec![Grant {
                principal: execution.principal,
                vault,
                resources: vec![anchor],
                operations: vec![Operation::BrowseMetadata, Operation::Restore],
            }],
        ));
        let deadline = authority.now() + if office { 900_000 } else { 60_000 };
        let approval = authority
            .begin_protected_folder_authentication(
                deadline,
                ApprovalIntent {
                    execution,
                    vault,
                    resources: vec![anchor],
                    operations: vec![Operation::BrowseMetadata],
                    credential: recipient.record_id,
                    presence_profile: PresenceProfile::ConnectionMonitored,
                    expires_at: deadline,
                },
                [11; 32],
            )
            .unwrap();
        let enrollment = ledger.current(recipient.record_id).unwrap();
        let request = enrollment.request(approval.challenge).unwrap();
        let proof = fixture
            .verify_fixture_approval(&authority, &enrollment, approval.challenge, &request)
            .unwrap();
        let proof = ledger.accept(approval.challenge, proof).unwrap();
        let presence = fixture.observe(&authority, approval.session);
        authority
            .activate(
                approval.session,
                AuthenticationEvidence {
                    challenge: proof.challenge(),
                    credential: proof.recipient().record_id,
                    execution,
                    presence_profile: presence.profile,
                    presence_valid_until: presence.valid_until,
                },
            )
            .unwrap();
        let mut store = Store::create(&scratch.0.join("vault.db"), collection).unwrap();
        let seed = b"initial synthetic contents";
        let root = ManifestId {
            directory: [13; 16],
            revision: [14; 16],
        };
        store.stage_directory(&key, root, &[]).unwrap();
        let prepared = store.prepare(&key, None, root).unwrap();
        store.publish(prepared).unwrap();
        let mut folder = SessionFolder::with_shared_key(
            approval.session,
            vault,
            vec![anchor],
            Vec::new(),
            store,
            Arc::new(key),
        );
        let mount_path = scratch.0.join("folder");
        fs::create_dir(&mount_path).unwrap();
        fs::write(mount_path.join("sample.txt"), seed).unwrap();
        fs::create_dir(mount_path.join("nested")).unwrap();
        fs::write(mount_path.join(r"nested\sample.txt"), b"nested copy").unwrap();
        protect_windows_folder(&authority, &operator, || true, &mut folder, &mount_path)
            .expect("verify the sealed copy and retire the plaintext tree");
        assert!(!mount_path.exists());
        // While locked, anything planted at the path is moved aside, unread.
        for planted in ["file", "folder"] {
            if planted == "file" {
                fs::write(&mount_path, planted).unwrap();
            } else {
                fs::create_dir(&mount_path).unwrap();
                fs::write(mount_path.join("planted.txt"), planted).unwrap();
            }
            let moved =
                protect_windows_folder(&authority, &operator, || true, &mut folder, &mount_path)
                    .expect("move what is in the way aside");
            assert!(moved);
            assert!(!mount_path.exists());
        }
        assert!(scratch.0.join("folder (found while locked)").is_file());
        assert_eq!(
            fs::read(scratch.0.join(r"folder (found while locked 2)\planted.txt")).unwrap(),
            b"folder"
        );
        let initial = {
            let (_, store) = folder.mounted_store();
            store.store.head(store.key).unwrap().unwrap()
        };
        let staging = scratch.0.join("private-stage");
        drop(create_service_directory(&staging, &service_user_sid().unwrap()).unwrap());
        let mount = ProtectedMount::start(
            Arc::clone(&authority),
            folder,
            programs,
            operator,
            &mount_path,
            staging,
        )
        .unwrap_or_else(|(operation, status)| panic!("{operation} failed with {status:#010x}"));
        {
            let guard = mount._state.lock().unwrap();
            authority
                .mark_protected_mount_ready(execution, guard.folder.metadata_target(), collection)
                .unwrap();
        }
        let file = mount_path.join("sample.txt");
        let file_url = |path: &Path| {
            format!(
                "file:///{}",
                path.to_str()
                    .unwrap()
                    .replace('\\', "/")
                    .replace(' ', "%20")
            )
        };
        let read = || {
            Command::new(&curl)
                .args(["--silent", "--show-error", "--url", &file_url(&file)])
                .output()
                .unwrap()
        };
        let powershell_read = || {
            let powershell = system.join(r"WindowsPowerShell\v1.0\powershell.exe");
            Command::new(powershell)
                .env("MEXASAFE_TEST_FILE", &file)
                .args([
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    "try { [IO.File]::ReadAllBytes($env:MEXASAFE_TEST_FILE); exit 0 } catch { $errorCode = $_.Exception.GetBaseException().HResult; if ($errorCode -eq -2147024891) { exit 5 }; if ($errorCode -eq -2147024893 -or $errorCode -eq -2147024894) { exit 2 }; exit 1 }",
                ])
                .output()
                .unwrap()
        };
        assert!(
            fs::read_dir(&mount_path)
                .unwrap()
                .any(|entry| entry.unwrap().file_name() == "sample.txt")
        );
        // Apps check free space before they save.
        assert!(crate::windows_security::caller_available_disk_bytes(&mount_path).unwrap() > 0);
        assert!(fs::metadata(mount_path.join("nested")).unwrap().is_dir());
        assert_eq!(fs::read(&file).unwrap_err().raw_os_error(), Some(5));
        let denied = powershell_read();
        assert_eq!(denied.status.code(), Some(5));
        assert!(denied.stdout.is_empty());
        let before = read();
        assert!(
            before.status.success(),
            "{}",
            String::from_utf8_lossy(&before.stderr)
        );
        assert_eq!(before.stdout, seed);
        let source = scratch.0.join("replacement.txt");
        fs::write(&source, b"changed synthetic contents").unwrap();
        let written = Command::new(&curl)
            .args(["--silent", "--show-error", "--output"])
            .arg(&file)
            .args(["--url", &file_url(&source)])
            .output()
            .unwrap();
        assert!(
            written.status.success(),
            "{}",
            String::from_utf8_lossy(&written.stderr)
        );
        assert_eq!(read().stdout, b"changed synthetic contents");
        let renamed = mount_path.join("renamed.txt");
        assert_eq!(
            fs::rename(&file, &renamed).unwrap_err().raw_os_error(),
            Some(5)
        );
        assert_eq!(fs::remove_file(&file).unwrap_err().raw_os_error(), Some(5));
        let run_node = |expression: &str, paths: &[&Path]| {
            let output = Command::new(&node)
                .env_remove("NODE_OPTIONS")
                .args(["-e", expression, "--"])
                .args(paths)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
        };
        let before_replace = {
            let mut guard = mount._state.lock().unwrap();
            let (_, store) = guard.folder.mounted_store();
            store.store.head(store.key).unwrap().unwrap()
        };
        let temporary = mount_path.join("save.tmp");
        run_node(
            "const fs = require('node:fs'); fs.writeFileSync(process.argv[1], 'replacement save'); fs.renameSync(process.argv[1], process.argv[2]);",
            &[&temporary, &file],
        );
        assert!(!temporary.exists());
        assert_eq!(read().stdout, b"replacement save");
        {
            let mut guard = mount._state.lock().unwrap();
            let (_, store) = guard.folder.mounted_store();
            let retained = store
                .store
                .head_at(store.key, before_replace.sequence)
                .unwrap();
            let entries = store
                .store
                .read_directory(store.key, retained.root)
                .unwrap();
            let target = entries
                .iter()
                .find(|entry| entry.name.as_str() == "sample.txt")
                .unwrap();
            let mut previous = Vec::new();
            store.read(&target.target, &mut previous).unwrap();
            assert_eq!(previous, b"changed synthetic contents");
        }
        run_node(
            "require('node:fs').renameSync(process.argv[1], process.argv[2]);",
            &[&file, &renamed],
        );
        assert!(!file.exists());
        assert!(renamed.exists());
        run_node(
            "require('node:fs').unlinkSync(process.argv[1]);",
            &[&renamed],
        );
        assert!(!renamed.exists());
        let changed = Command::new(&curl)
            .args(["--silent", "--show-error", "--output"])
            .arg(&file)
            .args(["--url", &file_url(&source)])
            .status()
            .unwrap();
        assert!(changed.success());
        assert_eq!(read().stdout, b"changed synthetic contents");
        {
            let mut guard = mount._state.lock().unwrap();
            let (_, store) = guard.folder.mounted_store();
            let old = store.store.read_directory(store.key, initial.root).unwrap();
            let mut bytes = Vec::new();
            let target = old
                .iter()
                .find(|entry| entry.name.as_str() == "sample.txt")
                .unwrap();
            store.read(&target.target, &mut bytes).unwrap();
            assert_eq!(bytes, seed);
        }
        // A full vault refuses while the app still listens, and before the app
        // empties the file it wants to replace.
        let leave_room = |bytes: Option<u64>| {
            let mut guard = mount._state.lock().unwrap();
            let (_, store) = guard.folder.mounted_store();
            let mut limits = vault_core::storage::sqlite::QuotaLimits::default();
            if let Some(bytes) = bytes {
                limits.object_bytes = store.store.quota_usage().unwrap().objects.used + bytes;
            }
            store.store.set_quota_limits(limits).unwrap();
            guard.room.forget();
        };
        let large = mount_path.join("large.txt");
        run_node(
            "require('node:fs').writeFileSync(process.argv[1], 'a'.repeat(100000));",
            &[&large],
        );
        leave_room(Some(5000));
        let refused = "try { require('node:fs').writeFileSync(process.argv[1], 'b'.repeat(200000)); process.exit(3); } catch (error) { if (error.code !== 'ENOSPC') throw error; }";
        run_node(refused, &[&large]);
        run_node(refused, &[&mount_path.join("too-large.txt")]);
        assert!(!mount.unsaved_changes());
        let contents = |path: &Path| {
            Command::new(&curl)
                .args(["--silent", "--show-error", "--url", &file_url(path)])
                .output()
                .unwrap()
                .stdout
        };
        assert_eq!(contents(&large), "a".repeat(100_000).as_bytes());

        // Space can still run out between the last write and the close. The
        // changes wait in memory and are saved once there is room.
        let late = mount_path.join("late.txt");
        let (written, close) = (scratch.0.join("written"), scratch.0.join("close"));
        let mut writer = Command::new(&node)
            .env_remove("NODE_OPTIONS")
            .args([
                "-e",
                "const fs = require('node:fs'); const file = fs.openSync(process.argv[1], 'w'); fs.writeSync(file, 'late save'); fs.writeFileSync(process.argv[2], ''); const wait = new Int32Array(new SharedArrayBuffer(4)); while (!fs.existsSync(process.argv[3])) Atomics.wait(wait, 0, 0, 20); fs.closeSync(file);",
                "--",
            ])
            .args([&late, &written, &close])
            .spawn()
            .unwrap();
        let wait_for = |done: &dyn Fn() -> bool| {
            let started = std::time::Instant::now();
            while !done() {
                assert!(started.elapsed().as_secs() < 20, "timed out");
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
        };
        wait_for(&|| written.exists());
        leave_room(Some(0));
        fs::write(&close, b"").unwrap();
        // The app sees success, which is why the vault must not forget.
        assert!(writer.wait().unwrap().success());
        wait_for(&|| mount.unsaved_changes());
        leave_room(None);
        wait_for(&|| !mount.unsaved_changes());
        assert_eq!(contents(&late), b"late save");
        {
            let mut guard = mount._state.lock().unwrap();
            assert!(!guard.nodes.values().any(|node| node.modified));
            let (_, store) = guard.folder.mounted_store();
            let saved = store.entry("late.txt").unwrap().unwrap();
            let mut bytes = Vec::new();
            store.read(&saved.target, &mut bytes).unwrap();
            assert_eq!(bytes, b"late save");
        }
        let (pending_restore, pending_scope) = {
            let head = {
                let mut guard = mount._state.lock().unwrap();
                let (_, store) = guard.folder.mounted_store();
                store.store.head(store.key).unwrap().unwrap()
            };
            let restore = mount
                .review_file_restore(execution, "sample.txt", head.sequence, initial.sequence)
                .unwrap();
            assert_eq!(restore.path, file);
            let scope = restore.scope;
            let (attempt, _) = authority
                .begin_protected_restore(deadline, execution, scope)
                .unwrap();
            let changed_scope = ProtectedRestoreScope {
                review: [12; 32],
                ..scope
            };
            assert!(
                authority
                    .require_protected_restore(attempt, execution, changed_scope)
                    .is_err()
            );
            let enrollment = ledger.current(recipient.record_id).unwrap();
            let request = enrollment.request(attempt.challenge).unwrap();
            let proof = fixture
                .verify_fixture_approval(&authority, &enrollment, attempt.challenge, &request)
                .unwrap();
            let durable = ledger.accept(attempt.challenge, proof).unwrap();
            let presence = fixture.observe(&authority, attempt.session);
            restore
                .apply(
                    || Ok(()),
                    |write, prepared| {
                        Ok(authority
                            .publish_protected_restore(
                                attempt,
                                execution,
                                scope,
                                &durable,
                                &presence,
                                || write.publish(prepared),
                            )
                            .unwrap())
                    },
                )
                .unwrap();
            assert!(
                authority
                    .require_protected_restore(attempt, execution, scope)
                    .is_err()
            );
            let new_head = {
                let mut guard = mount._state.lock().unwrap();
                let (_, store) = guard.folder.mounted_store();
                store.store.head(store.key).unwrap().unwrap()
            };
            let restore = mount
                .review_file_restore(execution, "sample.txt", new_head.sequence, head.sequence)
                .unwrap();
            let scope = restore.scope;
            let (pending, _) = authority
                .begin_protected_restore(deadline, execution, scope)
                .unwrap();
            (pending, scope)
        };
        assert_eq!(read().stdout, seed);
        if office {
            println!("OFFICE_FIXTURE_MOUNT={}", mount_path.display());
            let done = scratch.0.join("office-done");
            while !done.exists() && authority.now() < deadline {
                fixture.sample_connected(&authority).unwrap();
                std::thread::sleep(std::time::Duration::from_millis(1000));
            }
            assert!(done.exists(), "Office test window expired");
            let mut guard = mount._state.lock().unwrap();
            let (_, store) = guard.folder.mounted_store();
            for filename in ["Local Word.docx", "Local Excel.xlsx"] {
                let entry = store.entry(filename).unwrap().expect(filename);
                let mut contents = Vec::new();
                store.read(&entry.target, &mut contents).unwrap();
                assert!(contents.starts_with(b"PK\x03\x04"), "{filename}");
                let history = store.file_history(filename, None).unwrap();
                assert!(
                    !history.revisions.is_empty(),
                    "no prior save for {filename}"
                );
                println!("OFFICE_FIXTURE_HISTORY {filename}: {:?}", history.revisions);
            }
        }
        // A lock refuses programs at once, but keeps a file that was already
        // written, and never keeps one that was only partly written.
        let (kept, partial) = (mount_path.join("kept.txt"), large.clone());
        let script = "const fs = require('node:fs'); const [name, ready, go, more] = process.argv.slice(1); const file = fs.openSync(name, more ? 'r+' : 'w'); fs.writeSync(file, 'before the lock'); fs.writeFileSync(ready, ''); const wait = new Int32Array(new SharedArrayBuffer(4)); while (!fs.existsSync(go)) Atomics.wait(wait, 0, 0, 20); if (more) { try { fs.writeSync(file, 'after'); process.exit(3); } catch (error) { if (!['EPERM', 'EACCES', 'EBADF'].includes(error.code)) throw error; } } fs.closeSync(file);";
        let go = scratch.0.join("go");
        let mut writers: Vec<_> = [(&kept, "ready-1", ""), (&partial, "ready-2", "more")]
            .into_iter()
            .map(|(file, ready, more)| {
                let ready = scratch.0.join(ready);
                let writer = Command::new(&node)
                    .env_remove("NODE_OPTIONS")
                    .args(["-e", script, "--"])
                    .args([file, &ready, &go])
                    .arg(more)
                    .spawn()
                    .unwrap();
                wait_for(&|| ready.exists());
                writer
            })
            .collect();
        mount.begin_lock();
        assert!(!mount.saves_finished());
        assert!(contents(&large).is_empty(), "a new read is refused");
        fs::write(&go, b"").unwrap();
        for writer in &mut writers {
            assert!(writer.wait().unwrap().success());
        }
        wait_for(&|| mount.saves_finished());
        {
            let mut guard = mount._state.lock().unwrap();
            assert!(!guard.has_unsealed());
            let (_, store) = guard.folder.mounted_store();
            for (name, expected) in [
                ("kept.txt", "before the lock".to_owned()),
                ("large.txt", "a".repeat(100_000)),
            ] {
                let saved = store.entry(name).unwrap().unwrap();
                let mut bytes = Vec::new();
                store.read(&saved.target, &mut bytes).unwrap();
                assert_eq!(bytes, expected.as_bytes(), "{name}");
            }
        }
        fixture.remove_fixture_key(&authority).unwrap();
        assert!(
            authority
                .require_protected_restore(pending_restore, execution, pending_scope)
                .is_err()
        );
        assert!(
            matches!(authority.pending_cleanup().unwrap().as_slice(), [(id, RevokeReason::KeyRemoved)] if *id == approval.session)
        );
        assert!(!read().status.success());
        let denied = powershell_read();
        assert_eq!(denied.status.code(), Some(5));
        assert!(denied.stdout.is_empty());
        drop(mount);
        assert!(!mount_path.exists());
        let absent = powershell_read();
        assert_eq!(absent.status.code(), Some(2));
        assert!(absent.stdout.is_empty());
    }
}
