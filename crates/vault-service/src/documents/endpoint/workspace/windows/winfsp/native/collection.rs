//! Read-only native handles for existing files in the approved folder snapshot.

use std::{
    collections::{BTreeMap, BTreeSet},
    io,
};

use vault_core::storage::{
    manifest::{Entry, ManifestId, Name, Target},
    object::Snapshot,
};
use vault_protocol::{ResourceId, document::edit_workspace::StreamId};
use windows_sys::Win32::Foundation::{
    NTSTATUS, STATUS_ACCESS_DENIED, STATUS_FILE_TOO_LARGE, STATUS_INSUFFICIENT_RESOURCES,
    STATUS_INVALID_PARAMETER, STATUS_NOT_A_DIRECTORY, STATUS_NOT_SUPPORTED,
    STATUS_OBJECT_NAME_COLLISION, STATUS_OBJECT_NAME_NOT_FOUND, STATUS_OBJECT_PATH_NOT_FOUND,
    STATUS_SHARING_VIOLATION,
};
use zeroize::Zeroizing;

use super::super::super::open::DecodedOpen;
use super::{NativeOpen, RenameMode, Request, ResultData, WinFspWorkspace, status};
use crate::{
    documents::{
        DocumentError, OpenError,
        endpoint::workspace::{
            COLLECTION_TEMP_DIRECTORY, COLLECTION_TEMP_ID, FileHandle, FileOpen, MAX_OPEN_FILES,
            is_collection_temp_path, is_collection_temp_root, resolve,
        },
    },
    sessions::ExecutionIdentity,
};

const HANDLE_BIT: u64 = 1 << 63;

#[derive(Default)]
pub(in super::super) struct CollectionFiles {
    next: u64,
    files: BTreeMap<u64, CollectionFile>,
    indexes: BTreeMap<(bool, [u8; 16]), u32>,
    pending_directory_deletes: BTreeSet<[u8; 16]>,
}

impl CollectionFiles {
    pub(super) fn index(&mut self, target: &Target) -> Result<u32, NTSTATUS> {
        let identity = match target {
            Target::Directory(id) => (true, id.directory),
            Target::File { object, .. } => (false, object.0),
        };
        self.index_identity(identity)
    }

    pub(super) fn file_index(&mut self, resource: ResourceId) -> Result<u32, NTSTATUS> {
        self.index_identity((false, resource.0))
    }

    fn index_identity(&mut self, identity: (bool, [u8; 16])) -> Result<u32, NTSTATUS> {
        let next = u32::try_from(self.indexes.len())
            .ok()
            .filter(|index| *index < 0x8000_0000)
            .ok_or(STATUS_INSUFFICIENT_RESOURCES)?
            | 0x8000_0000;
        Ok(*self.indexes.entry(identity).or_insert(next))
    }

    pub(super) fn directory(&self, handle: u64) -> Result<&str, NTSTATUS> {
        let file = self
            .files
            .get(&handle)
            .ok_or(STATUS_OBJECT_NAME_NOT_FOUND)?;
        if !file.options.access.read {
            return Err(STATUS_ACCESS_DENIED);
        }
        file.directory
            .as_deref()
            .map(String::as_str)
            .ok_or(STATUS_ACCESS_DENIED)
    }
}

struct CollectionFile {
    id: u32,
    length: u64,
    revision_time: u64,
    options: FileOpen,
    sharing_released: bool,
    snapshot: Option<Snapshot>,
    directory: Option<Zeroizing<String>>,
    directory_id: Option<[u8; 16]>,
    promoted: Option<FileHandle>,
    revision: Option<(ResourceId, vault_protocol::VersionId)>,
}

impl CollectionFile {
    fn inspect(&self, handle: u64, response: &mut ResultData) {
        response.handle = handle;
        response.id = self.id;
        response.length = self.length;
        response.directory = u32::from(self.directory.is_some());
    }
}

pub(super) fn is_handle(handle: u64) -> bool {
    handle & HANDLE_BIT != 0
}

pub(super) fn promote_readers(
    workspace: &mut WinFspWorkspace,
    caller: ExecutionIdentity,
    path: &str,
    target: &Target,
) -> Result<(), NTSTATUS> {
    let id = workspace.collection_files.index(target)?;
    let native = workspace
        .workspace
        .workspace
        .as_mut()
        .ok_or(STATUS_ACCESS_DENIED)?;
    for file in workspace
        .collection_files
        .files
        .values_mut()
        .filter(|file| file.id == id && file.promoted.is_none())
    {
        let handle = native
            .open_file(&workspace.authority, caller, path, file.options)
            .map_err(|error| status(super::super::Error::Workspace(error)))?;
        file.promoted = Some(handle);
        file.snapshot = None;
        if file.sharing_released {
            native
                .cleanup_file(handle, false)
                .map_err(|error| status(super::super::Error::Workspace(error)))?;
        }
    }
    Ok(())
}

pub(super) fn promoted_context(
    workspace: &mut WinFspWorkspace,
    handle: u64,
    close: bool,
) -> Option<(FileHandle, u32)> {
    let file = workspace.collection_files.files.get(&handle)?;
    let result = (file.promoted?, file.id);
    if close {
        workspace.collection_files.files.remove(&handle);
    }
    Some(result)
}

pub(super) fn entry(
    workspace: &WinFspWorkspace,
    caller: ExecutionIdentity,
    path: &str,
) -> Result<Option<Entry>, NTSTATUS> {
    let Some(worker) = &workspace.workspace.worker else {
        return Ok(None);
    };
    let entry = worker
        .workspace_collection_named_entry(&workspace.authority, caller, path)
        .map_err(|error| {
            error.revoke_on_integrity_failure(&workspace.authority, worker.target());
            document_status(error)
        })?;
    if let Some(entry) =
        entry.filter(|entry| !snapshot_entry_hidden(workspace, path, &entry.target))
    {
        if matches!(entry.target, Target::Directory(id) if workspace.collection_files.pending_directory_deletes.contains(&id.directory))
        {
            return Err(windows_sys::Win32::Foundation::STATUS_DELETE_PENDING);
        }
        return Ok(Some(entry));
    }
    // A real vault entry with this name wins; the synthetic temp folder never shadows it.
    if worker.collection_workspace_root.is_some() && is_collection_temp_root(path) {
        return directory_entry(COLLECTION_TEMP_DIRECTORY, COLLECTION_TEMP_ID).map(Some);
    }
    let entry = edits(workspace)
        .and_then(|edits| edits.directory_at(path))
        .map(|id| directory_entry(path.rsplit('\\').next().unwrap_or(path), id))
        .transpose()?;
    if matches!(&entry, Some(Entry {target: Target::Directory(id), ..}) if workspace.collection_files.pending_directory_deletes.contains(&id.directory))
    {
        return Err(windows_sys::Win32::Foundation::STATUS_DELETE_PENDING);
    }
    Ok(entry)
}

pub(super) fn require_parent_directory(
    workspace: &WinFspWorkspace,
    caller: ExecutionIdentity,
    path: &str,
) -> Result<(), NTSTATUS> {
    let Some((parent, _)) = path.rsplit_once('\\') else {
        return Ok(());
    };
    if entry(workspace, caller, parent)?
        .is_some_and(|entry| matches!(entry.target, Target::Directory(_)))
    {
        Ok(())
    } else {
        Err(STATUS_OBJECT_PATH_NOT_FOUND)
    }
}

fn edits(
    workspace: &WinFspWorkspace,
) -> Option<&crate::documents::endpoint::workspace::collection_edits::CollectionEdits> {
    workspace
        .workspace
        .workspace
        .as_ref()?
        .collection_edits
        .as_ref()
}

fn directory_entry(name: &str, directory: [u8; 16]) -> Result<Entry, NTSTATUS> {
    Ok(Entry {
        name: Name::new(name).map_err(|_| STATUS_INVALID_PARAMETER)?,
        target: Target::Directory(ManifestId {
            directory,
            revision: [0; 16],
        }),
    })
}

fn snapshot_entry_hidden(workspace: &WinFspWorkspace, path: &str, target: &Target) -> bool {
    if let Target::Directory(id) = target {
        return edits(workspace).is_some_and(|edits| edits.directory_snapshot_hidden(id.directory));
    }
    let Target::File { object, .. } = target else {
        return false;
    };
    workspace
        .workspace
        .workspace
        .as_ref()
        .and_then(|workspace| workspace.collection_edits.as_ref())
        .is_some_and(|edits| edits.snapshot_entry_hidden(*object, path))
}

pub(super) fn entries(
    workspace: &WinFspWorkspace,
    caller: ExecutionIdentity,
    directory: &str,
) -> Result<Vec<Entry>, NTSTATUS> {
    let Some(worker) = &workspace.workspace.worker else {
        return Ok(Vec::new());
    };
    let mut entries = worker
        .workspace_collection_entries(&workspace.authority, caller, directory)
        .map_err(|error| {
            error.revoke_on_integrity_failure(&workspace.authority, worker.target());
            document_status(error)
        })?;
    if worker.folder_wide_edit
        && let Some(edit) = workspace
            .workspace
            .workspace
            .as_ref()
            .and_then(|workspace| workspace.edit.as_ref())
    {
        entries.retain(|entry| {
            let path = if directory.is_empty() {
                Zeroizing::new(entry.name.as_str().to_owned())
            } else {
                Zeroizing::new(format!("{directory}\\{}", entry.name.as_str()))
            };
            edit.stream_id(&path).is_err()
                && !snapshot_entry_hidden(workspace, &path, &entry.target)
        });
    }
    if let Some(edits) = edits(workspace) {
        for (name, id) in edits.directories_in(directory) {
            entries.push(directory_entry(name, id)?);
        }
    }
    Ok(entries)
}

pub(super) fn prepare_rename_destination(
    workspace: &mut WinFspWorkspace,
    caller: ExecutionIdentity,
    source: FileHandle,
    path: &str,
    rename: RenameMode,
) -> Result<Option<StreamId>, NTSTATUS> {
    let entry = entry(workspace, caller, path)?;
    let local = &workspace.workspace;
    if let Some(entry) = &entry
        && (!local
            .worker
            .as_ref()
            .is_some_and(|worker| worker.folder_wide_edit)
            || !matches!(entry.target, Target::File { .. }))
    {
        return Err(STATUS_ACCESS_DENIED);
    }
    let working = local.workspace.as_ref().ok_or(STATUS_ACCESS_DENIED)?;
    let edit = working.edit.as_ref().ok_or(STATUS_ACCESS_DENIED)?;
    let source = resolve(&working.open_files, working.namespace, source)
        .and_then(|file| file.deletable())
        .map_err(|_| STATUS_ACCESS_DENIED)?;
    let destination = edit.stream_id(path).ok();
    if destination == Some(source) {
        return Ok(None);
    }
    if !rename.replaces() {
        return if entry.is_some() {
            Err(STATUS_OBJECT_NAME_COLLISION)
        } else {
            Ok(None)
        };
    }
    if let Some(entry) = &entry {
        if edit.primary_stream_id() == Some(source) {
            return Err(STATUS_ACCESS_DENIED);
        }
        workspace
            .workspace
            .stage_folder_file(&workspace.authority, caller, path, entry)
            .map_err(status)?;
        promote_readers(workspace, caller, path, &entry.target)?;
    }
    let working = workspace
        .workspace
        .workspace
        .as_ref()
        .ok_or(STATUS_ACCESS_DENIED)?;
    let edit = working.edit.as_ref().ok_or(STATUS_ACCESS_DENIED)?;
    let destination = edit.stream_id(path).ok();
    let retain = if let Some(destination) = destination.filter(|destination| {
        working
            .open_files
            .values()
            .any(|file| file.stream == *destination)
    }) {
        if rename == RenameMode::RetainDestination {
            Some(destination)
        } else if Some(destination) == edit.primary_stream_id() {
            None
        } else {
            return Err(STATUS_SHARING_VIOLATION);
        }
    } else {
        None
    };
    Ok(retain)
}

pub(super) fn deliver_metadata<T>(
    workspace: &WinFspWorkspace,
    caller: ExecutionIdentity,
    deliver: impl FnOnce() -> Result<T, NTSTATUS>,
) -> Result<T, NTSTATUS> {
    let anchor = workspace.workspace.target();
    let version = workspace
        .authority
        .document_version(caller, anchor)
        .map_err(authority_status)?
        .unwrap_or(workspace.workspace.version);
    workspace
        .authority
        .deliver_document(caller, anchor, version, false, deliver)
        .map_err(authority_status)?
}

pub(super) fn open(
    workspace: &mut WinFspWorkspace,
    caller: ExecutionIdentity,
    request: NativeOpen<'_>,
    entry: Entry,
    response: &mut ResultData,
) -> Result<u64, NTSTATUS> {
    let directory = matches!(entry.target, Target::Directory(_));
    let request = request.decode_collection(directory).map_err(status)?;
    if request.is_create_only() {
        return deliver_metadata(workspace, caller, || Err(STATUS_OBJECT_NAME_COLLISION));
    }
    let created_directory = directory
        && (matches!(entry.target, Target::Directory(id) if id.directory == COLLECTION_TEMP_ID)
            || edits(workspace).is_some_and(|edits| edits.directory_at(request.name()).is_some()));
    let folder_edit_directory = directory
        && workspace
            .workspace
            .worker
            .as_ref()
            .is_some_and(|worker| worker.folder_wide_edit);
    let read_only = request.can_open_existing_entry_read_only();
    let scratch_directory = created_directory
        && (workspace.workspace.view_scratch || is_collection_temp_path(request.name()));
    if !(read_only
        || (created_directory || folder_edit_directory) && request.can_open_writable_directory()
        || (folder_edit_directory || scratch_directory) && request.can_open_deletable_directory())
    {
        return Err(STATUS_ACCESS_DENIED);
    }
    if !read_only
        && (!created_directory || request.file_options().access.delete)
        && !scratch_directory
    {
        let anchor = workspace.workspace.target();
        let version = workspace
            .authority
            .document_version(caller, anchor)
            .map_err(authority_status)?
            .unwrap_or(workspace.workspace.version);
        workspace
            .authority
            .authorize_edit_version(caller, anchor, version)
            .map_err(authority_status)?;
    }
    open_decoded(workspace, caller, request, entry.target, response)
}

pub(super) fn create_directory(
    workspace: &mut WinFspWorkspace,
    caller: ExecutionIdentity,
    request: NativeOpen<'_>,
    response: &mut ResultData,
    check: &dyn Fn() -> io::Result<()>,
) -> Result<(), NTSTATUS> {
    use windows_sys::Wdk::Storage::FileSystem::{FILE_OPEN, FILE_OPEN_IF};

    let native_disposition = request.disposition;
    let request = request.decode_collection(true).map_err(status)?;
    if matches!(native_disposition, FILE_OPEN | FILE_OPEN_IF)
        && workspace
            .workspace
            .workspace
            .as_ref()
            .and_then(|workspace| workspace.edit.as_ref())
            .is_some_and(|edit| edit.stream_id(request.name()).is_ok())
    {
        return deliver_metadata(workspace, caller, || Err(STATUS_NOT_A_DIRECTORY));
    }
    if native_disposition == FILE_OPEN {
        require_parent_directory(workspace, caller, request.name())?;
        return Err(STATUS_OBJECT_NAME_NOT_FOUND);
    }
    if !request.can_create_directory() {
        return Err(STATUS_NOT_SUPPORTED);
    }
    let id = workspace
        .workspace
        .stage_directory(&workspace.authority, caller, request.name(), check)
        .map_err(status)?;
    let target = Target::Directory(ManifestId {
        directory: id,
        revision: [0; 16],
    });
    let result = open_decoded(workspace, caller, request, target, response);
    if let Err(error) = result {
        workspace.collection_files.indexes.remove(&(true, id));
        if let Some(edits) = workspace
            .workspace
            .workspace
            .as_mut()
            .and_then(|workspace| workspace.collection_edits.as_mut())
        {
            edits.cancel_directory(id);
        }
        return Err(error);
    }
    response.transferred = 1;
    Ok(())
}

fn open_decoded(
    workspace: &mut WinFspWorkspace,
    caller: ExecutionIdentity,
    request: DecodedOpen<'_>,
    target: Target,
    response: &mut ResultData,
) -> Result<u64, NTSTATUS> {
    let directory = matches!(target, Target::Directory(_));
    let options = request.file_options();
    let id = workspace.collection_files.index(&target)?;
    let files = &workspace.collection_files.files;
    if files.len() >= MAX_OPEN_FILES {
        return Err(STATUS_INSUFFICIENT_RESOURCES);
    }
    if files
        .values()
        .any(|file| file.id == id && !file.sharing_released && !options.compatible(file.options))
    {
        return Err(STATUS_SHARING_VIOLATION);
    }
    let length = match target {
        Target::File { length, .. } => length,
        Target::Directory(_) => 0,
    };
    if length > workspace.workspace.capacity {
        return Err(STATUS_FILE_TOO_LARGE);
    }
    let worker = workspace
        .workspace
        .worker
        .as_ref()
        .ok_or(STATUS_ACCESS_DENIED)?;
    let anchor = worker.target();
    let snapshot = if options.access.read && !directory {
        Some(
            worker
                .capture_snapshot(&target, workspace.workspace.capacity as usize, || {
                    workspace
                        .authority
                        .authorize_view(caller, anchor)
                        .map_err(|_| io::ErrorKind::PermissionDenied.into())
                })
                .map_err(|error| {
                    let error = DocumentError::Storage(error);
                    error.revoke_on_integrity_failure(&workspace.authority, anchor);
                    document_status(error)
                })?,
        )
    } else {
        None
    };

    let files = &mut workspace.collection_files;
    let next = files
        .next
        .checked_add(1)
        .filter(|next| *next < HANDLE_BIT - 1)
        .ok_or(STATUS_INSUFFICIENT_RESOURCES)?;
    let handle = next | HANDLE_BIT;
    let file = CollectionFile {
        id,
        length,
        revision_time: match target {
            Target::File {
                created_at,
                last_write_time,
                ..
            } => super::file_time(created_at, last_write_time),
            Target::Directory(_) => 0,
        },
        options,
        sharing_released: false,
        snapshot,
        directory: directory.then(|| Zeroizing::new(request.name().to_owned())),
        directory_id: match target {
            Target::Directory(id) => Some(id.directory),
            _ => None,
        },
        promoted: None,
        revision: match target {
            Target::File {
                object, version, ..
            } => Some((object, version)),
            Target::Directory(_) => None,
        },
    };
    let version = workspace
        .authority
        .document_version(caller, anchor)
        .map_err(authority_status)?
        .unwrap_or(workspace.workspace.version);
    workspace
        .authority
        .deliver_document(caller, anchor, version, false, || {
            file.inspect(handle, response);
            let revision_time = file.revision_time;
            files.files.insert(handle, file);
            files.next = next;
            Ok::<u64, NTSTATUS>(revision_time)
        })
        .map_err(authority_status)?
}

pub(super) fn operate(
    workspace: &mut WinFspWorkspace,
    caller: ExecutionIdentity,
    request: &Request,
    response: &mut ResultData,
) -> Result<(), NTSTATUS> {
    if request.operation == 7 {
        return set_directory_delete(workspace, caller, request);
    }
    let file = workspace
        .collection_files
        .files
        .get_mut(&request.handle)
        .ok_or(STATUS_OBJECT_NAME_NOT_FOUND)?;
    let anchor = workspace.workspace.target();
    let version = workspace
        .authority
        .document_version(caller, anchor)
        .map_err(authority_status)?
        .unwrap_or(workspace.workspace.version);
    match request.operation {
        15 => Err(STATUS_NOT_SUPPORTED),
        2 | 8 | 12 => workspace
            .authority
            .deliver_document(caller, anchor, version, false, || {
                file.inspect(request.handle, response);
                request.write_revision_time(file.revision_time);
                Ok(())
            })
            .map_err(authority_status)?,
        3 => {
            let snapshot = file.snapshot.as_mut().ok_or(STATUS_ACCESS_DENIED)?;
            if request.length == 0 {
                return Ok(());
            }
            if request.buffer.is_null() {
                return Err(STATUS_INVALID_PARAMETER);
            }
            if request.offset >= file.length {
                return Ok(());
            }
            let amount = u64::from(request.length).min(file.length - request.offset) as usize;
            // SAFETY: the provider owns this private buffer and supplied at least amount bytes.
            let bytes = unsafe {
                request.buffer.write_bytes(0, amount);
                std::slice::from_raw_parts_mut(request.buffer, amount)
            };
            let outcome = snapshot
                .read_range(request.offset, bytes)
                .map_err(|error| {
                    let error =
                        DocumentError::Storage(vault_core::storage::sqlite::Error::Object(error));
                    error.revoke_on_integrity_failure(&workspace.authority, anchor);
                    document_status(error)
                })
                .and_then(|_| {
                    workspace
                        .authority
                        .deliver_document(caller, anchor, version, false, || {
                            response.transferred = amount as u32;
                            Ok(())
                        })
                        .map_err(authority_status)?
                });
            if outcome.is_err() {
                bytes.fill(0);
            } else if let Some((resource, version)) = file.revision
                && let Some(worker) = &workspace.workspace.worker
            {
                worker.observe_resource_read(resource, version);
            }
            outcome
        }
        _ => Err(STATUS_ACCESS_DENIED),
    }
}

fn require_empty_directory(
    workspace: &WinFspWorkspace,
    caller: ExecutionIdentity,
    path: &str,
) -> Result<(), NTSTATUS> {
    if !entries(workspace, caller, path)?.is_empty() {
        return Err(windows_sys::Win32::Foundation::STATUS_DIRECTORY_NOT_EMPTY);
    }
    let mut occupied = false;
    if let Some(working) = &workspace.workspace.workspace {
        working
            .list_files_page(&workspace.authority, caller, 0, usize::MAX, |files| {
                occupied = files.iter().any(|file| {
                    file.name.rsplit_once('\\').is_some_and(|(parent, _)| {
                        parent
                            .chars()
                            .flat_map(char::to_uppercase)
                            .eq(path.chars().flat_map(char::to_uppercase))
                    })
                });
                Ok(())
            })
            .map_err(|error| status(super::super::Error::Workspace(error)))?;
    }
    if occupied {
        return Err(windows_sys::Win32::Foundation::STATUS_DIRECTORY_NOT_EMPTY);
    }
    Ok(())
}

fn set_directory_delete(
    workspace: &mut WinFspWorkspace,
    caller: ExecutionIdentity,
    request: &Request,
) -> Result<(), NTSTATUS> {
    if !matches!(request.options, 0 | 1 | 3) {
        return Err(STATUS_NOT_SUPPORTED);
    }
    let file = workspace
        .collection_files
        .files
        .get(&request.handle)
        .ok_or(STATUS_OBJECT_NAME_NOT_FOUND)?;
    let id = file.directory_id.ok_or(STATUS_ACCESS_DENIED)?;
    let path = file.directory.as_ref().ok_or(STATUS_ACCESS_DENIED)?;
    if !file.options.access.delete || file.sharing_released || id == COLLECTION_TEMP_ID {
        return Err(STATUS_ACCESS_DENIED);
    }
    if edits(workspace).is_some_and(|edits| edits.directory_snapshot_hidden(id)) {
        return Err(windows_sys::Win32::Foundation::STATUS_FILE_DELETED);
    }
    let target = workspace.workspace.target();
    if (workspace.workspace.view_scratch || is_collection_temp_path(path))
        && edits(workspace).is_some_and(|edits| edits.directory_at(path) == Some(id))
    {
        workspace
            .authority
            .authorize_view(caller, target)
            .map_err(authority_status)?;
    } else {
        if workspace
            .workspace
            .worker
            .as_ref()
            .is_none_or(|worker| !worker.folder_wide_edit)
        {
            return Err(STATUS_ACCESS_DENIED);
        }
        let version = workspace
            .authority
            .document_version(caller, target)
            .map_err(authority_status)?
            .unwrap_or(workspace.workspace.version);
        workspace
            .authority
            .authorize_edit_version(caller, target, version)
            .map_err(authority_status)?;
    }
    if request.options != 0 {
        require_empty_directory(workspace, caller, path)?;
        if workspace
            .collection_files
            .files
            .iter()
            .any(|(handle, other)| {
                *handle != request.handle
                    && other.id == file.id
                    && !other.sharing_released
                    && !other.options.share.delete
            })
        {
            return Err(STATUS_SHARING_VIOLATION);
        }
        workspace
            .collection_files
            .pending_directory_deletes
            .insert(id);
    } else {
        workspace
            .collection_files
            .pending_directory_deletes
            .remove(&id);
    }
    Ok(())
}

pub(super) fn directory_is_deleted(workspace: &WinFspWorkspace, handle: u64) -> bool {
    workspace
        .collection_files
        .files
        .get(&handle)
        .and_then(|file| file.directory_id)
        .is_some_and(|id| edits(workspace).is_some_and(|edits| edits.directory_snapshot_hidden(id)))
}

pub(super) fn release(
    workspace: &mut WinFspWorkspace,
    handle: u64,
    close: bool,
    unlink: bool,
) -> Result<(), NTSTATUS> {
    let deletion = workspace
        .collection_files
        .files
        .get(&handle)
        .filter(|file| unlink && !close && !file.sharing_released)
        .and_then(|file| {
            file.directory_id
                .zip(file.directory.as_ref())
                .map(|(id, path)| {
                    (
                        id,
                        Zeroizing::new(path.to_string()),
                        file.options.delete_on_close,
                    )
                })
        });
    let outcome = if let Some((id, path, delete_on_close)) = deletion {
        let result = (|| {
            // The synthetic temp folder outlives every handle; its removal is a no-op.
            if id == COLLECTION_TEMP_ID
                || edits(workspace).is_some_and(|edits| edits.directory_snapshot_hidden(id))
            {
                return Ok(());
            }
            if !delete_on_close
                && !workspace
                    .collection_files
                    .pending_directory_deletes
                    .contains(&id)
            {
                return Err(STATUS_ACCESS_DENIED);
            }
            let caller = workspace
                .workspace
                .peer
                .live_execution()
                .map_err(super::super::Error::Origin)
                .map_err(status)?;
            match require_empty_directory(workspace, caller, &path) {
                // NTFS permits a delete-on-close directory open while it is
                // nonempty, then retains its contents at cleanup.
                Err(windows_sys::Win32::Foundation::STATUS_DIRECTORY_NOT_EMPTY)
                    if delete_on_close =>
                {
                    return Ok(());
                }
                result => result?,
            }
            workspace
                .workspace
                .remove_empty_directory(&workspace.authority, caller, &path, id)
                .map_err(status)
        })();
        workspace
            .collection_files
            .pending_directory_deletes
            .remove(&id);
        if result.is_err() {
            let _ = workspace.authority.revoke(
                workspace.workspace.target().session,
                crate::sessions::RevokeReason::DocumentSaveUnconfirmed,
            );
        }
        result
    } else {
        Ok(())
    };
    let files = &mut workspace.collection_files.files;
    if close {
        files.remove(&handle);
    } else if let Some(file) = files.get_mut(&handle) {
        file.sharing_released = true;
    }
    outcome
}

fn authority_status(error: crate::coordinator::Error) -> NTSTATUS {
    document_status(DocumentError::Authority(error))
}

fn document_status(error: DocumentError) -> NTSTATUS {
    status(super::super::Error::Workspace(OpenError::Document(error)))
}
