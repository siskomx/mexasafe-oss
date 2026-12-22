//! File-agnostic settlement and byte operations for a trusted path provider.

use std::{
    collections::BTreeMap,
    io::{self, Read, Seek, SeekFrom, Write},
    mem::MaybeUninit,
};

use vault_protocol::{
    VersionId,
    document::{
        MAX_CONTENT_BYTES, MAX_NAMED_WORKSPACE_STREAM_BYTES,
        edit_workspace::{EditWorkspace, StreamId, StreamInfo},
    },
};
use zeroize::Zeroizing;

use super::{
    AdapterStage, Coordinator, DocumentError, DocumentTarget, ExecutionIdentity, OpenError,
    SavedVersion, SessionDocument, sqlite,
};
use crate::sessions::Denied;

#[cfg(windows)]
mod collection_edits;
#[cfg(windows)]
pub mod windows;

#[cfg(all(windows, feature = "winfsp-pilot", mexasafe_native_workspace))]
pub(crate) mod admission;

#[cfg(any(
    test,
    all(windows, feature = "winfsp-pilot", mexasafe_native_workspace)
))]
pub(crate) mod protected_folder_admission;

#[cfg(windows)]
use super::ResumeCheckpoint;
#[cfg(windows)]
use crate::{ipc::windows::EncryptedAdapterStage, sessions::RevokeReason};
#[cfg(windows)]
use vault_protocol::document::{DEFAULT_LOCAL_TRANSFER_BYTES, edit_buffer::EditBuffer};

pub type WorkspaceError = OpenError<io::Error>;
const MAX_OPEN_FILES: usize = 64;

/// Every app launched on a folder (collection) mount gets TEMP and TMP here, whichever launch
/// path starts it. The folder is synthetic and unlisted; nothing under it is committed or
/// checkpointed, so app temp files never become vault entries. Single-document mounts have no
/// such folder and keep their scratch root as TEMP.
pub(crate) const COLLECTION_TEMP_DIRECTORY: &str = "~Mexasafe temp";
pub(crate) const COLLECTION_TEMP_ID: [u8; 16] = *b"mexasafe.tempdir";

/// TEMP for an app on a mount at `root`: the synthetic temp folder on collection mounts,
/// the mount root otherwise. The only place that builds this path.
pub(crate) fn app_temp_directory(root: &str, collection: bool) -> String {
    if collection {
        format!(
            "{}\\{COLLECTION_TEMP_DIRECTORY}",
            root.trim_end_matches('\\')
        )
    } else {
        root.to_owned()
    }
}

// Fold like `CollectionEdits::directory_at`, so classification matches path resolution.
fn is_collection_temp_name(name: &str) -> bool {
    name.chars()
        .flat_map(char::to_uppercase)
        .eq(COLLECTION_TEMP_DIRECTORY
            .chars()
            .flat_map(char::to_uppercase))
}

pub(crate) fn is_collection_temp_root(path: &str) -> bool {
    !path.contains('\\') && is_collection_temp_name(path)
}

/// True for the temp folder and every path below it.
pub(crate) fn is_collection_temp_path(path: &str) -> bool {
    is_collection_temp_name(path.split('\\').next().unwrap_or(path))
}

struct ReadTarget<'a> {
    length: usize,
    provider_buffer: Option<ProviderReadBuffer<'a>>,
}

pub struct ProviderReadBuffer<'a> {
    storage: &'a mut [MaybeUninit<u8>],
    initialized: &'a mut usize,
}

impl<'a> ProviderReadBuffer<'a> {
    #[allow(unsafe_code)]
    fn initialize_prefix(self, length: usize) -> &'a mut [u8] {
        let prefix = &mut self.storage[..length];
        prefix.fill(MaybeUninit::new(0));
        *self.initialized = length;
        // SAFETY: the prefix has been initialized above, with exclusive access for 'a.
        unsafe { std::slice::from_raw_parts_mut(prefix.as_mut_ptr().cast(), length) }
    }
}

pub(crate) fn edit_workspace_budget(transfer_limit: u32, extra_stream: bool) -> u64 {
    // Reserve one primary, one replacement, and an optional additional stream.
    u64::from(transfer_limit) * if extra_stream { 3 } else { 2 }
}

#[cfg(windows)]
pub(crate) fn local_edit_workspace_budget(
    transfer_limit: u32,
    contained_edit: bool,
    workspace_temp: bool,
) -> u64 {
    if contained_edit && workspace_temp {
        EditWorkspace::startup_temporary_budget(u64::from(transfer_limit))
    } else {
        edit_workspace_budget(transfer_limit, workspace_temp || contained_edit)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FileHandle {
    namespace: [u8; 16],
    number: u64,
}

#[derive(Clone, Copy)]
struct OpenFile {
    stream: StreamId,
    options: FileOpen,
    delete_marked: bool,
    sharing_released: bool,
    durability: WriteDurability,
    #[cfg(all(windows, feature = "winfsp-pilot", mexasafe_native_workspace))]
    write_attributes: bool,
    #[cfg(all(windows, feature = "winfsp-pilot", mexasafe_native_workspace))]
    posix_delete: bool,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum WriteDurability {
    Buffered,
    Backing,
    Checkpoint,
    CollectionCheckpoint,
}

#[derive(Clone, Copy, Default)]
pub struct FileRights {
    pub read: bool,
    pub write: bool,
    pub delete: bool,
}

impl FileRights {
    pub const ALL: Self = Self {
        read: true,
        write: true,
        delete: true,
    };

    fn permits(self, requested: Self) -> bool {
        (!requested.read || self.read)
            && (!requested.write || self.write)
            && (!requested.delete || self.delete)
    }

    fn is_empty(self) -> bool {
        !self.read && !self.write && !self.delete
    }
}

#[derive(Clone, Copy)]
pub struct FileOpen {
    pub access: FileRights,
    pub share: FileRights,
    pub append_only: bool,
    pub delete_on_close: bool,
}

#[derive(Clone, Copy)]
struct OpenRequest {
    options: FileOpen,
    write_through: bool,
    checkpoint_fallback: Option<WriteDurability>,
    write_attributes: bool,
}

impl From<FileOpen> for OpenRequest {
    fn from(options: FileOpen) -> Self {
        Self {
            options,
            write_through: false,
            checkpoint_fallback: None,
            write_attributes: false,
        }
    }
}

impl FileOpen {
    fn validate(self) -> io::Result<()> {
        if self.delete_on_close && !self.access.delete {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(())
    }

    fn compatible(self, existing: Self) -> bool {
        self.access.is_empty()
            || existing.access.is_empty()
            || (existing.share.permits(self.access) && self.share.permits(existing.access))
    }
}

/// Private data for one provider instance. The service worker must retain it
/// and drop it during session cleanup. Provider requests must supply the
/// OS-verified caller, never an identity taken from app-controlled data.
pub struct NamedWorkspace {
    target: DocumentTarget,
    owner: ExecutionIdentity,
    edit: Option<EditWorkspace>,
    view_scratch: bool,
    dirty: bool,
    #[cfg(windows)]
    checkpoint_id: Option<VersionId>,
    #[cfg(windows)]
    checkpoint_matches_primary: bool,
    #[cfg(windows)]
    initial_checkpoint_delivery: bool,
    #[cfg(windows)]
    recovered_streams: Vec<StreamId>,
    namespace: [u8; 16],
    next_handle: u64,
    open_files: BTreeMap<u64, OpenFile>,
    pending_cleanup: Vec<StreamId>,
    #[cfg(windows)]
    collection_edits: Option<collection_edits::CollectionEdits>,
}

#[derive(Clone, Copy)]
pub enum WriteOffset {
    At(u64),
    End,
}

pub enum Mutation<'a> {
    Write {
        handle: FileHandle,
        offset: WriteOffset,
        bytes: &'a [u8],
    },
    Resize {
        handle: FileHandle,
        length: u64,
    },
    RenameTemporary {
        handle: FileHandle,
        destination: &'a str,
        replace_existing: bool,
    },
    ReplaceRetainingTarget {
        handle: FileHandle,
        destination: &'a str,
        expected_target: StreamId,
    },
    #[cfg(all(windows, feature = "winfsp-pilot", mexasafe_native_workspace))]
    StagePrimaryBackup {
        handle: FileHandle,
        destination: &'a str,
        replace_existing: bool,
    },
    DiscardTemporary {
        handle: FileHandle,
    },
    SetTemporaryDisposition {
        handle: FileHandle,
        delete: bool,
    },
    #[cfg(all(windows, feature = "winfsp-pilot", mexasafe_native_workspace))]
    SetPosixDelete {
        handle: FileHandle,
    },
    #[cfg(all(windows, feature = "winfsp-pilot", mexasafe_native_workspace))]
    SetLastWriteTime {
        handle: FileHandle,
        time: vault_core::storage::manifest::LastWriteTime,
    },
}

enum MutationEffect {
    Complete,
    WritePosition(#[cfg_attr(not(windows), allow(dead_code))] u64),
    ReplacePrimary(PrimarySaveReplacement),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PrimarySaveReplacement {
    source: StreamId,
    retain_target: Option<StreamId>,
}

impl SessionDocument {
    #[cfg(all(windows, feature = "winfsp-pilot", mexasafe_native_workspace))]
    fn retry_held_collection_save(
        &mut self,
        authority: &Coordinator,
        caller: ExecutionIdentity,
        workspace: &mut NamedWorkspace,
        check: &dyn Fn() -> io::Result<()>,
    ) -> Result<(), WorkspaceError> {
        let Some((_, replacement)) = workspace
            .collection_edits
            .as_ref()
            .and_then(collection_edits::CollectionEdits::held_save)
        else {
            return Ok(());
        };
        if let Some(source) = replacement {
            self.publish_workspace_replacement(authority, caller, workspace, source, check)?;
        } else {
            self.publish_workspace_primary(authority, caller, workspace, check)?;
        }
        Ok(())
    }

    /// Stage a working copy without releasing protected data or marking it
    /// delivered. The provider still needs to prove the caller of each I/O.
    pub fn prepare_named_workspace(
        &self,
        authority: &Coordinator,
        caller: ExecutionIdentity,
        version: VersionId,
        capacity: u64,
        budget: u64,
    ) -> Result<NamedWorkspace, WorkspaceError> {
        self.prepare_named_workspace_checked(authority, caller, version, capacity, budget, &|| {
            Ok(())
        })
    }

    fn prepare_named_workspace_checked(
        &self,
        authority: &Coordinator,
        caller: ExecutionIdentity,
        version: VersionId,
        capacity: u64,
        budget: u64,
        check: &dyn Fn() -> io::Result<()>,
    ) -> Result<NamedWorkspace, WorkspaceError> {
        check().map_err(OpenError::Delivery)?;
        let target = self.target();
        authority
            .authorize_view(caller, target)
            .map_err(DocumentError::Authority)?;
        let maximum = self.transfer_limit.min(MAX_NAMED_WORKSPACE_STREAM_BYTES);
        // ADR 0776: the broker reserves within this upper bound. Redirection
        // uses the existing temporary-stream ceiling; ordinary launches
        // continue to pass their smaller allocation.
        #[cfg(windows)]
        let folder_wide_edit = self.folder_wide_edit;
        #[cfg(not(windows))]
        let folder_wide_edit = false;
        #[cfg(windows)]
        let generic_staging = self.generic_staging;
        #[cfg(not(windows))]
        let generic_staging = false;
        let maximum_budget = if generic_staging {
            u64::MAX
        } else if folder_wide_edit {
            EditWorkspace::collection_temporary_budget(maximum)
        } else {
            EditWorkspace::startup_temporary_budget(maximum)
        };
        if capacity > maximum || budget > maximum_budget {
            return Err(DocumentError::TooLarge.into());
        }
        let entry = self.versioned_adapter_entry(authority, caller, version)?;
        #[cfg(windows)]
        if let Some(ResumeCheckpoint::Document(checkpoint)) = self.resume_checkpoint {
            return self.prepare_checkpoint_workspace(
                authority, caller, &entry, checkpoint, capacity, budget, check,
            );
        }
        let (_, edit) =
            self.stage_adapter_entry(authority, caller, &entry, capacity, |metadata| {
                let mut edit = self.workspace_streams(target, metadata, capacity, budget)?;
                edit.stage_primary(0, capacity, io::empty())?;
                Ok(WorkspaceStage { edit, check })
            })?;
        authority
            .authorize_view(caller, target)
            .map_err(DocumentError::Authority)?;
        #[cfg(windows)]
        let edit = if self.collection_workspace_root.is_some() {
            edit.with_collection_paths().map_err(OpenError::Delivery)?
        } else {
            edit
        };
        let workspace = NamedWorkspace::from_edit(target, caller, edit)?;
        #[cfg(windows)]
        let workspace = if self.collection_workspace_root.is_some() {
            NamedWorkspace {
                collection_edits: Some(Default::default()),
                ..workspace
            }
        } else {
            workspace
        };
        #[cfg(all(windows, feature = "winfsp-pilot", mexasafe_native_workspace))]
        if let Some(ResumeCheckpoint::Collection(checkpoint)) = self.resume_checkpoint {
            return collection_edits::restore_checkpoint(
                self,
                (authority, caller),
                workspace,
                checkpoint,
                (capacity, budget),
                check,
            );
        }
        Ok(workspace)
    }

    #[cfg(all(windows, feature = "winfsp-pilot", mexasafe_native_workspace))]
    fn stage_folder_file(
        &self,
        authority: &Coordinator,
        caller: ExecutionIdentity,
        workspace: &mut NamedWorkspace,
        path: &str,
        entry: &vault_core::storage::manifest::Entry,
        capacity: u64,
    ) -> Result<(), WorkspaceError> {
        use vault_core::storage::manifest::Target;

        let root = self
            .collection_workspace_root
            .filter(|_| self.folder_wide_edit)
            .ok_or(DocumentError::InvalidLocation)?;
        let Target::File {
            object,
            version,
            length,
            created_at,
            last_write_time,
            ..
        } = entry.target
        else {
            return Err(DocumentError::InvalidLocation.into());
        };
        let capacity = if self.generic_staging {
            windows::pool::generic_file_bytes(length).map_err(OpenError::Delivery)?
        } else {
            capacity
        };
        if length > capacity {
            return Err(DocumentError::TooLarge.into());
        }
        workspace.check_owner(caller)?;
        let companions = workspace
            .collection_edits
            .as_mut()
            .ok_or(DocumentError::InvalidLocation)?;
        let edit = workspace.edit.as_mut().ok_or(DocumentError::StaleVersion)?;
        let authorize =
            || authority.authorize_edit_version(caller, self.target(), edit.binding().1);
        authorize().map_err(DocumentError::Authority)?;
        if edit.stream_id(path).is_ok() {
            return Ok(());
        }
        let parent = path
            .rsplit_once('\\')
            .map_or(Vec::new(), |(parent, _)| parent.split('\\').collect());
        let (directory, _) = self
            .storage
            .read_directory_path(&self.key, root, &parent)
            .map_err(DocumentError::Storage)?
            .ok_or(DocumentError::InvalidLocation)?;
        let stream = edit
            .create_temporary_stream(path, capacity)
            .map_err(OpenError::Delivery)?;
        let base = edit.binding().1;
        let authorize = || authority.authorize_edit_version(caller, self.target(), base);
        let buffer = edit.stream_mut(stream).map_err(OpenError::Delivery)?;
        if let Err(error) = crate::documents::read_guarded(
            &self.storage,
            &self.key,
            &entry.target,
            length,
            &authorize,
            buffer,
        ) {
            edit.discard_stream(stream).map_err(OpenError::Delivery)?;
            return Err(error.into());
        }
        companions.stage_existing(
            stream,
            crate::documents::WorkspaceCompanionVersion {
                resource: object,
                version,
                directory: directory.directory,
                created_at,
            },
            path,
        );
        companions.allow_clean_release(stream);
        if let Some(time) = last_write_time {
            companions.stage_last_write_time(stream, time, false);
        }
        Ok(())
    }

    #[cfg(windows)]
    #[expect(
        clippy::too_many_arguments,
        reason = "checkpoint preparation binds the live session and exact saved data"
    )]
    fn prepare_checkpoint_workspace(
        &self,
        authority: &Coordinator,
        caller: ExecutionIdentity,
        entry: &vault_core::storage::manifest::Entry,
        checkpoint: sqlite::EditCheckpoint,
        capacity: u64,
        budget: u64,
        check_request: &dyn Fn() -> io::Result<()>,
    ) -> Result<NamedWorkspace, WorkspaceError> {
        let target = self.target();
        let check = || {
            check_request()?;
            authority
                .authorize_edit_version(caller, target, checkpoint.base)
                .map_err(|_| io::Error::from(io::ErrorKind::PermissionDenied))
        };
        check().map_err(OpenError::Delivery)?;
        if checkpoint.length > capacity {
            return Err(DocumentError::TooLarge.into());
        }
        let metadata = super::AdapterDocument {
            name: entry.name.as_str(),
            version: checkpoint.base,
            length: checkpoint.length,
        };
        let mut edit = self
            .workspace_streams(target, metadata, capacity, budget)
            .map_err(OpenError::Delivery)?;
        edit.stage_primary(0, capacity, io::empty())
            .map_err(OpenError::Delivery)?;
        let mut stage = WorkspaceStage {
            edit,
            check: &check,
        };
        self.storage
            .read_edit_checkpoint(
                &self.key,
                self.checkpoint_scope(caller),
                checkpoint,
                &mut stage,
            )
            .map_err(|error| match error {
                sqlite::Error::Conflict => DocumentError::CheckpointUnavailable,
                other => DocumentError::Storage(other),
            })?;
        self.versioned_adapter_entry(authority, caller, checkpoint.base)
            .map_err(|error| match error {
                DocumentError::StaleVersion | DocumentError::MissingDocument => {
                    DocumentError::CheckpointUnavailable
                }
                other => other,
            })?;
        let edit = stage.finish().map_err(OpenError::Delivery)?;
        let mut workspace = NamedWorkspace::from_edit(target, caller, edit)?;
        workspace.dirty = true;
        workspace.checkpoint_id = Some(checkpoint.id);
        workspace.checkpoint_matches_primary = true;
        workspace.initial_checkpoint_delivery = true;
        Ok(workspace)
    }

    fn workspace_streams(
        &self,
        target: DocumentTarget,
        metadata: super::AdapterDocument<'_>,
        capacity: u64,
        budget: u64,
    ) -> io::Result<EditWorkspace> {
        let name = self.workspace_name.as_deref().unwrap_or(metadata.name);
        #[cfg(windows)]
        if capacity > u64::from(DEFAULT_LOCAL_TRANSFER_BYTES) || self.generic_staging {
            let directory = self
                .transfer_directory
                .clone()
                .ok_or(io::ErrorKind::PermissionDenied)?;
            let edit = EditWorkspace::with_buffers(
                target.session,
                metadata.version,
                name,
                budget,
                move |limit| {
                    EditBuffer::with_storage(limit, super::private_encrypted_stage(&directory)?)
                },
            )?;
            return if self.generic_staging {
                edit.with_dynamic_budget()
            } else {
                Ok(edit)
            };
        }
        #[cfg(not(windows))]
        let _ = capacity;
        EditWorkspace::new(target.session, metadata.version, name, budget)
    }

    #[cfg(windows)]
    fn checkpoint_named_workspace(
        &mut self,
        authority: &Coordinator,
        caller: ExecutionIdentity,
        workspace: &mut NamedWorkspace,
        check: &dyn Fn() -> io::Result<()>,
    ) -> Result<(), WorkspaceError> {
        if self.target() != workspace.target {
            return Err(DocumentError::InvalidLocation.into());
        }
        workspace.check_owner(caller)?;
        #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
        if self.folder_wide_edit && workspace.collection_edits.is_some() {
            return collection_edits::capture_checkpoint(
                self,
                (authority, caller),
                workspace,
                check,
            );
        }
        let edit = workspace.edit.as_mut().ok_or(DocumentError::StaleVersion)?;
        let (_, base) = edit.binding();
        let primary = edit.primary_mut().map_err(OpenError::Delivery)?;
        let checkpoint = crate::documents::save_edit_checkpoint(
            authority,
            &mut self.storage,
            &self.key,
            caller,
            crate::documents::EditRequest {
                target: self.endpoint.target,
                directories: &self.endpoint.directories,
                expected_version: base,
                length: primary.len(),
            },
            crate::documents::CheckpointWrite::Document(workspace.checkpoint_id),
            primary.reader(),
            check,
        )?;
        workspace.checkpoint_id = Some(checkpoint.id);
        workspace.checkpoint_matches_primary = true;
        Ok(())
    }

    /// Publish the completed primary with the same version check and encrypted
    /// storage transaction used by a stream adapter.
    pub fn save_named_workspace(
        &mut self,
        authority: &Coordinator,
        caller: ExecutionIdentity,
        workspace: &mut NamedWorkspace,
        handle: FileHandle,
    ) -> Result<Option<SavedVersion>, WorkspaceError> {
        self.flush_workspace(authority, caller, workspace, handle, false, &|| Ok(()))
    }

    fn flush_workspace(
        &mut self,
        authority: &Coordinator,
        caller: ExecutionIdentity,
        workspace: &mut NamedWorkspace,
        handle: FileHandle,
        allow_temporary: bool,
        check: &dyn Fn() -> io::Result<()>,
    ) -> Result<Option<SavedVersion>, WorkspaceError> {
        check().map_err(OpenError::Delivery)?;
        if self.target() != workspace.target {
            return Err(DocumentError::InvalidLocation.into());
        }
        workspace.check_owner(caller)?;
        let file = resolve(&workspace.open_files, workspace.namespace, handle)
            .map_err(OpenError::Delivery)?;
        let stream = file.writable();
        #[cfg(all(windows, feature = "winfsp-pilot", mexasafe_native_workspace))]
        let stream = stream.or_else(|error| {
            if file.write_attributes
                && workspace
                    .collection_edits
                    .as_ref()
                    .is_some_and(|edits| edits.pending_timestamp(file.stream))
            {
                Ok(file.stream)
            } else {
                Err(error)
            }
        });
        let stream = stream.map_err(OpenError::Delivery)?;
        let edit = workspace.edit.as_ref().ok_or(DocumentError::StaleVersion)?;
        if edit.is_displaced(stream) {
            authorize_workspace_write(
                authority,
                caller,
                self.target(),
                edit.binding().1,
                workspace.view_scratch,
            )?;
            return match workspace.sync_staged_stream(authority, stream) {
                Ok(()) => Ok(None),
                Err(OpenError::Delivery(error)) if error.kind() == io::ErrorKind::Unsupported => {
                    Ok(None)
                }
                Err(error) => Err(error),
            };
        }
        if edit.primary_stream_id() != Some(stream) {
            #[cfg(windows)]
            if !workspace.view_scratch
                && workspace
                    .collection_edits
                    .as_ref()
                    .is_some_and(|files| files.contains(stream))
            {
                return self.publish_workspace_primary(authority, caller, workspace, check);
            }
            if allow_temporary {
                edit.stream_info(stream).map_err(OpenError::Delivery)?;
                let (_, base) = edit.binding();
                authorize_workspace_write(
                    authority,
                    caller,
                    self.target(),
                    base,
                    workspace.view_scratch,
                )?;
                return Ok(None);
            }
            return Err(DocumentError::InvalidLocation.into());
        }
        self.publish_workspace_primary(authority, caller, workspace, check)
    }

    fn publish_workspace_primary(
        &mut self,
        authority: &Coordinator,
        caller: ExecutionIdentity,
        workspace: &mut NamedWorkspace,
        check: &dyn Fn() -> io::Result<()>,
    ) -> Result<Option<SavedVersion>, WorkspaceError> {
        if workspace.view_scratch {
            return Err(OpenError::Delivery(io::ErrorKind::PermissionDenied.into()));
        }
        let edit = workspace.edit.as_mut().ok_or(DocumentError::StaleVersion)?;
        let (_, base) = edit.binding();
        authority
            .authorize_edit_version(caller, self.target(), base)
            .map_err(DocumentError::Authority)?;
        #[cfg(windows)]
        let result = if let Some(companions) = &mut workspace.collection_edits {
            companions.save(
                self,
                (authority, caller),
                edit,
                (workspace.dirty, None),
                |stream| delete_pending(&workspace.open_files, &workspace.pending_cleanup, stream),
                check,
            )
        } else {
            self.save_workspace_primary_stream(authority, caller, edit, workspace.dirty, check)
        };
        #[cfg(not(windows))]
        let result =
            self.save_workspace_primary_stream(authority, caller, edit, workspace.dirty, check);
        match result {
            Ok(Some(saved)) => {
                edit.committed(saved.version, true);
                workspace.dirty = false;
                #[cfg(windows)]
                workspace.clear_checkpoint_tracking();
                Ok(Some(saved))
            }
            Ok(None) => Ok(None),
            Err(OpenError::Document(
                error @ (DocumentError::StaleVersion
                | DocumentError::Storage(sqlite::Error::DurabilityUnknown(_))),
            )) => {
                workspace.edit = None;
                workspace.open_files.clear();
                Err(error.into())
            }
            Err(error) => {
                #[cfg(windows)]
                if let OpenError::Document(DocumentError::Storage(sqlite::Error::Object(
                    vault_core::storage::object::Error::Io(source),
                ))) = &error
                {
                    workspace.fence_scratch_failure(authority, source);
                }
                Err(error)
            }
        }
    }

    fn save_workspace_primary_stream(
        &mut self,
        authority: &Coordinator,
        caller: ExecutionIdentity,
        edit: &mut EditWorkspace,
        dirty: bool,
        check: &dyn Fn() -> io::Result<()>,
    ) -> Result<Option<SavedVersion>, WorkspaceError> {
        if !dirty {
            return Ok(None);
        }
        let (_, base) = edit.binding();
        let primary = edit.primary_mut().map_err(OpenError::Delivery)?;
        self.receive_write_back_checked(
            authority,
            caller,
            base,
            primary.len(),
            primary.reader(),
            check,
        )
        .map(Some)
        .map_err(OpenError::Document)
    }

    #[cfg(windows)]
    fn publish_workspace_replacement(
        &mut self,
        authority: &Coordinator,
        caller: ExecutionIdentity,
        workspace: &mut NamedWorkspace,
        request: PrimarySaveReplacement,
        check: &dyn Fn() -> io::Result<()>,
    ) -> Result<SavedVersion, WorkspaceError> {
        if workspace.view_scratch {
            return Err(OpenError::Delivery(io::ErrorKind::PermissionDenied.into()));
        }
        let edit = workspace.edit.as_mut().ok_or(DocumentError::StaleVersion)?;
        let (_, base) = edit.binding();
        if let Some(target) = request.retain_target {
            if edit.primary_stream_id() != Some(target) {
                return Err(DocumentError::StaleVersion.into());
            }
            if delete_scheduled(&workspace.open_files, &workspace.pending_cleanup, target) {
                return Err(OpenError::Delivery(io::ErrorKind::ResourceBusy.into()));
            }
            require_delete_sharing(&workspace.open_files, target, None)
                .map_err(OpenError::Delivery)?;
        }
        let replacement = edit
            .prepare_primary_replacement(request.source)
            .and_then(|replacement| {
                if let Some(target) = request.retain_target.filter(|target| {
                    workspace
                        .open_files
                        .values()
                        .any(|file| file.stream == *target)
                }) {
                    replacement.retain_target(target)
                } else {
                    Ok(replacement)
                }
            })
            .map_err(OpenError::Delivery)?;
        let result = if let Some(companions) = &mut workspace.collection_edits {
            companions
                .save(
                    self,
                    (authority, caller),
                    replacement.workspace(),
                    (true, Some(request)),
                    |stream| {
                        delete_pending(&workspace.open_files, &workspace.pending_cleanup, stream)
                    },
                    check,
                )
                .and_then(|saved| saved.ok_or(DocumentError::StaleVersion.into()))
        } else {
            self.receive_write_back_checked(
                authority,
                caller,
                base,
                replacement.buffer().len(),
                replacement.buffer().reader(),
                check,
            )
            .map_err(OpenError::Document)
        };
        match result {
            Ok(saved) => {
                replacement.promote();
                edit.committed(saved.version, true);
                workspace.dirty = false;
                workspace.clear_checkpoint_tracking();
                Ok(saved)
            }
            Err(
                error @ OpenError::Document(
                    DocumentError::SaveBusy | DocumentError::BulkReviewRequired(_),
                ),
            ) => Err(error),
            Err(error) => {
                workspace.edit = None;
                workspace.open_files.clear();
                workspace.pending_cleanup.clear();
                let _ = authority.revoke(self.target().session, RevokeReason::IsolationFailed);
                Err(error)
            }
        }
    }
}

fn authorize_workspace_write(
    authority: &Coordinator,
    caller: ExecutionIdentity,
    target: DocumentTarget,
    version: VersionId,
    view_scratch: bool,
) -> Result<(), WorkspaceError> {
    if view_scratch {
        authority
            .deliver_document(caller, target, version, false, || Ok(()))
            .map_err(DocumentError::Authority)?
            .map_err(OpenError::Delivery)
    } else {
        authority
            .authorize_edit_version(caller, target, version)
            .map_err(DocumentError::Authority)?;
        Ok(())
    }
}

fn require_temporary_mutation(
    edit: &EditWorkspace,
    open_files: &BTreeMap<u64, OpenFile>,
    namespace: [u8; 16],
    operation: &Mutation<'_>,
) -> io::Result<()> {
    let handle = match operation {
        Mutation::Write { handle, .. }
        | Mutation::Resize { handle, .. }
        | Mutation::DiscardTemporary { handle }
        | Mutation::SetTemporaryDisposition { handle, .. } => *handle,
        Mutation::RenameTemporary {
            handle,
            destination,
            ..
        } => {
            if edit.is_primary_name(destination)? {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            *handle
        }
        Mutation::ReplaceRetainingTarget { .. } => {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        #[cfg(all(windows, feature = "winfsp-pilot", mexasafe_native_workspace))]
        Mutation::StagePrimaryBackup { .. }
        | Mutation::SetLastWriteTime { .. }
        | Mutation::SetPosixDelete { .. } => {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
    };
    if edit.primary_stream_id() == Some(resolve(open_files, namespace, handle)?.stream) {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(())
}

impl NamedWorkspace {
    fn require_collection_write(&self) -> Result<(), WorkspaceError> {
        #[cfg(windows)]
        if let Some(companions) = &self.collection_edits {
            companions.require_write()?;
        }
        Ok(())
    }
    #[cfg(windows)]
    fn clear_checkpoint_tracking(&mut self) {
        self.checkpoint_id = None;
        self.checkpoint_matches_primary = false;
    }

    #[cfg(windows)]
    fn has_uncheckpointed_changes(&self) -> bool {
        self.dirty && !self.checkpoint_matches_primary
    }

    fn has_initial_source_bytes(&self) -> bool {
        #[cfg(windows)]
        if self.initial_checkpoint_delivery {
            return true;
        }
        !self.dirty
    }

    #[cfg(all(windows, feature = "winfsp-pilot", mexasafe_native_workspace))]
    fn durable_resource_revision(
        &self,
        handle: FileHandle,
    ) -> Option<(vault_protocol::ResourceId, VersionId)> {
        let file = resolve(&self.open_files, self.namespace, handle).ok()?;
        let edit = self.edit.as_ref()?;
        if self.initial_checkpoint_delivery
            || self.recovered_streams.contains(&file.stream)
            || edit.is_displaced(file.stream)
        {
            return None;
        }
        if edit.primary_stream_id() == Some(file.stream) {
            return (!self.dirty).then_some((self.target.resource, edit.binding().1));
        }
        self.collection_edits
            .as_ref()?
            .durable_revision(file.stream)
    }

    #[cfg(windows)]
    fn confirmed_primary_length(&self, version: VersionId) -> Option<u64> {
        let edit = self
            .edit
            .as_ref()
            .filter(|edit| !self.dirty && edit.binding().1 == version)?;
        let primary = edit.primary_stream_id()?;
        Some(edit.stream_info(primary).ok()?.length)
    }

    fn from_edit(
        target: DocumentTarget,
        owner: ExecutionIdentity,
        edit: EditWorkspace,
    ) -> Result<Self, WorkspaceError> {
        let mut namespace = [0; 16];
        getrandom::fill(&mut namespace).map_err(DocumentError::Entropy)?;
        Ok(Self {
            target,
            owner,
            edit: Some(edit),
            view_scratch: false,
            dirty: false,
            #[cfg(windows)]
            checkpoint_id: None,
            #[cfg(windows)]
            checkpoint_matches_primary: false,
            #[cfg(windows)]
            initial_checkpoint_delivery: false,
            #[cfg(windows)]
            recovered_streams: Vec::new(),
            namespace,
            next_handle: 0,
            open_files: BTreeMap::new(),
            pending_cleanup: Vec::new(),
            #[cfg(windows)]
            collection_edits: None,
        })
    }

    /// Resolve a leaf once for an open. Later requests use its handle rather
    /// than the name, so replacing the leaf cannot redirect an old handle.
    pub fn open_file(
        &mut self,
        authority: &Coordinator,
        caller: ExecutionIdentity,
        name: &str,
        options: FileOpen,
    ) -> Result<FileHandle, WorkspaceError> {
        self.open_file_with_request(authority, caller, name, options.into())
    }

    fn open_file_with_request(
        &mut self,
        authority: &Coordinator,
        caller: ExecutionIdentity,
        name: &str,
        request: OpenRequest,
    ) -> Result<FileHandle, WorkspaceError> {
        let OpenRequest {
            options,
            write_through,
            checkpoint_fallback,
            write_attributes,
        } = request;
        options.validate().map_err(OpenError::Delivery)?;
        let modifies = options.access.write || options.access.delete || write_attributes;
        let target = self.target;
        let view_scratch = self.view_scratch;
        self.check_owner(caller)?;
        if modifies {
            self.require_collection_write()?;
        }
        let edit = self.edit.as_ref().ok_or(DocumentError::StaleVersion)?;
        let (_, version) = edit.binding();
        if modifies {
            authorize_workspace_write(authority, caller, target, version, view_scratch)?;
        } else {
            authority
                .authorize_view(caller, target)
                .map_err(DocumentError::Authority)?;
        }
        let stream = edit.stream_id(name).map_err(OpenError::Delivery)?;
        let primary = edit.primary_stream_id() == Some(stream);
        if primary && (options.delete_on_close || view_scratch && modifies) {
            return Err(OpenError::Delivery(io::ErrorKind::PermissionDenied.into()));
        }
        let pending = delete_pending(&self.open_files, &self.pending_cleanup, stream);
        if pending
            || self.open_files.values().any(|file| {
                file.stream == stream && !file.sharing_released && !options.compatible(file.options)
            })
        {
            #[cfg(test)]
            if std::env::var_os("MEXASAFE_OFFICE_OFFLINE_VM_FIXTURE").is_some() {
                eprintln!(
                    "Office fixture open conflict: cause={} primary={} metadata_only={}",
                    if pending { "delete-pending" } else { "sharing" },
                    primary,
                    options.access.is_empty(),
                );
            }
            return Err(OpenError::Delivery(io::ErrorKind::ResourceBusy.into()));
        }
        let number = self.next_open_handle()?;
        #[cfg(windows)]
        let collection_companion = self
            .collection_edits
            .as_ref()
            .is_some_and(|edits| edits.contains(stream));
        #[cfg(not(windows))]
        let collection_companion = false;
        let fallback = match checkpoint_fallback {
            Some(WriteDurability::CollectionCheckpoint)
                if !options.delete_on_close && (primary || collection_companion) =>
            {
                checkpoint_fallback
            }
            Some(WriteDurability::Checkpoint) if primary => checkpoint_fallback,
            _ => None,
        };
        let durability = if write_through
            && (options.access.write
                || write_attributes && fallback == Some(WriteDurability::CollectionCheckpoint))
        {
            match self.sync_staged_stream(authority, stream) {
                Ok(()) => WriteDurability::Backing,
                Err(OpenError::Delivery(error)) if error.kind() == io::ErrorKind::Unsupported => {
                    fallback.ok_or(OpenError::Delivery(error))?
                }
                Err(error) => return Err(error),
            }
        } else {
            WriteDurability::Buffered
        };
        Ok(self.register_file(number, stream, options, durability, write_attributes))
    }

    /// Reserve a handle and create the temporary in one worker operation.
    /// If the open table is full, no directory entry is created.
    pub fn create_file(
        &mut self,
        authority: &Coordinator,
        caller: ExecutionIdentity,
        name: &str,
        capacity: u64,
        options: FileOpen,
    ) -> Result<FileHandle, WorkspaceError> {
        self.create_file_with_request(authority, caller, name, capacity, options.into())
    }

    fn create_file_with_request(
        &mut self,
        authority: &Coordinator,
        caller: ExecutionIdentity,
        name: &str,
        capacity: u64,
        request: OpenRequest,
    ) -> Result<FileHandle, WorkspaceError> {
        let OpenRequest {
            options,
            write_through,
            write_attributes,
            checkpoint_fallback,
        } = request;
        options.validate().map_err(OpenError::Delivery)?;
        self.check_owner(caller)?;
        self.require_collection_write()?;
        #[cfg(windows)]
        let temp = self.collection_edits.is_some() && is_collection_temp_path(name);
        #[cfg(not(windows))]
        let temp = false;
        let write_through = write_through && !temp;
        let number = self.next_open_handle()?;
        let target = self.target;
        let edit = self.edit.as_mut().ok_or(DocumentError::StaleVersion)?;
        let (_, base) = edit.binding();
        authorize_workspace_write(authority, caller, target, base, self.view_scratch)?;
        let stream = edit
            .create_temporary_stream(name, capacity)
            .map_err(OpenError::Delivery)?;
        let durability = if write_through {
            match self.sync_staged_stream(authority, stream) {
                Ok(()) => WriteDurability::Backing,
                Err(OpenError::Delivery(error))
                    if error.kind() == io::ErrorKind::Unsupported
                        && checkpoint_fallback == Some(WriteDurability::CollectionCheckpoint)
                        && !options.delete_on_close =>
                {
                    WriteDurability::CollectionCheckpoint
                }
                Err(error) => {
                    if let Some(edit) = self.edit.as_mut() {
                        let _ = edit.discard_stream(stream);
                    }
                    return Err(error);
                }
            }
        } else {
            WriteDurability::Buffered
        };
        #[cfg(windows)]
        if !self.view_scratch
            && !options.delete_on_close
            && !temp
            && let Some(companions) = &mut self.collection_edits
        {
            companions.create(stream);
        }
        Ok(self.register_file(number, stream, options, durability, write_attributes))
    }

    fn sync_staged_stream(
        &mut self,
        #[cfg_attr(not(windows), allow(unused_variables))] authority: &Coordinator,
        stream: StreamId,
    ) -> Result<(), WorkspaceError> {
        let edit = self.edit.as_mut().ok_or(DocumentError::StaleVersion)?;
        let result = edit
            .stream_mut(stream)
            .and_then(|buffer| buffer.sync_staging());
        #[cfg(windows)]
        if let Err(error) = &result {
            self.fence_scratch_failure(authority, error);
        }
        result.map_err(OpenError::Delivery)
    }

    fn next_open_handle(&self) -> Result<u64, WorkspaceError> {
        if self.open_files.len() == MAX_OPEN_FILES {
            return Err(OpenError::Delivery(io::Error::new(
                io::ErrorKind::StorageFull,
                "workspace open handle limit reached",
            )));
        }
        self.next_handle
            .checked_add(1)
            .ok_or_else(|| OpenError::Delivery(io::ErrorKind::StorageFull.into()))
    }

    fn register_file(
        &mut self,
        number: u64,
        stream: StreamId,
        options: FileOpen,
        durability: WriteDurability,
        #[cfg_attr(
            not(all(windows, feature = "winfsp-pilot", mexasafe_native_workspace)),
            allow(unused_variables)
        )]
        write_attributes: bool,
    ) -> FileHandle {
        self.next_handle = number;
        self.open_files.insert(
            number,
            OpenFile {
                stream,
                options,
                delete_marked: false,
                sharing_released: false,
                durability,
                #[cfg(all(windows, feature = "winfsp-pilot", mexasafe_native_workspace))]
                write_attributes,
                #[cfg(all(windows, feature = "winfsp-pilot", mexasafe_native_workspace))]
                posix_delete: false,
            },
        );
        FileHandle {
            namespace: self.namespace,
            number,
        }
    }

    /// Drop the provider context. Closing consumes its handle even when the
    /// underlying stream has already been replaced.
    pub fn close_file(
        &mut self,
        caller: ExecutionIdentity,
        handle: FileHandle,
    ) -> Result<(), WorkspaceError> {
        self.check_owner(caller)?;
        self.remove_file(handle)
    }

    fn remove_file(&mut self, handle: FileHandle) -> Result<(), WorkspaceError> {
        let file = self.take_file(handle)?;
        let marked = file.deletes_on_close();
        if self
            .open_files
            .values()
            .any(|other| other.stream == file.stream)
        {
            if marked && !self.pending_cleanup.contains(&file.stream) {
                self.pending_cleanup.push(file.stream);
            }
            return Ok(());
        }
        let pending = self
            .pending_cleanup
            .iter()
            .position(|stream| *stream == file.stream);
        if let Some(index) = pending {
            self.pending_cleanup.swap_remove(index);
        }
        if self
            .edit
            .as_mut()
            .is_some_and(|edit| edit.release_displaced_stream(file.stream))
        {
            #[cfg(windows)]
            if let Some(edits) = &mut self.collection_edits {
                edits.forget_timestamp(file.stream);
            }
            return Ok(());
        }
        if (marked || pending.is_some())
            && let Some(edit) = self.edit.as_mut()
        {
            // The primary is never eligible for a deletion disposition.
            match edit.discard_stream(file.stream) {
                Ok(()) =>
                {
                    #[cfg(all(windows, feature = "winfsp-pilot", mexasafe_native_workspace))]
                    if let Some(companions) = &mut self.collection_edits {
                        companions.hide_snapshot_entry(file.stream);
                        companions.forget_timestamp(file.stream);
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(OpenError::Delivery(error)),
            }
        } else {
            #[cfg(all(windows, feature = "winfsp-pilot", mexasafe_native_workspace))]
            if let (Some(edit), Some(companions)) =
                (self.edit.as_mut(), self.collection_edits.as_mut())
            {
                companions
                    .release_clean_stream(edit, file.stream)
                    .map_err(OpenError::Delivery)?;
            }
        }
        Ok(())
    }

    #[cfg(all(windows, feature = "winfsp-pilot", mexasafe_native_workspace))]
    fn cleanup_file(&mut self, handle: FileHandle, unlink: bool) -> Result<(), WorkspaceError> {
        if handle.namespace != self.namespace {
            return Err(OpenError::Delivery(io::ErrorKind::PermissionDenied.into()));
        }
        let file = self
            .open_files
            .get_mut(&handle.number)
            .ok_or_else(|| OpenError::Delivery(io::ErrorKind::NotFound.into()))?;
        file.sharing_released = true;
        if unlink
            && file.posix_delete
            && let Some(edit) = self.edit.as_mut()
            && !edit.is_displaced(file.stream)
        {
            edit.unlink_stream(file.stream)
                .map_err(OpenError::Delivery)?;
            if let Some(edits) = &mut self.collection_edits {
                edits.hide_snapshot_entry(file.stream);
                edits.clear_pending_timestamp(file.stream);
            }
        }
        Ok(())
    }

    fn take_file(&mut self, handle: FileHandle) -> Result<OpenFile, WorkspaceError> {
        let file =
            resolve(&self.open_files, self.namespace, handle).map_err(OpenError::Delivery)?;
        self.open_files.remove(&handle.number);
        Ok(file)
    }

    /// Deliver metadata only for the exact stream referenced by the handle.
    pub fn inspect_file(
        &self,
        authority: &Coordinator,
        caller: ExecutionIdentity,
        handle: FileHandle,
        send: impl FnOnce(StreamInfo<'_>) -> io::Result<()>,
    ) -> Result<(), WorkspaceError> {
        self.inspect_file_state(authority, caller, handle, |info, _, _| send(info))
    }

    fn inspect_file_state(
        &self,
        authority: &Coordinator,
        caller: ExecutionIdentity,
        handle: FileHandle,
        send: impl FnOnce(StreamInfo<'_>, bool, Option<VersionId>) -> io::Result<()>,
    ) -> Result<(), WorkspaceError> {
        self.deliver_workspace_metadata(authority, caller, |edit| {
            let file = resolve(&self.open_files, self.namespace, handle)?;
            let info = edit.stream_info(file.stream)?;
            // An approved empty file has no content bytes to read. Report
            // delivery only for a readable, unmodified primary stream.
            let empty_version = (self.has_initial_source_bytes()
                && file.options.access.read
                && edit.primary_stream_id() == Some(file.stream)
                && info.length == 0)
                .then_some(edit.binding().1);
            send(
                info,
                delete_pending(&self.open_files, &self.pending_cleanup, file.stream),
                empty_version,
            )
        })
    }

    /// Deliver one bounded listing of the workspace root. The callback is
    /// nonblocking and consumes the metadata while view authority is held.
    pub fn list_files(
        &self,
        authority: &Coordinator,
        caller: ExecutionIdentity,
        send: impl FnOnce(&[StreamInfo<'_>]) -> io::Result<()>,
    ) -> Result<(), WorkspaceError> {
        self.list_files_page(authority, caller, 0, usize::MAX, send)
    }

    pub fn list_files_page(
        &self,
        authority: &Coordinator,
        caller: ExecutionIdentity,
        offset: usize,
        limit: usize,
        send: impl FnOnce(&[StreamInfo<'_>]) -> io::Result<()>,
    ) -> Result<(), WorkspaceError> {
        self.deliver_workspace_metadata(authority, caller, |edit| {
            let files: Vec<_> = edit.streams().skip(offset).take(limit).collect();
            send(&files)
        })
    }

    fn deliver_workspace_metadata(
        &self,
        authority: &Coordinator,
        caller: ExecutionIdentity,
        send: impl FnOnce(&EditWorkspace) -> io::Result<()>,
    ) -> Result<(), WorkspaceError> {
        self.check_owner(caller)?;
        let edit = self.edit.as_ref().ok_or(DocumentError::StaleVersion)?;
        let (_, version) = edit.binding();
        authority
            .deliver_document(caller, self.target, version, false, || send(edit))
            .map_err(DocumentError::Authority)?
            .map_err(OpenError::Delivery)
    }

    #[cfg(windows)]
    fn inspect_rename_target(
        &self,
        authority: &Coordinator,
        caller: ExecutionIdentity,
        name: &str,
        send: impl FnOnce(bool) -> io::Result<()>,
    ) -> Result<(), WorkspaceError> {
        if !self.view_scratch {
            authority
                .authorize_edit(caller, self.target)
                .map_err(DocumentError::Authority)?;
        }
        self.deliver_workspace_metadata(authority, caller, |edit| {
            if self.view_scratch && edit.is_primary_name(name)? {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            match edit.stream_id(name) {
                Ok(_) => send(true),
                Err(error) if error.kind() == io::ErrorKind::NotFound => send(false),
                Err(error) => Err(error),
            }
        })
    }

    /// Deliver at most one bounded range while live view authority is held.
    /// The provider's callback must be nonblocking and must not retain these
    /// bytes beyond the kernel I/O it is completing for the verified caller.
    pub fn read_range(
        &mut self,
        authority: &Coordinator,
        caller: ExecutionIdentity,
        handle: FileHandle,
        offset: u64,
        length: usize,
        send: impl FnOnce(&[u8]) -> io::Result<()>,
    ) -> Result<(), WorkspaceError> {
        self.read_range_with_delivery(
            authority,
            caller,
            handle,
            offset,
            ReadTarget {
                length,
                provider_buffer: None,
            },
            |bytes, _| send(bytes),
        )
    }

    fn read_range_with_delivery(
        &mut self,
        authority: &Coordinator,
        caller: ExecutionIdentity,
        handle: FileHandle,
        offset: u64,
        read: ReadTarget<'_>,
        send: impl FnOnce(&[u8], Option<VersionId>) -> io::Result<()>,
    ) -> Result<(), WorkspaceError> {
        let length = read.length;
        if read.provider_buffer.is_none() && length > MAX_CONTENT_BYTES {
            return Err(DocumentError::TooLarge.into());
        }
        let target = self.target;
        self.check_owner(caller)?;
        let file =
            resolve(&self.open_files, self.namespace, handle).map_err(OpenError::Delivery)?;
        if !file.options.access.read {
            return Err(OpenError::Delivery(io::ErrorKind::PermissionDenied.into()));
        }
        let initial_source = self.has_initial_source_bytes();
        let edit = self.edit.as_mut().ok_or(DocumentError::StaleVersion)?;
        let (_, version) = edit.binding();
        let confirmed_primary = initial_source && edit.primary_stream_id() == Some(file.stream);
        authority
            .authorize_view(caller, target)
            .map_err(DocumentError::Authority)?;
        // Scratch reads can block. Stage privately, then recheck the exact
        // delivery authority before sending under the coordinator lock.
        let mut staged = Zeroizing::new(Vec::new());
        let staging = &mut staged;
        let outcome = edit.stream_mut(file.stream).and_then(move |stream| {
            let available = stream.len().saturating_sub(offset) as usize;
            let count = length.min(available);
            let output = if let Some(buffer) = read.provider_buffer {
                // This private provider buffer is returned to the app only if the I/O succeeds.
                buffer.initialize_prefix(count)
            } else {
                staging.resize(count, 0);
                &mut staging[..]
            };
            if count != 0 {
                stream.seek(SeekFrom::Start(offset))?;
                stream.read_exact(output)?;
            }
            let empty_source = stream.is_empty() && offset == 0 && length != 0;
            Ok((
                output,
                (confirmed_primary && (count != 0 || empty_source)).then_some(version),
            ))
        });
        #[cfg(windows)]
        if let Err(error) = &outcome {
            self.fence_scratch_failure(authority, error);
        }
        let (output, delivered) = outcome.map_err(OpenError::Delivery)?;
        authority
            .deliver_document(caller, target, version, false, || send(output, delivered))
            .map_err(DocumentError::Authority)?
            .map_err(OpenError::Delivery)
    }

    /// Mutate the private working copy. An edit here confers no authority to
    /// publish. Publication rechecks presence, policy, and the current version.
    pub fn mutate(
        &mut self,
        authority: &Coordinator,
        caller: ExecutionIdentity,
        operation: Mutation<'_>,
    ) -> Result<(), WorkspaceError> {
        if let MutationEffect::ReplacePrimary(request) =
            self.mutate_operation(authority, caller, operation)?
        {
            let edit = self.edit.as_mut().ok_or(DocumentError::StaleVersion)?;
            let replacement = edit
                .prepare_primary_replacement(request.source)
                .map_err(OpenError::Delivery)?;
            if let Some(target) = request.retain_target {
                replacement
                    .retain_target(target)
                    .map_err(OpenError::Delivery)?
                    .promote();
            } else {
                replacement.promote();
            }
            self.dirty = true;
            #[cfg(windows)]
            {
                self.checkpoint_matches_primary = false;
            }
        }
        Ok(())
    }

    #[cfg(windows)]
    fn check_write_range(
        &mut self,
        authority: &Coordinator,
        caller: ExecutionIdentity,
        handle: FileHandle,
        offset: WriteOffset,
        length: u64,
    ) -> Result<(), WorkspaceError> {
        self.check_owner(caller)?;
        self.require_collection_write()?;
        let edit = self.edit.as_mut().ok_or(DocumentError::StaleVersion)?;
        authorize_workspace_write(
            authority,
            caller,
            self.target,
            edit.binding().1,
            self.view_scratch,
        )?;
        let file =
            resolve(&self.open_files, self.namespace, handle).map_err(OpenError::Delivery)?;
        let id = file.write_stream(offset).map_err(OpenError::Delivery)?;
        if self.view_scratch && edit.primary_stream_id() == Some(id) {
            return Err(OpenError::Delivery(io::ErrorKind::PermissionDenied.into()));
        }
        let stream = edit.stream_info(id).map_err(OpenError::Delivery)?;
        let start = match offset {
            WriteOffset::At(start) => start,
            WriteOffset::End => stream.length,
        };
        if start
            .checked_add(length)
            .is_none_or(|end| end > stream.capacity)
        {
            return Err(OpenError::Delivery(io::ErrorKind::FileTooLarge.into()));
        }
        edit.stream_mut(id)
            .map_err(OpenError::Delivery)?
            .reserve_length(start + length)
            .map_err(OpenError::Delivery)
    }

    fn mutate_operation(
        &mut self,
        authority: &Coordinator,
        caller: ExecutionIdentity,
        operation: Mutation<'_>,
    ) -> Result<MutationEffect, WorkspaceError> {
        self.check_owner(caller)?;
        self.require_collection_write()?;
        let Self {
            target,
            edit,
            view_scratch,
            dirty,
            #[cfg(windows)]
            checkpoint_matches_primary,
            #[cfg(windows)]
            collection_edits,
            namespace,
            open_files,
            pending_cleanup,
            ..
        } = self;
        let edit = edit.as_mut().ok_or(DocumentError::StaleVersion)?;
        let (_, base) = edit.binding();
        authorize_workspace_write(authority, caller, *target, base, *view_scratch)?;
        let primary = edit.primary_stream_id();
        let outcome = (|| {
            if *view_scratch {
                require_temporary_mutation(edit, open_files, *namespace, &operation)?;
            }
            let (primary_changed, effect) = match operation {
                Mutation::Write {
                    handle,
                    offset,
                    bytes,
                } => {
                    if bytes.len() > MAX_CONTENT_BYTES {
                        return Err(io::ErrorKind::FileTooLarge.into());
                    }
                    let file = resolve(open_files, *namespace, handle)?;
                    let id = file.write_stream(offset)?;
                    file.require_durability_scope(primary, edit.is_displaced(id))?;
                    let stream = edit.stream_mut(id)?;
                    let start = stream.seek(match offset {
                        WriteOffset::At(offset) => SeekFrom::Start(offset),
                        WriteOffset::End => SeekFrom::End(0),
                    })?;
                    stream.write_all(bytes)?;
                    if file.durability == WriteDurability::Backing && !bytes.is_empty() {
                        stream.sync_staging()?;
                    }
                    #[cfg(windows)]
                    if !bytes.is_empty()
                        && let Some(companions) = collection_edits
                    {
                        companions.change(id);
                    }
                    (
                        primary == Some(id) && !bytes.is_empty(),
                        MutationEffect::WritePosition(start + bytes.len() as u64),
                    )
                }
                Mutation::Resize { handle, length } => {
                    let file = resolve(open_files, *namespace, handle)?;
                    let id = file.positioned_write()?;
                    file.require_durability_scope(primary, edit.is_displaced(id))?;
                    let stream = edit.stream_mut(id)?;
                    let changed = stream.len() != length;
                    stream.set_len(length)?;
                    if file.durability == WriteDurability::Backing && changed {
                        stream.sync_staging()?;
                    }
                    #[cfg(windows)]
                    if changed && let Some(companions) = collection_edits {
                        companions.change(id);
                    }
                    (primary == Some(id) && changed, MutationEffect::Complete)
                }
                ref operation @ (Mutation::RenameTemporary {
                    handle,
                    destination,
                    ..
                }
                | Mutation::ReplaceRetainingTarget {
                    handle,
                    destination,
                    ..
                }) => {
                    let (replace_existing, retain_target) = match operation {
                        Mutation::RenameTemporary {
                            replace_existing, ..
                        } => (*replace_existing, None),
                        Mutation::ReplaceRetainingTarget {
                            expected_target, ..
                        } => (true, Some(*expected_target)),
                        _ => unreachable!("matched a workspace rename"),
                    };
                    let source = resolve(open_files, *namespace, handle)?.deletable()?;
                    require_delete_sharing(open_files, source, Some(handle.number))?;
                    // Temp files are never committed; crossing the boundary would
                    // silently drop or leak content.
                    #[cfg(windows)]
                    if collection_edits.is_some()
                        && is_collection_temp_path(edit.stream_info(source)?.name)
                            != is_collection_temp_path(destination)
                    {
                        return Err(io::ErrorKind::PermissionDenied.into());
                    }
                    let replaces_primary = edit.is_primary_name(destination)?
                        && (replace_existing || primary.is_none());
                    if replaces_primary && delete_scheduled(open_files, pending_cleanup, source) {
                        return Err(io::ErrorKind::PermissionDenied.into());
                    }
                    let destination_stream = edit.stream_id(destination);
                    if replace_existing {
                        match &destination_stream {
                            Ok(existing) if *existing != source => {
                                if delete_scheduled(open_files, pending_cleanup, *existing) {
                                    return Err(io::ErrorKind::ResourceBusy.into());
                                }
                                require_delete_sharing(open_files, *existing, None)?;
                            }
                            Ok(_) => {}
                            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                            Err(_) => return Err(destination_stream.unwrap_err()),
                        }
                    }
                    if replaces_primary {
                        if let Some(target) = retain_target
                            && (primary != Some(target)
                                || !open_files.values().any(|file| file.stream == target))
                        {
                            return Err(io::ErrorKind::NotFound.into());
                        }
                        return Ok(MutationEffect::ReplacePrimary(PrimarySaveReplacement {
                            source,
                            retain_target,
                        }));
                    }
                    if let Some(expected_target) = retain_target {
                        if !open_files
                            .values()
                            .any(|file| file.stream == expected_target)
                        {
                            return Err(io::ErrorKind::NotFound.into());
                        }
                        edit.replace_stream_retaining_target(source, destination, expected_target)?;
                    } else {
                        edit.rename_stream(source, destination, replace_existing)?;
                    }
                    #[cfg(windows)]
                    if let Some(companions) = collection_edits {
                        #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
                        {
                            companions.hide_snapshot_entry(source);
                            if let Ok(previous) = destination_stream
                                && previous != source
                            {
                                companions.hide_snapshot_entry(previous);
                                if retain_target.is_some() {
                                    companions.clear_pending_timestamp(previous);
                                }
                            }
                        }
                        companions.change(source);
                    }
                    (false, MutationEffect::Complete)
                }
                #[cfg(all(windows, feature = "winfsp-pilot", mexasafe_native_workspace))]
                Mutation::StagePrimaryBackup {
                    handle,
                    destination,
                    replace_existing,
                } => {
                    let source = resolve(open_files, *namespace, handle)?.deletable()?;
                    if Some(source) != primary || edit.is_primary_name(destination)? {
                        return Err(io::ErrorKind::PermissionDenied.into());
                    }
                    require_delete_sharing(open_files, source, Some(handle.number))?;
                    match edit.stream_id(destination) {
                        Ok(existing) => {
                            if delete_scheduled(open_files, pending_cleanup, existing) {
                                return Err(io::ErrorKind::ResourceBusy.into());
                            }
                            require_delete_sharing(open_files, existing, None)?;
                        }
                        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                        Err(error) => return Err(error),
                    }
                    edit.stage_primary_backup(destination, replace_existing)?;
                    (false, MutationEffect::Complete)
                }
                Mutation::DiscardTemporary { handle } => {
                    let source = resolve(open_files, *namespace, handle)?.deletable()?;
                    require_delete_sharing(open_files, source, Some(handle.number))?;
                    edit.discard_stream(source)?;
                    #[cfg(windows)]
                    if let Some(companions) = collection_edits {
                        companions.forget_timestamp(source);
                    }
                    pending_cleanup.retain(|stream| *stream != source);
                    (false, MutationEffect::Complete)
                }
                Mutation::SetTemporaryDisposition { handle, delete } => {
                    let source = resolve(open_files, *namespace, handle)?.deletable()?;
                    edit.stream_info(source)?;
                    if Some(source) == primary {
                        return Err(io::ErrorKind::PermissionDenied.into());
                    }
                    if delete {
                        require_delete_sharing(open_files, source, Some(handle.number))?;
                    }
                    let file = open_files
                        .get_mut(&handle.number)
                        .ok_or(io::ErrorKind::NotFound)?;
                    file.delete_marked = delete;
                    #[cfg(all(windows, feature = "winfsp-pilot", mexasafe_native_workspace))]
                    if !delete {
                        file.posix_delete = false;
                    }
                    (false, MutationEffect::Complete)
                }
                #[cfg(all(windows, feature = "winfsp-pilot", mexasafe_native_workspace))]
                Mutation::SetPosixDelete { handle } => {
                    let source = resolve(open_files, *namespace, handle)?.deletable()?;
                    if Some(source) == primary
                        || !collection_edits.as_ref().is_some_and(|edits| {
                            edits.contains(source)
                                || edit
                                    .stream_info(source)
                                    .is_ok_and(|info| is_collection_temp_path(info.name))
                        })
                    {
                        return Err(io::ErrorKind::PermissionDenied.into());
                    }
                    require_delete_sharing(open_files, source, Some(handle.number))?;
                    edit.prepare_stream_unlink(source)?;
                    let file = open_files
                        .get_mut(&handle.number)
                        .ok_or(io::ErrorKind::NotFound)?;
                    file.delete_marked = true;
                    file.posix_delete = true;
                    (false, MutationEffect::Complete)
                }
                #[cfg(all(windows, feature = "winfsp-pilot", mexasafe_native_workspace))]
                Mutation::SetLastWriteTime { handle, time } => {
                    let file = resolve(open_files, *namespace, handle)?;
                    if !file.write_attributes {
                        return Err(io::ErrorKind::PermissionDenied.into());
                    }
                    edit.stream_info(file.stream)?;
                    let edits = collection_edits
                        .as_mut()
                        .ok_or(io::ErrorKind::Unsupported)?;
                    let displaced = edit.is_displaced(file.stream);
                    if primary != Some(file.stream) && !edits.contains(file.stream) && !displaced {
                        return Err(io::ErrorKind::PermissionDenied.into());
                    }
                    edits.stage_last_write_time(file.stream, time, !displaced);
                    (false, MutationEffect::Complete)
                }
            };
            *dirty |= primary_changed;
            #[cfg(windows)]
            if primary_changed {
                *checkpoint_matches_primary = false;
            }
            Ok(effect)
        })();
        #[cfg(windows)]
        if let Err(error) = &outcome {
            self.fence_scratch_failure(authority, error);
        }
        outcome.map_err(OpenError::Delivery)
    }

    #[cfg(windows)]
    fn fence_scratch_failure(&mut self, authority: &Coordinator, error: &io::Error) {
        if EncryptedAdapterStage::is_workspace_scratch_error(error) {
            let reason = if error.kind() == io::ErrorKind::StorageFull {
                RevokeReason::WorkspaceStorageFull
            } else {
                RevokeReason::IsolationFailed
            };
            self.fence_workspace(authority, reason);
        }
    }

    #[cfg(windows)]
    fn fence_workspace(&mut self, authority: &Coordinator, reason: RevokeReason) {
        self.edit = None;
        self.open_files.clear();
        self.pending_cleanup.clear();
        let _ = authority.revoke(self.target.session, reason);
    }

    #[cfg(windows)]
    fn deliver_position(
        &self,
        authority: &Coordinator,
        caller: ExecutionIdentity,
        send: impl FnOnce() -> io::Result<()>,
    ) -> Result<(), WorkspaceError> {
        let (_, version) = self
            .edit
            .as_ref()
            .ok_or(DocumentError::StaleVersion)?
            .binding();
        authority
            .deliver_document(caller, self.target, version, false, send)
            .map_err(DocumentError::Authority)?
            .map_err(OpenError::Delivery)
    }

    fn check_owner(&self, caller: ExecutionIdentity) -> Result<(), DocumentError> {
        if self.owner != caller {
            return Err(DocumentError::Authority(crate::coordinator::Error::Denied(
                Denied::WrongCaller,
            )));
        }
        Ok(())
    }
}

fn resolve(
    open_files: &BTreeMap<u64, OpenFile>,
    namespace: [u8; 16],
    handle: FileHandle,
) -> io::Result<OpenFile> {
    if handle.namespace != namespace {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    open_files
        .get(&handle.number)
        .copied()
        .ok_or_else(|| io::ErrorKind::NotFound.into())
}

fn require_delete_sharing(
    open_files: &BTreeMap<u64, OpenFile>,
    stream: StreamId,
    except: Option<u64>,
) -> io::Result<()> {
    if open_files.iter().any(|(&number, file)| {
        Some(number) != except
            && file.stream == stream
            && !file.sharing_released
            && !file.options.access.is_empty()
            && !file.options.share.delete
    }) {
        Err(io::ErrorKind::ResourceBusy.into())
    } else {
        Ok(())
    }
}

fn delete_pending(
    open_files: &BTreeMap<u64, OpenFile>,
    pending: &[StreamId],
    stream: StreamId,
) -> bool {
    // An explicit disposition starts deletion immediately. Delete-on-close
    // starts it at native cleanup or when the marked handle closes.
    pending.contains(&stream)
        || open_files.values().any(|file| {
            file.stream == stream
                && (file.delete_marked || file.sharing_released && file.options.delete_on_close)
        })
}

fn delete_scheduled(
    open_files: &BTreeMap<u64, OpenFile>,
    pending: &[StreamId],
    stream: StreamId,
) -> bool {
    delete_pending(open_files, pending, stream)
        || open_files
            .values()
            .any(|file| file.stream == stream && file.options.delete_on_close)
}

impl OpenFile {
    fn require_durability_scope(
        self,
        primary: Option<StreamId>,
        displaced: bool,
    ) -> io::Result<()> {
        if (self.durability == WriteDurability::Checkpoint && Some(self.stream) != primary)
            || (self.durability == WriteDurability::CollectionCheckpoint && displaced)
        {
            return Err(io::ErrorKind::Unsupported.into());
        }
        Ok(())
    }

    fn write_stream(self, offset: WriteOffset) -> io::Result<StreamId> {
        match offset {
            WriteOffset::At(_) => self.positioned_write(),
            WriteOffset::End => self.writable(),
        }
    }

    fn deletes_on_close(self) -> bool {
        self.options.delete_on_close || self.delete_marked
    }

    fn positioned_write(self) -> io::Result<StreamId> {
        if self.options.append_only {
            Err(io::ErrorKind::PermissionDenied.into())
        } else {
            self.writable()
        }
    }

    fn writable(self) -> io::Result<StreamId> {
        if self.options.access.write {
            Ok(self.stream)
        } else {
            Err(io::ErrorKind::PermissionDenied.into())
        }
    }

    fn deletable(self) -> io::Result<StreamId> {
        if self.options.access.delete {
            Ok(self.stream)
        } else {
            Err(io::ErrorKind::PermissionDenied.into())
        }
    }
}

struct WorkspaceStage<'a> {
    edit: EditWorkspace,
    check: &'a dyn Fn() -> io::Result<()>,
}

impl Write for WorkspaceStage<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        (self.check)()?;
        self.edit.primary_mut()?.write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        (self.check)()
    }
}

impl AdapterStage for WorkspaceStage<'_> {
    type Ready = EditWorkspace;

    fn finish(self) -> io::Result<Self::Ready> {
        (self.check)()?;
        Ok(self.edit)
    }
}
