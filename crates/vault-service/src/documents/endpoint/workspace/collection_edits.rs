//! Durable changes to files created inside a collection workspace.

use std::{collections::BTreeMap, io};
use vault_core::storage::{manifest::LastWriteTime, sqlite::EditCheckpoint};

#[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
use vault_protocol::ResourceId;
use vault_protocol::document::{
    edit_buffer::EditBuffer,
    edit_workspace::{EditWorkspace, StreamId, StreamInfo},
};
use zeroize::Zeroizing;

use super::{
    Coordinator, DocumentError, ExecutionIdentity, OpenError, PrimarySaveReplacement, SavedVersion,
    SessionDocument, WorkspaceError, is_collection_temp_path,
};
use crate::documents::{
    EditRequest, SaveInputs, SaveScope, WorkspaceCompanion, WorkspaceCompanionVersion,
    WorkspaceDirectory, commit_gate::CommitGate, save_existing_for,
};

#[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
mod capture;
#[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
mod recovery;
#[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
pub(super) use capture::capture_checkpoint;
#[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
pub(super) use recovery::restore_checkpoint;

#[derive(Default)]
pub(super) struct CollectionEdits {
    created: BTreeMap<StreamId, CreatedFile>,
    directories: Vec<CreatedDirectory>,
    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    removed_directory_ids: Vec<[u8; 16]>,
    timestamps: BTreeMap<StreamId, (LastWriteTime, bool)>,
    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    hidden_snapshot_entries: BTreeMap<ResourceId, Vec<Zeroizing<String>>>,
    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    staged_file_resources: BTreeMap<StreamId, ResourceId>,
    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    revision_times: BTreeMap<StreamId, std::num::NonZeroU64>,
    gate: CommitGate,
    held_replacement: Option<PrimarySaveReplacement>,
    checkpoint: Option<EditCheckpoint>,
}

struct CreatedDirectory {
    path: Zeroizing<String>,
    parent: [u8; 16],
    directory: [u8; 16],
    pending: bool,
}

struct CreatedFile {
    version: Option<WorkspaceCompanionVersion>,
    published_path: Zeroizing<String>,
    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    snapshot_path: Option<Zeroizing<String>>,
    dirty: bool,
    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    discardable: bool,
}

struct PendingCompanion<'a> {
    info: StreamInfo<'a>,
    version: Option<WorkspaceCompanionVersion>,
    published_path: Zeroizing<String>,
    directory: [u8; 16],
    content: Option<&'a EditBuffer>,
    last_write_time: Option<LastWriteTime>,
}

struct RemovedCompanion {
    id: StreamId,
    version: Option<WorkspaceCompanionVersion>,
    published_path: Zeroizing<String>,
}

struct PendingCompanions<'a> {
    writes: Vec<PendingCompanion<'a>>,
    removed: Vec<RemovedCompanion>,
}

impl CollectionEdits {
    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    pub(super) fn directory_snapshot_hidden(&self, id: [u8; 16]) -> bool {
        self.removed_directory_ids.binary_search(&id).is_ok()
    }

    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    fn reserve_directory_tombstone(
        &mut self,
        id: [u8; 16],
    ) -> Result<Option<usize>, WorkspaceError> {
        match self.removed_directory_ids.binary_search(&id) {
            Ok(_) => Ok(None),
            Err(index) => {
                self.removed_directory_ids
                    .try_reserve(1)
                    .map_err(|_| OpenError::Delivery(io::ErrorKind::OutOfMemory.into()))?;
                Ok(Some(index))
            }
        }
    }

    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    pub(super) fn remove_scratch_directory(
        &mut self,
        path: &str,
        id: [u8; 16],
    ) -> Result<(), WorkspaceError> {
        if self.directory_at(path) != Some(id)
            || !self
                .directories
                .iter()
                .any(|directory| directory.directory == id && directory.pending)
        {
            return Err(DocumentError::InvalidLocation.into());
        }
        let index = self.reserve_directory_tombstone(id)?;
        self.cancel_directory(id);
        if let Some(index) = index {
            self.removed_directory_ids.insert(index, id);
        }
        Ok(())
    }

    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    pub(super) fn remove_empty_directory(
        &mut self,
        worker: &mut SessionDocument,
        (authority, caller): (&Coordinator, ExecutionIdentity),
        base: vault_protocol::VersionId,
        path: &str,
        id: [u8; 16],
        check: &dyn Fn() -> io::Result<()>,
    ) -> Result<SavedVersion, WorkspaceError> {
        self.require_write()?;
        if !worker.folder_wide_edit {
            return Err(DocumentError::InvalidLocation.into());
        }
        let index = self.reserve_directory_tombstone(id)?;
        let current = crate::documents::locate_file(
            &worker.storage,
            &worker.key,
            worker.target(),
            &worker.endpoint.directories,
        )?;
        if worker
            .collection_workspace_root
            .is_none_or(|root| root.directory != current.leaf.directory)
        {
            return Err(DocumentError::InvalidLocation.into());
        }
        let components: Vec<_> = if parent_path(path).is_empty() {
            Vec::new()
        } else {
            parent_path(path).split('\\').collect()
        };
        let (parent, _) = worker
            .storage
            .read_directory_path(&worker.key, current.leaf, &components)
            .map_err(DocumentError::Storage)?
            .ok_or(DocumentError::InvalidLocation)?;
        let target = worker.target();
        let result = save_existing_for(
            authority,
            &mut worker.storage,
            &worker.key,
            caller,
            EditRequest {
                target,
                directories: &worker.endpoint.directories,
                expected_version: base,
                length: 0,
            },
            SaveInputs {
                primary: None,
                primary_last_write_time: None,
                additions: &mut [],
                directories: &[WorkspaceDirectory {
                    path,
                    parent: parent.directory,
                    directory: id,
                    remove: true,
                }],
                gate: Some(&mut self.gate),
                workspace_checkpoint: None,
            },
            check,
            SaveScope::Local,
        );
        super::super::update_save_status(authority, caller, target, &result);
        let saved = result?;
        self.cancel_directory(id);
        if let Some(index) = index {
            self.removed_directory_ids.insert(index, id);
        }
        Ok(saved)
    }

    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    pub(super) fn has_pending_metadata(&self) -> bool {
        self.directories
            .iter()
            .any(|directory| directory.pending && !is_collection_temp_path(&directory.path))
            || self.timestamps.values().any(|(_, pending)| *pending)
    }

    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    pub(super) fn has_pending_removal(&self, edit: &EditWorkspace) -> bool {
        self.created.iter().any(|(&id, file)| {
            file.version.is_some() && (edit.is_displaced(id) || edit.stream_info(id).is_err())
        })
    }

    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    pub(super) fn stage_last_write_time(
        &mut self,
        id: StreamId,
        time: LastWriteTime,
        pending: bool,
    ) {
        if pending && let Some(file) = self.created.get_mut(&id) {
            file.discardable = false;
        }
        if self
            .timestamps
            .get(&id)
            .is_none_or(|(previous, _)| *previous != time)
        {
            self.timestamps.insert(id, (time, pending));
        }
    }

    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    pub(super) fn working_times(&self) -> impl Iterator<Item = (StreamId, u64)> + '_ {
        self.timestamps
            .iter()
            .map(|(&id, (time, _))| (id, time.ticks()))
            .chain(
                self.revision_times
                    .iter()
                    .filter(|(id, _)| !self.timestamps.contains_key(*id))
                    .map(|(&id, &time)| (id, revision_file_time(Some(time)))),
            )
    }

    pub(super) fn pending_timestamp(&self, id: StreamId) -> bool {
        self.timestamps
            .get(&id)
            .is_some_and(|(_, pending)| *pending)
    }

    pub(super) fn forget_timestamp(&mut self, id: StreamId) {
        self.timestamps.remove(&id);
        #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
        self.revision_times.remove(&id);
    }

    pub(super) fn clear_pending_timestamp(&mut self, id: StreamId) {
        if let Some((_, pending)) = self.timestamps.get_mut(&id) {
            *pending = false;
        }
    }

    pub(super) fn directory_at(&self, path: &str) -> Option<[u8; 16]> {
        let path = Zeroizing::new(path.to_uppercase());
        self.directories.iter().find_map(|directory| {
            directory
                .path
                .chars()
                .flat_map(char::to_uppercase)
                .eq(path.chars())
                .then_some(directory.directory)
        })
    }

    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    pub(super) fn directories_in<'a>(
        &'a self,
        parent: &'a str,
    ) -> impl Iterator<Item = (&'a str, [u8; 16])> {
        let parent = Zeroizing::new(parent.to_uppercase());
        self.directories.iter().filter_map(move |directory| {
            let (path, name) = directory
                .path
                .rsplit_once('\\')
                .unwrap_or(("", &directory.path));
            path.chars()
                .flat_map(char::to_uppercase)
                .eq(parent.chars())
                .then_some((name, directory.directory))
        })
    }

    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    pub(super) fn stage_directory(
        &mut self,
        path: &str,
        parent: [u8; 16],
    ) -> Result<[u8; 16], WorkspaceError> {
        // The session retains new directory identities because its read snapshot is pinned.
        const MAX_CREATED_DIRECTORIES: usize = 256;
        if self.directories.len() >= MAX_CREATED_DIRECTORIES {
            return Err(OpenError::Delivery(io::ErrorKind::StorageFull.into()));
        }
        if self.directory_at(path).is_some() {
            return Err(DocumentError::NameOccupied.into());
        }
        let directory = crate::documents::fresh_id().map_err(DocumentError::Entropy)?;
        self.directories.push(CreatedDirectory {
            path: Zeroizing::new(path.to_owned()),
            parent,
            directory,
            pending: true,
        });
        Ok(directory)
    }

    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    pub(super) fn cancel_directory(&mut self, id: [u8; 16]) {
        self.directories
            .retain(|directory| directory.directory != id);
    }

    pub(super) fn require_write(&self) -> Result<(), DocumentError> {
        self.gate.require_write()
    }

    pub(super) fn held_save(
        &self,
    ) -> Option<(
        crate::documents::HeldCollectionChange,
        Option<PrimarySaveReplacement>,
    )> {
        self.gate
            .pending()
            .map(|held| (held, self.held_replacement))
    }
    pub(super) fn create(&mut self, id: StreamId) {
        self.created.insert(
            id,
            CreatedFile {
                version: None,
                published_path: Zeroizing::new(String::new()),
                #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
                snapshot_path: None,
                dirty: true,
                #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
                discardable: false,
            },
        );
    }

    pub(super) fn contains(&self, id: StreamId) -> bool {
        self.created.contains_key(&id)
    }

    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    pub(super) fn durable_revision(
        &self,
        id: StreamId,
    ) -> Option<(ResourceId, vault_protocol::VersionId)> {
        let file = self.created.get(&id).filter(|file| !file.dirty)?;
        let version = file.version?;
        Some((version.resource, version.version))
    }

    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    pub(super) fn stage_existing(
        &mut self,
        id: StreamId,
        version: WorkspaceCompanionVersion,
        path: &str,
    ) {
        self.staged_file_resources.insert(id, version.resource);
        if let Some(time) = version.created_at {
            self.revision_times.insert(id, time);
        }
        self.created.insert(
            id,
            CreatedFile {
                version: Some(version),
                published_path: Zeroizing::new(path.to_owned()),
                snapshot_path: Some(Zeroizing::new(path.to_uppercase())),
                dirty: false,
                discardable: false,
            },
        );
    }

    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    pub(super) fn staged_file_resources(&self) -> &BTreeMap<StreamId, ResourceId> {
        &self.staged_file_resources
    }

    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    pub(super) fn hide_snapshot_entry(&mut self, id: StreamId) {
        if let Some(file) = self.created.get_mut(&id)
            && let Some(version) = file.version
            && let Some(path) = file.snapshot_path.take()
        {
            self.hidden_snapshot_entries
                .entry(version.resource)
                .or_default()
                .push(path);
        }
    }

    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    pub(super) fn snapshot_entry_hidden(&self, resource: ResourceId, path: &str) -> bool {
        self.hidden_snapshot_entries
            .get(&resource)
            .is_some_and(|paths| {
                paths.iter().any(|deleted| {
                    path.chars()
                        .flat_map(char::to_uppercase)
                        .eq(deleted.chars())
                })
            })
    }

    pub(super) fn change(&mut self, id: StreamId) {
        if let Some(file) = self.created.get_mut(&id) {
            file.dirty = true;
            #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
            {
                file.discardable = false;
            }
        }
    }

    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    pub(super) fn allow_clean_release(&mut self, id: StreamId) {
        if let Some(file) = self.created.get_mut(&id) {
            file.discardable = true;
        }
    }

    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    pub(super) fn release_clean_stream(
        &mut self,
        edit: &mut EditWorkspace,
        id: StreamId,
    ) -> io::Result<()> {
        let Some(file) = self.created.get(&id) else {
            return Ok(());
        };
        if !file.discardable
            || file.dirty
            || self.pending_timestamp(id)
            || edit.stream_info(id)?.name != file.published_path.as_str()
        {
            return Ok(());
        }
        edit.discard_stream(id)?;
        self.created.remove(&id);
        self.staged_file_resources.remove(&id);
        self.revision_times.remove(&id);
        self.forget_timestamp(id);
        Ok(())
    }

    fn pending_companions<'a>(
        &self,
        worker: &SessionDocument,
        approved_root: vault_core::storage::manifest::ManifestId,
        edit: &'a EditWorkspace,
        replacement: Option<StreamId>,
        pending_delete: impl Fn(StreamId) -> bool,
    ) -> Result<PendingCompanions<'a>, DocumentError> {
        let is_primary = |id| edit.primary_stream_id() == Some(id) || replacement == Some(id);
        let mut writes = Vec::new();
        for (info, buffer) in edit.buffers() {
            let Some(file) = self.created.get(&info.id) else {
                continue;
            };
            if !(file.dirty || self.pending_timestamp(info.id))
                || is_primary(info.id)
                || pending_delete(info.id)
            {
                continue;
            }
            let parent = parent_path(info.name);
            let directory = if parent.is_empty() {
                approved_root.directory
            } else if let Some(directory) = self.directory_at(parent) {
                directory
            } else {
                let components: Vec<_> = parent.split('\\').collect();
                let (id, _) = worker
                    .storage
                    .read_directory_path(&worker.key, approved_root, &components)
                    .map_err(DocumentError::Storage)?
                    .ok_or(DocumentError::InvalidLocation)?;
                id.directory
            };
            writes.push(PendingCompanion {
                info,
                version: file.version,
                published_path: file.published_path.clone(),
                directory,
                content: file.dirty.then_some(buffer),
                last_write_time: self.timestamps.get(&info.id).map(|&(time, _)| time),
            });
        }
        let removed = self
            .created
            .iter()
            .filter(|(id, _)| {
                is_primary(**id) || edit.is_displaced(**id) || edit.stream_info(**id).is_err()
            })
            .map(|(&id, file)| RemovedCompanion {
                id,
                version: file.version,
                published_path: file.published_path.clone(),
            })
            .collect();
        Ok(PendingCompanions { writes, removed })
    }

    pub(super) fn save(
        &mut self,
        worker: &mut SessionDocument,
        (authority, caller): (&Coordinator, ExecutionIdentity),
        edit: &EditWorkspace,
        (write_primary, replacement): (bool, Option<PrimarySaveReplacement>),
        pending_delete: impl Fn(StreamId) -> bool,
        check: &dyn Fn() -> io::Result<()>,
    ) -> Result<Option<SavedVersion>, WorkspaceError> {
        let held = self.held_save();
        if let Some((held, source)) = held
            && source != replacement
        {
            return Err(DocumentError::BulkReviewRequired(Box::new(held)).into());
        }
        if self.checkpoint.is_some() && self.created.keys().copied().any(&pending_delete) {
            return Err(DocumentError::SaveBusy.into());
        }
        let approved_root = worker
            .collection_workspace_root
            .ok_or(DocumentError::InvalidLocation)?;
        let replacement_source = replacement.map(|request| request.source);
        let PendingCompanions { writes, removed } = self.pending_companions(
            worker,
            approved_root,
            edit,
            replacement_source,
            pending_delete,
        )?;
        self.timestamps
            .retain(|id, _| edit.stream_info(*id).is_ok());
        #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
        self.revision_times
            .retain(|id, _| edit.stream_info(*id).is_ok());
        let primary_stream = replacement_source.or_else(|| edit.primary_stream_id());
        let primary_last_write_time = primary_stream
            .and_then(|id| self.timestamps.get(&id))
            .and_then(|&(time, pending)| (write_primary || pending).then_some(time));
        let mut primary = if write_primary {
            let primary = primary_stream.ok_or(DocumentError::MissingDocument)?;
            let (info, buffer) = edit
                .buffers()
                .find(|(info, _)| info.id == primary)
                .ok_or(DocumentError::MissingDocument)?;
            Some((info.length, buffer.reader()))
        } else {
            None
        };
        let mut readers: Vec<_> = writes
            .iter()
            .map(|file| file.content.map(EditBuffer::reader))
            .collect();
        let mut changes: Vec<_> = writes
            .iter()
            .zip(&mut readers)
            .map(|(file, reader)| WorkspaceCompanion {
                version: file.version,
                name: file.info.name,
                previous_parent: parent_path(&file.published_path),
                expected_directory: Some(file.directory),
                length: reader.as_ref().map_or(0, |_| file.info.length),
                source: reader.as_mut().map(|reader| reader as &mut dyn io::Read),
                last_write_time: file.last_write_time,
            })
            .chain(removed.iter().filter_map(|file| {
                file.version.map(|version| WorkspaceCompanion {
                    version: Some(version),
                    name: "",
                    previous_parent: parent_path(&file.published_path),
                    expected_directory: None,
                    length: 0,
                    source: None,
                    last_write_time: None,
                })
            }))
            .collect();
        let directories: Vec<_> = self
            .directories
            .iter()
            .filter(|directory| directory.pending && !is_collection_temp_path(&directory.path))
            .map(|directory| WorkspaceDirectory {
                path: &directory.path,
                parent: directory.parent,
                directory: directory.directory,
                remove: false,
            })
            .collect();
        if primary.is_none()
            && primary_last_write_time.is_none()
            && changes.is_empty()
            && directories.is_empty()
        {
            if held.is_some() {
                return Err(DocumentError::StaleVersion.into());
            }
            for file in removed {
                self.created.remove(&file.id);
            }
            return Ok(None);
        }
        let capacity = worker
            .transfer_limit
            .min(super::MAX_NAMED_WORKSPACE_STREAM_BYTES);
        let primary_length = primary.as_ref().map_or(0, |(length, _)| *length);
        let companion_too_large = if worker.generic_staging {
            writes
                .iter()
                .any(|file| file.info.length > file.info.capacity)
        } else {
            changes.iter().any(|change| change.length > capacity)
        };
        if primary_length > capacity || companion_too_large {
            return Err(DocumentError::TooLarge.into());
        }
        let target = worker.target();
        let result = save_existing_for(
            authority,
            &mut worker.storage,
            &worker.key,
            caller,
            EditRequest {
                target,
                directories: &worker.endpoint.directories,
                expected_version: edit.binding().1,
                length: primary_length,
            },
            SaveInputs {
                primary: primary
                    .as_mut()
                    .map(|(_, reader)| reader as &mut dyn io::Read),
                primary_last_write_time,
                additions: &mut changes,
                directories: &directories,
                gate: Some(&mut self.gate),
                workspace_checkpoint: self.checkpoint,
            },
            check,
            SaveScope::Local,
        );
        super::super::update_save_status(authority, caller, target, &result);
        if held.is_none() && matches!(&result, Err(DocumentError::BulkReviewRequired(_))) {
            self.held_replacement = replacement;
        }
        let saved = result.map_err(OpenError::Document)?;
        #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
        if write_primary {
            worker.observe_resource_commit(
                Some((target.resource, edit.binding().1)),
                (target.resource, saved.version),
            );
        }
        self.checkpoint = None;
        let versions: Vec<_> = changes.into_iter().map(|change| change.version).collect();
        // Temp folders stay pending: never committed, still removable as scratch.
        for directory in &mut self.directories {
            directory.pending = is_collection_temp_path(&directory.path);
        }
        self.held_replacement = None;
        if let Some(id) = primary_stream {
            self.clear_pending_timestamp(id);
        }
        for (pending, version) in writes.into_iter().zip(versions) {
            #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
            if pending.content.is_some()
                && let Some(current) = version
            {
                // A temporary stream can replace a durable destination with a new resource ID.
                // Only the displaced file at that exact protected path supplies its predecessor.
                let previous = pending.version.or_else(|| {
                    removed.iter().find_map(|old| {
                        let version = old.version?;
                        (version.directory == pending.directory
                            && old
                                .published_path
                                .chars()
                                .flat_map(char::to_uppercase)
                                .eq(pending.info.name.chars().flat_map(char::to_uppercase)))
                        .then_some(version)
                    })
                });
                worker.observe_resource_commit(
                    previous.map(|old| (old.resource, old.version)),
                    (current.resource, current.version),
                );
            }
            let info = pending.info;
            let file = self
                .created
                .get_mut(&info.id)
                .expect("saved working stream is tracked");
            file.version = version;
            file.published_path = Zeroizing::new(info.name.to_owned());
            file.dirty = false;
            #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
            {
                file.discardable = false;
            }
            #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
            if let Some(time) = version.and_then(|version| version.created_at) {
                self.revision_times.insert(info.id, time);
            } else {
                self.revision_times.remove(&info.id);
            }
            self.clear_pending_timestamp(info.id);
        }
        for file in removed {
            self.created.remove(&file.id);
        }
        Ok(Some(saved))
    }
}

fn parent_path(path: &str) -> &str {
    path.rsplit_once('\\').map_or("", |(parent, _)| parent)
}

#[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
pub(super) fn revision_file_time(created_at: Option<std::num::NonZeroU64>) -> u64 {
    const UNIX_EPOCH_IN_FILE_TIME: u64 = 116_444_736_000_000_000;
    created_at
        .and_then(|seconds| seconds.get().checked_mul(10_000_000))
        .and_then(|ticks| ticks.checked_add(UNIX_EPOCH_IN_FILE_TIME))
        .filter(|ticks| *ticks <= i64::MAX as u64)
        .unwrap_or_default()
}

#[cfg(all(test, feature = "winfsp-pilot", mexasafe_native_workspace))]
mod tests {
    use super::*;
    use vault_protocol::{SessionId, VersionId};

    #[test]
    fn clean_release_reclaims_only_unchanged_live_snapshot_streams() {
        for mode in [
            "clean",
            "changed",
            "timestamp",
            "renamed",
            "recovered",
            "created",
        ] {
            let mut workspace =
                EditWorkspace::new(SessionId([1; 16]), VersionId([2; 16]), "Primary", 32)
                    .unwrap()
                    .with_collection_paths()
                    .unwrap();
            let id = workspace.create_temporary_stream("Companion", 32).unwrap();
            workspace
                .stream_mut(id)
                .unwrap()
                .reserve_length(32)
                .unwrap();
            let next = workspace.create_temporary_stream("Next", 32).unwrap();
            assert_eq!(
                workspace
                    .stream_mut(next)
                    .unwrap()
                    .set_len(1)
                    .unwrap_err()
                    .kind(),
                std::io::ErrorKind::StorageFull
            );
            workspace.discard_stream(next).unwrap();
            let mut edits = CollectionEdits::default();
            edits.stage_existing(
                id,
                WorkspaceCompanionVersion {
                    resource: ResourceId([3; 16]),
                    version: VersionId([4; 16]),
                    directory: [5; 16],
                    created_at: None,
                },
                "Companion",
            );
            if mode != "recovered" {
                edits.allow_clean_release(id);
            }
            match mode {
                "changed" => edits.change(id),
                "timestamp" => edits.stage_last_write_time(
                    id,
                    LastWriteTime::from_ticks(133_800_000_000_000_007).unwrap(),
                    true,
                ),
                "renamed" => workspace.rename_stream(id, "Renamed", false).unwrap(),
                "created" => edits.create(id),
                _ => {}
            }
            edits.release_clean_stream(&mut workspace, id).unwrap();
            if mode == "clean" {
                assert!(workspace.stream_info(id).is_err());
                assert!(!edits.contains(id));
                assert!(!edits.staged_file_resources().contains_key(&id));
                workspace.create_temporary_stream("Next", 32).unwrap();
            } else {
                assert!(workspace.stream_info(id).is_ok(), "{mode}");
                assert!(edits.contains(id), "{mode}");
            }
        }
    }

    #[test]
    fn deleted_snapshot_paths_stay_hidden_after_the_working_stream_is_released() {
        let mut workspace =
            EditWorkspace::new(SessionId([1; 16]), VersionId([2; 16]), "Primary", 128)
                .unwrap()
                .with_collection_paths()
                .unwrap();
        let staged = workspace
            .create_temporary_stream(r"Data\Ledger", 16)
            .unwrap();
        let fresh = workspace
            .create_temporary_stream(r"Data\Scratch", 16)
            .unwrap();
        let resource = ResourceId([3; 16]);
        let mut edits = CollectionEdits::default();
        edits.stage_existing(
            staged,
            WorkspaceCompanionVersion {
                resource,
                version: VersionId([4; 16]),
                directory: [5; 16],
                created_at: None,
            },
            r"Data\LeDger",
        );
        edits.create(fresh);

        assert!(!edits.snapshot_entry_hidden(resource, r"DATA\ledger"));
        edits.hide_snapshot_entry(fresh);
        assert!(!edits.snapshot_entry_hidden(resource, r"DATA\scratch"));
        edits.hide_snapshot_entry(staged);
        assert_eq!(
            edits.created[&staged].published_path.as_str(),
            r"Data\LeDger"
        );
        edits.created.remove(&staged);
        assert!(edits.snapshot_entry_hidden(resource, r"DATA\ledger"));
        assert!(!edits.snapshot_entry_hidden(resource, r"Other\Ledger"));
        assert!(!edits.snapshot_entry_hidden(ResourceId([9; 16]), r"Data\Ledger"));
    }

    #[test]
    fn replaced_snapshot_entry_leaves_the_candidate_at_the_published_name() {
        use std::io::Write;

        let mut workspace =
            EditWorkspace::new(SessionId([1; 16]), VersionId([2; 16]), "Primary", 128)
                .unwrap()
                .with_collection_paths()
                .unwrap();
        let previous = workspace
            .create_temporary_stream(r"Data\Ledger", 16)
            .unwrap();
        let candidate = workspace
            .create_temporary_stream(r"Data\Working", 16)
            .unwrap();
        workspace
            .stream_mut(candidate)
            .unwrap()
            .write_all(b"new")
            .unwrap();
        let resource = ResourceId([3; 16]);
        let mut edits = CollectionEdits::default();
        edits.stage_existing(
            previous,
            WorkspaceCompanionVersion {
                resource,
                version: VersionId([4; 16]),
                directory: [5; 16],
                created_at: None,
            },
            r"Data\Ledger",
        );
        edits.create(candidate);

        workspace
            .rename_stream(candidate, r"Data\Ledger", true)
            .unwrap();
        edits.hide_snapshot_entry(previous);
        assert_eq!(workspace.stream_id(r"Data\Ledger").unwrap(), candidate);
        assert!(workspace.stream_info(previous).is_err());
        assert!(workspace.stream_id(r"Data\Working").is_err());
        assert!(edits.snapshot_entry_hidden(resource, r"Data\Ledger"));
        assert_eq!(edits.created[&previous].version.unwrap().resource, resource);
    }
}
