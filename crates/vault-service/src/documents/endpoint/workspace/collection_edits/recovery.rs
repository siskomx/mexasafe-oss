use std::{
    collections::{BTreeMap, BTreeSet},
    io::{self, Read, Seek, Write},
};

use vault_core::storage::{
    manifest::{Entry, ManifestId, Target},
    sqlite::{self, EditCheckpoint},
    workspace_checkpoint::{
        CompanionChange, CompanionRevision, MAX_INDEX_BYTES, WorkspaceCheckpoint,
    },
};
use vault_protocol::document::{MAX_SAVE_UPLOAD_BYTES, edit_buffer::EditBuffer};
use zeroize::Zeroizing;

use super::{CollectionEdits, CreatedDirectory, parent_path};
use crate::documents::{
    DocumentError, WorkspaceCompanionVersion,
    endpoint::{
        AdapterStage, OpenError, SessionDocument, private_encrypted_stage,
        workspace::{NamedWorkspace, WorkspaceError},
    },
    locate_file,
};
use crate::{coordinator::Coordinator, sessions::ExecutionIdentity};

pub(in crate::documents::endpoint::workspace) fn restore_checkpoint(
    worker: &SessionDocument,
    (authority, caller): (&Coordinator, ExecutionIdentity),
    mut workspace: NamedWorkspace,
    checkpoint: EditCheckpoint,
    (capacity, budget): (u64, u64),
    check_request: &dyn Fn() -> io::Result<()>,
) -> Result<NamedWorkspace, WorkspaceError> {
    let root = worker
        .collection_workspace_root
        .filter(|_| worker.folder_wide_edit)
        .ok_or(DocumentError::CheckpointUnavailable)?;
    let target = worker.target();
    let check = || {
        check_request()?;
        authority
            .authorize_edit_version(caller, target, checkpoint.base)
            .map_err(|_| io::Error::from(io::ErrorKind::PermissionDenied))
    };
    let require_current_root = || {
        check().map_err(OpenError::Delivery)?;
        let mut location = locate_file(
            &worker.storage,
            &worker.key,
            target,
            &worker.endpoint.directories,
        )?;
        if location.leaf != root
            || !matches!(location.entries[location.file].target, Target::File { version, .. } if version == checkpoint.base)
        {
            return Err(DocumentError::CheckpointUnavailable.into());
        }
        Ok::<_, WorkspaceError>(location.entries.swap_remove(location.file).name)
    };
    let primary_name = require_current_root()?;
    if checkpoint.length > budget.saturating_add(MAX_INDEX_BYTES) {
        return Err(DocumentError::TooLarge.into());
    }
    let primary_path =
        |path: &str| parent_path(path).is_empty() && primary_name.matches_case_insensitively(path);
    let stage = |output: &mut dyn Write| {
        worker
            .storage
            .read_workspace_checkpoint(
                &worker.key,
                worker.checkpoint_scope(caller),
                checkpoint,
                CheckedStage {
                    output,
                    check: &check,
                },
            )
            .map_err(|error| match error {
                sqlite::Error::Conflict => DocumentError::CheckpointUnavailable,
                other => DocumentError::Storage(other),
            })
    };
    let memory;
    let mut payload: Box<dyn Read + '_> = if checkpoint.length <= u64::from(MAX_SAVE_UPLOAD_BYTES) {
        let mut buffer = EditBuffer::new(checkpoint.length).map_err(OpenError::Delivery)?;
        stage(&mut buffer)?;
        memory = buffer;
        Box::new(memory.reader())
    } else {
        let directory = worker
            .transfer_directory
            .as_deref()
            .ok_or(DocumentError::TooLarge)?;
        let mut file = private_encrypted_stage(directory).map_err(OpenError::Delivery)?;
        stage(&mut file)?;
        Box::new(file.finish().map_err(OpenError::Delivery)?)
    };
    let index = WorkspaceCheckpoint::read_index(&mut payload, checkpoint.length)
        .map_err(OpenError::Delivery)?;
    if index.approved_root != root
        || (!worker.generic_staging && index.content_lengths().any(|length| length > capacity))
        || index
            .primary
            .as_ref()
            .and_then(|primary| primary.content_length)
            .is_some_and(|length| length > capacity)
    {
        return Err(DocumentError::CheckpointUnavailable.into());
    }

    let mut edits = CollectionEdits::default();
    let mut directory_ids = BTreeSet::from([root.directory]);
    for directory in index.directories {
        let path = directory.path.as_str();
        if directory.parent != directory_id(worker, root, &edits, parent_path(path))?
            || primary_path(path)
            || workspace
                .edit
                .as_ref()
                .ok_or(DocumentError::StaleVersion)?
                .is_primary_name(path)
                .map_err(OpenError::Delivery)?
            || edits.directory_at(path).is_some()
            || worker
                .workspace_collection_named_entry(authority, caller, path)?
                .is_some()
            || !directory_ids.insert(directory.directory)
        {
            return Err(DocumentError::CheckpointUnavailable.into());
        }
        edits.directories.push(CreatedDirectory {
            path: Zeroizing::new(path.to_owned()),
            parent: directory.parent,
            directory: directory.directory,
            pending: true,
        });
    }

    let mut vacated_resources = BTreeSet::new();
    let mut prior_resources = BTreeSet::from([target.resource.0]);
    let mut prior_versions = BTreeMap::new();
    let mut prior_capacities = BTreeMap::new();
    for change in &index.companions {
        let (prior, vacates_name) = match change {
            CompanionChange::Write { previous, .. } => (previous.as_ref(), true),
            CompanionChange::SetLastWriteTime { previous, .. } => (Some(previous), false),
            CompanionChange::Remove(previous) => (Some(previous), true),
        };
        if let Some(prior) = prior {
            let entry = verified_entry(worker, (authority, caller), root, prior)?;
            if !prior_resources.insert(prior.resource.0) {
                return Err(DocumentError::CheckpointUnavailable.into());
            }
            if vacates_name {
                vacated_resources.insert(prior.resource.0);
            }
            let Target::File {
                created_at, length, ..
            } = entry.target
            else {
                return Err(DocumentError::CheckpointUnavailable.into());
            };
            let limit = if worker.generic_staging {
                super::super::windows::pool::generic_file_bytes(length)
                    .map_err(OpenError::Delivery)?
            } else {
                capacity
            };
            prior_capacities.insert(prior.resource, limit);
            prior_versions.insert(
                prior.resource,
                WorkspaceCompanionVersion {
                    resource: prior.resource,
                    version: prior.version,
                    directory: prior.directory,
                    created_at,
                },
            );
        }
    }
    // Remove all outgoing names before installing incoming files so a
    // replacement can reuse a name while retaining its own prior identity.
    let edit = workspace.edit.as_mut().ok_or(DocumentError::StaleVersion)?;
    for change in &index.companions {
        if let CompanionChange::Remove(prior) = change {
            let id = edit
                .create_temporary_stream(prior.path.as_str(), 0)
                .map_err(OpenError::Delivery)?;
            edits.stage_existing(id, prior_versions[&prior.resource], prior.path.as_str());
            edits.hide_snapshot_entry(id);
            edit.discard_stream(id).map_err(OpenError::Delivery)?;
        }
    }
    if let Some(primary) = index.primary {
        if let Some(length) = primary.content_length {
            load_content(
                edit.primary_mut().map_err(OpenError::Delivery)?,
                &mut payload,
                length,
                &check,
            )
            .map_err(OpenError::Delivery)?;
            workspace.dirty = true;
        }
        if let Some(time) = primary.last_write_time {
            edits.stage_last_write_time(
                edit.primary_stream_id()
                    .ok_or(DocumentError::MissingDocument)?,
                time,
                true,
            );
        }
    }
    workspace.collection_edits = Some(edits);
    for change in index.companions {
        match change {
            CompanionChange::Write {
                path,
                directory,
                previous,
                length,
                last_write_time,
            } => {
                let path = path.as_str();
                let capacity = previous
                    .as_ref()
                    .map_or(capacity, |prior| prior_capacities[&prior.resource]);
                if length > capacity {
                    return Err(DocumentError::CheckpointUnavailable.into());
                }
                let edits = workspace
                    .collection_edits
                    .as_mut()
                    .ok_or(DocumentError::InvalidLocation)?;
                if directory != directory_id(worker, root, edits, parent_path(path))?
                    || primary_path(path)
                    || edits.directory_at(path).is_some()
                    || worker
                        .workspace_collection_named_entry(authority, caller, path)?
                        .is_some_and(|entry| {
                            !matches!(entry.target,
                            Target::File { object, .. } if vacated_resources.contains(&object.0))
                        })
                {
                    return Err(DocumentError::CheckpointUnavailable.into());
                }
                let edit = workspace.edit.as_mut().ok_or(DocumentError::StaleVersion)?;
                let id = edit
                    .create_temporary_stream(path, capacity)
                    .map_err(OpenError::Delivery)?;
                if let Some(prior) = previous {
                    edits.stage_existing(id, prior_versions[&prior.resource], prior.path.as_str());
                    if prior.path.as_str() != path {
                        edits.hide_snapshot_entry(id);
                    }
                    edits.change(id);
                } else {
                    edits.create(id);
                }
                load_content(
                    edit.stream_mut(id).map_err(OpenError::Delivery)?,
                    &mut payload,
                    length,
                    &check,
                )
                .map_err(OpenError::Delivery)?;
                if let Some(time) = last_write_time {
                    edits.stage_last_write_time(id, time, true);
                }
            }
            CompanionChange::SetLastWriteTime { previous, time } => {
                let path = previous.path.as_str();
                let entry = verified_entry(worker, (authority, caller), root, &previous)?;
                worker.stage_folder_file(
                    authority,
                    caller,
                    &mut workspace,
                    path,
                    &entry,
                    capacity,
                )?;
                let id = workspace
                    .edit
                    .as_ref()
                    .ok_or(DocumentError::StaleVersion)?
                    .stream_id(path)
                    .map_err(OpenError::Delivery)?;
                workspace
                    .collection_edits
                    .as_mut()
                    .ok_or(DocumentError::InvalidLocation)?
                    .stage_last_write_time(id, time, true);
            }
            CompanionChange::Remove(_) => {}
        }
    }
    require_current_root()?;
    if worker
        .storage
        .workspace_checkpoint(&worker.key, worker.checkpoint_scope(caller))
        .map_err(DocumentError::Storage)?
        != Some(checkpoint)
    {
        return Err(DocumentError::CheckpointUnavailable.into());
    }
    workspace
        .collection_edits
        .as_mut()
        .ok_or(DocumentError::InvalidLocation)?
        .checkpoint = Some(checkpoint);
    workspace.checkpoint_matches_primary = true;
    workspace.initial_checkpoint_delivery = true;
    workspace.recovered_streams = workspace
        .edit
        .as_ref()
        .ok_or(DocumentError::StaleVersion)?
        .buffers()
        .map(|(info, _)| info.id)
        .collect();
    Ok(workspace)
}

fn directory_id(
    worker: &SessionDocument,
    root: ManifestId,
    edits: &CollectionEdits,
    path: &str,
) -> Result<[u8; 16], DocumentError> {
    if path.is_empty() {
        return Ok(root.directory);
    }
    if let Some(id) = edits.directory_at(path) {
        return Ok(id);
    }
    let components: Vec<_> = path.split('\\').collect();
    let (id, _) = worker
        .storage
        .read_directory_path(&worker.key, root, &components)?
        .ok_or(DocumentError::CheckpointUnavailable)?;
    Ok(id.directory)
}

fn verified_entry(
    worker: &SessionDocument,
    (authority, caller): (&Coordinator, ExecutionIdentity),
    root: ManifestId,
    prior: &CompanionRevision,
) -> Result<Entry, DocumentError> {
    let path = prior.path.as_str();
    let directory = directory_id(worker, root, &CollectionEdits::default(), parent_path(path))?;
    let entry = worker
        .workspace_collection_named_entry(authority, caller, path)?
        .ok_or(DocumentError::CheckpointUnavailable)?;
    if directory != prior.directory
        || !matches!(entry.target, Target::File { object, version, .. } if object == prior.resource && version == prior.version)
    {
        return Err(DocumentError::CheckpointUnavailable);
    }
    Ok(entry)
}

fn load_content(
    buffer: &mut EditBuffer,
    input: &mut impl Read,
    length: u64,
    check: &dyn Fn() -> io::Result<()>,
) -> io::Result<()> {
    check()?;
    buffer.set_len(0)?;
    buffer.rewind()?;
    let mut bytes = Zeroizing::new([0_u8; 64 * 1024]);
    let mut remaining = length;
    while remaining != 0 {
        check()?;
        let count = usize::try_from(remaining).map_or(bytes.len(), |n| n.min(bytes.len()));
        input.read_exact(&mut bytes[..count])?;
        buffer.write_all(&bytes[..count])?;
        remaining -= count as u64;
    }
    buffer.rewind()
}

struct CheckedStage<'a> {
    output: &'a mut dyn Write,
    check: &'a dyn Fn() -> io::Result<()>,
}

impl Write for CheckedStage<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        (self.check)()?;
        self.output.write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        (self.check)()?;
        self.output.flush()
    }
}
