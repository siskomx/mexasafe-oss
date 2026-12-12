use std::{collections::BTreeSet, io};

use vault_core::storage::{
    manifest::{Entry, ManifestId, Target},
    workspace_checkpoint::{
        CompanionChange, CompanionRevision, DraftPath, NewDirectory, PrimaryChange,
        WorkspaceCheckpoint,
    },
};
use vault_protocol::document::{
    DEFAULT_LOCAL_TRANSFER_BYTES, MAX_SAVE_UPLOAD_BYTES, edit_buffer::EditBuffer,
};

use super::{PendingCompanions, parent_path};
use crate::documents::{
    CheckpointWrite, DocumentError, EditRequest, WorkspaceCompanionVersion,
    endpoint::{
        OpenError, SessionDocument,
        workspace::{NamedWorkspace, WorkspaceError, is_collection_temp_path},
    },
    locate_file, save_edit_checkpoint,
};
use crate::{coordinator::Coordinator, sessions::ExecutionIdentity};

pub(in crate::documents::endpoint::workspace) fn capture_checkpoint(
    worker: &mut SessionDocument,
    (authority, caller): (&Coordinator, ExecutionIdentity),
    workspace: &mut NamedWorkspace,
    check: &dyn Fn() -> io::Result<()>,
) -> Result<(), WorkspaceError> {
    let target = worker.target();
    let edit = workspace.edit.as_ref().ok_or(DocumentError::StaleVersion)?;
    let (_, base) = edit.binding();
    check().map_err(OpenError::Delivery)?;
    authority
        .authorize_edit_version(caller, target, base)
        .map_err(DocumentError::Authority)?;
    let current = locate_file(
        &worker.storage,
        &worker.key,
        target,
        &worker.endpoint.directories,
    )?;
    let root = current.leaf;
    if worker
        .collection_workspace_root
        .is_none_or(|approved| approved.directory != root.directory)
        || !matches!(current.entries[current.file].target, Target::File { version, .. } if version == base)
    {
        return Err(DocumentError::StaleVersion.into());
    }
    let edits = workspace
        .collection_edits
        .as_mut()
        .ok_or(DocumentError::InvalidLocation)?;
    edits.require_write()?;
    let PendingCompanions { writes, removed } =
        edits.pending_companions(worker, root, edit, None, |_| false)?;
    let primary_id = edit
        .primary_stream_id()
        .ok_or(DocumentError::MissingDocument)?;
    let primary_time = edits
        .timestamps
        .get(&primary_id)
        .and_then(|&(time, pending)| (pending || workspace.dirty).then_some(time));
    let primary = if workspace.dirty {
        Some(
            edit.buffers()
                .find(|(info, _)| info.id == primary_id)
                .ok_or(DocumentError::MissingDocument)?
                .1,
        )
    } else {
        None
    };
    let directories = edits
        .directories
        .iter()
        .filter(|directory| directory.pending && !is_collection_temp_path(&directory.path))
        .map(|directory| {
            let path = directory.path.as_str();
            let (parent, occupied) = entry_at(worker, root, path)?;
            if occupied.is_some()
                || parent.or_else(|| edits.directory_at(parent_path(path)))
                    != Some(directory.parent)
            {
                return Err(DocumentError::StaleVersion.into());
            }
            Ok(NewDirectory {
                path: DraftPath::new(path).map_err(OpenError::Delivery)?,
                parent: directory.parent,
                directory: directory.directory,
            })
        })
        .collect::<Result<Vec<_>, WorkspaceError>>()?;
    let mut companions = Vec::with_capacity(writes.len() + removed.len());
    let vacated: BTreeSet<_> = writes
        .iter()
        .filter(|file| file.content.is_some())
        .filter_map(|file| file.version)
        .chain(removed.iter().filter_map(|file| file.version))
        .map(|version| version.resource.0)
        .collect();
    for file in &writes {
        check().map_err(OpenError::Delivery)?;
        let previous = file
            .version
            .map(|version| prior_revision(worker, root, &file.published_path, version))
            .transpose()?;
        if file.content.is_some() {
            let (directory, occupied) = entry_at(worker, root, file.info.name)?;
            if directory.or_else(|| edits.directory_at(parent_path(file.info.name)))
                != Some(file.directory)
                || occupied.is_some_and(|entry| {
                    !matches!(entry.target,
                    Target::File { object, .. } if vacated.contains(&object.0))
                })
            {
                return Err(DocumentError::StaleVersion.into());
            }
            companions.push(CompanionChange::Write {
                path: DraftPath::new(file.info.name).map_err(OpenError::Delivery)?,
                directory: file.directory,
                previous,
                length: file.info.length,
                last_write_time: file.last_write_time,
            });
        } else {
            companions.push(CompanionChange::SetLastWriteTime {
                previous: previous.ok_or(DocumentError::InvalidLocation)?,
                time: file.last_write_time.ok_or(DocumentError::InvalidLocation)?,
            });
        }
    }
    for file in removed {
        check().map_err(OpenError::Delivery)?;
        if let Some(version) = file.version {
            companions.push(CompanionChange::Remove(prior_revision(
                worker,
                root,
                &file.published_path,
                version,
            )?));
        }
    }
    if primary.is_none()
        && primary_time.is_none()
        && companions.is_empty()
        && directories.is_empty()
    {
        return Ok(());
    }
    let index = WorkspaceCheckpoint {
        approved_root: root,
        primary: (primary.is_some() || primary_time.is_some()).then(|| PrimaryChange {
            content_length: primary.map(|buffer| buffer.len()),
            last_write_time: primary_time,
        }),
        directories,
        companions,
    };
    let readers = primary
        .into_iter()
        .chain(writes.iter().filter_map(|file| file.content))
        .map(EditBuffer::reader);
    let (length, payload) = index.encode(readers).map_err(OpenError::Delivery)?;
    if length > u64::from(MAX_SAVE_UPLOAD_BYTES)
        && worker.transfer_limit <= u64::from(DEFAULT_LOCAL_TRANSFER_BYTES)
    {
        return Err(DocumentError::TooLarge.into());
    }
    let checkpoint = save_edit_checkpoint(
        authority,
        &mut worker.storage,
        &worker.key,
        caller,
        EditRequest {
            target,
            directories: &worker.endpoint.directories,
            expected_version: base,
            length,
        },
        CheckpointWrite::Collection {
            root,
            prior: edits.checkpoint,
        },
        payload,
        check,
    )?;
    edits.checkpoint = Some(checkpoint);
    workspace.checkpoint_matches_primary = true;
    Ok(())
}

fn entry_at(
    worker: &SessionDocument,
    root: ManifestId,
    path: &str,
) -> Result<(Option<[u8; 16]>, Option<Entry>), DocumentError> {
    let (parent, name) = path.rsplit_once('\\').unwrap_or(("", path));
    let components: Vec<_> = if parent.is_empty() {
        Vec::new()
    } else {
        parent.split('\\').collect()
    };
    let Some((id, entries)) = worker
        .storage
        .read_directory_path(&worker.key, root, &components)?
    else {
        return Ok((None, None));
    };
    let mut matches = entries
        .into_iter()
        .filter(|entry| entry.name.matches_case_insensitively(name));
    let entry = matches.next();
    if matches.next().is_some() {
        return Err(DocumentError::InvalidLocation);
    }
    Ok((Some(id.directory), entry))
}

fn prior_revision(
    worker: &SessionDocument,
    root: ManifestId,
    path: &str,
    previous: WorkspaceCompanionVersion,
) -> Result<CompanionRevision, WorkspaceError> {
    let (directory, entry) = entry_at(worker, root, path)?;
    if directory != Some(previous.directory)
        || !entry.is_some_and(|entry| {
            matches!(entry.target, Target::File { object, version, .. }
            if object == previous.resource && version == previous.version)
        })
    {
        return Err(DocumentError::StaleVersion.into());
    }
    Ok(CompanionRevision {
        path: DraftPath::new(path).map_err(OpenError::Delivery)?,
        directory: previous.directory,
        resource: previous.resource,
        version: previous.version,
    })
}
