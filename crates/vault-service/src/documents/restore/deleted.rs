//! Reinsert an absent resource from an authenticated retained version.

use std::io;

use vault_core::storage::{
    envelope::CollectionKey,
    manifest::{Entry, ManifestId, Name, Target},
    sqlite::{self, Head, Store},
};
use vault_protocol::{SessionId, VersionId};

use crate::{
    coordinator::{Coordinator, DeletedRestoreScope, DocumentTarget, PublishError},
    sessions::{ExecutionIdentity, RevokeReason},
};

use super::super::{
    Ancestor, DocumentError, MAX_DIRECTORY_DEPTH, SavedVersion, file_insertion_index, fresh_id,
    retained_entry, stage_changed_route, walk,
};

pub struct DeletedRequest<'a> {
    pub session: SessionId,
    pub scope: DeletedRestoreScope,
    pub directories: &'a [[u8; 16]],
    /// Authenticated catalog name from the service-owned approval route.
    pub name: &'a Name,
}

struct AbsentFile {
    head: Head,
    parents: Vec<Ancestor>,
    leaf: ManifestId,
    entries: Vec<Entry>,
    insert_at: usize,
}

/// Reinsert a retained version without replacing another resource or an
/// active version of this one. The caller owns the catalog route and key.
pub fn restore_deleted(
    authority: &Coordinator,
    store: &mut Store,
    key: &CollectionKey,
    caller: ExecutionIdentity,
    request: DeletedRequest<'_>,
    keep_running: impl FnMut() -> io::Result<()>,
) -> Result<SavedVersion, DocumentError> {
    restore_deleted_with_commit(
        authority,
        store,
        key,
        caller,
        request,
        keep_running,
        |_, _| Ok(()),
    )
}

pub(crate) fn restore_deleted_with_commit(
    authority: &Coordinator,
    store: &mut Store,
    key: &CollectionKey,
    caller: ExecutionIdentity,
    request: DeletedRequest<'_>,
    mut keep_running: impl FnMut() -> io::Result<()>,
    before_publish: impl FnOnce(sqlite::CommitFingerprint, VersionId) -> io::Result<()>,
) -> Result<SavedVersion, DocumentError> {
    let authorize = || {
        authority
            .authorize_deleted_restore(caller, request.session, request.scope)
            .map_err(DocumentError::Authority)
    };
    authorize()?;
    let result = (|| {
        let target = DocumentTarget {
            session: request.session,
            vault: request.scope.vault,
            resource: request.scope.resource,
        };
        let AbsentFile {
            head: expected,
            parents,
            leaf,
            mut entries,
            insert_at,
        } = absent_location(store, key, target, request.directories, request.name)?;
        let mut head = expected;
        let mut found_removed = false;
        let source = loop {
            authorize()?;
            keep_running().map_err(sqlite::Error::Io)?;
            head = store
                .previous_head(key, head)?
                .ok_or(DocumentError::MissingDocument)?;
            let Some(entry) =
                retained_entry(store, key, head, request.directories, target.resource)?
            else {
                continue;
            };
            let Target::File { version, .. } = entry.target else {
                return Err(DocumentError::InvalidLocation);
            };
            if !found_removed {
                if version != request.scope.removed {
                    return Err(DocumentError::StaleVersion);
                }
                if &entry.name != request.name {
                    return Err(DocumentError::InvalidLocation);
                }
                found_removed = true;
            }
            if version == request.scope.retained {
                break entry.target;
            }
        };
        let version = VersionId(fresh_id().map_err(DocumentError::Entropy)?);
        let write = store.begin_version_write()?;
        let entry = Entry {
            name: Name::new(request.name.as_str()).map_err(|_| DocumentError::InvalidLocation)?,
            target: write.stage_copy(key, &source, version, &mut keep_running)?,
        };
        entries.insert(insert_at, entry);
        authorize()?;
        let root = stage_changed_route(&write, key, parents, leaf, &entries)?;
        let prepared = write.prepare(key, expected, root)?;
        keep_running().map_err(sqlite::Error::Io)?;
        before_publish(prepared.fingerprint(), version).map_err(sqlite::Error::Io)?;
        keep_running().map_err(sqlite::Error::Io)?;
        let head = authority
            .publish_deleted_restore(caller, request.session, request.scope, || {
                write.publish(prepared)
            })
            .map_err(|error| match error {
                PublishError::Authority(error) => DocumentError::Authority(error),
                PublishError::Storage(error) => DocumentError::Storage(error),
            })?;
        Ok(SavedVersion { head, version })
    })();
    if result.is_err() {
        let _ = authority.revoke(request.session, RevokeReason::VerificationFailed);
    }
    result
}

#[cfg(any(windows, test))]
pub(in crate::documents) fn require_absent(
    store: &Store,
    key: &CollectionKey,
    target: DocumentTarget,
    directories: &[[u8; 16]],
    name: &Name,
) -> Result<(), DocumentError> {
    absent_location(store, key, target, directories, name).map(drop)
}

fn absent_location(
    store: &Store,
    key: &CollectionKey,
    target: DocumentTarget,
    directories: &[[u8; 16]],
    name: &Name,
) -> Result<AbsentFile, DocumentError> {
    if key.identity().vault != target.vault {
        return Err(DocumentError::WrongVault);
    }
    if directories.len() > MAX_DIRECTORY_DEPTH {
        return Err(DocumentError::InvalidLocation);
    }
    let head = store.head(key)?.ok_or(DocumentError::MissingDocument)?;
    let (parents, leaf, entries) = walk(store, key, head.root, directories)?;
    let insert_at =
        file_insertion_index(&entries, name, target.resource).map_err(|cause| match cause {
            DocumentError::NameOccupied => DocumentError::InvalidLocation,
            other => other,
        })?;
    Ok(AbsentFile {
        head,
        parents,
        leaf,
        entries,
        insert_at,
    })
}
