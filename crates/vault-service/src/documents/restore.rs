//! Restore a retained version under one exact service-owned approval.

use std::io;

use vault_core::storage::{
    envelope::CollectionKey,
    manifest::Target,
    sqlite::{self, Store},
};
use vault_protocol::{SessionId, VersionId};

use crate::{
    coordinator::{Coordinator, DocumentTarget, PublishError, RestoreScope},
    sessions::{ExecutionIdentity, RevokeReason},
};

use super::{
    DocumentError, Location, SavedVersion, fresh_id, locate_file, retained_file,
    stage_changed_route,
};

mod deleted;
#[cfg(any(windows, test))]
pub(super) use deleted::require_absent;
pub(crate) use deleted::restore_deleted_with_commit;
pub use deleted::{DeletedRequest, restore_deleted};

pub struct Request<'a> {
    pub session: SessionId,
    pub scope: RestoreScope,
    pub directories: &'a [[u8; 16]],
}

#[cfg(windows)]
pub(crate) fn prepare_collection_restore<'a>(
    store: &'a mut Store,
    key: &CollectionKey,
    scope: crate::coordinator::CollectionRestoreScope,
    current: impl Fn() -> bool,
) -> Result<sqlite::PreparedCollectionRestore<'a>, sqlite::Error> {
    if key.identity() != scope.binding.collection {
        return Err(sqlite::Error::WrongCollection);
    }
    store.begin_version_write()?.prepare_collection_restore(
        key,
        scope.current,
        scope.retained,
        current,
    )
}

/// The trusted caller supplies the approved route and key, and can cancel
/// staging without acquiring the coordinator lock inside a SQLite write.
pub fn restore_existing(
    authority: &Coordinator,
    store: &mut Store,
    key: &CollectionKey,
    caller: ExecutionIdentity,
    request: Request<'_>,
    keep_running: impl FnMut() -> io::Result<()>,
) -> Result<SavedVersion, DocumentError> {
    restore_existing_with_commit(
        authority,
        store,
        key,
        caller,
        request,
        keep_running,
        |_, _| Ok(()),
    )
}

pub(crate) fn restore_existing_with_commit(
    authority: &Coordinator,
    store: &mut Store,
    key: &CollectionKey,
    caller: ExecutionIdentity,
    request: Request<'_>,
    mut keep_running: impl FnMut() -> io::Result<()>,
    before_publish: impl FnOnce(sqlite::CommitFingerprint, VersionId) -> io::Result<()>,
) -> Result<SavedVersion, DocumentError> {
    let authorize = || {
        authority
            .authorize_restore(caller, request.session, request.scope)
            .map_err(DocumentError::Authority)
    };
    authorize()?;
    let result = (|| {
        let target = DocumentTarget {
            session: request.session,
            vault: request.scope.vault,
            resource: request.scope.resource,
        };
        let Location {
            head: expected,
            parents,
            leaf,
            mut entries,
            file,
        } = locate_file(store, key, target, request.directories)?;
        if !matches!(entries[file].target, Target::File { version, .. } if version == request.scope.current)
        {
            return Err(DocumentError::StaleVersion);
        }
        let mut head = expected;
        let source = loop {
            authorize()?;
            keep_running().map_err(sqlite::Error::Io)?;
            let previous = store
                .previous_head(key, head)?
                .ok_or(DocumentError::MissingDocument)?;
            if let Some(found @ Target::File { version, .. }) =
                retained_file(store, key, previous, request.directories, target.resource)?
                && version == request.scope.retained
            {
                break found;
            }
            head = previous;
        };
        let version = VersionId(fresh_id().map_err(DocumentError::Entropy)?);
        let write = store.begin_version_write()?;
        entries[file].target = write.stage_copy(key, &source, version, &mut keep_running)?;
        authorize()?;
        let root = stage_changed_route(&write, key, parents, leaf, &entries)?;
        let prepared = write.prepare(key, expected, root)?;
        keep_running().map_err(sqlite::Error::Io)?;
        before_publish(prepared.fingerprint(), version).map_err(sqlite::Error::Io)?;
        keep_running().map_err(sqlite::Error::Io)?;
        let head = authority
            .publish_restore(caller, request.session, request.scope, || {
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
