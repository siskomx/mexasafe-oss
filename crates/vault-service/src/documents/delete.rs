//! Remove one active file entry while keeping immutable predecessor roots.

use std::io;

use vault_core::storage::{
    envelope::CollectionKey,
    manifest::Target,
    sqlite::{self, Head, Store},
};
use vault_protocol::{SessionId, VersionId};

use crate::{
    coordinator::{Coordinator, DeleteScope, DocumentTarget, PublishError},
    sessions::{ExecutionIdentity, RevokeReason},
};

use super::{DocumentError, Location, locate_file, stage_changed_route};

pub struct Request<'a> {
    pub session: SessionId,
    pub scope: DeleteScope,
    pub directories: &'a [[u8; 16]],
}

/// Publish a new current root that omits the approved resource. Removal leaves
/// the earlier encrypted objects and manifests available to retained history.
pub fn delete_current(
    authority: &Coordinator,
    store: &mut Store,
    key: &CollectionKey,
    caller: ExecutionIdentity,
    request: Request<'_>,
    keep_running: impl FnMut() -> io::Result<()>,
) -> Result<Head, DocumentError> {
    delete_current_with_commit(
        authority,
        store,
        key,
        caller,
        request,
        keep_running,
        |_, _| Ok(()),
    )
}

pub(crate) fn delete_current_with_commit(
    authority: &Coordinator,
    store: &mut Store,
    key: &CollectionKey,
    caller: ExecutionIdentity,
    request: Request<'_>,
    mut keep_running: impl FnMut() -> io::Result<()>,
    before_publish: impl FnOnce(sqlite::CommitFingerprint, VersionId) -> io::Result<()>,
) -> Result<Head, DocumentError> {
    authority
        .authorize_delete(caller, request.session, request.scope)
        .map_err(DocumentError::Authority)?;
    let result = (|| {
        keep_running().map_err(sqlite::Error::Io)?;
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
        entries.remove(file);
        let write = store.begin_version_write()?;
        let root = stage_changed_route(&write, key, parents, leaf, &entries)?;
        let prepared = write.prepare(key, expected, root)?;
        keep_running().map_err(sqlite::Error::Io)?;
        before_publish(prepared.fingerprint(), request.scope.current).map_err(sqlite::Error::Io)?;
        keep_running().map_err(sqlite::Error::Io)?;
        authority
            .publish_delete(caller, request.session, request.scope, || {
                write.publish(prepared)
            })
            .map_err(|error| match error {
                PublishError::Authority(error) => DocumentError::Authority(error),
                PublishError::Storage(error) => DocumentError::Storage(error),
            })
    })();
    if result.is_err() {
        let _ = authority.revoke(request.session, RevokeReason::VerificationFailed);
    }
    result
}
