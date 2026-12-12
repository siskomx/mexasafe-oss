//! Capture an authenticated file version using a service-owned catalog route.

use vault_core::storage::{manifest::Target, object::Snapshot};
use vault_protocol::{ResourceId, VersionId};

use super::{CollectionKey, DocumentError, Store, locate_collection_file};
use crate::auth::ledger::catalog::Resource;

#[cfg(windows)]
pub(crate) struct HostedSnapshot {
    pub version: VersionId,
    pub length: u32,
    pub content: Snapshot,
    pub host_limit: u32,
}

pub(crate) fn capture(
    store: &Store,
    key: &CollectionKey,
    resource: ResourceId,
    route: &Resource,
    limit: u32,
    capture_object: impl FnOnce(&Target) -> Result<Snapshot, vault_core::storage::sqlite::Error>,
) -> Result<(VersionId, u32, Snapshot), DocumentError> {
    if key.identity() != route.collection {
        return Err(DocumentError::WrongVault);
    }
    let location = locate_collection_file(
        store,
        key,
        route.collection.vault,
        resource,
        &route.directories,
    )?;
    let entry = &location.entries[location.file];
    if entry.name != route.name {
        return Err(DocumentError::InvalidLocation);
    }
    let Target::File {
        version, length, ..
    } = entry.target
    else {
        return Err(DocumentError::MissingDocument);
    };
    if length > u64::from(limit) {
        return Err(DocumentError::TooLarge);
    }
    let snapshot = capture_object(&entry.target)?;
    Ok((version, length as u32, snapshot))
}
