use vault_core::storage::{
    envelope::{CollectionKey, ENVELOPE_BYTES},
    manifest::{ManifestId, Target},
    sqlite::{Head, Store},
};
use vault_protocol::ResourceId;

use crate::{
    auth::ledger::{self, DurableAssertion, Ledger, catalog::Resource},
    coordinator::PublishError,
    documents::provision::SetupAuthorization,
};

use super::{
    Folder, FolderSource, Inventory, Item, MigrationApproval, StageError, resume::prepare_folder,
};

/// Publish the approved initial folder tree. A fresh attempt can complete an
/// interrupted catalog commit from the same authenticated first root.
pub fn migrate_folder<S: FolderSource>(
    ledger: &mut Ledger,
    store: &mut Store,
    credential: DurableAssertion,
    inventory: &Inventory,
    source: &S,
    approval: MigrationApproval<'_>,
) -> Result<Head, StageError<S::Error>> {
    let prepared = prepare_folder(ledger, store, credential, inventory, source, approval)?;
    let SetupAuthorization {
        authority,
        attempt,
        execution,
    } = approval.authorization;
    let current = || authority.require_setup(attempt, execution).is_ok();
    let mut catalog = FolderCatalog {
        store,
        key: &prepared.key,
        envelope: prepared.setup.credential_envelope,
        current: &current,
        routes: Vec::new(),
        marker_inventory: prepared
            .first_head
            .is_none()
            .then_some(prepared.setup.inventory),
        markers: Vec::new(),
    };
    if !prepared.catalog_published {
        catalog.collect(prepared.root, inventory.root(), &mut Vec::new())?;
    }
    let FolderCatalog {
        routes, markers, ..
    } = catalog;
    let head = match prepared.first_head {
        Some(head) => head,
        None => {
            let commit = store
                .prepare_folder_publication(&prepared.key, prepared.root, &markers, &current)
                .map_err(|error| match error {
                    vault_core::storage::sqlite::Error::MaintenanceCancelled => {
                        StageError::Cancelled
                    }
                    error => StageError::Storage(error),
                })?;
            authority
                .commit_setup_step(attempt, execution, || commit.publish())
                .map_err(|error| match error {
                    PublishError::Authority(error) => StageError::Authority(error),
                    PublishError::Storage(error) => StageError::Storage(error),
                })?
        }
    };
    ledger
        .finish_folder_publication(
            prepared.key.identity(),
            &prepared.setup,
            prepared.root,
            routes,
            |tx| {
                authority
                    .commit_setup(attempt, execution, || tx.commit())
                    .map_err(|error| match error {
                        PublishError::Authority(error) => ledger::Error::Authority(error),
                        PublishError::Storage(error) => ledger::Error::DurabilityUnknown(error),
                    })
            },
        )
        .map_err(StageError::Ledger)?;
    Ok(head)
}

struct FolderCatalog<'a> {
    store: &'a Store,
    key: &'a CollectionKey,
    envelope: [u8; ENVELOPE_BYTES],
    current: &'a dyn Fn() -> bool,
    routes: Vec<(ResourceId, Resource)>,
    marker_inventory: Option<[u8; 32]>,
    markers: Vec<ManifestId>,
}

impl FolderCatalog<'_> {
    fn collect<E>(
        &mut self,
        root: ManifestId,
        folder: &Folder,
        directories: &mut Vec<[u8; 16]>,
    ) -> Result<(), StageError<E>> {
        if !(self.current)() {
            return Err(StageError::Cancelled);
        }
        let entries = self
            .store
            .read_directory(self.key, root)
            .map_err(StageError::Storage)?;
        if entries.len() != folder.entries.len() {
            return Err(StageError::ContentMismatch);
        }
        for (entry, expected) in entries.into_iter().zip(&folder.entries) {
            if !(self.current)() {
                return Err(StageError::Cancelled);
            }
            if entry.name != expected.name {
                return Err(StageError::ContentMismatch);
            }
            match (entry.target, &expected.item) {
                (Target::Directory(child), Item::Folder(folder)) => {
                    if child.directory == root.directory || directories.contains(&child.directory) {
                        return Err(StageError::ContentMismatch);
                    }
                    directories.push(child.directory);
                    self.collect(child, folder, directories)?;
                    directories.pop();
                }
                (
                    Target::File { object, length, .. },
                    Item::File {
                        length: expected,
                        identity,
                        ..
                    },
                ) if length == *expected => {
                    if let Some(inventory) = self.marker_inventory {
                        self.markers.push(
                            self.key
                                .migration_file_stage_id(inventory, identity.volume, identity.file)
                                .map_err(StageError::Envelope)?,
                        );
                    }
                    self.routes.push((
                        object,
                        Resource {
                            name: entry.name,
                            directories: directories.clone(),
                            collection: self.key.identity(),
                            envelope: self.envelope,
                        },
                    ));
                }
                _ => return Err(StageError::ContentMismatch),
            }
        }
        Ok(())
    }
}
