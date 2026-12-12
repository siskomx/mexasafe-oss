//! Publish a dedicated root through the encrypted folder setup transaction.

use std::io;

use sha2::{Digest, Sha256};
use vault_core::storage::{
    envelope::recovery::UnlockedPackage,
    sqlite::{Head, Store},
};

use crate::{
    auth::ledger::{DurableAssertion, Ledger},
    coordinator::SetupScope,
    documents::migration::{
        FileSource, Folder, FolderSource, Inventory, MigrationApproval, ResourceMap,
        SourceIdentity, StageError, migrate_folder,
    },
};

use super::{ConfiguredImport, SetupAuthorization};

struct EmptyRoot {
    identity: SourceIdentity,
    binding: [u8; 32],
}

impl EmptyRoot {
    fn new(configured: &ConfiguredImport) -> Self {
        let mut digest = Sha256::new();
        digest.update(b"Mexasafe empty dedicated root v1");
        digest.update(configured.collection.vault.0);
        digest.update(configured.collection.collection);
        digest.update(configured.collection.key_id);
        digest.update(configured.resource.0);
        Self {
            // This is an internal inventory identity, independent of Windows
            // source paths, file IDs, and volume discovery.
            identity: SourceIdentity {
                volume: u64::MAX,
                file: configured.resource.0,
            },
            binding: digest.finalize().into(),
        }
    }

    fn inventory(&self) -> Result<Inventory, StageError<()>> {
        Inventory::new(Folder {
            identity: self.identity,
            access_digest: Some(self.binding),
            entries: Vec::new(),
        })
        .map_err(|_| StageError::InvalidBinding)
    }
}

impl FolderSource for EmptyRoot {
    type Reader = io::Empty;
    type Error = ();

    fn open_file(&self, _: FileSource<'_>) -> Result<Self::Reader, Self::Error> {
        Err(())
    }

    fn rescan(&self, current: &dyn Fn() -> bool) -> Result<Inventory, Self::Error> {
        if !current() {
            return Err(());
        }
        self.inventory().map_err(|_| ())
    }
}

impl ConfiguredImport {
    pub fn empty_root_scope(&self) -> Result<SetupScope, StageError<()>> {
        let inventory = EmptyRoot::new(self).inventory()?;
        Ok(self.root_scope(&inventory))
    }

    fn root_scope(&self, inventory: &Inventory) -> SetupScope {
        SetupScope {
            collection: self.collection,
            credential: self.credential,
            recovery: self.recovery,
            inventory: inventory.fingerprint(),
        }
    }
}

type SpaceCheck<'a> = (&'a dyn Fn(&Store) -> io::Result<u64>, u64);

/// Publish the empty encrypted manifest and recovery record for the assigned
/// root. A retry finishes the same checkpoint without replacing the root.
pub fn initialize_empty_root(
    ledger: &mut Ledger,
    store: &mut Store,
    credential: DurableAssertion,
    package: &UnlockedPackage,
    configured: &ConfiguredImport,
    authorization: SetupAuthorization<'_>,
    space: SpaceCheck<'_>,
) -> Result<Head, StageError<()>> {
    let source = EmptyRoot::new(configured);
    let inventory = source.inventory()?;
    if authorization.attempt.is_database()
        || authorization.attempt.scope() != configured.root_scope(&inventory)
        || authorization.execution.principal != configured.operator
        || store.scope() != configured.collection
    {
        return Err(StageError::InvalidBinding);
    }
    let (available_space, reserve_bytes) = space;
    migrate_folder(
        ledger,
        store,
        credential,
        &inventory,
        &source,
        MigrationApproval {
            authorization,
            package,
            available_space,
            reserve_bytes,
            resources: &ResourceMap::default(),
            file_verified: &|| {},
        },
    )
}
