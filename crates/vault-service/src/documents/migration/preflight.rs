use std::io;

use vault_core::storage::{
    envelope::{self, CollectionKey, recovery::UnlockedPackage},
    manifest::{self, EntryKind, ManifestId},
    object,
    sqlite::{self, QuotaLimits, ROOT_COMMIT_BYTES, Store},
};

use crate::auth::ledger::CollectionRecoveryRecord;

use super::{Folder, Inventory, Item, stage::CompletedStage};

#[cfg(windows)]
#[allow(unsafe_code)]
mod windows;
#[cfg(windows)]
pub use windows::available_space;

/// The service supplies the configured recovery record, measures space on
/// the actual destination volume, and sets a reserve for filesystem and
/// journal overhead and other durable operations.
pub struct Preflight<'a> {
    pub recovery: CollectionRecoveryRecord,
    pub package: &'a UnlockedPackage,
    pub available_space: &'a dyn Fn(&Store) -> io::Result<u64>,
    pub reserve_bytes: u64,
}

#[derive(Debug)]
pub enum PreflightError {
    RecoveryIdentity,
    RecoveryEnvelope(envelope::Error),
    RecoveryVerification(manifest::Error),
    Object(object::Error),
    Manifest(manifest::Error),
    SizeOverflow,
    Storage(sqlite::Error),
    SpaceProbe(io::Error),
    InsufficientSpace { required: u64, available: u64 },
}

impl Preflight<'_> {
    pub(super) fn check_remaining(
        &self,
        store: &Store,
        inventory: &Inventory,
        complete: Option<&CompletedStage>,
    ) -> Result<(), PreflightError> {
        check_remaining_capacity(
            store,
            inventory,
            complete,
            self.available_space,
            self.reserve_bytes,
        )
    }

    pub(super) fn check_resume(
        &self,
        store: &Store,
        key: &CollectionKey,
    ) -> Result<(), PreflightError> {
        self.verify_recovery(key)?;
        check_capacity(store, ROOT_CHARGE, self.available_space, self.reserve_bytes)
    }

    pub(super) fn verify_recovery(&self, key: &CollectionKey) -> Result<(), PreflightError> {
        let recipient = self.package.recipient_key();
        if recipient.identity() != self.recovery.recipient {
            return Err(PreflightError::RecoveryIdentity);
        }
        let scope = key.identity();
        let recovered = recipient
            .unwrap_collection(scope, &self.recovery.envelope)
            .map_err(PreflightError::RecoveryEnvelope)?;
        let proof_id = ManifestId {
            directory: scope.collection,
            revision: scope.key_id,
        };
        // Use the existing authenticated manifest format to prove both
        // capabilities refer to the same collection key, without storing
        // the proof or comparing secret bytes directly.
        let proof =
            manifest::seal(key, proof_id, &[]).map_err(PreflightError::RecoveryVerification)?;
        manifest::open(&recovered, proof_id, &proof)
            .map_err(PreflightError::RecoveryVerification)?;
        Ok(())
    }
}

#[cfg(windows)]
pub(crate) fn check_inventory_capacity(
    store: &Store,
    inventory: &Inventory,
    available_space: &dyn Fn(&Store) -> io::Result<u64>,
    reserve_bytes: u64,
) -> Result<(), PreflightError> {
    check_remaining_capacity(
        store,
        inventory,
        Some(&CompletedStage::default()),
        available_space,
        reserve_bytes,
    )
}

fn check_remaining_capacity(
    store: &Store,
    inventory: &Inventory,
    complete: Option<&CompletedStage>,
    available_space: &dyn Fn(&Store) -> io::Result<u64>,
    reserve_bytes: u64,
) -> Result<(), PreflightError> {
    let mut charges = ROOT_CHARGE;
    count_folder(inventory.root(), complete, &mut charges)?;
    check_capacity(store, charges, available_space, reserve_bytes)
}

fn check_capacity(
    store: &Store,
    charges: QuotaLimits,
    available_space: &dyn Fn(&Store) -> io::Result<u64>,
    reserve_bytes: u64,
) -> Result<(), PreflightError> {
    store
        .quota_usage()
        .and_then(|usage| usage.require_capacity(charges))
        .map_err(PreflightError::Storage)?;
    let required = charges
        .object_bytes
        .checked_add(charges.manifest_bytes)
        .and_then(|size| size.checked_add(charges.commit_bytes))
        .and_then(|size| size.checked_add(reserve_bytes))
        .ok_or(PreflightError::SizeOverflow)?;
    let available = available_space(store).map_err(PreflightError::SpaceProbe)?;
    if available < required {
        return Err(PreflightError::InsufficientSpace {
            required,
            available,
        });
    }
    Ok(())
}

const ROOT_CHARGE: QuotaLimits = QuotaLimits {
    object_bytes: 0,
    manifest_bytes: 0,
    commit_bytes: ROOT_COMMIT_BYTES,
};

fn count_folder(
    folder: &Folder,
    complete: Option<&CompletedStage>,
    charges: &mut QuotaLimits,
) -> Result<(), PreflightError> {
    if complete.is_some_and(|state| state.directories.contains(&folder.identity)) {
        return Ok(());
    }
    let length = manifest::sealed_length(folder.entries.iter().map(|entry| {
        (
            &entry.name,
            match entry.item {
                Item::Folder(_) => EntryKind::Directory,
                Item::File { .. } => EntryKind::DatedFile,
            },
        )
    }))
    .map_err(PreflightError::Manifest)?;
    charges.manifest_bytes = charges
        .manifest_bytes
        .checked_add(length)
        .ok_or(PreflightError::SizeOverflow)?;
    for entry in &folder.entries {
        match &entry.item {
            Item::Folder(child) => count_folder(child, complete, charges)?,
            Item::File {
                identity, length, ..
            } => {
                if complete.is_some_and(|state| state.files.contains_key(identity)) {
                    continue;
                }
                let bytes = object::sealed_length(*length).map_err(PreflightError::Object)?;
                charges.object_bytes = charges
                    .object_bytes
                    .checked_add(bytes)
                    .ok_or(PreflightError::SizeOverflow)?;
                if complete.is_some() {
                    let checkpoint = manifest::sealed_length([(&entry.name, EntryKind::DatedFile)])
                        .map_err(PreflightError::Manifest)?;
                    charges.manifest_bytes = charges
                        .manifest_bytes
                        .checked_add(checkpoint)
                        .ok_or(PreflightError::SizeOverflow)?;
                }
            }
        }
    }
    Ok(())
}
