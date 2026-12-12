use std::{collections::BTreeMap, io};

use rusqlite::Transaction;
use vault_core::storage::{
    envelope::{CollectionKey, recovery::UnlockedPackage},
    manifest::{ManifestId, Target},
    sqlite::{Head, Store},
};
use vault_protocol::ResourceId;

use crate::{
    auth::ledger::{
        self, CollectionRecoveryRecord, CollectionSetup, DurableAssertion, FolderCheckpoint, Ledger,
    },
    coordinator::{PublishError, SetupScope},
    documents::provision::SetupAuthorization,
};

use super::{
    Folder, FolderSource, Inventory, Item, Preflight, ResourceMap, SourceIdentity, StageError,
    stage::{StagingPlan, stage_mapped_folder, verify_file_digest},
};

#[derive(Clone, Copy)]
pub struct MigrationApproval<'a> {
    pub authorization: SetupAuthorization<'a>,
    pub package: &'a UnlockedPackage,
    pub available_space: &'a dyn Fn(&Store) -> io::Result<u64>,
    pub reserve_bytes: u64,
    pub resources: &'a ResourceMap,
    pub file_verified: &'a dyn Fn(),
}

/// Use the same approved source inventory and envelopes across retries.
/// Each call requires a fresh durably accepted assertion. A verified root
/// is recorded for reuse without publishing it.
pub fn stage_or_resume_folder<S: FolderSource>(
    ledger: &mut Ledger,
    store: &mut Store,
    credential: DurableAssertion,
    inventory: &Inventory,
    source: &S,
    approval: MigrationApproval<'_>,
) -> Result<ManifestId, StageError<S::Error>> {
    prepare_folder(ledger, store, credential, inventory, source, approval)
        .map(|prepared| prepared.root)
}

pub(super) struct PreparedFolder {
    pub setup: CollectionSetup,
    pub key: CollectionKey,
    pub root: ManifestId,
    pub first_head: Option<Head>,
    pub catalog_published: bool,
}

pub(super) fn prepare_folder<S: FolderSource>(
    ledger: &mut Ledger,
    store: &mut Store,
    credential: DurableAssertion,
    inventory: &Inventory,
    source: &S,
    approval: MigrationApproval<'_>,
) -> Result<PreparedFolder, StageError<S::Error>> {
    let MigrationApproval {
        authorization,
        package,
        available_space,
        reserve_bytes,
        resources,
        file_verified,
    } = approval;
    let SetupAuthorization {
        authority,
        attempt,
        execution,
    } = authorization;
    authority
        .require_setup(attempt, execution)
        .map_err(StageError::Authority)?;
    let recipient = credential.recipient();
    let recovery = package.recipient_key();
    let scope = attempt.scope().collection;
    let expected = SetupScope {
        collection: scope,
        credential: recipient.record_id,
        recovery: recovery.identity(),
        inventory: attempt.scope().inventory,
    };
    if expected != attempt.scope()
        || !inventory.matches_fingerprint(expected.inventory)
        || recipient.vault != scope.vault
        || recipient.principal != execution.principal
        || credential.challenge() != attempt.challenge()
    {
        return Err(StageError::InvalidBinding);
    }
    let mapped = resources
        .resolve(inventory, expected.inventory)
        .ok_or(StageError::ResourceMapping)?;
    let binding = resources.checkpoint_binding(expected.inventory);
    let credential = credential
        .into_recipient_key()
        .map_err(StageError::Envelope)?;
    let checkpoint = match ledger
        .folder_checkpoint(scope)
        .map_err(StageError::Ledger)?
    {
        Some(checkpoint) => checkpoint,
        None => {
            for &resource in mapped.values() {
                ledger
                    .require_unused_resource(resource)
                    .map_err(StageError::Ledger)?;
            }
            let key = CollectionKey::generate(scope).map_err(StageError::Envelope)?;
            if store.head(&key).map_err(StageError::Storage)?.is_some() {
                return Err(StageError::ExistingCollection);
            }
            let setup = CollectionSetup {
                credential: recipient,
                credential_envelope: credential
                    .wrap_collection(&key)
                    .map_err(StageError::Envelope)?,
                recovery: CollectionRecoveryRecord {
                    recipient: recovery.identity(),
                    envelope: recovery
                        .wrap_collection(&key)
                        .map_err(StageError::Envelope)?,
                },
                inventory: binding,
            };
            ledger
                .initialize_folder_checkpoint(scope, &setup, |tx| commit_step(authorization, tx))
                .map_err(StageError::Ledger)?;
            FolderCheckpoint {
                setup,
                root: None,
                published: false,
            }
        }
    };
    let setup = checkpoint.setup;
    if setup.credential != recipient
        || setup.recovery.recipient != recovery.identity()
        || setup.inventory != binding
    {
        return Err(StageError::Ledger(ledger::Error::CollectionSetupConflict));
    }
    let key = credential
        .unwrap_collection(scope, &setup.credential_envelope)
        .map_err(StageError::Envelope)?;
    let preflight = Preflight {
        recovery: setup.recovery,
        package,
        available_space,
        reserve_bytes,
    };
    let current = || authority.require_setup(attempt, execution).is_ok();
    let (root, first_head) = match checkpoint.root {
        Some(root) => {
            let first_head = match store.head(&key).map_err(StageError::Storage)? {
                None if checkpoint.published => return Err(StageError::ContentMismatch),
                None => {
                    preflight
                        .check_resume(store, &key)
                        .map_err(StageError::Preflight)?;
                    None
                }
                Some(head) => {
                    let first = if head.sequence == 1 {
                        head
                    } else if checkpoint.published {
                        store.head_at(&key, 1).map_err(StageError::Storage)?
                    } else {
                        return Err(StageError::ExistingCollection);
                    };
                    if first.root != root {
                        return Err(StageError::ContentMismatch);
                    }
                    preflight
                        .verify_recovery(&key)
                        .map_err(StageError::Preflight)?;
                    Some(first)
                }
            };
            verify_staged(
                store,
                &key,
                root,
                inventory.root(),
                &current,
                &mapped,
                file_verified,
            )?;
            let scanned = source.rescan(&current).map_err(StageError::Source)?;
            if scanned.fingerprint() != inventory.fingerprint() {
                return Err(StageError::InventoryMismatch);
            }
            (root, first_head)
        }
        None => (
            stage_mapped_folder(
                store,
                &key,
                inventory,
                source,
                &preflight,
                current,
                StagingPlan {
                    approved: expected.inventory,
                    resources: &mapped,
                    file_verified,
                    checkpoint: Some(binding),
                },
            )?,
            None,
        ),
    };
    ledger
        .finish_folder_staging(scope, &setup, root, |tx| commit_step(authorization, tx))
        .map_err(StageError::Ledger)?;
    Ok(PreparedFolder {
        setup,
        key,
        root,
        first_head,
        catalog_published: checkpoint.published,
    })
}

fn commit_step(
    authorization: SetupAuthorization<'_>,
    tx: Transaction<'_>,
) -> Result<(), ledger::Error> {
    let SetupAuthorization {
        authority,
        attempt,
        execution,
    } = authorization;
    authority
        .commit_setup_step(attempt, execution, || tx.commit())
        .map_err(|error| match error {
            PublishError::Authority(error) => ledger::Error::Authority(error),
            PublishError::Storage(error) => ledger::Error::DurabilityUnknown(error),
        })
}

pub(super) fn verify_staged<E>(
    store: &Store,
    key: &CollectionKey,
    root: ManifestId,
    folder: &Folder,
    current: &dyn Fn() -> bool,
    resources: &BTreeMap<SourceIdentity, ResourceId>,
    file_verified: &dyn Fn(),
) -> Result<(), StageError<E>> {
    if !current() {
        return Err(StageError::Cancelled);
    }
    let manifest = store
        .read_directory(key, root)
        .map_err(StageError::Storage)?;
    if manifest.len() != folder.entries.len() {
        return Err(StageError::ContentMismatch);
    }
    for (actual, expected) in manifest.iter().zip(&folder.entries) {
        if !current() {
            return Err(StageError::Cancelled);
        }
        if actual.name != expected.name {
            return Err(StageError::ContentMismatch);
        }
        match (&actual.target, &expected.item) {
            (Target::Directory(child), Item::Folder(folder)) => verify_staged(
                store,
                key,
                *child,
                folder,
                current,
                resources,
                file_verified,
            )?,
            (
                Target::File { length, object, .. },
                Item::File {
                    length: expected,
                    identity,
                    sha256,
                    ..
                },
            ) if length == expected => {
                if resources
                    .get(identity)
                    .is_some_and(|resource| resource != object)
                {
                    return Err(StageError::ResourceMapping);
                }
                verify_file_digest(
                    |output| store.read_object(key, &actual.target, output),
                    *sha256,
                    current,
                )?;
                file_verified();
            }
            _ => return Err(StageError::ContentMismatch),
        }
    }
    Ok(())
}
