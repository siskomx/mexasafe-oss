//! Authenticated key envelopes and verified staging root for folder migration.

use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use vault_core::storage::{
    envelope::{CollectionIdentity, RecipientKind},
    manifest::ManifestId,
};
use vault_protocol::ResourceId;

#[cfg(any(windows, test))]
use crate::coordinator::SetupScope;
#[cfg(any(windows, test))]
use vault_core::policy::PrincipalId;

use super::{
    CollectionSetup, Error, Ledger, LedgerKey, catalog, collection_recovery, collection_setup,
    read,
    record::{MAX_SEALED_RECORD, open_payload, seal_payload},
};

pub(super) const SCHEMA: &str = "
    CREATE TABLE folder_migration(
        collection BLOB NOT NULL CHECK(length(collection)=16),
        key_id BLOB NOT NULL CHECK(length(key_id)=16),
        body BLOB NOT NULL,
        PRIMARY KEY(collection, key_id)
    ) STRICT, WITHOUT ROWID;
";
const HEADER: [u8; 8] = *b"MXFMIG\0\x01";

pub(crate) struct FolderCheckpoint {
    pub setup: CollectionSetup,
    pub root: Option<ManifestId>,
    pub published: bool,
}

#[cfg(any(windows, test))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum FolderMigrationStatus {
    NoCheckpoint,
    RetryRequired,
    StagedVerified,
    Published(ManifestId),
}

impl Ledger {
    #[cfg(any(windows, test))]
    pub(crate) fn folder_is_published(&self, scope: SetupScope) -> Result<bool, Error> {
        let tx = self.connection.unchecked_transaction()?;
        let Some(checkpoint) = load(&tx, &self.key, scope.collection)? else {
            return Ok(false);
        };
        if checkpoint.setup.inventory != scope.inventory
            || checkpoint.setup.recovery.recipient != scope.recovery
        {
            return Err(Error::CollectionSetupConflict);
        }
        if !checkpoint.published {
            return Ok(false);
        }
        if collection_recovery::read(&tx, &self.key, scope.collection)?
            != Some(checkpoint.setup.recovery)
        {
            return Err(Error::InvalidRecord);
        }
        tx.commit()?;
        Ok(true)
    }

    #[cfg(any(windows, test))]
    pub(crate) fn folder_migration_status(
        &self,
        scope: SetupScope,
        operator: PrincipalId,
    ) -> Result<FolderMigrationStatus, Error> {
        match self.checked_folder_checkpoint(scope, operator)? {
            None => Ok(FolderMigrationStatus::NoCheckpoint),
            Some(checkpoint) if checkpoint.published => Ok(FolderMigrationStatus::Published(
                checkpoint.root.ok_or(Error::InvalidRecord)?,
            )),
            Some(checkpoint) if checkpoint.root.is_some() => {
                Ok(FolderMigrationStatus::StagedVerified)
            }
            Some(_) => Ok(FolderMigrationStatus::RetryRequired),
        }
    }

    #[cfg(windows)]
    pub(crate) fn published_folder_envelope(
        &self,
        scope: SetupScope,
        operator: PrincipalId,
    ) -> Result<Option<[u8; vault_core::storage::envelope::ENVELOPE_BYTES]>, Error> {
        self.checked_folder_checkpoint(scope, operator)
            .map(|checkpoint| {
                checkpoint
                    .filter(|record| record.published)
                    .map(|record| record.setup.credential_envelope)
            })
    }

    #[cfg(any(windows, test))]
    fn checked_folder_checkpoint(
        &self,
        scope: SetupScope,
        operator: PrincipalId,
    ) -> Result<Option<FolderCheckpoint>, Error> {
        let tx = self.connection.unchecked_transaction()?;
        let checkpoint = self.checked_folder_checkpoint_on(&tx, scope, operator)?;
        tx.commit()?;
        Ok(checkpoint)
    }

    #[cfg(any(windows, test))]
    pub(super) fn checked_folder_checkpoint_on(
        &self,
        connection: &Connection,
        scope: SetupScope,
        operator: PrincipalId,
    ) -> Result<Option<FolderCheckpoint>, Error> {
        if scope.collection.vault != self.key.vault {
            return Err(Error::WrongVault);
        }
        let (_, state) = read(connection, &self.key, scope.credential)?;
        if state.revoked {
            return Err(Error::Revoked);
        }
        if state.record.recipient.principal != operator {
            return Err(Error::ApprovalMismatch);
        }
        let checkpoint = load(connection, &self.key, scope.collection)?;
        if let Some(record) = &checkpoint {
            if record.setup.credential != state.record.recipient
                || record.setup.recovery.recipient != scope.recovery
                || record.setup.inventory != scope.inventory
            {
                return Err(Error::CollectionSetupConflict);
            }
            if record.published
                && (record.root.is_none()
                    || collection_recovery::read(connection, &self.key, scope.collection)?
                        != Some(record.setup.recovery))
            {
                return Err(Error::InvalidRecord);
            }
        }
        Ok(checkpoint)
    }

    pub(crate) fn folder_checkpoint(
        &self,
        scope: CollectionIdentity,
    ) -> Result<Option<FolderCheckpoint>, Error> {
        load(&self.connection, &self.key, scope)
    }

    pub(crate) fn initialize_folder_checkpoint(
        &mut self,
        scope: CollectionIdentity,
        setup: &CollectionSetup,
        commit: impl FnOnce(Transaction<'_>) -> Result<(), Error>,
    ) -> Result<(), Error> {
        if setup.credential.vault != scope.vault
            || setup.credential.kind != RecipientKind::Credential
            || setup.recovery.recipient.vault != scope.vault
            || setup.recovery.recipient.kind != RecipientKind::Recovery
        {
            return Err(Error::InvalidRecord);
        }
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        require_live(&tx, &self.key, setup)?;
        if collection_setup::load(&tx, &self.key, scope)?.is_some()
            || collection_recovery::read(&tx, &self.key, scope)?.is_some()
            || load(&tx, &self.key, scope)?.is_some()
        {
            return Err(Error::CollectionSetupConflict);
        }
        let body = seal_payload(&self.key, HEADER, &context(scope), setup.encode())?;
        tx.execute(
            "INSERT INTO folder_migration VALUES(?1,?2,?3)",
            params![scope.collection.as_slice(), scope.key_id.as_slice(), body],
        )?;
        commit(tx)
    }

    pub(crate) fn finish_folder_staging(
        &mut self,
        scope: CollectionIdentity,
        setup: &CollectionSetup,
        root: ManifestId,
        commit: impl FnOnce(Transaction<'_>) -> Result<(), Error>,
    ) -> Result<(), Error> {
        if root.directory == [0; 16] || root.revision == [0; 16] {
            return Err(Error::InvalidRecord);
        }
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        require_live(&tx, &self.key, setup)?;
        let stored = load(&tx, &self.key, scope)?.ok_or(Error::CollectionSetupConflict)?;
        if stored.setup != *setup || stored.root.is_some_and(|existing| existing != root) {
            return Err(Error::CollectionSetupConflict);
        }
        if stored.root.is_none() {
            write_root(&tx, &self.key, scope, setup, root, false)?;
        }
        commit(tx)
    }

    pub(crate) fn finish_folder_publication(
        &mut self,
        scope: CollectionIdentity,
        setup: &CollectionSetup,
        root: ManifestId,
        routes: Vec<(ResourceId, catalog::Resource)>,
        commit: impl FnOnce(Transaction<'_>) -> Result<(), Error>,
    ) -> Result<(), Error> {
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        require_live(&tx, &self.key, setup)?;
        let stored = load(&tx, &self.key, scope)?.ok_or(Error::CollectionSetupConflict)?;
        if stored.setup != *setup || stored.root != Some(root) {
            return Err(Error::CollectionSetupConflict);
        }
        if !stored.published {
            collection_recovery::insert(&tx, &self.key, scope, setup.recovery)?;
            for (id, entry) in routes {
                if id.0 == [0; 16]
                    || entry.collection != scope
                    || entry.envelope != setup.credential_envelope
                {
                    return Err(Error::InvalidRecord);
                }
                catalog::require_unused_resource(&tx, id)?;
                catalog::insert_initial(
                    &tx,
                    &self.key,
                    id,
                    setup.credential.record_id,
                    entry,
                    catalog::RouteAuthority::Owner,
                )?;
            }
            write_root(&tx, &self.key, scope, setup, root, true)?;
        }
        commit(tx)
    }
}

pub(super) fn write_root(
    connection: &Connection,
    key: &LedgerKey,
    scope: CollectionIdentity,
    setup: &CollectionSetup,
    root: ManifestId,
    published: bool,
) -> Result<(), Error> {
    let mut plaintext = setup.encode();
    plaintext.extend(root.directory);
    plaintext.extend(root.revision);
    if published {
        plaintext.push(1);
    }
    let body = seal_payload(key, HEADER, &context(scope), plaintext)?;
    if connection.execute(
        "UPDATE folder_migration SET body=?3 WHERE collection=?1 AND key_id=?2",
        params![scope.collection.as_slice(), scope.key_id.as_slice(), body],
    )? != 1
    {
        return Err(Error::CollectionSetupConflict);
    }
    Ok(())
}

pub(super) fn load(
    connection: &Connection,
    key: &LedgerKey,
    scope: CollectionIdentity,
) -> Result<Option<FolderCheckpoint>, Error> {
    if scope.vault != key.vault {
        return Err(Error::WrongVault);
    }
    let sealed: Option<Vec<u8>> = connection
        .query_row(
            "SELECT substr(body,1,?3) FROM folder_migration WHERE collection=?1 AND key_id=?2",
            params![
                scope.collection.as_slice(),
                scope.key_id.as_slice(),
                MAX_SEALED_RECORD as i64 + 1
            ],
            |row| row.get(0),
        )
        .optional()?;
    sealed
        .map(|body| {
            let plaintext = open_payload(key, HEADER, &context(scope), &body)?;
            let (setup, tail) = plaintext
                .split_at_checked(CollectionSetup::PAYLOAD_BYTES)
                .ok_or(Error::InvalidRecord)?;
            let setup = CollectionSetup::decode(scope, setup)?;
            let (root, published) = if tail.is_empty() {
                (None, false)
            } else {
                let (directory, revision) = tail.split_first_chunk().ok_or(Error::InvalidRecord)?;
                let (revision, marker) =
                    revision.split_first_chunk().ok_or(Error::InvalidRecord)?;
                let published = match marker {
                    [] => false,
                    [1] => true,
                    _ => return Err(Error::InvalidRecord),
                };
                if *directory == [0; 16] || *revision == [0; 16] {
                    return Err(Error::InvalidRecord);
                }
                (
                    Some(ManifestId {
                        directory: *directory,
                        revision: *revision,
                    }),
                    published,
                )
            };
            Ok(FolderCheckpoint {
                setup,
                root,
                published,
            })
        })
        .transpose()
}

fn require_live(
    connection: &Connection,
    key: &LedgerKey,
    setup: &CollectionSetup,
) -> Result<(), Error> {
    let (_, enrolled) = read(connection, key, setup.credential.record_id)?;
    if enrolled.revoked {
        return Err(Error::Revoked);
    }
    if enrolled.record.recipient != setup.credential {
        return Err(Error::ApprovalMismatch);
    }
    Ok(())
}

fn context(scope: CollectionIdentity) -> [u8; 56] {
    let mut aad = [0; 56];
    aad[..8].copy_from_slice(&HEADER);
    aad[8..24].copy_from_slice(&scope.vault.0);
    aad[24..40].copy_from_slice(&scope.collection);
    aad[40..].copy_from_slice(&scope.key_id);
    aad
}
