//! Encrypted resume record for an authorized first collection import.

use crate::coordinator::SetupScope;
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use vault_core::{
    policy::PrincipalId,
    storage::{
        envelope::{CollectionIdentity, ENVELOPE_BYTES, RecipientIdentity, RecipientKind},
        object::VersionId,
    },
};
use zeroize::Zeroizing;

use super::{
    CollectionRecoveryRecord, Error, Ledger, LedgerKey,
    catalog::SetupRoute,
    collection_recovery, read,
    record::{MAX_SEALED_RECORD, open_payload, seal_payload},
};

pub(super) const SCHEMA: &str = "
    CREATE TABLE collection_setup(
        collection BLOB NOT NULL CHECK(length(collection)=16),
        key_id BLOB NOT NULL CHECK(length(key_id)=16),
        body BLOB NOT NULL,
        completion BLOB,
        PRIMARY KEY(collection, key_id)
    ) STRICT, WITHOUT ROWID;
";
pub(super) const ADD_COMPLETION: &str = "ALTER TABLE collection_setup ADD COLUMN completion BLOB;";
const HEADER: [u8; 8] = *b"MXCSET\0\x01";
const COMPLETION_HEADER: [u8; 8] = *b"MXCDON\0\x01";
const RECIPIENT_BYTES: usize = 48;

#[derive(Eq, PartialEq)]
pub(crate) struct CollectionSetup {
    pub credential: RecipientIdentity,
    pub credential_envelope: [u8; ENVELOPE_BYTES],
    pub recovery: CollectionRecoveryRecord,
    pub inventory: [u8; 32],
}

pub(crate) struct ImportCompletion<'a> {
    pub route: SetupRoute,
    pub setup: &'a CollectionSetup,
    pub version: VersionId,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CollectionImportStatus {
    NoSetupRecord,
    RetryRequired,
    Committed(VersionId),
}

impl Ledger {
    /// Read the outcome recorded for the exact protected setup scope. A
    /// receipt establishes catalog publication at the time it was issued.
    pub fn first_import_status(
        &self,
        scope: SetupScope,
        operator: PrincipalId,
    ) -> Result<CollectionImportStatus, Error> {
        if scope.collection.vault != self.key.vault {
            return Err(Error::WrongVault);
        }
        let tx = self.connection.unchecked_transaction()?;
        let (_, state) = read(&tx, &self.key, scope.credential)?;
        if state.revoked {
            return Err(Error::Revoked);
        }
        if state.record.recipient.principal != operator {
            return Err(Error::ApprovalMismatch);
        }
        let result = match load(&tx, &self.key, scope.collection)? {
            None => CollectionImportStatus::NoSetupRecord,
            Some(setup) => {
                if setup.credential != state.record.recipient
                    || setup.recovery.recipient != scope.recovery
                    || setup.inventory != scope.inventory
                {
                    return Err(Error::CollectionSetupConflict);
                }
                match read_completion(&tx, &self.key, scope.collection, &setup)? {
                    Some(version) => CollectionImportStatus::Committed(version),
                    None => CollectionImportStatus::RetryRequired,
                }
            }
        };
        tx.commit()?;
        Ok(result)
    }

    pub(crate) fn collection_setup(
        &self,
        collection: CollectionIdentity,
    ) -> Result<Option<CollectionSetup>, Error> {
        load(&self.connection, &self.key, collection)
    }

    pub(crate) fn initialize_collection_setup(
        &mut self,
        collection: CollectionIdentity,
        setup: &CollectionSetup,
    ) -> Result<(), Error> {
        if setup.credential.vault != collection.vault
            || setup.credential.kind != RecipientKind::Credential
            || setup.recovery.recipient.vault != collection.vault
            || setup.recovery.recipient.kind != RecipientKind::Recovery
        {
            return Err(Error::InvalidRecord);
        }
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (_, state) = read(&tx, &self.key, setup.credential.record_id)?;
        if state.revoked {
            return Err(Error::Revoked);
        }
        if state.record.recipient != setup.credential {
            return Err(Error::ApprovalMismatch);
        }
        if let Some(existing) = load(&tx, &self.key, collection)? {
            return if existing == *setup {
                Ok(())
            } else {
                Err(Error::CollectionSetupConflict)
            };
        }
        if collection_recovery::read(&tx, &self.key, collection)?.is_some()
            || super::folder_migration::load(&tx, &self.key, collection)?.is_some()
        {
            return Err(Error::CollectionSetupConflict);
        }
        insert(&tx, &self.key, collection, setup)?;
        tx.commit().map_err(Error::DurabilityUnknown)
    }
}

pub(super) fn insert(
    connection: &Connection,
    key: &LedgerKey,
    collection: CollectionIdentity,
    setup: &CollectionSetup,
) -> Result<(), Error> {
    let body = seal_payload(key, HEADER, &context(collection), setup.encode())?;
    connection.execute(
        "INSERT INTO collection_setup(collection,key_id,body) VALUES(?1,?2,?3)",
        params![
            collection.collection.as_slice(),
            collection.key_id.as_slice(),
            body
        ],
    )?;
    Ok(())
}

/// Stage alongside initial catalog publication. Legacy imports without a
/// setup row keep their existing behavior and have no completion receipt.
pub(super) fn record_completion(
    connection: &Connection,
    key: &LedgerKey,
    collection: CollectionIdentity,
    expected: &CollectionSetup,
    version: VersionId,
) -> Result<(), Error> {
    let Some(setup) = load(connection, key, collection)? else {
        return Ok(());
    };
    if setup != *expected || version.0 == [0; 16] {
        return Err(Error::CollectionSetupConflict);
    }
    if let Some(published) = read_completion(connection, key, collection, &setup)? {
        return if published == version {
            Ok(())
        } else {
            Err(Error::CollectionSetupConflict)
        };
    }
    let body = seal_payload(
        key,
        COMPLETION_HEADER,
        &completion_context(collection, &setup),
        Zeroizing::new(version.0.to_vec()),
    )?;
    if connection.execute(
        "UPDATE collection_setup SET completion=?3 WHERE collection=?1 AND key_id=?2 AND completion IS NULL",
        params![collection.collection.as_slice(), collection.key_id.as_slice(), body],
    )? != 1 {
        return Err(Error::CollectionSetupConflict);
    }
    Ok(())
}

pub(super) fn read_completion(
    connection: &Connection,
    key: &LedgerKey,
    collection: CollectionIdentity,
    setup: &CollectionSetup,
) -> Result<Option<VersionId>, Error> {
    let sealed: Option<Vec<u8>> = connection.query_row(
        "SELECT substr(completion,1,?3) FROM collection_setup WHERE collection=?1 AND key_id=?2",
        params![
            collection.collection.as_slice(),
            collection.key_id.as_slice(),
            MAX_SEALED_RECORD as i64 + 1
        ],
        |row| row.get(0),
    )?;
    sealed
        .map(|body| {
            let plaintext = open_payload(
                key,
                COMPLETION_HEADER,
                &completion_context(collection, setup),
                &body,
            )?;
            let id: [u8; 16] = plaintext
                .as_slice()
                .try_into()
                .map_err(|_| Error::InvalidRecord)?;
            if id == [0; 16] {
                return Err(Error::InvalidRecord);
            }
            Ok(VersionId(id))
        })
        .transpose()
}

fn completion_context(collection: CollectionIdentity, setup: &CollectionSetup) -> [u8; 104] {
    let mut aad = [0; 104];
    aad[..56].copy_from_slice(&context(collection));
    aad[..8].copy_from_slice(&COMPLETION_HEADER);
    aad[56..88].copy_from_slice(&setup.inventory);
    aad[88..].copy_from_slice(&setup.credential.record_id);
    aad
}

pub(super) fn load(
    connection: &Connection,
    key: &LedgerKey,
    collection: CollectionIdentity,
) -> Result<Option<CollectionSetup>, Error> {
    if collection.vault != key.vault {
        return Err(Error::WrongVault);
    }
    let sealed: Option<Vec<u8>> = connection
        .query_row(
            "SELECT substr(body,1,?3) FROM collection_setup WHERE collection=?1 AND key_id=?2",
            params![
                collection.collection.as_slice(),
                collection.key_id.as_slice(),
                MAX_SEALED_RECORD as i64 + 1
            ],
            |row| row.get(0),
        )
        .optional()?;
    sealed
        .map(|body| {
            let plaintext = open_payload(key, HEADER, &context(collection), &body)?;
            CollectionSetup::decode(collection, &plaintext)
        })
        .transpose()
}

impl CollectionSetup {
    pub(super) const PAYLOAD_BYTES: usize = 2 * (RECIPIENT_BYTES + ENVELOPE_BYTES) + 32;
    pub(super) fn encode(&self) -> Zeroizing<Vec<u8>> {
        let mut plain = Zeroizing::new(Vec::with_capacity(Self::PAYLOAD_BYTES));
        for (identity, envelope) in [
            (self.credential, &self.credential_envelope),
            (self.recovery.recipient, &self.recovery.envelope),
        ] {
            plain.extend(identity.principal.0);
            plain.extend(identity.record_id);
            plain.extend(identity.key_id);
            plain.extend(envelope);
        }
        plain.extend(self.inventory);
        plain
    }

    pub(super) fn decode(collection: CollectionIdentity, mut input: &[u8]) -> Result<Self, Error> {
        let mut take_recipient =
            |kind| -> Result<(RecipientIdentity, [u8; ENVELOPE_BYTES]), Error> {
                let (principal, rest) = input.split_first_chunk().ok_or(Error::InvalidRecord)?;
                let (record_id, rest) = rest.split_first_chunk().ok_or(Error::InvalidRecord)?;
                let (key_id, rest) = rest.split_first_chunk().ok_or(Error::InvalidRecord)?;
                let (envelope, rest) = rest.split_first_chunk().ok_or(Error::InvalidRecord)?;
                input = rest;
                Ok((
                    RecipientIdentity {
                        vault: collection.vault,
                        kind,
                        principal: PrincipalId(*principal),
                        record_id: *record_id,
                        key_id: *key_id,
                    },
                    *envelope,
                ))
            };
        let (credential, credential_envelope) = take_recipient(RecipientKind::Credential)?;
        let (recipient, envelope) = take_recipient(RecipientKind::Recovery)?;
        Ok(Self {
            credential,
            credential_envelope,
            recovery: CollectionRecoveryRecord {
                recipient,
                envelope,
            },
            inventory: input.try_into().map_err(|_| Error::InvalidRecord)?,
        })
    }
}

fn context(collection: CollectionIdentity) -> [u8; 56] {
    let mut aad = [0; 56];
    aad[..8].copy_from_slice(&HEADER);
    aad[8..24].copy_from_slice(&collection.vault.0);
    aad[24..40].copy_from_slice(&collection.collection);
    aad[40..].copy_from_slice(&collection.key_id);
    aad
}
