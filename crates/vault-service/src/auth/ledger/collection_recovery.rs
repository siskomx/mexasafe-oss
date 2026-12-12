//! Keep authenticated collection recovery envelopes in the service ledger.

use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use vault_core::{
    policy::PrincipalId,
    storage::envelope::{CollectionIdentity, ENVELOPE_BYTES, RecipientIdentity, RecipientKind},
};
use zeroize::Zeroizing;

use super::{
    CollectionSetup, Error, Ledger, LedgerKey, collection_setup,
    record::{MAX_SEALED_RECORD, open_payload, seal_payload},
};

pub(super) const SCHEMA: &str = "
    CREATE TABLE collection_recovery(
        collection BLOB NOT NULL CHECK(length(collection)=16),
        key_id BLOB NOT NULL CHECK(length(key_id)=16),
        body BLOB NOT NULL,
        PRIMARY KEY(collection, key_id)
    ) STRICT, WITHOUT ROWID;
";
const HEADER: [u8; 8] = *b"MXRCENV\x01";

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct CollectionRecoveryRecord {
    pub recipient: RecipientIdentity,
    pub envelope: [u8; ENVELOPE_BYTES],
}

impl Ledger {
    /// Retrieve the configured recovery identity and envelope for the exact
    /// collection generation. Recovery still requires the offline package.
    pub fn collection_recovery(
        &self,
        collection: CollectionIdentity,
    ) -> Result<Option<CollectionRecoveryRecord>, Error> {
        read(&self.connection, &self.key, collection)
    }

    /// Persist the envelope verified by initial import before root publication.
    /// A retry may reuse the exact entry. Rotation requires its own workflow.
    pub(crate) fn initialize_collection_recovery(
        &mut self,
        collection: CollectionIdentity,
        entry: CollectionRecoveryRecord,
        setup: Option<&CollectionSetup>,
    ) -> Result<(), Error> {
        if entry.recipient.vault != self.key.vault
            || entry.recipient.kind != RecipientKind::Recovery
        {
            return Err(Error::InvalidRecord);
        }
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if super::folder_migration::load(&tx, &self.key, collection)?.is_some()
            || collection_setup::load(&tx, &self.key, collection)?
                .is_some_and(|existing| setup != Some(&existing))
        {
            return Err(Error::CollectionSetupConflict);
        }
        if let Some(existing) = read(&tx, &self.key, collection)? {
            return if existing == entry {
                Ok(())
            } else {
                Err(Error::RecoveryBindingConflict)
            };
        }
        insert(&tx, &self.key, collection, entry)?;
        tx.commit().map_err(Error::DurabilityUnknown)
    }
}

pub(super) fn insert(
    connection: &Connection,
    key: &LedgerKey,
    collection: CollectionIdentity,
    entry: CollectionRecoveryRecord,
) -> Result<(), Error> {
    let mut plain = Zeroizing::new(Vec::with_capacity(48 + ENVELOPE_BYTES));
    plain.extend(entry.recipient.principal.0);
    plain.extend(entry.recipient.record_id);
    plain.extend(entry.recipient.key_id);
    plain.extend(entry.envelope);
    let body = seal_payload(key, HEADER, &context(collection), plain)?;
    connection.execute(
        "INSERT INTO collection_recovery VALUES(?1,?2,?3)",
        params![
            collection.collection.as_slice(),
            collection.key_id.as_slice(),
            body
        ],
    )?;
    Ok(())
}

pub(super) fn read(
    connection: &Connection,
    key: &LedgerKey,
    collection: CollectionIdentity,
) -> Result<Option<CollectionRecoveryRecord>, Error> {
    if collection.vault != key.vault {
        return Err(Error::WrongVault);
    }
    let sealed: Option<Vec<u8>> = connection
        .query_row(
            "SELECT substr(body,1,?3) FROM collection_recovery WHERE collection=?1 AND key_id=?2",
            params![
                collection.collection.as_slice(),
                collection.key_id.as_slice(),
                MAX_SEALED_RECORD as i64 + 1,
            ],
            |row| row.get(0),
        )
        .optional()?;
    let Some(sealed) = sealed else {
        return Ok(None);
    };
    let plain = open_payload(key, HEADER, &context(collection), &sealed)?;
    let (principal, rest) = plain.split_first_chunk().ok_or(Error::InvalidRecord)?;
    let (record_id, rest) = rest.split_first_chunk().ok_or(Error::InvalidRecord)?;
    let (key_id, envelope) = rest.split_first_chunk().ok_or(Error::InvalidRecord)?;
    Ok(Some(CollectionRecoveryRecord {
        recipient: RecipientIdentity {
            vault: collection.vault,
            kind: RecipientKind::Recovery,
            principal: PrincipalId(*principal),
            record_id: *record_id,
            key_id: *key_id,
        },
        envelope: envelope.try_into().map_err(|_| Error::InvalidRecord)?,
    }))
}

fn context(collection: CollectionIdentity) -> [u8; 56] {
    let mut aad = [0; 56];
    aad[..8].copy_from_slice(&HEADER);
    aad[8..24].copy_from_slice(&collection.vault.0);
    aad[24..40].copy_from_slice(&collection.collection);
    aad[40..].copy_from_slice(&collection.key_id);
    aad
}
