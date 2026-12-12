//! Store the bounded managed policy review history in the credential ledger.

use rusqlite::{Connection, OptionalExtension, TransactionBehavior};
use vault_protocol::broker::{domain_review::Revision, managed_review::Row};
use zeroize::Zeroizing;

use super::{
    Error, Ledger, LedgerKey,
    record::{open_payload, seal_payload},
};

const HEADER: [u8; 8] = *b"MXMDR\x01\0\0";
const ROW_BYTES: usize = 56;
const RETAIN: usize = 32;
const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS managed_policy_history (
    slot INTEGER PRIMARY KEY CHECK(slot=1), history BLOB NOT NULL
) STRICT;";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Observation {
    ordinal: u64,
    unix_seconds: u64,
    revision: Revision,
}

impl Ledger {
    pub(crate) fn observe_managed_review(
        &mut self,
        unix_seconds: u64,
        revision: Revision,
    ) -> Result<(), Error> {
        if unix_seconds == 0 || revision.digest == [0; 32] {
            return Err(Error::InvalidRecord);
        }
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute_batch(SCHEMA)?;
        let mut rows = read(&tx, &self.key)?;
        if rows.last().is_some_and(|row| row.revision == revision) {
            return Ok(());
        }
        let next = rows
            .last()
            .map_or(0, |row| row.ordinal)
            .checked_add(1)
            .ok_or(Error::InvalidRecord)?;
        if rows.len() == RETAIN {
            rows.remove(0);
        }
        rows.push(Observation {
            ordinal: next,
            unix_seconds,
            revision,
        });
        let mut payload = Zeroizing::new(Vec::with_capacity(rows.len() * ROW_BYTES));
        for row in rows {
            payload.extend(row.ordinal.to_le_bytes());
            payload.extend(row.unix_seconds.to_le_bytes());
            payload.extend(row.revision.digest);
            payload.extend(row.revision.principals.to_le_bytes());
            payload.extend(row.revision.group_rules.to_le_bytes());
        }
        let sealed = seal_payload(&self.key, HEADER, &self.key.vault.0, payload)?;
        tx.execute(
            "INSERT INTO managed_policy_history(slot, history) VALUES (1, ?1)
             ON CONFLICT(slot) DO UPDATE SET history=excluded.history",
            [sealed],
        )?;
        tx.commit().map_err(Error::DurabilityUnknown)
    }

    pub(crate) fn managed_review_history(&self) -> Result<Vec<Row>, Error> {
        let rows = read(&self.connection, &self.key)?;
        if rows.is_empty() {
            return Err(Error::InvalidRecord);
        }
        Ok(rows
            .into_iter()
            .rev()
            .map(|row| Row::Observation {
                ordinal: row.ordinal,
                unix_seconds: row.unix_seconds,
                revision: row.revision,
            })
            .collect())
    }
}

fn read(connection: &Connection, key: &LedgerKey) -> Result<Vec<Observation>, Error> {
    let Some(sealed): Option<Vec<u8>> = connection.query_row(
        "SELECT CASE WHEN length(history) <= 2048 THEN history ELSE NULL END\n         FROM managed_policy_history WHERE slot=1",
        [],
        |row| row.get(0),
    ).optional()? else {
        return Ok(Vec::new());
    };
    let payload = open_payload(key, HEADER, &key.vault.0, &sealed)?;
    if payload.is_empty() || payload.len() % ROW_BYTES != 0 || payload.len() > RETAIN * ROW_BYTES {
        return Err(Error::InvalidRecord);
    }
    let mut rows = Vec::<Observation>::with_capacity(payload.len() / ROW_BYTES);
    for bytes in payload.chunks_exact(ROW_BYTES) {
        let ordinal = u64::from_le_bytes(bytes[..8].try_into().map_err(|_| Error::InvalidRecord)?);
        let unix_seconds =
            u64::from_le_bytes(bytes[8..16].try_into().map_err(|_| Error::InvalidRecord)?);
        let digest = bytes[16..48].try_into().map_err(|_| Error::InvalidRecord)?;
        if ordinal == 0
            || unix_seconds == 0
            || digest == [0; 32]
            || rows
                .last()
                .is_some_and(|row| row.ordinal.checked_add(1) != Some(ordinal))
        {
            return Err(Error::InvalidRecord);
        }
        rows.push(Observation {
            ordinal,
            unix_seconds,
            revision: Revision {
                digest,
                principals: u32::from_le_bytes(
                    bytes[48..52].try_into().map_err(|_| Error::InvalidRecord)?,
                ),
                group_rules: u32::from_le_bytes(
                    bytes[52..56].try_into().map_err(|_| Error::InvalidRecord)?,
                ),
            },
        });
    }
    Ok(rows)
}

#[cfg(test)]
mod tests {
    use super::*;
    use vault_protocol::VaultId;

    #[test]
    fn managed_review_history_deduplicates_bounds_and_authenticates_revisions() {
        let directory = super::super::tests::Scratch::new();
        let path = directory.path();
        let key = || LedgerKey {
            vault: VaultId([1; 16]),
            bytes: Zeroizing::new([2; 32]),
        };
        let mut ledger = Ledger::create(&path, key()).unwrap();
        assert!(ledger.managed_review_history().is_err());
        for n in 1..=35 {
            let revision = Revision {
                digest: [n; 32],
                principals: 1,
                group_rules: 2,
            };
            ledger
                .observe_managed_review(50 + u64::from(n), revision)
                .unwrap();
            ledger.observe_managed_review(99, revision).unwrap();
        }
        drop(ledger);
        let mut ledger = Ledger::open(&path, key()).unwrap();
        let rows = ledger.managed_review_history().unwrap();
        assert_eq!(rows.len(), RETAIN);
        assert!(matches!(
            rows.first(),
            Some(Row::Observation {
                ordinal: 35,
                unix_seconds: 85,
                ..
            })
        ));
        assert!(matches!(
            rows.last(),
            Some(Row::Observation { ordinal: 4, .. })
        ));
        ledger
            .connection
            .execute(
                "UPDATE managed_policy_history SET history=randomblob(128)",
                [],
            )
            .unwrap();
        assert!(ledger.managed_review_history().is_err());
        assert!(
            ledger
                .observe_managed_review(
                    90,
                    Revision {
                        digest: [1; 32],
                        principals: 1,
                        group_rules: 2,
                    }
                )
                .is_err()
        );
    }
}
