//! Bind a detached restored ledger to the exact reviewed policy baseline.

use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior};

use super::*;

/// The restored backup's checkpoint and the digest of the policy it runs under.
type Baseline = ([u8; 32], [u8; 32]);

const HEADER: [u8; 8] = *b"MXPRB\0\x01\0";

impl Ledger {
    pub(crate) fn restored_policy_baseline(&self) -> Result<Option<Baseline>, Error> {
        read_baseline(&self.connection, &self.key)
    }

    pub(crate) fn reset_detached_restored_policy(
        &self,
        checkpoint: [u8; 32],
        policy: [u8; 32],
        folders: &[KnownFolder],
    ) -> Result<(), Error> {
        if checkpoint == [0; 32] || policy == [0; 32] {
            return Err(Error::InvalidRecord);
        }
        let tx = Transaction::new_unchecked(&self.connection, TransactionBehavior::Immediate)?;
        if let Some((previous_checkpoint, previous_policy)) = read_baseline(&tx, &self.key)?
            && previous_checkpoint == checkpoint
        {
            return if previous_policy == policy {
                Ok(())
            } else {
                Err(Error::ApprovalMismatch)
            };
        }
        // The source archive remains immutable. These records bind the old
        // install's paths, native identities and policy bytes.
        tx.execute("DELETE FROM protected_policy_edits", [])?;
        tx.execute("DELETE FROM protected_folder_releases", [])?;
        // A later backup of this vault must still name every folder.
        tx.execute_batch(RESTORED_FOLDERS_SCHEMA)?;
        tx.execute("DELETE FROM restored_protected_folders", [])?;
        for (position, folder) in folders.iter().enumerate() {
            let position = position as i64;
            let body = seal_payload(
                &self.key,
                FOLDER_HEADER,
                &folder_binding(&self.key, position),
                folder.encode(),
            )?;
            tx.execute(
                "INSERT INTO restored_protected_folders(position,body) VALUES(?1,?2)",
                rusqlite::params![position, body],
            )?;
        }
        let mut body = Zeroizing::new(Vec::with_capacity(64));
        body.extend(checkpoint);
        body.extend(policy);
        let sealed = seal_payload(&self.key, HEADER, &self.key.vault.0, body)?;
        tx.execute(
            "INSERT INTO restored_protected_policy(id, body) VALUES(1,?1) ON CONFLICT(id) DO UPDATE SET body=excluded.body",
            [sealed],
        )?;
        tx.commit().map_err(Error::DurabilityUnknown)
    }
}

fn read_baseline(connection: &Connection, key: &LedgerKey) -> Result<Option<Baseline>, Error> {
    let body: Option<Vec<u8>> = connection
        .query_row(
            "SELECT substr(body,1,?1) FROM restored_protected_policy WHERE id=1",
            [(64 + SEALED_RECORD_OVERHEAD + 1) as i64],
            |row| row.get(0),
        )
        .optional()?;
    body.map(|body| {
        let clear = open_payload(key, HEADER, &key.vault.0, &body)?;
        let [checkpoint, policy] = clear.as_chunks::<32>().0 else {
            return Err(Error::InvalidRecord);
        };
        if clear.len() != 64 || *checkpoint == [0; 32] || *policy == [0; 32] {
            return Err(Error::InvalidRecord);
        }
        Ok((*checkpoint, *policy))
    })
    .transpose()
}
