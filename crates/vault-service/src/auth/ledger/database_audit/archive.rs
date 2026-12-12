//! Two-phase custody of archived database admissions.

use std::{
    fs::OpenOptions,
    io::{BufReader, BufWriter, Read, Write},
    path::Path,
};

use rusqlite::{Transaction, TransactionBehavior};

use super::{
    AuditCheckpoint, Digest, Error, Journal, Ledger, LedgerKey, MAX_ENTRIES, Pending,
    SEALED_EVENT_BYTES, Sha256, decode_checkpoint, encode_checkpoint, read_head, store_head,
    verify_entry, walk_records, walk_retained,
};
use crate::auth::ledger::backup::open_regular;

const HEADER: [u8; 8] = *b"MXDAAR\x01\0";
const PREFIX: usize = 8 + 16 + 40 + 40;
const MAX_ARCHIVE_BYTES: usize = PREFIX + (2 + SEALED_EVENT_BYTES) * MAX_ENTRIES as usize;
const DELIVERY_BATCH: i64 = 256;
pub(crate) const MAX_MANAGED_BATCH_BYTES: usize =
    PREFIX + (2 + SEALED_EVENT_BYTES) * DELIVERY_BATCH as usize;

/// Hold the returned receipt independently of the encrypted archive.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AuditArchive {
    pub previous: AuditCheckpoint,
    pub through: AuditCheckpoint,
    pub sha256: [u8; 32],
}

pub(crate) struct PendingArchive {
    pub receipt: AuditArchive,
    pub body: Vec<u8>,
}

/// Check the clear framing and ciphertext digests before taking independent
/// custody. The receiver does not have the ledger key and cannot decrypt it.
pub(crate) fn inspect_managed_audit_batch(
    vault: vault_protocol::VaultId,
    body: &[u8],
    expected_sha256: [u8; 32],
) -> Result<AuditArchive, Error> {
    if vault.0 == [0; 16] || body.len() > MAX_MANAGED_BATCH_BYTES {
        return Err(Error::InvalidRecord);
    }
    let (prefix, records) = body
        .split_first_chunk::<PREFIX>()
        .ok_or(Error::InvalidRecord)?;
    if prefix[..8] != HEADER || prefix[8..24] != vault.0 {
        return Err(Error::Authentication);
    }
    let previous = decode_checkpoint(prefix[24..64].try_into().unwrap());
    let through = decode_checkpoint(prefix[64..].try_into().unwrap());
    if previous.sequence < 0
        || (previous.sequence == 0) != (previous.digest == [0; 32])
        || through.sequence <= previous.sequence
        || through.digest == [0; 32]
        || through.sequence - previous.sequence > DELIVERY_BATCH
        || records.len()
            != (through.sequence - previous.sequence) as usize * (2 + SEALED_EVENT_BYTES)
    {
        return Err(Error::InvalidRecord);
    }
    let mut digest = previous.digest;
    for record in records.chunks_exact(2 + SEALED_EVENT_BYTES) {
        let length = u16::from_le_bytes(record[..2].try_into().unwrap());
        if usize::from(length) != SEALED_EVENT_BYTES {
            return Err(Error::InvalidRecord);
        }
        digest = Sha256::digest(&record[2..]).into();
    }
    let sha256: [u8; 32] = Sha256::digest(body).into();
    if digest != through.digest || sha256 != expected_sha256 {
        return Err(Error::Authentication);
    }
    Ok(AuditArchive {
        previous,
        through,
        sha256,
    })
}

impl Ledger {
    pub(crate) fn audit_vault(&self) -> vault_protocol::VaultId {
        self.key.vault
    }

    /// Export the verified active segment to a new file under a protected parent.
    /// The caller chooses an independently administered archive destination.
    pub fn export_database_audit(&self, path: &Path) -> Result<AuditArchive, Error> {
        let tx = self.connection.unchecked_transaction()?;
        let journal = read_head(&tx, &self.key)?;
        if journal.base == journal.head {
            return Err(Error::InvalidRecord);
        }
        let mut writer =
            BufWriter::new(OpenOptions::new().write(true).create_new(true).open(path)?);
        let mut digest = Sha256::new();
        let mut write = |bytes: &[u8]| -> Result<(), Error> {
            writer.write_all(bytes)?;
            digest.update(bytes);
            Ok(())
        };
        write(&prefix(&self.key, journal.base, journal.head))?;
        walk_retained(&tx, &self.key, &journal, |_, body| {
            write(&(body.len() as u16).to_le_bytes())?;
            write(body)
        })?;
        writer.flush()?;
        writer.get_ref().sync_all()?;
        tx.commit()?;
        Ok(AuditArchive {
            previous: journal.base,
            through: journal.head,
            sha256: digest.finalize().into(),
        })
    }

    /// Verify a durably stored archive against its independently retained
    /// receipt and advance the local retention boundary. Later admissions
    /// remain active and retain their original sequence numbers.
    pub fn acknowledge_database_audit_archive(
        &self,
        path: &Path,
        expected: AuditArchive,
    ) -> Result<(), Error> {
        verify_archive(&self.key, BufReader::new(open_regular(path)?), expected)?;
        let tx = Transaction::new_unchecked(&self.connection, TransactionBehavior::Immediate)?;
        let journal = match_boundary(&tx, &self.key, expected)?;
        advance(tx, &self.key, journal, expected.through)
    }

    pub(crate) fn verified_database_audit_archive(
        &self,
        path: &Path,
        expected: AuditArchive,
    ) -> Result<Vec<u8>, Error> {
        let mut bytes = Vec::new();
        open_regular(path)?
            .take((MAX_ARCHIVE_BYTES + 1) as u64)
            .read_to_end(&mut bytes)?;
        verify_archive(&self.key, bytes.as_slice(), expected)?;
        let tx = self.connection.unchecked_transaction()?;
        match_boundary(&tx, &self.key, expected)?;
        tx.commit()?;
        Ok(bytes)
    }

    pub(crate) fn prepare_managed_audit(
        &self,
        receiver: [u8; 32],
    ) -> Result<Option<PendingArchive>, Error> {
        let tx = Transaction::new_unchecked(&self.connection, TransactionBehavior::Immediate)?;
        let mut journal = read_head(&tx, &self.key)?;
        if journal.base == journal.head {
            return Ok(None);
        }
        let through = match journal.pending {
            Some(pending) if pending.receiver == receiver => pending.through,
            Some(_) => return Err(Error::Authentication),
            None => {
                let sequence = journal
                    .head
                    .sequence
                    .min(journal.base.sequence.saturating_add(DELIVERY_BATCH));
                if sequence == journal.head.sequence {
                    journal.head
                } else {
                    let tail: Vec<u8> = tx.query_row(
                        "SELECT substr(body,1,?2) FROM database_audit WHERE sequence=?1",
                        (sequence, SEALED_EVENT_BYTES as i64 + 1),
                        |row| row.get(0),
                    )?;
                    AuditCheckpoint {
                        sequence,
                        digest: Sha256::digest(&tail).into(),
                    }
                }
            }
        };
        let mut body = prefix(&self.key, journal.base, through).to_vec();
        walk_records(
            &tx,
            &self.key,
            journal.base,
            through,
            through.sequence,
            |_, record| {
                body.extend((record.len() as u16).to_le_bytes());
                body.extend(record);
                Ok(())
            },
        )?;
        if journal.pending.is_none() {
            journal.pending = Some(Pending { receiver, through });
            store_head(&tx, &self.key, journal)?;
        }
        tx.commit().map_err(Error::DurabilityUnknown)?;
        Ok(Some(PendingArchive {
            receipt: AuditArchive {
                previous: journal.base,
                through,
                sha256: Sha256::digest(&body).into(),
            },
            body,
        }))
    }

    pub(crate) fn acknowledge_managed_audit(
        &self,
        receiver: [u8; 32],
        receipt: AuditArchive,
    ) -> Result<(), Error> {
        let tx = Transaction::new_unchecked(&self.connection, TransactionBehavior::Immediate)?;
        let journal = read_head(&tx, &self.key)?;
        if journal.base == receipt.through {
            return tx.commit().map_err(Error::DurabilityUnknown);
        }
        if journal.base != receipt.previous
            || !journal.pending.is_some_and(|pending| {
                pending.receiver == receiver && pending.through == receipt.through
            })
        {
            return Err(Error::Authentication);
        }
        walk_records(
            &tx,
            &self.key,
            journal.base,
            receipt.through,
            receipt.through.sequence,
            |_, _| Ok(()),
        )?;
        advance(tx, &self.key, journal, receipt.through)
    }
}

fn advance(
    tx: Transaction<'_>,
    key: &LedgerKey,
    journal: Journal,
    through: AuditCheckpoint,
) -> Result<(), Error> {
    if journal.base != through {
        let deleted = tx.execute(
            "DELETE FROM database_audit WHERE sequence <= ?1",
            [through.sequence],
        )?;
        if deleted as i64 != through.sequence - journal.base.sequence {
            return Err(Error::Authentication);
        }
        store_head(
            &tx,
            key,
            Journal {
                base: through,
                head: journal.head,
                pending: None,
            },
        )?;
    }
    tx.commit().map_err(Error::DurabilityUnknown)
}

fn match_boundary(
    tx: &Transaction<'_>,
    key: &LedgerKey,
    expected: AuditArchive,
) -> Result<Journal, Error> {
    let journal = read_head(tx, key)?;
    if journal.pending.is_some() {
        return Err(Error::Authentication);
    }
    let mut matched = journal.base == expected.through;
    if !matched && journal.base != expected.previous {
        return Err(Error::Authentication);
    }
    walk_retained(tx, key, &journal, |checkpoint, _| {
        matched |= checkpoint == expected.through;
        Ok(())
    })?;
    if !matched {
        return Err(Error::Authentication);
    }
    Ok(journal)
}

fn prefix(key: &LedgerKey, previous: AuditCheckpoint, through: AuditCheckpoint) -> [u8; PREFIX] {
    let mut bytes = [0; PREFIX];
    bytes[..8].copy_from_slice(&HEADER);
    bytes[8..24].copy_from_slice(&key.vault.0);
    bytes[24..64].copy_from_slice(&encode_checkpoint(previous));
    bytes[64..].copy_from_slice(&encode_checkpoint(through));
    bytes
}

fn verify_archive(
    key: &LedgerKey,
    mut reader: impl Read,
    expected: AuditArchive,
) -> Result<(), Error> {
    if expected.previous.sequence < 0
        || expected.through.sequence <= expected.previous.sequence
        || expected.through.sequence - expected.previous.sequence > MAX_ENTRIES
    {
        return Err(Error::InvalidRecord);
    }
    let mut digest = Sha256::new();
    let mut header = [0; PREFIX];
    reader.read_exact(&mut header)?;
    if header != prefix(key, expected.previous, expected.through) {
        return Err(Error::Authentication);
    }
    digest.update(header);
    let mut current = decode_checkpoint(header[24..64].try_into().unwrap());
    let mut buffer = [0; SEALED_EVENT_BYTES];
    for sequence in (current.sequence + 1)..=expected.through.sequence {
        let mut length = [0; 2];
        reader.read_exact(&mut length)?;
        if usize::from(u16::from_le_bytes(length)) != buffer.len() {
            return Err(Error::InvalidRecord);
        }
        reader.read_exact(&mut buffer)?;
        current = verify_entry(key, current, sequence, &buffer)?;
        digest.update(length);
        digest.update(buffer);
    }
    if current != expected.through
        || digest.finalize()[..] != expected.sha256
        || reader.read(&mut [0])? != 0
    {
        return Err(Error::Authentication);
    }
    Ok(())
}
