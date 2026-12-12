//! Detached, authenticated snapshots of the encrypted credential ledger.

use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::Path,
};

use rusqlite::{OptionalExtension, TransactionBehavior};
use sha2::{Digest, Sha256};
use vault_core::storage::{
    envelope::{
        self, ENVELOPE_BYTES, RecipientKey,
        backup_seal::{BackupSealKey, SEALED_LEDGER_KEY_BYTES},
    },
    sqlite_backup,
};
use vault_protocol::VaultId;
use zeroize::Zeroizing;

pub(super) use vault_core::storage::backup_input::open_regular;

use super::{
    Ledger, LedgerKey,
    record::{open_payload, seal_payload},
    stage_tombstone,
    vault_backup::RestoreReview,
};

const DATABASE: &str = "enrollment.db";
const MANIFEST: &str = "ledger.manifest";
const HEADER: [u8; 8] = *b"MXLBM\0\x01\0";
const PAYLOAD_BYTES: usize = 40;
const SEALED_BYTES: usize = 8 + 24 + PAYLOAD_BYTES + 16;
const SEALED_MANIFEST_BYTES: usize = 16 + SEALED_LEDGER_KEY_BYTES + SEALED_BYTES;

/// Retain these values in an independently trusted checkpoint record.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Checkpoint {
    pub id: [u8; 16],
    pub manifest_sha256: [u8; 32],
}

#[derive(Debug)]
pub enum Error {
    Io(io::Error),
    Snapshot(sqlite_backup::Error),
    Ledger(super::Error),
    Custodian(envelope::Error),
    Entropy(getrandom::Error),
    WrongCheckpoint,
    InvalidManifest,
    DatabaseMismatch,
}

impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl Ledger {
    /// Create an encrypted ledger snapshot in a fresh child of a protected
    /// backup directory. The installed workflow must enforce whole-vault
    /// backup authority and authenticate the separate backup custodian.
    /// The caller is responsible for coordinating any collection snapshots.
    pub fn backup_to(
        &self,
        directory: &Path,
        custodian: &RecipientKey,
    ) -> Result<Checkpoint, Error> {
        self.backup_with(directory, |vault, id, key| {
            custodian
                .wrap_ledger_backup_key(vault, id, key)
                .map(Vec::from)
        })
    }

    /// Seal the ledger key to the custodian public key, so the snapshot is
    /// made without recovery material (ADR 0817).
    pub fn backup_sealed_to(
        &self,
        directory: &Path,
        seal: &BackupSealKey,
    ) -> Result<Checkpoint, Error> {
        self.backup_with(directory, |vault, id, key| {
            seal.seal_ledger_key(vault, id, key).map(Vec::from)
        })
    }

    fn backup_with(
        &self,
        directory: &Path,
        envelope: impl FnOnce(VaultId, [u8; 16], &[u8; 32]) -> Result<Vec<u8>, envelope::Error>,
    ) -> Result<Checkpoint, Error> {
        let mut id = [0; 16];
        getrandom::fill(&mut id).map_err(Error::Entropy)?;
        let vault = self.key.vault;
        let envelope = envelope(vault, id, &self.key.bytes).map_err(Error::Custodian)?;

        fs::create_dir(directory)?;
        let path = directory.join(DATABASE);
        sqlite_backup::copy_database(&self.connection, &path).map_err(Error::Snapshot)?;
        // Reopen the detached copy, checking its schema, vault ID and key proof.
        drop(
            Ledger::open(
                &path,
                LedgerKey::from_protected_storage(vault, self.key.bytes.clone()),
            )
            .map_err(Error::Ledger)?,
        );
        let database = OpenOptions::new().read(true).write(true).open(path)?;
        database.sync_all()?;
        let (length, digest) =
            sqlite_backup::fingerprint_database(database, None).map_err(Error::Snapshot)?;
        let mut payload = Zeroizing::new(Vec::with_capacity(PAYLOAD_BYTES));
        payload.extend(length.to_le_bytes());
        payload.extend(digest);
        let sealed = seal_payload(&self.key, HEADER, &context(vault, id, &envelope), payload)
            .map_err(Error::Ledger)?;
        let mut record = Vec::with_capacity(SEALED_MANIFEST_BYTES);
        record.extend(id);
        record.extend(envelope);
        record.extend(sealed);
        let mut manifest = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(directory.join(MANIFEST))?;
        manifest.write_all(&record)?;
        manifest.sync_all()?;
        Ok(Checkpoint {
            id,
            manifest_sha256: Sha256::digest(record).into(),
        })
    }
}

/// Authenticate the detached snapshot before any SQLite open. Verification
/// exposes no ledger key and does not install or activate the snapshot.
/// `sealed` selects the ADR 0817 custody that the vault archive format requires.
pub fn verify(
    directory: &Path,
    vault: VaultId,
    custodian: &RecipientKey,
    expected: Checkpoint,
    sealed: bool,
) -> Result<(), Error> {
    let snapshot = open_snapshot(
        directory,
        vault,
        Custody::Recipient(custodian, sealed),
        expected,
    )?;
    check_database(snapshot)
}

/// Check a sealed snapshot with the ledger key the service already holds,
/// before publishing an archive made without recovery material.
pub(super) fn verify_sealed_with(
    directory: &Path,
    key: &LedgerKey,
    expected: Checkpoint,
) -> Result<(), Error> {
    let snapshot = open_snapshot(directory, key.vault, Custody::Service(key), expected)?;
    check_database(snapshot)
}

fn check_database(snapshot: Snapshot) -> Result<(), Error> {
    let (actual, digest) =
        sqlite_backup::fingerprint_database(snapshot.database, Some(snapshot.length))
            .map_err(Error::Snapshot)?;
    if actual != snapshot.length || digest != snapshot.digest {
        return Err(Error::DatabaseMismatch);
    }
    Ok(())
}

/// Stage the authenticated ledger and lock each restored credential.
pub(super) fn stage_into(
    directory: &Path,
    staging: &Path,
    vault: VaultId,
    (custodian, sealed): (&RecipientKey, bool),
    expected: Checkpoint,
    review: &RestoreReview,
    create: impl FnOnce(&Path) -> io::Result<()>,
) -> Result<Ledger, Error> {
    let snapshot = open_snapshot(
        directory,
        vault,
        Custody::Recipient(custodian, sealed),
        expected,
    )?;
    create(staging)?;
    let destination = staging.join(DATABASE);
    sqlite_backup::copy_verified_database(
        snapshot.database,
        &destination,
        snapshot.length,
        snapshot.digest,
    )
    .map_err(Error::Snapshot)?;
    let mut restored = Ledger::open(&destination, snapshot.key).map_err(Error::Ledger)?;
    restored
        .lock_restored_credentials(review)
        .map_err(Error::Ledger)?;
    Ok(restored)
}

impl Ledger {
    /// The backup cannot establish which credentials stayed live after its
    /// checkpoint. Persist tombstones in one transaction so that recovering
    /// an account requires an explicit, freshly authorized replacement.
    fn lock_restored_credentials(&mut self, review: &RestoreReview) -> Result<(), super::Error> {
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        {
            let mut select =
                tx.prepare("SELECT id FROM credentials WHERE id > ?1 ORDER BY id LIMIT 1")?;
            let mut previous = None;
            loop {
                let after = previous
                    .as_ref()
                    .map_or(&[][..], |id: &[u8; 16]| id.as_slice());
                let id = select
                    .query_row([after], |row| row.get::<_, [u8; 16]>(0))
                    .optional()?;
                let Some(id) = id else {
                    break;
                };
                let _ = stage_tombstone(&tx, &self.key, id)?;
                previous = Some(id);
            }
        }
        tx.execute("DELETE FROM pending_remote_enrollments", [])?;
        tx.execute("DELETE FROM host_enrollment_attempts", [])?;
        review.reconcile(&tx, &self.key)?;
        tx.commit().map_err(super::Error::DurabilityUnknown)
    }
}

struct Snapshot {
    key: LedgerKey,
    database: File,
    length: u64,
    digest: [u8; 32],
}

/// How a snapshot's ledger key is found. The archive format fixes whether
/// the envelope is sealed (ADR 0817), so a sealed envelope, which anyone
/// with the public key can make, is never accepted in an older archive.
enum Custody<'a> {
    Recipient(&'a RecipientKey, bool),
    Service(&'a LedgerKey),
}

fn open_snapshot(
    directory: &Path,
    vault: VaultId,
    custody: Custody<'_>,
    expected: Checkpoint,
) -> Result<Snapshot, Error> {
    let envelope_bytes = match custody {
        Custody::Recipient(_, false) => ENVELOPE_BYTES,
        _ => SEALED_LEDGER_KEY_BYTES,
    };
    let manifest_bytes = 16 + envelope_bytes + SEALED_BYTES;
    let mut bytes = Vec::with_capacity(manifest_bytes + 1);
    open_regular(&directory.join(MANIFEST))?
        .take((manifest_bytes + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() != manifest_bytes {
        return Err(Error::InvalidManifest);
    }
    if bytes[..16] != expected.id || Sha256::digest(&bytes)[..] != expected.manifest_sha256 {
        return Err(Error::WrongCheckpoint);
    }
    let envelope = &bytes[16..16 + envelope_bytes];
    let key = match custody {
        Custody::Recipient(custodian, false) => {
            custodian.unwrap_ledger_backup_key(vault, expected.id, envelope)
        }
        Custody::Recipient(custodian, true) => {
            custodian.open_sealed_ledger_key(vault, expected.id, envelope)
        }
        Custody::Service(key) => Ok(key.bytes.clone()),
    }
    .map_err(Error::Custodian)?;
    let key = LedgerKey::from_protected_storage(vault, key);
    let payload = open_payload(
        &key,
        HEADER,
        &context(vault, expected.id, envelope),
        &bytes[16 + envelope_bytes..],
    )
    .map_err(Error::Ledger)?;
    let payload: &[u8; PAYLOAD_BYTES] = payload
        .as_slice()
        .try_into()
        .map_err(|_| Error::InvalidManifest)?;
    let length = u64::from_le_bytes(payload[..8].try_into().unwrap());
    let digest = payload[8..].try_into().unwrap();
    let database = open_regular(&directory.join(DATABASE))?;
    if length == 0 || database.metadata()?.len() != length {
        return Err(Error::DatabaseMismatch);
    }
    Ok(Snapshot {
        key,
        database,
        length,
        digest,
    })
}

fn context(vault: VaultId, checkpoint: [u8; 16], envelope: &[u8]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(32 + envelope.len());
    aad.extend_from_slice(&vault.0);
    aad.extend_from_slice(&checkpoint);
    aad.extend_from_slice(envelope);
    aad
}
