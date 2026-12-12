//! Verified ciphertext backup bundles and restore to a new locked store.

use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    time::Duration,
};

use chacha20poly1305::AeadInOut;
use rusqlite::{
    Connection, OpenFlags,
    backup::{Backup, StepResult},
};
use sha2::{Digest, Sha256};

use super::{
    backup_input::open_regular,
    commit_record::{Head, id_bytes},
    envelope::{
        self, CollectionIdentity, CollectionKey, ENVELOPE_BYTES, RecipientKey, RecipientKind,
        collection_context,
    },
    manifest::ManifestId,
    sqlite::{self, Store},
};

const DATABASE: &str = "vault.db";
const MANIFEST: &str = "backup.manifest";
const HEADER: [u8; 8] = *b"MXBKP\0\x01\0";
const ENVELOPE_END: usize = HEADER.len() + ENVELOPE_BYTES;
const NONCE_END: usize = ENVELOPE_END + 24;
const PAYLOAD_END: usize = NONCE_END + 80;
const RECORD_BYTES: usize = PAYLOAD_END + 16;

#[derive(Debug)]
pub enum Error {
    Io(io::Error),
    Sqlite(rusqlite::Error),
    Store(sqlite::Error),
    Envelope(envelope::Error),
    Entropy(getrandom::Error),
    InvalidManifest,
    WrongRecipient,
    WrongCheckpoint,
    DatabaseMismatch,
    CopyBusy,
}

impl From<io::Error> for Error {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}

impl From<rusqlite::Error> for Error {
    fn from(value: rusqlite::Error) -> Self {
        Self::Sqlite(value)
    }
}

struct Snapshot {
    head: Head,
    bytes: u64,
    digest: [u8; 32],
}

pub(super) fn create(
    source: &Connection,
    directory: &Path,
    key: &CollectionKey,
    expected: Head,
    recovery_envelope: &[u8; ENVELOPE_BYTES],
) -> Result<(), Error> {
    if !envelope::is_collection_envelope(recovery_envelope) {
        return Err(Error::InvalidManifest);
    }
    fs::create_dir(directory)?;
    let database_path = directory.join(DATABASE);
    copy_database(source, &database_path)?;

    let mut detached = Store::open(&database_path, key.identity()).map_err(Error::Store)?;
    detached
        .verify_checkpoint(key, expected)
        .map_err(Error::Store)?;
    drop(detached);
    let database = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&database_path)?;
    database.sync_all()?;
    let (bytes, digest) = fingerprint_database(database, None)?;
    let snapshot = Snapshot {
        head: expected,
        bytes,
        digest,
    };
    let record = encode(key, recovery_envelope, &snapshot)?;

    // The completion record is last. A partial directory or manifest does
    // not qualify as a backup and is never written over by a retry.
    let mut complete = new_file(&directory.join(MANIFEST))?;
    complete.write_all(&record)?;
    complete.sync_all()?;
    Ok(())
}

pub(super) fn copy_sealed(source: &Connection, path: &Path) -> Result<(u64, [u8; 32]), Error> {
    copy_database(source, path)?;
    let database = OpenOptions::new().read(true).write(true).open(path)?;
    database.sync_all()?;
    fingerprint_database(database, None)
}

/// Stage one component of a keyless archive (ADR 0817). The caller has
/// authenticated `length` and `digest` and unwrapped `key` from the restored
/// ledger's recovery record. The complete file is checked before SQLite opens it.
pub fn restore_sealed(
    directory: &Path,
    destination: &Path,
    key: &CollectionKey,
    length: u64,
    digest: [u8; 32],
    create: impl FnOnce(&Path) -> io::Result<()>,
) -> Result<Head, Error> {
    let source = open_regular(&directory.join(DATABASE))?;
    if length == 0 || source.metadata()?.len() != length {
        return Err(Error::DatabaseMismatch);
    }
    create(destination)?;
    let mut guard = RemoveOnFailure(Some(destination.to_path_buf()));
    let database_path = destination.join(DATABASE);
    copy_verified_database(source, &database_path, length, digest)?;
    let mut restored = Store::open(&database_path, key.identity()).map_err(Error::Store)?;
    let head = restored
        .head(key)
        .map_err(Error::Store)?
        .ok_or(Error::WrongCheckpoint)?;
    restored
        .verify_checkpoint(key, head)
        .map_err(Error::Store)?;
    drop(restored);
    guard.0 = None;
    Ok(head)
}

/// Exclusively create a detached SQLite snapshot in a caller-controlled
/// directory. The caller verifies and publishes its own completion record.
pub fn copy_database(source: &Connection, database_path: &Path) -> Result<(), Error> {
    new_file(database_path)?;
    let destination_flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW;
    let mut destination = Connection::open_with_flags(database_path, destination_flags)?;
    destination.busy_timeout(Duration::ZERO)?;
    destination.pragma_update(None, "synchronous", "EXTRA")?;
    {
        let backup = Backup::new(source, &mut destination)?;
        if !matches!(backup.step(-1)?, StepResult::Done) {
            return Err(Error::CopyBusy);
        }
    }
    destination
        .close()
        .map_err(|(_, error)| Error::Sqlite(error))
}

/// Hash an open snapshot from its current read position with an optional limit.
pub fn fingerprint_database(database: File, limit: Option<u64>) -> Result<(u64, [u8; 32]), Error> {
    copy_and_hash(database, io::sink(), limit)
}

/// Copy a verified backup into a new protected location. This restores
/// ciphertext only. The caller keeps ordinary sessions locked and performs
/// separate recovery policy and credential reconciliation.
pub fn restore_into(
    directory: &Path,
    destination: &Path,
    scope: CollectionIdentity,
    recovery: &RecipientKey,
    expected: Head,
) -> Result<Head, Error> {
    restore_snapshot(
        directory,
        destination,
        scope,
        recovery,
        expected,
        None,
        |path| fs::create_dir(path),
    )
}

/// Stage the exact component recorded by a trusted vault manifest.
pub fn restore_verified_into(
    directory: &Path,
    destination: &Path,
    scope: CollectionIdentity,
    recovery: &RecipientKey,
    expected: Head,
    manifest: [u8; 32],
) -> Result<Head, Error> {
    restore_verified_with_directory(
        directory,
        destination,
        scope,
        recovery,
        expected,
        manifest,
        |path| fs::create_dir(path),
    )
}

/// Create the destination through a trusted platform adapter. The callback
/// must create a fresh directory exclusively or return an error.
pub fn restore_verified_with_directory(
    directory: &Path,
    destination: &Path,
    scope: CollectionIdentity,
    recovery: &RecipientKey,
    expected: Head,
    manifest: [u8; 32],
    create: impl FnOnce(&Path) -> io::Result<()>,
) -> Result<Head, Error> {
    restore_snapshot(
        directory,
        destination,
        scope,
        recovery,
        expected,
        Some(manifest),
        create,
    )
}

fn restore_snapshot(
    directory: &Path,
    destination: &Path,
    scope: CollectionIdentity,
    recovery: &RecipientKey,
    expected: Head,
    manifest: Option<[u8; 32]>,
    create: impl FnOnce(&Path) -> io::Result<()>,
) -> Result<Head, Error> {
    let (_, key, snapshot, source) = open_snapshot(directory, scope, recovery, expected, manifest)?;
    // Exclusive directory creation also excludes preexisting SQLite sidecars.
    create(destination)?;
    let mut guard = RemoveOnFailure(Some(destination.to_path_buf()));
    let database_path = destination.join(DATABASE);
    copy_verified_database(source, &database_path, snapshot.bytes, snapshot.digest)?;
    // Authenticate the complete file before the SQLite library opens it.
    let mut restored = Store::open(&database_path, scope).map_err(Error::Store)?;
    restored
        .verify_checkpoint(&key, snapshot.head)
        .map_err(Error::Store)?;
    drop(restored);
    guard.0 = None;
    Ok(snapshot.head)
}

/// Copy an authenticated database into an exclusive file. The caller owns
/// the fresh destination directory and is responsible for cleanup on error.
pub fn copy_verified_database(
    source: File,
    path: &Path,
    expected_length: u64,
    expected_digest: [u8; 32],
) -> Result<(), Error> {
    let mut target = new_file(path)?;
    let (length, digest) = copy_and_hash(source, &mut target, Some(expected_length))?;
    if length != expected_length || digest != expected_digest {
        return Err(Error::DatabaseMismatch);
    }
    target.sync_all()?;
    Ok(())
}

/// Verify the collection backup and return the digest of its sealed manifest.
/// A vault-level checkpoint can require that exact manifest independently of
/// the authenticated root, which may appear in more than one backup.
pub fn verify(
    directory: &Path,
    scope: CollectionIdentity,
    recovery: &RecipientKey,
    expected: Head,
    expected_manifest: Option<[u8; 32]>,
) -> Result<[u8; 32], Error> {
    let (manifest, _, snapshot, database) =
        open_snapshot(directory, scope, recovery, expected, expected_manifest)?;
    let (bytes, digest) = fingerprint_database(database, Some(snapshot.bytes))?;
    if bytes != snapshot.bytes || digest != snapshot.digest {
        return Err(Error::DatabaseMismatch);
    }
    Ok(manifest)
}

fn open_snapshot(
    directory: &Path,
    scope: CollectionIdentity,
    recovery: &RecipientKey,
    expected: Head,
    expected_manifest: Option<[u8; 32]>,
) -> Result<([u8; 32], CollectionKey, Snapshot, File), Error> {
    if recovery.identity().kind != RecipientKind::Recovery {
        return Err(Error::WrongRecipient);
    }
    let mut manifest = Vec::with_capacity(RECORD_BYTES + 1);
    open_regular(&directory.join(MANIFEST))?
        .take((RECORD_BYTES + 1) as u64)
        .read_to_end(&mut manifest)?;
    let digest = Sha256::digest(&manifest).into();
    if expected_manifest.is_some_and(|expected| expected != digest) {
        return Err(Error::WrongCheckpoint);
    }
    let (key, snapshot) = decode(scope, recovery, &manifest)?;
    if snapshot.head != expected {
        return Err(Error::WrongCheckpoint);
    }
    let source = open_regular(&directory.join(DATABASE))?;
    if source.metadata()?.len() != snapshot.bytes {
        return Err(Error::DatabaseMismatch);
    }
    Ok((digest, key, snapshot, source))
}

fn encode(
    key: &CollectionKey,
    envelope: &[u8; ENVELOPE_BYTES],
    snapshot: &Snapshot,
) -> Result<[u8; RECORD_BYTES], Error> {
    let mut nonce = [0; 24];
    getrandom::fill(&mut nonce).map_err(Error::Entropy)?;
    let mut result = [0; RECORD_BYTES];
    result[..8].copy_from_slice(&HEADER);
    result[8..ENVELOPE_END].copy_from_slice(envelope);
    result[ENVELOPE_END..NONCE_END].copy_from_slice(&nonce);
    let payload = &mut result[NONCE_END..PAYLOAD_END];
    payload[..8].copy_from_slice(&snapshot.head.sequence.to_le_bytes());
    payload[8..40].copy_from_slice(&id_bytes(snapshot.head.root));
    payload[40..48].copy_from_slice(&snapshot.bytes.to_le_bytes());
    payload[48..].copy_from_slice(&snapshot.digest);
    let tag = key
        .cipher()
        .encrypt_inout_detached(
            &nonce.into(),
            &aad(key.identity(), envelope),
            payload.into(),
        )
        .map_err(|_| Error::InvalidManifest)?;
    result[PAYLOAD_END..].copy_from_slice(&tag);
    Ok(result)
}

fn decode(
    scope: CollectionIdentity,
    recipient: &RecipientKey,
    record: &[u8],
) -> Result<(CollectionKey, Snapshot), Error> {
    if record.len() != RECORD_BYTES || record[..8] != HEADER {
        return Err(Error::InvalidManifest);
    }
    let envelope = array(&record[8..ENVELOPE_END])?;
    let key = recipient
        .unwrap_collection(scope, &envelope)
        .map_err(Error::Envelope)?;
    let nonce = array::<24>(&record[ENVELOPE_END..NONCE_END])?;
    let tag = array::<16>(&record[PAYLOAD_END..])?;
    let mut payload = array::<80>(&record[NONCE_END..PAYLOAD_END])?;
    key.cipher()
        .decrypt_inout_detached(
            &nonce.into(),
            &aad(scope, &envelope),
            payload.as_mut_slice().into(),
            &tag.into(),
        )
        .map_err(|_| Error::InvalidManifest)?;
    let sequence = u64::from_le_bytes(array(&payload[..8])?);
    let root = ManifestId {
        directory: array(&payload[8..24])?,
        revision: array(&payload[24..40])?,
    };
    let bytes = u64::from_le_bytes(array(&payload[40..48])?);
    if bytes == 0 || sequence == 0 {
        return Err(Error::InvalidManifest);
    }
    let digest = array(&payload[48..])?;
    Ok((
        key,
        Snapshot {
            head: Head { sequence, root },
            bytes,
            digest,
        },
    ))
}

fn aad(scope: CollectionIdentity, envelope: &[u8; ENVELOPE_BYTES]) -> [u8; 56 + ENVELOPE_BYTES] {
    let mut ad = [0; 56 + ENVELOPE_BYTES];
    ad[..8].copy_from_slice(&HEADER);
    ad[8..56].copy_from_slice(&collection_context(scope));
    ad[56..].copy_from_slice(envelope);
    ad
}

fn array<const N: usize>(bytes: &[u8]) -> Result<[u8; N], Error> {
    bytes.try_into().map_err(|_| Error::InvalidManifest)
}

fn copy_and_hash(
    mut reader: impl Read,
    mut output: impl Write,
    limit: Option<u64>,
) -> Result<(u64, [u8; 32]), Error> {
    let mut hasher = Sha256::new();
    let mut buffer = [0; 64 * 1024];
    let mut length = 0u64;
    loop {
        let count = match reader.read(&mut buffer) {
            Ok(0) => break,
            Ok(count) => count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error.into()),
        };
        length = length
            .checked_add(count as u64)
            .ok_or(Error::DatabaseMismatch)?;
        if limit.is_some_and(|max| length > max) {
            return Err(Error::DatabaseMismatch);
        }
        hasher.update(&buffer[..count]);
        output.write_all(&buffer[..count])?;
    }
    Ok((length, hasher.finalize().into()))
}

fn new_file(path: &Path) -> io::Result<File> {
    OpenOptions::new().write(true).create_new(true).open(path)
}

struct RemoveOnFailure(Option<PathBuf>);

impl Drop for RemoveOnFailure {
    fn drop(&mut self) {
        if let Some(path) = self.0.take() {
            let _ = fs::remove_file(path.join(DATABASE));
            let _ = fs::remove_dir(path);
        }
    }
}
