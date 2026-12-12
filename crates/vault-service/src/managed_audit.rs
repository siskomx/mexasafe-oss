//! Independent custody of sealed journal batches without a database server.

use std::{fs::OpenOptions, io, path::Path};

use rusqlite::{Connection, OpenFlags, OptionalExtension, TransactionBehavior, params};
use vault_protocol::VaultId;

use crate::auth::ledger::{
    AuditArchive, AuditCheckpoint, MAX_MANAGED_BATCH_BYTES, inspect_managed_audit_batch,
};

mod transport;
#[cfg(windows)]
pub(crate) use transport::StopDelivery;
pub use transport::{Destination, TransferError, start_receiver};
#[cfg(windows)]
pub(crate) mod windows_credentials;

const APPLICATION_ID: i64 = 0x4d58_4152;
const FORMAT: i64 = 1;
const SCHEMA: &str = "
    CREATE TABLE streams (
        vault BLOB PRIMARY KEY CHECK(length(vault)=16),
        sequence INTEGER NOT NULL CHECK(sequence>=0),
        digest BLOB NOT NULL CHECK(length(digest)=32)
    ) STRICT, WITHOUT ROWID;
    CREATE TABLE segments (
        vault BLOB NOT NULL REFERENCES streams(vault),
        previous INTEGER NOT NULL CHECK(previous>=0),
        through INTEGER NOT NULL CHECK(through>previous),
        sha256 BLOB NOT NULL CHECK(length(sha256)=32),
        body BLOB NOT NULL,
        PRIMARY KEY(vault, previous),
        UNIQUE(vault, through)
    ) STRICT, WITHOUT ROWID;
";

#[derive(Debug)]
pub enum Error {
    Io(io::Error),
    Storage(rusqlite::Error),
    Unconfirmed(rusqlite::Error),
    InvalidArchive,
    UnknownVault,
    HistoryConflict,
}

impl From<rusqlite::Error> for Error {
    fn from(value: rusqlite::Error) -> Self {
        Self::Storage(value)
    }
}

/// The receiver operator chooses a private file and registers permitted vaults.
/// A network caller must authenticate the uploader for that exact vault
/// before invoking `append`. The receiver never needs the vault ledger key.
pub struct Receiver {
    connection: Connection,
    #[cfg(windows)]
    _directory: Option<crate::windows_security::PinnedServiceDirectory>,
}

impl Receiver {
    pub fn create(path: &Path) -> Result<Self, Error> {
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .map_err(Error::Io)?;
        let mut connection = open(path)?;
        let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute_batch(SCHEMA)?;
        tx.pragma_update(None, "application_id", APPLICATION_ID)?;
        tx.pragma_update(None, "user_version", FORMAT)?;
        tx.commit().map_err(Error::Unconfirmed)?;
        Ok(Self {
            connection,
            #[cfg(windows)]
            _directory: None,
        })
    }

    pub fn open(path: &Path) -> Result<Self, Error> {
        let connection = open(path)?;
        let application: i64 =
            connection.pragma_query_value(None, "application_id", |row| row.get(0))?;
        let format: i64 = connection.pragma_query_value(None, "user_version", |row| row.get(0))?;
        if (application, format) != (APPLICATION_ID, FORMAT) {
            return Err(Error::InvalidArchive);
        }
        Ok(Self {
            connection,
            #[cfg(windows)]
            _directory: None,
        })
    }

    #[cfg(windows)]
    pub(crate) fn with_directory_pin(
        mut self,
        directory: crate::windows_security::PinnedServiceDirectory,
    ) -> Self {
        self._directory = Some(directory);
        self
    }

    pub fn register_vault(&mut self, vault: VaultId) -> Result<(), Error> {
        if vault.0 == [0; 16] {
            return Err(Error::UnknownVault);
        }
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT INTO streams VALUES(?1,0,?2) ON CONFLICT(vault) DO NOTHING",
            params![vault.0, [0u8; 32]],
        )?;
        tx.commit().map_err(Error::Unconfirmed)
    }

    /// Return a receipt after an exact retry or successful durable publication.
    pub fn append(
        &mut self,
        vault: VaultId,
        body: &[u8],
        sha256: [u8; 32],
    ) -> Result<AuditArchive, Error> {
        let receipt =
            inspect_managed_audit_batch(vault, body, sha256).map_err(|_| Error::InvalidArchive)?;
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let head = head(&tx, vault)?;
        if head.sequence >= receipt.through.sequence {
            let previous = receipt.previous.sequence;
            let stored = read_segment(&tx, vault, previous)?;
            if stored.as_ref().is_none_or(|(stored, digest)| {
                stored.as_slice() != body || *digest != receipt.sha256
            }) {
                return Err(Error::HistoryConflict);
            }
        } else {
            if head != receipt.previous {
                return Err(Error::HistoryConflict);
            }
            tx.execute(
                "INSERT INTO segments VALUES(?1,?2,?3,?4,?5)",
                params![
                    vault.0,
                    receipt.previous.sequence,
                    receipt.through.sequence,
                    receipt.sha256,
                    body
                ],
            )?;
            let updated = tx.execute(
                "UPDATE streams SET sequence=?2,digest=?3 WHERE vault=?1",
                params![vault.0, receipt.through.sequence, receipt.through.digest],
            )?;
            if updated != 1 {
                return Err(Error::HistoryConflict);
            }
        }
        tx.commit().map_err(Error::Unconfirmed)?;
        Ok(receipt)
    }

    /// Retrieve the bounded sealed bytes under independent operator custody.
    pub fn segment(&self, vault: VaultId, previous: i64) -> Result<Option<Vec<u8>>, Error> {
        head(&self.connection, vault)?;
        read_segment(&self.connection, vault, previous)?
            .map(|(body, digest)| {
                let receipt = inspect_managed_audit_batch(vault, &body, digest)
                    .map_err(|_| Error::InvalidArchive)?;
                if receipt.previous.sequence != previous {
                    return Err(Error::HistoryConflict);
                }
                Ok(body)
            })
            .transpose()
    }
}

fn open(path: &Path) -> Result<Connection, Error> {
    let connection = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    connection.busy_timeout(std::time::Duration::ZERO)?;
    connection.pragma_update(None, "journal_mode", "DELETE")?;
    connection.pragma_update(None, "synchronous", "EXTRA")?;
    connection.pragma_update(None, "foreign_keys", true)?;
    Ok(connection)
}

fn head(connection: &Connection, vault: VaultId) -> Result<AuditCheckpoint, Error> {
    let (sequence, digest): (i64, Vec<u8>) = connection
        .query_row(
            "SELECT sequence,substr(digest,1,33) FROM streams WHERE vault=?1",
            params![vault.0],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?
        .ok_or(Error::UnknownVault)?;
    let digest = digest.try_into().map_err(|_| Error::InvalidArchive)?;
    if sequence < 0 || (sequence == 0) != (digest == [0; 32]) {
        return Err(Error::InvalidArchive);
    }
    Ok(AuditCheckpoint { sequence, digest })
}

type StoredSegment = (Vec<u8>, [u8; 32]);

fn read_segment(
    connection: &Connection,
    vault: VaultId,
    previous: i64,
) -> Result<Option<StoredSegment>, Error> {
    let row: Option<(Vec<u8>, Vec<u8>)> = connection
        .query_row(
            "SELECT substr(body,1,?3),substr(sha256,1,33)
             FROM segments WHERE vault=?1 AND previous=?2",
            params![vault.0, previous, (MAX_MANAGED_BATCH_BYTES + 1) as i64],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    row.map(|(body, digest)| Ok((body, digest.try_into().map_err(|_| Error::InvalidArchive)?)))
        .transpose()
}
