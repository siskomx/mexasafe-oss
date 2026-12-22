//! Encrypted snapshots and signed receipts for prepared collection revisions.

use std::{fs::OpenOptions, io, path::Path, sync::Arc};

use rusqlite::{Connection, TransactionBehavior, params_from_iter, types::ToSqlOutput};
use vault_protocol::VaultId;

use super::{
    CollectionIdentity, CollectionKey, Error, Head, PreparedCommit, Store, VersionWrite,
    append_commit, backup,
};

const RECEIPT_CONTEXT: &[u8; 8] = b"MXREPL\x01\0";
const BINDING_BYTES: usize = 8 + 48 + 8 + 32 + 8 + 32;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReplicaBinding {
    pub scope: CollectionIdentity,
    pub head: Head,
    pub bytes: u64,
    pub sha256: [u8; 32],
}

impl ReplicaBinding {
    pub const MESSAGE_BYTES: usize = BINDING_BYTES;

    pub fn receipt_message(self) -> [u8; BINDING_BYTES] {
        let mut message = [0; BINDING_BYTES];
        message[..8].copy_from_slice(RECEIPT_CONTEXT);
        message[8..24].copy_from_slice(&self.scope.vault.0);
        message[24..40].copy_from_slice(&self.scope.collection);
        message[40..56].copy_from_slice(&self.scope.key_id);
        message[56..64].copy_from_slice(&self.head.sequence.to_le_bytes());
        message[64..80].copy_from_slice(&self.head.root.directory);
        message[80..96].copy_from_slice(&self.head.root.revision);
        message[96..104].copy_from_slice(&self.bytes.to_le_bytes());
        message[104..].copy_from_slice(&self.sha256);
        message
    }

    pub fn from_receipt_message(message: &[u8]) -> Option<Self> {
        use super::ManifestId;

        let message: &[u8; BINDING_BYTES] = message.try_into().ok()?;
        if !message.starts_with(RECEIPT_CONTEXT) {
            return None;
        }
        let binding = Self {
            scope: CollectionIdentity {
                vault: VaultId(message[8..24].try_into().ok()?),
                collection: message[24..40].try_into().ok()?,
                key_id: message[40..56].try_into().ok()?,
            },
            head: Head {
                sequence: u64::from_le_bytes(message[56..64].try_into().ok()?),
                root: ManifestId {
                    directory: message[64..80].try_into().ok()?,
                    revision: message[80..96].try_into().ok()?,
                },
            },
            bytes: u64::from_le_bytes(message[96..104].try_into().ok()?),
            sha256: message[104..].try_into().ok()?,
        };
        (binding.head.sequence != 0
            && binding.bytes != 0
            && ![
                binding.scope.vault.0,
                binding.scope.collection,
                binding.scope.key_id,
                binding.head.root.directory,
                binding.head.root.revision,
            ]
            .contains(&[0; 16]))
        .then_some(binding)
    }
}

#[derive(Debug)]
pub enum ReplicaError {
    Io(io::Error),
    Store(Error),
    Copy(backup::Error),
}

/// The trusted service returns a binding only after authenticating its receipt.
pub trait CommitReplicator: Send + Sync {
    fn confirm(
        &self,
        capture: &mut dyn FnMut(&Path) -> Result<ReplicaBinding, ReplicaError>,
    ) -> io::Result<ReplicaBinding>;
}

impl From<rusqlite::Error> for ReplicaError {
    fn from(error: rusqlite::Error) -> Self {
        Self::Store(Error::Sqlite(error))
    }
}

impl Store {
    pub fn with_replication(mut self, replicator: Arc<dyn CommitReplicator>) -> Self {
        self.replicator = Some(replicator);
        self
    }

    pub(super) fn confirm_replication(
        &self,
        prepared: &mut PreparedCommit,
        capture: impl FnOnce(&PreparedCommit, &Path) -> Result<ReplicaBinding, ReplicaError>,
    ) -> Result<(), Error> {
        let Some(replicator) = &self.replicator else {
            return Ok(());
        };
        let mut capture = Some(capture);
        let mut captured = None;
        let confirmed = replicator
            .confirm(&mut |destination| {
                let capture = capture.take().ok_or_else(|| {
                    ReplicaError::Io(io::Error::other("replica already requested"))
                })?;
                let binding = capture(prepared, destination)?;
                captured = Some(binding);
                Ok(binding)
            })
            .map_err(Error::Io)?;
        if captured != Some(confirmed) {
            return Err(Error::Io(io::Error::other(
                "receipt differs from the captured collection replica",
            )));
        }
        prepared.replicated = true;
        Ok(())
    }

    pub(super) fn require_replication(&self, prepared: &PreparedCommit) -> Result<(), Error> {
        if self.replicator.is_some() && !prepared.replicated {
            return Err(Error::Io(io::Error::other(
                "verified collection replica receipt required",
            )));
        }
        Ok(())
    }

    /// Write a detached, encrypted database that includes the exact prepared
    /// revision. The source store's published head stays unchanged. The caller
    /// owns the private staging directory and removes it if this fails.
    pub fn stage_commit_replica(
        &self,
        key: &CollectionKey,
        prepared: &PreparedCommit,
        destination: &Path,
    ) -> Result<ReplicaBinding, ReplicaError> {
        self.check_scope(key).map_err(ReplicaError::Store)?;
        if prepared.store_instance != self.instance || prepared.scope != self.scope {
            return Err(ReplicaError::Store(Error::Conflict));
        }
        backup::copy_database(&self.connection, destination).map_err(ReplicaError::Copy)?;
        let detached = Self::open(destination, self.scope).map_err(ReplicaError::Store)?;
        finish_snapshot(detached, key, prepared, destination, None)
    }
}

impl VersionWrite<'_> {
    /// Capture a prepared save while its encrypted objects are still staged.
    /// SQLite's backup API cannot read from a source write transaction.
    pub fn stage_commit_replica(
        &self,
        key: &CollectionKey,
        prepared: &PreparedCommit,
        destination: &Path,
    ) -> Result<ReplicaBinding, ReplicaError> {
        stage_transaction_replica(self.store, &self.transaction, key, prepared, destination)
    }
}

pub(super) fn stage_transaction_replica(
    store: &Store,
    transaction: &Connection,
    key: &CollectionKey,
    prepared: &PreparedCommit,
    destination: &Path,
) -> Result<ReplicaBinding, ReplicaError> {
    store.check_scope(key).map_err(ReplicaError::Store)?;
    if prepared.store_instance != store.instance || prepared.scope != store.scope {
        return Err(ReplicaError::Store(Error::Conflict));
    }
    let detached = Store::create(destination, store.scope).map_err(ReplicaError::Store)?;
    finish_snapshot(detached, key, prepared, destination, Some(transaction))
}

fn finish_snapshot(
    mut detached: Store,
    key: &CollectionKey,
    prepared: &PreparedCommit,
    path: &Path,
    staged: Option<&Connection>,
) -> Result<ReplicaBinding, ReplicaError> {
    {
        let transaction = detached
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if let Some(source) = staged {
            copy_staged_rows(source, &transaction)?;
        }
        append_commit(&transaction, prepared.store_instance, prepared)
            .map_err(ReplicaError::Store)?;
        transaction
            .commit()
            .map_err(|error| ReplicaError::Store(Error::DurabilityUnknown(error)))?;
    }
    detached
        .verify_checkpoint(key, prepared.next)
        .map_err(ReplicaError::Store)?;
    drop(detached);
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .map_err(ReplicaError::Io)?;
    file.sync_all().map_err(ReplicaError::Io)?;
    let (bytes, sha256) = backup::fingerprint_database(file, None).map_err(ReplicaError::Copy)?;
    Ok(ReplicaBinding {
        scope: prepared.scope,
        head: prepared.next,
        bytes,
        sha256,
    })
}

fn copy_staged_rows(source: &Connection, destination: &Connection) -> Result<(), ReplicaError> {
    const TABLES: [&str; 11] = [
        "objects",
        "object_parts",
        "manifests",
        "commits",
        "quota",
        "history_retention",
        "history_rule",
        "history_kept",
        "history_retired",
        "edit_checkpoints",
        "workspace_checkpoints",
    ];
    let mut schema = source.prepare(
        "SELECT name FROM sqlite_schema WHERE type='table' AND name NOT LIKE 'sqlite_%'",
    )?;
    let tables = schema
        .query_map([], |row| row.get::<_, String>(0))?
        .collect::<Result<Vec<_>, _>>()?;
    if tables.len() != TABLES.len() + 1
        || !tables
            .iter()
            .all(|table| table == "scope" || TABLES.contains(&table.as_str()))
    {
        return Err(ReplicaError::Store(Error::UnsupportedDatabase));
    }
    destination.execute("DELETE FROM quota", [])?;
    for table in TABLES {
        let mut read = source.prepare(&format!("SELECT * FROM {table}"))?;
        let columns = read.column_count();
        let placeholders = vec!["?"; columns].join(",");
        let mut insert =
            destination.prepare(&format!("INSERT INTO {table} VALUES({placeholders})"))?;
        let mut rows = read.query([])?;
        while let Some(row) = rows.next()? {
            let values = (0..columns)
                .map(|column| row.get_ref(column).map(ToSqlOutput::Borrowed))
                .collect::<Result<Vec<_>, _>>()?;
            insert.execute(params_from_iter(values))?;
        }
    }
    Ok(())
}
