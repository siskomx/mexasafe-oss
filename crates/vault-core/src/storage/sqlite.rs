//! Transactional encrypted vault storage. SQLite sees encrypted bodies and
//! opaque indices. The installer must protect the database and journal paths.

use std::{
    fs::OpenOptions,
    io::{self, Cursor, Read, Write},
    num::NonZeroU64,
    path::Path,
    sync::Arc,
    time::Duration,
};

use rusqlite::{
    Connection, OpenFlags, OptionalExtension, Statement, Transaction, TransactionBehavior, params,
};
use sha2::{Digest, Sha256};
use vault_protocol::ResourceId;

#[cfg(test)]
#[path = "sqlite_publication_tests.rs"]
mod publication_tests;

#[path = "sqlite_replica.rs"]
mod replica;
pub use replica::{CommitReplicator, ReplicaBinding, ReplicaError};

use super::{
    commit_record::{RECORD_BYTES, RecordError, id_bytes, open_record, seal_record},
    envelope::{self, CollectionIdentity, CollectionKey, collection_context},
    manifest::{self, Entry, ManifestId, Target},
    object::{self, ObjectIdentity, VersionId},
    sqlite_access::SharedAccess,
    sqlite_backup as backup, sqlite_edit_checkpoints as edit_checkpoints,
    sqlite_maintenance as maintenance, sqlite_prune as prune, sqlite_quota as quota,
    sqlite_retention as retention,
};

pub use super::{
    commit_record::Head,
    sqlite_access::HistoryRetirementLease,
    sqlite_edit_checkpoints::{EditCheckpoint, EditCheckpointScope},
    sqlite_maintenance::Reclaimed,
    sqlite_prune::{PruneGoal, PrunePlan, PruneRule},
    sqlite_quota::{Budget, QuotaKind, QuotaLimits, QuotaUsage},
    sqlite_retention::RetentionRule,
};

const APPLICATION_ID: i64 = 0x4d58_5354;
const SCHEMA_VERSION: i64 = 10;
const COMMIT_TIME_SCHEMA_VERSION: i64 = 9;
const WORKSPACE_SCHEMA_VERSION: i64 = 8;
const LAST_WRITE_TIME_SCHEMA_VERSION: i64 = 7;
const VERSION_CREATION_TIME_SCHEMA_VERSION: i64 = 6;
const RETENTION_RULE_SCHEMA_VERSION: i64 = 5;
const HISTORY_BOUNDARY_SCHEMA_VERSION: i64 = 4;
const CHECKPOINT_SCHEMA_VERSION: i64 = 3;
const QUOTA_SCHEMA_VERSION: i64 = 2;
const LEGACY_SCHEMA_VERSION: i64 = 1;
const JOURNAL_SYNC_EXTRA: i64 = 3;
const SEALED_TIME_BYTES: usize = 24 + 8 + 16;
pub const ROOT_COMMIT_BYTES: u64 = (RECORD_BYTES + SEALED_TIME_BYTES) as u64;

const SCHEMA: &str = "
    CREATE TABLE scope (id INTEGER PRIMARY KEY CHECK(id = 1),
        context BLOB NOT NULL CHECK(length(context) = 48)) STRICT;
    CREATE TABLE objects (object BLOB NOT NULL CHECK(length(object) = 16),
        version BLOB NOT NULL CHECK(length(version) = 16),
        PRIMARY KEY(object, version)) STRICT, WITHOUT ROWID;
    CREATE TABLE object_parts (object BLOB NOT NULL, version BLOB NOT NULL,
        pos INTEGER NOT NULL CHECK(pos >= 0),
        body BLOB NOT NULL CHECK(length(body) BETWEEN 1 AND 65536),
        PRIMARY KEY(object, version, pos),
        FOREIGN KEY(object, version) REFERENCES objects(object, version)) STRICT, WITHOUT ROWID;
    CREATE TABLE manifests (id BLOB PRIMARY KEY CHECK(length(id) = 32),
        body BLOB NOT NULL CHECK(length(body) > 0)) STRICT, WITHOUT ROWID;
    CREATE TABLE commits (sequence INTEGER PRIMARY KEY CHECK(sequence > 0),
        body BLOB NOT NULL CHECK(length(body) = 112),
        sealed_time BLOB CHECK(length(sealed_time) = 48)) STRICT;
";

#[derive(Debug)]
pub enum Error {
    Io(io::Error),
    Sqlite(rusqlite::Error),
    /// A commit returned an error. Reopen and reconcile before retrying.
    DurabilityUnknown(rusqlite::Error),
    UnsupportedDatabase,
    WrongCollection,
    CollectionBusy,
    MaintenanceCancelled,
    Conflict,
    HistoryRetired,
    RetentionRequired,
    InvalidRecord,
    MissingDependency,
    InvalidQuota,
    QuotaExceeded(QuotaKind),
    Entropy(getrandom::Error),
    Object(object::Error),
    Manifest(manifest::Error),
    Envelope(envelope::Error),
}

impl From<rusqlite::Error> for Error {
    fn from(error: rusqlite::Error) -> Self {
        Self::Sqlite(error)
    }
}

impl From<RecordError> for Error {
    fn from(error: RecordError) -> Self {
        match error {
            RecordError::InvalidRecord => Self::InvalidRecord,
            RecordError::Entropy(error) => Self::Entropy(error),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HistoryReview {
    pub oldest: Head,
    pub current: Head,
    pub rule: RetentionRule,
}

struct PreparedHistoryChange<'a, T> {
    transaction: Transaction<'a>,
    outcome: T,
}

impl<T> PreparedHistoryChange<'_, T> {
    fn publish(self) -> Result<T, Error> {
        self.transaction
            .commit()
            .map_err(Error::DurabilityUnknown)?;
        Ok(self.outcome)
    }
}

pub struct PreparedHistoryRetirement<'a> {
    collection: CollectionIdentity,
    review: HistoryReview,
    retain_from: Head,
    change: PreparedHistoryChange<'a, Reclaimed>,
}

impl PreparedHistoryRetirement<'_> {
    pub fn scope(&self) -> (CollectionIdentity, HistoryReview, Head) {
        (self.collection, self.review, self.retain_from)
    }

    /// Call inside the owning service's final authorization boundary.
    pub fn publish(self) -> Result<Reclaimed, Error> {
        self.change.publish()
    }
}

pub struct PreparedRetentionChange<'a> {
    collection: CollectionIdentity,
    expected: RetentionRule,
    change: PreparedHistoryChange<'a, RetentionRule>,
}

impl PreparedRetentionChange<'_> {
    pub fn scope(&self) -> (CollectionIdentity, RetentionRule, Option<NonZeroU64>) {
        (
            self.collection,
            self.expected,
            self.change.outcome.minimum_revisions,
        )
    }

    /// Call inside the owning service's final authorization boundary.
    pub fn publish(self) -> Result<RetentionRule, Error> {
        self.change.publish()
    }
}

pub struct Store {
    connection: Connection,
    scope: CollectionIdentity,
    instance: [u8; 16],
    access: CollectionAccess,
    replicator: Option<Arc<dyn CommitReplicator>>,
}

pub struct PreparedFolderPublication<'a> {
    transaction: Transaction<'a>,
    head: Head,
}

pub struct PreparedCollectionRestore<'a> {
    collection: CollectionIdentity,
    expected: Head,
    retained: Head,
    write: VersionWrite<'a>,
    prepared: PreparedCommit,
}

impl PreparedCollectionRestore<'_> {
    pub fn scope(&self) -> (CollectionIdentity, Head, Head) {
        (self.collection, self.expected, self.retained)
    }

    /// Append a new revision under the owning service's final authorization.
    pub fn publish(self) -> Result<Head, Error> {
        self.write.publish(self.prepared)
    }
}

impl PreparedFolderPublication<'_> {
    /// Commit the initial root and retire its migration markers together.
    /// Call inside the service's final setup authorization boundary.
    pub fn publish(self) -> Result<Head, Error> {
        self.transaction
            .commit()
            .map_err(Error::DurabilityUnknown)?;
        Ok(self.head)
    }
}

enum CollectionAccess {
    Shared(SharedAccess),
    Retirement { _lease: HistoryRetirementLease },
}

/// Enlists replacement data and its root in the same transaction.
pub struct VersionWrite<'a> {
    store: &'a Store,
    transaction: Transaction<'a>,
}

impl<'a> VersionWrite<'a> {
    /// Read the active root from this write transaction's view.
    pub fn head(&self, key: &CollectionKey) -> Result<Option<Head>, Error> {
        self.store.head(key)
    }

    pub fn read_directory(&self, key: &CollectionKey, id: ManifestId) -> Result<Vec<Entry>, Error> {
        self.store.read_directory(key, id)
    }

    /// Authenticate an object from this transaction, including private staged writes.
    pub fn read_object(
        &self,
        key: &CollectionKey,
        target: &Target,
        output: impl Write,
    ) -> Result<(), Error> {
        self.store.check_scope(key)?;
        load_object(&self.transaction, key, target, output)
    }

    /// Persist initial staging without publishing a collection root.
    pub fn commit_initial_staging(self, key: &CollectionKey) -> Result<(), Error> {
        if self.head(key)?.is_some() {
            return Err(Error::Conflict);
        }
        self.transaction.commit().map_err(Error::DurabilityUnknown)
    }

    pub fn stage_object(
        &self,
        key: &CollectionKey,
        object: ResourceId,
        version: VersionId,
        length: u64,
        plaintext: impl Read,
    ) -> Result<Target, Error> {
        self.store.check_scope(key)?;
        stage_object(&self.transaction, key, object, version, length, plaintext)
    }

    /// Reseal a retained version into this transaction.
    pub fn stage_copy(
        &self,
        key: &CollectionKey,
        source: &Target,
        next: VersionId,
        check: impl FnMut() -> io::Result<()>,
    ) -> Result<Target, Error> {
        self.store.check_scope(key)?;
        stage_copy(&self.transaction, key, source, None, next, check)
    }

    /// Read a retained head while this transaction excludes history changes.
    pub fn head_at(&self, key: &CollectionKey, sequence: u64) -> Result<Head, Error> {
        self.store.head_at(key, sequence)
    }

    /// Like `head_at`, but also finds kept trees. See `Store::file_head_at`.
    pub fn file_head_at(&self, key: &CollectionKey, sequence: u64) -> Result<Head, Error> {
        self.store.file_head_at(key, sequence)
    }

    /// Reseal a retained file under the destination's resource ID.
    pub fn stage_copy_to(
        &self,
        key: &CollectionKey,
        source: &Target,
        destination: ResourceId,
        next: VersionId,
        check: impl FnMut() -> io::Result<()>,
    ) -> Result<Target, Error> {
        self.store.check_scope(key)?;
        stage_copy(
            &self.transaction,
            key,
            source,
            Some(destination),
            next,
            check,
        )
    }

    pub fn stage_directory(
        &self,
        key: &CollectionKey,
        id: ManifestId,
        entries: &[Entry],
    ) -> Result<(), Error> {
        self.store.check_scope(key)?;
        stage_directory(&self.transaction, key, id, entries)
    }

    pub fn prepare(
        &self,
        key: &CollectionKey,
        expected: Head,
        root: ManifestId,
    ) -> Result<PreparedCommit, Error> {
        let mut prepared = self.store.prepare_candidate(key, Some(expected), root)?;
        self.store
            .confirm_replication(&mut prepared, |commit, destination| {
                self.stage_commit_replica(key, commit, destination)
            })?;
        Ok(prepared)
    }

    /// Authenticate the selected retained root and its tree while other writers
    /// and history retirement are excluded by the SQLite write transaction.
    pub fn prepare_collection_restore(
        self,
        key: &CollectionKey,
        expected: Head,
        retained: Head,
        current: impl Fn() -> bool,
    ) -> Result<PreparedCollectionRestore<'a>, Error> {
        if expected.sequence <= retained.sequence || self.head(key)? != Some(expected) {
            return Err(Error::Conflict);
        }
        if self.store.head_at(key, retained.sequence)? != retained {
            return Err(Error::Conflict);
        }
        let mut ancestor = expected;
        while ancestor.sequence > retained.sequence {
            if !current() {
                return Err(Error::MaintenanceCancelled);
            }
            ancestor = self
                .store
                .previous_head(key, ancestor)?
                .ok_or(Error::HistoryRetired)?;
        }
        if ancestor != retained {
            return Err(Error::Conflict);
        }
        maintenance::verify_retained_tree(&self.transaction, key, retained.root, &current)?;
        let prepared = self.prepare(key, expected, retained.root)?;
        Ok(PreparedCollectionRestore {
            collection: key.identity(),
            expected,
            retained,
            write: self,
            prepared,
        })
    }

    pub fn edit_checkpoint(
        &self,
        key: &CollectionKey,
        scope: EditCheckpointScope,
    ) -> Result<Option<EditCheckpoint>, Error> {
        self.store.check_scope(key)?;
        edit_checkpoints::current(
            &self.transaction,
            key,
            edit_checkpoints::Kind::Document,
            scope,
        )
    }

    /// Stage within the write transaction used to check the saved base.
    pub fn stage_edit_checkpoint(
        self,
        key: &CollectionKey,
        scope: EditCheckpointScope,
        base: VersionId,
        length: u64,
        plaintext: impl Read,
    ) -> Result<EditCheckpointWrite<'a>, Error> {
        self.store.check_scope(key)?;
        self.stage_checkpoint(
            key,
            edit_checkpoints::Kind::Document,
            scope,
            base,
            length,
            plaintext,
        )
    }

    /// Stage a suspended collection workspace independently of its primary
    /// document draft. The caller supplies the exact previous checkpoint, if any.
    pub fn stage_workspace_checkpoint(
        self,
        key: &CollectionKey,
        scope: EditCheckpointScope,
        expected: Option<EditCheckpoint>,
        base: VersionId,
        length: u64,
        plaintext: impl Read,
    ) -> Result<EditCheckpointWrite<'a>, Error> {
        self.store.check_scope(key)?;
        let kind = edit_checkpoints::Kind::Workspace;
        if expected.is_some_and(|previous| previous.base != base)
            || edit_checkpoints::current(&self.transaction, key, kind, scope)? != expected
        {
            return Err(Error::Conflict);
        }
        self.stage_checkpoint(key, kind, scope, base, length, plaintext)
    }

    fn stage_checkpoint(
        self,
        key: &CollectionKey,
        kind: edit_checkpoints::Kind,
        scope: EditCheckpointScope,
        base: VersionId,
        length: u64,
        plaintext: impl Read,
    ) -> Result<EditCheckpointWrite<'a>, Error> {
        let checkpoint =
            edit_checkpoints::stage(&self.transaction, key, kind, scope, base, length, plaintext)?;
        Ok(EditCheckpointWrite {
            transaction: self.transaction,
            checkpoint,
        })
    }

    /// Retire the editor's checkpoint in the same transaction as a normal save.
    pub fn clear_edit_checkpoint(
        &self,
        key: &CollectionKey,
        scope: EditCheckpointScope,
        base: VersionId,
    ) -> Result<(), Error> {
        self.store.check_scope(key)?;
        edit_checkpoints::clear(&self.transaction, key, scope, base)
    }

    /// Clear the exact workspace checkpoint as part of a protected commit.
    pub fn clear_workspace_checkpoint(
        &self,
        key: &CollectionKey,
        scope: EditCheckpointScope,
        expected: EditCheckpoint,
    ) -> Result<(), Error> {
        self.store.check_scope(key)?;
        edit_checkpoints::clear_workspace(&self.transaction, key, scope, expected)
    }

    /// Call inside the coordinator's final authorization boundary.
    pub fn publish(self, prepared: PreparedCommit) -> Result<Head, Error> {
        self.store.require_replication(&prepared)?;
        append_commit(&self.transaction, self.store.instance, &prepared)?;
        self.transaction
            .commit()
            .map_err(Error::DurabilityUnknown)?;
        Ok(prepared.next)
    }
}

/// Pending checkpoint with private content and its record in one transaction.
pub struct EditCheckpointWrite<'a> {
    transaction: Transaction<'a>,
    checkpoint: EditCheckpoint,
}

impl EditCheckpointWrite<'_> {
    /// Call under the final authority check for the current edit and base.
    pub fn publish(self) -> Result<EditCheckpoint, Error> {
        self.transaction
            .commit()
            .map_err(Error::DurabilityUnknown)?;
        Ok(self.checkpoint)
    }
}

/// Keeps the exact source snapshot pinned throughout a multi-store backup.
pub struct BackupSource<'a> {
    store: &'a Store,
    _snapshot: rusqlite::Transaction<'a>,
}

impl BackupSource<'_> {
    pub fn head(&self, key: &CollectionKey) -> Result<Option<Head>, Error> {
        self.store.head(key)
    }

    pub fn backup_to(
        &self,
        directory: &Path,
        key: &CollectionKey,
        expected: Head,
        recovery_envelope: &[u8; envelope::ENVELOPE_BYTES],
    ) -> Result<(), backup::Error> {
        self.store
            .backup_to(directory, key, expected, recovery_envelope)
    }

    /// Copy the pinned ciphertext without the collection key (ADR 0817).
    /// Restore authenticates the copy against its archive, then with the key.
    pub fn copy_sealed_to(&self, path: &Path) -> Result<(u64, [u8; 32]), backup::Error> {
        backup::copy_sealed(&self.store.connection, path)
    }
}

pub struct PreparedCommit {
    store_instance: [u8; 16],
    scope: CollectionIdentity,
    expected_sequence: Option<i64>,
    next: Head,
    record: [u8; RECORD_BYTES],
    sealed_time: [u8; SEALED_TIME_BYTES],
    replicated: bool,
}

/// An exact fingerprint of one prepared encrypted root-commit record.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CommitFingerprint {
    pub scope: CollectionIdentity,
    pub sequence: u64,
    pub digest: [u8; 32],
}

impl PreparedCommit {
    /// Capture this before attempting publication. The sealed record includes
    /// a fresh nonce, so another commit at the same sequence must not match.
    pub fn fingerprint(&self) -> CommitFingerprint {
        CommitFingerprint {
            scope: self.scope,
            sequence: self.next.sequence,
            digest: Sha256::digest(self.record).into(),
        }
    }
}

impl Store {
    pub fn scope(&self) -> CollectionIdentity {
        self.scope
    }

    /// Acquire a rollback-journal read lock before taking the vault snapshot.
    pub fn pin_backup_source(&self) -> Result<BackupSource<'_>, Error> {
        self.require_available()?;
        let snapshot = self.connection.unchecked_transaction()?;
        let _: i64 = snapshot.query_row("SELECT id FROM scope WHERE id=1", [], |row| row.get(0))?;
        let mode: String = snapshot.query_row("PRAGMA journal_mode", [], |row| row.get(0))?;
        if mode != "delete" {
            return Err(Error::UnsupportedDatabase);
        }
        Ok(BackupSource {
            store: self,
            _snapshot: snapshot,
        })
    }

    /// Provision a new database exclusively in a protected local directory.
    /// A failed initialization leaves the uninitialized file for inspection.
    pub fn create(path: &Path, scope: CollectionIdentity) -> Result<Self, Error> {
        Self::create_with_limits(path, scope, QuotaLimits::default())
    }

    pub fn create_with_limits(
        path: &Path,
        scope: CollectionIdentity,
        limits: QuotaLimits,
    ) -> Result<Self, Error> {
        limits.validate()?;
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .map_err(Error::Io)?;
        let access = CollectionAccess::Shared(SharedAccess::open(path)?);
        Self::open_inner(path, scope, Some(limits), access)
    }

    /// Open an existing vault. Missing or uninitialized storage never becomes
    /// a new empty vault through this entry point.
    pub fn open(path: &Path, scope: CollectionIdentity) -> Result<Self, Error> {
        let access = CollectionAccess::Shared(SharedAccess::open(path)?);
        Self::open_inner(path, scope, None, access)
    }

    /// Pause the reviewed source store and prevent new connections until the
    /// maintenance task releases its lease. Another live connection is busy.
    pub fn reserve_history_retirement(&mut self) -> Result<HistoryRetirementLease, Error> {
        let CollectionAccess::Shared(access) = &mut self.access else {
            return Err(Error::CollectionBusy);
        };
        let mut instance = [0; 16];
        getrandom::fill(&mut instance).map_err(Error::Entropy)?;
        let reservation = access.reserve(self.scope)?;
        // Previously prepared roots may refer to objects the purge would reclaim.
        self.instance = instance;
        Ok(reservation)
    }

    /// Open the exact source file through the exclusive retirement lease.
    pub fn open_for_history_retirement(
        path: &Path,
        scope: CollectionIdentity,
        lease: HistoryRetirementLease,
    ) -> Result<Self, Error> {
        lease.require_database(path, scope)?;
        Self::open_inner(
            path,
            scope,
            None,
            CollectionAccess::Retirement { _lease: lease },
        )
    }

    /// Look for the exact opaque record in existing storage without a key or
    /// schema change. The caller supplies an independently authenticated
    /// fingerprint and pins the database's path. Absence gives no outcome.
    pub fn contains_commit(path: &Path, fingerprint: CommitFingerprint) -> Result<bool, Error> {
        let _access = SharedAccess::open(path)?;
        let sequence = i64::try_from(fingerprint.sequence).map_err(|_| Error::InvalidRecord)?;
        if sequence <= 0 {
            return Err(Error::InvalidRecord);
        }
        let connection = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_ONLY
                | OpenFlags::SQLITE_OPEN_NO_MUTEX
                | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )?;
        connection.busy_timeout(Duration::ZERO)?;
        connection.pragma_update(None, "trusted_schema", "OFF")?;
        if inspect_scope(&connection, fingerprint.scope)?.is_none() {
            return Err(Error::UnsupportedDatabase);
        }
        let record: Option<Vec<u8>> = connection
            .query_row(
                "SELECT substr(body,1,?2) FROM commits WHERE sequence=?1",
                params![sequence, RECORD_BYTES as i64 + 1],
                |row| row.get(0),
            )
            .optional()?;
        match record {
            Some(record) if record.len() == RECORD_BYTES => {
                let digest: [u8; 32] = Sha256::digest(&record).into();
                Ok(digest == fingerprint.digest)
            }
            Some(_) => Err(Error::InvalidRecord),
            None => Ok(false),
        }
    }

    fn open_inner(
        path: &Path,
        scope: CollectionIdentity,
        provision: Option<QuotaLimits>,
        access: CollectionAccess,
    ) -> Result<Self, Error> {
        let mut instance = [0; 16];
        getrandom::fill(&mut instance).map_err(Error::Entropy)?;
        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_NO_MUTEX
            | OpenFlags::SQLITE_OPEN_NOFOLLOW;
        let mut connection = Connection::open_with_flags(path, flags)?;
        // Lock contention fails promptly, including under the service
        // authority lock in the final publication step.
        connection.busy_timeout(Duration::ZERO)?;
        connection.pragma_update(None, "trusted_schema", "OFF")?;
        connection.pragma_update(None, "foreign_keys", "ON")?;
        // Reject foreign or mismatched databases before changing journal mode.
        let version = inspect_scope(&connection, scope)?;
        if version.is_none() != provision.is_some() {
            return Err(Error::UnsupportedDatabase);
        }
        let journal: String =
            connection.query_row("PRAGMA journal_mode = DELETE", [], |row| row.get(0))?;
        connection.pragma_update(None, "synchronous", "EXTRA")?;
        let sync: i64 = connection.pragma_query_value(None, "synchronous", |row| row.get(0))?;
        let foreign: i64 = connection.pragma_query_value(None, "foreign_keys", |row| row.get(0))?;
        if journal != "delete" || sync != JOURNAL_SYNC_EXTRA || foreign != 1 {
            return Err(Error::UnsupportedDatabase);
        }
        if let Some(limits) = provision {
            initialize(&mut connection, scope, limits)?;
        } else if version != Some(SCHEMA_VERSION) {
            migrate(&mut connection, scope)?;
        }
        quota::usage(&connection)?;
        Ok(Self {
            connection,
            scope,
            instance,
            access,
            replicator: None,
        })
    }

    pub fn quota_usage(&self) -> Result<QuotaUsage, Error> {
        self.require_available()?;
        let snapshot = self.connection.unchecked_transaction()?;
        let usage = quota::usage(&snapshot)?;
        snapshot.commit()?;
        Ok(usage)
    }

    /// Apply new ceilings together while preserving all charged storage.
    pub fn set_quota_limits(&mut self, limits: QuotaLimits) -> Result<(), Error> {
        self.require_available()?;
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        quota::set_limits(&tx, limits)?;
        tx.commit().map_err(Error::DurabilityUnknown)
    }

    /// File backing this store, for a trusted service volume probe.
    pub fn database_path(&self) -> Option<&Path> {
        self.connection.path().map(Path::new)
    }

    pub fn begin_version_write(&mut self) -> Result<VersionWrite<'_>, Error> {
        self.require_available()?;
        let store = &*self;
        let transaction =
            Transaction::new_unchecked(&store.connection, TransactionBehavior::Immediate)?;
        Ok(VersionWrite { store, transaction })
    }

    pub fn edit_checkpoint(
        &self,
        key: &CollectionKey,
        scope: EditCheckpointScope,
    ) -> Result<Option<EditCheckpoint>, Error> {
        self.check_scope(key)?;
        edit_checkpoints::current(
            &self.connection,
            key,
            edit_checkpoints::Kind::Document,
            scope,
        )
    }

    pub fn workspace_checkpoint(
        &self,
        key: &CollectionKey,
        scope: EditCheckpointScope,
    ) -> Result<Option<EditCheckpoint>, Error> {
        self.check_scope(key)?;
        edit_checkpoints::current(
            &self.connection,
            key,
            edit_checkpoints::Kind::Workspace,
            scope,
        )
    }

    /// Read the exact selected draft to private staging. It can be exposed
    /// only after full authentication and the service's delivery checks.
    pub fn read_edit_checkpoint(
        &self,
        key: &CollectionKey,
        scope: EditCheckpointScope,
        expected: EditCheckpoint,
        output: impl Write,
    ) -> Result<(), Error> {
        self.read_checkpoint(
            key,
            edit_checkpoints::Kind::Document,
            scope,
            expected,
            output,
        )
    }

    /// Authenticate the exact collection workspace draft into private staging.
    pub fn read_workspace_checkpoint(
        &self,
        key: &CollectionKey,
        scope: EditCheckpointScope,
        expected: EditCheckpoint,
        output: impl Write,
    ) -> Result<(), Error> {
        self.read_checkpoint(
            key,
            edit_checkpoints::Kind::Workspace,
            scope,
            expected,
            output,
        )
    }

    fn read_checkpoint(
        &self,
        key: &CollectionKey,
        kind: edit_checkpoints::Kind,
        scope: EditCheckpointScope,
        expected: EditCheckpoint,
        output: impl Write,
    ) -> Result<(), Error> {
        self.check_scope(key)?;
        let tx = self.connection.unchecked_transaction()?;
        edit_checkpoints::read(&tx, key, kind, scope, expected, output)?;
        tx.commit().map_err(Error::Sqlite)
    }

    pub fn stage_object(
        &mut self,
        key: &CollectionKey,
        object: ResourceId,
        version: VersionId,
        length: u64,
        plaintext: impl Read,
    ) -> Result<Target, Error> {
        self.check_scope(key)?;
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let target = stage_object(&tx, key, object, version, length, plaintext)?;
        tx.commit().map_err(Error::DurabilityUnknown)?;
        Ok(target)
    }

    /// Stage a new immutable version from a trusted historical object.
    /// The reader finishes every bounded query before the writer adds a part.
    pub fn stage_copy(
        &mut self,
        key: &CollectionKey,
        source: &Target,
        next: VersionId,
        check: impl FnMut() -> io::Result<()>,
    ) -> Result<Target, Error> {
        self.check_scope(key)?;
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let target = stage_copy(&tx, key, source, None, next, check)?;
        tx.commit().map_err(Error::DurabilityUnknown)?;
        Ok(target)
    }

    pub fn stage_directory(
        &mut self,
        key: &CollectionKey,
        id: ManifestId,
        entries: &[Entry],
    ) -> Result<(), Error> {
        self.check_scope(key)?;
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        stage_directory(&tx, key, id, entries)?;
        tx.commit().map_err(Error::DurabilityUnknown)
    }

    pub fn read_directory(&self, key: &CollectionKey, id: ManifestId) -> Result<Vec<Entry>, Error> {
        self.check_scope(key)?;
        load_directory(&self.connection, key, id)
    }

    /// Resolve names below a trusted manifest from a single collection revision.
    /// Only directory manifests are decrypted during traversal.
    pub fn read_directory_path(
        &self,
        key: &CollectionKey,
        start: ManifestId,
        components: &[&str],
    ) -> Result<Option<(ManifestId, Vec<Entry>)>, Error> {
        if components.len() >= vault_protocol::document::MAX_LOCATION_COMPONENTS
            || !components
                .iter()
                .all(|name| vault_protocol::broker::export::valid_windows_file_name(name))
        {
            return Err(Error::InvalidRecord);
        }
        let mut visited = Vec::with_capacity(components.len() + 1);
        let mut current = start;
        for component in components {
            visited.push(current.directory);
            let entries = self.read_directory(key, current)?;
            let mut matches = entries
                .iter()
                .filter(|entry| entry.name.matches_case_insensitively(component));
            let entry = matches.next();
            if matches.next().is_some() {
                return Err(Error::InvalidRecord);
            }
            let Some(Entry {
                target: Target::Directory(child),
                ..
            }) = entry
            else {
                return Ok(None);
            };
            if visited.contains(&child.directory) {
                return Err(Error::InvalidRecord);
            }
            current = *child;
        }
        self.read_directory(key, current)
            .map(|entries| Some((current, entries)))
    }

    pub fn read_object(
        &self,
        key: &CollectionKey,
        target: &Target,
        output: impl Write,
    ) -> Result<(), Error> {
        self.check_scope(key)?;
        load_object(&self.connection, key, target, output)
    }

    /// Authenticate the complete object before returning a bounded ciphertext
    /// snapshot to the service. The callback can cancel after each chunk.
    pub fn snapshot_object(
        &self,
        key: &CollectionKey,
        target: &Target,
        limit: usize,
        check: impl FnMut() -> io::Result<()>,
    ) -> Result<object::Snapshot, Error> {
        self.check_scope(key)?;
        with_object_input(&self.connection, key, target, |id, length, key, input| {
            object::snapshot(id, length, key, input, limit, check)
        })
    }

    /// Capture an authenticated snapshot in an empty, private ciphertext sink.
    /// The caller owns disposal of failed or abandoned staging output.
    pub fn snapshot_object_to(
        &self,
        key: &CollectionKey,
        target: &Target,
        limit: usize,
        backing: impl Read + Write + std::io::Seek + Send + 'static,
        check: impl FnMut() -> io::Result<()>,
    ) -> Result<object::Snapshot, Error> {
        self.check_scope(key)?;
        with_object_input(&self.connection, key, target, |id, length, key, input| {
            object::snapshot_to(id, length, key, input, backing, limit, check)
        })
    }

    /// Create a new backup directory in an authorized destination. Recovery
    /// wrapping material comes from the trusted enrollment record.
    pub fn backup_to(
        &self,
        directory: &Path,
        key: &CollectionKey,
        expected: Head,
        recovery_envelope: &[u8; envelope::ENVELOPE_BYTES],
    ) -> Result<(), backup::Error> {
        self.check_scope(key).map_err(backup::Error::Store)?;
        backup::create(
            &self.connection,
            directory,
            key,
            expected,
            recovery_envelope,
        )
    }

    /// Authenticate the expected head, retained roots, and their referenced content.
    pub fn verify_checkpoint(&mut self, key: &CollectionKey, expected: Head) -> Result<(), Error> {
        self.check_scope(key)?;
        maintenance::verify_checkpoint(&mut self.connection, key, expected)
    }

    /// Offline maintenance. The caller must quiesce all staging writers and
    /// discard their prepared edits before invoking this operation. Every
    /// retained root and the objects it reaches are validated before deletion.
    /// The last retained root must match the caller's trusted checkpoint.
    pub fn reclaim_unpublished(
        &mut self,
        key: &CollectionKey,
        expected: Head,
    ) -> Result<Reclaimed, Error> {
        self.check_scope(key)?;
        let mut instance = [0; 16];
        getrandom::fill(&mut instance).map_err(Error::Entropy)?;
        // Invalidate pending publications through this handle even if the
        // storage commit returns an ambiguous durability result.
        self.instance = instance;
        maintenance::reclaim(&mut self.connection, key, expected)
    }

    /// Read both ends of the retained range from one SQLite snapshot.
    pub fn review_history(&self, key: &CollectionKey) -> Result<Option<HistoryReview>, Error> {
        self.check_scope(key)?;
        let snapshot = self.connection.unchecked_transaction()?;
        let oldest = self.oldest_retained_head(key)?;
        let current = self.head(key)?;
        let range = match (oldest, current) {
            (Some(oldest), Some(current)) if oldest.sequence <= current.sequence => {
                Some(HistoryReview {
                    oldest,
                    current,
                    rule: retention::rule(&snapshot, key)?,
                })
            }
            (None, None) => None,
            _ => return Err(Error::InvalidRecord),
        };
        snapshot.commit()?;
        Ok(range)
    }

    /// Inspect the earliest retained root when preparing maintenance.
    pub fn oldest_retained_head(&self, key: &CollectionKey) -> Result<Option<Head>, Error> {
        self.check_scope(key)?;
        let first = retention::first_retained(&self.connection, key)?;
        let Some(latest) = latest_sequence(&self.connection)? else {
            return Ok(None);
        };
        if first > latest as u64 {
            return Err(Error::InvalidRecord);
        }
        self.checked_head(key, first).map(Some)
    }

    /// Stage a new retention rule under a separate approval.
    pub fn stage_retention_change(
        &mut self,
        key: &CollectionKey,
        expected: RetentionRule,
        minimum_revisions: Option<NonZeroU64>,
    ) -> Result<PreparedRetentionChange<'_>, Error> {
        self.check_scope(key)?;
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let outcome = retention::change_rule(&transaction, key, expected, minimum_revisions)?;
        Ok(PreparedRetentionChange {
            collection: self.scope,
            expected,
            change: PreparedHistoryChange {
                transaction,
                outcome,
            },
        })
    }

    /// Verify retained objects and stage a purge of roots before retain_from.
    /// Requires exclusive collection access and separate publication
    /// authorization. Dropping an unpublished change rolls it back.
    pub fn stage_history_retirement(
        &mut self,
        key: &CollectionKey,
        review: HistoryReview,
        retain_from: Head,
        still_authorized: impl Fn() -> bool + Sync,
    ) -> Result<PreparedHistoryRetirement<'_>, Error> {
        self.check_scope(key)?;
        if !matches!(&self.access, CollectionAccess::Retirement { .. }) {
            return Err(Error::CollectionBusy);
        }
        let mut instance = [0; 16];
        getrandom::fill(&mut instance).map_err(Error::Entropy)?;
        self.instance = instance;
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let outcome = maintenance::stage_history_retirement(
            &transaction,
            key,
            review,
            retain_from,
            still_authorized,
        )?;
        Ok(PreparedHistoryRetirement {
            collection: self.scope,
            review,
            retain_from,
            change: PreparedHistoryChange {
                transaction,
                outcome,
            },
        })
    }

    pub fn head(&self, key: &CollectionKey) -> Result<Option<Head>, Error> {
        self.check_scope(key)?;
        let Some(sequence) = latest_sequence(&self.connection)? else {
            retention::first_retained(&self.connection, key)?;
            return Ok(None);
        };
        self.head_at(key, sequence as u64).map(Some)
    }

    pub fn head_at(&self, key: &CollectionKey, sequence: u64) -> Result<Head, Error> {
        self.check_scope(key)?;
        if sequence == 0 {
            return Err(Error::InvalidRecord);
        }
        if sequence < retention::first_retained(&self.connection, key)? {
            return Err(Error::HistoryRetired);
        }
        self.checked_head(key, sequence)
    }

    /// Read a root for looking up single files. Before the retained range this
    /// finds a kept tree, which holds only some files and must never be
    /// restored or listed as a complete folder.
    pub fn file_head_at(&self, key: &CollectionKey, sequence: u64) -> Result<Head, Error> {
        match self.head_at(key, sequence) {
            Err(Error::HistoryRetired) => {
                prune::kept_before(&self.connection, key, sequence.saturating_add(1))?
                    .filter(|head| head.sequence == sequence)
                    .ok_or(Error::HistoryRetired)
            }
            found => found,
        }
    }

    /// Step back through roots and then kept trees, for single files only.
    pub fn previous_file_head(
        &self,
        key: &CollectionKey,
        current: Head,
    ) -> Result<Option<Head>, Error> {
        match self.previous_head(key, current) {
            Ok(None) | Err(Error::HistoryRetired) => {
                prune::kept_before(&self.connection, key, current.sequence)
            }
            found => found,
        }
    }

    /// Start planning which history to delete. See `PruneRule`.
    pub fn start_prune(
        &self,
        key: &CollectionKey,
        rule: PruneRule,
    ) -> Result<Option<PrunePlan>, Error> {
        self.check_scope(key)?;
        PrunePlan::start(&self.connection, key, rule)
    }

    /// Continue a plan for about `budget`. True once `finish_prune` can run.
    pub fn advance_prune(
        &self,
        key: &CollectionKey,
        plan: &mut PrunePlan,
        budget: Duration,
    ) -> Result<bool, Error> {
        self.check_scope(key)?;
        plan.advance(&self.connection, key, budget)
    }

    /// Move the history boundary and queue what it retired for deletion.
    pub fn finish_prune(
        &mut self,
        key: &CollectionKey,
        plan: PrunePlan,
        goal: PruneGoal,
    ) -> Result<Reclaimed, Error> {
        self.check_scope(key)?;
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let reclaimed = plan.finish(&tx, key, goal)?;
        tx.commit().map_err(Error::DurabilityUnknown)?;
        Ok(reclaimed)
    }

    /// Delete queued history for about `budget`. True while some remains.
    pub fn drop_retired(&mut self, budget: Duration) -> Result<bool, Error> {
        self.require_available()?;
        let queued: bool = self.connection.query_row(
            "SELECT EXISTS(SELECT 1 FROM history_retired)",
            [],
            |row| row.get(0),
        )?;
        if !queued {
            return Ok(false);
        }
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let more = prune::drop_retired(&tx, budget)?;
        tx.commit().map_err(Error::DurabilityUnknown)?;
        Ok(more)
    }

    /// Bytes inside the database file that new data can reuse.
    pub fn reusable_bytes(&self) -> Result<u64, Error> {
        let pages: i64 = self
            .connection
            .pragma_query_value(None, "freelist_count", |row| row.get(0))?;
        let size: i64 = self
            .connection
            .pragma_query_value(None, "page_size", |row| row.get(0))?;
        Ok(pages.saturating_mul(size).max(0) as u64)
    }

    /// Time the service prepared this exact encrypted checkpoint. An old
    /// commit has no timestamp. The wall clock is never an authority for order.
    pub fn checkpoint_time(
        &self,
        key: &CollectionKey,
        head: Head,
    ) -> Result<Option<NonZeroU64>, Error> {
        if self.head_at(key, head.sequence)? != head {
            return Err(Error::Conflict);
        }
        commit_time(&self.connection, key, head)
    }

    fn checked_head(&self, key: &CollectionKey, sequence: u64) -> Result<Head, Error> {
        let (root, previous) = read_record(&self.connection, key, sequence)?;
        if sequence == 1 {
            if previous != [0; 32] {
                return Err(Error::InvalidRecord);
            }
        } else if previous != id_bytes(read_record(&self.connection, key, sequence - 1)?.0) {
            return Err(Error::InvalidRecord);
        }
        self.read_directory(key, root)?;
        Ok(Head { sequence, root })
    }

    /// Follow the authenticated predecessor of a previously verified root.
    pub fn previous_head(&self, key: &CollectionKey, current: Head) -> Result<Option<Head>, Error> {
        self.check_scope(key)?;
        let first = retention::first_retained(&self.connection, key)?;
        if current.sequence < first {
            return Err(Error::HistoryRetired);
        }
        let (root, previous) = read_record(&self.connection, key, current.sequence)?;
        if current.root != root {
            return Err(Error::InvalidRecord);
        }
        if current.sequence == 1 {
            return if previous == [0; 32] {
                Ok(None)
            } else {
                Err(Error::InvalidRecord)
            };
        }
        let sequence = current.sequence - 1;
        let (root, ancestor) = read_record(&self.connection, key, sequence)?;
        if previous != id_bytes(root) || (sequence == 1 && ancestor != [0; 32]) {
            return Err(Error::InvalidRecord);
        }
        Ok((current.sequence > first).then_some(Head { sequence, root }))
    }

    pub fn prepare(
        &self,
        key: &CollectionKey,
        expected: Option<Head>,
        root: ManifestId,
    ) -> Result<PreparedCommit, Error> {
        let mut prepared = self.prepare_candidate(key, expected, root)?;
        self.confirm_replication(&mut prepared, |commit, destination| {
            self.stage_commit_replica(key, commit, destination)
        })?;
        Ok(prepared)
    }

    fn prepare_candidate(
        &self,
        key: &CollectionKey,
        expected: Option<Head>,
        root: ManifestId,
    ) -> Result<PreparedCommit, Error> {
        if self.head(key)? != expected {
            return Err(Error::Conflict);
        }
        if expected.is_some_and(|head| head.root == root) {
            return Err(Error::InvalidRecord);
        }
        self.read_directory(key, root)?;
        let sequence = expected
            .map_or(0, |head| head.sequence)
            .checked_add(1)
            .filter(|value| *value <= i64::MAX as u64)
            .ok_or(Error::InvalidRecord)?;
        let next = Head { sequence, root };
        let record = seal_record(key, next, expected.map(|head| head.root))?;
        Ok(PreparedCommit {
            store_instance: self.instance,
            scope: self.scope,
            expected_sequence: expected.map(|head| head.sequence as i64),
            next,
            record,
            sealed_time: seal_time(key, &record)?,
            replicated: false,
        })
    }

    /// Publish the prepared root in a short compare-and-append transaction.
    /// Call from the coordinator's final authorization boundary.
    pub fn publish(&mut self, prepared: PreparedCommit) -> Result<Head, Error> {
        self.require_available()?;
        self.require_replication(&prepared)?;
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        append_commit(&tx, self.instance, &prepared)?;
        tx.commit().map_err(Error::DurabilityUnknown)?;
        Ok(prepared.next)
    }

    /// Prepare the first root and retirement of its private file markers in
    /// one transaction. At final authorization only the commit remains.
    pub fn prepare_folder_publication(
        &mut self,
        key: &CollectionKey,
        root: ManifestId,
        markers: &[ManifestId],
        current: &dyn Fn() -> bool,
    ) -> Result<PreparedFolderPublication<'_>, Error> {
        self.check_scope(key)?;
        let store = &*self;
        let transaction =
            Transaction::new_unchecked(&store.connection, TransactionBehavior::Immediate)?;
        let mut commit = store.prepare_candidate(key, None, root)?;
        maintenance::retire_migration_markers(&transaction, key, root, markers, current)?;
        store.confirm_replication(&mut commit, |candidate, destination| {
            replica::stage_transaction_replica(store, &transaction, key, candidate, destination)
        })?;
        store.require_replication(&commit)?;
        append_commit(&transaction, store.instance, &commit)?;
        Ok(PreparedFolderPublication {
            transaction,
            head: commit.next,
        })
    }

    fn check_scope(&self, key: &CollectionKey) -> Result<(), Error> {
        if key.identity() != self.scope {
            return Err(Error::WrongCollection);
        }
        self.require_available()
    }

    fn require_available(&self) -> Result<(), Error> {
        match &self.access {
            CollectionAccess::Shared(access) => access.require_available(),
            CollectionAccess::Retirement { .. } => Ok(()),
        }
    }
}

pub(super) fn read_record(
    connection: &Connection,
    key: &CollectionKey,
    sequence: u64,
) -> Result<(ManifestId, [u8; 32]), Error> {
    if sequence == 0 || sequence > i64::MAX as u64 {
        return Err(Error::InvalidRecord);
    }
    let raw: Vec<u8> = connection
        .query_row(
            "SELECT substr(body,1,?2) FROM commits WHERE sequence=?1",
            params![sequence as i64, RECORD_BYTES as i64 + 1],
            |row| row.get(0),
        )
        .optional()?
        .ok_or(Error::InvalidRecord)?;
    Ok(open_record(key, sequence, &raw)?)
}

pub(super) fn stage_object(
    connection: &Connection,
    key: &CollectionKey,
    object: ResourceId,
    version: VersionId,
    length: u64,
    plaintext: impl Read,
) -> Result<Target, Error> {
    let identity = ObjectIdentity {
        vault: key.identity().vault,
        object,
        version,
    };
    allocate_object(connection, identity, length)?;
    let version_key = {
        let writer = PartWriter::new(connection, identity)?;
        object::seal(identity, length, plaintext, writer).map_err(Error::Object)?
    };
    let key_envelope = key
        .wrap_version(identity, &version_key)
        .map_err(Error::Envelope)?;
    Ok(Target::File {
        object,
        version,
        length,
        key_envelope,
        created_at: manifest::version_creation_time(),
        last_write_time: None,
    })
}

fn stage_copy(
    connection: &Connection,
    key: &CollectionKey,
    source: &Target,
    destination: Option<ResourceId>,
    next: VersionId,
    mut check: impl FnMut() -> io::Result<()>,
) -> Result<Target, Error> {
    let Target::File {
        object,
        version,
        length,
        key_envelope,
        last_write_time,
        ..
    } = *source
    else {
        return Err(Error::InvalidRecord);
    };
    let destination = destination.unwrap_or(object);
    if next == version || next.0 == [0; 16] || destination.0 == [0; 16] {
        return Err(Error::InvalidRecord);
    }
    let from = ObjectIdentity {
        vault: key.identity().vault,
        object,
        version,
    };
    let to = ObjectIdentity {
        object: destination,
        version: next,
        ..from
    };
    let source_key = key
        .unwrap_version(from, &key_envelope)
        .map_err(Error::Envelope)?;
    check().map_err(Error::Io)?;
    allocate_object(connection, to, length)?;
    let copied = {
        let mut read = connection.prepare("SELECT pos, substr(body,1,65537) FROM object_parts WHERE object=?1 AND version=?2 AND pos>=?3 ORDER BY pos LIMIT 1")?;
        let reader = PartReader::new(|pos| {
            read.query_row(params![&object.0[..], &version.0[..], pos], |row| {
                Ok((row.get(0)?, row.get(1)?))
            })
            .optional()
        });
        object::reseal(
            from,
            to,
            length,
            &source_key,
            reader,
            PartWriter::new(connection, to)?,
            &mut check,
        )
        .map_err(Error::Object)?
    };
    let key_envelope = key.wrap_version(to, &copied).map_err(Error::Envelope)?;
    Ok(Target::File {
        object: destination,
        version: next,
        length,
        key_envelope,
        created_at: manifest::version_creation_time(),
        last_write_time,
    })
}

pub(super) fn stage_directory(
    connection: &Connection,
    key: &CollectionKey,
    id: ManifestId,
    entries: &[Entry],
) -> Result<(), Error> {
    let body = manifest::seal(key, id, entries).map_err(Error::Manifest)?;
    let charged = body.len() as u64;
    for entry in entries {
        let exists = match entry.target {
            Target::Directory(child) => manifest_exists(connection, child)?,
            Target::File {
                object, version, ..
            } => connection.query_row(
                "SELECT EXISTS(SELECT 1 FROM objects WHERE object=?1 AND version=?2)",
                params![&object.0[..], &version.0[..]],
                |row| row.get(0),
            )?,
        };
        if !exists {
            return Err(Error::MissingDependency);
        }
    }
    insert_immutable(
        connection,
        "INSERT OR IGNORE INTO manifests(id,body) VALUES(?1,?2)",
        params![&id_bytes(id)[..], body],
    )?;
    quota::add(connection, QuotaKind::Manifest, charged)
}

pub(super) fn commit_time(
    connection: &Connection,
    key: &CollectionKey,
    head: Head,
) -> Result<Option<NonZeroU64>, Error> {
    let (record, sealed): (Vec<u8>, Option<Vec<u8>>) = connection.query_row(
        "SELECT substr(body,1,113), substr(sealed_time,1,49) FROM commits WHERE sequence=?1",
        [head.sequence as i64],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    let Some(sealed) = sealed else {
        return Ok(None);
    };
    let record: [u8; RECORD_BYTES] = record.try_into().map_err(|_| Error::InvalidRecord)?;
    if open_record(key, head.sequence, &record)?.0 != head.root {
        return Err(Error::InvalidRecord);
    }
    let sealed: [u8; SEALED_TIME_BYTES] = sealed.try_into().map_err(|_| Error::InvalidRecord)?;
    use chacha20poly1305::AeadInOut;
    let nonce: [u8; 24] = sealed[..24].try_into().unwrap();
    let mut time: [u8; 8] = sealed[24..32].try_into().unwrap();
    let tag: [u8; 16] = sealed[32..].try_into().unwrap();
    key.cipher()
        .decrypt_inout_detached(
            &nonce.into(),
            &time_context(&record),
            time.as_mut_slice().into(),
            &tag.into(),
        )
        .map_err(|_| Error::InvalidRecord)?;
    Ok(NonZeroU64::new(u64::from_le_bytes(time)))
}

// Bind the time to the exact commit ciphertext, including its random
// nonce and authentication tag, even when two revisions share a root.
fn time_context(record: &[u8; RECORD_BYTES]) -> [u8; 8 + RECORD_BYTES] {
    let mut aad = [0; 8 + RECORD_BYTES];
    aad[..8].copy_from_slice(b"MXTIM\0\x01\0");
    aad[8..].copy_from_slice(record);
    aad
}

fn seal_time(
    key: &CollectionKey,
    record: &[u8; RECORD_BYTES],
) -> Result<[u8; SEALED_TIME_BYTES], Error> {
    use chacha20poly1305::AeadInOut;
    use std::time::{SystemTime, UNIX_EPOCH};
    let mut nonce = [0; 24];
    getrandom::fill(&mut nonce).map_err(Error::Entropy)?;
    let mut time = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
        .to_le_bytes();
    let tag = key
        .cipher()
        .encrypt_inout_detached(
            &nonce.into(),
            &time_context(record),
            time.as_mut_slice().into(),
        )
        .map_err(|_| Error::InvalidRecord)?;
    let mut sealed = [0; SEALED_TIME_BYTES];
    sealed[..24].copy_from_slice(&nonce);
    sealed[24..32].copy_from_slice(&time);
    sealed[32..].copy_from_slice(&tag);
    Ok(sealed)
}

fn append_commit(
    connection: &Connection,
    instance: [u8; 16],
    prepared: &PreparedCommit,
) -> Result<(), Error> {
    if prepared.store_instance != instance {
        return Err(Error::Conflict);
    }
    if latest_sequence(connection)? != prepared.expected_sequence {
        return Err(Error::Conflict);
    }
    if !manifest_exists(connection, prepared.next.root)? {
        return Err(Error::MissingDependency);
    }
    quota::add(connection, QuotaKind::Commit, ROOT_COMMIT_BYTES)?;
    connection.execute(
        "INSERT INTO commits(sequence,body,sealed_time) VALUES(?1,?2,?3)",
        params![
            prepared.next.sequence as i64,
            &prepared.record[..],
            &prepared.sealed_time[..]
        ],
    )?;
    Ok(())
}

pub(super) fn load_directory(
    connection: &Connection,
    key: &CollectionKey,
    id: ManifestId,
) -> Result<Vec<Entry>, Error> {
    let body: Vec<u8> = connection
        .query_row(
            "SELECT substr(body,1,?2) FROM manifests WHERE id=?1",
            params![&id_bytes(id)[..], manifest::MAX_MANIFEST_BYTES as i64 + 1],
            |row| row.get(0),
        )
        .optional()?
        .ok_or(Error::MissingDependency)?;
    manifest::open(key, id, &body).map_err(Error::Manifest)
}

pub(super) fn load_object(
    connection: &Connection,
    key: &CollectionKey,
    target: &Target,
    output: impl Write,
) -> Result<(), Error> {
    with_object_input(connection, key, target, |id, length, key, input| {
        object::open(id, length, &key, input, output)
    })
}

fn with_object_input<T>(
    connection: &Connection,
    key: &CollectionKey,
    target: &Target,
    read: impl FnOnce(
        ObjectIdentity,
        u64,
        object::VersionKey,
        &mut dyn Read,
    ) -> Result<T, object::Error>,
) -> Result<T, Error> {
    let Target::File {
        object,
        version,
        length,
        key_envelope,
        ..
    } = target
    else {
        return Err(Error::InvalidRecord);
    };
    let id = ObjectIdentity {
        vault: key.identity().vault,
        object: *object,
        version: *version,
    };
    let version_key = key
        .unwrap_version(id, key_envelope)
        .map_err(Error::Envelope)?;
    let mut statement = connection.prepare(
            "SELECT pos, substr(body,1,65537) FROM object_parts WHERE object=?1 AND version=?2 ORDER BY pos",
        )?;
    let mut rows = statement.query(params![&object.0[..], &version.0[..]])?;
    let mut reader = PartReader::new(|_| {
        rows.next()?
            .map(|row| Ok((row.get(0)?, row.get(1)?)))
            .transpose()
    });
    read(id, *length, version_key, &mut reader).map_err(Error::Object)
}

fn inspect_scope(connection: &Connection, scope: CollectionIdentity) -> Result<Option<i64>, Error> {
    let application: i64 =
        connection.pragma_query_value(None, "application_id", |row| row.get(0))?;
    let version: i64 = connection.pragma_query_value(None, "user_version", |row| row.get(0))?;
    if application == 0 && version == 0 {
        let empty: bool = connection.query_row(
            "SELECT NOT EXISTS(SELECT 1 FROM sqlite_schema)",
            [],
            |row| row.get(0),
        )?;
        if !empty {
            return Err(Error::UnsupportedDatabase);
        }
        return Ok(None);
    }
    if application != APPLICATION_ID
        || !matches!(
            version,
            LEGACY_SCHEMA_VERSION
                | QUOTA_SCHEMA_VERSION
                | CHECKPOINT_SCHEMA_VERSION
                | HISTORY_BOUNDARY_SCHEMA_VERSION
                | RETENTION_RULE_SCHEMA_VERSION
                | VERSION_CREATION_TIME_SCHEMA_VERSION
                | LAST_WRITE_TIME_SCHEMA_VERSION
                | WORKSPACE_SCHEMA_VERSION
                | COMMIT_TIME_SCHEMA_VERSION
                | SCHEMA_VERSION
        )
    {
        return Err(Error::UnsupportedDatabase);
    }
    let matches: bool = connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM scope WHERE id=1 AND context=?1)",
        [&collection_context(scope)[..]],
        |row| row.get(0),
    )?;
    if !matches {
        return Err(Error::WrongCollection);
    }
    Ok(Some(version))
}

fn initialize(
    connection: &mut Connection,
    scope: CollectionIdentity,
    limits: QuotaLimits,
) -> Result<(), Error> {
    let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
    if inspect_scope(&tx, scope)?.is_some() {
        return Err(Error::Conflict);
    }
    tx.execute_batch(SCHEMA)?;
    quota::initialize(&tx, limits, false)?;
    edit_checkpoints::initialize(&tx, edit_checkpoints::Kind::Document)?;
    edit_checkpoints::initialize(&tx, edit_checkpoints::Kind::Workspace)?;
    retention::initialize(&tx)?;
    retention::initialize_rule(&tx)?;
    prune::initialize(&tx)?;
    tx.pragma_update(None, "application_id", APPLICATION_ID)?;
    tx.pragma_update(None, "user_version", SCHEMA_VERSION)?;
    tx.execute(
        "INSERT INTO scope(id,context) VALUES(1,?1)",
        [&collection_context(scope)[..]],
    )?;
    tx.commit().map_err(Error::DurabilityUnknown)
}

fn migrate(connection: &mut Connection, scope: CollectionIdentity) -> Result<(), Error> {
    let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let version = inspect_scope(&tx, scope)?.ok_or(Error::UnsupportedDatabase)?;
    if version < COMMIT_TIME_SCHEMA_VERSION {
        tx.execute_batch(
            "ALTER TABLE commits ADD COLUMN sealed_time BLOB CHECK(length(sealed_time) = 48)",
        )?;
    }
    if version == LEGACY_SCHEMA_VERSION {
        quota::initialize(&tx, QuotaLimits::default(), true)?;
    }
    if version < CHECKPOINT_SCHEMA_VERSION {
        edit_checkpoints::initialize(&tx, edit_checkpoints::Kind::Document)?;
    }
    if version < HISTORY_BOUNDARY_SCHEMA_VERSION {
        retention::initialize(&tx)?;
    }
    if version < RETENTION_RULE_SCHEMA_VERSION {
        retention::initialize_rule(&tx)?;
    }
    if version <= LAST_WRITE_TIME_SCHEMA_VERSION {
        edit_checkpoints::initialize(&tx, edit_checkpoints::Kind::Workspace)?;
    }
    prune::initialize(&tx)?;
    tx.pragma_update(None, "user_version", SCHEMA_VERSION)?;
    tx.commit().map_err(Error::DurabilityUnknown)
}

fn manifest_exists(connection: &Connection, id: ManifestId) -> Result<bool, rusqlite::Error> {
    connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM manifests WHERE id=?1)",
        [&id_bytes(id)[..]],
        |row| row.get(0),
    )
}

fn latest_sequence(connection: &Connection) -> Result<Option<i64>, Error> {
    let latest = connection
        .query_row(
            "SELECT sequence FROM commits ORDER BY sequence DESC LIMIT 1",
            [],
            |row| row.get(0),
        )
        .optional()?;
    if latest.is_some_and(|sequence| sequence <= 0) {
        return Err(Error::InvalidRecord);
    }
    Ok(latest)
}

fn insert_immutable(
    connection: &Connection,
    sql: &str,
    values: impl rusqlite::Params,
) -> Result<(), Error> {
    if connection.execute(sql, values)? != 1 {
        return Err(Error::Conflict);
    }
    Ok(())
}

struct PartWriter<'a> {
    statement: Statement<'a>,
    object: ResourceId,
    version: VersionId,
    next: i64,
}

fn allocate_object(connection: &Connection, id: ObjectIdentity, length: u64) -> Result<(), Error> {
    insert_immutable(
        connection,
        "INSERT OR IGNORE INTO objects(object,version) VALUES(?1,?2)",
        params![&id.object.0[..], &id.version.0[..]],
    )?;
    quota::add(
        connection,
        QuotaKind::Object,
        object::sealed_length(length).map_err(Error::Object)?,
    )
}

impl<'a> PartWriter<'a> {
    fn new(connection: &'a Connection, id: ObjectIdentity) -> Result<Self, Error> {
        let statement = connection
            .prepare("INSERT INTO object_parts(object,version,pos,body) VALUES(?1,?2,?3,?4)")?;
        Ok(Self {
            statement,
            object: id.object,
            version: id.version,
            next: 0,
        })
    }
}

impl Write for PartWriter<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.is_empty() {
            return Ok(0);
        }
        if bytes.len() > object::CHUNK_BYTES {
            return Err(io::ErrorKind::InvalidData.into());
        }
        self.statement
            .execute(params![
                &self.object.0[..],
                &self.version.0[..],
                self.next,
                bytes
            ])
            .map_err(io::Error::other)?;
        self.next += 1;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct PartReader<F> {
    read_part: F,
    buffered: Cursor<Vec<u8>>,
    next: i64,
}

impl<F> PartReader<F> {
    fn new(read_part: F) -> Self {
        Self {
            read_part,
            buffered: Cursor::new(Vec::new()),
            next: 0,
        }
    }
}

impl<F: FnMut(i64) -> rusqlite::Result<Option<(i64, Vec<u8>)>>> Read for PartReader<F> {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if output.is_empty() {
            return Ok(0);
        }
        let count = self.buffered.read(output)?;
        if count != 0 {
            return Ok(count);
        }
        let Some((position, bytes)) = (self.read_part)(self.next).map_err(io::Error::other)? else {
            return Ok(0);
        };
        if position != self.next || bytes.is_empty() || bytes.len() > object::CHUNK_BYTES {
            return Err(io::ErrorKind::InvalidData.into());
        }
        self.next += 1;
        self.buffered = Cursor::new(bytes);
        self.buffered.read(output)
    }
}
