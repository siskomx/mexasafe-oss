//! Service-owned encrypted enrollment metadata and durable assertion counters.

pub(crate) mod app_reviews;
pub mod backup;
pub mod catalog;
pub mod change_receipts;
mod collection_recovery;
mod collection_setup;
mod database_audit;
pub mod export_receipts;
pub(crate) mod file_imports;
mod folder_migration;
mod host_enrollment;
mod hosted_shares;
#[cfg(any(windows, test))]
mod managed_review;
#[cfg(any(windows, test))]
mod protected_shares;
#[cfg(windows)]
pub(crate) use protected_shares::ProtectedShareAcceptance;
#[cfg(any(windows, test))]
pub(crate) use protected_shares::ProtectedShareDecision;
mod record;
pub mod recovery;
mod remote_enrollment;
mod shared_recipient;
mod sharing;
pub mod vault_backup;

#[cfg(windows)]
#[allow(unsafe_code)]
pub mod windows_key;

use std::{fs::OpenOptions, io, path::Path, time::Duration};

use rusqlite::{
    Connection, OpenFlags, OptionalExtension, Transaction, TransactionBehavior, params,
};
use vault_core::storage::envelope::{self, RecipientIdentity, RecipientKey};
use vault_protocol::VaultId;
use zeroize::Zeroizing;

use crate::{
    coordinator::{self, Coordinator, EnrollmentAttempt, PublishError},
    sessions::ExecutionIdentity,
};

use super::{
    AssertionRequest, InputError,
    registration::ConfirmedEnrollment,
    verify::{self, EnrolledCredential, VerifiedAssertion},
};
use record::{MARKER, MAX_SEALED_RECORD, Stored, open_row, seal_row};

const APPLICATION_ID: i64 = 0x4d58_4b59;
pub use collection_recovery::CollectionRecoveryRecord;
pub use collection_setup::CollectionImportStatus;
pub(crate) use collection_setup::{CollectionSetup, ImportCompletion};
pub use database_audit::{AuditArchive, AuditCheckpoint};
pub(crate) use database_audit::{DatabaseAdmission, DatabaseWriteOutcome};
#[cfg(any(windows, test))]
pub(crate) use database_audit::{DeleteOutcome, ExportOutcome, RestoreOutcome};
#[cfg(windows)]
pub(crate) use database_audit::{HistoryAuditAction, HistoryOutcome};
pub(crate) use database_audit::{MAX_MANAGED_BATCH_BYTES, inspect_managed_audit_batch};
pub(crate) use folder_migration::FolderCheckpoint;
#[cfg(any(windows, test))]
pub(crate) use folder_migration::FolderMigrationStatus;
pub use shared_recipient::PendingSharedAssertion;
pub use vault_protocol::sharing::recipient::{
    Assertion as SharedAssertion, Challenge as SharedChallenge,
};

mod protected_policy;
mod protected_release;
#[cfg(all(windows, feature = "winfsp-pilot", mexasafe_native_workspace))]
pub(crate) use protected_policy::ProtectedPolicyEdit;
#[cfg(all(windows, feature = "winfsp-pilot", mexasafe_native_workspace))]
pub(crate) use protected_release::{ReleasePhase, ReleaseReceipt};

const SCHEMA_VERSION: i64 = 27;
const RESTORED_POLICY_VERSION: i64 = 27;
const PROTECTED_RELEASE_VERSION: i64 = 26;
const PROTECTED_POLICY_VERSION: i64 = 25;
const FOLDER_COPY_VERSION: i64 = 24;
const APP_REVIEW_VERSION: i64 = 23;
const FILE_IMPORT_VERSION: i64 = 20;
const CHANGE_PROOF_VERSION: i64 = 19;
const CHANGE_RECEIPT_VERSION: i64 = 18;
const HOSTED_SHARE_DENIAL_VERSION: i64 = 16;
const HOST_ENROLLMENT_VERSION: i64 = 15;
const REMOTE_ENROLLMENT_VERSION: i64 = 14;
const EXPORT_RECEIPT_VERSION: i64 = 13;
const DATABASE_AUDIT_VERSION: i64 = 8;
const FOLDER_MIGRATION_VERSION: i64 = 7;
const COLLECTION_COMPLETION_VERSION: i64 = 6;
const COLLECTION_SETUP_VERSION: i64 = 5;
const COLLECTION_RECOVERY_VERSION: i64 = 4;
const CATALOG_VERSION: i64 = 2;
const REPLACEMENT_VERSION: i64 = 3;
const PRE_CATALOG_VERSION: i64 = 1;
const SCHEMA: &str = "
    CREATE TABLE context(id INTEGER PRIMARY KEY CHECK(id=1), proof BLOB NOT NULL) STRICT;
    CREATE TABLE credentials(id BLOB PRIMARY KEY CHECK(length(id)=16),
        revision INTEGER NOT NULL CHECK(revision>0), body BLOB NOT NULL) STRICT, WITHOUT ROWID;
";

pub struct LedgerKey {
    vault: VaultId,
    bytes: Zeroizing<[u8; 32]>,
}

impl LedgerKey {
    /// The installed service obtains this key from its protected key store.
    pub fn from_protected_storage(vault: VaultId, bytes: Zeroizing<[u8; 32]>) -> Self {
        Self { vault, bytes }
    }
}

pub struct Ledger {
    connection: Connection,
    key: LedgerKey,
}

/// An enrolled public credential and the last durably observed counter.
pub struct CurrentEnrollment {
    pub credential: EnrolledCredential,
    pub counter: u32,
}

/// This assertion passed the ledger's transactional liveness and counter checks.
/// It still requires a current coordinator approval and independent presence.
pub struct DurableAssertion {
    proof: VerifiedAssertion,
}

impl DurableAssertion {
    pub fn recipient(&self) -> RecipientIdentity {
        self.proof.recipient()
    }
    pub fn challenge(&self) -> [u8; 32] {
        self.proof.challenge()
    }
    pub fn into_recipient_key(self) -> Result<RecipientKey, envelope::Error> {
        self.proof.into_recipient_key()
    }
}

#[derive(Debug)]
pub enum Error {
    Authority(coordinator::Error),
    Io(io::Error),
    Sqlite(rusqlite::Error),
    DurabilityUnknown(rusqlite::Error),
    Entropy(getrandom::Error),
    UnsupportedLedger,
    InvalidRecord,
    InvalidEnrollment(verify::Error),
    Authentication,
    AuditCapacity,
    WrongVault,
    ExistingCredential,
    MissingCredential,
    MissingResource,
    ExistingResource,
    RecoveryNotLocked,
    MissingRecoveryBinding,
    RecoveryBindingConflict,
    CollectionSetupConflict,
    AlreadyReplaced,
    RecoveryStorage(vault_core::storage::sqlite::Error),
    Revoked,
    ApprovalMismatch,
    CounterDidNotAdvance,
    Replay,
}

impl From<rusqlite::Error> for Error {
    fn from(value: rusqlite::Error) -> Self {
        Self::Sqlite(value)
    }
}

impl From<io::Error> for Error {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}

#[derive(Clone)]
pub struct EnrollmentRecord {
    recipient: RecipientIdentity,
    rp_id: String,
    credential_id: Vec<u8>,
    sec1_public_key: [u8; 65],
    prf_input: [u8; 32],
}

impl EnrollmentRecord {
    /// Only the trusted enrollment and attestation workflow constructs this.
    pub fn new(
        recipient: RecipientIdentity,
        rp_id: &str,
        credential_id: &[u8],
        sec1_public_key: [u8; 65],
        prf_input: [u8; 32],
    ) -> Result<Self, Error> {
        EnrolledCredential::new(recipient, rp_id, credential_id, &sec1_public_key, prf_input)
            .map_err(Error::InvalidEnrollment)?;
        Ok(Self {
            recipient,
            rp_id: rp_id.to_owned(),
            credential_id: credential_id.to_vec(),
            sec1_public_key,
            prf_input,
        })
    }

    pub(super) fn enrolled(&self) -> Result<EnrolledCredential, Error> {
        EnrolledCredential::new(
            self.recipient,
            &self.rp_id,
            &self.credential_id,
            &self.sec1_public_key,
            self.prf_input,
        )
        .map_err(Error::InvalidEnrollment)
    }
}

impl CurrentEnrollment {
    pub fn request(&self, challenge: [u8; 32]) -> Result<AssertionRequest, InputError> {
        self.credential.request(challenge)
    }
}

impl Ledger {
    #[cfg(all(test, windows))]
    pub(crate) fn folder_first_fixture_seed(&self) -> Zeroizing<[u8; 32]> {
        use hmac::{Hmac, KeyInit, Mac};
        use sha2::Sha256;

        let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(self.key.bytes.as_ref()).unwrap();
        mac.update(b"Mexasafe folder-first software authenticator fixture v1");
        mac.update(&self.key.vault.0);
        Zeroizing::new(mac.finalize().into_bytes().into())
    }

    pub fn create(path: &Path, key: LedgerKey) -> Result<Self, Error> {
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .map_err(Error::Io)?;
        Self::open_inner(path, key, true)
    }

    pub fn open(path: &Path, key: LedgerKey) -> Result<Self, Error> {
        Self::open_inner(path, key, false)
    }

    fn open_inner(path: &Path, key: LedgerKey, create: bool) -> Result<Self, Error> {
        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_NOFOLLOW
            | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let mut connection = Connection::open_with_flags(path, flags)?;
        connection.busy_timeout(Duration::ZERO)?;
        connection.pragma_update(None, "trusted_schema", "OFF")?;
        let application: i64 =
            connection.pragma_query_value(None, "application_id", |row| row.get(0))?;
        let version: i64 = connection.pragma_query_value(None, "user_version", |row| row.get(0))?;
        if create {
            let empty: bool = connection.query_row(
                "SELECT NOT EXISTS(SELECT 1 FROM sqlite_schema)",
                [],
                |row| row.get(0),
            )?;
            if !empty || application != 0 || version != 0 {
                return Err(Error::UnsupportedLedger);
            }
        } else {
            if application != APPLICATION_ID
                || !(PRE_CATALOG_VERSION..=SCHEMA_VERSION).contains(&version)
            {
                return Err(Error::UnsupportedLedger);
            }
            Self::restore_stamp(&connection, &key)?;
        }
        let journal: String =
            connection.query_row("PRAGMA journal_mode=DELETE", [], |row| row.get(0))?;
        connection.pragma_update(None, "synchronous", "EXTRA")?;
        let sync: i64 = connection.pragma_query_value(None, "synchronous", |row| row.get(0))?;
        if journal != "delete" || sync != 3 {
            return Err(Error::UnsupportedLedger);
        }
        if create {
            let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
            tx.execute_batch(SCHEMA)?;
            tx.execute_batch(catalog::SCHEMA)?;
            tx.execute_batch(recovery::SCHEMA)?;
            tx.execute_batch(collection_recovery::SCHEMA)?;
            tx.execute_batch(collection_setup::SCHEMA)?;
            tx.execute_batch(folder_migration::SCHEMA)?;
            tx.execute_batch(database_audit::SCHEMA)?;
            tx.execute_batch(export_receipts::SCHEMA)?;
            tx.execute_batch(remote_enrollment::SCHEMA)?;
            tx.execute_batch(host_enrollment::SCHEMA)?;
            tx.execute_batch(hosted_shares::SCHEMA)?;
            tx.execute_batch(change_receipts::SCHEMA)?;
            tx.execute_batch(file_imports::SCHEMA)?;
            tx.execute_batch(app_reviews::SCHEMA)?;
            tx.execute_batch(file_imports::FOLDER_COPY_SCHEMA)?;
            tx.execute_batch(protected_policy::SCHEMA)?;
            tx.execute_batch(protected_release::SCHEMA)?;
            tx.execute_batch(protected_policy::RESTORED_BASELINE_SCHEMA)?;
            tx.pragma_update(None, "application_id", APPLICATION_ID)?;
            tx.pragma_update(None, "user_version", SCHEMA_VERSION)?;
            let proof = seal_row(&key, [0; 16], 0, Zeroizing::new(MARKER.to_vec()))?;
            tx.execute("INSERT INTO context(id,proof) VALUES(1,?1)", [proof])?;
            tx.commit().map_err(Error::DurabilityUnknown)?;
        } else if version != SCHEMA_VERSION {
            let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let stored_version: i64 =
                tx.pragma_query_value(None, "user_version", |row| row.get(0))?;
            if !(PRE_CATALOG_VERSION..=SCHEMA_VERSION).contains(&stored_version) {
                return Err(Error::UnsupportedLedger);
            }
            if stored_version < CATALOG_VERSION {
                tx.execute_batch(catalog::SCHEMA)?;
            }
            if stored_version < REPLACEMENT_VERSION {
                tx.execute_batch(recovery::SCHEMA)?;
            }
            if stored_version < COLLECTION_RECOVERY_VERSION {
                tx.execute_batch(collection_recovery::SCHEMA)?;
            }
            if stored_version < COLLECTION_SETUP_VERSION {
                tx.execute_batch(collection_setup::SCHEMA)?;
            } else if stored_version < COLLECTION_COMPLETION_VERSION {
                tx.execute_batch(collection_setup::ADD_COMPLETION)?;
            }
            if stored_version < FOLDER_MIGRATION_VERSION {
                tx.execute_batch(folder_migration::SCHEMA)?;
            }
            if stored_version < DATABASE_AUDIT_VERSION {
                tx.execute_batch(database_audit::SCHEMA)?;
            }
            if stored_version < EXPORT_RECEIPT_VERSION {
                tx.execute_batch(export_receipts::SCHEMA)?;
            }
            if stored_version < REMOTE_ENROLLMENT_VERSION {
                tx.execute_batch(remote_enrollment::SCHEMA)?;
            }
            if stored_version < HOST_ENROLLMENT_VERSION {
                tx.execute_batch(host_enrollment::SCHEMA)?;
            }
            if stored_version < HOSTED_SHARE_DENIAL_VERSION {
                tx.execute_batch(hosted_shares::SCHEMA)?;
            }
            if stored_version < CHANGE_RECEIPT_VERSION {
                tx.execute_batch(change_receipts::SCHEMA)?;
            } else if stored_version < CHANGE_PROOF_VERSION {
                tx.execute_batch(change_receipts::ADD_PROOF)?;
            }
            if stored_version < FILE_IMPORT_VERSION {
                tx.execute_batch(file_imports::SCHEMA)?;
            }
            if stored_version < APP_REVIEW_VERSION {
                tx.execute_batch(app_reviews::SCHEMA)?;
            }
            if stored_version < FOLDER_COPY_VERSION {
                tx.execute_batch(file_imports::FOLDER_COPY_SCHEMA)?;
            }
            if stored_version < PROTECTED_POLICY_VERSION {
                tx.execute_batch(protected_policy::SCHEMA)?;
            }
            if stored_version < PROTECTED_RELEASE_VERSION {
                tx.execute_batch(protected_release::SCHEMA)?;
            }
            if stored_version < RESTORED_POLICY_VERSION {
                tx.execute_batch(protected_policy::RESTORED_BASELINE_SCHEMA)?;
            }
            if stored_version < SCHEMA_VERSION {
                tx.pragma_update(None, "user_version", SCHEMA_VERSION)?;
            }
            tx.commit().map_err(Error::DurabilityUnknown)?;
        }
        Ok(Self { connection, key })
    }

    fn restore_stamp(connection: &Connection, key: &LedgerKey) -> Result<Option<[u8; 64]>, Error> {
        Self::restore_state(connection, key).map(|state| state.map(|state| state.stamp))
    }

    fn restore_state(
        connection: &Connection,
        key: &LedgerKey,
    ) -> Result<Option<vault_backup::RestoreState>, Error> {
        let body: Vec<u8> = connection.query_row(
            "SELECT substr(proof,1,?1) FROM context WHERE id=1",
            [MAX_SEALED_RECORD as i64 + 1],
            |row| row.get(0),
        )?;
        vault_backup::decode_marker(&open_row(key, [0; 16], 0, &body)?)
    }

    /// Persist a verified enrollment. Record IDs are never reused, even
    /// after revocation. The caller controls management authorization.
    pub fn insert(&mut self, enrollment: EnrollmentRecord) -> Result<(), Error> {
        if enrollment.recipient.vault != self.key.vault {
            return Err(Error::WrongVault);
        }
        let id = enrollment.recipient.record_id;
        if id == [0; 16] {
            return Err(Error::InvalidRecord);
        }
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        insert_stored(&tx, &self.key, Stored::new(enrollment), false)?;
        tx.commit().map_err(Error::DurabilityUnknown)
    }

    /// Whether a security key was ever enrolled in this vault. Rows are never
    /// deleted, so revoked keys count too.
    #[cfg_attr(
        not(all(feature = "winfsp-pilot", mexasafe_native_workspace)),
        allow(dead_code)
    )]
    pub(crate) fn ever_enrolled_credential(&self) -> Result<bool, Error> {
        Ok(self
            .connection
            .query_row("SELECT EXISTS(SELECT 1 FROM credentials)", [], |row| {
                row.get(0)
            })?)
    }

    pub fn current(&self, id: [u8; 16]) -> Result<CurrentEnrollment, Error> {
        let (_, state) = read(&self.connection, &self.key, id)?;
        if state.revoked {
            return Err(Error::Revoked);
        }
        Ok(CurrentEnrollment {
            credential: state.record.enrolled()?,
            counter: state.counter,
        })
    }

    /// Commit a confirmed enrollment and consume its setup challenge in the
    /// same transaction. Management controls authorization and uses the
    /// returned proof only in the current setup operation.
    pub fn enroll_confirmed(
        &mut self,
        enrollment: ConfirmedEnrollment,
    ) -> Result<DurableAssertion, Error> {
        let (tx, proof) = self.stage_confirmed(enrollment, None)?;
        tx.commit().map_err(Error::DurabilityUnknown)?;
        Ok(DurableAssertion { proof })
    }

    /// Initial enrollment through installed management. An existing or
    /// revoked enrollment for this principal requires a different ceremony.
    pub fn enroll_authorized(
        &mut self,
        authority: &Coordinator,
        attempt: EnrollmentAttempt,
        execution: ExecutionIdentity,
        enrollment: ConfirmedEnrollment,
        require_current: impl FnOnce() -> bool,
    ) -> Result<DurableAssertion, Error> {
        if enrollment.creation_challenge() != attempt.challenge {
            return Err(Error::ApprovalMismatch);
        }
        self.commit_initial_enrollment(authority, attempt, execution, enrollment, require_current)
    }

    fn commit_initial_enrollment(
        &mut self,
        authority: &Coordinator,
        attempt: EnrollmentAttempt,
        execution: ExecutionIdentity,
        enrollment: ConfirmedEnrollment,
        require_current: impl FnOnce() -> bool,
    ) -> Result<DurableAssertion, Error> {
        if enrollment.recipient().vault != attempt.vault
            || enrollment.recipient().principal != execution.principal
        {
            return Err(Error::ApprovalMismatch);
        }
        authority
            .require_enrollment(attempt, execution)
            .map_err(Error::Authority)?;
        let (tx, proof) = self.stage_confirmed(enrollment, Some(attempt.session))?;
        if !require_current() {
            return Err(Error::Authority(coordinator::Error::Unavailable));
        }
        authority
            .commit_enrollment(attempt, execution, || tx.commit())
            .map_err(|error| match error {
                PublishError::Authority(error) => Error::Authority(error),
                PublishError::Storage(error) => Error::DurabilityUnknown(error),
            })?;
        Ok(DurableAssertion { proof })
    }

    fn stage_confirmed(
        &mut self,
        enrollment: ConfirmedEnrollment,
        initial: Option<vault_protocol::SessionId>,
    ) -> Result<(Transaction<'_>, VerifiedAssertion), Error> {
        let (record, proof) = enrollment.into_parts();
        if proof.recipient().vault != self.key.vault {
            return Err(Error::WrongVault);
        }
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        insert_stored(
            &tx,
            &self.key,
            Stored::confirmed(record, &proof),
            initial.is_some(),
        )?;
        if let Some(session) = initial {
            let recipient = proof.recipient();
            database_audit::record_credential_change(
                &tx,
                &self.key,
                session,
                recipient.principal,
                recipient.record_id,
                None,
            )?;
        }
        Ok((tx, proof))
    }

    /// Confirm that an association captured outside the ledger used a
    /// snapshot that is still live and current.
    #[cfg(any(windows, test))]
    pub(crate) fn require_current(&self, snapshot: &CurrentEnrollment) -> Result<(), Error> {
        let current = self.current(snapshot.credential.recipient().record_id)?;
        if current.counter != snapshot.counter
            || !current.credential.same_enrollment(&snapshot.credential)
        {
            return Err(Error::ApprovalMismatch);
        }
        Ok(())
    }

    /// Recheck the exact enrolled key and persisted counter under a write
    /// transaction before returning a usable proof.
    pub fn accept(
        &mut self,
        expected: [u8; 32],
        proof: VerifiedAssertion,
    ) -> Result<DurableAssertion, Error> {
        if proof.challenge() != expected {
            return Err(Error::ApprovalMismatch);
        }
        if proof.recipient().vault != self.key.vault {
            return Err(Error::WrongVault);
        }
        let id = proof.recipient().record_id;
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (revision, mut state) = read(&tx, &self.key, id)?;
        if state.revoked {
            return Err(Error::Revoked);
        }
        if !proof.matches_enrollment(&state.record.enrolled()?) {
            return Err(Error::ApprovalMismatch);
        }
        record_assertion(&mut state, expected, proof.observed_counter())?;
        update(&tx, &self.key, id, revision, &state)?;
        tx.commit().map_err(Error::DurabilityUnknown)?;
        Ok(DurableAssertion { proof })
    }

    /// Persist a tombstone and revoke sessions under the same authority lock
    /// that gates activation and final document commits.
    pub fn revoke(&mut self, authority: &Coordinator, id: [u8; 16]) -> Result<(), Error> {
        let vault = self.key.vault;
        self.revoke_credential(id, |tx| {
            authority
                .commit_credential_revocation(vault, id, || tx.commit())
                .map_err(Error::Authority)?
                .map_err(Error::DurabilityUnknown)
        })
    }

    /// Use only from an installed maintenance process with no running broker.
    #[cfg(windows)]
    pub(crate) fn revoke_in_maintenance(&mut self, id: [u8; 16]) -> Result<(), Error> {
        self.revoke_credential(id, |tx| tx.commit().map_err(Error::DurabilityUnknown))
    }

    fn revoke_credential(
        &mut self,
        id: [u8; 16],
        commit: impl FnOnce(rusqlite::Transaction<'_>) -> Result<(), Error>,
    ) -> Result<(), Error> {
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let affected = stage_tombstone(&tx, &self.key, id)?;
        commit(tx)?;
        if let Some(principal) = affected {
            self.audit_credential_lock(id, principal, None);
        }
        Ok(())
    }
}

fn record_assertion(
    state: &mut Stored,
    challenge: [u8; 32],
    observed_counter: u32,
) -> Result<(), Error> {
    if state.last_challenge == Some(challenge) {
        return Err(Error::Replay);
    }
    if (observed_counter != 0 || state.counter != 0) && observed_counter <= state.counter {
        return Err(Error::CounterDidNotAdvance);
    }
    state.counter = observed_counter;
    state.last_challenge = Some(challenge);
    Ok(())
}

fn stage_tombstone(
    connection: &Connection,
    key: &LedgerKey,
    id: [u8; 16],
) -> Result<Option<vault_core::policy::PrincipalId>, Error> {
    let (revision, mut state) = read(connection, key, id)?;
    if state.revoked {
        return Ok(None);
    }
    state.revoked = true;
    update(connection, key, id, revision, &state)?;
    Ok(Some(state.record.recipient.principal))
}

fn insert_stored(
    connection: &Connection,
    key: &LedgerKey,
    state: Stored,
    initial_only: bool,
) -> Result<(), Error> {
    reject_duplicate(connection, key, &state.record, initial_only)?;
    let id = state.record.recipient.record_id;
    let body = seal_row(key, id, 1, state.encode())?;
    if connection.execute(
        "INSERT OR IGNORE INTO credentials(id,revision,body) VALUES(?1,1,?2)",
        params![&id[..], body],
    )? != 1
    {
        return Err(Error::ExistingCredential);
    }
    Ok(())
}

fn reject_duplicate(
    connection: &Connection,
    key: &LedgerKey,
    enrollment: &EnrollmentRecord,
    initial_only: bool,
) -> Result<(), Error> {
    // This is a management operation, outside the session hot path. Compare
    // authenticated records without introducing a plaintext credential index.
    let mut pending = connection.prepare("SELECT id FROM credentials")?;
    let mut rows = pending.query([])?;
    while let Some(row) = rows.next()? {
        let id: [u8; 16] = row.get(0)?;
        let (_, state) = read(connection, key, id)?;
        if (initial_only && state.record.recipient.principal == enrollment.recipient.principal)
            || state.record.recipient.record_id == enrollment.recipient.record_id
            || (state.record.rp_id == enrollment.rp_id
                && state.record.credential_id == enrollment.credential_id)
        {
            return Err(Error::ExistingCredential);
        }
    }
    Ok(())
}

fn read(connection: &Connection, key: &LedgerKey, id: [u8; 16]) -> Result<(i64, Stored), Error> {
    let (revision, body): (i64, Vec<u8>) = connection
        .query_row(
            "SELECT revision, substr(body,1,?2) FROM credentials WHERE id=?1",
            params![&id[..], MAX_SEALED_RECORD as i64 + 1],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?
        .ok_or(Error::MissingCredential)?;
    if revision < 1 {
        return Err(Error::InvalidRecord);
    }
    let plain = open_row(key, id, revision, &body)?;
    Ok((revision, Stored::decode(key.vault, id, &plain)?))
}

fn update(
    connection: &Connection,
    key: &LedgerKey,
    id: [u8; 16],
    revision: i64,
    state: &Stored,
) -> Result<(), Error> {
    let next = revision.checked_add(1).ok_or(Error::InvalidRecord)?;
    let body = seal_row(key, id, next, state.encode())?;
    if connection.execute(
        "UPDATE credentials SET revision=?2,body=?3 WHERE id=?1 AND revision=?4",
        params![&id[..], next, body, revision],
    )? != 1
    {
        return Err(Error::InvalidRecord);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::{Signature, SigningKey, signature::Signer};
    use sha2::{Digest, Sha256};
    use std::{fs, path::PathBuf};
    use vault_core::{
        policy::PrincipalId,
        storage::envelope::{CollectionIdentity, CollectionKey, RecipientKind},
    };
    use verify::UnverifiedAssertion;

    const RP: &str = "example.ledger.invalid";
    const VAULT: VaultId = VaultId([1; 16]);
    const READER: RecipientIdentity = RecipientIdentity {
        vault: VAULT,
        kind: RecipientKind::Credential,
        principal: PrincipalId([2; 16]),
        record_id: [3; 16],
        key_id: [4; 16],
    };
    const CREDENTIAL: &[u8] = b"synthetic-enrollment-id";
    const PRF_INPUT: [u8; 32] = [5; 32];

    pub(super) struct Scratch(PathBuf);

    impl Scratch {
        pub(super) fn new() -> Self {
            let mut nonce = [0; 16];
            getrandom::fill(&mut nonce).unwrap();
            let path = std::env::temp_dir().join(format!(
                "mexasafe-ledger-{:032x}",
                u128::from_le_bytes(nonce)
            ));
            fs::create_dir(&path).unwrap();
            Self(path)
        }

        pub(super) fn path(&self) -> PathBuf {
            self.0.join("enrollment.db")
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn ledger_key() -> LedgerKey {
        LedgerKey::from_protected_storage(VAULT, Zeroizing::new([6; 32]))
    }

    #[test]
    fn app_review_queue_migrates_and_persists_only_for_its_requester() {
        use super::app_reviews::Decision;
        use vault_protocol::{
            ProfileId, RequestId,
            broker::{
                Mode,
                app_review::{Candidate, Kind},
            },
        };

        let scratch = Scratch::new();
        let ledger = Ledger::create(&scratch.path(), ledger_key()).unwrap();
        ledger
            .connection
            .execute_batch("DROP TABLE app_review_requests; PRAGMA user_version=22;")
            .unwrap();
        drop(ledger);
        let ledger = Ledger::open(&scratch.path(), ledger_key()).unwrap();
        let owner = PrincipalId([8; 16]);
        let other = PrincipalId([9; 16]);
        let ticket = RequestId([7; 16]);
        let candidate = Candidate {
            collection: [5; 16],
            digest: [4; 32],
            kind: Kind::Executable,
            mode: Mode::Edit,
            name: "Candidate.exe",
        };
        ledger
            .queue_app_review(owner, ticket, [6; 16], candidate)
            .unwrap();
        ledger
            .queue_app_review(owner, ticket, [6; 16], candidate)
            .unwrap();
        assert!(
            ledger
                .queue_app_review(owner, ticket, [3; 16], candidate)
                .is_err()
        );
        assert!(
            ledger
                .queue_app_review(other, ticket, [6; 16], candidate)
                .is_err()
        );
        drop(ledger);

        let ledger = Ledger::open(&scratch.path(), ledger_key()).unwrap();
        let (entries, more) = ledger.own_app_reviews(owner, None).unwrap();
        assert!(!more);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].ticket, ticket);
        assert_eq!(entries[0].decision, Decision::Pending);
        assert_eq!(entries[0].candidate.as_borrowed(), candidate);
        assert_eq!(
            ledger.own_app_reviews(other, None).unwrap(),
            (vec![], false)
        );
        assert_eq!(
            ledger.own_app_reviews(owner, Some(ticket)).unwrap(),
            (vec![], false)
        );
        let approved = Decision::Approved {
            profile: ProfileId([1; 16]),
            digest: [4; 32],
            revision: [7; 32],
        };
        ledger.decide_app_review(&entries[0], approved).unwrap();
        let reviewed = ledger.app_review_for_maintenance(ticket).unwrap().unwrap();
        assert_eq!(reviewed.decision, approved);
        ledger.decide_app_review(&reviewed, approved).unwrap();
        assert!(
            ledger
                .decide_app_review(&reviewed, Decision::Declined)
                .is_err()
        );
        let declined_ticket = RequestId([3; 16]);
        ledger
            .queue_app_review(owner, declined_ticket, [6; 16], candidate)
            .unwrap();
        let pending = ledger
            .app_review_for_maintenance(declined_ticket)
            .unwrap()
            .unwrap();
        ledger
            .decide_app_review(&pending, Decision::Declined)
            .unwrap();
        drop(ledger);
        let ledger = Ledger::open(&scratch.path(), ledger_key()).unwrap();
        assert_eq!(
            ledger
                .app_review_for_maintenance(declined_ticket)
                .unwrap()
                .unwrap()
                .decision,
            Decision::Declined,
        );
        assert_eq!(
            ledger
                .app_review_for_maintenance(ticket)
                .unwrap()
                .unwrap()
                .decision,
            approved
        );
        ledger
            .connection
            .execute(
                "UPDATE app_review_requests SET requester=?1 WHERE ticket=?2",
                params![other.0, ticket.0],
            )
            .unwrap();
        assert!(ledger.own_app_reviews(other, None).is_err());
    }

    fn enrollment(secret: u8) -> (SigningKey, EnrollmentRecord) {
        let key = SigningKey::from_slice(&[secret; 32]).unwrap();
        let pk = key.verifying_key().to_sec1_point(false);
        let record = EnrollmentRecord::new(
            READER,
            RP,
            CREDENTIAL,
            pk.as_bytes().try_into().unwrap(),
            PRF_INPUT,
        )
        .unwrap();
        (key, record)
    }

    #[test]
    fn ever_enrolled_credential_counts_revoked_keys() {
        let scratch = Scratch::new();
        let mut ledger = Ledger::create(&scratch.path(), ledger_key()).unwrap();
        assert!(!ledger.ever_enrolled_credential().unwrap());

        ledger.insert(enrollment(15).1).unwrap();
        assert!(ledger.ever_enrolled_credential().unwrap());
        ledger.revoke_in_maintenance(READER.record_id).unwrap();
        assert!(ledger.ever_enrolled_credential().unwrap());
    }

    #[test]
    fn protected_share_browse_checks_live_owner_and_only_lists_eligible_files() {
        use crate::coordinator::Coordinator;
        use std::time::{Duration, Instant};
        use vault_core::policy::Grant;
        use vault_protocol::{Operation, ResourceId, broker::resources};

        let scratch = Scratch::new();
        let mut ledger = Ledger::create(&scratch.path(), ledger_key()).unwrap();
        ledger.insert(enrollment(11).1).unwrap();
        let authority = Coordinator::new([9; 8], 4, Vec::new());
        let view = ResourceId([21; 16]);
        let unavailable = ResourceId([22; 16]);
        let page = authority
            .shared_resource_page(
                &ledger,
                READER,
                resources::Request {
                    vault: VAULT,
                    after: None,
                },
                Instant::now() + Duration::from_secs(2),
                &[Grant {
                    principal: READER.principal,
                    vault: VAULT,
                    resources: vec![view, unavailable],
                    operations: vec![Operation::View],
                }],
                (
                    |resource| authority.snapshot().is_ok() && resource == view,
                    |_| true,
                ),
            )
            .unwrap();
        assert_eq!(
            page.entries,
            vec![resources::Entry {
                resource: view,
                edit_granted: false,
            }]
        );
        assert!(!page.more);
    }

    #[test]
    fn import_catalog_requires_the_exact_committed_record_after_reopen() {
        use crate::coordinator::FileImportScope;
        use vault_core::storage::{
            manifest::{ManifestId, Name},
            sqlite::Store,
        };
        use vault_protocol::{RequestId, ResourceId, VersionId};

        let scratch = Scratch::new();
        let mut ledger = Ledger::create(&scratch.path(), ledger_key()).unwrap();
        ledger.insert(enrollment(7).1).unwrap();
        let collection = CollectionIdentity {
            vault: VAULT,
            collection: [8; 16],
            key_id: [9; 16],
        };
        let key = CollectionKey::generate(collection).unwrap();
        let recipient = RecipientKey::from_verified_prf(READER, Zeroizing::new([10; 32])).unwrap();
        let anchor = ResourceId([11; 16]);
        ledger
            .set_resource(
                anchor,
                READER.record_id,
                catalog::Resource {
                    name: Name::new("Anchor").unwrap(),
                    directories: Vec::new(),
                    collection,
                    envelope: recipient.wrap_collection(&key).unwrap(),
                },
            )
            .unwrap();
        let path = scratch.0.join("vault.db");
        let mut store = Store::create(&path, collection).unwrap();
        let first = ManifestId {
            directory: [12; 16],
            revision: [13; 16],
        };
        store.stage_directory(&key, first, &[]).unwrap();
        let prepared = store.prepare(&key, None, first).unwrap();
        let head = store.publish(prepared).unwrap();
        let second = ManifestId {
            revision: [14; 16],
            ..first
        };
        store.stage_directory(&key, second, &[]).unwrap();
        let prepared = store.prepare(&key, Some(head), second).unwrap();
        let owner = export_receipts::ReceiptOwner {
            principal: READER.principal,
            logon: 15,
            windows_session: 16,
            logon_started: 17,
        };
        let binding = file_imports::Binding {
            ticket: RequestId([18; 16]),
            owner,
            credential: READER.record_id,
            scope: FileImportScope {
                collection,
                anchor,
                resource: ResourceId([19; 16]),
                inventory: [20; 32],
            },
        };
        let other = file_imports::Binding {
            ticket: RequestId([21; 16]),
            scope: FileImportScope {
                resource: ResourceId([22; 16]),
                ..binding.scope
            },
            ..binding
        };
        let version = VersionId([23; 16]);
        ledger
            .prepare_file_import(
                binding,
                &[],
                Name::new("copy").unwrap(),
                prepared.fingerprint(),
                version,
                None,
            )
            .unwrap();
        let competing = store.prepare(&key, Some(head), second).unwrap();
        ledger
            .prepare_file_import(
                other,
                &[],
                Name::new("other").unwrap(),
                competing.fingerprint(),
                version,
                None,
            )
            .unwrap();
        assert!(
            ledger
                .resource(binding.scope.resource, READER.record_id)
                .is_err()
        );
        assert_eq!(
            ledger.reconcile_file_import(binding, &path, None).unwrap(),
            None
        );
        store.publish(prepared).unwrap();
        drop(ledger);
        let ledger = Ledger::open(&scratch.path(), ledger_key()).unwrap();
        assert_eq!(
            ledger.file_import_binding(binding.ticket, owner).unwrap(),
            Some(binding)
        );
        let next_sign_in = export_receipts::ReceiptOwner {
            logon_started: owner.logon_started + 1,
            ..owner
        };
        assert!(matches!(
            ledger.file_import_binding(binding.ticket, next_sign_in),
            Err(Error::ApprovalMismatch)
        ));
        let (ticket, unfinished) = ledger.next_file_import(None).unwrap().unwrap();
        assert_eq!(ticket, binding.ticket);
        assert_eq!(unfinished.unwrap(), (binding, false));
        assert!(
            ledger
                .verify_file_copy_owner(binding, READER.record_id)
                .is_err()
        );
        assert_eq!(
            ledger.reconcile_file_import(other, &path, None).unwrap(),
            None
        );
        assert_eq!(
            ledger.reconcile_file_import(binding, &path, None).unwrap(),
            Some(version)
        );
        assert_eq!(
            ledger.reconcile_file_import(binding, &path, None).unwrap(),
            Some(version)
        );
        let route = ledger
            .resource(binding.scope.resource, READER.record_id)
            .unwrap();
        assert_eq!(route.name.as_str(), "copy");
        let (_, now_finished) = ledger.next_file_import(None).unwrap().unwrap();
        assert_eq!(now_finished.unwrap(), (binding, true));
        assert!(
            ledger
                .verify_file_copy_owner(binding, READER.record_id)
                .is_ok()
        );
        assert!(
            ledger
                .resource(other.scope.resource, READER.record_id)
                .is_err()
        );
    }

    #[test]
    fn shared_discovery_filters_managed_view_grants_against_live_routes() {
        use std::time::{Duration, Instant};
        use vault_core::{policy::Grant, storage::manifest::Name};
        use vault_protocol::{Operation, ResourceId, broker::resources};

        let scratch = Scratch::new();
        let mut ledger = Ledger::create(&scratch.path(), ledger_key()).unwrap();
        ledger.insert(enrollment(7).1).unwrap();
        let collection = CollectionIdentity {
            vault: VAULT,
            collection: [8; 16],
            key_id: [9; 16],
        };
        let key = CollectionKey::generate(collection).unwrap();
        let recipient = RecipientKey::from_verified_prf(READER, Zeroizing::new([10; 32])).unwrap();
        let [
            direct,
            managed,
            edit_only,
            wrong_account,
            wrong_vault,
            missing_route,
        ] = [11, 12, 13, 14, 15, 16].map(|id| ResourceId([id; 16]));
        for resource in [direct, managed, edit_only, wrong_account, wrong_vault] {
            ledger
                .set_resource(
                    resource,
                    READER.record_id,
                    catalog::Resource {
                        name: Name::new("synthetic document").unwrap(),
                        directories: Vec::new(),
                        collection,
                        envelope: recipient.wrap_collection(&key).unwrap(),
                    },
                )
                .unwrap();
        }
        let grant = |principal, vault, resource, operation| Grant {
            principal,
            vault,
            resources: vec![resource],
            operations: vec![operation],
        };
        let view = |resource| grant(READER.principal, VAULT, resource, Operation::View);
        let edit = |resource| grant(READER.principal, VAULT, resource, Operation::Edit);
        let authority = Coordinator::new([1; 8], 2, vec![view(direct), edit(direct)]);
        let managed_grants = [
            view(direct),
            view(managed),
            view(missing_route),
            edit(managed),
            edit(edit_only),
            grant(PrincipalId([20; 16]), VAULT, wrong_account, Operation::View),
            grant(
                READER.principal,
                VaultId([21; 16]),
                wrong_vault,
                Operation::View,
            ),
        ];
        let request = resources::Request {
            vault: VAULT,
            after: None,
        };
        let page = |ledger: &Ledger| {
            authority.shared_resource_page(
                ledger,
                READER,
                request,
                Instant::now() + Duration::from_secs(1),
                &managed_grants,
                (
                    |resource| ledger.resource(resource, READER.record_id).is_ok(),
                    |resource| resource != direct,
                ),
            )
        };
        assert_eq!(
            page(&ledger).unwrap().entries,
            [direct, managed].map(|resource| resources::Entry {
                resource,
                edit_granted: resource == managed
            }),
        );
        ledger.revoke(&authority, READER.record_id).unwrap();
        assert!(page(&ledger).is_err());
    }

    #[test]
    fn shared_managed_open_checks_fresh_grants_and_policy_generation() {
        use crate::coordinator::SharedDocumentApproval;
        use std::time::{Duration, Instant};
        use vault_core::{policy::Grant, storage::manifest::Name};
        use vault_protocol::{Operation, ProfileId, ResourceId, broker::Mode};

        let scratch = Scratch::new();
        let mut ledger = Ledger::create(&scratch.path(), ledger_key()).unwrap();
        ledger.insert(enrollment(7).1).unwrap();
        let collection = CollectionIdentity {
            vault: VAULT,
            collection: [8; 16],
            key_id: [9; 16],
        };
        let resource = ResourceId([11; 16]);
        let key = CollectionKey::generate(collection).unwrap();
        let recipient = RecipientKey::from_verified_prf(READER, Zeroizing::new([10; 32])).unwrap();
        ledger
            .set_resource(
                resource,
                READER.record_id,
                catalog::Resource {
                    name: Name::new("synthetic managed document").unwrap(),
                    directories: Vec::new(),
                    collection,
                    envelope: recipient.wrap_collection(&key).unwrap(),
                },
            )
            .unwrap();
        let grant = |operations| Grant {
            principal: READER.principal,
            vault: VAULT,
            resources: vec![resource],
            operations,
        };
        let both = || vec![grant(vec![Operation::View, Operation::Edit])];
        let authority = Coordinator::new([1; 8], 2, both());
        let check =
            || authority.begin_kerberos_document_check(Instant::now() + Duration::from_secs(3));
        let view = SharedDocumentApproval {
            recipient: READER,
            resource,
            profile: ProfileId([12; 16]),
            mode: Mode::View,
            expires_at: u64::MAX,
            presence_valid_until: u64::MAX,
        };
        let edit = SharedDocumentApproval {
            mode: Mode::Edit,
            ..view
        };
        assert!(
            check()
                .unwrap()
                .activate(&ledger, view, Vec::new())
                .is_err()
        );
        assert!(
            check()
                .unwrap()
                .activate(&ledger, edit, vec![grant(vec![Operation::View])])
                .is_err()
        );
        assert!(
            authority
                .begin_kerberos_document_check(Instant::now())
                .is_err()
        );

        let in_flight = check().unwrap();
        let lease = check().unwrap().activate(&ledger, edit, both()).unwrap();
        assert!(
            lease
                .with_access(resource, view.profile, Operation::Edit, || ())
                .is_ok()
        );
        assert!(
            lease
                .with_access(ResourceId([13; 16]), view.profile, Operation::View, || ())
                .is_err()
        );
        assert!(
            lease
                .with_access(resource, ProfileId([13; 16]), Operation::View, || ())
                .is_err()
        );
        authority.replace_policy(both()).unwrap();
        assert!(!lease.confirm_connection().unwrap());
        assert!(in_flight.activate(&ledger, view, both()).is_err());

        let lease = check().unwrap().activate(&ledger, view, both()).unwrap();
        let revoked_in_flight = check().unwrap();
        ledger.revoke(&authority, READER.record_id).unwrap();
        assert!(!lease.confirm_connection().unwrap());
        assert!(revoked_in_flight.activate(&ledger, view, both()).is_err());
    }

    fn make_proof(
        signing: &SigningKey,
        current: &CurrentEnrollment,
        challenge: [u8; 32],
        counter: u32,
    ) -> VerifiedAssertion {
        let request = current.request(challenge).unwrap();
        current
            .credential
            .verify(
                challenge,
                current.counter,
                &request,
                capture_assertion(signing, &request, counter),
            )
            .unwrap()
    }

    fn capture_assertion(
        signing: &SigningKey,
        request: &AssertionRequest,
        counter: u32,
    ) -> UnverifiedAssertion {
        let mut data = Sha256::digest(request.rp_id().as_bytes()).to_vec();
        data.push(0x05);
        data.extend(counter.to_be_bytes());
        let mut signed = data.clone();
        signed.extend(Sha256::digest(request.client_data()));
        let signature: Signature = signing.sign(&signed);
        UnverifiedAssertion {
            credential_id: request.credential_id().to_vec(),
            authenticator_data: data,
            signature: signature.to_der().as_bytes().to_vec(),
            prf_output: Zeroizing::new([7; 32]),
        }
    }

    #[test]
    fn restored_vault_verification_is_review_bound_and_recorded_once() {
        use vault_protocol::broker::activity::Event;

        let scratch = Scratch::new();
        let path = scratch.path();
        let ledger = Ledger::create(&path, ledger_key()).unwrap();
        let principal = PrincipalId([43; 16]);
        let review = vault_backup::RestoreReview::new(vault_backup::Checkpoint([39; 32]));
        assert!(
            ledger
                .record_restored_vault_verification(principal, &review)
                .is_err()
        );
        let tx = ledger.connection.unchecked_transaction().unwrap();
        review.reconcile(&tx, &ledger.key).unwrap();
        tx.commit().unwrap();
        let other = vault_backup::RestoreReview::new(vault_backup::Checkpoint([40; 32]));
        assert!(
            ledger
                .record_restored_vault_verification(principal, &other)
                .is_err()
        );
        ledger
            .record_restored_vault_verification(principal, &review)
            .unwrap();
        drop(ledger);

        let ledger = Ledger::open(&path, ledger_key()).unwrap();
        ledger
            .record_restored_vault_verification(principal, &review)
            .unwrap();
        assert_eq!(ledger.verify_database_audit().unwrap().sequence, 1);
        let entries = ledger.recent_file_activity(principal).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].event, Event::RestoredVaultVerified);
        assert!(
            ledger
                .recent_file_activity(PrincipalId([44; 16]))
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn backup_verification_activity_is_scoped_to_the_custodian() {
        use crate::lifecycle_audit::{Event as LifecycleEvent, Kind};
        use vault_protocol::{
            SessionId,
            broker::activity::{Event, Filter, PAGE_LIMIT},
        };

        let scratch = Scratch::new();
        let ledger = Ledger::create(&scratch.path(), ledger_key()).unwrap();
        let custodian = PrincipalId([43; 16]);
        let checkpoint = vault_backup::Checkpoint([39; 32]);
        assert!(
            ledger
                .record_backup_verification(PrincipalId([0; 16]), checkpoint)
                .is_err()
        );
        ledger
            .record_backup_verification(custodian, checkpoint)
            .unwrap();
        assert_eq!(ledger.verify_database_audit().unwrap().sequence, 1);
        let entries = ledger.recent_file_activity(custodian).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].event, Event::BackupVerified);
        for index in 1..=PAGE_LIMIT {
            ledger
                .record_session_lifecycle(&LifecycleEvent {
                    session: SessionId([index as u8; 16]),
                    vault: VAULT,
                    principal: custodian,
                    kind: Kind::SessionStarted,
                    unix_seconds: index as u64,
                })
                .unwrap();
        }
        let recent = ledger.recent_file_activity(custodian).unwrap();
        assert_eq!(recent.len(), PAGE_LIMIT);
        assert!(
            recent
                .iter()
                .all(|entry| entry.event == Event::SessionStarted)
        );
        assert_eq!(
            ledger
                .file_activity(custodian, Filter::BackupVerification)
                .unwrap(),
            entries
        );
        assert!(
            ledger
                .file_activity(PrincipalId([44; 16]), Filter::BackupVerification)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn retention_activity_preserves_admissions_and_outcomes_across_reopen() {
        use super::database_audit::{HistoryAuditAction, HistoryOutcome};
        use vault_core::storage::envelope::CollectionIdentity;
        use vault_protocol::{SessionId, broker::activity::Event};

        let scratch = Scratch::new();
        let path = scratch.path();
        let ledger = Ledger::create(&path, ledger_key()).unwrap();
        let principal = PrincipalId([43; 16]);
        let collection = CollectionIdentity {
            vault: VAULT,
            collection: [21; 16],
            key_id: [22; 16],
        };
        let session = SessionId([23; 16]);
        for (revision, outcome) in [
            (1, HistoryOutcome::Committed),
            (2, HistoryOutcome::Failed),
            (3, HistoryOutcome::Unconfirmed),
        ] {
            let admission = ledger
                .record_history_admission(
                    session,
                    collection,
                    principal,
                    HistoryAuditAction::ChangeRetention {
                        revision,
                        minimum: std::num::NonZeroU64::new(5),
                    },
                )
                .unwrap();
            ledger.record_history_outcome(admission, outcome).unwrap();
        }
        ledger
            .record_history_admission(
                session,
                collection,
                principal,
                HistoryAuditAction::ChangeRetention {
                    revision: 4,
                    minimum: None,
                },
            )
            .unwrap();
        let admission = ledger
            .record_history_admission(
                session,
                collection,
                principal,
                HistoryAuditAction::Purge {
                    oldest: 2,
                    retain_from: 6,
                },
            )
            .unwrap();
        ledger
            .record_history_outcome(admission, HistoryOutcome::Committed)
            .unwrap();
        assert!(
            ledger
                .record_history_admission(
                    session,
                    collection,
                    principal,
                    HistoryAuditAction::Purge {
                        oldest: 6,
                        retain_from: 6
                    },
                )
                .is_err()
        );
        drop(ledger);

        let ledger = Ledger::open(&path, ledger_key()).unwrap();
        assert_eq!(ledger.verify_database_audit().unwrap().sequence, 9);
        assert_eq!(
            ledger
                .recent_file_activity(principal)
                .unwrap()
                .into_iter()
                .map(|entry| entry.event)
                .collect::<Vec<_>>(),
            vec![
                Event::HistoryPurged,
                Event::HistoryPurgeApproved,
                Event::RetentionChangeApproved,
                Event::RetentionChangeUnconfirmed,
                Event::RetentionChangeApproved,
                Event::RetentionChangeFailed,
                Event::RetentionChangeApproved,
                Event::RetentionChanged,
            ]
        );
        assert!(
            ledger
                .recent_file_activity(PrincipalId([44; 16]))
                .unwrap()
                .is_empty()
        );
        let admission = ledger
            .record_history_admission(
                session,
                collection,
                principal,
                HistoryAuditAction::RestoreCollection {
                    current: 7,
                    retained: 3,
                },
            )
            .unwrap();
        ledger
            .record_history_outcome(admission, HistoryOutcome::Committed)
            .unwrap();
        assert!(
            ledger
                .record_history_admission(
                    session,
                    collection,
                    principal,
                    HistoryAuditAction::RestoreCollection {
                        current: 7,
                        retained: 7
                    },
                )
                .is_err()
        );
        drop(ledger);
        let reopened = Ledger::open(&path, ledger_key()).unwrap();
        assert_eq!(reopened.verify_database_audit().unwrap().sequence, 11);
        let activity = reopened.recent_file_activity(principal).unwrap();
        assert_eq!(activity[0].event, Event::CollectionRestored);
        assert_eq!(activity[1].event, Event::CollectionRestoreApproved);
    }

    #[test]
    fn lifecycle_events_preserve_transition_time_in_the_audit_page() {
        use crate::lifecycle_audit::{Event, Kind};
        use vault_protocol::{
            SessionId,
            broker::activity::{Entry, Event as Activity},
        };

        let scratch = Scratch::new();
        let ledger = Ledger::create(&scratch.path(), ledger_key()).unwrap();
        let mut event = Event {
            session: SessionId([42; 16]),
            vault: VAULT,
            principal: PrincipalId([43; 16]),
            kind: Kind::SessionStarted,
            unix_seconds: 17,
        };
        ledger.record_session_lifecycle(&event).unwrap();
        event.kind = Kind::KeyRemoved;
        event.unix_seconds = 20;
        ledger.record_session_lifecycle(&event).unwrap();
        assert_eq!(ledger.verify_database_audit().unwrap().sequence, 2);
        assert_eq!(
            ledger.recent_file_activity(event.principal).unwrap(),
            [
                Entry {
                    unix_seconds: 20,
                    event: Activity::KeyRemoved
                },
                Entry {
                    unix_seconds: 17,
                    event: Activity::SessionStarted
                },
            ]
        );
    }

    #[test]
    fn shared_activity_preserves_scope_and_distinguishes_uncertain_saves() {
        use crate::lifecycle_audit::{Event, Kind};
        use vault_protocol::{
            ResourceId, SessionId, VersionId,
            broker::{Mode, activity::Event as Activity},
        };

        let scratch = Scratch::new();
        let ledger = Ledger::create(&scratch.path(), ledger_key()).unwrap();
        let resource = ResourceId([4; 16]);
        let version = VersionId([5; 16]);
        let mut event = Event {
            session: SessionId([6; 16]),
            vault: VAULT,
            principal: PrincipalId([7; 16]),
            kind: Kind::SharedSnapshot {
                resource,
                version,
                mode: Mode::Edit,
            },
            unix_seconds: 11,
        };
        ledger.record_session_lifecycle(&event).unwrap();
        event.kind = Kind::SharedSave {
            resource,
            version,
            confirmed: false,
        };
        ledger.record_session_lifecycle(&event).unwrap();
        assert_eq!(ledger.verify_database_audit().unwrap().sequence, 2);
        let payloads = ledger.test_audit_payloads().unwrap();
        assert_eq!(&payloads[0][16..32], &resource.0);
        assert_eq!(&payloads[1][48..64], &version.0);
        let activity = ledger.recent_file_activity(event.principal).unwrap();
        assert_eq!(activity[0].event, Activity::SharedSaveUnconfirmed);
        assert_eq!(activity[1].event, Activity::SharedEditDelivered);
        assert!(
            ledger
                .recent_file_activity(PrincipalId([8; 16]))
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn activity_summarizes_only_the_callers_authenticated_tail() {
        use vault_protocol::{
            SessionId,
            broker::activity::{Event, PAGE_LIMIT},
        };

        let scratch = Scratch::new();
        let ledger = Ledger::create(&scratch.path(), ledger_key()).unwrap();
        let operator = PrincipalId([31; 16]);
        let another = PrincipalId([32; 16]);
        let tx = ledger.connection.unchecked_transaction().unwrap();
        for index in 1..=66 {
            let (actor, replaced) = if index % 2 == 0 {
                (operator, None)
            } else {
                (another, Some([34; 16]))
            };
            database_audit::record_credential_change(
                &tx,
                &ledger.key,
                SessionId([index; 16]),
                actor,
                [33; 16],
                replaced,
            )
            .unwrap();
        }
        tx.commit().unwrap();
        let entries = ledger.recent_file_activity(operator).unwrap();
        assert_eq!(entries.len(), PAGE_LIMIT);
        assert!(
            entries
                .iter()
                .all(|entry| entry.event == Event::KeyEnrolled)
        );
        assert!(
            ledger
                .recent_file_activity(PrincipalId([35; 16]))
                .unwrap()
                .is_empty()
        );
        ledger
            .connection
            .execute("DELETE FROM database_audit WHERE sequence=60", [])
            .unwrap();
        assert!(matches!(
            ledger.recent_file_activity(operator),
            Err(Error::Authentication)
        ));
    }

    #[test]
    fn database_audit_migrates_and_detects_prefix_and_tail_tampering() {
        use crate::coordinator::{DatabaseAccess, DocumentTarget};
        use vault_protocol::{ProfileId, ResourceId, SessionId};
        let scratch = Scratch::new();
        let ledger = Ledger::create(&scratch.path(), ledger_key()).unwrap();
        ledger
            .connection
            .execute_batch(
                "DROP TABLE app_review_requests; DROP TABLE database_audit; DROP TABLE database_audit_head; DROP TABLE export_receipts; DROP TABLE pending_remote_enrollments; DROP TABLE host_enrollment_attempts; DROP TABLE hosted_share_denials; PRAGMA user_version=7;",
            )
            .unwrap();
        drop(ledger);
        let ledger = Ledger::open(&scratch.path(), ledger_key()).unwrap();
        assert_eq!(
            ledger.verify_database_audit().unwrap(),
            AuditCheckpoint::default()
        );
        let target = DocumentTarget {
            session: SessionId([2; 16]),
            vault: VAULT,
            resource: ResourceId([3; 16]),
        };
        let caller = ExecutionIdentity {
            principal: READER.principal,
            logon: 1,
            windows_session: 2,
            process_instance: [4; 16],
            profile: ProfileId([5; 16]),
        };
        ledger
            .record_database_admission(target, caller, DatabaseAccess::Read)
            .unwrap();
        ledger
            .record_database_admission(target, caller, DatabaseAccess::Write)
            .unwrap();
        let anchor = ledger.verify_database_audit().unwrap();
        assert_eq!(anchor.sequence, 2);
        drop(ledger);
        let ledger = Ledger::open(&scratch.path(), ledger_key()).unwrap();
        assert_eq!(ledger.verify_database_audit().unwrap(), anchor);
        ledger
            .connection
            .execute("DELETE FROM database_audit WHERE sequence=1", [])
            .unwrap();
        assert!(matches!(
            ledger.verify_database_audit(),
            Err(Error::Authentication)
        ));
        ledger
            .connection
            .execute("DELETE FROM database_audit WHERE sequence=2", [])
            .unwrap();
        assert!(matches!(
            ledger.record_database_admission(target, caller, DatabaseAccess::Read),
            Err(Error::Authentication)
        ));
    }

    #[test]
    fn export_receipts_migrate_and_preserve_unconfirmed_and_terminal_results() {
        use export_receipts::{ReceiptBinding, ReceiptOwner};
        use vault_protocol::{RequestId, ResourceId, VersionId, broker::export::State};

        let scratch = Scratch::new();
        let ledger = Ledger::create(&scratch.path(), ledger_key()).unwrap();
        ledger
            .connection
            .execute_batch("DROP TABLE app_review_requests; DROP TABLE export_receipts; DROP TABLE pending_remote_enrollments; DROP TABLE host_enrollment_attempts; DROP TABLE hosted_share_denials; PRAGMA user_version=12;")
            .unwrap();
        drop(ledger);
        let binding = ReceiptBinding {
            ticket: RequestId([1; 16]),
            vault: VAULT,
            owner: ReceiptOwner {
                principal: READER.principal,
                logon: 2,
                windows_session: 3,
                logon_started: 4,
            },
            resource: ResourceId([5; 16]),
            version: VersionId([6; 16]),
        };
        let observe = |ledger: &Ledger, owner| {
            ledger
                .observed_export_receipt(binding.vault, binding.ticket, owner)
                .unwrap()
        };
        let ledger = Ledger::open(&scratch.path(), ledger_key()).unwrap();
        assert_eq!(observe(&ledger, binding.owner), None);
        ledger.begin_export_receipt(binding).unwrap();
        assert!(ledger.begin_export_receipt(binding).is_err());
        drop(ledger);

        let ledger = Ledger::open(&scratch.path(), ledger_key()).unwrap();
        assert_eq!(observe(&ledger, binding.owner), Some(State::Unconfirmed));
        let next_logon = ReceiptOwner {
            logon_started: 8,
            ..binding.owner
        };
        assert_eq!(observe(&ledger, next_logon), None);
        let mismatch = ReceiptBinding {
            version: VersionId([7; 16]),
            ..binding
        };
        assert!(
            ledger
                .complete_export_receipt(mismatch, State::Exported)
                .is_err()
        );
        ledger
            .connection
            .execute_batch(
                "CREATE TEMP TRIGGER interrupt_export_receipt BEFORE UPDATE ON export_receipts
             BEGIN SELECT RAISE(ABORT, 'synthetic interrupted completion'); END;",
            )
            .unwrap();
        assert!(
            ledger
                .complete_export_receipt(binding, State::Exported)
                .is_err()
        );
        assert_eq!(observe(&ledger, binding.owner), Some(State::Unconfirmed));
        ledger
            .connection
            .execute_batch("DROP TRIGGER interrupt_export_receipt;")
            .unwrap();
        ledger
            .complete_export_receipt(binding, State::Exported)
            .unwrap();
        assert!(
            ledger
                .complete_export_receipt(binding, State::Failed)
                .is_err()
        );
        drop(ledger);

        let ledger = Ledger::open(&scratch.path(), ledger_key()).unwrap();
        assert_eq!(observe(&ledger, binding.owner), Some(State::Exported));
        let substituted = RequestId([9; 16]);
        ledger
            .connection
            .execute(
                "INSERT INTO export_receipts SELECT ?1, body FROM export_receipts WHERE ticket=?2",
                params![substituted.0, binding.ticket.0],
            )
            .unwrap();
        assert!(matches!(
            ledger.observed_export_receipt(binding.vault, substituted, binding.owner),
            Err(Error::Authentication)
        ));
    }

    #[test]
    fn sealed_restore_audit_records_both_versions_and_the_linked_outcome() {
        use crate::coordinator::{DeletedRestoreScope, DocumentTarget, RestoreScope};
        use vault_protocol::{ResourceId, SessionId, VersionId};
        let scratch = Scratch::new();
        let ledger = Ledger::create(&scratch.path(), ledger_key()).unwrap();
        let target = DocumentTarget {
            session: SessionId([1; 16]),
            vault: VAULT,
            resource: ResourceId([2; 16]),
        };
        let scope = RestoreScope {
            vault: VAULT,
            resource: target.resource,
            retained: VersionId([3; 16]),
            current: VersionId([4; 16]),
        };
        let principal = PrincipalId([5; 16]);
        ledger.connection.execute_batch("CREATE TEMP TRIGGER block_restore_base BEFORE INSERT ON database_audit WHEN NEW.sequence=2 BEGIN SELECT RAISE(ABORT, 'synthetic interruption'); END;").unwrap();
        assert!(
            ledger
                .record_restore_admission(target, principal, scope, None)
                .is_err()
        );
        assert!(ledger.test_audit_payloads().unwrap().is_empty());
        ledger
            .connection
            .execute_batch("DROP TRIGGER block_restore_base;")
            .unwrap();
        for outcome in [
            RestoreOutcome::Committed(VersionId([6; 16])),
            RestoreOutcome::Failed,
            RestoreOutcome::Unconfirmed,
        ] {
            let admission = ledger
                .record_restore_admission(target, principal, scope, None)
                .unwrap();
            ledger.record_restore_outcome(admission, outcome).unwrap();
        }
        drop(ledger);
        let reopened = Ledger::open(&scratch.path(), ledger_key()).unwrap();
        let payloads = reopened.test_audit_payloads().unwrap();
        assert_eq!(
            payloads.iter().map(|event| event[72]).collect::<Vec<_>>(),
            [14, 15, 16, 19, 14, 15, 17, 14, 15, 18]
        );
        assert_eq!(payloads[0][48..64], scope.retained.0);
        assert_eq!(payloads[1][48..64], scope.current.0);
        assert_eq!(payloads[2][48..56], 1i64.to_le_bytes());
        assert_eq!(payloads[3][48..64], [6; 16]);
        assert_eq!(reopened.verify_database_audit().unwrap().sequence, 10);

        let deleted = DeletedRestoreScope {
            vault: VAULT,
            resource: target.resource,
            removed: scope.current,
            retained: scope.current,
        };
        let admission = reopened
            .record_deleted_restore_admission(target, principal, deleted, None)
            .unwrap();
        reopened
            .record_restore_outcome(admission, RestoreOutcome::Committed(VersionId([7; 16])))
            .unwrap();
        let entries = reopened.test_audit_payloads().unwrap();
        let recovery = &entries[10..];
        assert_eq!(
            recovery.iter().map(|event| event[72]).collect::<Vec<_>>(),
            [24, 25, 16, 19]
        );
        assert_eq!(recovery[0][48..64], deleted.retained.0);
        assert_eq!(recovery[1][48..64], deleted.removed.0);
        assert_eq!(recovery[2][48..56], 11i64.to_le_bytes());
        assert_eq!(reopened.verify_database_audit().unwrap().sequence, 14);
    }

    #[test]
    fn sealed_delete_audit_links_outcomes_to_the_removed_version() {
        use crate::coordinator::{DeleteScope, DocumentTarget};
        use vault_protocol::{ResourceId, SessionId, VersionId};

        let scratch = Scratch::new();
        let ledger = Ledger::create(&scratch.path(), ledger_key()).unwrap();
        let target = DocumentTarget {
            session: SessionId([1; 16]),
            vault: VAULT,
            resource: ResourceId([2; 16]),
        };
        let scope = DeleteScope {
            vault: VAULT,
            resource: target.resource,
            current: VersionId([3; 16]),
        };
        let principal = PrincipalId([4; 16]);
        for outcome in [
            DeleteOutcome::Committed,
            DeleteOutcome::Failed,
            DeleteOutcome::Unconfirmed,
        ] {
            let admission = ledger
                .record_delete_admission(target, principal, scope, None)
                .unwrap();
            ledger.record_delete_outcome(admission, outcome).unwrap();
        }
        drop(ledger);
        let reopened = Ledger::open(&scratch.path(), ledger_key()).unwrap();
        let payloads = reopened.test_audit_payloads().unwrap();
        assert_eq!(
            payloads.iter().map(|event| event[72]).collect::<Vec<_>>(),
            [20, 21, 20, 22, 20, 23]
        );
        for (index, pair) in payloads.chunks_exact(2).enumerate() {
            assert_eq!(pair[0][48..64], scope.current.0);
            assert_eq!(pair[1][48..56], (2 * index as i64 + 1).to_le_bytes());
        }
        assert_eq!(reopened.verify_database_audit().unwrap().sequence, 6);
    }

    #[test]
    fn receipt_retirement_preserves_unresolved_receipts_and_audit_entries() {
        use crate::coordinator::DocumentTarget;
        use export_receipts::{ReceiptBinding, ReceiptOwner};
        use vault_protocol::{RequestId, ResourceId, SessionId, VersionId, broker::export::State};

        let scratch = Scratch::new();
        let ledger = Ledger::create(&scratch.path(), ledger_key()).unwrap();
        let binding = ReceiptBinding {
            ticket: RequestId([1; 16]),
            vault: VAULT,
            owner: ReceiptOwner {
                principal: READER.principal,
                logon: 2,
                windows_session: 3,
                logon_started: 4,
            },
            resource: ResourceId([5; 16]),
            version: VersionId([6; 16]),
        };
        ledger.begin_export_receipt(binding).unwrap();
        assert!(ledger.retire_export_receipt(VAULT, binding.ticket).is_err());
        let uncertain = ReceiptBinding {
            ticket: RequestId([2; 16]),
            ..binding
        };
        ledger.begin_export_receipt(uncertain).unwrap();
        ledger
            .complete_export_receipt(uncertain, State::Unconfirmed)
            .unwrap();
        assert!(
            ledger
                .retire_export_receipt(VAULT, uncertain.ticket)
                .is_err()
        );

        let confirmed = ReceiptBinding {
            ticket: RequestId([3; 16]),
            ..binding
        };
        ledger.begin_export_receipt(confirmed).unwrap();
        let admission = ledger
            .record_export_admission(
                DocumentTarget {
                    session: SessionId([7; 16]),
                    vault: VAULT,
                    resource: binding.resource,
                },
                binding.owner.principal,
                binding.version,
            )
            .unwrap();
        ledger
            .record_export_outcome(admission, ExportOutcome::Published)
            .unwrap();
        ledger
            .complete_export_receipt(confirmed, State::Exported)
            .unwrap();
        let before = ledger.verify_database_audit().unwrap();
        ledger
            .retire_export_receipt(VAULT, confirmed.ticket)
            .unwrap();
        ledger
            .retire_export_receipt(VAULT, confirmed.ticket)
            .unwrap();

        drop(ledger);
        let ledger = Ledger::open(&scratch.path(), ledger_key()).unwrap();
        assert_eq!(
            ledger
                .observed_export_receipt(VAULT, confirmed.ticket, confirmed.owner)
                .unwrap(),
            None
        );
        for retained in [binding, uncertain] {
            assert_eq!(
                ledger
                    .observed_export_receipt(VAULT, retained.ticket, retained.owner)
                    .unwrap(),
                Some(State::Unconfirmed)
            );
        }
        assert_eq!(ledger.verify_database_audit().unwrap(), before);
    }

    #[test]
    fn export_admission_and_outcomes_survive_reopen_and_archive() {
        use crate::coordinator::DocumentTarget;
        use vault_protocol::{ResourceId, SessionId, VersionId};

        let scratch = Scratch::new();
        let ledger = Ledger::create(&scratch.path(), ledger_key()).unwrap();
        let target = DocumentTarget {
            session: SessionId([2; 16]),
            vault: VAULT,
            resource: ResourceId([3; 16]),
        };
        let version = VersionId([4; 16]);
        let principal = READER.principal;
        ledger
            .connection
            .execute_batch(
                "CREATE TEMP TRIGGER reject_export_audit BEFORE INSERT ON database_audit
             BEGIN SELECT RAISE(ABORT, 'synthetic audit failure'); END;",
            )
            .unwrap();
        assert!(
            ledger
                .record_export_admission(target, principal, version)
                .is_err()
        );
        assert_eq!(ledger.verify_database_audit().unwrap().sequence, 0);
        ledger
            .connection
            .execute_batch("DROP TRIGGER reject_export_audit;")
            .unwrap();

        for outcome in [
            ExportOutcome::Published,
            ExportOutcome::Failed,
            ExportOutcome::Unconfirmed,
        ] {
            let admission = ledger
                .record_export_admission(target, principal, version)
                .unwrap();
            ledger.record_export_outcome(admission, outcome).unwrap();
        }
        drop(ledger);
        let ledger = Ledger::open(&scratch.path(), ledger_key()).unwrap();
        let events = ledger.test_audit_payloads().unwrap();
        assert_eq!(events.len(), 6);
        for (index, pair) in events.chunks_exact(2).enumerate() {
            let [admission, outcome] = pair else {
                unreachable!()
            };
            assert_eq!(admission[72], 10);
            assert_eq!(&admission[..16], &target.session.0);
            assert_eq!(&admission[16..32], &target.resource.0);
            assert_eq!(&admission[32..48], &principal.0);
            assert_eq!(&admission[48..64], &version.0);
            assert_eq!(&outcome[..48], &admission[..48]);
            assert_eq!(outcome[72], 11 + index as u8);
            assert_eq!(&outcome[48..56], &(2 * index as i64 + 1).to_le_bytes());
        }
        let archive = scratch.0.join("export-audit.segment");
        let receipt = ledger.export_database_audit(&archive).unwrap();
        assert_eq!(receipt.through.sequence, 6);
        ledger
            .acknowledge_database_audit_archive(&archive, receipt)
            .unwrap();
    }

    #[test]
    fn independent_receiver_resumes_the_exact_sealed_batch() {
        use crate::{
            lifecycle_audit::{Event, Kind},
            managed_audit::{Error as ReceiverError, Receiver},
        };
        use vault_protocol::{SessionId, VaultId};

        let scratch = Scratch::new();
        let ledger = Ledger::create(&scratch.path(), ledger_key()).unwrap();
        let mut event = Event {
            session: SessionId([14; 16]),
            vault: VAULT,
            principal: READER.principal,
            kind: Kind::SessionStarted,
            unix_seconds: 11,
        };
        ledger.record_session_lifecycle(&event).unwrap();
        let binding = [15; 32];
        let first = ledger.prepare_managed_audit(binding).unwrap().unwrap();
        let path = scratch.0.join("independent-audit");
        let mut receiver = Receiver::create(&path).unwrap();
        assert!(matches!(
            receiver.append(VAULT, &first.body, first.receipt.sha256),
            Err(ReceiverError::UnknownVault)
        ));
        receiver.register_vault(VAULT).unwrap();
        assert!(
            receiver
                .append(VaultId([17; 16]), &first.body, first.receipt.sha256)
                .is_err()
        );
        assert_eq!(
            receiver
                .append(VAULT, &first.body, first.receipt.sha256)
                .unwrap(),
            first.receipt
        );
        drop(receiver);
        let mut receiver = Receiver::open(&path).unwrap();
        assert_eq!(
            receiver
                .append(VAULT, &first.body, first.receipt.sha256)
                .unwrap(),
            first.receipt
        );
        assert_eq!(receiver.segment(VAULT, 0).unwrap(), Some(first.body));
        ledger
            .acknowledge_managed_audit(binding, first.receipt)
            .unwrap();
        event.unix_seconds += 1;
        ledger.record_session_lifecycle(&event).unwrap();
        let second = ledger.prepare_managed_audit(binding).unwrap().unwrap();
        assert_eq!(second.receipt.previous, first.receipt.through);
        assert!(receiver.append(VAULT, &second.body, [0; 32]).is_err());
        assert_eq!(
            receiver
                .append(VAULT, &second.body, second.receipt.sha256)
                .unwrap(),
            second.receipt
        );
    }

    #[test]
    fn database_audit_rotation_requires_exact_archived_prefix_and_preserves_later_entries() {
        use crate::coordinator::{DatabaseAccess, DocumentTarget};
        use vault_protocol::{ProfileId, ResourceId, SessionId};
        let scratch = Scratch::new();
        let ledger = Ledger::create(&scratch.path(), ledger_key()).unwrap();
        let target = DocumentTarget {
            session: SessionId([2; 16]),
            vault: VAULT,
            resource: ResourceId([3; 16]),
        };
        let caller = ExecutionIdentity {
            principal: READER.principal,
            logon: 1,
            windows_session: 2,
            process_instance: [4; 16],
            profile: ProfileId([5; 16]),
        };
        let append = |ledger: &Ledger| {
            ledger
                .record_database_admission(target, caller, DatabaseAccess::Write)
                .unwrap()
        };
        append(&ledger);
        append(&ledger);
        let archive = scratch.0.join("audit.segment");
        let receipt = ledger.export_database_audit(&archive).unwrap();
        assert_eq!(receipt.previous, AuditCheckpoint::default());
        assert_eq!(receipt.through.sequence, 2);
        assert!(ledger.export_database_audit(&archive).is_err());
        append(&ledger);
        let head = ledger.verify_database_audit().unwrap();
        assert_eq!(head.sequence, 3);
        let corrupt = scratch.0.join("damaged.segment");
        let mut bytes = fs::read(&archive).unwrap();
        bytes.push(0);
        fs::write(&corrupt, bytes).unwrap();
        assert!(
            ledger
                .acknowledge_database_audit_archive(&corrupt, receipt)
                .is_err()
        );
        ledger
            .connection
            .execute_batch(
                "CREATE TEMP TRIGGER fail_audit_rotation BEFORE UPDATE ON database_audit_head
             BEGIN SELECT RAISE(ABORT, 'synthetic rotation failure'); END;",
            )
            .unwrap();
        assert!(
            ledger
                .acknowledge_database_audit_archive(&archive, receipt)
                .is_err()
        );
        assert_eq!(ledger.verify_database_audit().unwrap(), head);
        ledger
            .connection
            .execute_batch("DROP TRIGGER fail_audit_rotation")
            .unwrap();
        ledger
            .acknowledge_database_audit_archive(&archive, receipt)
            .unwrap();
        drop(ledger);
        let ledger = Ledger::open(&scratch.path(), ledger_key()).unwrap();
        ledger
            .acknowledge_database_audit_archive(&archive, receipt)
            .unwrap();
        assert_eq!(ledger.verify_database_audit().unwrap(), head);
        let remaining: i64 = ledger
            .connection
            .query_row("SELECT count(*) FROM database_audit", [], |row| row.get(0))
            .unwrap();
        assert_eq!(remaining, 1);
        let next = scratch.0.join("audit.next");
        let next_receipt = ledger.export_database_audit(&next).unwrap();
        assert_eq!(next_receipt.previous, receipt.through);
        assert_eq!(next_receipt.through, head);
        ledger
            .acknowledge_database_audit_archive(&next, next_receipt)
            .unwrap();
        append(&ledger);
        assert_eq!(ledger.verify_database_audit().unwrap().sequence, 4);
        assert!(
            ledger
                .acknowledge_database_audit_archive(&archive, receipt)
                .is_err()
        );
    }

    #[test]
    fn postgres_setup_atomically_publishes_an_engine_scoped_recoverable_key() {
        server_setup_atomically_publishes_scoped_key(
            crate::databases::server_setup::Engine::Postgres,
        );
    }

    #[test]
    fn sqlserver_setup_atomically_publishes_an_engine_scoped_recoverable_key() {
        server_setup_atomically_publishes_scoped_key(
            crate::databases::server_setup::Engine::SqlServer,
        );
    }

    fn server_setup_atomically_publishes_scoped_key(
        engine: crate::databases::server_setup::Engine,
    ) {
        use crate::{
            auth::presence::Observation,
            coordinator::{ApprovalIntent, DocumentTarget},
            databases::approval::{Route, Scope, verify_key},
            databases::server_setup::{ConfiguredSetup, Engine, initialize},
            documents::provision::{Error as SetupError, SetupAuthorization},
            sessions::{PresenceProfile, RevokeReason},
        };
        use vault_core::{
            policy::Grant,
            storage::{database_record, envelope::recovery::PackageKey},
        };
        use vault_protocol::{
            Operation, ProfileId, ResourceId,
            database::{Access, RecordId},
        };

        let scratch = Scratch::new();
        let mut ledger = Ledger::create(&scratch.path(), ledger_key()).unwrap();
        let (signing, enrollment) = enrollment(10);
        ledger.insert(enrollment).unwrap();
        let collection = CollectionIdentity {
            vault: VAULT,
            collection: [41; 16],
            key_id: [42; 16],
        };
        let recovery = RecipientIdentity {
            kind: RecipientKind::Recovery,
            record_id: [43; 16],
            key_id: [44; 16],
            ..READER
        };
        let mut binding = ConfiguredSetup {
            engine,
            operator: READER.principal,
            credential: READER.record_id,
            collection,
            recovery,
            resource: ResourceId([45; 16]),
            destination: [46; 32],
        };
        let package_key = PackageKey::generate().unwrap();
        let package = package_key
            .unlock(recovery, &package_key.create(recovery).unwrap())
            .unwrap();
        let scope = binding.scope();
        let authority = Coordinator::new(
            [2; 8],
            2,
            vec![Grant {
                principal: READER.principal,
                vault: VAULT,
                resources: vec![binding.resource],
                operations: vec![Operation::DatabaseRead],
            }],
        )
        .with_database_setup_grants([(binding.operator, scope)]);
        let execution = ExecutionIdentity {
            principal: READER.principal,
            logon: 1,
            windows_session: 2,
            process_instance: [3; 16],
            profile: ProfileId([4; 16]),
        };
        let prepare = |ledger: &mut Ledger, counter| {
            let (attempt, _) = authority
                .begin_database_setup(u64::MAX, execution, scope)
                .unwrap();
            let current = ledger.current(READER.record_id).unwrap();
            let proof = ledger
                .accept(
                    attempt.challenge(),
                    make_proof(&signing, &current, attempt.challenge(), counter),
                )
                .unwrap();
            (
                SetupAuthorization {
                    authority: &authority,
                    attempt,
                    execution,
                },
                proof,
            )
        };
        assert!(authority.begin_setup(u64::MAX, execution, scope).is_err());
        let (authorization, proof) = prepare(&mut ledger, 1);
        binding.destination = [47; 32];
        assert!(matches!(
            initialize(&mut ledger, proof, &package, &binding, authorization),
            Err(SetupError::InvalidBinding)
        ));
        binding.destination = [46; 32];
        let (authorization, proof) = prepare(&mut ledger, 2);
        authority.cancel_setup(authorization.attempt).unwrap();
        assert!(matches!(
            initialize(&mut ledger, proof, &package, &binding, authorization),
            Err(SetupError::Authority(_))
        ));
        ledger
            .connection
            .execute_batch(
                "CREATE TEMP TRIGGER interrupt_postgres_setup BEFORE UPDATE ON collection_setup
             BEGIN SELECT RAISE(ABORT, 'synthetic commit interruption'); END;",
            )
            .unwrap();
        let (authorization, proof) = prepare(&mut ledger, 3);
        assert!(matches!(
            initialize(&mut ledger, proof, &package, &binding, authorization),
            Err(SetupError::Ledger(Error::Sqlite(_)))
        ));
        assert!(
            authority
                .require_setup(authorization.attempt, execution)
                .is_err()
        );
        assert!(ledger.collection_recovery(collection).unwrap().is_none());
        assert_eq!(
            ledger.first_import_status(scope, binding.operator).unwrap(),
            CollectionImportStatus::NoSetupRecord
        );
        ledger.require_unused_resource(binding.resource).unwrap();
        ledger
            .connection
            .execute_batch("DROP TRIGGER interrupt_postgres_setup")
            .unwrap();
        let (authorization, proof) = prepare(&mut ledger, 4);
        let receipt = initialize(&mut ledger, proof, &package, &binding, authorization).unwrap();
        drop(ledger);
        let mut ledger = Ledger::open(&scratch.path(), ledger_key()).unwrap();
        assert_eq!(
            ledger.first_import_status(scope, binding.operator).unwrap(),
            CollectionImportStatus::Committed(receipt)
        );
        let (authorization, proof) = prepare(&mut ledger, 5);
        assert_eq!(
            initialize(&mut ledger, proof, &package, &binding, authorization).unwrap(),
            receipt
        );
        let (authorization, proof) = prepare(&mut ledger, 6);
        let other_key = PackageKey::generate().unwrap();
        let other = other_key
            .unlock(recovery, &other_key.create(recovery).unwrap())
            .unwrap();
        assert!(matches!(
            initialize(&mut ledger, proof, &other, &binding, authorization),
            Err(SetupError::Ledger(Error::RecoveryBindingConflict))
        ));
        assert!(
            ledger
                .database_resource(
                    binding.resource,
                    READER.record_id,
                    READER.principal,
                    collection
                )
                .is_err()
        );
        assert!(ledger.resource(binding.resource, READER.record_id).is_err());
        let other_engine = match engine {
            Engine::Postgres => ledger.sqlserver_resource(
                binding.resource,
                READER.record_id,
                READER.principal,
                collection,
                binding.destination,
            ),
            Engine::SqlServer => ledger.postgres_resource(
                binding.resource,
                READER.record_id,
                READER.principal,
                collection,
                binding.destination,
            ),
        };
        assert!(other_engine.is_err());
        let begin_read = || {
            authority
                .begin_database_authentication(
                    u64::MAX,
                    ApprovalIntent {
                        execution,
                        vault: VAULT,
                        resources: vec![binding.resource],
                        operations: vec![Operation::DatabaseRead],
                        credential: READER.record_id,
                        presence_profile: PresenceProfile::ConnectionMonitored,
                        expires_at: u64::MAX,
                    },
                )
                .unwrap()
        };
        let verify = |ledger: &mut Ledger,
                      attempt: crate::coordinator::AuthenticationAttempt,
                      access,
                      destination,
                      valid_until| {
            let current = ledger.current(READER.record_id).unwrap();
            let proof = make_proof(&signing, &current, attempt.challenge, 7);
            let target = DocumentTarget {
                session: attempt.session,
                vault: VAULT,
                resource: binding.resource,
            };
            verify_key(
                &authority,
                execution,
                Scope {
                    target,
                    collection,
                    access,
                    route: match engine {
                        Engine::Postgres => Route::Postgres(destination),
                        Engine::SqlServer => Route::SqlServer(destination),
                    },
                },
                ledger,
                proof,
                Observation {
                    session: target.session,
                    recipient: READER,
                    profile: PresenceProfile::ConnectionMonitored,
                    valid_until,
                },
                |_, _| Ok(()),
            )
        };
        let rejected = begin_read();
        assert!(
            verify(
                &mut ledger,
                rejected,
                Access::Write,
                binding.destination,
                u64::MAX
            )
            .is_err()
        );
        assert!(verify(&mut ledger, rejected, Access::Read, binding.destination, 0).is_err());
        assert!(verify(&mut ledger, rejected, Access::Read, [47; 32], u64::MAX).is_err());
        assert_eq!(ledger.current(READER.record_id).unwrap().counter, 6);
        let approval = begin_read();
        let (key, evidence) = verify(
            &mut ledger,
            approval,
            Access::Read,
            binding.destination,
            u64::MAX,
        )
        .unwrap();
        authority.activate(approval.session, evidence).unwrap();
        let target = DocumentTarget {
            session: approval.session,
            vault: VAULT,
            resource: binding.resource,
        };
        assert_eq!(
            authority.database_access(execution, target),
            Some(Access::Read)
        );
        authority
            .revoke(approval.session, RevokeReason::KeyRemoved)
            .unwrap();
        assert_eq!(authority.database_access(execution, target), None);
        let record = ledger.collection_recovery(collection).unwrap().unwrap();
        let recovered = package
            .recipient_key()
            .unwrap_collection(collection, &record.envelope)
            .unwrap();
        let row = database_record::Context {
            resource: binding.resource,
            record: RecordId([48; 16]),
            revision: 1,
        };
        let ciphertext = database_record::seal(&key, row, b"synthetic published value").unwrap();
        assert_eq!(
            database_record::open(&recovered, row, &ciphertext)
                .unwrap()
                .as_slice(),
            b"synthetic published value"
        );
        use crate::{
            auth::{
                ledger::recovery::{
                    RecoverySource, RecoveryStatus, RecoveryStore, RecoveryTarget, Replacement,
                },
                registration::{PendingEnrollment, Request},
            },
            databases::postgres::backup::Binding as ServerBinding,
        };
        use std::collections::BTreeSet;
        use vault_core::storage::sqlite::Store;

        let server = ServerBinding {
            collection,
            resource: binding.resource,
            destination: binding.destination,
        };
        assert_eq!(
            ledger
                .recovery_targets(READER.record_id, READER.principal, recovery)
                .unwrap(),
            [match engine {
                Engine::Postgres => RecoveryTarget::Postgres(server),
                Engine::SqlServer => RecoveryTarget::SqlServer(server),
            }]
        );
        let replacement_authority = Coordinator::with_management_grants(
            [6; 8],
            3,
            vec![Grant {
                principal: READER.principal,
                vault: VAULT,
                resources: vec![binding.resource],
                operations: vec![Operation::DatabaseRead],
            }],
            BTreeSet::new(),
            BTreeSet::from([(execution.principal, VAULT, READER.record_id)]),
        );
        let begin = || {
            replacement_authority
                .begin_recovery(u64::MAX, execution, VAULT, READER.record_id)
                .unwrap()
                .0
        };
        let request = |attempt: crate::coordinator::RecoveryAttempt, collections| Replacement {
            lost: READER.record_id,
            operator: execution.principal,
            expected_recovery: recovery,
            collections,
            challenge: attempt.challenge(),
        };
        // A valid local head with the correct key cannot substitute for a server route.
        let mut local = Store::create(&scratch.0.join("local-alias.db"), collection).unwrap();
        let root = vault_core::storage::manifest::ManifestId {
            directory: [49; 16],
            revision: [50; 16],
        };
        local.stage_directory(&key, root, &[]).unwrap();
        local
            .publish(local.prepare(&key, None, root).unwrap())
            .unwrap();
        let server_source = |binding| match engine {
            Engine::Postgres => RecoverySource::Postgres(binding),
            Engine::SqlServer => RecoverySource::SqlServer(binding),
        };
        let wrong_sources = [
            RecoverySource::Local(RecoveryStore {
                collection,
                store: &local,
            }),
            server_source(ServerBinding {
                destination: [51; 32],
                ..server
            }),
            match engine {
                Engine::Postgres => RecoverySource::SqlServer(server),
                Engine::SqlServer => RecoverySource::Postgres(server),
            },
        ];
        for wrong in &wrong_sources {
            let attempt = begin();
            assert!(matches!(
                ledger.lock_for_recovery(
                    &replacement_authority,
                    attempt,
                    execution,
                    &request(attempt, std::slice::from_ref(wrong)),
                    &package
                ),
                Err(Error::RecoveryBindingConflict),
            ));
            assert!(ledger.current(READER.record_id).is_ok());
        }
        let sources = [server_source(server)];
        let denied = begin();
        assert!(matches!(
            ledger.lock_for_recovery(
                &replacement_authority,
                denied,
                execution,
                &request(denied, &sources),
                &other
            ),
            Err(Error::Authentication),
        ));
        let cancelled = begin();
        ledger
            .lock_for_recovery(
                &replacement_authority,
                cancelled,
                execution,
                &request(cancelled, &sources),
                &package,
            )
            .unwrap();
        replacement_authority.cancel_recovery(cancelled).unwrap();
        assert_eq!(
            ledger
                .recovery_status(READER.record_id, READER.principal, recovery)
                .unwrap(),
            RecoveryStatus::Locked
        );
        let retry = begin();
        ledger
            .lock_for_recovery(
                &replacement_authority,
                retry,
                execution,
                &request(retry, &sources),
                &package,
            )
            .unwrap();
        let signing = SigningKey::from_slice(&[12; 32]).unwrap();
        let creation = Request::new(RP, READER.principal, "Owner", retry.challenge()).unwrap();
        let pending = PendingEnrollment::from_attestation(
            VAULT,
            &creation,
            b"synthetic server database replacement",
            signing
                .verifying_key()
                .to_sec1_point(false)
                .as_bytes()
                .try_into()
                .unwrap(),
            0,
        )
        .unwrap();
        let capture = capture_assertion(&signing, pending.request(), 1);
        let confirmation = pending.confirm(capture).unwrap();
        let replacement = confirmation.recipient();
        ledger
            .replace_authorized(
                &replacement_authority,
                retry,
                execution,
                request(retry, &sources),
                &package,
                confirmation,
            )
            .unwrap();
        assert!(matches!(
            ledger.current(READER.record_id),
            Err(Error::Revoked)
        ));
        assert_eq!(
            ledger
                .recovery_status(READER.record_id, READER.principal, recovery)
                .unwrap(),
            RecoveryStatus::Replaced(replacement.record_id)
        );
        assert!(
            replacement_authority
                .database_access(
                    execution,
                    DocumentTarget {
                        session: retry.session(),
                        ..target
                    }
                )
                .is_none()
        );
        let attempt = replacement_authority
            .begin_database_authentication(
                u64::MAX,
                ApprovalIntent {
                    execution,
                    vault: VAULT,
                    resources: vec![binding.resource],
                    operations: vec![Operation::DatabaseRead],
                    credential: replacement.record_id,
                    presence_profile: PresenceProfile::ConnectionMonitored,
                    expires_at: u64::MAX,
                },
            )
            .unwrap();
        let enrollment = ledger.current(replacement.record_id).unwrap();
        let proof = make_proof(&signing, &enrollment, attempt.challenge, 2);
        let target = DocumentTarget {
            session: attempt.session,
            ..target
        };
        let (replacement_key, evidence) = verify_key(
            &replacement_authority,
            execution,
            Scope {
                target,
                collection,
                access: Access::Read,
                route: match engine {
                    Engine::Postgres => Route::Postgres(binding.destination),
                    Engine::SqlServer => Route::SqlServer(binding.destination),
                },
            },
            &mut ledger,
            proof,
            Observation {
                session: target.session,
                recipient: replacement,
                profile: PresenceProfile::ConnectionMonitored,
                valid_until: u64::MAX,
            },
            |_, _| Ok(()),
        )
        .unwrap();
        replacement_authority
            .activate(attempt.session, evidence)
            .unwrap();
        assert_eq!(
            replacement_authority.database_access(execution, target),
            Some(Access::Read)
        );
        assert_eq!(
            database_record::open(&replacement_key, row, &ciphertext)
                .unwrap()
                .as_slice(),
            b"synthetic published value"
        );
    }

    #[test]
    fn database_provisioning_resumes_after_catalog_publication_fails() {
        use crate::{
            auth::presence::Observation,
            coordinator::{ApprovalIntent, DocumentTarget},
            databases::sqlite::{
                self, RecordId,
                approval::{Binding, Prepared},
            },
            documents::provision::{Error as SetupError, SetupAuthorization},
            sessions::{PresenceProfile, RevokeReason},
        };
        use vault_core::{
            policy::Grant,
            storage::{
                envelope::{RecoverySecret, recovery::PackageKey},
                sqlite::Store,
            },
        };
        use vault_protocol::{Operation, ProfileId, ResourceId, database::Access};

        let scratch = Scratch::new();
        let mut ledger = Ledger::create(&scratch.path(), ledger_key()).unwrap();
        let (signing, enrollment) = enrollment(10);
        ledger.insert(enrollment).unwrap();
        let collection = CollectionIdentity {
            vault: VAULT,
            collection: [41; 16],
            key_id: [42; 16],
        };
        let recovery = RecipientIdentity {
            kind: RecipientKind::Recovery,
            record_id: [43; 16],
            key_id: [44; 16],
            ..READER
        };
        let database = sqlite::provision::ConfiguredSetup {
            operator: READER.principal,
            credential: READER.record_id,
            collection,
            recovery,
            resource: ResourceId([45; 16]),
        };
        let key = PackageKey::generate().unwrap();
        let package = key
            .unlock(recovery, &key.create(recovery).unwrap())
            .unwrap();
        let path = scratch.0.join("sqlite.db");
        let mut store = Store::create(&path, collection).unwrap();
        let scope = database.scope();
        let authority = Coordinator::new(
            [2; 8],
            1,
            vec![Grant {
                principal: READER.principal,
                vault: VAULT,
                resources: vec![database.resource],
                operations: vec![Operation::DatabaseRead],
            }],
        )
        .with_database_setup_grants([(database.operator, scope)]);
        let execution = ExecutionIdentity {
            principal: READER.principal,
            logon: 1,
            windows_session: 2,
            process_instance: [3; 16],
            profile: ProfileId([4; 16]),
        };
        assert!(authority.begin_setup(u64::MAX, execution, scope).is_err());
        assert!(
            authority
                .begin_database_setup(
                    u64::MAX,
                    execution,
                    crate::coordinator::SetupScope {
                        inventory: [9; 32],
                        ..scope
                    },
                )
                .is_err()
        );
        assert!(
            authority
                .begin_database_setup(
                    u64::MAX,
                    ExecutionIdentity {
                        principal: PrincipalId([10; 16]),
                        ..execution
                    },
                    scope,
                )
                .is_err()
        );

        let prepare = |ledger: &mut Ledger, counter| {
            let (attempt, _) = authority
                .begin_database_setup(u64::MAX, execution, scope)
                .unwrap();
            let current = ledger.current(READER.record_id).unwrap();
            let proof = ledger
                .accept(
                    attempt.challenge(),
                    make_proof(&signing, &current, attempt.challenge(), counter),
                )
                .unwrap();
            (
                SetupAuthorization {
                    authority: &authority,
                    attempt,
                    execution,
                },
                proof,
            )
        };
        ledger
            .connection
            .execute_batch(
                "CREATE TEMP TRIGGER fail_db_catalog BEFORE INSERT ON approval_resources
             BEGIN SELECT RAISE(ABORT, 'synthetic catalog interruption'); END;",
            )
            .unwrap();
        let (authorization, proof) = prepare(&mut ledger, 1);
        assert!(matches!(
            sqlite::provision::initialize(
                &mut ledger,
                &mut store,
                proof,
                &package,
                &database,
                authorization
            ),
            Err(SetupError::Ledger(Error::Sqlite(_)))
        ));
        assert!(
            authority
                .require_setup(authorization.attempt, execution)
                .is_err()
        );
        assert_eq!(
            ledger
                .first_import_status(scope, database.operator)
                .unwrap(),
            CollectionImportStatus::RetryRequired,
        );
        assert!(matches!(
            ledger.database_resource(
                database.resource,
                READER.record_id,
                READER.principal,
                collection
            ),
            Err(Error::MissingResource)
        ));
        let recovery_key = package.recipient_key();
        let recovery_envelope = ledger.collection_recovery(collection).unwrap().unwrap();
        let collection_key = recovery_key
            .unwrap_collection(collection, &recovery_envelope.envelope)
            .unwrap();
        let staged = store.head(&collection_key).unwrap().unwrap();
        assert_eq!(staged.sequence, 1);

        let custodian = RecoverySecret::generate()
            .unwrap()
            .recipient_key(RecipientIdentity {
                record_id: [47; 16],
                key_id: [48; 16],
                ..recovery
            })
            .unwrap();
        assert!(matches!(
            ledger.backup_vault(
                &scratch.0.join("unfinished"),
                &custodian,
                &[vault_backup::CollectionSource {
                    store: &store,
                    recovery: recovery_key,
                }]
            ),
            Err(vault_backup::Error::IncompleteSetup)
        ));

        drop((ledger, store));
        let mut ledger = Ledger::open(&scratch.path(), ledger_key()).unwrap();
        let mut store = Store::open(&path, collection).unwrap();
        let substitute = PackageKey::generate().unwrap();
        let substitute = substitute
            .unlock(recovery, &substitute.create(recovery).unwrap())
            .unwrap();
        let (authorization, proof) = prepare(&mut ledger, 2);
        assert!(matches!(
            sqlite::provision::initialize(
                &mut ledger,
                &mut store,
                proof,
                &substitute,
                &database,
                authorization
            ),
            Err(SetupError::Envelope(_))
        ));
        let (authorization, proof) = prepare(&mut ledger, 3);
        let receipt = sqlite::provision::initialize(
            &mut ledger,
            &mut store,
            proof,
            &package,
            &database,
            authorization,
        )
        .unwrap();
        assert_eq!(receipt.head, staged);
        assert_eq!(
            ledger
                .first_import_status(scope, database.operator)
                .unwrap(),
            CollectionImportStatus::Committed(receipt.version),
        );
        assert!(matches!(
            ledger.resource(database.resource, READER.record_id),
            Err(Error::ApprovalMismatch)
        ));
        let intent = ApprovalIntent {
            execution,
            vault: VAULT,
            resources: vec![database.resource],
            operations: vec![Operation::DatabaseRead],
            credential: READER.record_id,
            presence_profile: PresenceProfile::ConnectionMonitored,
            expires_at: u64::MAX,
        };
        let read = authority
            .begin_database_authentication(u64::MAX, intent)
            .unwrap();
        let target = DocumentTarget {
            session: read.session,
            vault: VAULT,
            resource: database.resource,
        };
        let binding = |access| Binding {
            target,
            access,
            collection,
            store: Store::open(&path, collection).unwrap(),
        };
        let presence = || Observation {
            session: read.session,
            recipient: READER,
            profile: PresenceProfile::ConnectionMonitored,
            valid_until: u64::MAX,
        };
        let current = ledger.current(READER.record_id).unwrap();
        let assertion = || make_proof(&signing, &current, read.challenge, 4);
        assert!(
            Prepared::verify(
                &authority,
                execution,
                binding(Access::Write),
                &mut ledger,
                assertion(),
                presence(),
            )
            .is_err()
        );
        assert!(
            Prepared::verify(
                &authority,
                execution,
                binding(Access::Read),
                &mut ledger,
                assertion(),
                Observation {
                    valid_until: 0,
                    ..presence()
                },
            )
            .is_err()
        );
        assert_eq!(ledger.current(READER.record_id).unwrap().counter, 3);
        let prepared = Prepared::verify(
            &authority,
            execution,
            binding(Access::Read),
            &mut ledger,
            assertion(),
            presence(),
        )
        .unwrap();
        let mut database_worker = prepared.activate(&authority).unwrap();
        database_worker
            .gateway(&authority, execution)
            .unwrap()
            .read(RecordId([46; 16]), |record| assert!(record.is_none()))
            .unwrap();
        authority
            .revoke(read.session, RevokeReason::KeyRemoved)
            .unwrap();
        assert!(
            database_worker
                .gateway(&authority, execution)
                .unwrap()
                .read(RecordId([46; 16]), |_| panic!(
                    "revoked reads must not deliver"
                ))
                .is_err()
        );

        ledger
            .backup_vault(
                &scratch.0.join("backup"),
                &custodian,
                &[vault_backup::CollectionSource {
                    store: &store,
                    recovery: recovery_key,
                }],
            )
            .unwrap();
    }

    #[test]
    fn database_catalog_route_is_disjoint_from_document_access() {
        use vault_core::storage::manifest::Name;
        use vault_protocol::{ResourceId, broker::Mode};

        let scratch = Scratch::new();
        let mut ledger = Ledger::create(&scratch.path(), ledger_key()).unwrap();
        let (_, enrolled) = enrollment(10);
        ledger.insert(enrolled).unwrap();
        let scope = CollectionIdentity {
            vault: VAULT,
            collection: [7; 16],
            key_id: [8; 16],
        };
        let key = CollectionKey::generate(scope).unwrap();
        let recipient = RecipientKey::from_verified_prf(READER, Zeroizing::new([7; 32])).unwrap();
        let make_entry = || catalog::Resource {
            name: Name::new("database.rows").unwrap(),
            directories: vec![],
            collection: scope,
            envelope: recipient.wrap_collection(&key).unwrap(),
        };
        let database = ResourceId([9; 16]);
        let document = ResourceId([10; 16]);
        catalog::insert_initial(
            &ledger.connection,
            &ledger.key,
            database,
            READER.record_id,
            make_entry(),
            catalog::RouteAuthority::Database,
        )
        .unwrap();
        ledger
            .set_resource(document, READER.record_id, make_entry())
            .unwrap();
        assert!(matches!(
            ledger.set_resource(database, READER.record_id, make_entry()),
            Err(Error::ApprovalMismatch)
        ));

        drop(ledger);
        let mut ledger = Ledger::open(&scratch.path(), ledger_key()).unwrap();
        let entry = ledger
            .database_resource(database, READER.record_id, READER.principal, scope)
            .unwrap();
        assert_eq!(
            recipient
                .unwrap_collection(scope, &entry.envelope)
                .unwrap()
                .identity(),
            scope
        );
        for mode in [Mode::View, Mode::Edit] {
            assert!(matches!(
                ledger.resource_for_mode(database, READER.record_id, mode),
                Err(Error::ApprovalMismatch)
            ));
        }
        assert!(matches!(
            ledger.database_resource(document, READER.record_id, READER.principal, scope),
            Err(Error::ApprovalMismatch)
        ));
        assert!(matches!(
            ledger.database_resource(database, READER.record_id, PrincipalId([11; 16]), scope),
            Err(Error::ApprovalMismatch)
        ));
        assert!(matches!(
            ledger.database_resource(
                database,
                READER.record_id,
                READER.principal,
                CollectionIdentity {
                    key_id: [12; 16],
                    ..scope
                }
            ),
            Err(Error::ApprovalMismatch)
        ));

        let authority = Coordinator::new([1; 8], 1, Vec::new());
        ledger.revoke(&authority, READER.record_id).unwrap();
        assert!(matches!(
            ledger.database_resource(database, READER.record_id, READER.principal, scope),
            Err(Error::Revoked)
        ));
    }

    #[test]
    fn local_share_requires_two_live_approvals_and_caps_the_recipient_route() {
        use crate::{
            coordinator::{
                ApprovalIntent, AuthenticationEvidence, DocumentTarget, ShareScope,
                SharedDocumentApproval,
            },
            sessions::{PresenceProfile, RevokeReason},
        };
        use vault_core::{policy::Grant, storage::manifest::Name};
        use vault_protocol::{Operation, ProfileId, ResourceId, broker::Mode};

        let scratch = Scratch::new();
        let mut ledger = Ledger::create(&scratch.path(), ledger_key()).unwrap();
        let (owner_signer, owner_record) = enrollment(10);
        let (recipient_signer, mut recipient_record) = enrollment(11);
        recipient_record.recipient.principal = PrincipalId([0x15; 16]);
        recipient_record.recipient.record_id = [0x16; 16];
        recipient_record.recipient.key_id = [0x17; 16];
        recipient_record.credential_id = b"synthetic-sharing-recipient".to_vec();
        let receiving = recipient_record.recipient;
        ledger.insert(owner_record).unwrap();
        ledger.insert(recipient_record).unwrap();

        let collection = CollectionIdentity {
            vault: VAULT,
            collection: [0x21; 16],
            key_id: [0x22; 16],
        };
        let key = CollectionKey::generate(collection).unwrap();
        let owner_key = RecipientKey::from_verified_prf(READER, Zeroizing::new([7; 32])).unwrap();
        let envelope = owner_key.wrap_collection(&key).unwrap();
        let resource = ResourceId([0x23; 16]);
        let private = ResourceId([0x24; 16]);
        for id in [resource, private] {
            ledger
                .set_resource(
                    id,
                    READER.record_id,
                    catalog::Resource {
                        name: Name::new("report.txt").unwrap(),
                        directories: vec![[0x25; 16]],
                        collection,
                        envelope,
                    },
                )
                .unwrap();
        }

        let owner = ExecutionIdentity {
            principal: READER.principal,
            logon: 1,
            windows_session: 2,
            process_instance: [3; 16],
            profile: ProfileId([4; 16]),
        };
        let recipient = ExecutionIdentity {
            principal: receiving.principal,
            logon: 5,
            windows_session: 6,
            process_instance: [7; 16],
            ..owner
        };
        let grants = vec![
            Grant {
                principal: owner.principal,
                vault: VAULT,
                resources: vec![resource, private],
                operations: vec![Operation::View, Operation::ManageSharing],
            },
            Grant {
                principal: recipient.principal,
                vault: VAULT,
                resources: vec![resource, private],
                operations: vec![Operation::View],
            },
        ];
        let authority = Coordinator::new([9; 8], 6, grants);
        let scope = ShareScope {
            owner: READER,
            recipient: receiving,
            resource,
            mode: Mode::View,
        };
        assert!(
            authority
                .begin_share(
                    u64::MAX,
                    owner,
                    recipient,
                    ShareScope {
                        resource: ResourceId([0x26; 16]),
                        ..scope
                    }
                )
                .is_err()
        );
        assert!(
            authority
                .begin_share(
                    u64::MAX,
                    owner,
                    recipient,
                    ShareScope {
                        mode: Mode::Edit,
                        ..scope
                    }
                )
                .is_err()
        );
        let (attempt, cancellation) = authority
            .begin_share(u64::MAX, owner, recipient, scope)
            .unwrap();
        let recipient_signal = authority
            .observe_share_recipient(attempt, owner, recipient)
            .unwrap();
        assert!(
            authority
                .observe_share_recipient(attempt, owner, recipient)
                .is_err()
        );
        assert_ne!(attempt.owner_challenge(), attempt.recipient_challenge());
        assert!(
            authority
                .require_share(
                    attempt,
                    owner,
                    ExecutionIdentity {
                        logon: 99,
                        ..recipient
                    }
                )
                .is_err()
        );
        authority
            .revoke_for_lifecycle(Some(recipient.windows_session), RevokeReason::Logoff)
            .unwrap();
        assert_eq!(
            cancellation.wait_timeout(Duration::ZERO).unwrap(),
            RevokeReason::Logoff
        );
        assert_eq!(
            recipient_signal.wait_timeout(Duration::ZERO).unwrap(),
            RevokeReason::Logoff
        );
        assert!(authority.require_share(attempt, owner, recipient).is_err());

        let (attempt, _) = authority
            .begin_share(u64::MAX, owner, recipient, scope)
            .unwrap();
        let mut accept = |identity: RecipientIdentity, signer, challenge| {
            let current = ledger.current(identity.record_id).unwrap();
            ledger
                .accept(challenge, make_proof(signer, &current, challenge, 11))
                .unwrap()
        };
        let sender_proof = accept(READER, &owner_signer, attempt.owner_challenge());
        let receiver_proof = accept(receiving, &recipient_signer, attempt.recipient_challenge());
        ledger
            .share_authorized(
                &authority,
                attempt,
                owner,
                recipient,
                sender_proof,
                receiver_proof,
            )
            .unwrap();
        assert!(authority.require_share(attempt, owner, recipient).is_err());

        let mut ledger = Ledger::open(&scratch.path(), ledger_key()).unwrap();
        let shared = ledger
            .resource_for_mode(resource, receiving.record_id, Mode::View)
            .unwrap();
        let recipient_key =
            RecipientKey::from_verified_prf(receiving, Zeroizing::new([7; 32])).unwrap();
        let opened = recipient_key
            .unwrap_collection(collection, &shared.envelope)
            .unwrap();
        assert_eq!(opened.identity(), collection);
        assert!(
            owner_key
                .unwrap_collection(collection, &shared.envelope)
                .is_err()
        );
        assert!(matches!(
            ledger.resource_for_mode(resource, receiving.record_id, Mode::Edit),
            Err(Error::ApprovalMismatch)
        ));
        assert!(matches!(
            ledger.owned_document_resource(resource, receiving.record_id),
            Err(Error::ApprovalMismatch)
        ));
        assert!(
            ledger
                .owned_document_resource(resource, READER.record_id)
                .is_ok()
        );
        assert!(matches!(
            ledger.resource(private, receiving.record_id),
            Err(Error::MissingResource)
        ));
        assert!(ledger.resource(resource, READER.record_id).is_ok());

        let mut other = ledger.resource(private, READER.record_id).unwrap();
        other.envelope = recipient_key.wrap_collection(&key).unwrap();
        catalog::insert_initial(
            &ledger.connection,
            &ledger.key,
            private,
            receiving.record_id,
            other,
            catalog::RouteAuthority::Shared {
                owner: PrincipalId([0x27; 16]),
                mode: Mode::View,
            },
        )
        .unwrap();

        let start = |id| {
            authority
                .begin_authentication(
                    u64::MAX,
                    ApprovalIntent {
                        execution: recipient,
                        vault: VAULT,
                        resources: vec![id],
                        operations: vec![Operation::View],
                        credential: receiving.record_id,
                        presence_profile: PresenceProfile::ConnectionMonitored,
                        expires_at: u64::MAX,
                    },
                )
                .unwrap()
        };
        let activate = |attempt: crate::coordinator::AuthenticationAttempt| {
            authority.activate(
                attempt.session,
                AuthenticationEvidence {
                    challenge: attempt.challenge,
                    credential: receiving.record_id,
                    execution: recipient,
                    presence_profile: PresenceProfile::ConnectionMonitored,
                    presence_valid_until: u64::MAX,
                },
            )
        };
        let unconfirmed = start(resource);
        let (failed_removal, _) = authority
            .begin_share_removal(u64::MAX, owner, scope)
            .unwrap();
        assert!(matches!(
            authority.commit_share_removal(failed_removal, owner, || Err(())),
            Err(crate::coordinator::PublishError::Storage(()))
        ));
        assert!(activate(unconfirmed).is_err());
        authority.finish_cleanup(unconfirmed.session).unwrap();
        assert_eq!(
            authority.observed_open_state(unconfirmed.session),
            Ok(OpenState::Ended)
        );

        let active = start(resource);
        let pending = start(resource);
        let interrupted = start(resource);
        let unrelated = start(private);
        activate(active).unwrap();
        activate(interrupted).unwrap();
        activate(unrelated).unwrap();
        let shared_approval = SharedDocumentApproval {
            recipient: receiving,
            resource,
            profile: recipient.profile,
            mode: Mode::View,
            expires_at: u64::MAX,
            presence_valid_until: u64::MAX,
        };
        let shared = authority
            .activate_shared_document(&ledger, shared_approval)
            .unwrap();
        let shared_unrelated = authority
            .activate_shared_document(
                &ledger,
                SharedDocumentApproval {
                    resource: private,
                    ..shared_approval
                },
            )
            .unwrap();
        let view = |attempt: crate::coordinator::AuthenticationAttempt, resource| {
            authority.authorize_view(
                recipient,
                DocumentTarget {
                    session: attempt.session,
                    vault: VAULT,
                    resource,
                },
            )
        };
        assert!(view(active, resource).is_ok());
        assert!(
            authority
                .begin_share_removal(u64::MAX, recipient, scope)
                .is_err()
        );
        let (wrong_mode, _) = authority
            .begin_share_removal(
                u64::MAX,
                owner,
                ShareScope {
                    mode: Mode::Edit,
                    ..scope
                },
            )
            .unwrap();
        let current = ledger.current(READER.record_id).unwrap();
        let wrong = ledger
            .accept(
                wrong_mode.challenge(),
                make_proof(&owner_signer, &current, wrong_mode.challenge(), 12),
            )
            .unwrap();
        assert!(matches!(
            ledger.remove_share_authorized(&authority, wrong_mode, owner, wrong),
            Err(Error::ApprovalMismatch)
        ));
        authority.cancel_share_removal(wrong_mode).unwrap();
        assert!(view(active, resource).is_ok());

        let (wrong_issuer, _) = authority
            .begin_share_removal(
                u64::MAX,
                owner,
                ShareScope {
                    resource: private,
                    ..scope
                },
            )
            .unwrap();
        let current = ledger.current(READER.record_id).unwrap();
        let wrong = ledger
            .accept(
                wrong_issuer.challenge(),
                make_proof(&owner_signer, &current, wrong_issuer.challenge(), 13),
            )
            .unwrap();
        assert!(matches!(
            ledger.remove_share_authorized(&authority, wrong_issuer, owner, wrong),
            Err(Error::ApprovalMismatch)
        ));
        authority.cancel_share_removal(wrong_issuer).unwrap();

        let (removal, _) = authority
            .begin_share_removal(u64::MAX, owner, scope)
            .unwrap();
        let current = ledger.current(READER.record_id).unwrap();
        let proof = ledger
            .accept(
                removal.challenge(),
                make_proof(&owner_signer, &current, removal.challenge(), 14),
            )
            .unwrap();
        ledger
            .remove_share_authorized(&authority, removal, owner, proof)
            .unwrap();
        assert!(view(active, resource).is_err());
        assert!(activate(pending).is_err());
        assert!(view(unrelated, private).is_ok());
        use vault_protocol::broker::OpenState;
        assert_eq!(
            authority.observed_open_state(active.session),
            Ok(OpenState::Revoking)
        );
        authority.finish_cleanup(active.session).unwrap();
        assert_eq!(
            authority.observed_open_state(active.session),
            Ok(OpenState::ShareAccessRevoked)
        );
        authority
            .report_discarded_workspace_changes(interrupted.session)
            .unwrap();
        authority.finish_cleanup(interrupted.session).unwrap();
        assert_eq!(
            authority.observed_open_state(interrupted.session),
            Ok(OpenState::ShareAccessRevokedWithUnsavedChanges)
        );
        assert_eq!(
            authority.observed_open_state(unrelated.session),
            Ok(OpenState::Active)
        );
        assert!(
            shared
                .with_access(resource, recipient.profile, Operation::View, || ())
                .is_err()
        );
        assert!(
            shared_unrelated
                .with_access(private, recipient.profile, Operation::View, || ())
                .is_ok()
        );
        assert!(
            authority
                .activate_shared_document(&ledger, shared_approval)
                .is_err()
        );
        assert!(authority.require_share_removal(removal, owner).is_err());

        let ledger = Ledger::open(&scratch.path(), ledger_key()).unwrap();
        assert!(matches!(
            ledger.resource(resource, receiving.record_id),
            Err(Error::MissingResource)
        ));
        assert!(ledger.current(receiving.record_id).is_ok());
        assert!(ledger.resource(private, receiving.record_id).is_ok());
        assert!(ledger.resource(resource, READER.record_id).is_ok());
    }

    #[test]
    fn encrypted_ledger_snapshots_bind_the_custodian_and_exact_checkpoint() {
        use vault_core::storage::envelope::RecoverySecret;

        let scratch = Scratch::new();
        let mut ledger = Ledger::create(&scratch.path(), ledger_key()).unwrap();
        let (signing, record) = enrollment(10);
        ledger.insert(record).unwrap();
        let current = ledger.current(READER.record_id).unwrap();
        let challenge = [0x28; 32];
        let proof = make_proof(&signing, &current, challenge, 11);
        ledger.accept(challenge, proof).unwrap();
        let recovery = RecoverySecret::generate().unwrap();
        let identity = RecipientIdentity {
            kind: RecipientKind::Recovery,
            principal: PrincipalId([0x31; 16]),
            record_id: [0x32; 16],
            key_id: [0x33; 16],
            vault: VAULT,
        };
        let custodian = recovery.recipient_key(identity).unwrap();
        let first = scratch.0.join("before-revocation");
        let before = ledger.backup_to(&first, &custodian).unwrap();
        backup::verify(&first, VAULT, &custodian, before, false).unwrap();
        let readback = Ledger::open(&first.join("enrollment.db"), ledger_key()).unwrap();
        assert_eq!(readback.current(READER.record_id).unwrap().counter, 11);
        drop(readback);

        let authority = Coordinator::new([1; 8], 1, Vec::new());
        ledger.revoke(&authority, READER.record_id).unwrap();
        let second = scratch.0.join("after-revocation");
        let after = ledger.backup_to(&second, &custodian).unwrap();
        backup::verify(&second, VAULT, &custodian, after, false).unwrap();
        let readback = Ledger::open(&second.join("enrollment.db"), ledger_key()).unwrap();
        assert!(matches!(
            readback.current(READER.record_id),
            Err(Error::Revoked)
        ));
        drop(readback);
        assert!(matches!(
            backup::verify(&first, VAULT, &custodian, after, false),
            Err(backup::Error::WrongCheckpoint)
        ));
        let other = recovery
            .recipient_key(RecipientIdentity {
                record_id: [0x34; 16],
                ..identity
            })
            .unwrap();
        assert!(matches!(
            backup::verify(&second, VAULT, &other, after, false),
            Err(backup::Error::Custodian(_))
        ));
        assert!(ledger.backup_to(&second, &custodian).is_err());
        backup::verify(&second, VAULT, &custodian, after, false).unwrap();
        let native = RecipientKey::from_verified_prf(READER, Zeroizing::new([9; 32])).unwrap();
        let forbidden = scratch.0.join("credential-backup");
        assert!(matches!(
            ledger.backup_to(&forbidden, &native),
            Err(backup::Error::Custodian(
                envelope::Error::WrongRecipientKind
            ))
        ));
        assert!(!forbidden.exists());

        let database = second.join("enrollment.db");
        let mut corrupted = fs::read(&database).unwrap();
        let last = corrupted.last_mut().unwrap();
        *last ^= 1;
        fs::write(database, corrupted).unwrap();
        assert!(matches!(
            backup::verify(&second, VAULT, &custodian, after, false),
            Err(backup::Error::DatabaseMismatch)
        ));
        let manifest = first.join("ledger.manifest");
        let mut corrupted = fs::read(&manifest).unwrap();
        corrupted[16] ^= 1;
        fs::write(manifest, corrupted).unwrap();
        assert!(matches!(
            backup::verify(&first, VAULT, &custodian, before, false),
            Err(backup::Error::WrongCheckpoint)
        ));
    }

    #[test]
    #[ignore = "requires the disposable PostgreSQL TLS fixture"]
    fn mixed_backup_binds_server_archive_to_local_checkpoint() {
        use crate::{
            coordinator::{ApprovalIntent, DocumentTarget, SetupScope},
            databases::{
                postgres::{Endpoint, Gateway, backup as server_backup},
                sqlite::Put,
            },
            sessions::PresenceProfile,
        };
        use vault_backup::{CollectionSource, RestoreReview, ServerRestoreTarget, ServerSource};
        use vault_core::{
            policy::Grant,
            storage::{envelope::RecoverySecret, manifest::ManifestId, sqlite::Store},
        };
        use vault_protocol::{Operation, ProfileId, ResourceId, database::RecordId};

        let scratch = Scratch::new();
        let mut ledger = Ledger::create(&scratch.path(), ledger_key()).unwrap();
        ledger.insert(enrollment(10).1).unwrap();
        let recovery = RecoverySecret::generate().unwrap();
        let recovery_for = |tag| {
            recovery
                .recipient_key(RecipientIdentity {
                    kind: RecipientKind::Recovery,
                    record_id: [tag; 16],
                    key_id: [0x20; 16],
                    ..READER
                })
                .unwrap()
        };
        let custodian = recovery_for(1);
        let document_recovery = recovery_for(2);
        let server_recovery = recovery_for(3);
        let local_scope = CollectionIdentity {
            vault: VAULT,
            collection: [4; 16],
            key_id: [5; 16],
        };
        let local_key = CollectionKey::generate(local_scope).unwrap();
        let mut store = Store::create(&scratch.0.join("local.db"), local_scope).unwrap();
        let root = ManifestId {
            directory: [6; 16],
            revision: [7; 16],
        };
        store.stage_directory(&local_key, root, &[]).unwrap();
        store
            .publish(store.prepare(&local_key, None, root).unwrap())
            .unwrap();
        ledger
            .initialize_collection_recovery(
                local_scope,
                CollectionRecoveryRecord {
                    recipient: document_recovery.identity(),
                    envelope: document_recovery.wrap_collection(&local_key).unwrap(),
                },
                None,
            )
            .unwrap();

        let scope = CollectionIdentity {
            collection: [8; 16],
            key_id: [9; 16],
            ..local_scope
        };
        let resource = ResourceId([0x45; 16]);
        let ca = fs::read(std::env::var_os("MEXASAFE_TEST_PG_CA").unwrap()).unwrap();
        let endpoint = Endpoint {
            host: "localhost",
            port: std::env::var("MEXASAFE_TEST_PG_PORT")
                .unwrap()
                .parse()
                .unwrap(),
            database: "mexasafe_mixed",
            user: "fixture_backup",
            password: b"synthetic-backup-password",
            trusted_ca_der: &ca,
        };
        let binding = server_backup::Binding::for_endpoint(scope, resource, endpoint);
        let credential = RecipientKey::from_verified_prf(READER, Zeroizing::new([7; 32])).unwrap();
        ledger
            .publish_postgres_setup(
                resource,
                SetupScope {
                    collection: scope,
                    credential: READER.record_id,
                    recovery: server_recovery.identity(),
                    inventory: [10; 32],
                },
                binding.destination,
                &credential,
                &server_recovery,
                |tx, receipt| {
                    tx.commit().map_err(Error::DurabilityUnknown)?;
                    Ok(receipt)
                },
            )
            .unwrap();
        let envelope = ledger.collection_recovery(scope).unwrap().unwrap().envelope;
        let key = server_recovery.unwrap_collection(scope, &envelope).unwrap();
        let execution = ExecutionIdentity {
            principal: READER.principal,
            logon: 1,
            windows_session: 2,
            process_instance: [11; 16],
            profile: ProfileId([12; 16]),
        };
        let authority = std::sync::Arc::new(Coordinator::new(
            [13; 8],
            2,
            vec![Grant {
                principal: READER.principal,
                vault: VAULT,
                resources: vec![resource],
                operations: vec![Operation::DatabaseWrite],
            }],
        ));
        let attempt = authority
            .begin_database_authentication(
                u64::MAX,
                ApprovalIntent {
                    execution,
                    vault: VAULT,
                    resources: vec![resource],
                    credential: READER.record_id,
                    operations: vec![Operation::DatabaseWrite],
                    presence_profile: PresenceProfile::ConnectionMonitored,
                    expires_at: u64::MAX,
                },
            )
            .unwrap();
        authority
            .activate(
                attempt.session,
                crate::coordinator::AuthenticationEvidence {
                    challenge: attempt.challenge,
                    credential: READER.record_id,
                    execution,
                    presence_profile: PresenceProfile::ConnectionMonitored,
                    presence_valid_until: u64::MAX,
                },
            )
            .unwrap();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let target = DocumentTarget {
            session: attempt.session,
            vault: VAULT,
            resource,
        };
        runtime.block_on(async {
            let mut gateway = Gateway::connect(
                std::sync::Arc::clone(&authority),
                target,
                execution,
                &key,
                Endpoint {
                    user: "fixture_writer",
                    password: b"synthetic-writer-password",
                    ..endpoint
                },
            )
            .await
            .unwrap();
            gateway
                .put(Put {
                    id: RecordId([14; 16]),
                    expected_revision: 0,
                    value: b"synthetic mixed vault record",
                })
                .await
                .unwrap();
        });
        let sources = [CollectionSource {
            store: &store,
            recovery: &document_recovery,
        }];
        let path = scratch.0.join("backup");
        assert!(matches!(
            ledger.backup_vault(&path, &custodian, &sources),
            Err(vault_backup::Error::CollectionSet)
        ));
        assert!(!path.exists());
        let wrong = server_backup::Binding {
            resource: ResourceId([0x46; 16]),
            ..binding
        };
        assert!(matches!(
            ledger.backup_vault_with_postgres(
                &path,
                &custodian,
                &sources,
                &[ServerSource {
                    binding: wrong,
                    endpoint,
                    recovery: &server_recovery,
                }]
            ),
            Err(vault_backup::Error::CollectionSet)
        ));
        assert!(!path.exists());
        let checkpoint = ledger
            .backup_vault_with_postgres(
                &path,
                &custodian,
                &sources,
                &[ServerSource {
                    binding,
                    endpoint,
                    recovery: &server_recovery,
                }],
            )
            .unwrap();
        let lookup = |identity| {
            if identity == local_scope {
                Some(&document_recovery)
            } else if identity == scope {
                Some(&server_recovery)
            } else {
                None
            }
        };
        vault_backup::verify(&path, VAULT, &custodian, checkpoint, lookup).unwrap();
        let staging = scratch.0.join("stage");
        assert!(matches!(
            vault_backup::stage_restore(
                &path,
                &staging,
                VAULT,
                &custodian,
                &RestoreReview::new(checkpoint),
                lookup
            ),
            Err(vault_backup::Error::ServerRestoreRequired),
        ));
        assert!(!staging.exists());
        let review = RestoreReview::new(checkpoint);
        vault_backup::stage_mixed_restore(&path, &staging, VAULT, &custodian, &review, lookup)
            .unwrap();
        let mut restored =
            Ledger::open(&staging.join("ledger").join("enrollment.db"), ledger_key()).unwrap();
        assert!(restored.has_restore_review().unwrap());
        assert!(matches!(
            restored.current(READER.record_id),
            Err(Error::Revoked)
        ));
        assert!(restored.restored_collections(&staging, &review).is_err());
        assert!(staging.join(vault_backup::RESTORE_PENDING).is_file());
        assert!(!staging.join(vault_backup::RESTORE_RECEIPT).exists());
        let staged_store = Store::open(
            &vault_backup::collection_path(&staging, local_scope).join("vault.db"),
            local_scope,
        )
        .unwrap();
        assert_eq!(staged_store.head(&local_key).unwrap().unwrap().root, root);
        let archive = fs::read_dir(&path)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .find(|path| {
                path.extension()
                    .is_some_and(|extension| extension == "snapshot")
            })
            .unwrap();
        let mut bytes = fs::read(&archive).unwrap();
        let staged_archive = staging.join(archive.file_name().unwrap());
        assert_eq!(fs::read(staged_archive).unwrap(), bytes);
        let restore_endpoint = Endpoint {
            database: "mexasafe_mixed_restore",
            user: "fixture_restore",
            password: b"synthetic-restore-password",
            ..endpoint
        };
        let selected = [ServerRestoreTarget {
            binding: server_backup::Binding::for_endpoint(scope, resource, restore_endpoint),
            endpoint: restore_endpoint,
        }];
        runtime.block_on(async {
            let wrong = [ServerRestoreTarget {
                binding,
                endpoint: restore_endpoint,
            }];
            assert!(matches!(
                restored
                    .restore_pending_servers(&staging, &review, &wrong, lookup)
                    .await,
                Err(vault_backup::Error::CollectionSet),
            ));
            let pending = staging.join(vault_backup::RESTORE_PENDING);
            let original = fs::read(&pending).unwrap();
            let mut forged = original.clone();
            forged[8] ^= 1;
            fs::write(&pending, forged).unwrap();
            assert!(matches!(
                restored
                    .restore_pending_servers(&staging, &review, &selected, lookup)
                    .await,
                Err(vault_backup::Error::Ledger(_)),
            ));
            fs::write(&pending, original).unwrap();
            restored
                .restore_pending_servers(&staging, &review, &selected, lookup)
                .await
                .unwrap();
            restored
                .restore_pending_servers(&staging, &review, &selected, lookup)
                .await
                .unwrap();
            assert!(restored.restored_collections(&staging, &review).is_err());
            assert!(matches!(
                restored.current(READER.record_id),
                Err(Error::Revoked)
            ));

            let mut changed = Gateway::connect(
                authority,
                target,
                execution,
                &key,
                Endpoint {
                    user: "fixture_writer",
                    password: b"synthetic-writer-password",
                    ..restore_endpoint
                },
            )
            .await
            .unwrap();
            assert_eq!(
                changed
                    .put(Put {
                        id: RecordId([14; 16]),
                        expected_revision: 1,
                        value: b"synthetic conflicting destination data"
                    })
                    .await
                    .unwrap(),
                2
            );
            for _ in 0..2 {
                assert!(matches!(
                    restored
                        .restore_pending_servers(&staging, &review, &selected, lookup)
                        .await,
                    Err(vault_backup::Error::ServerBackup(
                        server_backup::Error::WrongCheckpoint
                    )),
                ));
            }
        });
        let destination = Endpoint {
            database: "mexasafe_mixed_complete",
            ..restore_endpoint
        };
        let final_binding = server_backup::Binding::for_endpoint(scope, resource, destination);
        let completion = [ServerRestoreTarget {
            binding: final_binding,
            endpoint: destination,
        }];
        restored
            .connection
            .execute_batch(
                "CREATE TEMP TRIGGER interrupt_mixed_completion BEFORE UPDATE ON context
             BEGIN SELECT RAISE(ABORT, 'synthetic commit interruption'); END;",
            )
            .unwrap();
        assert!(
            runtime
                .block_on(restored.complete_mixed_restore(&staging, &review, &completion, lookup))
                .is_err()
        );
        assert!(
            restored
                .completed_restore_collections(&staging, &review, &[final_binding])
                .is_err()
        );
        let (_, route) = catalog::read_approved_resource(
            &restored.connection,
            &restored.key,
            resource,
            READER.record_id,
        )
        .unwrap();
        assert!(
            matches!(route, catalog::RouteAuthority::Postgres(digest) if digest == binding.destination)
        );
        restored
            .connection
            .execute_batch("DROP TRIGGER interrupt_mixed_completion")
            .unwrap();
        runtime
            .block_on(restored.complete_mixed_restore(&staging, &review, &completion, lookup))
            .unwrap();
        drop(restored);
        let mut restored =
            Ledger::open(&staging.join("ledger").join("enrollment.db"), ledger_key()).unwrap();
        assert_eq!(
            restored
                .completed_restore_collections(&staging, &review, &[final_binding])
                .unwrap(),
            [local_scope]
        );
        assert!(
            restored
                .completed_restore_collections(&staging, &review, &[binding])
                .is_err()
        );
        assert!(
            restored
                .completed_restore_collections(&staging, &review, &[])
                .is_err()
        );
        assert!(matches!(
            restored.current(READER.record_id),
            Err(Error::Revoked)
        ));
        let (entry, route) = catalog::read_approved_resource(
            &restored.connection,
            &restored.key,
            resource,
            READER.record_id,
        )
        .unwrap();
        assert!(
            matches!(route, catalog::RouteAuthority::Postgres(digest) if digest == final_binding.destination)
        );
        assert!(credential.unwrap_collection(scope, &entry.envelope).is_ok());
        assert_eq!(
            restored
                .recovery_targets(
                    READER.record_id,
                    READER.principal,
                    server_recovery.identity()
                )
                .unwrap(),
            [super::recovery::RecoveryTarget::Postgres(final_binding)]
        );
        runtime
            .block_on(restored.complete_mixed_restore(&staging, &review, &completion, lookup))
            .unwrap();
        assert!(
            runtime
                .block_on(restored.restore_pending_servers(&staging, &review, &completion, lookup))
                .is_err()
        );
        let last_row = bytes.len() - 5;
        bytes[last_row] ^= 1;
        fs::write(archive, bytes).unwrap();
        assert!(matches!(
            vault_backup::verify(&path, VAULT, &custodian, checkpoint, lookup),
            Err(vault_backup::Error::ServerBackup(
                server_backup::Error::Ciphertext(_)
            )),
        ));
        let rejected = scratch.0.join("rejected-stage");
        assert!(matches!(
            vault_backup::stage_mixed_restore(&path, &rejected, VAULT, &custodian, &review, lookup),
            Err(vault_backup::Error::ServerBackup(
                server_backup::Error::Ciphertext(_)
            )),
        ));
        assert!(!rejected.exists());
    }

    #[test]
    fn sealed_backup_needs_no_recovery_keys_and_restores_with_them() {
        use vault_backup::RestoreReview;
        use vault_core::storage::{
            envelope::{RecoverySecret, backup_seal::BackupSealKey},
            manifest::ManifestId,
            sqlite::Store,
        };
        #[cfg(all(windows, feature = "winfsp-pilot", mexasafe_native_workspace))]
        use vault_protocol::broker::protected_policy::{Edit, EditAction, EditRequest};

        let scratch = Scratch::new();
        let mut ledger = Ledger::create(&scratch.path(), ledger_key()).unwrap();
        let recovery = RecoverySecret::generate().unwrap();
        let recipient = |record| RecipientIdentity {
            vault: VAULT,
            kind: RecipientKind::Recovery,
            principal: PrincipalId([0x31; 16]),
            record_id: [record; 16],
            key_id: [0x33; 16],
        };
        let custodian = recovery.recipient_key(recipient(1)).unwrap();
        let derived = custodian.backup_seal_key().unwrap();
        // The service holds only what setup records in protected policy.
        let seal = BackupSealKey::from_policy(
            custodian.identity(),
            &derived.public_key(),
            Zeroizing::new(*derived.authentication_key()),
        )
        .unwrap();
        let mut stores = Vec::new();
        let mut keys = Vec::new();
        for tag in [2, 3] {
            let scope = CollectionIdentity {
                vault: VAULT,
                collection: [tag; 16],
                key_id: [0x18; 16],
            };
            let key = CollectionKey::generate(scope).unwrap();
            let path = scratch.0.join(format!("source-{tag}.db"));
            let mut store = Store::create(&path, scope).unwrap();
            let root = ManifestId {
                directory: [1; 16],
                revision: [2; 16],
            };
            store.stage_directory(&key, root, &[]).unwrap();
            store
                .publish(store.prepare(&key, None, root).unwrap())
                .unwrap();
            let recovery = recovery.recipient_key(recipient(tag)).unwrap();
            ledger
                .initialize_collection_recovery(
                    scope,
                    CollectionRecoveryRecord {
                        recipient: recovery.identity(),
                        envelope: recovery.wrap_collection(&key).unwrap(),
                    },
                    None,
                )
                .unwrap();
            stores.push(store);
            keys.push(recovery);
        }
        let inputs: Vec<_> = stores.iter().collect();
        let path = scratch.0.join("sealed-vault");
        assert!(matches!(
            ledger.backup_vault_sealed(&path, &seal, &inputs[..1]),
            Err(vault_backup::Error::CollectionSet)
        ));
        // The second folder was added in the app; only the ledger names it.
        #[cfg(all(windows, feature = "winfsp-pilot", mexasafe_native_workspace))]
        ledger
            .append_protected_policy_edit(&ProtectedPolicyEdit {
                baseline: [7; 32],
                previous: [0; 32],
                actor: PrincipalId([0x31; 16]),
                new_folder: [[3; 16], [0x18; 16], [0x44; 16]],
                request: EditRequest {
                    vault: VAULT,
                    action: EditAction::Start(Edit::AddFolder { path: r"D:\Work" }),
                }
                .encode(vault_protocol::RequestId([9; 16]))
                .unwrap(),
            })
            .unwrap();
        let checkpoint = ledger.backup_vault_sealed(&path, &seal, &inputs).unwrap();
        let listed = |custodian: &RecipientKey, scratch: PathBuf| {
            vault_backup::backup_folders(&path, &scratch, VAULT, custodian, checkpoint)
        };
        let folders = listed(&custodian, scratch.0.join("list")).unwrap();
        #[cfg(all(windows, feature = "winfsp-pilot", mexasafe_native_workspace))]
        let summary: Vec<_> = folders
            .iter()
            .map(|folder| {
                (
                    folder.collection[0],
                    folder.anchor[0],
                    folder.mounted,
                    &*folder.path,
                )
            })
            .collect();
        assert_eq!(folders.len(), 2);
        #[cfg(all(windows, feature = "winfsp-pilot", mexasafe_native_workspace))]
        {
            assert_eq!(summary, [(2, 0, true, ""), (3, 0x44, true, r"D:\Work")]);
            // A restore clears the edits, but the next backup still names both.
            let staged = scratch.0.join("list/enrollment.db");
            let restored = Ledger::open(&staged, ledger_key()).unwrap();
            restored
                .reset_detached_restored_policy([1; 32], [2; 32], &folders)
                .unwrap();
            assert!(restored.protected_policy_edits().unwrap().is_empty());
            assert_eq!(restored.known_folders().unwrap(), folders);
        }
        let copy = vault_backup::collection_path(&path, stores[1].scope());
        assert!(!copy.join("backup.manifest").exists());
        ledger
            .verify_sealed_backup(&path, &seal, checkpoint)
            .unwrap();
        let recovery_for = |scope: CollectionIdentity| {
            keys.iter()
                .find(|key| key.identity().record_id == [scope.collection[0]; 16])
        };
        vault_backup::verify(&path, VAULT, &custodian, checkpoint, recovery_for).unwrap();

        // Another custodian's public key could seal a ledger key, but not tag it.
        let other = RecoverySecret::generate()
            .unwrap()
            .recipient_key(recipient(1))
            .unwrap();
        assert!(listed(&other, scratch.0.join("refused")).is_err());
        assert!(vault_backup::verify(&path, VAULT, &other, checkpoint, recovery_for).is_err());
        let other_seal = other.backup_seal_key().unwrap();
        assert!(
            ledger
                .verify_sealed_backup(&path, &other_seal, checkpoint)
                .is_err()
        );

        let review = RestoreReview::new(checkpoint);
        let staging = scratch.0.join("sealed-restore");
        vault_backup::stage_restore(&path, &staging, VAULT, &custodian, &review, recovery_for)
            .unwrap();
        let restored = Ledger::open(&staging.join("ledger/enrollment.db"), ledger_key()).unwrap();
        assert_eq!(
            restored.restored_collections(&staging, &review).unwrap(),
            vec![stores[0].scope(), stores[1].scope()]
        );

        // A changed copy fails before SQLite opens it.
        let copy = copy.join("vault.db");
        let mut bytes = fs::read(&copy).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 1;
        fs::write(&copy, bytes).unwrap();
        assert!(
            ledger
                .verify_sealed_backup(&path, &seal, checkpoint)
                .is_err()
        );
        let rejected = scratch.0.join("tampered-restore");
        assert!(
            vault_backup::stage_restore(&path, &rejected, VAULT, &custodian, &review, recovery_for)
                .is_err()
        );
        assert!(!rejected.exists());
    }

    #[test]
    fn vault_backup_pins_known_collections_and_detects_component_substitution() {
        use vault_backup::{CollectionSource, RestoreReview};
        use vault_core::storage::{
            envelope::RecoverySecret,
            manifest::{ManifestId, Name},
            sqlite::Store,
        };
        use vault_protocol::{ResourceId, broker::Mode};

        let scratch = Scratch::new();
        let mut ledger = Ledger::create(&scratch.path(), ledger_key()).unwrap();
        let recovery = RecoverySecret::generate().unwrap();
        let (signing, live) = enrollment(10);
        ledger.insert(live).unwrap();
        let mut revoked = enrollment(11).1;
        revoked.recipient.principal = PrincipalId([0x29; 16]);
        revoked.recipient.record_id = [0x29; 16];
        revoked.credential_id = b"synthetic-revoked-enrollment-id".to_vec();
        let revoked_identity = revoked.recipient;
        ledger.insert(revoked).unwrap();
        let mut historical = enrollment(12).1;
        historical.recipient.record_id = [0x2d; 16];
        historical.recipient.key_id = [0x2e; 16];
        historical.credential_id = b"synthetic-historical-sharing-credential".to_vec();
        let historical_identity = historical.recipient;
        ledger.insert(historical).unwrap();
        let authority = Coordinator::new([1; 8], 1, Vec::new());
        ledger
            .revoke(&authority, revoked_identity.record_id)
            .unwrap();
        let (old_revision, _) =
            read(&ledger.connection, &ledger.key, revoked_identity.record_id).unwrap();
        let challenge = [0x2a; 32];
        let current = ledger.current(READER.record_id).unwrap();
        let proof = make_proof(&signing, &current, challenge, 11);
        let recipient = |record| RecipientIdentity {
            vault: VAULT,
            kind: RecipientKind::Recovery,
            principal: PrincipalId([0x31; 16]),
            record_id: [record; 16],
            key_id: [0x33; 16],
        };
        let custodian = recovery.recipient_key(recipient(1)).unwrap();
        let make_collection = |ledger: &mut Ledger, tag| {
            let scope = CollectionIdentity {
                vault: VAULT,
                collection: [tag; 16],
                key_id: [0x18; 16],
            };
            let path = scratch.0.join(format!("source-{tag}.db"));
            let key = CollectionKey::generate(scope).unwrap();
            let mut store = Store::create(&path, scope).unwrap();
            let root = ManifestId {
                directory: [1; 16],
                revision: [2; 16],
            };
            store.stage_directory(&key, root, &[]).unwrap();
            store
                .publish(store.prepare(&key, None, root).unwrap())
                .unwrap();
            let recovery = recovery.recipient_key(recipient(tag)).unwrap();
            ledger
                .initialize_collection_recovery(
                    scope,
                    CollectionRecoveryRecord {
                        recipient: recovery.identity(),
                        envelope: recovery.wrap_collection(&key).unwrap(),
                    },
                    None,
                )
                .unwrap();
            (store, path, recovery, key)
        };
        let (first, first_path, first_recovery, key) = make_collection(&mut ledger, 2);
        let (second, _, second_recovery, _) = make_collection(&mut ledger, 3);
        let removed_resource = ResourceId([0x2b; 16]);
        let retained_resource = ResourceId([0x2c; 16]);
        let database_resource = ResourceId([0x2f; 16]);
        let make_entry = |recipient| {
            let envelope = RecipientKey::from_verified_prf(recipient, Zeroizing::new([7; 32]))
                .unwrap()
                .wrap_collection(&key)
                .unwrap();
            catalog::Resource {
                name: Name::new("share.txt").unwrap(),
                directories: vec![],
                collection: first.scope(),
                envelope,
            }
        };
        for resource in [removed_resource, retained_resource] {
            catalog::insert_initial(
                &ledger.connection,
                &ledger.key,
                resource,
                READER.record_id,
                make_entry(READER),
                catalog::RouteAuthority::LegacyShare(Mode::View),
            )
            .unwrap();
        }
        catalog::insert_initial(
            &ledger.connection,
            &ledger.key,
            removed_resource,
            revoked_identity.record_id,
            make_entry(revoked_identity),
            catalog::RouteAuthority::Owner,
        )
        .unwrap();

        catalog::insert_initial(
            &ledger.connection,
            &ledger.key,
            removed_resource,
            historical_identity.record_id,
            make_entry(historical_identity),
            catalog::RouteAuthority::Shared {
                owner: revoked_identity.principal,
                mode: Mode::View,
            },
        )
        .unwrap();
        catalog::insert_initial(
            &ledger.connection,
            &ledger.key,
            database_resource,
            READER.record_id,
            make_entry(READER),
            catalog::RouteAuthority::Database,
        )
        .unwrap();
        let mut concurrent = Store::open(&first_path, first.scope()).unwrap();
        let edit = ManifestId {
            directory: [1; 16],
            revision: [3; 16],
        };
        let pinned = first.pin_backup_source().unwrap();
        assert!(concurrent.stage_directory(&key, edit, &[]).is_err());
        drop(pinned);
        concurrent.stage_directory(&key, edit, &[]).unwrap();

        let sources = [
            CollectionSource {
                store: &second,
                recovery: &second_recovery,
            },
            CollectionSource {
                store: &first,
                recovery: &first_recovery,
            },
        ];
        let path = scratch.0.join("whole-vault");
        assert!(matches!(
            ledger.backup_vault(&path, &custodian, &sources[..1]),
            Err(vault_backup::Error::CollectionSet)
        ));
        assert!(!path.exists());
        let checkpoint = ledger.backup_vault(&path, &custodian, &sources).unwrap();
        let recovery_for = |scope| {
            sources
                .iter()
                .find(|source| source.store.scope() == scope)
                .map(|source| source.recovery)
        };
        vault_backup::verify(&path, VAULT, &custodian, checkpoint, recovery_for).unwrap();
        let mut review = RestoreReview::new(checkpoint);
        assert!(review.add_removed_share(READER.principal, removed_resource));
        assert!(review.add_removed_share(READER.principal, database_resource));
        assert!(review.add_removed_hosted_share(READER.principal, ResourceId([76; 16])));
        assert!(!ledger.has_restore_review().unwrap());
        let staging = scratch.0.join("locked-restore");
        vault_backup::stage_restore(&path, &staging, VAULT, &custodian, &review, recovery_for)
            .unwrap();
        let receipt = fs::read(staging.join("restore.receipt")).unwrap();
        assert_eq!(&receipt[..8], b"MXRST\0\x04\0");
        assert!(!staging.join("ledger/enrollment.key").exists());
        let mut restored =
            Ledger::open(&staging.join("ledger/enrollment.db"), ledger_key()).unwrap();
        assert_eq!(
            restored.restored_collections(&staging, &review).unwrap(),
            vec![first.scope(), second.scope()]
        );
        assert!(restored.has_restore_review().unwrap());
        assert!(
            !restored
                .hosted_view_allowed(READER.principal, ResourceId([76; 16]))
                .unwrap()
        );
        assert!(
            restored
                .hosted_view_allowed(READER.principal, removed_resource)
                .unwrap()
        );
        assert!(matches!(
            restored.restored_collections(&staging, &RestoreReview::new(checkpoint)),
            Err(vault_backup::Error::ReviewMismatch)
        ));
        assert!(
            restored
                .restored_collections(
                    &staging,
                    &RestoreReview::new(vault_backup::Checkpoint([9; 32])),
                )
                .is_err()
        );
        assert!(matches!(
            catalog::read_approved_resource(
                &restored.connection,
                &restored.key,
                removed_resource,
                READER.record_id
            ),
            Err(Error::MissingResource)
        ));
        assert!(
            catalog::read_approved_resource(
                &restored.connection,
                &restored.key,
                removed_resource,
                revoked_identity.record_id,
            )
            .is_ok()
        );
        assert!(
            catalog::read_approved_resource(
                &restored.connection,
                &restored.key,
                retained_resource,
                READER.record_id,
            )
            .is_ok()
        );
        assert!(matches!(
            catalog::read_approved_resource(
                &restored.connection,
                &restored.key,
                removed_resource,
                historical_identity.record_id,
            ),
            Err(Error::MissingResource)
        ));
        assert!(matches!(
            catalog::read_approved_resource(
                &restored.connection,
                &restored.key,
                database_resource,
                READER.record_id,
            ),
            Ok((_, catalog::RouteAuthority::Database))
        ));
        assert!(ledger.resource(removed_resource, READER.record_id).is_ok());
        let receipt_path = staging.join("restore.receipt");
        let mut damaged = receipt.clone();
        *damaged.last_mut().unwrap() ^= 1;
        fs::write(&receipt_path, damaged).unwrap();
        assert!(restored.restored_collections(&staging, &review).is_err());
        fs::write(&receipt_path, &receipt).unwrap();
        assert!(matches!(
            restored.current(READER.record_id),
            Err(Error::Revoked)
        ));
        assert_eq!(
            restored
                .reconcile_credential(READER.principal, READER.record_id)
                .unwrap(),
            None
        );
        assert!(matches!(
            restored.accept(challenge, proof),
            Err(Error::Revoked)
        ));
        let (revision, record) = read(
            &restored.connection,
            &restored.key,
            revoked_identity.record_id,
        )
        .unwrap();
        assert!(record.revoked);
        assert_eq!(revision, old_revision);
        assert!(ledger.current(READER.record_id).is_ok());
        drop(restored);
        let folder = format!("collection-{}-{}", "02".repeat(16), "18".repeat(16));
        let restored = Store::open(&staging.join(&folder).join("vault.db"), first.scope()).unwrap();
        assert_eq!(restored.head(&key).unwrap(), first.head(&key).unwrap());
        drop(restored);
        assert!(
            vault_backup::stage_restore(&path, &staging, VAULT, &custodian, &review, recovery_for)
                .is_err()
        );
        assert_eq!(fs::read(staging.join("restore.receipt")).unwrap(), receipt);
        assert!(ledger.backup_vault(&path, &custodian, &sources).is_err());
        let other_path = scratch.0.join("another-backup");
        let other = ledger
            .backup_vault(&other_path, &custodian, &sources)
            .unwrap();
        assert!(matches!(
            vault_backup::verify(&path, VAULT, &custodian, other, recovery_for),
            Err(vault_backup::Error::WrongCheckpoint)
        ));
        let rejected = scratch.0.join("rejected-restore");
        assert!(matches!(
            vault_backup::stage_restore(
                &path,
                &rejected,
                VAULT,
                &custodian,
                &RestoreReview::new(other),
                recovery_for
            ),
            Err(vault_backup::Error::WrongCheckpoint)
        ));
        assert!(!rejected.exists());
        let component = format!(
            "collection-{}-{}/backup.manifest",
            "02".repeat(16),
            "18".repeat(16)
        );
        fs::copy(other_path.join(&component), path.join(&component)).unwrap();
        assert!(matches!(
            vault_backup::verify(&path, VAULT, &custodian, checkpoint, recovery_for),
            Err(vault_backup::Error::CollectionBackup(
                vault_core::storage::sqlite_backup::Error::WrongCheckpoint
            ))
        ));
        assert!(matches!(
            vault_backup::stage_restore(&path, &rejected, VAULT, &custodian, &review, recovery_for),
            Err(vault_backup::Error::CollectionBackup(
                vault_core::storage::sqlite_backup::Error::WrongCheckpoint
            ))
        ));
        assert!(!rejected.exists());
        let incomplete_scope = CollectionIdentity {
            vault: VAULT,
            collection: [4; 16],
            key_id: [0x18; 16],
        };
        let incomplete =
            Store::create(&scratch.0.join("unpublished.db"), incomplete_scope).unwrap();
        let incomplete_key = CollectionKey::generate(incomplete_scope).unwrap();
        let incomplete_recovery = recovery.recipient_key(recipient(4)).unwrap();
        ledger
            .initialize_collection_recovery(
                incomplete_scope,
                CollectionRecoveryRecord {
                    recipient: incomplete_recovery.identity(),
                    envelope: incomplete_recovery
                        .wrap_collection(&incomplete_key)
                        .unwrap(),
                },
                None,
            )
            .unwrap();
        let in_progress = scratch.0.join("incomplete-vault");
        assert!(matches!(
            ledger.backup_vault(
                &in_progress,
                &custodian,
                &[
                    CollectionSource {
                        store: &second,
                        recovery: &second_recovery
                    },
                    CollectionSource {
                        store: &first,
                        recovery: &first_recovery
                    },
                    CollectionSource {
                        store: &incomplete,
                        recovery: &incomplete_recovery
                    },
                ]
            ),
            Err(vault_backup::Error::IncompleteSetup)
        ));
        assert!(!in_progress.exists());
    }

    #[test]
    fn confirmed_registration_persists_the_fresh_setup_proof_with_enrollment() {
        use crate::auth::registration::{EnrollmentError, PendingEnrollment, Request};

        let dir = Scratch::new();
        let mut ledger = Ledger::create(&dir.path(), ledger_key()).unwrap();
        let (signing, _) = enrollment(10);
        let public_key = signing.verifying_key().to_sec1_point(false);
        let creation = Request::new(RP, READER.principal, "Owner", [8; 32]).unwrap();
        let prepare = || {
            PendingEnrollment::from_attestation(
                VAULT,
                &creation,
                CREDENTIAL,
                public_key.as_bytes().try_into().unwrap(),
                10,
            )
            .unwrap()
        };

        let pending = prepare();
        let stale = AssertionRequest::new(
            RP,
            CREDENTIAL,
            creation.challenge(),
            pending.request().prf_input(),
        )
        .unwrap();
        assert!(matches!(
            pending.confirm(capture_assertion(&signing, &stale, 11)),
            Err(EnrollmentError::Assertion(verify::Error::InvalidSignature))
        ));

        let pending = prepare();
        let stale = capture_assertion(&signing, pending.request(), 10);
        assert!(matches!(
            pending.confirm(stale),
            Err(EnrollmentError::Assertion(
                verify::Error::CounterDidNotAdvance
            ))
        ));

        let pending = prepare();
        let capture = capture_assertion(&signing, pending.request(), 11);
        let confirmed = pending.confirm(capture).unwrap();
        let durable = ledger.enroll_confirmed(confirmed).unwrap();
        let recipient = durable.recipient();
        let used = durable.challenge();
        assert_ne!(used, creation.challenge());
        assert_eq!(recipient.principal, READER.principal);
        assert_eq!(recipient.vault, VAULT);
        assert_eq!(durable.into_recipient_key().unwrap().identity(), recipient);
        drop(ledger);

        let mut ledger = Ledger::open(&dir.path(), ledger_key()).unwrap();
        let current = ledger.current(recipient.record_id).unwrap();
        assert_eq!(current.counter, 11);
        let replay = make_proof(&signing, &current, used, 12);
        assert!(matches!(ledger.accept(used, replay), Err(Error::Replay)));
        let fresh = make_proof(&signing, &current, [9; 32], 12);
        assert!(ledger.accept([9; 32], fresh).is_ok());
    }

    #[test]
    fn interrupted_shared_enrollment_stays_inactive_until_matching_host_confirmation() {
        use crate::auth::registration::{PendingEnrollment, Request};
        use std::collections::BTreeSet;
        use vault_protocol::ProfileId;

        let dir = Scratch::new();
        let ledger = Ledger::create(&dir.path(), ledger_key()).unwrap();
        ledger
            .connection
            .execute_batch("DROP TABLE app_review_requests; DROP TABLE pending_remote_enrollments; DROP TABLE host_enrollment_attempts; DROP TABLE hosted_share_denials; PRAGMA user_version=13;")
            .unwrap();
        drop(ledger);
        let mut ledger = Ledger::open(&dir.path(), ledger_key()).unwrap();

        let authority = Coordinator::with_enrollment_grants(
            [2; 8],
            1,
            Vec::new(),
            BTreeSet::from([(READER.principal, VAULT)]),
        );
        let execution = ExecutionIdentity {
            principal: READER.principal,
            logon: 8,
            windows_session: 12,
            process_instance: [9; 16],
            profile: ProfileId([10; 16]),
        };
        let deadline = authority.now() + 60_000;
        let (initial, _cancel) = authority
            .begin_enrollment(deadline, execution, VAULT)
            .unwrap();
        let (signing, _) = enrollment(10);
        let creation = Request::new(RP, execution.principal, "Recipient", [8; 32]).unwrap();
        let point = signing.verifying_key().to_sec1_point(false);
        let pending = PendingEnrollment::from_attestation(
            VAULT,
            &creation,
            CREDENTIAL,
            point.as_bytes().try_into().unwrap(),
            10,
        )
        .unwrap();
        let capture = capture_assertion(&signing, pending.request(), 11);
        let proof = pending.confirm(capture).unwrap();
        let recipient = proof.recipient();
        let host = [8; 32];

        assert!(matches!(
            ledger.stage_remote_authorized(&authority, initial, execution, &proof, host, || false),
            Err(Error::Authority(_)),
        ));
        assert_eq!(
            ledger.pending_remote_fingerprint(recipient, host).unwrap(),
            None
        );
        ledger
            .stage_remote_authorized(&authority, initial, execution, &proof, host, || true)
            .unwrap();
        let fingerprint = ledger
            .pending_remote_fingerprint(recipient, host)
            .unwrap()
            .unwrap();
        let scope = (recipient, host);
        assert!(matches!(
            ledger.discard_remote_enrollment(
                &authority,
                initial,
                execution,
                scope,
                [23; 32],
                || true
            ),
            Err(Error::ApprovalMismatch),
        ));
        assert!(matches!(
            ledger.discard_remote_enrollment(
                &authority,
                initial,
                execution,
                scope,
                fingerprint,
                || false
            ),
            Err(Error::Authority(_)),
        ));
        assert_eq!(
            ledger.pending_remote_fingerprint(recipient, host).unwrap(),
            Some(fingerprint)
        );
        ledger
            .discard_remote_enrollment(&authority, initial, execution, scope, fingerprint, || true)
            .unwrap();
        assert_eq!(
            ledger.pending_remote_fingerprint(recipient, host).unwrap(),
            None
        );
        ledger
            .stage_remote_authorized(&authority, initial, execution, &proof, host, || true)
            .unwrap();
        authority.cancel_enrollment(initial).unwrap();
        drop(proof);
        drop(ledger);

        let mut ledger = Ledger::open(&dir.path(), ledger_key()).unwrap();
        assert!(matches!(
            ledger.current(recipient.record_id),
            Err(Error::MissingCredential)
        ));
        assert!(ledger.test_audit_payloads().unwrap().is_empty());
        assert!(matches!(
            ledger.pending_remote_fingerprint(recipient, [9; 32]),
            Err(Error::Authentication)
        ));
        let fingerprint = ledger
            .pending_remote_fingerprint(recipient, host)
            .unwrap()
            .unwrap();
        let (retry, _cancel) = authority
            .begin_enrollment(deadline, execution, VAULT)
            .unwrap();
        assert!(matches!(
            ledger.promote_remote_enrollment(
                &authority,
                retry,
                execution,
                (recipient, host),
                |_| Ok(false),
                || true
            ),
            Err(Error::ApprovalMismatch),
        ));
        ledger
            .promote_remote_enrollment(
                &authority,
                retry,
                execution,
                (recipient, host),
                |staged| Ok(staged.record.enrolled()?.binding() == fingerprint),
                || true,
            )
            .unwrap();
        assert_eq!(ledger.current(recipient.record_id).unwrap().counter, 11);
        assert_eq!(
            ledger.pending_remote_fingerprint(recipient, host).unwrap(),
            None
        );
        assert_eq!(ledger.test_audit_payloads().unwrap().len(), 1);
    }

    #[test]
    fn shared_enrollment_verifies_fresh_possession_and_commits_initial_record_once() {
        use crate::auth::registration::{EnrollmentError, PendingSharedEnrollment, Request};
        use std::{cell::Cell, time::Instant};
        use vault_protocol::sharing::enrollment::Status;

        let dir = Scratch::new();
        let ledger = Ledger::create(&dir.path(), ledger_key()).unwrap();
        ledger
            .connection
            .execute_batch("DROP TABLE app_review_requests; DROP TABLE host_enrollment_attempts; DROP TABLE hosted_share_denials; PRAGMA user_version=14;")
            .unwrap();
        drop(ledger);
        let mut ledger = Ledger::open(&dir.path(), ledger_key()).unwrap();
        let (signing, _) = enrollment(10);
        let public_key = signing.verifying_key().to_sec1_point(false);
        let creation = Request::new(RP, READER.principal, "Recipient", [8; 32]).unwrap();
        let deadline = Instant::now() + Duration::from_secs(30);
        let prepare = |recipient, deadline| {
            PendingSharedEnrollment::from_attestation(
                recipient,
                &creation,
                CREDENTIAL,
                public_key.as_bytes().try_into().unwrap(),
                10,
                vault_protocol::SessionId([9; 16]),
                deadline,
            )
        };
        let confirm = |pending: PendingSharedEnrollment, request: &AssertionRequest, counter| {
            let capture = capture_assertion(&signing, request, counter);
            pending.confirm(SharedAssertion {
                credential: &capture.credential_id,
                authenticator_data: &capture.authenticator_data,
                signature: &capture.signature,
            })
        };

        assert!(matches!(
            prepare(READER, Instant::now()),
            Err(EnrollmentError::Expired)
        ));
        assert!(matches!(
            prepare(
                RecipientIdentity {
                    principal: PrincipalId([22; 16]),
                    ..READER
                },
                deadline
            ),
            Err(EnrollmentError::InvalidScope)
        ));
        let pending = prepare(READER, deadline).unwrap();
        let stale = AssertionRequest::new(
            RP,
            CREDENTIAL,
            creation.challenge(),
            pending.request().prf_input(),
        )
        .unwrap();
        assert!(matches!(
            confirm(pending, &stale, 11),
            Err(EnrollmentError::Assertion(verify::Error::InvalidSignature))
        ));
        let current = |counter| {
            let pending = prepare(READER, deadline).unwrap();
            let request = AssertionRequest::new(
                RP,
                CREDENTIAL,
                pending.request().challenge(),
                pending.request().prf_input(),
            )
            .unwrap();
            confirm(pending, &request, counter)
        };
        assert!(matches!(
            current(10),
            Err(EnrollmentError::Assertion(
                verify::Error::CounterDidNotAdvance
            ))
        ));
        let staged = prepare(READER, deadline).unwrap();
        let request = staged
            .host_record()
            .0
            .enrolled()
            .unwrap()
            .request(staged.request().challenge())
            .unwrap();
        ledger.stage_host_enrollment(&staged, || true).unwrap();
        let active = Cell::new(true);
        assert!(matches!(
            ledger.enroll_shared_recipient(confirm(staged, &request, 11).unwrap(), || active
                .replace(false)),
            Err(Error::ApprovalMismatch)
        ));
        assert!(matches!(
            ledger.current(READER.record_id),
            Err(Error::MissingCredential)
        ));
        assert!(ledger.test_audit_payloads().unwrap().is_empty());

        let earlier = prepare(READER, deadline).unwrap();
        let earlier_fingerprint = earlier.host_record().0.enrolled().unwrap().binding();
        let earlier_request = earlier
            .host_record()
            .0
            .enrolled()
            .unwrap()
            .request(earlier.request().challenge())
            .unwrap();
        ledger.stage_host_enrollment(&earlier, || true).unwrap();
        drop(ledger);
        let mut ledger = Ledger::open(&dir.path(), ledger_key()).unwrap();
        assert!(matches!(
            ledger.resolve_host_enrollment(READER, earlier_fingerprint, || false),
            Err(Error::ApprovalMismatch),
        ));
        assert_eq!(
            ledger
                .resolve_host_enrollment(READER, earlier_fingerprint, || true)
                .unwrap(),
            Status::Retry,
        );
        assert!(matches!(
            ledger
                .enroll_shared_recipient(confirm(earlier, &earlier_request, 11).unwrap(), || true),
            Err(Error::ApprovalMismatch),
        ));
        assert!(ledger.test_audit_payloads().unwrap().is_empty());

        let staged = prepare(READER, deadline).unwrap();
        let request = staged
            .host_record()
            .0
            .enrolled()
            .unwrap()
            .request(staged.request().challenge())
            .unwrap();
        ledger.stage_host_enrollment(&staged, || true).unwrap();
        assert_eq!(
            ledger
                .resolve_host_enrollment(READER, earlier_fingerprint, || true)
                .unwrap(),
            Status::Retry,
        );
        let confirmed = confirm(staged, &request, 11).unwrap();
        let fingerprint = confirmed.record.enrolled().unwrap().binding();
        let used = confirmed.challenge;
        assert_eq!(
            ledger.enroll_shared_recipient(confirmed, || true).unwrap(),
            READER
        );
        drop(ledger);

        let mut ledger = Ledger::open(&dir.path(), ledger_key()).unwrap();
        let (.., state) = read(&ledger.connection, &ledger.key, READER.record_id).unwrap();
        assert_eq!(state.last_challenge, Some(used));
        assert_eq!(state.counter, 11);
        assert_eq!(ledger.test_audit_payloads().unwrap().len(), 1);

        assert_eq!(
            ledger
                .resolve_host_enrollment(READER, fingerprint, || true)
                .unwrap(),
            Status::Committed,
        );
        assert!(matches!(
            ledger.resolve_host_enrollment(READER, earlier_fingerprint, || true),
            Err(Error::ApprovalMismatch),
        ));
        let authority = Coordinator::new([4; 8], 1, Vec::new());
        ledger.revoke(&authority, READER.record_id).unwrap();
        assert!(matches!(
            ledger.stage_host_enrollment(&prepare(READER, deadline).unwrap(), || true),
            Err(Error::ExistingCredential),
        ));
        assert!(matches!(
            ledger.resolve_host_enrollment(READER, fingerprint, || true),
            Err(Error::ApprovalMismatch),
        ));
        assert!(matches!(
            ledger.current(READER.record_id),
            Err(Error::Revoked)
        ));
    }

    #[test]
    fn initial_enrollment_requires_explicit_scope_and_rolls_back_on_revocation() {
        use crate::auth::registration::{PendingEnrollment, Request};
        use crate::sessions::RevokeReason;
        use std::collections::BTreeSet;
        use vault_protocol::ProfileId;

        let dir = Scratch::new();
        let mut ledger = Ledger::create(&dir.path(), ledger_key()).unwrap();
        let authority = Coordinator::with_enrollment_grants(
            [2; 8],
            1,
            Vec::new(),
            BTreeSet::from([(READER.principal, VAULT)]),
        );
        let execution = ExecutionIdentity {
            principal: READER.principal,
            logon: 8,
            windows_session: 12,
            process_instance: [9; 16],
            profile: ProfileId([10; 16]),
        };
        let deadline = authority.now() + 60_000;
        assert!(matches!(
            authority.begin_enrollment(deadline, execution, VaultId([99; 16])),
            Err(coordinator::Error::Denied(_))
        ));
        let (signing, _) = enrollment(10);
        let confirm = |attempt: EnrollmentAttempt, credential| {
            let creation =
                Request::new(RP, execution.principal, "Owner", attempt.challenge).unwrap();
            let point = signing.verifying_key().to_sec1_point(false);
            let pending = PendingEnrollment::from_attestation(
                attempt.vault,
                &creation,
                credential,
                point.as_bytes().try_into().unwrap(),
                0,
            )
            .unwrap();
            let capture = capture_assertion(&signing, pending.request(), 1);
            pending.confirm(capture).unwrap()
        };
        let (attempt, cancellation) = authority
            .begin_enrollment(deadline, execution, VAULT)
            .unwrap();
        assert!(
            authority
                .require_enrollment(
                    attempt,
                    ExecutionIdentity {
                        logon: 9,
                        ..execution
                    },
                )
                .is_err()
        );
        authority
            .revoke_for_lifecycle(Some(99), RevokeReason::WorkstationLocked)
            .unwrap();
        authority.require_enrollment(attempt, execution).unwrap();
        let confirmed = confirm(attempt, CREDENTIAL);
        let uncommitted = confirmed.recipient();
        let result = ledger.enroll_authorized(&authority, attempt, execution, confirmed, || {
            authority
                .revoke_for_lifecycle(Some(12), RevokeReason::WorkstationLocked)
                .unwrap();
            true
        });
        assert!(matches!(
            result,
            Err(Error::Authority(coordinator::Error::UnknownSession))
        ));
        assert_eq!(
            cancellation.wait_timeout(Duration::ZERO),
            Ok(RevokeReason::WorkstationLocked)
        );
        assert!(matches!(
            ledger.current(uncommitted.record_id),
            Err(Error::MissingCredential)
        ));
        assert!(ledger.test_audit_payloads().unwrap().is_empty());

        let (attempt, _cancellation) = authority
            .begin_enrollment(deadline, execution, VAULT)
            .unwrap();
        let confirmed = confirm(attempt, CREDENTIAL);
        let enrolled = ledger
            .enroll_authorized(&authority, attempt, execution, confirmed, || true)
            .unwrap();
        assert_eq!(
            ledger
                .current(enrolled.recipient().record_id)
                .unwrap()
                .counter,
            1
        );
        assert!(authority.require_enrollment(attempt, execution).is_err());
        let (another, _cancellation) = authority
            .begin_enrollment(deadline, execution, VAULT)
            .unwrap();
        let wrong_attempt = confirm(attempt, b"different synthetic credential");
        assert!(matches!(
            ledger.enroll_authorized(&authority, another, execution, wrong_attempt, || true),
            Err(Error::ApprovalMismatch)
        ));
        let second = confirm(another, b"different synthetic credential");
        assert!(matches!(
            ledger.enroll_authorized(&authority, another, execution, second, || true),
            Err(Error::ExistingCredential)
        ));
        let entries = ledger.test_audit_payloads().unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0][..16], attempt.session.0);
        assert_eq!(entries[0][16..32], enrolled.recipient().record_id);
        assert_eq!(entries[0][32..48], execution.principal.0);
        assert_eq!(entries[0][48..64], [0; 16]);
        assert_eq!(entries[0][72], 6);
    }

    #[test]
    fn initial_collection_setup_survives_a_failed_source_and_rejects_substitution() {
        use crate::coordinator::SetupScope;
        use crate::documents::provision::{self, FirstDocument};
        use vault_core::storage::{envelope::recovery::PackageKey, sqlite::Store};
        use vault_protocol::ResourceId;

        let dir = Scratch::new();
        let (signing, record) = enrollment(10);
        let mut ledger = Ledger::create(&dir.path(), ledger_key()).unwrap();
        ledger.insert(record).unwrap();
        ledger
            .connection
            .execute_batch(
                "DROP TABLE app_review_requests; DROP TABLE folder_migration; DROP TABLE collection_setup; DROP TABLE database_audit; DROP TABLE database_audit_head; DROP TABLE export_receipts; DROP TABLE pending_remote_enrollments; DROP TABLE host_enrollment_attempts; DROP TABLE hosted_share_denials; PRAGMA user_version=4;",
            )
            .unwrap();
        drop(ledger);
        let mut ledger = Ledger::open(&dir.path(), ledger_key()).unwrap();
        let collection = CollectionIdentity {
            vault: VAULT,
            collection: [32; 16],
            key_id: [33; 16],
        };
        let recovery = RecipientIdentity {
            kind: RecipientKind::Recovery,
            record_id: [34; 16],
            key_id: [35; 16],
            ..READER
        };
        let unlock = PackageKey::generate().unwrap();
        let package = unlock
            .unlock(recovery, &unlock.create(recovery).unwrap())
            .unwrap();
        let path = dir.0.join("pending.db");
        let mut store = Store::create(&path, collection).unwrap();
        let document = || FirstDocument {
            collection,
            resource: ResourceId([36; 16]),
            name: "initial.txt",
            length: 4,
            sha256: Sha256::digest(b"data").into(),
        };
        let scope = SetupScope {
            collection,
            credential: READER.record_id,
            recovery,
            inventory: document().inventory(),
        };
        assert_eq!(
            ledger.first_import_status(scope, READER.principal).unwrap(),
            CollectionImportStatus::NoSetupRecord
        );
        let authorize = |ledger: &mut Ledger, step: u8, recipient: RecipientIdentity| {
            let challenge = [step; 32];
            let current = ledger.current(recipient.record_id).unwrap();
            let proof = make_proof(&signing, &current, challenge, u32::from(step));
            ledger.accept(challenge, proof).unwrap()
        };
        let proof = authorize(&mut ledger, 1, READER);
        assert!(matches!(
            provision::prepare_and_import_first(
                &mut ledger,
                &mut store,
                proof,
                &package,
                document(),
                b"oops".as_slice(),
            ),
            Err(provision::Error::ContentMismatch)
        ));
        let setup = ledger.collection_setup(collection).unwrap().unwrap();
        assert!(ledger.collection_recovery(collection).unwrap().is_none());
        drop(ledger);
        drop(store);

        let mut ledger = Ledger::open(&dir.path(), ledger_key()).unwrap();
        let mut store = Store::open(&path, collection).unwrap();
        assert!(ledger.collection_setup(collection).unwrap().as_ref() == Some(&setup));
        assert_eq!(
            ledger.first_import_status(scope, READER.principal).unwrap(),
            CollectionImportStatus::RetryRequired
        );
        let other = RecipientIdentity {
            record_id: [37; 16],
            key_id: [38; 16],
            ..READER
        };
        ledger
            .insert(
                EnrollmentRecord::new(
                    other,
                    RP,
                    b"second synthetic key",
                    signing
                        .verifying_key()
                        .to_sec1_point(false)
                        .as_bytes()
                        .try_into()
                        .unwrap(),
                    PRF_INPUT,
                )
                .unwrap(),
            )
            .unwrap();
        let proof = authorize(&mut ledger, 2, other);
        assert!(matches!(
            provision::prepare_and_import_first(
                &mut ledger,
                &mut store,
                proof,
                &package,
                document(),
                b"data".as_slice(),
            ),
            Err(provision::Error::Ledger(Error::CollectionSetupConflict))
        ));
        let proof = authorize(&mut ledger, 3, READER);
        assert!(matches!(
            provision::prepare_and_import_first(
                &mut ledger,
                &mut store,
                proof,
                &package,
                FirstDocument {
                    name: "different.txt",
                    ..document()
                },
                b"data".as_slice(),
            ),
            Err(provision::Error::Ledger(Error::CollectionSetupConflict))
        ));
        ledger
            .connection
            .execute_batch(
                "CREATE TEMP TRIGGER fail_receipt_publication BEFORE INSERT ON approval_resources
             BEGIN SELECT RAISE(ABORT, 'synthetic interruption'); END;",
            )
            .unwrap();
        let proof = authorize(&mut ledger, 4, READER);
        assert!(matches!(
            provision::prepare_and_import_first(
                &mut ledger,
                &mut store,
                proof,
                &package,
                document(),
                b"data".as_slice()
            ),
            Err(provision::Error::Ledger(Error::Sqlite(_)))
        ));
        assert_eq!(
            ledger.first_import_status(scope, READER.principal).unwrap(),
            CollectionImportStatus::RetryRequired
        );
        ledger
            .connection
            .execute_batch("DROP TRIGGER fail_receipt_publication;")
            .unwrap();
        let proof = authorize(&mut ledger, 5, READER);
        let first = provision::prepare_and_import_first(
            &mut ledger,
            &mut store,
            proof,
            &package,
            document(),
            io::empty(),
        )
        .unwrap();
        assert_eq!(
            ledger.first_import_status(scope, READER.principal).unwrap(),
            CollectionImportStatus::Committed(first.version)
        );
        let collection_key = package
            .recipient_key()
            .unwrap_collection(collection, &setup.recovery.envelope)
            .unwrap();
        let next_root = vault_core::storage::manifest::ManifestId {
            revision: [99; 16],
            ..first.head.root
        };
        let entries = store
            .read_directory(&collection_key, first.head.root)
            .unwrap();
        store
            .stage_directory(&collection_key, next_root, &entries)
            .unwrap();
        let next_commit = store
            .prepare(&collection_key, Some(first.head), next_root)
            .unwrap();
        let later_head = store.publish(next_commit).unwrap();
        ledger
            .connection
            .execute_batch(
                "DROP TABLE app_review_requests; DROP TABLE folder_migration; ALTER TABLE collection_setup DROP COLUMN completion; DROP TABLE database_audit; DROP TABLE database_audit_head; DROP TABLE export_receipts; DROP TABLE pending_remote_enrollments; DROP TABLE host_enrollment_attempts; DROP TABLE hosted_share_denials; PRAGMA user_version=5;",
            )
            .unwrap();
        drop(ledger);
        let mut ledger = Ledger::open(&dir.path(), ledger_key()).unwrap();
        assert_eq!(
            ledger.first_import_status(scope, READER.principal).unwrap(),
            CollectionImportStatus::RetryRequired
        );
        assert!(
            ledger
                .resource(document().resource, READER.record_id)
                .is_ok()
        );
        let proof = authorize(&mut ledger, 6, READER);
        let resumed = provision::prepare_and_import_first(
            &mut ledger,
            &mut store,
            proof,
            &package,
            document(),
            io::empty(),
        )
        .unwrap();
        assert_eq!(first, resumed);
        assert_eq!(store.head(&collection_key).unwrap(), Some(later_head));
        assert!(ledger.collection_recovery(collection).unwrap().is_some());
        drop(ledger);
        let ledger = Ledger::open(&dir.path(), ledger_key()).unwrap();
        assert_eq!(
            ledger.first_import_status(scope, READER.principal).unwrap(),
            CollectionImportStatus::Committed(first.version)
        );
        assert!(matches!(
            ledger.first_import_status(
                SetupScope {
                    inventory: [0; 32],
                    ..scope
                },
                READER.principal
            ),
            Err(Error::CollectionSetupConflict)
        ));
        ledger
            .connection
            .execute(
                "UPDATE collection_setup SET completion=zeroblob(length(completion))",
                [],
            )
            .unwrap();
        assert!(matches!(
            ledger.first_import_status(scope, READER.principal),
            Err(Error::Authentication | Error::InvalidRecord)
        ));
    }

    #[test]
    fn authorized_setup_binds_the_proof_and_cancels_root_publication() {
        use std::{collections::BTreeSet, io::Read};

        use crate::{
            coordinator::SetupScope,
            documents::provision::{self, FirstDocument, SetupAuthorization},
            sessions::RevokeReason,
        };
        use vault_core::storage::{envelope::recovery::PackageKey, sqlite::Store};
        use vault_protocol::{ProfileId, ResourceId};

        struct LockDuringRead<'a> {
            authority: &'a Coordinator,
            session: u32,
            bytes: &'a [u8],
        }

        impl Read for LockDuringRead<'_> {
            fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
                self.authority
                    .revoke_for_lifecycle(Some(self.session), RevokeReason::WorkstationLocked)
                    .unwrap();
                self.bytes.read(output)
            }
        }

        let dir = Scratch::new();
        let (signing, record) = enrollment(10);
        let mut ledger = Ledger::create(&dir.path(), ledger_key()).unwrap();
        ledger.insert(record).unwrap();
        let collection = CollectionIdentity {
            vault: VAULT,
            collection: [41; 16],
            key_id: [42; 16],
        };
        let recovery = RecipientIdentity {
            kind: RecipientKind::Recovery,
            record_id: [43; 16],
            key_id: [44; 16],
            ..READER
        };
        let key = PackageKey::generate().unwrap();
        let package = key
            .unlock(recovery, &key.create(recovery).unwrap())
            .unwrap();
        let mut store = Store::create(&dir.0.join("authorized-setup.db"), collection).unwrap();
        let document = || FirstDocument {
            collection,
            resource: ResourceId([45; 16]),
            name: "initial.txt",
            length: 4,
            sha256: Sha256::digest(b"data").into(),
        };
        let authority = Coordinator::with_setup_grants(
            [1; 8],
            1,
            Vec::new(),
            BTreeSet::new(),
            BTreeSet::new(),
            BTreeSet::from([(READER.principal, VAULT, collection.collection)]),
        );
        let execution = ExecutionIdentity {
            principal: READER.principal,
            logon: 1,
            windows_session: 2,
            process_instance: [3; 16],
            profile: ProfileId([4; 16]),
        };
        let scope = SetupScope {
            collection,
            credential: READER.record_id,
            recovery,
            inventory: document().inventory(),
        };
        let deadline = authority.now() + 60_000;
        let different_collection = CollectionIdentity {
            collection: [99; 16],
            ..collection
        };
        assert!(matches!(
            authority.begin_setup(
                deadline,
                execution,
                SetupScope {
                    collection: different_collection,
                    ..scope
                }
            ),
            Err(coordinator::Error::Denied(_))
        ));
        let authorize = |ledger: &mut Ledger, sequence, challenge_matches| {
            let (attempt, _) = authority.begin_setup(deadline, execution, scope).unwrap();
            let challenge = if challenge_matches {
                attempt.challenge()
            } else {
                [97; 32]
            };
            let current = ledger.current(READER.record_id).unwrap();
            let proof = ledger
                .accept(
                    challenge,
                    make_proof(&signing, &current, challenge, sequence),
                )
                .unwrap();
            (
                SetupAuthorization {
                    authority: &authority,
                    attempt,
                    execution,
                },
                proof,
            )
        };

        let (authorization, proof) = authorize(&mut ledger, 1, false);
        assert!(matches!(
            provision::import_authorized(
                &mut ledger,
                &mut store,
                proof,
                &package,
                document(),
                b"data".as_slice(),
                authorization
            ),
            Err(provision::Error::InvalidBinding)
        ));
        let (authorization, proof) = authorize(&mut ledger, 2, true);
        assert!(matches!(
            provision::import_authorized(
                &mut ledger,
                &mut store,
                proof,
                &package,
                FirstDocument {
                    name: "other.txt",
                    ..document()
                },
                b"data".as_slice(),
                authorization
            ),
            Err(provision::Error::InvalidBinding)
        ));
        assert!(ledger.collection_setup(collection).unwrap().is_none());

        let (authorization, proof) = authorize(&mut ledger, 3, true);
        let source = LockDuringRead {
            authority: &authority,
            session: execution.windows_session,
            bytes: b"data",
        };
        assert!(matches!(
            provision::import_authorized(
                &mut ledger,
                &mut store,
                proof,
                &package,
                document(),
                source,
                authorization
            ),
            Err(provision::Error::Authority(_))
        ));
        let setup = ledger.collection_setup(collection).unwrap().unwrap();
        let collection_key = package
            .recipient_key()
            .unwrap_collection(collection, &setup.recovery.envelope)
            .unwrap();
        assert!(store.head(&collection_key).unwrap().is_none());
        assert!(matches!(
            ledger.resource(document().resource, READER.record_id),
            Err(Error::MissingResource)
        ));

        let (authorization, proof) = authorize(&mut ledger, 4, true);
        let saved = provision::import_authorized(
            &mut ledger,
            &mut store,
            proof,
            &package,
            document(),
            b"data".as_slice(),
            authorization,
        )
        .unwrap();
        assert_eq!(store.head(&collection_key).unwrap(), Some(saved.head));
        assert!(
            ledger
                .resource(document().resource, READER.record_id)
                .is_ok()
        );
        assert!(
            authority
                .require_setup(authorization.attempt, execution)
                .is_err()
        );
    }

    #[test]
    fn dedicated_root_publishes_without_a_file_catalog_entry() {
        use std::collections::BTreeSet;

        use crate::documents::{
            import::{self, Request},
            migration::StageError,
            provision::{ConfiguredImport, SetupAuthorization, initialize_empty_root},
        };
        use vault_core::storage::{envelope::recovery::PackageKey, manifest::Name, sqlite::Store};
        use vault_protocol::{Operation, ProfileId, RequestId, ResourceId, SessionId};

        let dir = Scratch::new();
        let (signing, enrollment) = enrollment(10);
        let mut ledger = Ledger::create(&dir.path(), ledger_key()).unwrap();
        ledger.insert(enrollment).unwrap();
        let collection = CollectionIdentity {
            vault: VAULT,
            collection: [41; 16],
            key_id: [42; 16],
        };
        let configured = ConfiguredImport {
            operator: READER.principal,
            collection,
            credential: READER.record_id,
            recovery: RecipientIdentity {
                kind: RecipientKind::Recovery,
                record_id: [43; 16],
                key_id: [44; 16],
                ..READER
            },
            resource: ResourceId([45; 16]),
            name: Name::new("initial.txt").unwrap(),
            length: 4,
            sha256: Sha256::digest(b"data").into(),
        };
        let package_key = PackageKey::generate().unwrap();
        let package = package_key
            .unlock(
                configured.recovery,
                &package_key.create(configured.recovery).unwrap(),
            )
            .unwrap();
        let path = dir.0.join("empty-root.db");
        let mut store = Store::create(&path, collection).unwrap();
        let authority = Coordinator::with_setup_grants(
            [1; 8],
            3,
            vec![vault_core::policy::Grant {
                principal: READER.principal,
                vault: VAULT,
                resources: vec![configured.resource],
                operations: vec![Operation::BrowseMetadata, Operation::Create],
            }],
            BTreeSet::new(),
            BTreeSet::new(),
            BTreeSet::from([(READER.principal, VAULT, collection.collection)]),
        );
        let execution = ExecutionIdentity {
            principal: READER.principal,
            logon: 1,
            windows_session: 2,
            process_instance: [3; 16],
            profile: ProfileId([4; 16]),
        };
        let scope = configured.empty_root_scope().unwrap();
        let publish = |ledger: &mut Ledger, store: &mut Store, scope, sequence| {
            let (attempt, _) = authority
                .begin_setup(authority.now() + 60_000, execution, scope)
                .unwrap();
            let challenge = attempt.challenge();
            let current = ledger.current(READER.record_id).unwrap();
            let proof = ledger
                .accept(
                    challenge,
                    make_proof(&signing, &current, challenge, sequence),
                )
                .unwrap();
            let result = initialize_empty_root(
                ledger,
                store,
                proof,
                &package,
                &configured,
                SetupAuthorization {
                    authority: &authority,
                    attempt,
                    execution,
                },
                (&|_| Ok(u64::MAX), 0),
            );
            authority.cancel_setup(attempt).unwrap();
            result
        };

        assert!(matches!(
            publish(&mut ledger, &mut store, configured.scope(), 1),
            Err(StageError::InvalidBinding)
        ));
        assert!(!ledger.folder_is_published(scope).unwrap());
        let head = publish(&mut ledger, &mut store, scope, 2).unwrap();
        assert_eq!(head.sequence, 1);
        assert!(ledger.folder_is_published(scope).unwrap());
        assert!(matches!(
            ledger.resource(configured.resource, READER.record_id),
            Err(Error::MissingResource)
        ));
        let recovery = ledger.collection_recovery(collection).unwrap().unwrap();
        let key = package
            .recipient_key()
            .unwrap_collection(collection, &recovery.envelope)
            .unwrap();
        assert!(store.read_directory(&key, head.root).unwrap().is_empty());
        drop(ledger);
        drop(store);

        let mut ledger = Ledger::open(&dir.path(), ledger_key()).unwrap();
        let mut store = Store::open(&path, collection).unwrap();
        assert_eq!(publish(&mut ledger, &mut store, scope, 3).unwrap(), head);
        assert_eq!(store.head(&key).unwrap(), Some(head));

        #[cfg(windows)]
        {
            use crate::documents::approval::{FolderBinding, PreparedFolder, PresenceObservation};
            use vault_protocol::folder;

            assert!(
                ledger
                    .published_folder_envelope(configured.scope(), READER.principal)
                    .is_err()
            );
            assert!(
                ledger
                    .published_folder_envelope(scope, PrincipalId([88; 16]))
                    .is_err()
            );
            let resources = ledger
                .dedicated_folder_resources(
                    scope,
                    READER.principal,
                    configured.resource,
                    &[configured.resource],
                    &[],
                )
                .unwrap()
                .unwrap();
            let presence = crate::sessions::PresenceProfile::ConnectionMonitored;
            let attempt = authority
                .begin_folder_metadata_authentication(
                    u64::MAX,
                    crate::coordinator::ApprovalIntent {
                        execution,
                        vault: VAULT,
                        resources: vec![configured.resource],
                        operations: vec![Operation::BrowseMetadata],
                        credential: READER.record_id,
                        presence_profile: presence,
                        expires_at: u64::MAX,
                    },
                )
                .unwrap();
            let current = ledger.current(READER.record_id).unwrap();
            let mut worker = PreparedFolder::verify(
                &authority,
                execution,
                FolderBinding {
                    session: attempt.session,
                    vault: VAULT,
                    resources,
                    migrated_path: None,
                    navigation_only: false,
                    mapped_children: Default::default(),
                    store: Store::open(&path, collection).unwrap(),
                },
                &mut ledger,
                make_proof(&signing, &current, attempt.challenge, 4),
                PresenceObservation {
                    session: attempt.session,
                    recipient: READER,
                    profile: presence,
                    valid_until: u64::MAX,
                },
            )
            .unwrap()
            .for_explorer(true)
            .activate(&authority)
            .unwrap();
            let request = folder::Request {
                id: RequestId([16; 16]),
                session: attempt.session,
                after: None,
                include_navigation: true,
                include_child_request: true,
                include_children: true,
                include_dates: true,
            };
            let list = |worker: &mut crate::documents::folder::SessionFolder| {
                let mut reply = Vec::new();
                worker
                    .dispatch(&authority, execution, &request.encode().unwrap(), |frame| {
                        reply.extend_from_slice(frame);
                        Ok::<_, ()>(())
                    })
                    .unwrap();
                reply
            };
            let reply = list(&mut worker);
            let page = folder::decode_reply(request, &reply).unwrap().unwrap();
            assert!(page.files.is_empty() && page.children.is_empty());
            let mut copy_scope = Vec::new();
            worker
                .dispatch_root_copy_scope(&authority, execution, request.id, |frame| {
                    copy_scope.extend_from_slice(frame);
                    Ok::<_, ()>(())
                })
                .unwrap()
                .unwrap();
            assert_eq!(
                copy_scope,
                folder::explorer::root_copy_scope_reply(request.id, VAULT, configured.resource)
            );
            let mut copy_destination = Vec::new();
            worker
                .dispatch_copy_destination(&authority, execution, request.id, |frame| {
                    copy_destination.extend_from_slice(frame);
                    Ok::<_, ()>(())
                })
                .unwrap()
                .unwrap();
            assert_eq!(
                copy_destination,
                folder::explorer::copy_destination_reply(request.id, VAULT, attempt.session)
            );
            let desktop = ExecutionIdentity {
                process_instance: [91; 16],
                ..execution
            };
            let offered = authority
                .explorer_copy_destination(desktop, attempt.session, VAULT, READER.record_id)
                .unwrap();
            assert_eq!(offered.anchor(), configured.resource);
            assert!(offered.directories.is_empty());
            let other_logon = ExecutionIdentity {
                logon: execution.logon + 1,
                ..desktop
            };
            assert!(
                authority
                    .explorer_copy_destination(
                        other_logon,
                        attempt.session,
                        VAULT,
                        READER.record_id
                    )
                    .is_err()
            );
            authority
                .revoke(attempt.session, crate::sessions::RevokeReason::KeyRemoved)
                .unwrap();
            assert!(
                authority
                    .explorer_copy_destination(desktop, attempt.session, VAULT, READER.record_id)
                    .is_err()
            );
            let reply = list(&mut worker);
            assert!(matches!(
                folder::decode_reply(request, &reply),
                Ok(Err(folder::Failure::AccessDenied))
            ));
            assert!(matches!(
                worker.dispatch_root_copy_scope(
                    &authority,
                    execution,
                    request.id,
                    |_| Ok::<_, ()>(())
                ),
                Err(folder::Failure::AccessDenied)
            ));
        }

        let (destination, initial) = ledger
            .dedicated_copy_target(
                &configured,
                READER.principal,
                READER.record_id,
                configured.resource,
            )
            .unwrap()
            .unwrap();
        assert_eq!(initial, head.root);
        assert!(destination.directories.is_empty());
        let contents = b"test";
        let name = Name::new("extensionless").unwrap();
        let mut copy = Request {
            session: SessionId([0; 16]),
            scope: crate::coordinator::FileImportScope {
                collection,
                anchor: configured.resource,
                resource: ResourceId([46; 16]),
                inventory: [0; 32],
            },
            directories: &destination.directories,
            dedicated_root: Some(initial),
            name: &name,
            length: contents.len() as u64,
            sha256: Sha256::digest(contents).into(),
        };
        copy.scope.inventory = copy.inventory();
        let presence = crate::sessions::PresenceProfile::ConnectionMonitored;
        let attempt = authority
            .begin_file_import_authentication(
                u64::MAX,
                crate::coordinator::ApprovalIntent {
                    execution,
                    vault: VAULT,
                    resources: vec![configured.resource],
                    operations: vec![Operation::Create],
                    credential: READER.record_id,
                    presence_profile: presence,
                    expires_at: u64::MAX,
                },
                copy.scope,
            )
            .unwrap();
        let evidence = crate::coordinator::AuthenticationEvidence {
            challenge: attempt.challenge,
            credential: READER.record_id,
            execution,
            presence_profile: presence,
            presence_valid_until: u64::MAX,
        };
        authority
            .validate_file_import_approval(attempt.session, &evidence, copy.scope)
            .unwrap();
        authority.activate(attempt.session, evidence).unwrap();
        copy.session = attempt.session;
        let receipt = file_imports::Binding {
            ticket: RequestId([50; 16]),
            owner: export_receipts::ReceiptOwner {
                principal: READER.principal,
                logon: execution.logon,
                windows_session: execution.windows_session,
                logon_started: 123,
            },
            credential: READER.record_id,
            scope: copy.scope,
        };
        let next = import::import_copy(
            &authority,
            &mut store,
            &key,
            execution,
            copy,
            contents.as_slice(),
            || Ok(()),
            |fingerprint, version| {
                ledger
                    .prepare_file_import(
                        receipt,
                        &[],
                        Name::new(name.as_str()).unwrap(),
                        fingerprint,
                        version,
                        Some(&configured),
                    )
                    .map_err(|error| io::Error::other(format!("{error:?}")))
            },
        )
        .unwrap();
        assert!(
            ledger
                .resource(receipt.scope.resource, READER.record_id)
                .is_err()
        );
        drop(ledger);
        let mut ledger = Ledger::open(&dir.path(), ledger_key()).unwrap();
        assert!(ledger.reconcile_file_import(receipt, &path, None).is_err());
        assert_eq!(
            ledger
                .reconcile_file_import(receipt, &path, Some(&configured))
                .unwrap(),
            Some(next.version)
        );
        assert_eq!(
            ledger
                .resource(receipt.scope.resource, READER.record_id)
                .unwrap()
                .name
                .as_str(),
            name.as_str()
        );
        let entries = store.read_directory(&key, next.head.root).unwrap();
        let [entry] = entries.as_slice() else {
            panic!("expected just the copied file")
        };
        let mut imported = Vec::new();
        store
            .read_object(&key, &entry.target, &mut imported)
            .unwrap();
        assert_eq!(imported, contents);
        assert_eq!(publish(&mut ledger, &mut store, scope, 5).unwrap(), head);
        assert_eq!(store.head(&key).unwrap(), Some(next.head));

        // Reserve two routes under one exact commit. A prepared root cannot
        // make either catalog entry visible before the commit is durable.
        use crate::documents::migration::{StagedSubtree, StagedSubtreeFile};
        use vault_core::storage::manifest::{Entry, ManifestId, Target};
        let tree = ManifestId {
            directory: [71; 16],
            revision: [72; 16],
        };
        let appended = ManifestId {
            revision: [73; 16],
            ..head.root
        };
        let staged = StagedSubtree {
            root: tree,
            files: (74..=75)
                .map(|number| StagedSubtreeFile {
                    resource: ResourceId([number; 16]),
                    version: vault_protocol::VersionId([number + 2; 16]),
                    directories: vec![tree.directory],
                    name: Name::new(&format!("file-{number}")).unwrap(),
                })
                .collect(),
        };
        let group = file_imports::Binding {
            ticket: RequestId([78; 16]),
            scope: crate::coordinator::FileImportScope {
                resource: ResourceId([79; 16]),
                inventory: [80; 32],
                ..receipt.scope
            },
            ..receipt
        };
        let mut parent = store.read_directory(&key, next.head.root).unwrap();
        let write = store.begin_version_write().unwrap();
        let mut child = Vec::new();
        for file in &staged.files {
            child.push(Entry {
                name: Name::new(file.name.as_str()).unwrap(),
                target: write
                    .stage_object(&key, file.resource, file.version, 1, &b"a"[..])
                    .unwrap(),
            });
        }
        parent.push(Entry {
            name: Name::new("tree").unwrap(),
            target: Target::Directory(tree),
        });
        parent.sort_by(|left, right| left.name.as_str().cmp(right.name.as_str()));
        write.stage_directory(&key, tree, &child).unwrap();
        write.stage_directory(&key, appended, &parent).unwrap();
        let prepared = write.prepare(&key, next.head, appended).unwrap();
        ledger
            .prepare_folder_copy(group, &configured, &[], prepared.fingerprint(), &staged)
            .unwrap();
        ledger
            .prepare_folder_copy(group, &configured, &[], prepared.fingerprint(), &staged)
            .unwrap();
        assert_eq!(
            ledger
                .reconcile_folder_copy(group, &configured, &path)
                .unwrap(),
            None
        );
        assert!(
            staged
                .files
                .iter()
                .all(|file| ledger.resource(file.resource, READER.record_id).is_err())
        );
        write.publish(prepared).unwrap();
        drop(ledger);
        let ledger = Ledger::open(&dir.path(), ledger_key()).unwrap();
        let foreign = file_imports::Binding {
            owner: export_receipts::ReceiptOwner {
                logon_started: 456,
                ..group.owner
            },
            ..group
        };
        assert!(
            ledger
                .folder_copy_binding(group.ticket, foreign.owner)
                .is_err()
        );
        let group = ledger
            .folder_copy_binding(group.ticket, group.owner)
            .unwrap()
            .unwrap();
        assert!(
            ledger
                .reconcile_folder_copy(foreign, &configured, &path)
                .is_err()
        );
        let removed = staged.files[1].resource;
        let body: Vec<u8> = ledger
            .connection
            .query_row(
                "SELECT body FROM folder_copy_files WHERE resource=?1",
                [removed.0],
                |row| row.get(0),
            )
            .unwrap();
        ledger
            .connection
            .execute(
                "DELETE FROM folder_copy_files WHERE resource=?1",
                [removed.0],
            )
            .unwrap();
        assert!(
            ledger
                .reconcile_folder_copy(group, &configured, &path)
                .is_err()
        );
        assert!(
            staged
                .files
                .iter()
                .all(|file| ledger.resource(file.resource, READER.record_id).is_err())
        );
        ledger
            .connection
            .execute(
                "INSERT INTO folder_copy_files VALUES (?1,?2,?3)",
                params![removed.0, group.ticket.0, body],
            )
            .unwrap();
        assert_eq!(
            ledger
                .reconcile_folder_copy(group, &configured, &path)
                .unwrap(),
            Some(2)
        );
        assert_eq!(
            ledger
                .reconcile_folder_copy(group, &configured, &path)
                .unwrap(),
            Some(2)
        );
        for file in &staged.files {
            let route = ledger.resource(file.resource, READER.record_id).unwrap();
            assert_eq!(route.name.as_str(), file.name.as_str());
            assert_eq!(route.directories, file.directories);
        }
        let mut batch = vec![configured.resource];
        batch.extend(staged.files.iter().map(|file| file.resource));
        batch.sort_unstable();
        assert!(
            ledger
                .dedicated_folder_resources(
                    scope,
                    READER.principal,
                    configured.resource,
                    &batch,
                    &[]
                )
                .is_err()
        );
        let selected = ledger
            .dedicated_folder_resources(
                scope,
                READER.principal,
                configured.resource,
                &batch,
                &[tree.directory],
            )
            .unwrap()
            .unwrap();
        assert_eq!(selected.granted_ids(), batch);
        assert_eq!(selected.directories, [tree.directory]);

        authority
            .revoke(attempt.session, crate::sessions::RevokeReason::KeyRemoved)
            .unwrap();
        let nested_name = Name::new("nested-copy").unwrap();
        let nested_route = [tree.directory];
        let mut copy = Request {
            session: SessionId([0; 16]),
            scope: crate::coordinator::FileImportScope {
                resource: ResourceId([81; 16]),
                ..receipt.scope
            },
            directories: &nested_route,
            dedicated_root: Some(initial),
            name: &nested_name,
            length: contents.len() as u64,
            sha256: Sha256::digest(contents).into(),
        };
        copy.scope.inventory = copy.inventory();
        let attempt = authority
            .begin_file_import_authentication(
                u64::MAX,
                crate::coordinator::ApprovalIntent {
                    execution,
                    vault: VAULT,
                    resources: vec![configured.resource],
                    operations: vec![Operation::Create],
                    credential: READER.record_id,
                    presence_profile: presence,
                    expires_at: u64::MAX,
                },
                copy.scope,
            )
            .unwrap();
        let evidence = crate::coordinator::AuthenticationEvidence {
            challenge: attempt.challenge,
            credential: READER.record_id,
            execution,
            presence_profile: presence,
            presence_valid_until: u64::MAX,
        };
        authority
            .validate_file_import_approval(attempt.session, &evidence, copy.scope)
            .unwrap();
        authority.activate(attempt.session, evidence).unwrap();
        copy.session = attempt.session;
        let nested_receipt = file_imports::Binding {
            ticket: RequestId([82; 16]),
            scope: copy.scope,
            ..receipt
        };
        let saved = import::import_copy(
            &authority,
            &mut store,
            &key,
            execution,
            copy,
            contents.as_slice(),
            || Ok(()),
            |fingerprint, version| {
                ledger
                    .prepare_file_import(
                        nested_receipt,
                        &nested_route,
                        Name::new(nested_name.as_str()).unwrap(),
                        fingerprint,
                        version,
                        Some(&configured),
                    )
                    .map_err(|error| io::Error::other(format!("{error:?}")))?;
                assert_eq!(
                    ledger
                        .reconcile_file_import(nested_receipt, &path, Some(&configured))
                        .unwrap(),
                    None
                );
                Ok(())
            },
        )
        .unwrap();
        drop(ledger);
        let ledger = Ledger::open(&dir.path(), ledger_key()).unwrap();
        assert_eq!(
            ledger
                .reconcile_file_import(nested_receipt, &path, Some(&configured))
                .unwrap(),
            Some(saved.version)
        );
        assert_eq!(
            ledger
                .verify_file_copy_owner(nested_receipt, READER.record_id)
                .unwrap(),
            nested_route
        );
    }

    #[test]
    fn folder_checkpoint_reopens_using_the_same_key_and_verified_tree() {
        use std::{cell::Cell, collections::BTreeSet};

        use crate::{
            coordinator::SetupScope,
            documents::{
                migration::{
                    self, Entry, FileSource, Folder, FolderSource, Inventory, Item,
                    MigrationApproval, SourceIdentity, StageError,
                },
                provision::SetupAuthorization,
            },
        };
        use vault_core::storage::{
            envelope::recovery::PackageKey,
            manifest::{Name, Target},
            sqlite::Store,
        };
        use vault_protocol::ProfileId;

        struct Source {
            opened: Cell<usize>,
        }

        impl FolderSource for Source {
            type Error = ();
            type Reader = &'static [u8];

            fn open_file(&self, _: FileSource<'_>) -> Result<Self::Reader, Self::Error> {
                self.opened.set(self.opened.get() + 1);
                Ok(b"contents")
            }

            fn rescan(&self, current: &dyn Fn() -> bool) -> Result<Inventory, Self::Error> {
                assert!(current());
                Ok(inventory(b"contents"))
            }
        }

        fn inventory(contents: &[u8]) -> Inventory {
            let identity = |number| SourceIdentity {
                volume: 1,
                file: [number; 16],
            };
            let file = |name, number| Entry {
                name: Name::new(name).unwrap(),
                item: Item::File {
                    identity: identity(number),
                    access_digest: Some([number; 32]),
                    length: contents.len() as u64,
                    sha256: Sha256::digest(contents).into(),
                },
            };
            Inventory::new(Folder {
                identity: identity(1),
                access_digest: Some([1; 32]),
                entries: vec![
                    file("a.txt", 2),
                    Entry {
                        name: Name::new("folder").unwrap(),
                        item: Item::Folder(Folder {
                            identity: identity(3),
                            access_digest: Some([3; 32]),
                            entries: vec![file("b.txt", 4)],
                        }),
                    },
                ],
            })
            .unwrap()
        }

        let dir = Scratch::new();
        let (signing, enrollment) = enrollment(10);
        let mut ledger = Ledger::create(&dir.path(), ledger_key()).unwrap();
        ledger.insert(enrollment).unwrap();
        ledger
            .connection
            .execute_batch("DROP TABLE app_review_requests; DROP TABLE folder_migration; DROP TABLE database_audit; DROP TABLE database_audit_head; DROP TABLE export_receipts; DROP TABLE pending_remote_enrollments; DROP TABLE host_enrollment_attempts; DROP TABLE hosted_share_denials; PRAGMA user_version=6;")
            .unwrap();
        drop(ledger);
        let mut ledger = Ledger::open(&dir.path(), ledger_key()).unwrap();
        let collection = CollectionIdentity {
            vault: VAULT,
            collection: [31; 16],
            key_id: [32; 16],
        };
        let recovery = RecipientIdentity {
            kind: RecipientKind::Recovery,
            record_id: [33; 16],
            key_id: [34; 16],
            ..READER
        };
        let path = dir.0.join("folder-migration.db");
        let mut store = Store::create(&path, collection).unwrap();
        let source = Source {
            opened: Cell::new(0),
        };
        let key = PackageKey::generate().unwrap();
        let package = key
            .unlock(recovery, &key.create(recovery).unwrap())
            .unwrap();
        let authority = Coordinator::with_setup_grants(
            [1; 8],
            1,
            Vec::new(),
            BTreeSet::new(),
            BTreeSet::new(),
            BTreeSet::from([(READER.principal, VAULT, collection.collection)]),
        );
        let execution = ExecutionIdentity {
            principal: READER.principal,
            logon: 1,
            windows_session: 2,
            process_instance: [3; 16],
            profile: ProfileId([4; 16]),
        };
        let mut resources = migration::ResourceMap::default();
        let mapped = vault_protocol::ResourceId([0x55; 16]);
        resources.insert("folder\\b.txt", mapped).unwrap();
        let run =
            |ledger: &mut Ledger, store: &mut Store, inventory: &Inventory, counter, publish| {
                let scope = SetupScope {
                    collection,
                    credential: READER.record_id,
                    recovery,
                    inventory: inventory.fingerprint(),
                };
                let (attempt, _cancel) = authority
                    .begin_setup(authority.now() + 60_000, execution, scope)
                    .unwrap();
                let current = ledger.current(READER.record_id).unwrap();
                let proof = make_proof(&signing, &current, attempt.challenge(), counter);
                let accepted = ledger.accept(attempt.challenge(), proof).unwrap();
                let approval = MigrationApproval {
                    authorization: SetupAuthorization {
                        authority: &authority,
                        attempt,
                        execution,
                    },
                    package: &package,
                    available_space: &|_| Ok(u64::MAX),
                    reserve_bytes: 4096,
                    resources: &resources,
                    file_verified: &|| {},
                };
                let result = if publish {
                    migration::migrate_folder(ledger, store, accepted, inventory, &source, approval)
                        .map(|head| head.root)
                } else {
                    migration::stage_or_resume_folder(
                        ledger, store, accepted, inventory, &source, approval,
                    )
                };
                authority.cancel_setup(attempt).unwrap();
                result
            };

        let approved = inventory(b"contents");
        let scope = SetupScope {
            collection,
            credential: READER.record_id,
            recovery,
            inventory: resources.checkpoint_binding(approved.fingerprint()),
        };
        let status = |ledger: &Ledger| ledger.folder_migration_status(scope, READER.principal);
        assert_eq!(
            status(&ledger).unwrap(),
            FolderMigrationStatus::NoCheckpoint
        );
        assert!(!ledger.folder_is_published(scope).unwrap());
        ledger.connection.execute_batch("CREATE TEMP TRIGGER fail_checkpoint BEFORE UPDATE ON folder_migration BEGIN SELECT RAISE(ABORT, 'synthetic interruption'); END;").unwrap();
        assert!(matches!(
            run(&mut ledger, &mut store, &approved, 1, false),
            Err(StageError::Ledger(Error::Sqlite(_)))
        ));
        assert_eq!(source.opened.get(), 2);
        let pending = ledger.folder_checkpoint(collection).unwrap().unwrap();
        assert!(pending.root.is_none());
        assert_eq!(
            status(&ledger).unwrap(),
            FolderMigrationStatus::RetryRequired
        );
        drop(ledger);
        drop(store);

        let mut ledger = Ledger::open(&dir.path(), ledger_key()).unwrap();
        let mut store = Store::open(&path, collection).unwrap();
        assert!(matches!(
            run(&mut ledger, &mut store, &inventory(b"modified"), 2, false),
            Err(StageError::Ledger(Error::CollectionSetupConflict))
        ));
        let root = run(&mut ledger, &mut store, &approved, 3, false).unwrap();
        assert_eq!(source.opened.get(), 2);
        let completed = ledger.folder_checkpoint(collection).unwrap().unwrap();
        assert!(completed.setup == pending.setup);
        assert_eq!(completed.root, Some(root));
        assert_eq!(
            status(&ledger).unwrap(),
            FolderMigrationStatus::StagedVerified
        );
        let quota = store.quota_usage().unwrap();
        drop(ledger);
        drop(store);

        let mut ledger = Ledger::open(&dir.path(), ledger_key()).unwrap();
        let mut store = Store::open(&path, collection).unwrap();
        assert_eq!(
            run(&mut ledger, &mut store, &approved, 4, false).unwrap(),
            root
        );
        assert_eq!(source.opened.get(), 2);
        assert_eq!(store.quota_usage().unwrap(), quota);
        let collection_key = package
            .recipient_key()
            .unwrap_collection(collection, &completed.setup.recovery.envelope)
            .unwrap();
        assert!(store.head(&collection_key).unwrap().is_none());
        assert!(matches!(
            ledger.initialize_collection_setup(collection, &completed.setup),
            Err(Error::CollectionSetupConflict)
        ));
        let entries = store.read_directory(&collection_key, root).unwrap();
        let Target::File { object: top, .. } = entries[0].target else {
            panic!("expected top-level file");
        };
        let Target::Directory(child) = entries[1].target else {
            panic!("expected nested directory");
        };
        let entries = store.read_directory(&collection_key, child).unwrap();
        let Target::File { object: nested, .. } = entries[0].target else {
            panic!("expected nested file");
        };
        assert_eq!(nested, mapped);
        ledger
            .connection
            .execute_batch(
                "CREATE TEMP TRIGGER fail_migration_catalog BEFORE INSERT ON approval_resources
             WHEN (SELECT count(*) FROM approval_resources) > 0
             BEGIN SELECT RAISE(ABORT, 'synthetic interruption'); END;",
            )
            .unwrap();
        assert!(matches!(
            run(&mut ledger, &mut store, &approved, 5, true),
            Err(StageError::Ledger(Error::Sqlite(_)))
        ));
        let published_head = store.head(&collection_key).unwrap().unwrap();
        assert_eq!(published_head.root, root);
        let published_quota = store.quota_usage().unwrap();
        assert_eq!(published_quota.objects, quota.objects);
        assert!(published_quota.manifests.used < quota.manifests.used);
        assert_eq!(
            status(&ledger).unwrap(),
            FolderMigrationStatus::StagedVerified
        );
        assert!(!ledger.folder_is_published(scope).unwrap());
        assert!(
            !ledger
                .folder_checkpoint(collection)
                .unwrap()
                .unwrap()
                .published
        );
        assert!(ledger.collection_recovery(collection).unwrap().is_none());
        for id in [top, nested] {
            assert!(matches!(
                ledger.resource(id, READER.record_id),
                Err(Error::MissingResource)
            ));
        }
        drop(ledger);
        drop(store);

        let mut ledger = Ledger::open(&dir.path(), ledger_key()).unwrap();
        let mut store = Store::open(&path, collection).unwrap();
        assert_eq!(
            run(&mut ledger, &mut store, &approved, 6, true).unwrap(),
            root
        );
        assert!(
            ledger
                .folder_checkpoint(collection)
                .unwrap()
                .unwrap()
                .published
        );
        assert!(ledger.collection_recovery(collection).unwrap() == Some(completed.setup.recovery));
        let catalog = ledger.resource(nested, READER.record_id).unwrap();
        assert_eq!(catalog.directories, [child.directory]);
        assert_eq!(catalog.name.as_str(), "b.txt");
        assert!(
            ledger
                .resource(top, READER.record_id)
                .unwrap()
                .directories
                .is_empty()
        );
        assert_eq!(
            run(&mut ledger, &mut store, &approved, 7, true).unwrap(),
            root
        );
        assert_eq!(store.head(&collection_key).unwrap(), Some(published_head));
        assert_eq!(source.opened.get(), 2);
        let reopened = Ledger::open(&dir.path(), ledger_key()).unwrap();
        assert_eq!(
            status(&reopened).unwrap(),
            FolderMigrationStatus::Published(root)
        );
        assert!(reopened.folder_is_published(scope).unwrap());
        assert!(matches!(
            reopened.folder_is_published(SetupScope {
                inventory: [0; 32],
                ..scope
            }),
            Err(Error::CollectionSetupConflict)
        ));
        assert!(matches!(
            reopened.folder_migration_status(
                SetupScope {
                    inventory: approved.fingerprint(),
                    ..scope
                },
                READER.principal
            ),
            Err(Error::CollectionSetupConflict)
        ));
        assert!(matches!(
            reopened.folder_migration_status(
                SetupScope {
                    inventory: inventory(b"modified").fingerprint(),
                    ..scope
                },
                READER.principal
            ),
            Err(Error::CollectionSetupConflict)
        ));
        assert!(matches!(
            reopened.folder_migration_status(scope, PrincipalId([0x44; 16])),
            Err(Error::ApprovalMismatch)
        ));
        drop(reopened);
        let envelope: Vec<u8> = ledger
            .connection
            .query_row(
                "SELECT body FROM collection_recovery WHERE collection=?1 AND key_id=?2",
                params![scope.collection.collection, scope.collection.key_id],
                |row| row.get(0),
            )
            .unwrap();
        ledger
            .connection
            .execute(
                "DELETE FROM collection_recovery WHERE collection=?1 AND key_id=?2",
                params![scope.collection.collection, scope.collection.key_id],
            )
            .unwrap();
        assert!(matches!(status(&ledger), Err(Error::InvalidRecord)));
        ledger
            .connection
            .execute(
                "INSERT INTO collection_recovery(collection,key_id,body) VALUES(?1,?2,?3)",
                params![
                    scope.collection.collection,
                    scope.collection.key_id,
                    envelope
                ],
            )
            .unwrap();
        ledger
            .connection
            .execute(
                "UPDATE folder_migration SET body=zeroblob(length(body))",
                [],
            )
            .unwrap();
        assert!(matches!(
            run(&mut ledger, &mut store, &approved, 8, true),
            Err(StageError::Ledger(
                Error::InvalidRecord | Error::Authentication
            ))
        ));
    }

    #[test]
    fn first_document_is_verified_before_publication_and_catalog_can_resume() {
        use crate::documents::provision::{self, InitialDocument};
        use vault_core::storage::{envelope::recovery::PackageKey, sqlite::Store};
        use vault_protocol::ResourceId;

        let dir = Scratch::new();
        let (signing, record) = enrollment(10);
        let mut ledger = Ledger::create(&dir.path(), ledger_key()).unwrap();
        ledger.insert(record).unwrap();
        let scope = CollectionIdentity {
            vault: VAULT,
            collection: [40; 16],
            key_id: [41; 16],
        };
        let key = CollectionKey::generate(scope).unwrap();
        let recovery_identity = RecipientIdentity {
            kind: RecipientKind::Recovery,
            record_id: [42; 16],
            key_id: [43; 16],
            ..READER
        };
        let unlock_key = PackageKey::generate().unwrap();
        let package = unlock_key.create(recovery_identity).unwrap();
        let recovery = unlock_key.unlock(recovery_identity, &package).unwrap();
        let hw = RecipientKey::from_verified_prf(READER, Zeroizing::new([7; 32])).unwrap();
        let hw_envelope = hw.wrap_collection(&key).unwrap();
        let recovery_envelope = recovery.recipient_key().wrap_collection(&key).unwrap();
        let wrong_recovery_envelope = recovery
            .recipient_key()
            .wrap_collection(&CollectionKey::generate(scope).unwrap())
            .unwrap();
        let resource = ResourceId([44; 16]);
        let data = b"\x00\xffnthetic source";
        let document = InitialDocument {
            collection: scope,
            resource,
            name: "initial",
            length: data.len() as u64,
            sha256: Sha256::digest(data).into(),
            credential_envelope: &hw_envelope,
            recovery_envelope: &recovery_envelope,
        };
        let path = dir.0.join("store.db");
        let mut store = Store::create(&path, scope).unwrap();
        let accept = |ledger: &mut Ledger, sequence: u8| {
            let challenge = [sequence; 32];
            let current = ledger.current(READER.record_id).unwrap();
            let proof = make_proof(&signing, &current, challenge, u32::from(sequence));
            ledger.accept(challenge, proof).unwrap()
        };

        let proof = accept(&mut ledger, 1);
        assert!(matches!(
            provision::import_first(
                &mut ledger,
                &mut store,
                proof,
                &recovery,
                document,
                b"changed content!".as_slice(),
            ),
            Err(provision::Error::ContentMismatch)
        ));
        let proof = accept(&mut ledger, 2);
        assert!(matches!(
            provision::import_first(
                &mut ledger,
                &mut store,
                proof,
                &recovery,
                InitialDocument {
                    recovery_envelope: &wrong_recovery_envelope,
                    ..document
                },
                data.as_slice(),
            ),
            Err(provision::Error::Storage(_))
        ));
        assert_eq!(store.head(&key).unwrap(), None);
        assert!(matches!(
            ledger.resource(resource, READER.record_id),
            Err(Error::MissingResource)
        ));

        assert!(ledger.collection_recovery(scope).unwrap().is_none());
        ledger
            .connection
            .execute_batch(
                "CREATE TEMP TRIGGER unavailable_recovery BEFORE INSERT ON collection_recovery
             BEGIN SELECT RAISE(ABORT, 'synthetic interruption'); END;",
            )
            .unwrap();
        let proof = accept(&mut ledger, 3);
        assert!(matches!(
            provision::import_first(
                &mut ledger,
                &mut store,
                proof,
                &recovery,
                document,
                data.as_slice(),
            ),
            Err(provision::Error::Ledger(Error::Sqlite(_)))
        ));
        assert_eq!(store.head(&key).unwrap(), None);
        ledger
            .connection
            .execute_batch("DROP TRIGGER unavailable_recovery;")
            .unwrap();

        ledger
            .connection
            .execute_batch(
                "CREATE TEMP TRIGGER unavailable_catalog BEFORE INSERT ON approval_resources
             BEGIN SELECT RAISE(ABORT, 'synthetic interruption'); END;",
            )
            .unwrap();
        let proof = accept(&mut ledger, 4);
        assert!(matches!(
            provision::import_first(
                &mut ledger,
                &mut store,
                proof,
                &recovery,
                document,
                data.as_slice()
            ),
            Err(provision::Error::Ledger(Error::Sqlite(_)))
        ));
        let published = store.head(&key).unwrap().unwrap();
        assert!(matches!(
            ledger.resource(resource, READER.record_id),
            Err(Error::MissingResource)
        ));
        drop(store);
        drop(ledger);

        let mut ledger = Ledger::open(&dir.path(), ledger_key()).unwrap();
        let mut store = Store::open(&path, scope).unwrap();
        let recovery_record = CollectionRecoveryRecord {
            recipient: recovery_identity,
            envelope: recovery_envelope,
        };
        assert!(ledger.collection_recovery(scope).unwrap() == Some(recovery_record));
        assert!(matches!(
            ledger.initialize_collection_recovery(
                scope,
                CollectionRecoveryRecord {
                    envelope: wrong_recovery_envelope,
                    ..recovery_record
                },
                None,
            ),
            Err(Error::RecoveryBindingConflict)
        ));
        let proof = accept(&mut ledger, 5);
        let saved = provision::import_first(
            &mut ledger,
            &mut store,
            proof,
            &recovery,
            document,
            io::empty(),
        )
        .unwrap();
        assert_eq!(saved.head, published);
        let entry = ledger.resource(resource, READER.record_id).unwrap();
        assert_eq!(entry.name.as_str(), "initial");
        assert_eq!(entry.envelope, hw_envelope);
        let proof = accept(&mut ledger, 6);
        assert_eq!(
            provision::import_first(
                &mut ledger,
                &mut store,
                proof,
                &recovery,
                document,
                io::empty()
            )
            .unwrap(),
            saved,
        );
        let proof = accept(&mut ledger, 7);
        assert!(matches!(
            provision::import_first(
                &mut ledger,
                &mut store,
                proof,
                &recovery,
                InitialDocument {
                    name: "different.txt",
                    ..document
                },
                io::empty(),
            ),
            Err(provision::Error::CatalogConflict)
        ));
        assert_eq!(store.head(&key).unwrap(), Some(published));
        let substituted = CollectionIdentity {
            key_id: [99; 16],
            ..scope
        };
        ledger
            .connection
            .execute(
                "UPDATE collection_recovery SET key_id=?1",
                [substituted.key_id.as_slice()],
            )
            .unwrap();
        assert!(matches!(
            ledger.collection_recovery(substituted),
            Err(Error::Authentication)
        ));
    }

    #[test]
    fn recovery_can_replace_a_credential_with_no_remaining_routes() {
        use recovery::{RecoveryStatus, Replacement};
        use vault_core::storage::envelope::recovery::PackageKey;

        let dir = Scratch::new();
        let (_, original) = enrollment(10);
        let mut ledger = Ledger::create(&dir.path(), ledger_key()).unwrap();
        ledger.insert(original).unwrap();
        let recovery = RecipientIdentity {
            kind: RecipientKind::Recovery,
            principal: PrincipalId([0x21; 16]),
            record_id: [0x22; 16],
            key_id: [0x23; 16],
            ..READER
        };
        let unlock = PackageKey::generate().unwrap();
        let encrypted = unlock.create(recovery).unwrap();
        let package = unlock.unlock(recovery, &encrypted).unwrap();
        assert!(
            ledger
                .recovery_collections(READER.record_id, READER.principal, recovery)
                .unwrap()
                .is_empty()
        );
        let (signing, mut new) = enrollment(11);
        new.recipient.record_id = [0x24; 16];
        new.recipient.key_id = [0x25; 16];
        new.credential_id = b"synthetic replacement with no routes".to_vec();
        let replacement = new.recipient.record_id;
        let current = CurrentEnrollment {
            credential: new.enrolled().unwrap(),
            counter: 0,
        };
        let authority = Coordinator::new([1; 8], 1, Vec::new());
        ledger.revoke(&authority, READER.record_id).unwrap();
        let challenge = [0x26; 32];
        ledger
            .replace_locked(
                Replacement {
                    lost: READER.record_id,
                    operator: READER.principal,
                    expected_recovery: recovery,
                    collections: &[],
                    challenge,
                },
                &package,
                new,
                make_proof(&signing, &current, challenge, 1),
            )
            .unwrap();
        assert_eq!(
            ledger
                .recovery_status(READER.record_id, READER.principal, recovery)
                .unwrap(),
            RecoveryStatus::Replaced(replacement),
        );
        assert!(
            ledger
                .recovery_collections(replacement, READER.principal, recovery)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn recovery_replaces_a_tombstone_atomically_and_requires_a_fresh_assertion() {
        use std::{collections::BTreeSet, time::Duration};

        use crate::auth::registration::{PendingEnrollment, Request};
        use crate::{
            coordinator::ApprovalIntent,
            sessions::{PresenceProfile, RevokeReason},
        };
        use recovery::{CollectionRecovery, RecoveryStatus, RecoveryStore, Replacement};
        use vault_core::policy::Grant;
        use vault_core::storage::{
            envelope::recovery::PackageKey,
            manifest::{Entry, ManifestId, Name},
            object::VersionId,
            sqlite::Store,
        };
        use vault_protocol::{Operation, ProfileId, ResourceId};

        let dir = Scratch::new();
        let (_, original) = enrollment(10);
        let mut ledger = Ledger::create(&dir.path(), ledger_key()).unwrap();
        ledger.insert(original).unwrap();
        let collection = CollectionIdentity {
            vault: VAULT,
            collection: [51; 16],
            key_id: [52; 16],
        };
        let key = CollectionKey::generate(collection).unwrap();
        let recovery_identity = RecipientIdentity {
            kind: RecipientKind::Recovery,
            principal: PrincipalId([53; 16]),
            record_id: [54; 16],
            key_id: [55; 16],
            ..READER
        };
        let unlock = PackageKey::generate().unwrap();
        let encrypted = unlock.create(recovery_identity).unwrap();
        let package = crate::auth::recovery_media::read_verified(
            encrypted.as_slice(),
            &unlock,
            recovery_identity,
        )
        .unwrap();
        let envelope = package.recipient_key().wrap_collection(&key).unwrap();
        let mut store = Store::create(&dir.0.join("store.db"), collection).unwrap();
        let old_key = RecipientKey::from_verified_prf(READER, Zeroizing::new([8; 32])).unwrap();
        let mut entries = Vec::new();
        let documents = [
            (ResourceId([0; 16]), "a.txt"),
            (ResourceId([57; 16]), "b.txt"),
        ];
        for (resource, name) in documents {
            entries.push(Entry {
                name: Name::new(name).unwrap(),
                target: store
                    .stage_object(&key, resource, VersionId([58; 16]), 1, b"x".as_slice())
                    .unwrap(),
            });
            ledger
                .set_resource(
                    resource,
                    READER.record_id,
                    catalog::Resource {
                        name: Name::new(name).unwrap(),
                        directories: Vec::new(),
                        collection,
                        envelope: old_key.wrap_collection(&key).unwrap(),
                    },
                )
                .unwrap();
        }
        let root = ManifestId {
            directory: [59; 16],
            revision: [60; 16],
        };
        store.stage_directory(&key, root, &entries).unwrap();
        let commit = store.prepare(&key, None, root).unwrap();
        let head = store.publish(commit).unwrap();
        ledger
            .connection
            .execute_batch("DROP TABLE app_review_requests; DROP TABLE credential_replacements; DROP TABLE collection_recovery; DROP TABLE folder_migration; DROP TABLE collection_setup; DROP TABLE database_audit; DROP TABLE database_audit_head; DROP TABLE export_receipts; DROP TABLE pending_remote_enrollments; DROP TABLE host_enrollment_attempts; DROP TABLE hosted_share_denials; PRAGMA user_version=2;")
            .unwrap();
        drop(ledger);
        let mut ledger = Ledger::open(&dir.path(), ledger_key()).unwrap();

        let new_id = RecipientIdentity {
            record_id: [61; 16],
            key_id: [62; 16],
            ..READER
        };
        let signing = SigningKey::from_slice(&[11; 32]).unwrap();
        let replacement = EnrollmentRecord::new(
            new_id,
            RP,
            b"synthetic replacement credential",
            signing
                .verifying_key()
                .to_sec1_point(false)
                .as_bytes()
                .try_into()
                .unwrap(),
            [63; 32],
        )
        .unwrap();
        let initial = CurrentEnrollment {
            credential: replacement.enrolled().unwrap(),
            counter: 0,
        };
        let scopes = [CollectionRecovery {
            collection,
            envelope,
            store: &store,
        }];
        let request = |challenge| Replacement {
            lost: READER.record_id,
            operator: PrincipalId([64; 16]),
            expected_recovery: recovery_identity,
            collections: &scopes,
            challenge,
        };
        let attempt = |ledger: &mut Ledger, seq| {
            ledger.replace_locked(
                request([seq; 32]),
                &package,
                replacement.clone(),
                make_proof(&signing, &initial, [seq; 32], 1),
            )
        };

        assert_eq!(
            ledger
                .reconcile_credential(READER.principal, READER.record_id)
                .unwrap(),
            Some(READER.record_id)
        );
        assert!(matches!(
            ledger.reconcile_credential(PrincipalId([65; 16]), READER.record_id),
            Err(Error::ApprovalMismatch)
        ));
        assert!(matches!(
            attempt(&mut ledger, 1),
            Err(Error::RecoveryNotLocked)
        ));
        let authority = Coordinator::new([1; 8], 1, Vec::new());
        ledger.revoke(&authority, READER.record_id).unwrap();
        ledger
            .connection
            .execute_batch(
                "CREATE TEMP TRIGGER audit_unavailable BEFORE INSERT ON credential_replacements
             BEGIN SELECT RAISE(ABORT, 'synthetic interruption'); END;",
            )
            .unwrap();
        assert!(matches!(attempt(&mut ledger, 2), Err(Error::Sqlite(_))));
        drop(ledger);

        let mut ledger = Ledger::open(&dir.path(), ledger_key()).unwrap();
        assert!(matches!(
            ledger.current(READER.record_id),
            Err(Error::Revoked)
        ));
        assert!(matches!(
            ledger.current(new_id.record_id),
            Err(Error::MissingCredential)
        ));
        let new_rows: i64 = ledger
            .connection
            .query_row(
                "SELECT count(*) FROM approval_resources WHERE credential=?1",
                [new_id.record_id.as_slice()],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(new_rows, 0);
        assert_eq!(
            ledger
                .reconcile_credential(READER.principal, READER.record_id)
                .unwrap(),
            None
        );
        assert_eq!(ledger.replacement_for(READER.record_id).unwrap(), None);
        let wrong_unlock = PackageKey::generate().unwrap();
        let wrong = wrong_unlock
            .unlock(
                recovery_identity,
                &wrong_unlock.create(recovery_identity).unwrap(),
            )
            .unwrap();
        assert!(matches!(
            ledger.replace_locked(
                request([3; 32]),
                &wrong,
                replacement.clone(),
                make_proof(&signing, &initial, [3; 32], 1)
            ),
            Err(Error::Authentication)
        ));
        let stores = [RecoveryStore {
            collection,
            store: &store,
        }];
        let prepare_confirmed = |signing: &SigningKey, challenge| {
            let creation = Request::new(RP, READER.principal, "Owner", challenge).unwrap();
            let pending = PendingEnrollment::from_attestation(
                VAULT,
                &creation,
                b"synthetic second replacement",
                signing
                    .verifying_key()
                    .to_sec1_point(false)
                    .as_bytes()
                    .try_into()
                    .unwrap(),
                0,
            )
            .unwrap();
            let capture = capture_assertion(signing, pending.request(), 1);
            pending.confirm(capture).unwrap()
        };
        let recorded_request = |lost, challenge| Replacement {
            lost,
            operator: PrincipalId([64; 16]),
            expected_recovery: recovery_identity,
            collections: &stores,
            challenge,
        };
        assert!(matches!(
            ledger.replace_from_records(
                recorded_request(READER.record_id, [7; 32]),
                &package,
                prepare_confirmed(&signing, [7; 32]),
            ),
            Err(Error::MissingRecoveryBinding)
        ));
        ledger
            .initialize_collection_recovery(
                collection,
                CollectionRecoveryRecord {
                    recipient: recovery_identity,
                    envelope,
                },
                None,
            )
            .unwrap();
        assert_eq!(
            ledger
                .recovery_collections(READER.record_id, READER.principal, recovery_identity)
                .unwrap(),
            [collection]
        );
        assert!(matches!(
            ledger.recovery_collections(READER.record_id, PrincipalId([99; 16]), recovery_identity),
            Err(Error::ApprovalMismatch)
        ));
        assert!(matches!(
            ledger.recovery_collections(
                READER.record_id,
                READER.principal,
                RecipientIdentity {
                    key_id: [99; 16],
                    ..recovery_identity
                }
            ),
            Err(Error::RecoveryBindingConflict)
        ));
        let substitute = [CollectionRecovery {
            collection,
            envelope: package.recipient_key().wrap_collection(&key).unwrap(),
            store: &store,
        }];
        assert!(matches!(
            ledger.replace_locked(
                Replacement {
                    collections: &substitute,
                    ..request([4; 32])
                },
                &package,
                replacement.clone(),
                make_proof(&signing, &initial, [4; 32], 1),
            ),
            Err(Error::RecoveryBindingConflict)
        ));
        // Simulate a published folder restored with its original enrollment locked.
        let setup = CollectionSetup {
            credential: READER,
            credential_envelope: old_key.wrap_collection(&key).unwrap(),
            recovery: CollectionRecoveryRecord {
                recipient: recovery_identity,
                envelope,
            },
            inventory: [91; 32],
        };
        ledger
            .connection
            .execute(
                "INSERT INTO folder_migration VALUES(?1,?2,?3)",
                params![
                    collection.collection.as_slice(),
                    collection.key_id.as_slice(),
                    &[0u8][..]
                ],
            )
            .unwrap();
        folder_migration::write_root(
            &ledger.connection,
            &ledger.key,
            collection,
            &setup,
            root,
            true,
        )
        .unwrap();
        assert!(!ledger.resolves_to(READER.principal, READER.record_id, new_id.record_id));
        attempt(&mut ledger, 4).unwrap();
        // Restore and stop accept the live key for a policy naming the lost one.
        assert!(ledger.resolves_to(READER.principal, READER.record_id, new_id.record_id));
        assert!(!ledger.resolves_to(READER.principal, READER.record_id, READER.record_id));
        assert!(!ledger.resolves_to(PrincipalId([65; 16]), READER.record_id, new_id.record_id));
        // A dedicated-root folder has only a checkpoint, never a setup row.
        assert!(ledger.collection_setup(collection).unwrap().is_none());
        assert!(
            ledger
                .collection_envelope(collection, new_id)
                .unwrap()
                .is_some()
        );
        assert!(
            ledger
                .collection_envelope(collection, READER)
                .unwrap()
                .is_none()
        );
        assert!(matches!(
            ledger.recovery_collections(READER.record_id, READER.principal, recovery_identity),
            Err(Error::AlreadyReplaced)
        ));
        assert!(matches!(
            attempt(&mut ledger, 5),
            Err(Error::AlreadyReplaced)
        ));
        drop(ledger);

        let mut ledger = Ledger::open(&dir.path(), ledger_key()).unwrap();
        assert!(matches!(
            ledger.current(READER.record_id),
            Err(Error::Revoked)
        ));
        let audit = ledger.replacement_for(READER.record_id).unwrap().unwrap();
        assert_eq!(audit.replacement, new_id.record_id);
        assert_eq!(audit.operator, PrincipalId([64; 16]));
        assert_eq!(audit.recovery, recovery_identity);
        assert_eq!(
            ledger
                .reconcile_credential(READER.principal, READER.record_id)
                .unwrap(),
            Some(new_id.record_id)
        );
        assert!(matches!(
            ledger.accept([4; 32], make_proof(&signing, &initial, [4; 32], 1)),
            Err(Error::Replay)
        ));
        let current = ledger.current(new_id.record_id).unwrap();
        let fresh = ledger
            .accept([6; 32], make_proof(&signing, &current, [6; 32], 2))
            .unwrap();
        let new_key = fresh.into_recipient_key().unwrap();
        let folder = ledger.folder_checkpoint(collection).unwrap().unwrap();
        assert!(folder.published);
        assert_eq!(folder.root, Some(root));
        assert_eq!(folder.setup.credential, new_id);
        assert_eq!(folder.setup.inventory, setup.inventory);
        assert!(folder.setup.recovery == setup.recovery);
        let folder_key = new_key
            .unwrap_collection(collection, &folder.setup.credential_envelope)
            .unwrap();
        assert_eq!(store.head(&folder_key).unwrap(), Some(head));
        for (resource, name) in documents {
            assert_eq!(
                ledger
                    .resource(resource, new_id.record_id)
                    .unwrap()
                    .envelope,
                folder.setup.credential_envelope
            );
            let restored = ledger.resource(resource, new_id.record_id).unwrap();
            assert_eq!(restored.name.as_str(), name);
            let recovered = new_key
                .unwrap_collection(collection, &restored.envelope)
                .unwrap();
            assert_eq!(store.head(&recovered).unwrap(), Some(head));
        }
        let signing = SigningKey::from_slice(&[12; 32]).unwrap();
        assert!(matches!(
            ledger.replace_from_records(
                recorded_request(new_id.record_id, [8; 32]),
                &package,
                prepare_confirmed(&signing, [7; 32]),
            ),
            Err(Error::ApprovalMismatch)
        ));
        let execution = ExecutionIdentity {
            principal: PrincipalId([64; 16]),
            logon: 8,
            windows_session: 12,
            process_instance: [9; 16],
            profile: ProfileId([10; 16]),
        };
        let recovery_authority = Coordinator::with_management_grants(
            [2; 8],
            1,
            vec![Grant {
                principal: READER.principal,
                vault: VAULT,
                resources: vec![documents[0].0],
                operations: vec![Operation::View],
            }],
            BTreeSet::new(),
            // The policy still names only the first key, which was replaced.
            BTreeSet::from([(execution.principal, VAULT, READER.record_id)]),
        );
        let deadline = recovery_authority.now() + 60_000;
        for root in [new_id.record_id, [66; 16]] {
            assert!(matches!(
                recovery_authority.begin_descendant_recovery(
                    deadline,
                    execution,
                    VAULT,
                    root,
                    new_id.record_id
                ),
                Err(coordinator::Error::Denied(_))
            ));
        }
        let descendant = |ledger: &Ledger, requested| {
            ledger.recovery_descendant(
                READER.record_id,
                READER.principal,
                recovery_identity,
                requested,
            )
        };
        // Naming the replaced key must not select its live replacement.
        assert_eq!(
            descendant(&ledger, READER.record_id).unwrap(),
            Some(READER.record_id)
        );
        assert_eq!(
            descendant(&ledger, new_id.record_id).unwrap(),
            Some(new_id.record_id)
        );
        assert_eq!(descendant(&ledger, [66; 16]).unwrap(), None);
        assert!(matches!(
            ledger.recovery_descendant(
                READER.record_id,
                READER.principal,
                RecipientIdentity {
                    key_id: [99; 16],
                    ..recovery_identity
                },
                new_id.record_id
            ),
            Err(Error::RecoveryBindingConflict)
        ));
        assert!(matches!(
            ledger.recovery_descendant(
                READER.record_id,
                PrincipalId([65; 16]),
                recovery_identity,
                new_id.record_id
            ),
            Err(Error::ApprovalMismatch)
        ));
        assert!(matches!(
            recovery_authority.begin_enrollment(deadline, execution, VAULT),
            Err(coordinator::Error::Denied(_))
        ));
        let start = || {
            recovery_authority
                .begin_descendant_recovery(
                    deadline,
                    execution,
                    VAULT,
                    READER.record_id,
                    new_id.record_id,
                )
                .unwrap()
        };
        assert_eq!(
            ledger
                .recovery_status(new_id.record_id, READER.principal, recovery_identity)
                .unwrap(),
            RecoveryStatus::Unrevoked
        );
        let (cancelled, observer) = start();
        let other_process = ExecutionIdentity {
            process_instance: [99; 16],
            ..execution
        };
        assert!(
            recovery_authority
                .require_recovery(cancelled, other_process)
                .is_err()
        );
        recovery_authority
            .revoke_for_lifecycle(Some(execution.windows_session + 1), RevokeReason::Logoff)
            .unwrap();
        recovery_authority
            .require_recovery(cancelled, execution)
            .unwrap();
        recovery_authority
            .revoke_for_lifecycle(Some(execution.windows_session), RevokeReason::Logoff)
            .unwrap();
        assert_eq!(
            observer.wait_timeout(Duration::ZERO),
            Ok(RevokeReason::Logoff)
        );
        assert!(matches!(
            ledger.lock_for_recovery(
                &recovery_authority,
                cancelled,
                execution,
                &recorded_request(new_id.record_id, cancelled.challenge()),
                &package,
            ),
            Err(Error::Authority(_))
        ));
        assert!(matches!(
            ledger.replace_authorized(
                &recovery_authority,
                cancelled,
                execution,
                recorded_request(new_id.record_id, cancelled.challenge()),
                &package,
                prepare_confirmed(&signing, cancelled.challenge()),
            ),
            Err(Error::Authority(_))
        ));
        assert!(matches!(
            recovery_authority.commit_recovery(cancelled, execution, || -> Result<(), ()> {
                panic!("cancelled attempts cannot publish")
            }),
            Err(PublishError::Authority(_))
        ));

        let (failed, observer) = start();
        assert!(matches!(
            ledger.lock_for_recovery(
                &recovery_authority,
                failed,
                execution,
                &recorded_request(new_id.record_id, failed.challenge()),
                &wrong,
            ),
            Err(Error::Authentication)
        ));
        assert_eq!(
            observer.wait_timeout(Duration::ZERO),
            Ok(RevokeReason::VerificationFailed)
        );
        assert!(ledger.current(new_id.record_id).is_ok());

        let (incomplete, _observer) = start();
        let mut request = recorded_request(new_id.record_id, incomplete.challenge());
        request.collections = &[];
        assert!(matches!(
            ledger.lock_for_recovery(
                &recovery_authority,
                incomplete,
                execution,
                &request,
                &package
            ),
            Err(Error::MissingResource)
        ));
        assert!(ledger.current(new_id.record_id).is_ok());

        let pending = recovery_authority
            .begin_authentication(
                deadline,
                ApprovalIntent {
                    execution: ExecutionIdentity {
                        principal: READER.principal,
                        windows_session: 21,
                        ..execution
                    },
                    vault: VAULT,
                    resources: vec![documents[0].0],
                    operations: vec![Operation::View],
                    credential: new_id.record_id,
                    presence_profile: PresenceProfile::ConnectionMonitored,
                    expires_at: deadline,
                },
            )
            .unwrap();
        let (locked, _observer) = start();
        ledger
            .lock_for_recovery(
                &recovery_authority,
                locked,
                execution,
                &recorded_request(new_id.record_id, locked.challenge()),
                &package,
            )
            .unwrap();
        assert_eq!(
            recovery_authority.pending_cleanup().unwrap(),
            vec![(pending.session, RevokeReason::OwnerRevoked)]
        );
        recovery_authority
            .require_recovery(locked, execution)
            .unwrap();
        recovery_authority.cancel_recovery(locked).unwrap();
        drop(ledger);
        let mut ledger = Ledger::open(&dir.path(), ledger_key()).unwrap();
        assert!(matches!(
            ledger.current(new_id.record_id),
            Err(Error::Revoked)
        ));
        let before_replacement = ledger.test_audit_payloads().unwrap();
        let lock_event = before_replacement.last().unwrap();
        assert_eq!(lock_event[..16], locked.session().0);
        assert_eq!(lock_event[16..32], new_id.record_id);
        assert_eq!(lock_event[32..48], execution.principal.0);
        assert_eq!(lock_event[48..64], READER.principal.0);
        assert_eq!(lock_event[72], 9);
        assert_eq!(
            ledger
                .recovery_status(new_id.record_id, READER.principal, recovery_identity)
                .unwrap(),
            RecoveryStatus::Locked
        );
        assert_eq!(
            ledger
                .reconcile_credential(READER.principal, READER.record_id)
                .unwrap(),
            None
        );
        // A restore leaves the same state: every key in the chain is locked and
        // setup prints the first ID. That ID now reaches the last key.
        assert_eq!(
            descendant(&ledger, READER.record_id).unwrap(),
            Some(new_id.record_id)
        );
        assert_eq!(
            ledger
                .recovery_status(READER.record_id, READER.principal, recovery_identity)
                .unwrap(),
            RecoveryStatus::Locked
        );

        let (attempt, _observer) = start();
        ledger
            .lock_for_recovery(
                &recovery_authority,
                attempt,
                execution,
                &recorded_request(new_id.record_id, attempt.challenge()),
                &package,
            )
            .unwrap();
        ledger
            .connection
            .execute_batch(
                "CREATE TEMP TRIGGER reject_recovery_audit BEFORE INSERT ON database_audit
             BEGIN SELECT RAISE(ABORT, 'synthetic audit rejection'); END;",
            )
            .unwrap();
        let confirmation = prepare_confirmed(&signing, attempt.challenge());
        let rejected = confirmation.recipient();
        assert!(matches!(
            ledger.replace_authorized(
                &recovery_authority,
                attempt,
                execution,
                recorded_request(new_id.record_id, attempt.challenge()),
                &package,
                confirmation,
            ),
            Err(Error::Sqlite(_))
        ));
        assert!(matches!(
            ledger.current(rejected.record_id),
            Err(Error::MissingCredential)
        ));
        assert!(matches!(
            ledger.current(new_id.record_id),
            Err(Error::Revoked)
        ));
        assert!(ledger.replacement_for(new_id.record_id).unwrap().is_none());
        assert_eq!(ledger.test_audit_payloads().unwrap(), before_replacement);
        ledger
            .connection
            .execute_batch("DROP TRIGGER reject_recovery_audit")
            .unwrap();

        let (attempt, _observer) = start();
        ledger
            .lock_for_recovery(
                &recovery_authority,
                attempt,
                execution,
                &recorded_request(new_id.record_id, attempt.challenge()),
                &package,
            )
            .unwrap();
        let confirmation = prepare_confirmed(&signing, attempt.challenge());
        let later = confirmation.recipient();
        ledger
            .replace_authorized(
                &recovery_authority,
                attempt,
                execution,
                recorded_request(new_id.record_id, attempt.challenge()),
                &package,
                confirmation,
            )
            .unwrap();
        assert!(
            recovery_authority
                .require_recovery(attempt, execution)
                .is_err()
        );
        assert_eq!(
            ledger
                .reconcile_credential(READER.principal, READER.record_id)
                .unwrap(),
            Some(later.record_id)
        );
        drop(ledger);
        let ledger = Ledger::open(&dir.path(), ledger_key()).unwrap();
        let entries = ledger.test_audit_payloads().unwrap();
        let (replacement_event, earlier) = entries.split_last().unwrap();
        assert_eq!(earlier, before_replacement);
        assert_eq!(replacement_event[..16], attempt.session().0);
        assert_eq!(replacement_event[16..32], later.record_id);
        assert_eq!(replacement_event[32..48], execution.principal.0);
        assert_eq!(replacement_event[48..64], new_id.record_id);
        assert_eq!(replacement_event[72], 7);
        assert_eq!(
            ledger
                .recovery_status(new_id.record_id, READER.principal, recovery_identity)
                .unwrap(),
            RecoveryStatus::Replaced(later.record_id)
        );
        assert_eq!(
            ledger
                .recovery_status(READER.record_id, READER.principal, recovery_identity)
                .unwrap(),
            RecoveryStatus::Replaced(later.record_id)
        );
        // Repeating the committed request cannot select the newest key.
        assert_eq!(
            descendant(&ledger, READER.record_id).unwrap(),
            Some(READER.record_id)
        );
        assert!(matches!(
            ledger.recovery_status(
                new_id.record_id,
                READER.principal,
                RecipientIdentity {
                    key_id: [99; 16],
                    ..recovery_identity
                }
            ),
            Err(Error::RecoveryBindingConflict)
        ));
        ledger
            .connection
            .execute(
                "UPDATE credential_replacements SET body=zeroblob(length(body))",
                [],
            )
            .unwrap();
        assert!(matches!(
            ledger.reconcile_credential(READER.principal, READER.record_id),
            Err(Error::InvalidRecord | Error::Authentication)
        ));
        assert!(matches!(
            ledger.recovery_status(new_id.record_id, READER.principal, recovery_identity),
            Err(Error::InvalidRecord | Error::Authentication)
        ));
    }

    #[test]
    fn catalog_migrates_existing_enrollment_and_authenticates_resource_selection() {
        use vault_core::storage::manifest::Name;
        use vault_protocol::ResourceId;

        let dir = Scratch::new();
        let (_, enrollment) = enrollment(10);
        let mut ledger = Ledger::create(&dir.path(), ledger_key()).unwrap();
        ledger.insert(enrollment).unwrap();
        drop(ledger);

        let legacy = Connection::open(dir.path()).unwrap();
        legacy
            .execute_batch("DROP TABLE app_review_requests; DROP TABLE approval_resources; DROP TABLE credential_replacements; DROP TABLE collection_recovery; DROP TABLE folder_migration; DROP TABLE collection_setup; DROP TABLE database_audit; DROP TABLE database_audit_head; DROP TABLE export_receipts; DROP TABLE pending_remote_enrollments; DROP TABLE host_enrollment_attempts; DROP TABLE hosted_share_denials; PRAGMA user_version=1;")
            .unwrap();
        drop(legacy);

        let mut ledger = Ledger::open(&dir.path(), ledger_key()).unwrap();
        assert_eq!(ledger.current(READER.record_id).unwrap().counter, 0);
        let resource = ResourceId([12; 16]);
        let other = ResourceId([13; 16]);
        let collection = CollectionIdentity {
            vault: VAULT,
            collection: [14; 16],
            key_id: [15; 16],
        };
        let entry = |name| catalog::Resource {
            name: Name::new(name).unwrap(),
            directories: vec![[16; 16]],
            collection,
            envelope: [17; envelope::ENVELOPE_BYTES],
        };
        ledger
            .set_resource(resource, READER.record_id, entry("original.txt"))
            .unwrap();
        ledger
            .set_resource(resource, READER.record_id, entry("renamed.txt"))
            .unwrap();
        drop(ledger);

        let ledger = Ledger::open(&dir.path(), ledger_key()).unwrap();
        let result = ledger.resource(resource, READER.record_id).unwrap();
        assert_eq!(result.name.as_str(), "renamed.txt");
        assert_eq!(result.directories, [[16; 16]]);
        assert_eq!(result.collection, collection);
        assert_eq!(result.envelope, [17; envelope::ENVELOPE_BYTES]);
        assert!(
            !fs::read(dir.path())
                .unwrap()
                .windows(b"renamed.txt".len())
                .any(|bytes| bytes == b"renamed.txt")
        );
        assert!(matches!(
            ledger.resource(other, READER.record_id),
            Err(Error::MissingResource)
        ));

        let raw = Connection::open(dir.path()).unwrap();
        raw.execute(
            "INSERT INTO approval_resources
             SELECT ?1,credential,revision,body FROM approval_resources WHERE resource=?2",
            params![other.0.as_slice(), resource.0.as_slice()],
        )
        .unwrap();
        assert!(matches!(
            ledger.resource(other, READER.record_id),
            Err(Error::Authentication)
        ));
    }

    #[test]
    fn folder_approval_verifies_every_prompt_label_before_activation() {
        use crate::{
            coordinator::ApprovalIntent,
            documents::approval::{
                Error as ApprovalError, FolderBinding, PreparedFolder, PresenceObservation,
            },
            sessions::{ExecutionIdentity, PresenceProfile},
        };
        use vault_core::{
            policy::Grant,
            storage::{
                manifest::{Entry, ManifestId, Name, Target},
                sqlite::Store,
            },
        };
        use vault_protocol::{Operation, ProfileId, RequestId, ResourceId, VersionId, folder};

        let dir = Scratch::new();
        let (signing, record) = enrollment(10);
        let mut ledger = Ledger::create(&dir.path(), ledger_key()).unwrap();
        ledger.insert(record).unwrap();
        let collection = CollectionIdentity {
            vault: VAULT,
            collection: [11; 16],
            key_id: [12; 16],
        };
        let key = CollectionKey::generate(collection).unwrap();
        let recipient = RecipientKey::from_verified_prf(READER, Zeroizing::new([7; 32])).unwrap();
        let envelope = recipient.wrap_collection(&key).unwrap();
        let database = dir.0.join("folder.db");
        let mut store = Store::create(&database, collection).unwrap();
        let resources = [ResourceId([13; 16]), ResourceId([14; 16])];
        let mut entries = Vec::new();
        for (resource, name) in resources.into_iter().zip(["notes", "report"]) {
            let mut target = store
                .stage_object(&key, resource, VersionId([17; 16]), 3, &b"test"[..3])
                .unwrap();
            let Target::File { created_at, .. } = &mut target else {
                unreachable!("staged file target")
            };
            *created_at = if name == "notes" {
                std::num::NonZeroU64::new(1_738_012_620)
            } else {
                None
            };
            entries.push(Entry {
                name: Name::new(name).unwrap(),
                target,
            });
        }
        let root = ManifestId {
            directory: [15; 16],
            revision: [16; 16],
        };
        let child = ManifestId {
            directory: [21; 16],
            revision: [22; 16],
        };
        for (index, name, ids) in [
            (24, "Schedules", &[28][..]),
            (25, "Team", &[29, 30][..]),
            (26, "Private", &[31][..]),
            (27, "Unmapped", &[32][..]),
        ] {
            let nested = ManifestId {
                directory: [index; 16],
                revision: [33; 16],
            };
            let files: Vec<_> = ids
                .iter()
                .map(|&id| Entry {
                    name: Name::new(&format!("memo {id}")).unwrap(),
                    target: store
                        .stage_object(
                            &key,
                            ResourceId([id; 16]),
                            VersionId([17; 16]),
                            3,
                            &b"test"[..3],
                        )
                        .unwrap(),
                })
                .collect();
            store.stage_directory(&key, nested, &files).unwrap();
            entries.push(Entry {
                name: Name::new(name).unwrap(),
                target: Target::Directory(nested),
            });
        }
        entries.sort_by(|left, right| left.name.as_str().cmp(right.name.as_str()));
        store.stage_directory(&key, child, &entries).unwrap();
        store
            .stage_directory(
                &key,
                root,
                &[Entry {
                    name: Name::new("Planning").unwrap(),
                    target: Target::Directory(child),
                }],
            )
            .unwrap();
        let commit = store.prepare(&key, None, root).unwrap();
        store.publish(commit).unwrap();
        let execution = ExecutionIdentity {
            principal: READER.principal,
            logon: 1,
            windows_session: 2,
            process_instance: [18; 16],
            profile: ProfileId([19; 16]),
        };
        let authority = Coordinator::new(
            [20; 8],
            4,
            vec![Grant {
                principal: READER.principal,
                vault: VAULT,
                resources: resources
                    .into_iter()
                    .chain([28, 29, 32].map(|id| ResourceId([id; 16])))
                    .collect(),
                operations: vec![Operation::BrowseMetadata],
            }],
        );
        let intent = ApprovalIntent {
            execution,
            vault: VAULT,
            resources: resources.to_vec(),
            operations: vec![Operation::BrowseMetadata],
            credential: READER.record_id,
            presence_profile: PresenceProfile::ConnectionMonitored,
            expires_at: u64::MAX,
        };
        let mut prepare = |selected: &[ResourceId],
                           second_name: &str,
                           route: Option<&str>,
                           counter| {
            for (&resource, name) in resources.iter().zip(["notes", second_name]) {
                ledger
                    .set_resource(
                        resource,
                        READER.record_id,
                        catalog::Resource {
                            name: Name::new(name).unwrap(),
                            directories: vec![child.directory],
                            collection,
                            envelope,
                        },
                    )
                    .unwrap();
            }
            let attempt = authority
                .begin_folder_metadata_authentication(
                    u64::MAX,
                    ApprovalIntent {
                        resources: selected.to_vec(),
                        ..intent.clone()
                    },
                )
                .unwrap();
            let enrollment = ledger.current(READER.record_id).unwrap();
            let proof = make_proof(&signing, &enrollment, attempt.challenge, counter);
            let resolved = ledger
                .folder_resources(selected, READER.record_id, READER.principal)
                .unwrap();
            let result = PreparedFolder::verify(
                &authority,
                execution,
                FolderBinding {
                    session: attempt.session,
                    vault: VAULT,
                    resources: resolved,
                    migrated_path: route.map(str::to_owned),
                    navigation_only: false,
                    mapped_children: std::collections::BTreeMap::from([
                        (
                            "Schedules".to_owned(),
                            crate::documents::migration::FolderGrantScope::Direct(vec![[28; 16]]),
                        ),
                        (
                            "Team".to_owned(),
                            crate::documents::migration::FolderGrantScope::Direct(vec![
                                [29; 16], [30; 16],
                            ]),
                        ),
                        (
                            "Private".to_owned(),
                            crate::documents::migration::FolderGrantScope::Direct(vec![[31; 16]]),
                        ),
                        (
                            "Unconfirmed".to_owned(),
                            crate::documents::migration::FolderGrantScope::Direct(vec![[29; 16]]),
                        ),
                    ]),
                    store: Store::open(&database, collection).unwrap(),
                },
                &mut ledger,
                proof,
                PresenceObservation {
                    session: attempt.session,
                    recipient: READER,
                    profile: intent.presence_profile,
                    valid_until: u64::MAX,
                },
            );
            (attempt.session, result)
        };
        let (rejected, invalid) = prepare(&resources, "stale", Some("Planning"), 1);
        assert!(matches!(
            invalid,
            Err(ApprovalError::Document(
                crate::documents::DocumentError::InvalidLocation
            ))
        ));
        assert!(
            authority
                .validate_worker_attachment(rejected, execution)
                .is_err()
        );
        let (rejected, invalid) = prepare(&resources, "report", Some("Same-depth sibling"), 2);
        assert!(matches!(
            invalid,
            Err(ApprovalError::Document(
                crate::documents::DocumentError::InvalidLocation
            ))
        ));
        assert!(
            authority
                .validate_worker_attachment(rejected, execution)
                .is_err()
        );
        for (selected, names, counter) in [
            (&resources[..], &["notes", "report"][..], 3),
            (&resources[..1], &["notes"][..], 4),
        ] {
            let (session, valid) = prepare(selected, "report", Some("Planning"), counter);
            let mut worker = valid.unwrap().activate(&authority).unwrap();
            let request = folder::Request {
                id: RequestId([1; 16]),
                session,
                after: None,
                include_navigation: true,
                include_child_request: true,
                include_children: true,
                include_dates: true,
            };
            let mut response = Vec::new();
            worker
                .dispatch(&authority, execution, &request.encode().unwrap(), |frame| {
                    response.extend_from_slice(frame);
                    Ok::<_, ()>(())
                })
                .unwrap();
            let page = folder::decode_reply(request, &response).unwrap().unwrap();
            assert_eq!(page.parents, ["Planning"]);
            assert!(page.can_request_parent);
            assert!(page.can_request_child);
            assert_eq!(page.children, ["Schedules"]);
            assert_eq!(
                page.files.iter().map(|file| file.name).collect::<Vec<_>>(),
                names
            );
            assert_eq!(
                page.files[0].created_at.map(std::num::NonZeroU64::get),
                Some(1_738_012_620)
            );
            assert!(
                page.files
                    .iter()
                    .skip(1)
                    .all(|file| file.created_at.is_none())
            );
            let mut managed_response = Vec::new();
            worker
                .dispatch_with_children(
                    &authority,
                    execution,
                    &request.encode().unwrap(),
                    |_| {
                        Ok(Some(crate::documents::folder::ChildDirectorySnapshot {
                            resources: vec![ResourceId([30; 16])],
                            deadline: std::time::Instant::now(),
                        }))
                    },
                    |frame| {
                        managed_response.extend_from_slice(frame);
                        Ok::<_, ()>(())
                    },
                )
                .unwrap();
            assert!(matches!(
                folder::decode_reply(request, &managed_response).unwrap(),
                Err(folder::Failure::Unavailable)
            ));
            managed_response.clear();
            worker
                .dispatch_with_children(
                    &authority,
                    execution,
                    &request.encode().unwrap(),
                    |lookup| {
                        assert_eq!(lookup.source.session, session);
                        assert_eq!(lookup.caller, execution);
                        assert_eq!(
                            lookup.resources,
                            [28, 29, 30, 31].map(|id| ResourceId([id; 16]))
                        );
                        Ok(Some(crate::documents::folder::ChildDirectorySnapshot {
                            resources: vec![ResourceId([30; 16])],
                            deadline: std::time::Instant::now()
                                + std::time::Duration::from_secs(30),
                        }))
                    },
                    |frame| {
                        managed_response.extend_from_slice(frame);
                        Ok::<_, ()>(())
                    },
                )
                .unwrap();
            let page = folder::decode_reply(request, &managed_response)
                .unwrap()
                .unwrap();
            assert_eq!(page.children, ["Schedules", "Team"]);
            let row = folder::Row {
                session,
                snapshot: page.snapshot,
                resource: page.files[0].resource,
                version: page.files[0].version,
            };
            let id = RequestId([2; 16]);
            let mut reply = Vec::new();
            worker
                .dispatch_selection(
                    &authority,
                    execution,
                    &folder::selection::encode_parent(id, row).unwrap(),
                    |submission| {
                        assert!(matches!(
                            submission.action,
                            crate::documents::folder::FolderAction::Parent {
                                id: actual_id,
                                collection: actual_collection,
                                depth: 1,
                            } if actual_id == id && actual_collection == collection
                        ));
                        assert_eq!(submission.source.resource, row.resource);
                        Ok(vault_protocol::SessionId([88; 16]))
                    },
                    |frame| {
                        reply.extend_from_slice(frame);
                        Ok::<_, ()>(())
                    },
                )
                .unwrap();
            assert_eq!(
                folder::selection::decode_command_reply(id, &reply),
                Ok(Ok(()))
            );

            let stale = folder::Row {
                snapshot: [99; 16],
                ..row
            };
            for (source_row, name, expected) in [
                (row, "Schedules", Ok(())),
                (row, "notes", Err(folder::Failure::AccessDenied)),
                (stale, "Schedules", Err(folder::Failure::StaleSnapshot)),
            ] {
                reply.clear();
                worker.dispatch_selection(&authority, execution, &folder::selection::encode_child(id, source_row, name).unwrap(), |submission| {
                    assert!(expected.is_ok());
                    assert!(matches!(submission.action, crate::documents::folder::FolderAction::Child { id: actual_id, collection: actual_collection, depth: 1, name: actual_name } if actual_id == id && actual_collection == collection && actual_name.as_str() == name));
                    Ok(vault_protocol::SessionId([88; 16]))
                }, |frame| {
                    reply.extend_from_slice(frame);
                    Ok::<_, ()>(())
                }).unwrap();
                assert_eq!(
                    folder::selection::decode_command_reply(id, &reply),
                    Ok(expected)
                );
            }
            reply.clear();
            worker
                .dispatch_selection(
                    &authority,
                    execution,
                    &folder::selection::encode_parent(id, stale).unwrap(),
                    |_| panic!("stale folder must not reach the broker"),
                    |frame| {
                        reply.extend_from_slice(frame);
                        Ok::<_, ()>(())
                    },
                )
                .unwrap();
            assert_eq!(
                folder::selection::decode_command_reply(id, &reply),
                Ok(Err(folder::Failure::StaleSnapshot)),
            );
            if selected.len() == 1 {
                let moved = ManifestId {
                    revision: [23; 16],
                    ..root
                };
                store
                    .stage_directory(
                        &key,
                        moved,
                        &[Entry {
                            name: Name::new("Renamed").unwrap(),
                            target: Target::Directory(child),
                        }],
                    )
                    .unwrap();
                let commit = store
                    .prepare(&key, store.head(&key).unwrap(), moved)
                    .unwrap();
                store.publish(commit).unwrap();
                response.clear();
                worker
                    .dispatch(&authority, execution, &request.encode().unwrap(), |frame| {
                        response.extend_from_slice(frame);
                        Ok::<_, ()>(())
                    })
                    .unwrap();
                assert_eq!(
                    folder::decode_reply(request, &response).unwrap(),
                    Err(folder::Failure::StaleSnapshot),
                );
            }
        }
    }

    #[cfg(windows)]
    mod explorer_mixed_fixture;

    #[cfg(windows)]
    mod host_office_fixture;

    // ADR 0766 stage 1: the next folder of a collection opens from the key and
    // apps of a hardware-approved folder session, without a new assertion.
    #[cfg(windows)]
    #[test]
    fn software_authenticator_unlocks_folder_and_revokes_navigation_on_disconnect() {
        use std::{collections::BTreeMap, sync::Arc};

        use crate::{
            auth::software_authenticator::SoftwareAuthenticator,
            coordinator::{ApprovalIntent, DocumentTarget, FolderSource},
            documents::{
                approval::{Error as ApprovalError, FolderBinding, PreparedFolder},
                migration::FolderGrantScope,
            },
            sessions::{ExecutionIdentity, PresenceProfile},
        };
        use vault_core::{
            policy::Grant,
            storage::{
                manifest::{Entry, ManifestId, Name, Target},
                sqlite::Store,
            },
        };
        use vault_protocol::{
            Operation, ProfileId, RequestId, ResourceId, SessionId, VersionId, broker::Mode, folder,
        };

        let dir = Scratch::new();
        let mut authenticator = SoftwareAuthenticator::new(READER, RP);
        let mut ledger = Ledger::create(&dir.path(), ledger_key()).unwrap();
        ledger.insert(authenticator.enrollment(PRF_INPUT)).unwrap();
        let collection = CollectionIdentity {
            vault: VAULT,
            collection: [11; 16],
            key_id: [12; 16],
        };
        let key = CollectionKey::generate(collection).unwrap();
        let recipient = authenticator.recipient_key(PRF_INPUT);
        let envelope = recipient.wrap_collection(&key).unwrap();
        let database = dir.0.join("unlocked.db");
        let mut store = Store::create(&database, collection).unwrap();
        let notes = ResourceId([13; 16]);
        let memo = ResourceId([28; 16]);
        let private_memo = ResourceId([29; 16]);
        let mut stage = |resource: ResourceId, name: &str| Entry {
            name: Name::new(name).unwrap(),
            target: store
                .stage_object(&key, resource, VersionId([17; 16]), 3, &b"test"[..3])
                .unwrap(),
        };
        let notes_entry = stage(notes, "notes");
        let memo_entry = stage(memo, "memo");
        let private_entry = stage(private_memo, "memo");
        let schedules = ManifestId {
            directory: [24; 16],
            revision: [33; 16],
        };
        store
            .stage_directory(&key, schedules, &[memo_entry])
            .unwrap();
        let private = ManifestId {
            directory: [25; 16],
            revision: [34; 16],
        };
        store
            .stage_directory(&key, private, &[private_entry])
            .unwrap();
        let planning = ManifestId {
            directory: [21; 16],
            revision: [22; 16],
        };
        let mut entries = vec![
            Entry {
                name: Name::new("Schedules").unwrap(),
                target: Target::Directory(schedules),
            },
            Entry {
                name: Name::new("Private").unwrap(),
                target: Target::Directory(private),
            },
            notes_entry,
        ];
        entries.sort_by(|left, right| left.name.as_str().cmp(right.name.as_str()));
        store.stage_directory(&key, planning, &entries).unwrap();
        let root = ManifestId {
            directory: [15; 16],
            revision: [16; 16],
        };
        store
            .stage_directory(
                &key,
                root,
                &[Entry {
                    name: Name::new("Planning").unwrap(),
                    target: Target::Directory(planning),
                }],
            )
            .unwrap();
        let commit = store.prepare(&key, None, root).unwrap();
        store.publish(commit).unwrap();
        for (resource, name, directories) in [
            (notes, "notes", vec![planning.directory]),
            (memo, "memo", vec![planning.directory, schedules.directory]),
        ] {
            ledger
                .set_resource(
                    resource,
                    READER.record_id,
                    catalog::Resource {
                        name: Name::new(name).unwrap(),
                        directories,
                        collection,
                        envelope,
                    },
                )
                .unwrap();
        }

        let execution = ExecutionIdentity {
            principal: READER.principal,
            logon: 1,
            windows_session: 2,
            process_instance: [18; 16],
            profile: ProfileId([19; 16]),
        };
        let next = ExecutionIdentity {
            process_instance: [40; 16],
            ..execution
        };
        let authority = Coordinator::new(
            [20; 8],
            8,
            vec![Grant {
                principal: READER.principal,
                vault: VAULT,
                resources: vec![notes, memo],
                operations: vec![Operation::BrowseMetadata],
            }],
        );
        let apps = Arc::new(BTreeMap::from([(ProfileId([50; 16]), Mode::Edit)]));
        let intent = |execution, resource| ApprovalIntent {
            execution,
            vault: VAULT,
            resources: vec![resource],
            operations: vec![Operation::BrowseMetadata],
            credential: READER.record_id,
            presence_profile: PresenceProfile::ConnectionMonitored,
            expires_at: u64::MAX,
        };

        let attempt = authority
            .begin_folder_metadata_authentication(u64::MAX, intent(execution, notes))
            .unwrap();
        let enrollment = ledger.current(READER.record_id).unwrap();
        let request = enrollment.request(attempt.challenge).unwrap();
        assert!(authenticator.assertion(&request).is_none());
        authenticator.connect(&authority);
        let proof = enrollment
            .credential
            .verify(
                attempt.challenge,
                enrollment.counter,
                &request,
                authenticator.assertion(&request).unwrap(),
            )
            .unwrap();
        let resolved = ledger
            .folder_resources(&[notes], READER.record_id, READER.principal)
            .unwrap();
        let mut parent = PreparedFolder::verify(
            &authority,
            execution,
            FolderBinding {
                session: attempt.session,
                vault: VAULT,
                resources: resolved,
                migrated_path: Some("Planning".to_owned()),
                navigation_only: false,
                mapped_children: BTreeMap::from([
                    (
                        "Schedules".to_owned(),
                        FolderGrantScope::Direct(vec![memo.0]),
                    ),
                    (
                        "Private".to_owned(),
                        FolderGrantScope::Direct(vec![private_memo.0]),
                    ),
                ]),
                store: Store::open(&database, collection).unwrap(),
            },
            &mut ledger,
            proof,
            authenticator.observe(&authority, attempt.session),
        )
        .unwrap()
        .with_approved_apps((*apps).clone())
        .for_explorer(true)
        .activate(&authority)
        .unwrap();

        let page_request = |session| folder::Request {
            id: RequestId([1; 16]),
            session,
            after: None,
            include_navigation: true,
            include_child_request: true,
            include_children: true,
            include_dates: true,
        };
        let browse = |worker: &mut crate::documents::folder::SessionFolder, execution, session| {
            let request = page_request(session);
            let mut response = Vec::new();
            worker
                .dispatch(&authority, execution, &request.encode().unwrap(), |frame| {
                    response.extend_from_slice(frame);
                    Ok::<_, ()>(())
                })
                .unwrap();
            let page = folder::decode_reply(request, &response).unwrap().unwrap();
            (
                page.snapshot,
                page.parents
                    .iter()
                    .map(|name| name.to_string())
                    .collect::<Vec<_>>(),
                page.files
                    .iter()
                    .map(|file| (file.resource, file.version, file.name.to_string()))
                    .collect::<Vec<_>>(),
            )
        };
        let list_request = page_request(attempt.session);
        let frame = list_request.encode().unwrap();
        assert!(matches!(
            folder::explorer::request_kind(&frame, attempt.session),
            Ok(folder::explorer::RequestKind::List)
        ));
        let mut response = Vec::new();
        parent
            .dispatch(&authority, execution, &frame, |frame| {
                response.extend_from_slice(frame);
                Ok::<_, ()>(())
            })
            .unwrap();
        let page = folder::decode_reply(list_request, &response)
            .unwrap()
            .unwrap();
        assert_eq!(page.children, ["Schedules"]);
        assert!(page.parents.is_empty() && !page.can_request_parent);
        let navigate = |id, snapshot, name| {
            folder::selection::encode_navigation(id, attempt.session, snapshot, Some(name)).unwrap()
        };
        for (snapshot, name, failure) in [
            (page.snapshot, "Private", folder::Failure::AccessDenied),
            ([99; 16], "Schedules", folder::Failure::StaleSnapshot),
        ] {
            let id = RequestId([9; 16]);
            let expected = folder::selection::encode_reply(id, Err(failure));
            parent
                .dispatch_selection(
                    &authority,
                    execution,
                    &navigate(id, snapshot, name),
                    |_| panic!("Explorer navigation outside the displayed allowed snapshot"),
                    |frame| {
                        assert_eq!(frame, expected);
                        Ok::<_, ()>(())
                    },
                )
                .unwrap();
        }
        let navigation = RequestId([2; 16]);
        let pending = SessionId([88; 16]);
        let mut handed_over = None;
        let mut reply = Vec::new();
        parent
            .dispatch_selection(
                &authority,
                execution,
                &navigate(navigation, page.snapshot, "Schedules"),
                |submission| {
                    assert!(submission.explorer_navigation);
                    handed_over = Some((submission.unlocked_key, submission.unlocked_apps));
                    Ok(pending)
                },
                |frame| {
                    reply.extend_from_slice(frame);
                    Ok::<_, ()>(())
                },
            )
            .unwrap();
        assert_eq!(
            reply,
            folder::explorer::child_open_reply(navigation, Ok(pending))
        );
        let (released_key, released_apps) = handed_over.unwrap();
        let released_key = released_key.expect("approved apps release the collection key");
        assert_eq!(released_apps, Some(Arc::clone(&apps)));

        let source = FolderSource {
            target: DocumentTarget {
                session: attempt.session,
                vault: VAULT,
                resource: notes,
            },
            execution,
            version: None,
        };
        let binding = |ledger: &Ledger, session, route: &str| FolderBinding {
            session,
            vault: VAULT,
            resources: ledger
                .folder_resources(&[memo], READER.record_id, READER.principal)
                .unwrap(),
            migrated_path: Some(route.to_owned()),
            navigation_only: false,
            mapped_children: BTreeMap::new(),
            store: Store::open(&database, collection).unwrap(),
        };
        let begin = || {
            authority
                .begin_folder_metadata_with_source(u64::MAX, intent(next, memo), Some(source))
                .unwrap()
                .session
        };
        let foreign_key = Arc::new(
            CollectionKey::generate(CollectionIdentity {
                key_id: [99; 16],
                ..collection
            })
            .unwrap(),
        );
        for (rejected, route, offered_key) in [
            (begin(), "Planning\\Elsewhere", Arc::clone(&released_key)),
            (begin(), "Planning\\Schedules", foreign_key),
        ] {
            let result = PreparedFolder::from_unlocked_navigation(
                &authority,
                next,
                READER.record_id,
                binding(&ledger, rejected, route),
                offered_key,
                Arc::clone(&apps),
            );
            assert!(matches!(
                result,
                Err(ApprovalError::Document(
                    crate::documents::DocumentError::InvalidLocation
                ))
            ));
            assert!(
                authority
                    .validate_worker_attachment(rejected, next)
                    .is_err()
            );
        }

        let session = begin();
        let mut worker = PreparedFolder::from_unlocked_navigation(
            &authority,
            next,
            READER.record_id,
            binding(&ledger, session, "Planning\\Schedules"),
            released_key,
            Arc::clone(&apps),
        )
        .unwrap()
        .activate(&authority)
        .unwrap();
        let (snapshot, parents, files) = browse(&mut worker, next, session);
        assert_eq!(parents, ["Planning", "Schedules"]);
        assert_eq!(
            files.iter().map(|file| file.2.as_str()).collect::<Vec<_>>(),
            ["memo"]
        );

        // The inherited apps let the next navigation skip the prompt as well.
        let row = folder::Row {
            session,
            snapshot,
            resource: files[0].0,
            version: files[0].1,
        };
        let mut inherited = None;
        reply.clear();
        worker
            .dispatch_selection(
                &authority,
                next,
                &folder::selection::encode_parent(RequestId([3; 16]), row).unwrap(),
                |submission| {
                    inherited = Some((submission.unlocked_key, submission.unlocked_apps));
                    Ok(SessionId([89; 16]))
                },
                |frame| {
                    reply.extend_from_slice(frame);
                    Ok::<_, ()>(())
                },
            )
            .unwrap();
        let (chained_key, chained_apps) = inherited.unwrap();
        assert!(chained_key.is_some());
        assert_eq!(chained_apps, Some(apps));

        authenticator.disconnect(&authority);
        assert!(authenticator.assertion(&request).is_none());
        let assert_locked =
            |folder: &mut crate::documents::folder::SessionFolder, execution, session| {
                let denied_request = page_request(session);
                let mut denied_reply = Vec::new();
                folder
                    .dispatch(
                        &authority,
                        execution,
                        &denied_request.encode().unwrap(),
                        |frame| {
                            denied_reply.extend_from_slice(frame);
                            Ok::<_, ()>(())
                        },
                    )
                    .unwrap();
                assert!(matches!(
                    folder::decode_reply(denied_request, &denied_reply).unwrap(),
                    Err(folder::Failure::AccessDenied)
                ));
            };
        assert_locked(&mut parent, execution, attempt.session);
        assert_locked(&mut worker, next, session);

        authenticator.connect(&authority);
        assert_locked(&mut parent, execution, attempt.session);
        assert_locked(&mut worker, next, session);

        let fresh = authority
            .begin_folder_metadata_authentication(u64::MAX, intent(next, memo))
            .unwrap();
        let enrollment = ledger.current(READER.record_id).unwrap();
        let request = enrollment.request(fresh.challenge).unwrap();
        let proof = enrollment
            .credential
            .verify(
                fresh.challenge,
                enrollment.counter,
                &request,
                authenticator.assertion(&request).unwrap(),
            )
            .unwrap();
        let mut reopened = PreparedFolder::verify(
            &authority,
            next,
            binding(&ledger, fresh.session, "Planning\\Schedules"),
            &mut ledger,
            proof,
            authenticator.observe(&authority, fresh.session),
        )
        .unwrap()
        .activate(&authority)
        .unwrap();
        let (_, parents, files) = browse(&mut reopened, next, fresh.session);
        assert_eq!(parents, ["Planning", "Schedules"]);
        assert_eq!(files[0].2, "memo");
        assert_locked(&mut parent, execution, attempt.session);
        assert_locked(&mut worker, next, session);
    }

    #[test]
    fn catalog_resolves_only_one_live_enrollments_exact_folder_batch() {
        use vault_core::storage::manifest::Name;
        use vault_protocol::ResourceId;

        let dir = Scratch::new();
        let (_, record) = enrollment(10);
        let mut ledger = Ledger::create(&dir.path(), ledger_key()).unwrap();
        ledger.insert(record).unwrap();
        let collection = CollectionIdentity {
            vault: VAULT,
            collection: [23; 16],
            key_id: [24; 16],
        };
        let other_generation = CollectionIdentity {
            key_id: [25; 16],
            ..collection
        };
        let ids = [
            ResourceId([12; 16]),
            ResourceId([13; 16]),
            ResourceId([14; 16]),
            ResourceId([15; 16]),
        ];
        for (i, (name, scope, route)) in [
            ("notes", collection, [16; 16]),
            ("report", collection, [16; 16]),
            ("elsewhere", collection, [17; 16]),
            ("other generation", other_generation, [16; 16]),
        ]
        .into_iter()
        .enumerate()
        {
            ledger
                .set_resource(
                    ids[i],
                    READER.record_id,
                    catalog::Resource {
                        name: Name::new(name).unwrap(),
                        directories: vec![route],
                        collection: scope,
                        envelope: [i as u8 + 30; envelope::ENVELOPE_BYTES],
                    },
                )
                .unwrap();
        }
        let scoped = ledger
            .folder_resources(&ids[..2], READER.record_id, READER.principal)
            .unwrap();
        assert_eq!(scoped.collection, collection);
        assert_eq!(scoped.directories, [[16; 16]]);
        assert_eq!(
            scoped
                .files
                .iter()
                .map(|(id, name)| (*id, name.as_str()))
                .collect::<Vec<_>>(),
            [(ids[0], "notes"), (ids[1], "report")]
        );
        for other in [ids[2], ids[3]] {
            assert!(matches!(
                ledger.folder_resources(&[ids[0], other], READER.record_id, READER.principal),
                Err(Error::ApprovalMismatch)
            ));
        }
        assert!(matches!(
            ledger.folder_resources(&ids[..2], READER.record_id, PrincipalId([99; 16])),
            Err(Error::ApprovalMismatch)
        ));
        assert!(matches!(
            ledger.folder_resources(
                &[ids[0], ResourceId([99; 16])],
                READER.record_id,
                READER.principal
            ),
            Err(Error::MissingResource)
        ));
        let authority = Coordinator::new([1; 8], 1, Vec::new());
        ledger.revoke(&authority, READER.record_id).unwrap();
        assert!(matches!(
            ledger.folder_resources(&ids[..2], READER.record_id, READER.principal),
            Err(Error::Revoked)
        ));
    }

    #[cfg(windows)]
    #[test]
    fn protected_share_requires_an_owner_offer_and_cannot_accept_after_revocation() {
        use crate::coordinator::{ShareChange, ShareScope};
        use vault_core::policy::Grant;
        use vault_protocol::{Operation, ProfileId, ResourceId, broker::Mode};

        let dir = Scratch::new();
        let mut ledger = Ledger::create(&dir.path(), ledger_key()).unwrap();
        let (_, recipient_record) = enrollment(10);
        ledger.insert(recipient_record).unwrap();
        let (owner_signer, mut owner_record) = enrollment(11);
        let owner = RecipientIdentity {
            principal: PrincipalId([21; 16]),
            record_id: [22; 16],
            key_id: [23; 16],
            ..READER
        };
        owner_record.recipient = owner;
        owner_record.credential_id = b"protected share owner".to_vec();
        ledger.insert(owner_record).unwrap();
        let scope = ShareScope {
            owner,
            recipient: READER,
            resource: ResourceId([13; 16]),
            mode: Mode::Edit,
        };
        let binding = [14; 32];
        let authority = Coordinator::new(
            [1; 8],
            2,
            vec![Grant {
                principal: owner.principal,
                vault: VAULT,
                resources: vec![scope.resource],
                operations: vec![Operation::ManageSharing],
            }],
        );
        let caller = ExecutionIdentity {
            principal: owner.principal,
            logon: 2,
            windows_session: 3,
            process_instance: [4; 16],
            profile: ProfileId([5; 16]),
        };
        let accept = |ledger: &mut Ledger| {
            ledger.accept_protected_hosted_grant(
                READER,
                scope.resource,
                owner.principal,
                binding,
                scope.mode,
            )
        };
        let decision = |ledger: &Ledger| {
            ledger
                .protected_hosted_grant(
                    READER,
                    scope.resource,
                    owner.principal,
                    binding,
                    scope.mode,
                )
                .unwrap()
        };
        assert!(accept(&mut ledger).is_err());
        for (change, counter, expected) in [
            (
                ShareChange::OfferProtected,
                1,
                ProtectedShareDecision::Offered,
            ),
            (
                ShareChange::RevokeProtected,
                2,
                ProtectedShareDecision::Revoked,
            ),
        ] {
            let (approval, _) = authority
                .begin_share_change(u64::MAX, caller, scope, change)
                .unwrap();
            let current = ledger.current(owner.record_id).unwrap();
            let proof = ledger
                .accept(
                    approval.challenge(),
                    make_proof(&owner_signer, &current, approval.challenge(), counter),
                )
                .unwrap();
            ledger
                .change_protected_share_authorized(&authority, approval, caller, proof, binding)
                .unwrap();
            assert_eq!(decision(&ledger), Some(expected));
            if change == ShareChange::OfferProtected {
                assert_eq!(
                    accept(&mut ledger).unwrap(),
                    ProtectedShareAcceptance::Accepted
                );
                assert_eq!(decision(&ledger), Some(ProtectedShareDecision::Accepted));
            }
        }
        assert_eq!(
            accept(&mut ledger).unwrap(),
            ProtectedShareAcceptance::Revoked
        );
        assert!(matches!(
            ledger.accept_protected_hosted_grant(
                READER,
                scope.resource,
                owner.principal,
                binding,
                Mode::View,
            ),
            Err(Error::ApprovalMismatch)
        ));
        assert_eq!(decision(&ledger), Some(ProtectedShareDecision::Revoked));
    }

    #[test]
    fn hosted_shared_view_uses_only_the_live_owner_route() {
        use crate::{
            coordinator::{
                ApprovalIntent, AuthenticationEvidence, DocumentTarget, HostedDocumentSource,
                ShareChange, ShareScope, SharedDocumentApproval,
            },
            sessions::PresenceProfile,
        };
        use vault_core::{policy::Grant, storage::manifest::Name};
        use vault_protocol::{
            Operation, ProfileId, RequestId, ResourceId,
            broker::{Mode, Open},
        };

        let dir = Scratch::new();
        let (_, recipient_record) = enrollment(10);
        let mut ledger = Ledger::create(&dir.path(), ledger_key()).unwrap();
        ledger.insert(recipient_record).unwrap();
        let (owner_signer, mut owner_record) = enrollment(11);
        let owner = RecipientIdentity {
            principal: PrincipalId([21; 16]),
            record_id: [22; 16],
            key_id: [23; 16],
            ..READER
        };
        owner_record.recipient = owner;
        owner_record.credential_id = b"hosting owner".to_vec();
        ledger.insert(owner_record).unwrap();
        let resource = ResourceId([13; 16]);
        let collection = CollectionIdentity {
            vault: VAULT,
            collection: [11; 16],
            key_id: [12; 16],
        };
        let key = CollectionKey::generate(collection).unwrap();
        let owner_key = RecipientKey::from_verified_prf(owner, Zeroizing::new([7; 32])).unwrap();
        ledger
            .set_resource(
                resource,
                owner.record_id,
                catalog::Resource {
                    name: Name::new("opaque").unwrap(),
                    directories: Vec::new(),
                    collection,
                    envelope: owner_key.wrap_collection(&key).unwrap(),
                },
            )
            .unwrap();
        let grant = |principal| Grant {
            principal,
            vault: VAULT,
            resources: vec![resource],
            operations: vec![Operation::View, Operation::Edit, Operation::ManageSharing],
        };
        let authority = Coordinator::new(
            [1; 8],
            2,
            vec![grant(owner.principal), grant(READER.principal)],
        );
        let caller = ExecutionIdentity {
            principal: owner.principal,
            logon: 2,
            windows_session: 3,
            process_instance: [4; 16],
            profile: ProfileId([5; 16]),
        };
        let attempt = authority
            .begin_authentication(
                u64::MAX,
                ApprovalIntent::for_editor(
                    Open {
                        id: RequestId([6; 16]),
                        vault: VAULT,
                        resource,
                        mode: Mode::View,
                    },
                    caller,
                    owner.record_id,
                    PresenceProfile::ConnectionMonitored,
                    u64::MAX,
                ),
            )
            .unwrap();
        authority
            .activate(
                attempt.session,
                AuthenticationEvidence {
                    challenge: attempt.challenge,
                    credential: owner.record_id,
                    execution: caller,
                    presence_profile: PresenceProfile::ConnectionMonitored,
                    presence_valid_until: u64::MAX,
                },
            )
            .unwrap();
        let source = HostedDocumentSource {
            caller,
            mount: None,
            target: DocumentTarget {
                session: attempt.session,
                vault: VAULT,
                resource,
            },
            credential: owner.record_id,
        };
        let approval = SharedDocumentApproval {
            recipient: READER,
            resource,
            profile: ProfileId([14; 16]),
            mode: Mode::View,
            expires_at: u64::MAX,
            presence_valid_until: u64::MAX,
        };
        assert!(ledger.resource(resource, READER.record_id).is_err());
        assert!(
            authority
                .activate_shared_document(&ledger, approval)
                .is_err()
        );
        assert!(
            authority
                .activate_hosted_document(
                    &ledger,
                    SharedDocumentApproval {
                        mode: Mode::Edit,
                        ..approval
                    },
                    source,
                )
                .is_err()
        );
        assert!(
            authority
                .activate_hosted_document(
                    &ledger,
                    approval,
                    HostedDocumentSource {
                        credential: READER.record_id,
                        ..source
                    },
                )
                .is_err()
        );
        let lease = authority
            .activate_hosted_document(&ledger, approval, source)
            .unwrap();
        assert!(
            lease
                .with_access(resource, approval.profile, Operation::View, || ())
                .is_ok()
        );
        let scope = ShareScope {
            owner,
            recipient: READER,
            resource,
            mode: Mode::View,
        };
        let (removal, _) = authority
            .begin_share_change(u64::MAX, caller, scope, ShareChange::RevokeHosted)
            .unwrap();
        let current = ledger.current(owner.record_id).unwrap();
        let proof = ledger
            .accept(
                removal.challenge(),
                make_proof(&owner_signer, &current, removal.challenge(), 1),
            )
            .unwrap();
        ledger
            .change_hosted_share_authorized(&authority, removal, caller, proof)
            .unwrap();
        assert!(authority.authorize_view(caller, source.target).is_ok());
        assert!(
            !ledger
                .hosted_view_allowed(READER.principal, resource)
                .unwrap()
        );
        assert!(
            ledger
                .hosted_view_allowed(owner.principal, resource)
                .unwrap()
        );
        assert!(
            ledger
                .hosted_view_allowed(READER.principal, ResourceId([24; 16]))
                .unwrap()
        );
        assert!(
            authority
                .activate_hosted_document(&ledger, approval, source)
                .is_err()
        );
        assert!(
            lease
                .with_access(resource, approval.profile, Operation::View, || ())
                .is_err()
        );
        assert!(
            !lease
                .renew_reader_presence(&ledger, std::time::Instant::now() + Duration::from_secs(1))
                .unwrap()
        );
        drop(ledger);
        let mut restored = Ledger::open(&dir.path(), ledger_key()).unwrap();
        assert!(
            !restored
                .hosted_view_allowed(READER.principal, resource)
                .unwrap()
        );
        let wrong_actor = ExecutionIdentity {
            principal: READER.principal,
            ..caller
        };
        assert!(
            authority
                .begin_share_change(u64::MAX, wrong_actor, scope, ShareChange::ReinstateHosted,)
                .is_err()
        );
        let (reinstatement, _) = authority
            .begin_share_change(u64::MAX, caller, scope, ShareChange::ReinstateHosted)
            .unwrap();
        assert!(matches!(
            restored.accept(
                removal.challenge(),
                make_proof(
                    &owner_signer,
                    &restored.current(owner.record_id).unwrap(),
                    removal.challenge(),
                    2,
                )
            ),
            Err(Error::Replay),
        ));
        let current = restored.current(owner.record_id).unwrap();
        let proof = restored
            .accept(
                reinstatement.challenge(),
                make_proof(&owner_signer, &current, reinstatement.challenge(), 2),
            )
            .unwrap();
        restored
            .change_hosted_share_authorized(&authority, reinstatement, caller, proof)
            .unwrap();
        assert!(
            restored
                .hosted_view_allowed(READER.principal, resource)
                .unwrap()
        );
        assert!(
            lease
                .with_access(resource, approval.profile, Operation::View, || ())
                .is_err()
        );

        let fresh = authority
            .activate_hosted_document(&restored, approval, source)
            .unwrap();
        assert!(
            fresh
                .with_access(resource, approval.profile, Operation::View, || ())
                .is_ok()
        );
        drop(fresh);
        authority
            .replace_policy(vec![grant(owner.principal)])
            .unwrap();
        assert!(
            authority
                .activate_hosted_document(&restored, approval, source)
                .is_err()
        );

        let audit = restored.test_audit_payloads().unwrap();
        assert_eq!(audit.len(), 2);
        assert_eq!((audit[0][72], audit[1][72]), (26, 27));
        assert_eq!(&audit[1][16..32], &resource.0);
        assert_eq!(&audit[1][32..48], &owner.principal.0);
        assert_eq!(&audit[1][48..64], &READER.principal.0);
        assert_eq!(restored.verify_database_audit().unwrap().sequence, 2);
        restored
            .connection
            .execute(
                "UPDATE database_audit SET body=zeroblob(length(body)) WHERE sequence=2",
                [],
            )
            .unwrap();
        for (change, counter) in [
            (ShareChange::RevokeHosted, 3),
            (ShareChange::ReinstateHosted, 4),
        ] {
            let (attempt, _) = authority
                .begin_share_change(u64::MAX, caller, scope, change)
                .unwrap();
            let current = restored.current(owner.record_id).unwrap();
            let proof = restored
                .accept(
                    attempt.challenge(),
                    make_proof(&owner_signer, &current, attempt.challenge(), counter),
                )
                .unwrap();
            let outcome =
                restored.change_hosted_share_authorized(&authority, attempt, caller, proof);
            if change == ShareChange::RevokeHosted {
                assert!(outcome.is_ok());
            } else {
                assert!(matches!(outcome, Err(Error::Authentication)));
            }
            assert!(
                !restored
                    .hosted_view_allowed(READER.principal, resource)
                    .unwrap()
            );
            authority.cancel_share_removal(attempt).unwrap();
        }
    }

    #[test]
    fn shared_document_lease_checks_current_route_scope_and_targeted_revocation() {
        use crate::{coordinator::SharedDocumentApproval, sessions::Denied};
        use coordinator::Error as AuthorityError;
        use vault_core::{
            policy::{Grant, PrincipalId},
            storage::manifest::Name,
        };
        use vault_protocol::{Operation, ProfileId, ResourceId, broker::Mode};

        let dir = Scratch::new();
        let (_, record) = enrollment(10);
        let mut ledger = Ledger::create(&dir.path(), ledger_key()).unwrap();
        ledger.insert(record).unwrap();
        let (_, mut other) = enrollment(11);
        let second = RecipientIdentity {
            principal: PrincipalId([21; 16]),
            record_id: [22; 16],
            key_id: [23; 16],
            ..READER
        };
        other.recipient = second;
        other.credential_id = b"second-lease-fixture-credential".to_vec();
        ledger.insert(other).unwrap();
        let file = ResourceId([13; 16]);
        let profile = ProfileId([14; 16]);
        let collection = CollectionIdentity {
            vault: VAULT,
            collection: [11; 16],
            key_id: [12; 16],
        };
        let collection_key = CollectionKey::generate(collection).unwrap();
        let authority = Coordinator::new(
            [1; 8],
            2,
            [READER, second]
                .into_iter()
                .map(|recipient| Grant {
                    principal: recipient.principal,
                    vault: VAULT,
                    resources: vec![file],
                    operations: vec![Operation::View],
                })
                .collect(),
        );
        let approval = SharedDocumentApproval {
            recipient: READER,
            resource: file,
            profile,
            mode: Mode::View,
            expires_at: authority.now() + 60_000,
            presence_valid_until: authority.now() + 60_000,
        };
        assert!(matches!(
            authority.activate_shared_document(&ledger, approval),
            Err(AuthorityError::Denied(Denied::PolicyDenied))
        ));
        for recipient in [READER, second] {
            let key = RecipientKey::from_verified_prf(recipient, Zeroizing::new([7; 32])).unwrap();
            ledger
                .set_resource(
                    file,
                    recipient.record_id,
                    catalog::Resource {
                        name: Name::new("Shared document").unwrap(),
                        directories: Vec::new(),
                        collection,
                        envelope: key.wrap_collection(&collection_key).unwrap(),
                    },
                )
                .unwrap();
        }
        assert!(matches!(
            authority.activate_shared_document(
                &ledger,
                SharedDocumentApproval {
                    presence_valid_until: authority.now(),
                    ..approval
                }
            ),
            Err(AuthorityError::Denied(Denied::InvalidApproval))
        ));
        assert!(matches!(
            authority.activate_shared_document(
                &ledger,
                SharedDocumentApproval {
                    mode: Mode::Edit,
                    ..approval
                }
            ),
            Err(AuthorityError::Denied(Denied::PolicyDenied))
        ));
        let first_lease = authority
            .activate_shared_document(&ledger, approval)
            .unwrap();
        let second_lease = authority
            .activate_shared_document(
                &ledger,
                SharedDocumentApproval {
                    recipient: second,
                    ..approval
                },
            )
            .unwrap();
        assert!(matches!(
            authority.activate_shared_document(&ledger, approval),
            Err(AuthorityError::Capacity)
        ));
        for (resource, application, operation) in [
            (ResourceId([24; 16]), profile, Operation::View),
            (file, ProfileId([25; 16]), Operation::View),
            (file, profile, Operation::Edit),
            (file, profile, Operation::Export),
        ] {
            assert_eq!(
                first_lease
                    .with_access(resource, application, operation, || panic!("out of scope")),
                Err::<(), _>(AuthorityError::Denied(Denied::OutOfScope))
            );
        }
        drop(first_lease);
        assert_eq!(
            second_lease.with_access(file, profile, Operation::View, || 42),
            Ok(42)
        );
        let caller = ExecutionIdentity {
            principal: READER.principal,
            logon: 37,
            windows_session: 38,
            process_instance: [39; 16],
            profile,
        };
        let directory_grants = || {
            vec![Grant {
                principal: READER.principal,
                vault: VAULT,
                resources: vec![file],
                operations: vec![Operation::View],
            }]
        };
        let start_lookup = || {
            authority
                .begin_managed_document_observation(caller, authority.now() + 60_000)
                .unwrap()
        };
        let superseded = start_lookup();
        let current = start_lookup();
        assert!(matches!(
            superseded.complete(directory_grants()),
            Err(AuthorityError::Denied(Denied::Inactive))
        ));
        let observation = current.complete(directory_grants()).unwrap();
        let managed = authority
            .activate_managed_shared_document(&ledger, approval, &observation)
            .unwrap();
        assert_eq!(
            managed.with_access(file, profile, Operation::View, || 7),
            Ok(7)
        );
        assert!(matches!(
            authority.activate_managed_shared_document(
                &ledger,
                SharedDocumentApproval {
                    profile: ProfileId([40; 16]),
                    ..approval
                },
                &observation
            ),
            Err(AuthorityError::Denied(Denied::WrongCaller))
        ));

        // An abandoned lookup must not leave its predecessor's grants live.
        let _interrupted = start_lookup();
        assert!(matches!(
            authority.activate_managed_shared_document(&ledger, approval, &observation),
            Err(AuthorityError::Denied(Denied::Inactive))
        ));
        assert_eq!(
            managed.with_access(file, profile, Operation::View, || ()),
            Err(AuthorityError::Denied(Denied::Inactive))
        );
        assert_eq!(
            second_lease.with_access(file, profile, Operation::View, || 42),
            Ok(42)
        );
        let denied = start_lookup().complete(Vec::new()).unwrap();
        assert!(matches!(
            authority.activate_managed_shared_document(&ledger, approval, &denied),
            Err(AuthorityError::Denied(Denied::PolicyDenied))
        ));
        let restored = start_lookup().complete(directory_grants()).unwrap();
        let managed = authority
            .activate_managed_shared_document(&ledger, approval, &restored)
            .unwrap();
        authority
            .revoke_for_lifecycle(
                Some(caller.windows_session),
                crate::sessions::RevokeReason::Logoff,
            )
            .unwrap();
        assert_eq!(
            managed.with_access(file, profile, Operation::View, || ()),
            Err(AuthorityError::Denied(Denied::Inactive))
        );

        let first_lease = authority
            .activate_shared_document(&ledger, approval)
            .unwrap();
        ledger.revoke(&authority, READER.record_id).unwrap();
        assert_eq!(
            first_lease.with_access(file, profile, Operation::View, || panic!("revoked")),
            Err::<(), _>(AuthorityError::Denied(Denied::Inactive))
        );
        assert!(matches!(
            authority.activate_shared_document(&ledger, approval),
            Err(AuthorityError::Denied(Denied::PolicyDenied))
        ));
        assert_eq!(
            second_lease.with_access(file, profile, Operation::View, || 42),
            Ok(42)
        );
        authority.replace_policy(Vec::new()).unwrap();
        assert_eq!(
            second_lease.with_access(file, profile, Operation::View, || panic!(
                "policy was replaced"
            )),
            Err::<(), _>(AuthorityError::Denied(Denied::Inactive))
        );
    }

    #[test]
    fn shared_prompt_capture_forwards_only_the_exact_host_signature() {
        use crate::auth::prompt::{encode_capture, verify_shared_capture};
        use std::time::{Duration, Instant};
        use vault_protocol::{RequestId, SessionId, prompt::Binding};

        let local_dir = Scratch::new();
        let host_dir = Scratch::new();
        let (signing, local_record) = enrollment(10);
        let (_, host_record) = enrollment(10);
        let mut local = Ledger::create(&local_dir.path(), ledger_key()).unwrap();
        local.insert(local_record).unwrap();
        let mut host = Ledger::create(&host_dir.path(), ledger_key()).unwrap();
        host.insert(host_record).unwrap();
        let pending = host
            .begin_shared_recipient(
                VAULT,
                READER.principal,
                READER.record_id,
                Instant::now() + Duration::from_secs(5),
            )
            .unwrap();
        let binding = Binding {
            id: RequestId([13; 16]),
            session: SessionId([14; 16]),
            challenge: pending.challenge().challenge,
        };
        let enrolled = local.current(READER.record_id).unwrap();
        let request = enrolled.request(binding.challenge).unwrap();
        let mut capture = capture_assertion(&signing, &request, 1);
        let mut frame = Zeroizing::new(vec![0; vault_protocol::prompt::MAX_REPLY_BYTES]);
        let used = encode_capture(binding, &capture, &mut frame).unwrap();
        let accepted = verify_shared_capture(&enrolled, binding, &frame[..used])
            .unwrap()
            .unwrap();
        let forwarded = accepted.assertion().encode().unwrap();
        capture.prf_output.fill(0xab);
        let used = encode_capture(binding, &capture, &mut frame).unwrap();
        let same = verify_shared_capture(&enrolled, binding, &frame[..used])
            .unwrap()
            .unwrap();
        assert_eq!(same.assertion().encode().unwrap(), forwarded);
        let wrong = Binding {
            challenge: [15; 32],
            ..binding
        };
        let used = encode_capture(wrong, &capture, &mut frame).unwrap();
        assert!(matches!(
            verify_shared_capture(&enrolled, wrong, &frame[..used]),
            Err(crate::auth::prompt::Error::Verification(_))
        ));
        assert_eq!(
            host.accept_shared_recipient(pending, accepted.assertion())
                .unwrap(),
            READER
        );
        assert_eq!(host.current(READER.record_id).unwrap().counter, 1);
        assert_eq!(local.current(READER.record_id).unwrap().counter, 0);
    }

    #[test]
    fn shared_recipient_proof_binds_account_challenge_and_current_enrollment() {
        use std::time::Instant;
        use vault_core::policy::PrincipalId;

        fn submit(
            ledger: &mut Ledger,
            pending: PendingSharedAssertion,
            capture: &UnverifiedAssertion,
        ) -> Result<RecipientIdentity, Error> {
            ledger.accept_shared_recipient(
                pending,
                SharedAssertion {
                    credential: &capture.credential_id,
                    authenticator_data: &capture.authenticator_data,
                    signature: &capture.signature,
                },
            )
        }

        fn sign(
            signing: &SigningKey,
            pending: &PendingSharedAssertion,
            counter: u32,
        ) -> UnverifiedAssertion {
            let challenge = pending.challenge();
            let request = AssertionRequest::new(
                challenge.rp_id,
                challenge.credential,
                challenge.challenge,
                [0; 32],
            )
            .unwrap();
            capture_assertion(signing, &request, counter)
        }

        let dir = Scratch::new();
        let (signing, record) = enrollment(10);
        let mut ledger = Ledger::create(&dir.path(), ledger_key()).unwrap();
        ledger.insert(record).unwrap();
        let deadline = Instant::now() + Duration::from_secs(60);
        assert!(matches!(
            ledger.begin_shared_recipient(VAULT, PrincipalId([9; 16]), READER.record_id, deadline),
            Err(Error::ApprovalMismatch)
        ));
        assert!(matches!(
            ledger.begin_shared_recipient(
                VaultId([8; 16]),
                READER.principal,
                READER.record_id,
                deadline
            ),
            Err(Error::WrongVault)
        ));
        assert!(matches!(
            ledger.begin_shared_recipient(
                VAULT,
                READER.principal,
                READER.record_id,
                Instant::now()
            ),
            Err(Error::ApprovalMismatch)
        ));

        let start = |ledger: &Ledger| {
            ledger
                .begin_shared_recipient(VAULT, READER.principal, READER.record_id, deadline)
                .unwrap()
        };
        let pending = start(&ledger);
        let first = sign(&signing, &pending, 3);
        assert_eq!(submit(&mut ledger, pending, &first).unwrap(), READER);
        drop(ledger);

        let mut ledger = Ledger::open(&dir.path(), ledger_key()).unwrap();
        assert_eq!(ledger.current(READER.record_id).unwrap().counter, 3);
        let new_challenge = start(&ledger);
        assert!(matches!(
            submit(&mut ledger, new_challenge, &first),
            Err(Error::Authentication)
        ));
        let stale = start(&ledger);
        let capture = sign(&signing, &stale, 3);
        assert!(matches!(
            submit(&mut ledger, stale, &capture),
            Err(Error::CounterDidNotAdvance)
        ));

        let revoked = start(&ledger);
        let capture = sign(&signing, &revoked, 4);
        let authority = Coordinator::new([1; 8], 1, Vec::new());
        ledger.revoke(&authority, READER.record_id).unwrap();
        assert!(matches!(
            submit(&mut ledger, revoked, &capture),
            Err(Error::Revoked)
        ));
    }

    #[test]
    fn counter_commit_precedes_key_release_and_survives_reopen() {
        let dir = Scratch::new();
        let (signing, record) = enrollment(10);
        let mut ledger = Ledger::create(&dir.path(), ledger_key()).unwrap();
        ledger.insert(record).unwrap();
        let current = ledger.current(READER.record_id).unwrap();
        let first = make_proof(&signing, &current, [8; 32], 3);
        let stale = make_proof(&signing, &current, [9; 32], 2);
        let receipt = ledger.accept([8; 32], first).unwrap();

        let collection = CollectionIdentity {
            vault: VAULT,
            collection: [11; 16],
            key_id: [12; 16],
        };
        let key = CollectionKey::generate(collection).unwrap();
        let fixture = RecipientKey::from_verified_prf(READER, Zeroizing::new([7; 32])).unwrap();
        let wrapped = fixture.wrap_collection(&key).unwrap();
        receipt
            .into_recipient_key()
            .unwrap()
            .unwrap_collection(collection, &wrapped)
            .unwrap();
        drop(ledger);

        let mut reopened = Ledger::open(&dir.path(), ledger_key()).unwrap();
        assert_eq!(reopened.current(READER.record_id).unwrap().counter, 3);
        assert!(matches!(
            reopened.accept([9; 32], stale),
            Err(Error::CounterDidNotAdvance)
        ));
        let stored = fs::read(dir.path()).unwrap();
        assert!(!stored.windows(RP.len()).any(|piece| piece == RP.as_bytes()));
        assert!(
            !stored
                .windows(CREDENTIAL.len())
                .any(|piece| piece == CREDENTIAL)
        );
    }

    #[test]
    fn document_binding_requires_fresh_presence_and_worker_activation() {
        use crate::{
            coordinator::{ApprovalIntent, Coordinator, DocumentTarget, HandoffRoute},
            documents::{
                approval::{Binding, Error as ApprovalError, Prepared, PresenceObservation},
                endpoint::FileActionRequest,
            },
            sessions::{ExecutionIdentity, PresenceProfile},
        };
        use vault_core::{
            policy::Grant,
            storage::{
                manifest::{Entry, ManifestId, Name},
                sqlite::Store,
            },
        };
        use vault_protocol::{
            Operation, ProfileId, RequestId, ResourceId, VersionId, broker, document,
        };

        let dir = Scratch::new();
        let (signing, record) = enrollment(10);
        let mut ledger = Ledger::create(&dir.path(), ledger_key()).unwrap();
        ledger.insert(record).unwrap();
        let file = ResourceId([13; 16]);
        let identity = CollectionIdentity {
            vault: VAULT,
            collection: [11; 16],
            key_id: [12; 16],
        };
        let key = CollectionKey::generate(identity).unwrap();
        let recipient = RecipientKey::from_verified_prf(READER, Zeroizing::new([7; 32])).unwrap();
        let envelope = recipient.wrap_collection(&key).unwrap();
        let database = dir.0.join("vault.db");
        let mut store = Store::create(&database, identity).unwrap();
        let version = VersionId([14; 16]);
        let mut object = store
            .stage_object(&key, file, version, 4, &b"test"[..])
            .unwrap();
        let vault_core::storage::manifest::Target::File { created_at, .. } = &mut object else {
            panic!("expected a dated file version");
        };
        let first_date = std::num::NonZeroU64::new(1_738_012_620).unwrap();
        *created_at = Some(first_date);
        let root = ManifestId {
            directory: [15; 16],
            revision: [16; 16],
        };
        ledger
            .set_resource(
                file,
                READER.record_id,
                catalog::Resource {
                    name: Name::new("document.txt").unwrap(),
                    directories: Vec::new(),
                    collection: identity,
                    envelope,
                },
            )
            .unwrap();
        store
            .stage_directory(
                &key,
                root,
                &[Entry {
                    name: Name::new("document.txt").unwrap(),
                    target: object,
                }],
            )
            .unwrap();
        let root = store.prepare(&key, None, root).unwrap();
        store.publish(root).unwrap();

        let execution = ExecutionIdentity {
            principal: READER.principal,
            logon: 1,
            windows_session: 2,
            process_instance: [17; 16],
            profile: ProfileId([18; 16]),
        };
        let recipient_execution = ExecutionIdentity {
            process_instance: [23; 16],
            profile: ProfileId([24; 16]),
            ..execution
        };
        let authority = Coordinator::new(
            [19; 8],
            8,
            vec![Grant {
                principal: READER.principal,
                vault: VAULT,
                resources: vec![file],
                operations: vec![
                    Operation::View,
                    Operation::Edit,
                    Operation::Export,
                    Operation::BrowseMetadata,
                    Operation::Restore,
                    Operation::Delete,
                ],
            }],
        )
        .with_handoff_routes(
            [(
                HandoffRoute {
                    vault: VAULT,
                    resource: file,
                    source_profile: execution.profile,
                    recipient_profile: recipient_execution.profile,
                },
                broker::Mode::View,
            )]
            .into(),
        );
        let deadline = authority.now() + 60_000;
        let intent = ApprovalIntent {
            execution,
            vault: VAULT,
            resources: vec![file],
            operations: vec![Operation::View],
            credential: READER.record_id,
            presence_profile: PresenceProfile::ConnectionMonitored,
            expires_at: deadline,
        };
        let first = authority
            .begin_authentication(deadline, intent.clone())
            .unwrap();
        let second = authority
            .begin_authentication(deadline, intent.clone())
            .unwrap();
        let recipient_intent = ApprovalIntent {
            execution: recipient_execution,
            ..intent.clone()
        };
        let stale_label = authority
            .begin_authentication(deadline, intent.clone())
            .unwrap();
        let target = |session| DocumentTarget {
            session,
            vault: VAULT,
            resource: file,
        };
        let binding = |session| Binding {
            target: target(session),
            directories: Vec::new(),
            collection: identity,
            envelope: &envelope,
            store: Store::open(&database, identity).unwrap(),
        };
        let presence = |session| PresenceObservation {
            session,
            recipient: READER,
            profile: PresenceProfile::ConnectionMonitored,
            valid_until: deadline,
        };
        let current = ledger.current(READER.record_id).unwrap();
        assert!(matches!(
            Prepared::verify(
                &authority,
                execution,
                binding(first.session),
                &mut ledger,
                make_proof(&signing, &current, first.challenge, 1),
                presence(second.session),
            ),
            Err(ApprovalError::Authority(_))
        ));
        let mut wrong_file = binding(first.session);
        wrong_file.target.resource = ResourceId([22; 16]);
        assert!(matches!(
            Prepared::verify(
                &authority,
                execution,
                wrong_file,
                &mut ledger,
                make_proof(&signing, &current, first.challenge, 1),
                presence(first.session),
            ),
            Err(ApprovalError::Authority(coordinator::Error::Denied(
                crate::sessions::Denied::OutOfScope
            )))
        ));
        assert_eq!(ledger.current(READER.record_id).unwrap().counter, 0);

        let prepared = Prepared::verify_named(
            &authority,
            execution,
            binding(first.session),
            &mut ledger,
            make_proof(&signing, &current, first.challenge, 1),
            presence(first.session),
            "document.txt",
        )
        .unwrap();
        assert_eq!(ledger.current(READER.record_id).unwrap().counter, 1);
        assert!(
            authority
                .authorize_view(execution, target(first.session))
                .is_err()
        );

        let mut worker_document = prepared.activate(&authority).unwrap();
        let open = document::Request {
            id: RequestId([21; 16]),
            session: first.session,
            command: document::Command::Open { limit: 4 },
        };
        let mut request = [0; 128];
        let size = document::encode_request(&open, &mut request).unwrap();
        worker_document.dispatch(&authority, execution, &request[..size], |reply| {
            assert!(matches!(document::decode_response(&open, reply).unwrap().outcome,
                Ok(document::Success::Opened { version: v, bytes: b"test", editable: false, .. }) if v == version));
            Ok::<_, ()>(())
        }).unwrap();

        let history = document::Request {
            command: document::Command::History {
                after: None,
                include_restore: false,
                include_dates: false,
            },
            ..open
        };
        let size = document::encode_request(&history, &mut request).unwrap();
        worker_document
            .dispatch(&authority, execution, &request[..size], |reply| {
                assert!(matches!(
                    document::decode_response(&history, reply).unwrap().outcome,
                    Err(document::Failure::AccessDenied)
                ));
                Ok::<_, ()>(())
            })
            .unwrap();

        let handoff = document::Handoff {
            version,
            recipient: recipient_execution.profile,
            mode: broker::Mode::View,
        };
        for (caller, session, scope) in [
            (recipient_execution, first.session, handoff),
            (execution, second.session, handoff),
            (
                execution,
                first.session,
                document::Handoff {
                    version: VersionId([31; 16]),
                    ..handoff
                },
            ),
        ] {
            let command = document::Request {
                id: RequestId([27; 16]),
                session,
                command: document::Command::Handoff(scope),
            };
            let length = document::encode_request(&command, &mut request).unwrap();
            worker_document
                .dispatch_with_handoff(
                    &authority,
                    caller,
                    &request[..length],
                    None,
                    |_| panic!("out-of-scope handoff reached intake"),
                    |reply| {
                        assert!(matches!(
                            document::decode_response(&command, reply).unwrap().outcome,
                            Err(document::Failure::AccessDenied)
                        ));
                        Ok::<_, ()>(())
                    },
                )
                .unwrap();
        }
        let command = document::Request {
            id: RequestId([28; 16]),
            session: first.session,
            command: document::Command::Handoff(handoff),
        };
        let length = document::encode_request(&command, &mut request).unwrap();
        worker_document
            .dispatch_with_handoff(
                &authority,
                execution,
                &request[..length],
                None,
                |_| Err(document::Failure::Unavailable),
                |reply| {
                    assert!(matches!(
                        document::decode_response(&command, reply).unwrap().outcome,
                        Err(document::Failure::Unavailable)
                    ));
                    Ok::<_, ()>(())
                },
            )
            .unwrap();
        let mut admitted = None;
        worker_document
            .dispatch_with_handoff(
                &authority,
                execution,
                &request[..length],
                None,
                |submission| {
                    assert_eq!(submission.id, command.id);
                    assert_eq!(submission.caller, execution);
                    assert_eq!(submission.target, target(first.session));
                    assert_eq!(submission.request, handoff);
                    assert_eq!(submission.length, 4);
                    admitted = Some(submission);
                    Ok(())
                },
                |reply| {
                    assert!(matches!(
                        document::decode_response(&command, reply).unwrap().outcome,
                        Ok(document::Success::HandoffSubmitted)
                    ));
                    Ok::<_, ()>(())
                },
            )
            .unwrap();
        let admitted = admitted.unwrap();

        let current = ledger.current(READER.record_id).unwrap();
        assert!(matches!(
            Prepared::verify_named(
                &authority,
                execution,
                binding(stale_label.session),
                &mut ledger,
                make_proof(&signing, &current, stale_label.challenge, 2),
                presence(stale_label.session),
                "old-name.txt",
            ),
            Err(ApprovalError::Document(
                crate::documents::DocumentError::InvalidLocation
            ))
        ));
        assert!(
            authority
                .authorize_view(execution, target(stale_label.session))
                .is_err()
        );

        let current = ledger.current(READER.record_id).unwrap();
        let pending = Prepared::verify(
            &authority,
            execution,
            binding(second.session),
            &mut ledger,
            make_proof(&signing, &current, second.challenge, 3),
            presence(second.session),
        )
        .unwrap();

        let handoff = || {
            authority
                .begin_handoff_authentication(
                    deadline,
                    recipient_intent.clone(),
                    admitted.target.session,
                    admitted.caller,
                    admitted.request.version,
                )
                .unwrap()
        };
        let pinned = handoff();
        let current = ledger.current(READER.record_id).unwrap();
        let mut recipient_document = Prepared::verify_named(
            &authority,
            recipient_execution,
            binding(pinned.session),
            &mut ledger,
            make_proof(&signing, &current, pinned.challenge, 4),
            presence(pinned.session),
            "document.txt",
        )
        .unwrap()
        .activate(&authority)
        .unwrap();
        let waiting = handoff();
        let recipient_open = document::Request {
            session: pinned.session,
            ..open
        };
        let size = document::encode_request(&recipient_open, &mut request).unwrap();
        recipient_document
            .dispatch(&authority, recipient_execution, &request[..size], |reply| {
                assert!(
                    matches!(document::decode_response(&recipient_open, reply).unwrap().outcome,
                Ok(document::Success::Opened { version: v, bytes: b"test", .. }) if v == version)
                );
                Ok::<_, ()>(())
            })
            .unwrap();

        let mut newer = store
            .stage_object(&key, file, VersionId([25; 16]), 4, &b"next"[..])
            .unwrap();
        let vault_core::storage::manifest::Target::File { created_at, .. } = &mut newer else {
            panic!("expected a dated current file version");
        };
        let current_date = std::num::NonZeroU64::new(1_738_017_720).unwrap();
        *created_at = Some(current_date);
        let manifest = ManifestId {
            directory: [15; 16],
            revision: [26; 16],
        };
        store
            .stage_directory(
                &key,
                manifest,
                &[Entry {
                    name: Name::new("document.txt").unwrap(),
                    target: newer,
                }],
            )
            .unwrap();
        let replacement = store
            .prepare(&key, store.head(&key).unwrap(), manifest)
            .unwrap();
        store.publish(replacement).unwrap();
        recipient_document
            .dispatch(&authority, recipient_execution, &request[..size], |reply| {
                assert!(matches!(
                    document::decode_response(&recipient_open, reply)
                        .unwrap()
                        .outcome,
                    Err(document::Failure::StaleVersion)
                ));
                Ok::<_, ()>(())
            })
            .unwrap();
        let current = ledger.current(READER.record_id).unwrap();
        assert!(matches!(
            Prepared::verify_named(
                &authority,
                recipient_execution,
                binding(waiting.session),
                &mut ledger,
                make_proof(&signing, &current, waiting.challenge, 5),
                presence(waiting.session),
                "document.txt",
            ),
            Err(ApprovalError::Document(
                crate::documents::DocumentError::StaleVersion
            ))
        ));

        let metadata_execution = ExecutionIdentity {
            process_instance: [28; 16],
            profile: ProfileId([29; 16]),
            ..execution
        };
        let mut entries = store.read_directory(&key, manifest).unwrap();
        entries.push(Entry {
            name: Name::new("other.txt").unwrap(),
            target: store
                .stage_object(
                    &key,
                    ResourceId([31; 16]),
                    VersionId([32; 16]),
                    5,
                    b"other".as_slice(),
                )
                .unwrap(),
        });
        for revision in 40..56 {
            let root = ManifestId {
                revision: [revision; 16],
                ..manifest
            };
            store.stage_directory(&key, root, &entries).unwrap();
            let prepared = store
                .prepare(&key, store.head(&key).unwrap(), root)
                .unwrap();
            store.publish(prepared).unwrap();
        }
        let metadata = ApprovalIntent {
            execution: metadata_execution,
            operations: vec![Operation::BrowseMetadata],
            ..intent
        };
        assert!(
            authority
                .begin_authentication(deadline, metadata.clone())
                .is_err()
        );
        let request_metadata = authority
            .begin_metadata_authentication(deadline, metadata.clone())
            .unwrap();
        let current = ledger.current(READER.record_id).unwrap();
        assert!(matches!(
            Prepared::verify_named(
                &authority,
                metadata_execution,
                binding(request_metadata.session),
                &mut ledger,
                make_proof(&signing, &current, request_metadata.challenge, 6),
                presence(request_metadata.session),
                "document.txt",
            ),
            Err(ApprovalError::Authority(_))
        ));
        let mut metadata_document = Prepared::verify_metadata(
            &authority,
            metadata_execution,
            binding(request_metadata.session),
            &mut ledger,
            make_proof(&signing, &current, request_metadata.challenge, 6),
            presence(request_metadata.session),
            "document.txt",
        )
        .unwrap()
        .activate(&authority)
        .unwrap();
        let mut call_metadata =
            |metadata_document: &mut crate::documents::endpoint::SessionDocument,
             command: document::Command<'static>| {
                let command = document::Request {
                    session: metadata_document.target().session,
                    command,
                    ..open
                };
                let size = document::encode_request(&command, &mut request).unwrap();
                let mut reply = Vec::new();
                metadata_document
                    .dispatch(&authority, metadata_execution, &request[..size], |frame| {
                        reply.extend_from_slice(frame);
                        Ok::<_, ()>(())
                    })
                    .unwrap();
                (command, reply)
            };
        let (command, reply) = call_metadata(&mut metadata_document, document::Command::Location);
        assert!(matches!(
            document::decode_response(&command, &reply).unwrap().outcome,
            Ok(document::Success::Located { version, components })
                if version == VersionId([25; 16]) && components == ["document.txt"]
        ));
        let (command, reply) = call_metadata(&mut metadata_document, document::Command::Details);
        assert!(matches!(
            document::decode_response(&command, &reply).unwrap().outcome,
            Ok(document::Success::Described { version, length: 4, components, can_delete: false })
                if version == VersionId([25; 16]) && components == ["document.txt"]
        ));
        #[cfg(windows)]
        let current_preview_scope = std::cell::Cell::new(None);
        #[cfg(windows)]
        let try_current_preview = |metadata: &mut crate::documents::endpoint::SessionDocument,
                                   current| {
            use vault_protocol::document::history_preview;
            let request = history_preview::Request {
                id: RequestId([91; 16]),
                session: metadata.target().session,
                retained: current,
                current,
                profile: ProfileId([92; 16]),
            };
            let mut response = Vec::new();
            metadata
                .dispatch_history_preview(
                    &authority,
                    metadata_execution,
                    request,
                    |submission| {
                        assert_eq!(submission.request, request);
                        assert_eq!(submission.length, 4);
                        assert!(submission.checkpoint.sequence > 1);
                        current_preview_scope.set(Some(crate::coordinator::HistoryPreviewScope {
                            collection: submission.collection,
                            checkpoint: submission.checkpoint,
                            current,
                            retained: current,
                            length: submission.length,
                        }));
                        Err(broker::Refusal::Unavailable)
                    },
                    |frame| {
                        response.extend_from_slice(frame);
                        Ok::<_, ()>(())
                    },
                )
                .unwrap();
            history_preview::decode_reply(request, &response)
                .unwrap()
                .outcome
        };
        #[cfg(windows)]
        assert_eq!(
            try_current_preview(&mut metadata_document, VersionId([25; 16])),
            Err(broker::Refusal::Denied),
        );
        let (command, reply) = call_metadata(
            &mut metadata_document,
            document::Command::History {
                after: None,
                include_restore: true,
                include_dates: false,
            },
        );
        let Ok(document::Success::HistoryPage {
            current,
            next: Some(next),
            versions,
            can_restore: false,
            dates: None,
        }) = document::decode_response(&command, &reply).unwrap().outcome
        else {
            panic!("expected first history page")
        };
        assert_eq!(current, VersionId([25; 16]));
        assert!(versions.is_empty());
        #[cfg(windows)]
        {
            assert_eq!(
                try_current_preview(&mut metadata_document, VersionId([24; 16])),
                Err(broker::Refusal::Denied),
            );
            assert_eq!(
                try_current_preview(&mut metadata_document, current),
                Err(broker::Refusal::Unavailable),
            );
            let scope = current_preview_scope.get().unwrap();
            let preview = authority
                .begin_history_preview_authentication(
                    deadline,
                    recipient_intent.clone(),
                    crate::coordinator::HistoryPreviewSource {
                        target: metadata_document.target(),
                        execution: metadata_execution,
                    },
                    scope,
                )
                .unwrap();
            let enrollment = ledger.current(READER.record_id).unwrap();
            let mut document = Prepared::verify_history_preview(
                &authority,
                recipient_execution,
                binding(preview.session),
                &mut ledger,
                make_proof(&signing, &enrollment, preview.challenge, 7),
                presence(preview.session),
                (scope, "document.txt"),
            )
            .unwrap()
            .activate(&authority)
            .unwrap();
            let command = document::Request {
                id: RequestId([93; 16]),
                session: preview.session,
                command: document::Command::Open { limit: 4 },
            };
            let mut frame = [0; 128];
            let used = document::encode_request(&command, &mut frame).unwrap();
            document
                .dispatch(&authority, recipient_execution, &frame[..used], |reply| {
                    assert!(matches!(
                        document::decode_response(&command, reply).unwrap().outcome,
                        Ok(document::Success::Opened {
                            version,
                            editable: false,
                            bytes: b"next",
                            ..
                        }) if version == current
                    ));
                    Ok::<_, ()>(())
                })
                .unwrap();
        }
        let (command, reply) = call_metadata(
            &mut metadata_document,
            document::Command::History {
                after: Some(next),
                include_restore: true,
                include_dates: true,
            },
        );
        assert!(
            matches!(document::decode_response(&command, &reply).unwrap().outcome,
            Ok(document::Success::HistoryPage { current, next: None, versions, can_restore: true, dates: Some(dates) })
                if current == VersionId([25; 16])
                    && versions == [document::HistoryVersion { version, length: 4 }]
                    && dates.base == Some(current_date)
                    && dates.rows == [Some(first_date)])
        );
        let (command, reply) = call_metadata(
            &mut metadata_document,
            document::Command::History {
                after: Some(next),
                include_restore: true,
                include_dates: false,
            },
        );
        assert!(matches!(
            document::decode_response(&command, &reply).unwrap().outcome,
            Err(document::Failure::StaleVersion)
        ));
        for command in [
            document::Command::Open { limit: 4 },
            document::Command::BeginOpen { limit: 4 },
            document::Command::Save {
                expected: VersionId([25; 16]),
                bytes: b"deny",
            },
        ] {
            let (command, reply) = call_metadata(&mut metadata_document, command);
            assert!(matches!(
                document::decode_response(&command, &reply).unwrap().outcome,
                Err(document::Failure::AccessDenied)
            ));
        }

        use vault_protocol::{broker::restore, document::history_restore};
        let try_restore = |metadata_document: &mut crate::documents::endpoint::SessionDocument,
                           action,
                           submit: &mut dyn FnMut(
            crate::documents::endpoint::FileActionSubmission,
        )
            -> Result<restore::State, broker::Refusal>| {
            let request = history_restore::Request {
                id: RequestId([90; 16]),
                session: metadata_document.target().session,
                action,
            };
            let mut reply = Vec::new();
            metadata_document
                .dispatch_history_restore(
                    &authority,
                    metadata_execution,
                    request,
                    submit,
                    |frame| {
                        reply.extend_from_slice(frame);
                        Ok::<_, ()>(())
                    },
                )
                .unwrap();
            history_restore::decode_reply(request, &reply).unwrap()
        };
        let current = VersionId([25; 16]);
        let ticket = RequestId([90; 16]);
        let delete_action = history_restore::Action::Delete { current };
        assert_eq!(
            try_restore(&mut metadata_document, delete_action, &mut |_| panic!(
                "version had no deletion offer"
            )),
            Err(broker::Refusal::Denied),
        );
        let (command, reply) =
            call_metadata(&mut metadata_document, document::Command::DetailsActions);
        assert!(matches!(
            document::decode_response(&command, &reply).unwrap().outcome,
            Ok(document::Success::Described { version, can_delete: true, .. }) if version == current,
        ));
        assert_eq!(
            try_restore(
                &mut metadata_document,
                history_restore::Action::Delete {
                    current: VersionId([95; 16])
                },
                &mut |_| panic!("another version was forwarded for deletion")
            ),
            Err(broker::Refusal::Denied),
        );
        assert_eq!(
            try_restore(&mut metadata_document, delete_action, &mut |submission| {
                assert_eq!(
                    submission.request,
                    FileActionRequest::Delete(broker::delete::Request::Start(
                        broker::delete::Start {
                            vault: VAULT,
                            resource: file,
                            current,
                        }
                    ))
                );
                Ok(restore::State::Pending(ticket))
            }),
            Ok(restore::State::Pending(ticket))
        );
        assert_eq!(
            try_restore(
                &mut metadata_document,
                history_restore::Action::Status(ticket),
                &mut |submission| {
                    assert_eq!(
                        submission.request,
                        FileActionRequest::Delete(broker::delete::Request::Status(ticket))
                    );
                    Ok(restore::State::Declined)
                }
            ),
            Ok(restore::State::Declined)
        );
        for action in [
            history_restore::Action::Start {
                retained: VersionId([32; 16]),
                current,
            },
            history_restore::Action::Start {
                retained: version,
                current: VersionId([24; 16]),
            },
            history_restore::Action::Status(ticket),
        ] {
            assert_eq!(
                try_restore(&mut metadata_document, action, &mut |_| panic!(
                    "ineligible restore forwarded"
                )),
                Err(broker::Refusal::Denied)
            );
        }
        let start = history_restore::Action::Start {
            retained: version,
            current,
        };
        // An invalidated history page must be refetched before it can authorize a restore.
        assert_eq!(
            try_restore(&mut metadata_document, start, &mut |_| panic!(
                "stale history was accepted for restore"
            )),
            Err(broker::Refusal::Denied)
        );
        let (command, reply) = call_metadata(
            &mut metadata_document,
            document::Command::History {
                after: None,
                include_restore: true,
                include_dates: false,
            },
        );
        let Ok(document::Success::HistoryPage {
            next: Some(next), ..
        }) = document::decode_response(&command, &reply).unwrap().outcome
        else {
            panic!("expected a refreshed history cursor");
        };
        let (command, reply) = call_metadata(
            &mut metadata_document,
            document::Command::History {
                after: Some(next),
                include_restore: true,
                include_dates: false,
            },
        );
        assert!(matches!(
            document::decode_response(&command, &reply).unwrap().outcome,
            Ok(document::Success::HistoryPage {
                can_restore: true,
                ..
            })
        ));
        assert_eq!(
            try_restore(&mut metadata_document, start, &mut |submission| {
                assert_eq!(submission.caller, metadata_execution);
                assert_eq!(submission.source.session, request_metadata.session);
                assert_eq!(submission.id, ticket);
                assert_eq!(
                    submission.request,
                    FileActionRequest::Restore(restore::Request::Start(restore::Start {
                        vault: VAULT,
                        resource: file,
                        retained: version,
                        current
                    }))
                );
                Ok(restore::State::Pending(ticket))
            }),
            Ok(restore::State::Pending(ticket))
        );
        assert_eq!(
            try_restore(
                &mut metadata_document,
                history_restore::Action::Status(RequestId([91; 16])),
                &mut |_| panic!("unowned receipt forwarded")
            ),
            Err(broker::Refusal::Denied),
        );
        assert_eq!(
            try_restore(
                &mut metadata_document,
                history_restore::Action::Status(ticket),
                &mut |submission| {
                    assert_eq!(
                        submission.request,
                        FileActionRequest::Restore(restore::Request::Status(ticket))
                    );
                    Ok(restore::State::Committed(VersionId([92; 16])))
                }
            ),
            Ok(restore::State::Committed(VersionId([92; 16])))
        );

        let mode = || document::Command::RemovedHistory {
            after: None,
            include_restore: true,
            include_dates: true,
        };
        let (command, reply) = call_metadata(&mut metadata_document, mode());
        assert!(matches!(
            document::decode_response(&command, &reply).unwrap().outcome,
            Err(document::Failure::AccessDenied)
        ));
        entries.retain(|entry| entry.name.as_str() == "other.txt");
        for revision in 70..87 {
            let root = ManifestId {
                revision: [revision; 16],
                ..manifest
            };
            store.stage_directory(&key, root, &entries).unwrap();
            let prepared = store
                .prepare(&key, store.head(&key).unwrap(), root)
                .unwrap();
            store.publish(prepared).unwrap();
        }
        let request_removed = authority
            .begin_metadata_authentication(deadline, metadata)
            .unwrap();
        let current = ledger.current(READER.record_id).unwrap();
        let mut removed_document = Prepared::verify_metadata(
            &authority,
            metadata_execution,
            binding(request_removed.session),
            &mut ledger,
            make_proof(&signing, &current, request_removed.challenge, 8),
            presence(request_removed.session),
            "document.txt",
        )
        .unwrap()
        .activate(&authority)
        .unwrap();
        let (command, reply) = call_metadata(&mut removed_document, mode());
        let Ok(document::Success::RemovedHistoryPage {
            removed: None,
            next: Some(next),
            versions,
            can_restore: false,
            dates: Some(dates),
        }) = document::decode_response(&command, &reply).unwrap().outcome
        else {
            panic!("expected bounded scan of newer roots without the file");
        };
        assert!(versions.is_empty());
        assert!(dates.base.is_none() && dates.rows.is_empty());
        let continuation = || document::Command::RemovedHistory {
            after: Some(next),
            include_restore: true,
            include_dates: true,
        };
        let (command, reply) = call_metadata(&mut removed_document, continuation());
        let Ok(document::Success::RemovedHistoryPage {
            removed: Some(removed),
            versions,
            can_restore: true,
            dates: Some(dates),
            ..
        }) = document::decode_response(&command, &reply).unwrap().outcome
        else {
            panic!("expected the last removed version");
        };
        assert_eq!(removed, VersionId([25; 16]));
        assert_eq!(versions.first().unwrap().version, removed);
        assert_eq!(dates.base, Some(current_date));
        assert_eq!(dates.rows, [Some(current_date)]);
        assert!(
            versions
                .iter()
                .all(|entry| entry.version != VersionId([32; 16]))
        );
        let (command, reply) = call_metadata(&mut removed_document, continuation());
        assert!(matches!(
            document::decode_response(&command, &reply).unwrap().outcome,
            Err(document::Failure::StaleVersion)
        ));

        for (retained, base) in [
            (VersionId([93; 16]), removed),
            (removed, VersionId([94; 16])),
        ] {
            assert_eq!(
                try_restore(
                    &mut removed_document,
                    history_restore::Action::StartDeleted {
                        retained,
                        removed: base
                    },
                    &mut |_| panic!("out-of-scope removed history was forwarded"),
                ),
                Err(broker::Refusal::Denied)
            );
        }
        let restore_removed = history_restore::Action::StartDeleted {
            retained: removed,
            removed,
        };
        assert_eq!(
            try_restore(&mut removed_document, restore_removed, &mut |submission| {
                assert_eq!(submission.source.session, request_removed.session);
                assert_eq!(
                    submission.request,
                    FileActionRequest::Restore(restore::Request::StartDeleted(
                        restore::DeletedStart {
                            vault: VAULT,
                            resource: file,
                            retained: removed,
                            removed,
                        }
                    ))
                );
                Ok(restore::State::Pending(ticket))
            }),
            Ok(restore::State::Pending(ticket))
        );
        assert_eq!(
            try_restore(&mut removed_document, restore_removed, &mut |_| panic!(
                "duplicate removed restore"
            )),
            Err(broker::Refusal::Denied)
        );
        assert_eq!(
            try_restore(
                &mut removed_document,
                history_restore::Action::Status(ticket),
                &mut |submission| {
                    assert_eq!(
                        submission.request,
                        FileActionRequest::Restore(restore::Request::Status(ticket))
                    );
                    Ok(restore::State::Failed)
                }
            ),
            Ok(restore::State::Failed)
        );

        ledger.revoke(&authority, READER.record_id).unwrap();
        let (command, reply) = call_metadata(&mut removed_document, mode());
        assert!(matches!(
            document::decode_response(&command, &reply).unwrap().outcome,
            Err(document::Failure::AccessDenied)
        ));
        assert_eq!(
            try_restore(&mut metadata_document, start, &mut |_| panic!(
                "revoked restore forwarded"
            )),
            Err(broker::Refusal::Denied)
        );
        let (command, reply) = call_metadata(
            &mut metadata_document,
            document::Command::History {
                after: None,
                include_restore: false,
                include_dates: false,
            },
        );
        assert!(matches!(
            document::decode_response(&command, &reply).unwrap().outcome,
            Err(document::Failure::AccessDenied)
        ));
        let (command, reply) = call_metadata(&mut metadata_document, document::Command::Details);
        assert!(matches!(
            document::decode_response(&command, &reply).unwrap().outcome,
            Err(document::Failure::AccessDenied)
        ));
        assert!(matches!(
            ledger.current(READER.record_id),
            Err(Error::Revoked)
        ));
        assert!(pending.activate(&authority).is_err());
        assert!(
            authority
                .authorize_view(execution, target(first.session))
                .is_err()
        );
    }

    #[test]
    fn revocation_persists_and_preverified_proof_cannot_revive_an_enrollment() {
        let dir = Scratch::new();
        let (signing, record) = enrollment(10);
        let mut ledger = Ledger::create(&dir.path(), ledger_key()).unwrap();
        ledger.insert(record.clone()).unwrap();
        let current = ledger.current(READER.record_id).unwrap();
        let first = make_proof(&signing, &current, [8; 32], 0);
        let duplicate = make_proof(&signing, &current, [8; 32], 0);
        let pending = make_proof(&signing, &current, [9; 32], 1);
        ledger.accept([8; 32], first).unwrap();
        assert!(matches!(
            ledger.accept([8; 32], duplicate),
            Err(Error::Replay)
        ));
        let authority = Coordinator::new([1; 8], 1, Vec::new());
        ledger.revoke(&authority, READER.record_id).unwrap();
        ledger.revoke(&authority, READER.record_id).unwrap();
        drop(ledger);

        let mut ledger = Ledger::open(&dir.path(), ledger_key()).unwrap();
        let entries = ledger.test_audit_payloads().unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0][..16], [0; 16]);
        assert_eq!(entries[0][16..32], READER.record_id);
        assert_eq!(entries[0][32..48], READER.principal.0);
        assert_eq!(entries[0][48..64], [0; 16]);
        assert_eq!(entries[0][72], 8);
        assert!(matches!(
            ledger.current(READER.record_id),
            Err(Error::Revoked)
        ));
        assert!(matches!(
            ledger.accept([9; 32], pending),
            Err(Error::Revoked)
        ));
        let mut aliased = record.clone();
        aliased.recipient.record_id = [99; 16];
        assert!(matches!(
            ledger.insert(aliased),
            Err(Error::ExistingCredential)
        ));
        assert!(matches!(
            ledger.insert(record),
            Err(Error::ExistingCredential)
        ));
    }

    #[test]
    fn audit_failure_cannot_prevent_durable_revocation() {
        let dir = Scratch::new();
        let (_, record) = enrollment(10);
        let mut ledger = Ledger::create(&dir.path(), ledger_key()).unwrap();
        ledger.insert(record).unwrap();
        ledger
            .connection
            .execute_batch(
                "CREATE TEMP TRIGGER reject_revoke_audit BEFORE INSERT ON database_audit
                 BEGIN SELECT RAISE(ROLLBACK, 'synthetic audit write failure'); END;",
            )
            .unwrap();
        let authority = Coordinator::new([1; 8], 1, Vec::new());
        ledger.revoke(&authority, READER.record_id).unwrap();
        drop(ledger);

        let mut ledger = Ledger::open(&dir.path(), ledger_key()).unwrap();
        assert!(matches!(
            ledger.current(READER.record_id),
            Err(Error::Revoked)
        ));
        ledger.revoke(&authority, READER.record_id).unwrap();
        assert!(ledger.test_audit_payloads().unwrap().is_empty());
    }

    #[test]
    fn association_snapshot_rejects_changed_counter_and_revoked_enrollment() {
        let dir = Scratch::new();
        let (signing, record) = enrollment(10);
        let mut ledger = Ledger::create(&dir.path(), ledger_key()).unwrap();
        ledger.insert(record).unwrap();
        let mut management = Ledger::open(&dir.path(), ledger_key()).unwrap();
        let original = ledger.current(READER.record_id).unwrap();
        ledger.require_current(&original).unwrap();

        let (_, substituted) = enrollment(11);
        let foreign = CurrentEnrollment {
            credential: substituted.enrolled().unwrap(),
            counter: original.counter,
        };
        assert!(matches!(
            ledger.require_current(&foreign),
            Err(Error::ApprovalMismatch)
        ));

        let proof = make_proof(&signing, &original, [8; 32], 1);
        management.accept([8; 32], proof).unwrap();
        assert!(matches!(
            ledger.require_current(&original),
            Err(Error::ApprovalMismatch)
        ));
        let current = ledger.current(READER.record_id).unwrap();
        ledger.require_current(&current).unwrap();
        management
            .revoke(&Coordinator::new([1; 8], 1, Vec::new()), READER.record_id)
            .unwrap();
        assert!(matches!(
            ledger.require_current(&current),
            Err(Error::Revoked)
        ));
    }

    #[test]
    fn ledger_rechecks_enrolled_key_and_binds_encrypted_rows_to_their_revision() {
        let dir = Scratch::new();
        let (_, record) = enrollment(10);
        let (different_key, substituted) = enrollment(11);
        let mut ledger = Ledger::create(&dir.path(), ledger_key()).unwrap();
        ledger.insert(record).unwrap();
        let foreign = CurrentEnrollment {
            credential: substituted.enrolled().unwrap(),
            counter: 0,
        };
        let proof = make_proof(&different_key, &foreign, [8; 32], 1);
        assert!(matches!(
            ledger.accept([8; 32], proof),
            Err(Error::ApprovalMismatch)
        ));

        let wrong_key = LedgerKey::from_protected_storage(VAULT, Zeroizing::new([9; 32]));
        assert!(matches!(
            Ledger::open(&dir.path(), wrong_key),
            Err(Error::Authentication)
        ));
        let raw = Connection::open(dir.path()).unwrap();
        raw.execute("UPDATE credentials SET revision=99", [])
            .unwrap();
        assert!(matches!(
            ledger.current(READER.record_id),
            Err(Error::Authentication)
        ));
    }
}
