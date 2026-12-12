//! Inactive recipient enrollment records persisted before remote commit.

#[cfg(any(windows, test))]
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
#[cfg(any(windows, test))]
use vault_core::storage::envelope::RecipientIdentity;
#[cfg(any(windows, test))]
use vault_protocol::VaultId;

#[cfg(windows)]
use super::DurableAssertion;
#[cfg(any(windows, test))]
use super::{
    Coordinator, EnrollmentAttempt, Error, ExecutionIdentity, Ledger, LedgerKey, PublishError,
    coordinator, database_audit, insert_stored,
    record::{MAX_SEALED_RECORD, Stored, open_payload, seal_payload},
    reject_duplicate,
};
#[cfg(any(windows, test))]
use crate::auth::registration::ConfirmedEnrollment;

pub(super) const SCHEMA: &str = "
    CREATE TABLE pending_remote_enrollments(
        id BLOB PRIMARY KEY CHECK(length(id)=16), body BLOB NOT NULL
    ) STRICT, WITHOUT ROWID;
";

#[cfg(any(windows, test))]
const HEADER: [u8; 8] = *b"MXPEND\x01\0";

#[cfg(any(windows, test))]
impl Ledger {
    /// Pending enrollment is sealed separately from live credentials.
    /// Persist it before sending the proof that can commit the host record.
    pub(crate) fn stage_remote_authorized(
        &mut self,
        authority: &Coordinator,
        attempt: EnrollmentAttempt,
        execution: ExecutionIdentity,
        enrollment: &ConfirmedEnrollment,
        host: [u8; 32],
        require_current: impl FnOnce() -> bool,
    ) -> Result<(), Error> {
        let (record, proof) = enrollment.parts();
        let identity = proof.recipient();
        self.check_remote_scope(attempt, execution, identity, host)?;
        authority
            .require_enrollment(attempt, execution)
            .map_err(Error::Authority)?;
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        reject_duplicate(&tx, &self.key, record, true)?;
        let pending = Stored::confirmed(record.clone(), proof);
        let sealed = seal_payload(
            &self.key,
            HEADER,
            &context(identity.vault, identity.record_id, host),
            pending.encode(),
        )?;
        if tx.execute(
            "INSERT OR IGNORE INTO pending_remote_enrollments(id,body) VALUES(?1,?2)",
            params![identity.record_id, sealed],
        )? != 1
        {
            return Err(Error::ExistingCredential);
        }
        if !require_current() {
            return Err(Error::Authority(coordinator::Error::Unavailable));
        }
        authority
            .commit_enrollment_stage(attempt, execution, || tx.commit())
            .map_err(publish_error)
    }

    pub(crate) fn pending_remote_fingerprint(
        &self,
        identity: RecipientIdentity,
        host: [u8; 32],
    ) -> Result<Option<[u8; 32]>, Error> {
        if identity.vault != self.key.vault {
            return Err(Error::WrongVault);
        }
        read_pending(&self.connection, &self.key, identity, host)?
            .map(|pending| {
                pending
                    .record
                    .enrolled()
                    .map(|credential| credential.binding())
            })
            .transpose()
    }

    #[cfg(windows)]
    pub(crate) fn enroll_remote_authorized(
        &mut self,
        authority: &Coordinator,
        attempt: EnrollmentAttempt,
        execution: ExecutionIdentity,
        enrollment: crate::sharing::SharedEnrollmentCommitted,
        host: [u8; 32],
        require_current: impl FnOnce() -> bool,
    ) -> Result<DurableAssertion, Error> {
        let confirmed = enrollment
            .into_local(attempt.session)
            .ok_or(Error::ApprovalMismatch)?;
        let (record, proof) = confirmed.into_parts();
        let identity = proof.recipient();
        let expected = Stored::confirmed(record, &proof);
        self.promote_remote_enrollment(
            authority,
            attempt,
            execution,
            (identity, host),
            |staged| Ok(staged.encode() == expected.encode()),
            require_current,
        )?;
        Ok(DurableAssertion { proof })
    }

    #[cfg(windows)]
    pub(crate) fn reconcile_remote_authorized(
        &mut self,
        authority: &Coordinator,
        attempt: EnrollmentAttempt,
        execution: ExecutionIdentity,
        receipt: crate::sharing::SharedEnrollmentStatus,
        require_current: impl FnOnce() -> bool,
    ) -> Result<Option<RecipientIdentity>, Error> {
        use vault_protocol::sharing::enrollment::Status;
        let (identity, host, fingerprint, status) = receipt.into_parts();
        match status {
            Status::Committed => {
                self.promote_remote_enrollment(
                    authority,
                    attempt,
                    execution,
                    (identity, host),
                    |staged| Ok(staged.record.enrolled()?.binding() == fingerprint),
                    require_current,
                )?;
                Ok(Some(identity))
            }
            Status::Retry => {
                self.discard_remote_enrollment(
                    authority,
                    attempt,
                    execution,
                    (identity, host),
                    fingerprint,
                    require_current,
                )?;
                Ok(None)
            }
        }
    }

    pub(super) fn discard_remote_enrollment(
        &mut self,
        authority: &Coordinator,
        attempt: EnrollmentAttempt,
        execution: ExecutionIdentity,
        (identity, host): (RecipientIdentity, [u8; 32]),
        fingerprint: [u8; 32],
        require_current: impl FnOnce() -> bool,
    ) -> Result<(), Error> {
        self.check_remote_scope(attempt, execution, identity, host)?;
        authority
            .require_enrollment(attempt, execution)
            .map_err(Error::Authority)?;
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let staged =
            read_pending(&tx, &self.key, identity, host)?.ok_or(Error::MissingCredential)?;
        if staged.record.enrolled()?.binding() != fingerprint {
            return Err(Error::ApprovalMismatch);
        }
        tx.execute(
            "DELETE FROM pending_remote_enrollments WHERE id=?1",
            [identity.record_id],
        )?;
        if !require_current() {
            return Err(Error::Authority(coordinator::Error::Unavailable));
        }
        authority
            .commit_enrollment_stage(attempt, execution, || tx.commit())
            .map_err(publish_error)
    }

    fn check_remote_scope(
        &self,
        attempt: EnrollmentAttempt,
        execution: ExecutionIdentity,
        identity: RecipientIdentity,
        host: [u8; 32],
    ) -> Result<(), Error> {
        if identity.vault != self.key.vault {
            return Err(Error::WrongVault);
        }
        if identity.vault != attempt.vault
            || identity.principal != execution.principal
            || host == [0; 32]
        {
            return Err(Error::ApprovalMismatch);
        }
        Ok(())
    }

    // The caller has confirmed the host committed the exact credential.
    pub(super) fn promote_remote_enrollment(
        &mut self,
        authority: &Coordinator,
        attempt: EnrollmentAttempt,
        execution: ExecutionIdentity,
        (identity, host): (RecipientIdentity, [u8; 32]),
        matches: impl FnOnce(&Stored) -> Result<bool, Error>,
        require_current: impl FnOnce() -> bool,
    ) -> Result<(), Error> {
        self.check_remote_scope(attempt, execution, identity, host)?;
        authority
            .require_enrollment(attempt, execution)
            .map_err(Error::Authority)?;
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let staged =
            read_pending(&tx, &self.key, identity, host)?.ok_or(Error::MissingCredential)?;
        if !matches(&staged)? {
            return Err(Error::ApprovalMismatch);
        }
        insert_stored(&tx, &self.key, staged, true)?;
        database_audit::record_credential_change(
            &tx,
            &self.key,
            attempt.session,
            identity.principal,
            identity.record_id,
            None,
        )?;
        tx.execute(
            "DELETE FROM pending_remote_enrollments WHERE id=?1",
            [identity.record_id],
        )?;
        if !require_current() {
            return Err(Error::Authority(coordinator::Error::Unavailable));
        }
        authority
            .commit_enrollment(attempt, execution, || tx.commit())
            .map_err(publish_error)
    }
}

#[cfg(any(windows, test))]
fn read_pending(
    connection: &Connection,
    key: &LedgerKey,
    identity: RecipientIdentity,
    host: [u8; 32],
) -> Result<Option<Stored>, Error> {
    let body: Option<Vec<u8>> = connection
        .query_row(
            "SELECT substr(body,1,?2) FROM pending_remote_enrollments WHERE id=?1",
            params![identity.record_id, MAX_SEALED_RECORD as i64 + 1],
            |row| row.get(0),
        )
        .optional()?;
    let Some(body) = body else {
        return Ok(None);
    };
    let associated = context(identity.vault, identity.record_id, host);
    let pending = Stored::decode(
        identity.vault,
        identity.record_id,
        &open_payload(key, HEADER, &associated, &body)?,
    )?;
    if pending.record.recipient != identity || pending.revoked || pending.last_challenge.is_none() {
        return Err(Error::ApprovalMismatch);
    }
    Ok(Some(pending))
}

#[cfg(any(windows, test))]
fn context(vault: VaultId, record: [u8; 16], host: [u8; 32]) -> [u8; 72] {
    let mut associated = [0; 72];
    associated[..8].copy_from_slice(&HEADER);
    associated[8..24].copy_from_slice(&vault.0);
    associated[24..40].copy_from_slice(&record);
    associated[40..].copy_from_slice(&host);
    associated
}

#[cfg(any(windows, test))]
fn publish_error(error: PublishError<rusqlite::Error>) -> Error {
    match error {
        PublishError::Authority(error) => Error::Authority(error),
        PublishError::Storage(error) => Error::DurabilityUnknown(error),
    }
}
