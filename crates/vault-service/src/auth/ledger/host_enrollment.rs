//! Order a remote enrollment commit and its retry against one another.

pub(super) const SCHEMA: &str = "
    CREATE TABLE host_enrollment_attempts(
        id BLOB PRIMARY KEY CHECK(length(id)=16), body BLOB NOT NULL
    ) STRICT, WITHOUT ROWID;
";

#[cfg(any(windows, test))]
mod admission {
    use std::time::Instant;

    use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
    use vault_core::storage::envelope::RecipientIdentity;
    use vault_protocol::{SessionId, sharing::enrollment::Status};
    use zeroize::Zeroizing;

    use crate::auth::{
        ledger::{
            Error, Ledger, LedgerKey, database_audit, insert_stored, read,
            record::{SEALED_RECORD_OVERHEAD, Stored, open_payload, seal_payload},
            reject_duplicate,
        },
        registration::{ConfirmedSharedEnrollment, PendingSharedEnrollment},
    };

    const HEADER: [u8; 8] = *b"MXHENR\x01\0";
    const CLAIM_BYTES: usize = 48;

    impl Ledger {
        /// Record the verified attestation before issuing the confirmation.
        /// A new verified attestation can supersede an abandoned connection.
        pub(crate) fn stage_host_enrollment(
            &mut self,
            pending: &PendingSharedEnrollment,
            current: impl FnOnce() -> bool,
        ) -> Result<(), Error> {
            let (record, session, deadline) = pending.host_record();
            let identity = record.recipient;
            if identity.vault != self.key.vault {
                return Err(Error::WrongVault);
            }
            let tx = self
                .connection
                .transaction_with_behavior(TransactionBehavior::Immediate)?;
            reject_duplicate(&tx, &self.key, record, true)?;
            let mut payload = Zeroizing::new(Vec::with_capacity(CLAIM_BYTES));
            payload.extend_from_slice(&session.0);
            payload.extend_from_slice(&record.enrolled()?.binding());
            let sealed = seal_payload(&self.key, HEADER, &context(identity), payload)?;
            tx.execute(
                "INSERT INTO host_enrollment_attempts(id,body) VALUES(?1,?2)
                 ON CONFLICT(id) DO UPDATE SET body=excluded.body",
                params![identity.record_id, sealed],
            )?;
            if Instant::now() >= deadline || !current() {
                return Err(Error::ApprovalMismatch);
            }
            tx.commit().map_err(Error::DurabilityUnknown)
        }

        pub(crate) fn enroll_shared_recipient(
            &mut self,
            enrollment: ConfirmedSharedEnrollment,
            require_current: impl Fn() -> bool,
        ) -> Result<RecipientIdentity, Error> {
            let recipient = enrollment.record.recipient;
            if recipient.vault != self.key.vault {
                return Err(Error::WrongVault);
            }
            let current = || Instant::now() < enrollment.deadline && require_current();
            if !current() {
                return Err(Error::ApprovalMismatch);
            }
            let tx = self
                .connection
                .transaction_with_behavior(TransactionBehavior::Immediate)?;
            let fingerprint = enrollment.record.enrolled()?.binding();
            if read_claim(&tx, &self.key, recipient)? != Some((enrollment.session, fingerprint)) {
                return Err(Error::ApprovalMismatch);
            }
            insert_stored(
                &tx,
                &self.key,
                Stored {
                    record: enrollment.record,
                    revoked: false,
                    counter: enrollment.counter,
                    last_challenge: Some(enrollment.challenge),
                },
                true,
            )?;
            database_audit::record_credential_change(
                &tx,
                &self.key,
                enrollment.session,
                recipient.principal,
                recipient.record_id,
                None,
            )?;
            clear_claim(&tx, recipient)?;
            if !current() {
                return Err(Error::ApprovalMismatch);
            }
            tx.commit().map_err(Error::DurabilityUnknown)?;
            Ok(recipient)
        }

        /// Check the exact credential or invalidate its earlier commit authorization
        /// under the same write lock used by enrollment.
        pub(crate) fn resolve_host_enrollment(
            &mut self,
            identity: RecipientIdentity,
            fingerprint: [u8; 32],
            current: impl FnOnce() -> bool,
        ) -> Result<Status, Error> {
            if identity.vault != self.key.vault {
                return Err(Error::WrongVault);
            }
            if fingerprint == [0; 32] {
                return Err(Error::ApprovalMismatch);
            }
            let tx = self
                .connection
                .transaction_with_behavior(TransactionBehavior::Immediate)?;
            let status = match read(&tx, &self.key, identity.record_id) {
                Ok((_, state)) => {
                    if state.record.recipient != identity
                        || state.revoked
                        || state.last_challenge.is_none()
                        || state.record.enrolled()?.binding() != fingerprint
                    {
                        return Err(Error::ApprovalMismatch);
                    }
                    Status::Committed
                }
                Err(Error::MissingCredential) => {
                    if let Some((_, active_fingerprint)) = read_claim(&tx, &self.key, identity)?
                        && active_fingerprint == fingerprint
                    {
                        clear_claim(&tx, identity)?;
                    }
                    Status::Retry
                }
                Err(error) => return Err(error),
            };
            if !current() {
                return Err(Error::ApprovalMismatch);
            }
            tx.commit().map_err(Error::DurabilityUnknown)?;
            Ok(status)
        }
    }

    fn clear_claim(connection: &Connection, identity: RecipientIdentity) -> Result<(), Error> {
        connection.execute(
            "DELETE FROM host_enrollment_attempts WHERE id=?1",
            [identity.record_id],
        )?;
        Ok(())
    }

    fn read_claim(
        connection: &Connection,
        key: &LedgerKey,
        identity: RecipientIdentity,
    ) -> Result<Option<(SessionId, [u8; 32])>, Error> {
        let body: Option<Vec<u8>> = connection
            .query_row(
                "SELECT substr(body,1,?2) FROM host_enrollment_attempts WHERE id=?1",
                params![
                    identity.record_id,
                    (CLAIM_BYTES + SEALED_RECORD_OVERHEAD + 1) as i64
                ],
                |row| row.get(0),
            )
            .optional()?;
        let Some(body) = body else {
            return Ok(None);
        };
        let opened = open_payload(key, HEADER, &context(identity), &body)?;
        let (session, fingerprint) = opened
            .split_first_chunk::<16>()
            .ok_or(Error::InvalidRecord)?;
        let fingerprint: [u8; 32] = fingerprint.try_into().map_err(|_| Error::InvalidRecord)?;
        if *session == [0; 16] || fingerprint == [0; 32] {
            return Err(Error::InvalidRecord);
        }
        Ok(Some((SessionId(*session), fingerprint)))
    }

    fn context(identity: RecipientIdentity) -> [u8; 72] {
        let mut bytes = [0; 72];
        bytes[..8].copy_from_slice(&HEADER);
        bytes[8..24].copy_from_slice(&identity.vault.0);
        bytes[24..40].copy_from_slice(&identity.principal.0);
        bytes[40..56].copy_from_slice(&identity.record_id);
        bytes[56..].copy_from_slice(&identity.key_id);
        bytes
    }
}
