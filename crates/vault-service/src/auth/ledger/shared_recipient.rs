//! Signature-only proof against the host's durable recipient enrollment.

use std::time::Instant;

use rusqlite::TransactionBehavior;
use vault_core::{policy::PrincipalId, storage::envelope::RecipientIdentity};
use vault_protocol::VaultId;

use super::{
    AssertionRequest, Error, Ledger, SharedAssertion, SharedChallenge, read, record_assertion,
    update,
};
use crate::auth::verify::{self, SignedResponse};

/// The host retains this attempt with the originating connection. Completion
/// consumes it regardless of outcome.
pub struct PendingSharedAssertion {
    recipient: RecipientIdentity,
    request: AssertionRequest,
    deadline: Instant,
}

impl PendingSharedAssertion {
    pub fn challenge(&self) -> SharedChallenge<'_> {
        SharedChallenge {
            challenge: self.request.challenge(),
            rp_id: self.request.rp_id(),
            credential: self.request.credential_id(),
        }
    }

    pub(crate) fn deadline(&self) -> Instant {
        self.deadline
    }
}

impl Ledger {
    #[cfg(windows)]
    pub(crate) fn require_vacant_shared_enrollment(
        &self,
        vault: VaultId,
        record_id: [u8; 16],
    ) -> Result<(), Error> {
        if vault != self.key.vault {
            return Err(Error::WrongVault);
        }
        match read(&self.connection, &self.key, record_id) {
            Err(Error::MissingCredential) => Ok(()),
            Ok(_) => Err(Error::ExistingCredential),
            Err(error) => Err(error),
        }
    }

    /// The host must resolve the principal and enrollment from the verified
    /// account and its protected policy before beginning this challenge.
    pub(crate) fn begin_shared_recipient(
        &self,
        vault: VaultId,
        principal: PrincipalId,
        enrollment: [u8; 16],
        deadline: Instant,
    ) -> Result<PendingSharedAssertion, Error> {
        if vault != self.key.vault {
            return Err(Error::WrongVault);
        }
        if Instant::now() >= deadline {
            return Err(Error::ApprovalMismatch);
        }
        let current = self.current(enrollment)?;
        let recipient = current.credential.recipient();
        if recipient.principal != principal {
            return Err(Error::ApprovalMismatch);
        }
        let mut challenge = [0; 32];
        getrandom::fill(&mut challenge).map_err(Error::Entropy)?;
        let request = current
            .request(challenge)
            .map_err(|_| Error::InvalidRecord)?;
        Ok(PendingSharedAssertion {
            recipient,
            request,
            deadline,
        })
    }

    /// Commit a fresh signature and return the enrolled identity. Continued
    /// presence, recipient endpoint enforcement, and grants are checked
    /// separately before the host grants any access.
    pub fn accept_shared_recipient(
        &mut self,
        pending: PendingSharedAssertion,
        assertion: SharedAssertion<'_>,
    ) -> Result<RecipientIdentity, Error> {
        if Instant::now() >= pending.deadline {
            return Err(Error::ApprovalMismatch);
        }
        if pending.recipient.vault != self.key.vault {
            return Err(Error::WrongVault);
        }
        let id = pending.recipient.record_id;
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (revision, mut state) = read(&tx, &self.key, id)?;
        if state.revoked {
            return Err(Error::Revoked);
        }
        if state.record.recipient != pending.recipient {
            return Err(Error::ApprovalMismatch);
        }
        let challenge = pending.request.challenge();
        let counter = state
            .record
            .enrolled()?
            .verify_signature(
                challenge,
                state.counter,
                &pending.request,
                SignedResponse {
                    credential: assertion.credential,
                    authenticator_data: assertion.authenticator_data,
                    signature: assertion.signature,
                },
            )
            .map_err(|error| match error {
                verify::Error::CounterDidNotAdvance => Error::CounterDidNotAdvance,
                _ => Error::Authentication,
            })?;
        record_assertion(&mut state, challenge, counter)?;
        update(&tx, &self.key, id, revision, &state)?;
        if Instant::now() >= pending.deadline {
            return Err(Error::ApprovalMismatch);
        }
        tx.commit().map_err(Error::DurabilityUnknown)?;
        if Instant::now() >= pending.deadline {
            return Err(Error::ApprovalMismatch);
        }
        Ok(pending.recipient)
    }
}
