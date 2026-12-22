//! Confirm a fresh assertion after trusted credential attestation.

#[cfg(any(windows, test))]
use crate::auth::verify::SignedResponse;
#[cfg(any(windows, test))]
use std::time::Instant;
#[cfg(any(windows, test))]
use vault_core::storage::envelope::{RecipientIdentity, RecipientKind};
#[cfg(any(windows, test))]
use vault_protocol::{SessionId, VaultId, sharing::recipient::Assertion};

use crate::auth::{
    AssertionRequest, InputError,
    ledger::{self, EnrollmentRecord},
    verify::{self, EnrolledCredential, UnverifiedAssertion, VerifiedAssertion},
};

#[cfg(any(windows, test))]
use super::Request;

pub struct PendingEnrollment {
    record: EnrollmentRecord,
    credential: EnrolledCredential,
    request: AssertionRequest,
    initial_counter: u32,
    creation_challenge: [u8; 32],
}

pub struct ConfirmedEnrollment {
    record: EnrollmentRecord,
    proof: VerifiedAssertion,
    creation_challenge: [u8; 32],
}

/// A host verifies possession of the attested key without receiving PRF output.
#[cfg(any(windows, test))]
pub struct PendingSharedEnrollment {
    pending: PendingEnrollment,
    session: SessionId,
    deadline: Instant,
}

#[cfg(any(windows, test))]
pub struct ConfirmedSharedEnrollment {
    pub(in crate::auth) record: EnrollmentRecord,
    pub(in crate::auth) challenge: [u8; 32],
    pub(in crate::auth) counter: u32,
    pub(in crate::auth) session: SessionId,
    pub(in crate::auth) deadline: Instant,
}

#[derive(Debug)]
pub enum EnrollmentError {
    InvalidScope,
    Expired,
    Entropy(getrandom::Error),
    InvalidChallenge,
    Ledger(ledger::Error),
    Request(InputError),
    Assertion(verify::Error),
}

impl PendingEnrollment {
    /// Only the adapter that established attestation trust may supply these
    /// values. Keep the result in the service for one management attempt.
    #[cfg(any(windows, test))]
    pub(in crate::auth) fn from_attestation(
        vault: VaultId,
        registration: &Request,
        credential_id: &[u8],
        public_key: [u8; 65],
        initial_counter: u32,
    ) -> Result<Self, EnrollmentError> {
        Self::from_attestation_for_record(
            vault,
            random()?,
            registration,
            credential_id,
            public_key,
            initial_counter,
        )
    }

    #[cfg(any(windows, test))]
    pub(in crate::auth) fn from_attestation_for_record(
        vault: VaultId,
        record_id: [u8; 16],
        registration: &Request,
        credential_id: &[u8],
        public_key: [u8; 65],
        initial_counter: u32,
    ) -> Result<Self, EnrollmentError> {
        let recipient = RecipientIdentity {
            vault,
            kind: RecipientKind::Credential,
            principal: registration.principal(),
            record_id,
            key_id: random()?,
        };
        Self::for_attested_identity(
            recipient,
            registration,
            credential_id,
            public_key,
            initial_counter,
            (random()?, random()?),
        )
    }

    #[cfg(any(windows, test))]
    pub(in crate::auth) fn for_attested_identity(
        recipient: RecipientIdentity,
        registration: &Request,
        credential_id: &[u8],
        public_key: [u8; 65],
        initial_counter: u32,
        (challenge, salt): ([u8; 32], [u8; 32]),
    ) -> Result<Self, EnrollmentError> {
        if recipient.vault.0 == [0; 16]
            || recipient.kind != RecipientKind::Credential
            || recipient.principal != registration.principal()
            || recipient.record_id == [0; 16]
            || recipient.key_id == [0; 16]
        {
            return Err(EnrollmentError::InvalidScope);
        }
        if challenge == [0; 32] || challenge == registration.challenge() {
            return Err(EnrollmentError::InvalidChallenge);
        }
        let record = EnrollmentRecord::new(
            recipient,
            registration.rp_id(),
            credential_id,
            public_key,
            salt,
        )
        .map_err(EnrollmentError::Ledger)?;
        let credential = record.enrolled().map_err(EnrollmentError::Ledger)?;
        let request = credential
            .request(challenge)
            .map_err(EnrollmentError::Request)?;
        Ok(Self {
            record,
            credential,
            request,
            initial_counter,
            creation_challenge: registration.challenge(),
        })
    }

    #[cfg(windows)]
    pub(in crate::auth) fn from_shared_confirmation(
        recipient: RecipientIdentity,
        registration: &Request,
        credential_id: &[u8],
        public_key: [u8; 65],
        initial_counter: u32,
        confirmation: &AssertionRequest,
    ) -> Result<Self, EnrollmentError> {
        if confirmation.rp_id() != registration.rp_id()
            || confirmation.credential_id() != credential_id
        {
            return Err(EnrollmentError::InvalidScope);
        }
        Self::for_attested_identity(
            recipient,
            registration,
            credential_id,
            public_key,
            initial_counter,
            (confirmation.challenge(), confirmation.prf_input()),
        )
    }

    pub fn request(&self) -> &AssertionRequest {
        &self.request
    }

    /// Consume the attempt. The capture must come from the trusted USB
    /// prompt, which checks the native PRF result and transport.
    pub fn confirm(
        self,
        assertion: UnverifiedAssertion,
    ) -> Result<ConfirmedEnrollment, EnrollmentError> {
        let proof = self
            .credential
            .verify(
                self.request.challenge(),
                self.initial_counter,
                &self.request,
                assertion,
            )
            .map_err(EnrollmentError::Assertion)?;
        Ok(ConfirmedEnrollment {
            record: self.record,
            proof,
            creation_challenge: self.creation_challenge,
        })
    }
}

#[cfg(any(windows, test))]
impl PendingSharedEnrollment {
    pub(in crate::auth) fn from_attestation(
        recipient: RecipientIdentity,
        registration: &Request,
        credential_id: &[u8],
        public_key: [u8; 65],
        initial_counter: u32,
        session: SessionId,
        deadline: Instant,
    ) -> Result<Self, EnrollmentError> {
        if Instant::now() >= deadline {
            return Err(EnrollmentError::Expired);
        }
        if session.0 == [0; 16] {
            return Err(EnrollmentError::InvalidScope);
        }
        let pending = PendingEnrollment::for_attested_identity(
            recipient,
            registration,
            credential_id,
            public_key,
            initial_counter,
            (random()?, random()?),
        )?;
        Ok(Self {
            pending,
            session,
            deadline,
        })
    }

    pub(in crate::auth) fn host_record(&self) -> (&EnrollmentRecord, SessionId, Instant) {
        (&self.pending.record, self.session, self.deadline)
    }

    pub fn request(&self) -> &AssertionRequest {
        self.pending.request()
    }

    pub fn confirm(
        self,
        assertion: Assertion<'_>,
    ) -> Result<ConfirmedSharedEnrollment, EnrollmentError> {
        if Instant::now() >= self.deadline {
            return Err(EnrollmentError::Expired);
        }
        let challenge = self.pending.request.challenge();
        let counter = self
            .pending
            .credential
            .verify_signature(
                challenge,
                self.pending.initial_counter,
                &self.pending.request,
                SignedResponse {
                    credential: assertion.credential,
                    authenticator_data: assertion.authenticator_data,
                    signature: assertion.signature,
                },
            )
            .map_err(EnrollmentError::Assertion)?;
        Ok(ConfirmedSharedEnrollment {
            record: self.pending.record,
            challenge,
            counter,
            session: self.session,
            deadline: self.deadline,
        })
    }
}

impl ConfirmedEnrollment {
    pub(in crate::auth) fn creation_challenge(&self) -> [u8; 32] {
        self.creation_challenge
    }

    pub(in crate::auth) fn recipient(&self) -> vault_core::storage::envelope::RecipientIdentity {
        self.proof.recipient()
    }

    #[cfg(windows)]
    pub(crate) fn matches_shared_confirmation(
        &self,
        identity: RecipientIdentity,
        creation: [u8; 32],
        confirmation: [u8; 32],
    ) -> bool {
        self.proof.recipient() == identity
            && self.creation_challenge == creation
            && self.proof.challenge() == confirmation
    }

    #[cfg(any(windows, test))]
    pub(in crate::auth) fn parts(&self) -> (&EnrollmentRecord, &VerifiedAssertion) {
        (&self.record, &self.proof)
    }

    pub(in crate::auth) fn into_parts(self) -> (EnrollmentRecord, VerifiedAssertion) {
        (self.record, self.proof)
    }
}

#[cfg(any(windows, test))]
fn random<const N: usize>() -> Result<[u8; N], EnrollmentError> {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes).map_err(EnrollmentError::Entropy)?;
    Ok(bytes)
}
