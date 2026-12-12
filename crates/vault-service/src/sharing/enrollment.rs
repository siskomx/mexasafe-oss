//! Exchange attestation and signed possession evidence over authenticated TLS.

use std::{
    io::{self, Read, Write},
    time::Instant,
};

use vault_core::storage::envelope::RecipientIdentity;
use vault_protocol::{
    RequestId, SessionId,
    prompt::{
        Binding,
        enrollment::{self, Capture, Confirmation, Creation, Purpose},
    },
    sharing::{
        enrollment::{self as wire, Identity, Offer, Stage, Status, StatusChallenge},
        recipient,
    },
};

use super::{BoundRecipientConnection, Connection};
use crate::auth::{
    AssertionRequest, InputError,
    ledger::Ledger,
    registration::{ConfirmedEnrollment, EnrollmentError, VaultRegistration},
    windows::{RegistrationCapture, attestation::SharedEnrollmentError},
};

#[derive(Debug)]
pub enum Error {
    Io(io::Error),
    Frame(vault_protocol::prompt::Error),
    SignatureFrame(recipient::Error),
    Attestation(SharedEnrollmentError),
    Enrollment(EnrollmentError),
    Ledger(crate::auth::ledger::Error),
    Request(InputError),
    WrongScope,
    Declined,
}

impl BoundRecipientConnection {
    pub(crate) fn serve_enrollment_status(
        mut self,
        ledger: &mut Ledger,
        deadline: Instant,
        current: impl FnOnce() -> bool,
    ) -> Result<(), Error> {
        let identity = self
            .authorized_initial_identity()
            .ok_or(Error::WrongScope)?;
        self.connection.0.get_mut().deadline = Some(deadline);
        let payload = receive(&mut self.connection, Stage::StatusChallenge)?;
        let challenge = StatusChallenge::decode(&payload).map_err(Error::Frame)?;
        let status = ledger
            .resolve_host_enrollment(identity, challenge.fingerprint, || {
                Instant::now() < deadline && current()
            })
            .map_err(Error::Ledger)?;
        send(
            &mut self.connection,
            Stage::StatusProof,
            &challenge.reply(status),
        )
    }

    pub(crate) fn serve_initial_enrollment(
        mut self,
        ledger: &mut Ledger,
        policy: &VaultRegistration,
        user_label: &str,
        deadline: Instant,
        current: impl Fn() -> bool,
    ) -> Result<(), Error> {
        if !current() {
            return Err(Error::WrongScope);
        }
        let attempt = self
            .prepare_initial_enrollment(ledger, policy, user_label, deadline)
            .map_err(Error::Attestation)?;
        let recipient = attempt.recipient();
        let request = attempt.request();
        let binding = Binding {
            id: RequestId(recipient.record_id),
            session: attempt.session(),
            challenge: request.challenge(),
        };
        let offer = Offer {
            identity: Identity {
                record_id: recipient.record_id,
                key_id: recipient.key_id,
            },
            creation: Creation {
                binding,
                vault: recipient.vault,
                principal: recipient.principal.0,
                purpose: Purpose::Initial,
                verify_for_ms: remaining_ms(deadline)?,
                user_label: request.label(),
                vault_label: attempt.vault_label(),
                rp_id: request.rp_id(),
            },
        };
        let connection = &mut self.connection;
        connection.0.get_mut().deadline = Some(deadline);
        send(
            connection,
            Stage::Offer,
            &offer.encode().map_err(Error::Frame)?,
        )?;

        let frame = receive(connection, Stage::Attestation)?;
        let capture = enrollment::decode_capture(binding, &frame)
            .map_err(Error::Frame)?
            .ok_or(Error::Declined)?;
        let pending = attempt
            .verify_attestation(&RegistrationCapture {
                credential_id: capture.credential.to_vec(),
                authenticator_data: capture.authenticator_data.to_vec(),
                attestation_object: capture.attestation_object.to_vec(),
            })
            .map_err(Error::Attestation)?;
        if !current() {
            return Err(Error::WrongScope);
        }
        ledger
            .stage_host_enrollment(&pending, &current)
            .map_err(Error::Ledger)?;
        let request = pending.request();
        let challenge = request.challenge();
        let offer = Confirmation {
            binding: Binding {
                challenge,
                ..binding
            },
            verify_for_ms: remaining_ms(deadline)?,
            rp_id: request.rp_id(),
            credential: request.credential_id(),
            prf_input: request.prf_input(),
        };
        let mut frame = [0; enrollment::MAX_CONFIRMATION_BYTES];
        let length =
            enrollment::encode_confirmation(binding, &offer, &mut frame).map_err(Error::Frame)?;
        send(connection, Stage::Confirmation, &frame[..length])?;

        let frame = receive(connection, Stage::Assertion)?;
        let assertion = recipient::decode_assertion(&frame).map_err(Error::SignatureFrame)?;
        let confirmed = pending.confirm(assertion).map_err(Error::Enrollment)?;
        ledger
            .enroll_shared_recipient(confirmed, current)
            .map_err(Error::Ledger)?;
        send(
            connection,
            Stage::Committed,
            &recipient::encode_verified(challenge),
        )
    }
}

pub struct SharedEnrollmentClient {
    connection: Connection,
    offer: Vec<u8>,
    expected: RecipientIdentity,
}

impl SharedEnrollmentClient {
    pub(super) fn begin(
        mut connection: Connection,
        expected: RecipientIdentity,
        expected_rp: &str,
        deadline: Instant,
    ) -> Result<Self, Error> {
        connection.0.get_mut().deadline = Some(deadline);
        let offer = receive(&mut connection, Stage::Offer)?;
        let parsed = wire::decode_offer(&offer).map_err(Error::Frame)?;
        if parsed.creation.vault != expected.vault
            || parsed.creation.principal != expected.principal.0
            || parsed.identity.record_id != expected.record_id
            || parsed.identity.key_id != expected.key_id
            || parsed.creation.rp_id != expected_rp
            || parsed.creation.binding.id.0 != expected.record_id
        {
            return Err(Error::WrongScope);
        }
        Ok(Self {
            connection,
            offer,
            expected,
        })
    }

    pub(crate) fn identity(&self) -> RecipientIdentity {
        self.expected
    }

    pub fn offer(&self) -> Result<Offer<'_>, Error> {
        wire::decode_offer(&self.offer).map_err(Error::Frame)
    }

    pub fn attest(mut self, capture: Capture<'_>) -> Result<SharedEnrollmentConfirmation, Error> {
        let creation = wire::decode_offer(&self.offer)
            .map_err(Error::Frame)?
            .creation;
        let mut frame = vec![0; enrollment::MAX_CAPTURE_BYTES];
        let length = enrollment::encode_capture(creation.binding, Some(capture), &mut frame)
            .map_err(Error::Frame)?;
        send(&mut self.connection, Stage::Attestation, &frame[..length])?;
        let frame = receive(&mut self.connection, Stage::Confirmation)?;
        let offer =
            enrollment::decode_confirmation(creation.binding, &frame).map_err(Error::Frame)?;
        if offer.binding.challenge == [0; 32]
            || offer.rp_id != creation.rp_id
            || offer.credential != capture.credential
        {
            return Err(Error::WrongScope);
        }
        let request = AssertionRequest::new(
            offer.rp_id,
            offer.credential,
            offer.binding.challenge,
            offer.prf_input,
        )
        .map_err(Error::Request)?;
        Ok(SharedEnrollmentConfirmation {
            connection: self.connection,
            request,
            identity: self.expected,
            creation: creation.binding.challenge,
        })
    }
}

pub struct SharedEnrollmentConfirmation {
    connection: Connection,
    request: AssertionRequest,
    identity: RecipientIdentity,
    creation: [u8; 32],
}

impl SharedEnrollmentConfirmation {
    pub fn request(&self) -> &AssertionRequest {
        &self.request
    }

    pub(crate) fn prepare_local_commit(
        self,
        session: SessionId,
        credential: ConfirmedEnrollment,
        signature: Vec<u8>,
    ) -> Result<SharedEnrollmentPrepared, Error> {
        if !credential.matches_shared_confirmation(
            self.identity,
            self.creation,
            self.request.challenge(),
        ) {
            return Err(Error::WrongScope);
        }
        Ok(SharedEnrollmentPrepared {
            session,
            credential,
            confirmation: self,
            signature,
        })
    }

    fn confirm_payload(mut self, payload: &[u8]) -> Result<(), Error> {
        let assertion = recipient::decode_assertion(payload).map_err(Error::SignatureFrame)?;
        if assertion.credential != self.request.credential_id() {
            return Err(Error::WrongScope);
        }
        send(&mut self.connection, Stage::Assertion, payload)?;
        let receipt = receive(&mut self.connection, Stage::Committed)?;
        if recipient::decode_verified(&receipt).map_err(Error::SignatureFrame)?
            != self.request.challenge()
        {
            return Err(Error::WrongScope);
        }
        Ok(())
    }
}

/// Keep the signed reply off the network until the local staging commit.
pub(crate) struct SharedEnrollmentPrepared {
    session: SessionId,
    credential: ConfirmedEnrollment,
    confirmation: SharedEnrollmentConfirmation,
    signature: Vec<u8>,
}

impl SharedEnrollmentPrepared {
    pub(crate) fn credential(&self) -> &ConfirmedEnrollment {
        &self.credential
    }

    pub(crate) fn request_commit(self) -> Result<SharedEnrollmentCommitted, Error> {
        self.confirmation.confirm_payload(&self.signature)?;
        Ok(SharedEnrollmentCommitted {
            session: self.session,
            credential: self.credential,
        })
    }
}

/// A locally verified credential with a successful receipt from the pinned host.
pub(crate) struct SharedEnrollmentCommitted {
    session: SessionId,
    credential: ConfirmedEnrollment,
}

impl SharedEnrollmentCommitted {
    pub(crate) fn into_local(self, session: SessionId) -> Option<ConfirmedEnrollment> {
        (self.session == session).then_some(self.credential)
    }
}

/// A fresh reply from the protected host for the exact sealed local credential.
pub(crate) struct SharedEnrollmentStatus {
    identity: RecipientIdentity,
    host: [u8; 32],
    fingerprint: [u8; 32],
    status: Status,
}

impl SharedEnrollmentStatus {
    pub(super) fn verify(
        mut connection: Connection,
        identity: RecipientIdentity,
        host: [u8; 32],
        fingerprint: [u8; 32],
        deadline: Instant,
    ) -> Result<Self, Error> {
        let mut nonce = [0; 32];
        getrandom::fill(&mut nonce).map_err(|error| Error::Io(io::Error::other(error)))?;
        if nonce == [0; 32] {
            return Err(Error::WrongScope);
        }
        let challenge = StatusChallenge { nonce, fingerprint };
        connection.0.get_mut().deadline = Some(deadline);
        send(&mut connection, Stage::StatusChallenge, &challenge.encode())?;
        let reply = receive(&mut connection, Stage::StatusProof)?;
        let status = challenge.verify_reply(&reply).map_err(Error::Frame)?;
        Ok(Self {
            identity,
            host,
            fingerprint,
            status,
        })
    }

    pub(crate) fn into_parts(self) -> (RecipientIdentity, [u8; 32], [u8; 32], Status) {
        (self.identity, self.host, self.fingerprint, self.status)
    }
}

fn remaining_ms(deadline: Instant) -> Result<u32, Error> {
    let remaining = deadline
        .saturating_duration_since(Instant::now())
        .as_millis();
    if remaining == 0 {
        return Err(Error::Io(io::ErrorKind::TimedOut.into()));
    }
    Ok(remaining.min(u128::from(u32::MAX)) as u32)
}

fn send(connection: &mut Connection, stage: Stage, payload: &[u8]) -> Result<(), Error> {
    let header = stage.header(payload.len()).map_err(Error::Frame)?;
    connection
        .write_all(&header)
        .and_then(|()| connection.write_all(payload))
        .and_then(|()| connection.flush())
        .map_err(Error::Io)
}

fn receive(connection: &mut Connection, stage: Stage) -> Result<Vec<u8>, Error> {
    let mut header = [0; wire::HEADER_BYTES];
    connection.read_exact(&mut header).map_err(Error::Io)?;
    let mut payload = vec![0; stage.payload_length(header).map_err(Error::Frame)?];
    connection.read_exact(&mut payload).map_err(Error::Io)?;
    Ok(payload)
}
