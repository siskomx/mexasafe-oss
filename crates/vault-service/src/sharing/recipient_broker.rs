//! Bind possession of a provisioned broker signing key to a selected open.

#[cfg(windows)]
#[allow(unsafe_code)]
pub(super) mod windows;

use std::{
    io::{self, Read},
    time::{Duration, Instant},
};

use p256::ecdsa::{Signature, VerifyingKey, signature::Verifier};
use sha2::{Digest, Sha256};
use vault_core::storage::envelope::RecipientIdentity;
use vault_protocol::{
    ProfileId,
    sharing::{
        broker_proof, document, lease, protected_folder_evidence as mount_wire,
        reader_evidence as reader_wire,
    },
};

use super::{
    Connection, ConnectionSide, EndpointPins, ExchangeError, IO_TIMEOUT, PendingReaderEvidence,
    RequestedDocumentConnection, SharedDocumentClient, SharedDocumentConnection,
    SharedRecipientDirectory, VerifiedReaderEvidence,
    recipient::{BrokerLocalIdentity, write_frame},
};
use crate::{
    auth::ledger::Ledger,
    coordinator::{AuthenticationAttempt, Coordinator, SharedDocumentApproval},
    sessions::ExecutionIdentity,
};

/// Provision from protected host policy for an exact credential and app.
/// The key must identify the recipient broker independently of the user.
#[derive(Clone, Copy)]
pub struct SharedBrokerTrust {
    pub recipient: RecipientIdentity,
    pub profile: ProfileId,
    pub key: VerifyingKey,
}

pub struct BrokerVerifiedDocument {
    requested: RequestedDocumentConnection,
    deadline: Instant,
    trust: SharedBrokerTrust,
}

pub struct ReaderVerifiedDocument {
    broker: BrokerVerifiedDocument,
    evidence: VerifiedReaderEvidence,
    renewal: ReaderRenewal,
}

pub(super) struct ReaderRenewal {
    scope: document::Open,
    trust: SharedBrokerTrust,
    pins: EndpointPins,
}

impl ReaderRenewal {
    pub(super) fn challenge(
        &self,
        connection: &mut Connection,
        io_limit: Instant,
        evidence_limit: Instant,
    ) -> Result<VerifiedReaderEvidence, ExchangeError> {
        let pending = PendingReaderEvidence::for_endpoint(
            &self.trust,
            self.pins,
            host_binding(connection)?,
            self.scope,
            evidence_limit,
        )?;
        connection.0.get_mut().deadline = Some(io_limit.min(pending.deadline()));
        write_frame(connection, &pending.challenge())?;
        let evidence = match self.pins {
            EndpointPins::Reader(_) => {
                receive_evidence::<{ reader_wire::PROOF_BYTES }>(connection, pending)
            }
            EndpointPins::ProtectedFolder(_) => receive_evidence::<
                { vault_protocol::sharing::protected_folder_evidence::PROOF_BYTES },
            >(connection, pending),
        }?;
        connection
            .0
            .get_mut()
            .finish_handshake()
            .map_err(ExchangeError::Io)?;
        Ok(evidence)
    }
}

fn receive_evidence<const SIZE: usize>(
    connection: &mut Connection,
    pending: PendingReaderEvidence<'_>,
) -> Result<VerifiedReaderEvidence, ExchangeError> {
    let mut frame = [0; SIZE];
    connection
        .read_exact(&mut frame)
        .map_err(ExchangeError::Io)?;
    pending.verify(&frame)
}

impl RequestedDocumentConnection {
    /// Select the pin from protected host policy using the verified
    /// enrollment and requested app before issuing a challenge.
    pub fn verify_configured_recipient_broker(
        self,
        directory: &SharedRecipientDirectory,
    ) -> Result<BrokerVerifiedDocument, ExchangeError> {
        let trust = directory
            .broker_trust(self.recipient(), self.request())
            .ok_or(ExchangeError::InvalidBrokerProof)?;
        self.verify_recipient_broker(trust)
    }

    /// Verify the provisioned broker on this recipient's own connection.
    /// The proof establishes key possession. Host approval separately
    /// establishes live presence and the approved isolated execution.
    fn verify_recipient_broker(
        mut self,
        trust: &SharedBrokerTrust,
    ) -> Result<BrokerVerifiedDocument, ExchangeError> {
        let scope = self.request();
        let recipient = self.recipient();
        if trust.recipient != recipient || trust.profile != scope.profile {
            return Err(ExchangeError::InvalidBrokerProof);
        }
        let (connection, deadline) = self.proof_transport();
        if connection.1 != ConnectionSide::Host {
            return Err(ExchangeError::InvalidBrokerProof);
        }
        let mut nonce = [0; 32];
        getrandom::fill(&mut nonce).map_err(|_| ExchangeError::InvalidBrokerProof)?;
        if nonce == [0; 32] {
            return Err(ExchangeError::InvalidBrokerProof);
        }
        let message = signed_message(connection, nonce, scope, recipient)?;
        connection.0.get_mut().deadline = Some(deadline);
        write_frame(connection, &broker_proof::encode_challenge(nonce))?;
        let mut proof = [0; broker_proof::PROOF_BYTES];
        connection
            .read_exact(&mut proof)
            .map_err(ExchangeError::Io)?;
        let signature =
            broker_proof::decode_proof(&proof).map_err(|_| ExchangeError::InvalidBrokerProof)?;
        let signature =
            Signature::from_slice(&signature).map_err(|_| ExchangeError::InvalidBrokerProof)?;
        trust
            .key
            .verify(&message, &signature)
            .map_err(|_| ExchangeError::InvalidBrokerProof)?;
        connection
            .0
            .get_mut()
            .finish_handshake()
            .map_err(ExchangeError::Io)?;
        Ok(BrokerVerifiedDocument {
            requested: self,
            deadline,
            trust: *trust,
        })
    }
}

impl BrokerVerifiedDocument {
    #[cfg(windows)]
    pub(crate) fn verify_configured_endpoint(
        self,
        directory: &SharedRecipientDirectory,
    ) -> Result<ReaderVerifiedDocument, ExchangeError> {
        let pins = directory
            .endpoint_pins(self.trust.recipient, self.requested.request())
            .ok_or(ExchangeError::InvalidBrokerProof)?;
        self.verify_endpoint_evidence(pins)
    }

    /// Request separate evidence on the same connection from the same key.
    /// The expected deployment pins come from protected host configuration.
    pub fn verify_reader_evidence(
        self,
        pins: reader_wire::ReaderPins,
    ) -> Result<ReaderVerifiedDocument, ExchangeError> {
        self.verify_endpoint_evidence(EndpointPins::Reader(pins))
    }

    fn verify_endpoint_evidence(
        mut self,
        pins: EndpointPins,
    ) -> Result<ReaderVerifiedDocument, ExchangeError> {
        self.require_current()?;
        let scope = self.requested.request();
        let (connection, deadline) = self.requested.proof_transport();
        let limit = deadline.min(self.deadline);
        let renewal = ReaderRenewal {
            scope,
            trust: self.trust,
            pins,
        };
        let evidence = renewal.challenge(connection, limit, limit)?;
        Ok(ReaderVerifiedDocument {
            broker: self,
            evidence,
            renewal,
        })
    }

    pub fn activate_document<'a>(
        self,
        authority: &'a Coordinator,
        ledger: &Ledger,
        approval: SharedDocumentApproval,
    ) -> Result<SharedDocumentConnection<'a>, ExchangeError> {
        self.require_current()?;
        let connection = self
            .requested
            .activate_document(authority, ledger, approval)?;
        activate_verified(connection, self.deadline)
    }

    #[cfg(windows)]
    pub fn activate_kerberos_managed_document<'a>(
        self,
        authority: &'a Coordinator,
        ledger: &Ledger,
        approval: SharedDocumentApproval,
        policy: &[crate::domain::ManagedDocumentGrant],
    ) -> Result<SharedDocumentConnection<'a>, ExchangeError> {
        self.require_current()?;
        let connection = self
            .requested
            .activate_kerberos_managed_document(authority, ledger, approval, policy)?;
        activate_verified(connection, self.deadline)
    }

    fn require_current(&self) -> Result<(), ExchangeError> {
        if Instant::now() >= self.deadline {
            return Err(ExchangeError::Closed);
        }
        Ok(())
    }
}

impl ReaderVerifiedDocument {
    #[cfg(windows)]
    pub(crate) fn scope(&self) -> (document::Open, RecipientIdentity) {
        (self.broker.requested.request(), self.broker.trust.recipient)
    }

    #[cfg(windows)]
    pub(crate) fn reply_protected_share_revoked(mut self) -> Result<(), ExchangeError> {
        if !matches!(self.renewal.pins, EndpointPins::ProtectedFolder(_)) {
            return Err(ExchangeError::InvalidBrokerProof);
        }
        let (connection, deadline) = self.broker.requested.proof_transport();
        let deadline = deadline
            .min(self.broker.deadline)
            .min(self.evidence.expires_at());
        if Instant::now() >= deadline {
            return Err(ExchangeError::Closed);
        }
        connection.0.get_mut().deadline = Some(deadline);
        let mut query = [0; lease::FRAME_BYTES];
        connection
            .read_exact(&mut query)
            .map_err(ExchangeError::Io)?;
        lease::check_request(&query).map_err(|_| ExchangeError::InvalidLeaseFrame)?;
        write_frame(connection, &lease::Status::Revoked.encode())?;
        connection
            .0
            .get_mut()
            .finish_handshake()
            .map_err(ExchangeError::Io)
    }

    /// Apply separate host authorization and cap the lease by this proof.
    pub fn activate_document<'a>(
        self,
        authority: &'a Coordinator,
        ledger: &Ledger,
        approval: SharedDocumentApproval,
    ) -> Result<SharedDocumentConnection<'a>, ExchangeError> {
        let approval = self.limit_approval(authority, approval)?;
        let mut document = self.broker.activate_document(authority, ledger, approval)?;
        document.reader_renewal = Some(self.renewal);
        Ok(document)
    }

    #[cfg(windows)]
    pub(crate) fn activate_hosted_document<'a>(
        self,
        authority: &'a Coordinator,
        ledger: &Ledger,
        approval: SharedDocumentApproval,
        source: crate::coordinator::HostedDocumentSource,
        managed: Option<&[crate::domain::ManagedDocumentGrant]>,
    ) -> Result<SharedDocumentConnection<'a>, ExchangeError> {
        let protected = matches!(self.renewal.pins, EndpointPins::ProtectedFolder(_));
        if protected != source.mount.is_some() {
            return Err(ExchangeError::InvalidBrokerProof);
        }
        let approval = self.limit_approval(authority, approval)?;
        self.broker.require_current()?;
        let connection = self
            .broker
            .requested
            .activate_hosted_document(authority, ledger, approval, source, managed)?;
        let mut document = activate_verified(connection, self.broker.deadline)?;
        document.hosted_source = Some(source);
        document.reader_renewal = Some(self.renewal);
        Ok(document)
    }

    fn limit_approval(
        &self,
        authority: &Coordinator,
        mut approval: SharedDocumentApproval,
    ) -> Result<SharedDocumentApproval, ExchangeError> {
        let now = authority.now();
        let remaining = self
            .evidence
            .expires_at()
            .saturating_duration_since(Instant::now());
        let remaining = u64::try_from(remaining.as_millis()).map_err(|_| ExchangeError::Closed)?;
        if remaining == 0 {
            return Err(ExchangeError::Closed);
        }
        let limit = now.saturating_add(remaining);
        approval.expires_at = approval.expires_at.min(now.saturating_add(60_000));
        approval.presence_valid_until = approval.presence_valid_until.min(limit);
        Ok(approval)
    }
}

fn activate_verified(
    mut connection: SharedDocumentConnection<'_>,
    deadline: Instant,
) -> Result<SharedDocumentConnection<'_>, ExchangeError> {
    if Instant::now() >= deadline {
        return Err(ExchangeError::Closed);
    }
    connection.broker_verified = true;
    Ok(connection)
}

impl Connection {
    /// The trusted local broker initiates this from its protected outbound
    /// host connection and owns the signing implementation. The caller
    /// must establish that the signer is authorized to attest for this app.
    pub fn open_broker_shared_document(
        self,
        authority: &Coordinator,
        attempt: AuthenticationAttempt,
        caller: ExecutionIdentity,
        recipient: RecipientIdentity,
        scope: document::Open,
        sign: impl FnOnce(&[u8]) -> io::Result<[u8; 64]>,
    ) -> Result<SharedDocumentClient, ExchangeError> {
        self.prove_recipient_broker(authority, attempt, caller, recipient, scope, sign)?
            .confirm(authority)
    }

    pub(super) fn prove_recipient_broker(
        self,
        authority: &Coordinator,
        attempt: AuthenticationAttempt,
        caller: ExecutionIdentity,
        recipient: RecipientIdentity,
        scope: document::Open,
        sign: impl FnOnce(&[u8]) -> io::Result<[u8; 64]>,
    ) -> Result<PendingBrokerOpen, ExchangeError> {
        if self.1 != ConnectionSide::Recipient {
            return Err(ExchangeError::InvalidBrokerProof);
        }
        let check = || {
            authority
                .check_shared_broker_request(attempt, caller, scope, recipient)
                .map_err(ExchangeError::Authority)
        };
        check()?;
        let mut connection = self.request_shared_document(scope)?;
        connection.0.get_mut().deadline = Some(Instant::now() + IO_TIMEOUT);
        let mut challenge = [0; broker_proof::CHALLENGE_BYTES];
        connection
            .read_exact(&mut challenge)
            .map_err(ExchangeError::Io)?;
        let nonce = broker_proof::decode_challenge(&challenge)
            .map_err(|_| ExchangeError::InvalidBrokerProof)?;
        let message = signed_message(&connection, nonce, scope, recipient)?;
        check()?;
        let signature = sign(&message).map_err(ExchangeError::Io)?;
        check()?;
        let sent = Instant::now();
        write_frame(&mut connection, &broker_proof::encode_proof(signature))?;
        connection
            .0
            .get_mut()
            .finish_handshake()
            .map_err(ExchangeError::Io)?;
        Ok(PendingBrokerOpen {
            connection,
            attempt,
            scope,
            identity: BrokerLocalIdentity {
                session: attempt.session,
                execution: caller,
                recipient,
            },
            sent,
            presence_limit: None,
        })
    }
}

pub(super) struct PendingBrokerOpen {
    connection: Connection,
    attempt: AuthenticationAttempt,
    scope: document::Open,
    identity: BrokerLocalIdentity,
    sent: Instant,
    presence_limit: Option<Instant>,
}

impl PendingBrokerOpen {
    pub(super) fn send_endpoint_evidence(
        &mut self,
        pins: EndpointPins,
        presence: impl Fn() -> Result<u16, ExchangeError>,
        sign: impl FnOnce(&[u8]) -> io::Result<[u8; 64]>,
    ) -> Result<(), ExchangeError> {
        let limit = send_endpoint_evidence(
            &mut self.connection,
            (self.scope, self.identity),
            (self.sent, Instant::now() + IO_TIMEOUT),
            pins,
            presence,
            sign,
        )?;
        self.presence_limit = Some(limit);
        Ok(())
    }

    pub(super) fn confirm(
        self,
        authority: &Coordinator,
    ) -> Result<SharedDocumentClient, ExchangeError> {
        let mut client = self
            .connection
            .confirm_document_open_with_limit(self.scope, self.presence_limit)?;
        authority
            .check_shared_broker_request(
                self.attempt,
                self.identity.execution,
                self.scope,
                self.identity.recipient,
            )
            .map_err(ExchangeError::Authority)?;
        client.broker_identity = Some(self.identity);
        Ok(client)
    }
}

pub(super) fn send_endpoint_evidence(
    connection: &mut Connection,
    binding: (document::Open, BrokerLocalIdentity),
    window: (Instant, Instant),
    pins: EndpointPins,
    presence: impl Fn() -> Result<u16, ExchangeError>,
    sign: impl FnOnce(&[u8]) -> io::Result<[u8; 64]>,
) -> Result<Instant, ExchangeError> {
    let (scope, identity) = binding;
    let (issued, previous) = window;
    connection.0.get_mut().deadline = Some(previous);
    const { assert!(reader_wire::CHALLENGE_BYTES == mount_wire::CHALLENGE_BYTES) };
    let mut frame = [0; reader_wire::CHALLENGE_BYTES];
    let (prefix, body) = frame.split_at_mut(lease::FRAME_BYTES);
    connection.read_exact(prefix).map_err(ExchangeError::Io)?;
    if prefix == lease::Status::Revoked.encode() {
        return Err(ExchangeError::ShareRevoked);
    }
    connection.read_exact(body).map_err(ExchangeError::Io)?;
    let presence_ms = presence()?;
    let binding = host_binding(connection)?;
    let proof = endpoint_response(
        pins,
        &frame,
        identity.recipient,
        scope,
        binding,
        presence_ms,
        sign,
    )?;
    presence()?;
    let limit = issued + Duration::from_millis(u64::from(presence_ms));
    connection.0.get_mut().deadline = Some(previous.min(limit));
    write_frame(connection, &proof)?;
    connection
        .0
        .get_mut()
        .finish_handshake()
        .map_err(ExchangeError::Io)?;
    Ok(limit)
}

fn endpoint_response(
    pins: EndpointPins,
    frame: &[u8],
    recipient: RecipientIdentity,
    scope: document::Open,
    channel: [u8; 32],
    presence_ms: u16,
    sign: impl FnOnce(&[u8]) -> io::Result<[u8; 64]>,
) -> Result<Vec<u8>, ExchangeError> {
    let invalid = |_| ExchangeError::InvalidBrokerProof;
    let proof = match pins {
        EndpointPins::Reader(pins) => {
            let nonce = reader_wire::decode_challenge(frame).map_err(invalid)?;
            let claims = reader_wire::Claims { pins, presence_ms };
            let message = reader_wire::signed_message(
                nonce,
                channel,
                scope,
                recipient.principal.0,
                recipient.record_id,
                recipient.key_id,
                claims,
            )
            .map_err(invalid)?;
            let signature = sign(&message).map_err(ExchangeError::Io)?;
            reader_wire::Proof { claims, signature }
                .encode()
                .map_err(invalid)?
                .to_vec()
        }
        EndpointPins::ProtectedFolder(pins) => {
            let nonce = mount_wire::decode_challenge(frame)
                .map_err(|_| ExchangeError::InvalidBrokerProof)?;
            let binding = mount_wire::Binding {
                nonce,
                host_channel: channel,
                scope,
                principal: recipient.principal.0,
                credential: recipient.record_id,
                generation: recipient.key_id,
            };
            let claims = mount_wire::Claims { pins, presence_ms };
            let message = mount_wire::signed_message(&binding, claims)
                .map_err(|_| ExchangeError::InvalidBrokerProof)?;
            let signature = sign(&message).map_err(ExchangeError::Io)?;
            mount_wire::Proof { claims, signature }
                .encode()
                .map_err(|_| ExchangeError::InvalidBrokerProof)?
                .to_vec()
        }
    };
    Ok(proof)
}

fn signed_message(
    connection: &Connection,
    nonce: [u8; 32],
    scope: document::Open,
    recipient: RecipientIdentity,
) -> Result<[u8; broker_proof::SIGNED_BYTES], ExchangeError> {
    broker_proof::signed_message(
        nonce,
        host_binding(connection)?,
        scope,
        recipient.principal.0,
        recipient.record_id,
        recipient.key_id,
    )
    .map_err(|_| ExchangeError::InvalidBrokerProof)
}

fn host_binding(connection: &Connection) -> Result<[u8; 32], ExchangeError> {
    let binding = connection
        .0
        .tls_server_end_point()
        .map_err(|_| ExchangeError::InvalidBrokerProof)?
        .filter(|binding| !binding.is_empty())
        .ok_or(ExchangeError::InvalidBrokerProof)?;
    Ok(Sha256::digest(binding).into())
}

#[cfg(test)]
mod endpoint_tests {
    use super::*;
    use vault_core::{policy::PrincipalId, storage::envelope::RecipientKind};
    use vault_protocol::{ResourceId, VaultId, broker::Mode};

    #[test]
    fn a_recipient_signs_only_the_host_challenge_for_its_configured_mode() {
        let recipient = RecipientIdentity {
            principal: PrincipalId([1; 16]),
            vault: VaultId([2; 16]),
            record_id: [3; 16],
            key_id: [4; 16],
            kind: RecipientKind::Credential,
        };
        let open = document::Open {
            vault: recipient.vault,
            resource: ResourceId([5; 16]),
            profile: ProfileId([6; 16]),
            mode: Mode::Edit,
        };
        let mount = mount_wire::MountPins {
            broker_image: [7; 32],
            mount_policy: [8; 32],
        };
        let reader = reader_wire::ReaderPins {
            broker_image: [7; 32],
            reader_image: [8; 32],
            publisher: [9; 32],
        };
        let challenge = [10; 32];
        let channel = [11; 32];
        let limit = 1500;
        let mount_frame = mount_wire::encode_challenge(challenge).unwrap();
        let reader_frame = reader_wire::encode_challenge(challenge).unwrap();
        for (pins, unexpected) in [
            (EndpointPins::ProtectedFolder(mount), reader_frame),
            (EndpointPins::Reader(reader), mount_frame),
        ] {
            assert!(matches!(
                endpoint_response(pins, &unexpected, recipient, open, channel, limit, |_| {
                    panic!("challenge for the other mode must not reach the signer")
                }),
                Err(ExchangeError::InvalidBrokerProof)
            ));
        }
        let proof = endpoint_response(
            EndpointPins::ProtectedFolder(mount),
            &mount_frame,
            recipient,
            open,
            channel,
            limit,
            |message| {
                assert_eq!(message.len(), mount_wire::SIGNED_BYTES);
                Ok([12; 64])
            },
        )
        .unwrap();
        let proof = mount_wire::Proof::decode(&proof).unwrap();
        assert_eq!(
            proof.claims,
            mount_wire::Claims {
                pins: mount,
                presence_ms: limit
            }
        );
    }
}
