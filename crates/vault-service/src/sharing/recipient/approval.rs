//! Prepare a recipient-side view using its own durable key approval.

use std::io;

use vault_core::storage::{envelope::RecipientIdentity, manifest::Name};
use vault_protocol::{
    SessionId,
    broker::Mode,
    sharing::{document, reader_evidence as reader_wire},
};

use super::{Connection, Coordinator, ExchangeError, Ledger, SharedDocumentClient};
use crate::sharing::EndpointPins;
use crate::{
    auth::{presence::Observation, verify::VerifiedAssertion},
    coordinator::{self, AuthenticationAttempt, AuthenticationEvidence, DocumentTarget},
    sessions::{Denied, ExecutionIdentity, PresenceProfile},
    sharing::recipient_broker::PendingBrokerOpen,
};

/// One pending view with an authenticated host and a separate durable local
/// hardware-key approval. The recipient keeps only the remote connection.
pub struct PreparedSharedView {
    client: SharedDocumentClient,
    target: DocumentTarget,
    evidence: AuthenticationEvidence,
    name: Name,
}

/// Durable local approval for the exact reader scope, before sending a broker
/// proof to the host. The host connection must still establish its own lease.
pub struct PreparedLocalSharedView {
    scope: document::Open,
    recipient: RecipientIdentity,
    target: DocumentTarget,
    evidence: AuthenticationEvidence,
}

impl PreparedLocalSharedView {
    pub fn verify(
        authority: &Coordinator,
        attempt: AuthenticationAttempt,
        caller: ExecutionIdentity,
        scope: document::Open,
        ledger: &mut Ledger,
        assertion: VerifiedAssertion,
        presence: Observation,
    ) -> Result<Self, ExchangeError> {
        let recipient = assertion.recipient();
        if assertion.challenge() != attempt.challenge
            || presence.recipient != recipient
            || presence.session != attempt.session
        {
            return Err(ExchangeError::Authority(coordinator::Error::Denied(
                Denied::InvalidApproval,
            )));
        }
        let target = DocumentTarget {
            session: attempt.session,
            vault: scope.vault,
            resource: scope.resource,
        };
        let evidence = AuthenticationEvidence {
            challenge: assertion.challenge(),
            credential: recipient.record_id,
            execution: caller,
            presence_profile: presence.profile,
            presence_valid_until: presence.valid_until,
        };
        let local = Self {
            scope,
            recipient,
            target,
            evidence,
        };
        local.require_current(authority)?;
        drop(
            ledger
                .accept(attempt.challenge, assertion)
                .map_err(ExchangeError::Ledger)?,
        );
        Ok(local)
    }

    pub fn open(
        self,
        authority: &Coordinator,
        connection: Connection,
        name: Name,
        sign: impl FnOnce(&[u8]) -> io::Result<[u8; 64]>,
    ) -> Result<PreparedSharedView, ExchangeError> {
        let pending = self.prove(authority, connection, sign)?;
        self.bind(authority, pending.confirm(authority)?, name)
    }

    /// Add read-handle evidence after the broker proof and before lease
    /// confirmation. Both signatures use the same protected broker signer.
    pub fn open_with_reader_evidence(
        self,
        authority: &Coordinator,
        connection: Connection,
        name: Name,
        pins: reader_wire::ReaderPins,
        sign: impl Fn(&[u8]) -> io::Result<[u8; 64]>,
    ) -> Result<PreparedSharedView, ExchangeError> {
        self.open_with_endpoint_evidence(
            authority,
            connection,
            name,
            EndpointPins::Reader(pins),
            sign,
        )
    }

    pub(crate) fn open_with_endpoint_evidence(
        self,
        authority: &Coordinator,
        connection: Connection,
        name: Name,
        pins: EndpointPins,
        sign: impl Fn(&[u8]) -> io::Result<[u8; 64]>,
    ) -> Result<PreparedSharedView, ExchangeError> {
        if self.evidence.presence_profile != PresenceProfile::ConnectionMonitored
            || !pins.is_valid()
        {
            return Err(ExchangeError::InvalidBrokerProof);
        }
        let mut pending = self.prove(authority, connection, &sign)?;
        pending.send_endpoint_evidence(
            pins,
            || {
                self.require_current(authority)?;
                let remaining = self
                    .evidence
                    .presence_valid_until
                    .saturating_sub(authority.now());
                if remaining == 0 {
                    return Err(ExchangeError::Closed);
                }
                Ok(remaining.min(u64::from(reader_wire::MAX_PRESENCE_MS)) as u16)
            },
            sign,
        )?;
        self.bind(authority, pending.confirm(authority)?, name)
    }

    fn prove(
        &self,
        authority: &Coordinator,
        connection: Connection,
        sign: impl FnOnce(&[u8]) -> io::Result<[u8; 64]>,
    ) -> Result<PendingBrokerOpen, ExchangeError> {
        self.require_current(authority)?;
        connection.prove_recipient_broker(
            authority,
            self.attempt(),
            self.evidence.execution,
            self.recipient,
            self.scope,
            |message| {
                self.require_current(authority)
                    .map_err(|_| io::ErrorKind::PermissionDenied)?;
                let signature = sign(message)?;
                self.require_current(authority)
                    .map_err(|_| io::ErrorKind::PermissionDenied)?;
                Ok(signature)
            },
        )
    }

    fn attempt(&self) -> AuthenticationAttempt {
        AuthenticationAttempt {
            session: self.target.session,
            challenge: self.evidence.challenge,
        }
    }

    fn require_current(&self, authority: &Coordinator) -> Result<(), ExchangeError> {
        authority
            .check_shared_broker_request(
                self.attempt(),
                self.evidence.execution,
                self.scope,
                self.recipient,
            )
            .and_then(|()| {
                authority.validate_shared_document_approval(
                    self.target,
                    &self.evidence,
                    self.scope.mode,
                )
            })
            .map_err(ExchangeError::Authority)
    }

    fn bind(
        self,
        authority: &Coordinator,
        mut client: SharedDocumentClient,
        name: Name,
    ) -> Result<PreparedSharedView, ExchangeError> {
        let identity = client
            .broker_identity
            .ok_or(ExchangeError::InvalidBrokerProof)?;
        if self.scope != client.scope || self.recipient != identity.recipient {
            return Err(ExchangeError::WrongDocumentScope);
        }
        self.require_current(authority)?;
        client.bind_local_session(authority, self.target.session, self.evidence.execution)?;
        Ok(PreparedSharedView {
            client,
            target: self.target,
            evidence: self.evidence,
            name,
        })
    }
}

impl PreparedSharedView {
    #[cfg(windows)]
    pub(crate) fn with_endpoint_heartbeat(
        mut self,
        authority: std::sync::Arc<Coordinator>,
        pins: EndpointPins,
        observe: impl Fn() -> Result<Observation, ExchangeError> + Send + 'static,
        sign: impl Fn(&[u8]) -> io::Result<[u8; 64]> + Send + 'static,
    ) -> Result<Self, ExchangeError> {
        use super::{super::recipient_broker::send_endpoint_evidence, write_frame};

        let identity = self
            .client
            .broker_identity
            .ok_or(ExchangeError::InvalidBrokerProof)?;
        let target = self.target;
        let scope = self.client.scope;
        let host = std::sync::Arc::clone(&self.client.host);
        self.client.reader_heartbeat = Some(Box::new(move |connection, previous| {
            let claims = || {
                authority
                    .with_shared_document_view(identity.execution, target, &host, || ())
                    .map_err(ExchangeError::Authority)?;
                if scope.mode == Mode::Edit {
                    authority
                        .check_shared_document_edit(identity.execution, target, &host)
                        .map_err(ExchangeError::Authority)?;
                }
                let observed = observe()?;
                if observed.recipient != identity.recipient
                    || observed.session != identity.session
                    || observed.profile != PresenceProfile::ConnectionMonitored
                {
                    return Err(ExchangeError::Closed);
                }
                let remaining = observed.valid_until.saturating_sub(authority.now());
                if remaining == 0 {
                    return Err(ExchangeError::Closed);
                }
                Ok(remaining.min(u64::from(reader_wire::MAX_PRESENCE_MS)) as u16)
            };
            let issued = std::time::Instant::now();
            connection.0.get_mut().deadline = Some(previous);
            write_frame(connection, &reader_wire::RENEW_REQUEST)?;
            let next = send_endpoint_evidence(
                connection,
                (scope, identity),
                (issued, previous),
                pins,
                claims,
                &sign,
            )?;
            connection.receive_lease_status(previous.min(next))?;
            claims()?;
            Ok(next)
        }));
        Ok(self)
    }

    pub fn verify(
        authority: &Coordinator,
        mut client: SharedDocumentClient,
        name: Name,
        ledger: &mut Ledger,
        assertion: VerifiedAssertion,
        presence: Observation,
    ) -> Result<Self, ExchangeError> {
        let identity = client
            .broker_identity
            .ok_or(ExchangeError::InvalidBrokerProof)?;
        client.require_current()?;
        if assertion.recipient() != identity.recipient || client.bound {
            return Err(ExchangeError::InvalidBrokerProof);
        }
        PreparedLocalSharedView::verify(
            authority,
            AuthenticationAttempt {
                session: identity.session,
                challenge: assertion.challenge(),
            },
            identity.execution,
            client.scope,
            ledger,
            assertion,
            presence,
        )?
        .bind(authority, client, name)
    }

    pub fn binding(&self) -> (SessionId, ExecutionIdentity) {
        (self.target.session, self.evidence.execution)
    }

    /// Consume the prepared proof only after the pinned reader is ready.
    pub fn activate(
        self,
        authority: &Coordinator,
    ) -> Result<(DocumentTarget, SharedDocumentClient, Name), ExchangeError> {
        self.activate_with(authority, Coordinator::activate)
    }

    #[cfg(windows)]
    pub(crate) fn activate_reader(
        self,
        authority: &Coordinator,
    ) -> Result<(DocumentTarget, SharedDocumentClient, Name), ExchangeError> {
        self.activate_with(authority, Coordinator::activate_reader)
    }

    fn activate_with(
        self,
        authority: &Coordinator,
        activate: impl FnOnce(
            &Coordinator,
            SessionId,
            AuthenticationEvidence,
        ) -> Result<(), coordinator::Error>,
    ) -> Result<(DocumentTarget, SharedDocumentClient, Name), ExchangeError> {
        authority
            .require_shared_attachment(
                self.target.session,
                self.evidence.execution,
                &self.client.host,
            )
            .map_err(ExchangeError::Authority)?;
        activate(authority, self.target.session, self.evidence)
            .map_err(ExchangeError::Authority)?;
        Ok((self.target, self.client, self.name))
    }
}
