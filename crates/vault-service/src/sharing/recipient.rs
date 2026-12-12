//! Carry an assertion on its originating verified TLS connection.

use std::{
    io::{self, Read, Write},
    net::{Shutdown, TcpStream},
    sync::{
        Arc,
        mpsc::{self, RecvTimeoutError, SyncSender},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use vault_core::{
    policy::Grant,
    storage::{
        envelope::{CollectionKey, RecipientIdentity},
        object::Snapshot,
        sqlite::Store,
    },
};
use vault_protocol::{
    Operation, ProfileId, RequestId, ResourceId, SessionId, VersionId,
    broker::{Refusal, resources},
    sharing::{
        document, lease,
        recipient::{self as protocol, Assertion, Challenge, Message},
    },
    wire,
};
use zeroize::Zeroizing;

pub(super) mod approval;
#[cfg(windows)]
mod client_save;
#[cfg(windows)]
mod hosted_write;
#[cfg(windows)]
pub(crate) use hosted_write::StagedCommit;
mod transfer;
#[cfg(windows)]
pub(super) mod windows_reader;
pub use vault_protocol::sharing::snapshot::Metadata as SharedRead;

#[cfg(windows)]
use super::recipient_directory::KerberosAccount;
use super::{Connection, IO_TIMEOUT, recipient_broker::ReaderRenewal};
#[cfg(windows)]
use crate::coordinator::{HostedDocumentSource, SharedCatalogRoute};

use crate::{
    auth::{
        self,
        ledger::{self, Ledger, PendingSharedAssertion},
    },
    coordinator::{
        self, Coordinator, ManagedDocumentObservation, SharedDocumentApproval, SharedDocumentLease,
        SharedHostDeadline,
    },
    documents::{self, DocumentError},
    sessions::ExecutionIdentity,
};

#[derive(Debug)]
pub enum ExchangeError {
    Io(io::Error),
    SnapshotTransport(io::Error),
    SnapshotIntegrity,
    Protocol(protocol::Error),
    WrongEnrollment,
    WrongChallenge,
    InvalidVaultSelection,
    ResourceFrame(wire::DecodeError),
    ResourceRefused(Refusal),
    InvalidDocumentScope,
    InvalidBrokerProof,
    UnexpectedRecipientRequest,
    WrongDocumentScope,
    Ledger(ledger::Error),
    Authority(coordinator::Error),
    InvalidLeaseFrame,
    ShareRevoked,
    InvalidDocumentRead,
    InvalidDocumentSave,
    SaveUnconfirmed,
    Document(DocumentError),
    Closed,
}

pub struct ReceivedRecipientAssertion {
    connection: Connection,
    pending: PendingSharedAssertion,
    frame: Vec<u8>,
    #[cfg(windows)]
    kerberos_account: Option<KerberosAccount>,
}

impl ReceivedRecipientAssertion {
    /// Verify after network I/O so the host need not hold the ledger while
    /// waiting for the recipient.
    pub fn verify(self, ledger: &mut Ledger) -> Result<VerifiedRecipientAssertion, ExchangeError> {
        let assertion = protocol::decode_assertion(&self.frame).map_err(ExchangeError::Protocol)?;
        let challenge = self.pending.challenge().challenge;
        let deadline = self.pending.deadline();
        let identity = ledger
            .accept_shared_recipient(self.pending, assertion)
            .map_err(ExchangeError::Ledger)?;
        Ok(VerifiedRecipientAssertion {
            connection: self.connection,
            identity,
            challenge,
            deadline,
            #[cfg(windows)]
            kerberos_account: self.kerberos_account,
        })
    }
}

pub struct VerifiedRecipientAssertion {
    connection: Connection,
    identity: RecipientIdentity,
    challenge: [u8; 32],
    deadline: Instant,
    #[cfg(windows)]
    kerberos_account: Option<KerberosAccount>,
}

impl VerifiedRecipientAssertion {
    /// Confirm the durable credential check without holding the ledger lock.
    /// The connection still requires separate authorization before vault access.
    pub fn acknowledge(mut self) -> Result<AuthenticatedRecipientConnection, ExchangeError> {
        self.connection.0.get_mut().deadline = Some(self.deadline);
        write_frame(
            &mut self.connection,
            &protocol::encode_verified(self.challenge),
        )?;
        self.connection
            .0
            .get_mut()
            .finish_handshake()
            .map_err(ExchangeError::Io)?;
        Ok(AuthenticatedRecipientConnection {
            connection: self.connection,
            identity: self.identity,
            discovery_deadline: self.deadline,
            #[cfg(windows)]
            kerberos_account: self.kerberos_account,
        })
    }
}

pub struct AuthenticatedRecipientConnection {
    connection: Connection,
    identity: RecipientIdentity,
    discovery_deadline: Instant,
    #[cfg(windows)]
    kerberos_account: Option<KerberosAccount>,
}

enum InitialRequest {
    ResourcePage(RequestId, resources::Request),
    Open(document::Open),
}

impl AuthenticatedRecipientConnection {
    pub fn identity(&self) -> RecipientIdentity {
        self.identity
    }

    /// Serve one page of opaque IDs during the verified recipient's initial
    /// discovery window. Listing does not activate a document lease.
    pub fn serve_resource_page(
        mut self,
        authority: &Coordinator,
        ledger: &Ledger,
    ) -> Result<Self, ExchangeError> {
        let deadline = self.request_deadline();
        let InitialRequest::ResourcePage(id, request) = self.read_initial_request(deadline)? else {
            return Err(ExchangeError::UnexpectedRecipientRequest);
        };
        let identity = self.identity;
        self.reply_resource_page(
            authority,
            ledger,
            id,
            request,
            deadline,
            (
                &[],
                (
                    &|resource| ledger.resource(resource, identity.record_id).is_ok(),
                    &|_| false,
                ),
            ),
        )?;
        Ok(self)
    }

    /// Serve any requested discovery pages, then return the selected
    /// document for independent host approval. The original verification
    /// deadline bounds the entire selection exchange.
    pub fn receive_document_selection(
        self,
        authority: &Coordinator,
        ledger: &Ledger,
    ) -> Result<RequestedDocumentConnection, ExchangeError> {
        let identity = self.identity;
        self.receive_document_selection_with(
            authority,
            ledger,
            |_, _| Vec::new(),
            (
                |resource| ledger.resource(resource, identity.record_id).is_ok(),
                |_| false,
            ),
        )
    }

    /// Serve document discovery with protected host group policy and the
    /// native account token authenticated on this same connection.
    #[cfg(windows)]
    pub fn receive_managed_document_selection(
        self,
        authority: &Coordinator,
        ledger: &Ledger,
        policy: &[crate::domain::ManagedDocumentGrant],
    ) -> Result<RequestedDocumentConnection, ExchangeError> {
        let identity = self.identity;
        self.receive_hosted_document_selection(
            authority,
            ledger,
            policy,
            |_| Vec::new(),
            (
                |resource| ledger.resource(resource, identity.record_id).is_ok(),
                |_| false,
            ),
        )
    }

    #[cfg(windows)]
    pub(crate) fn receive_hosted_document_selection(
        self,
        authority: &Coordinator,
        ledger: &Ledger,
        policy: &[crate::domain::ManagedDocumentGrant],
        protected: impl Fn(Instant) -> Vec<Grant>,
        (includes, editable): (impl Fn(ResourceId) -> bool, impl Fn(ResourceId) -> bool),
    ) -> Result<RequestedDocumentConnection, ExchangeError> {
        self.receive_document_selection_with(
            authority,
            ledger,
            |recipient, deadline| {
                let Some(account) = &recipient.kerberos_account else {
                    return Vec::new();
                };
                let applicable = policy
                    .iter()
                    .copied()
                    .filter(|rule| {
                        matches!(rule.operation(), Operation::View | Operation::Edit)
                            && rule.applies_to(&account.sid, recipient.identity.vault, None)
                    })
                    .collect();
                let mut grants = protected(deadline);
                grants.extend(
                    crate::ipc::windows::shared_managed_rules(
                        &account.native_token,
                        applicable,
                        deadline,
                    )
                    .unwrap_or_default()
                    .into_iter()
                    .map(|rule| rule.grant_for(recipient.identity.principal)),
                );
                grants
            },
            (includes, editable),
        )
    }

    fn receive_document_selection_with(
        mut self,
        authority: &Coordinator,
        ledger: &Ledger,
        discover_grants: impl Fn(&Self, Instant) -> Vec<Grant>,
        (includes, editable): (impl Fn(ResourceId) -> bool, impl Fn(ResourceId) -> bool),
    ) -> Result<RequestedDocumentConnection, ExchangeError> {
        loop {
            let deadline = self.request_deadline();
            match self.read_initial_request(deadline)? {
                InitialRequest::ResourcePage(id, request) => {
                    let grants = if request.vault == self.identity.vault {
                        discover_grants(&self, deadline)
                    } else {
                        Vec::new()
                    };
                    self.reply_resource_page(
                        authority,
                        ledger,
                        id,
                        request,
                        deadline,
                        (&grants, (&includes, &editable)),
                    )?
                }
                InitialRequest::Open(request) => return self.selected_document(request),
            }
        }
    }

    fn request_deadline(&self) -> Instant {
        self.discovery_deadline.min(Instant::now() + IO_TIMEOUT)
    }

    fn read_initial_request(&mut self, deadline: Instant) -> Result<InitialRequest, ExchangeError> {
        self.connection.0.get_mut().deadline = Some(deadline);
        let mut frame = [0; document::MAX_REQUEST_BYTES];
        let (header, _) = frame
            .split_first_chunk_mut::<{ document::REQUEST_HEADER_BYTES }>()
            .expect("frame contains a header");
        self.connection
            .read_exact(header)
            .map_err(ExchangeError::Io)?;
        let kind = document::RequestKind::from_header(header)
            .ok_or(ExchangeError::UnexpectedRecipientRequest)?;
        let bytes = kind.frame_bytes();
        self.connection
            .read_exact(&mut frame[document::REQUEST_HEADER_BYTES..bytes])
            .map_err(ExchangeError::Io)?;
        match kind {
            document::RequestKind::ResourcePage => {
                resources::decode_shared_request(&frame[..bytes])
                    .map(|(id, request)| InitialRequest::ResourcePage(id, request))
                    .map_err(ExchangeError::ResourceFrame)
            }
            document::RequestKind::Open => document::Open::decode(&frame[..bytes])
                .map(InitialRequest::Open)
                .map_err(|_| ExchangeError::InvalidDocumentScope),
        }
    }

    fn reply_resource_page(
        &mut self,
        authority: &Coordinator,
        ledger: &Ledger,
        id: RequestId,
        request: resources::Request,
        deadline: Instant,
        (discovery_grants, access): (
            &[Grant],
            (&impl Fn(ResourceId) -> bool, &impl Fn(ResourceId) -> bool),
        ),
    ) -> Result<(), ExchangeError> {
        let page = authority
            .shared_resource_page(
                ledger,
                self.identity,
                request,
                deadline,
                discovery_grants,
                access,
            )
            .map_err(|error| match error {
                coordinator::Error::Denied(_) => Refusal::Denied,
                _ => Refusal::Unavailable,
            });
        let refusal = page.as_ref().err().copied();
        let frame = resources::encode_shared_reply(id, page);
        write_frame(&mut self.connection, &frame)?;
        self.connection
            .0
            .get_mut()
            .finish_handshake()
            .map_err(ExchangeError::Io)?;
        if let Some(refusal) = refusal {
            return Err(ExchangeError::ResourceRefused(refusal));
        }
        Ok(())
    }

    /// Read the recipient's intent from the same connection that authenticated
    /// their key. Its resource, profile and mode still require host approval.
    pub fn receive_document_request(
        mut self,
    ) -> Result<RequestedDocumentConnection, ExchangeError> {
        let InitialRequest::Open(request) =
            self.read_initial_request(Instant::now() + IO_TIMEOUT)?
        else {
            return Err(ExchangeError::UnexpectedRecipientRequest);
        };
        self.selected_document(request)
    }

    fn selected_document(
        mut self,
        request: document::Open,
    ) -> Result<RequestedDocumentConnection, ExchangeError> {
        if request.vault != self.identity.vault {
            return Err(ExchangeError::WrongDocumentScope);
        }
        self.connection
            .0
            .get_mut()
            .finish_handshake()
            .map_err(ExchangeError::Io)?;
        Ok(RequestedDocumentConnection {
            authenticated: self,
            request,
        })
    }

    /// Applies trusted host approval for endpoint enforcement and presence to
    /// this authenticated recipient. The lease stays with the connection.
    pub fn activate_document<'a>(
        self,
        authority: &'a Coordinator,
        ledger: &Ledger,
        approval: SharedDocumentApproval,
    ) -> Result<SharedDocumentConnection<'a>, ExchangeError> {
        self.activate_document_with_policy(authority, ledger, approval, None)
    }

    pub fn activate_managed_document<'a>(
        self,
        authority: &'a Coordinator,
        ledger: &Ledger,
        approval: SharedDocumentApproval,
        observation: &ManagedDocumentObservation<'_>,
    ) -> Result<SharedDocumentConnection<'a>, ExchangeError> {
        self.activate_document_with_policy(authority, ledger, approval, Some(observation))
    }

    fn activate_document_with_policy<'a>(
        self,
        authority: &'a Coordinator,
        ledger: &Ledger,
        approval: SharedDocumentApproval,
        observation: Option<&ManagedDocumentObservation<'_>>,
    ) -> Result<SharedDocumentConnection<'a>, ExchangeError> {
        if approval.recipient != self.identity {
            return Err(ExchangeError::WrongEnrollment);
        }
        let lease = match observation {
            Some(observation) => {
                authority.activate_managed_shared_document(ledger, approval, observation)
            }
            None => authority.activate_shared_document(ledger, approval),
        }
        .map_err(ExchangeError::Authority)?;
        Self::start_document_lease(self.connection, lease, approval)
    }

    fn start_document_lease(
        connection: Connection,
        lease: SharedDocumentLease<'_>,
        approval: SharedDocumentApproval,
    ) -> Result<SharedDocumentConnection<'_>, ExchangeError> {
        if !lease
            .confirm_connection()
            .map_err(ExchangeError::Authority)?
        {
            return Err(ExchangeError::Closed);
        }
        Ok(SharedDocumentConnection {
            active: Some((connection, lease)),
            approval,
            snapshot: None,
            broker_verified: false,
            #[cfg(windows)]
            hosted_source: None,
            served_version: None,
            write_limit: None,
            #[cfg(windows)]
            upload: None,
            reader_renewal: None,
        })
    }
}

/// Keep the selected scope and authenticated recipient on one connection.
/// Host approval must still establish client enforcement and live presence.
pub struct RequestedDocumentConnection {
    authenticated: AuthenticatedRecipientConnection,
    request: document::Open,
}

impl RequestedDocumentConnection {
    pub fn request(&self) -> document::Open {
        self.request
    }

    pub fn recipient(&self) -> RecipientIdentity {
        self.authenticated.identity()
    }

    pub(super) fn proof_transport(&mut self) -> (&mut Connection, Instant) {
        let deadline = self.authenticated.request_deadline();
        (&mut self.authenticated.connection, deadline)
    }

    pub fn activate_document<'a>(
        self,
        authority: &'a Coordinator,
        ledger: &Ledger,
        approval: SharedDocumentApproval,
    ) -> Result<SharedDocumentConnection<'a>, ExchangeError> {
        self.require_scope(approval)?;
        self.authenticated
            .activate_document(authority, ledger, approval)
    }

    pub fn activate_managed_document<'a>(
        self,
        authority: &'a Coordinator,
        ledger: &Ledger,
        approval: SharedDocumentApproval,
        observation: &ManagedDocumentObservation<'_>,
    ) -> Result<SharedDocumentConnection<'a>, ExchangeError> {
        self.require_scope(approval)?;
        self.authenticated
            .activate_managed_document(authority, ledger, approval, observation)
    }

    #[cfg(windows)]
    pub(super) fn activate_hosted_document<'a>(
        self,
        authority: &'a Coordinator,
        ledger: &Ledger,
        approval: SharedDocumentApproval,
        source: HostedDocumentSource,
        managed: Option<&[crate::domain::ManagedDocumentGrant]>,
    ) -> Result<SharedDocumentConnection<'a>, ExchangeError> {
        if let Some(policy) = managed {
            return self.activate_kerberos_with_route(
                authority,
                ledger,
                approval,
                policy,
                SharedCatalogRoute::Owner(source),
            );
        }
        self.require_scope(approval)?;
        if approval.recipient != self.authenticated.identity {
            return Err(ExchangeError::WrongEnrollment);
        }
        let lease = authority
            .activate_hosted_document(ledger, approval, source)
            .map_err(ExchangeError::Authority)?;
        AuthenticatedRecipientConnection::start_document_lease(
            self.authenticated.connection,
            lease,
            approval,
        )
    }

    /// Check fresh membership for the selected file and approved mode.
    /// Only an account authenticated on this connection can use this path.
    #[cfg(windows)]
    pub fn activate_kerberos_managed_document<'a>(
        self,
        authority: &'a Coordinator,
        ledger: &Ledger,
        approval: SharedDocumentApproval,
        policy: &[crate::domain::ManagedDocumentGrant],
    ) -> Result<SharedDocumentConnection<'a>, ExchangeError> {
        self.activate_kerberos_with_route(
            authority,
            ledger,
            approval,
            policy,
            SharedCatalogRoute::Recipient,
        )
    }

    #[cfg(windows)]
    fn activate_kerberos_with_route<'a>(
        self,
        authority: &'a Coordinator,
        ledger: &Ledger,
        approval: SharedDocumentApproval,
        policy: &[crate::domain::ManagedDocumentGrant],
        route: SharedCatalogRoute,
    ) -> Result<SharedDocumentConnection<'a>, ExchangeError> {
        self.require_scope(approval)?;
        let recipient = self.authenticated;
        if approval.recipient != recipient.identity {
            return Err(ExchangeError::WrongEnrollment);
        }
        let account = recipient
            .kerberos_account
            .ok_or(ExchangeError::WrongEnrollment)?;
        let now = Instant::now();
        let deadline = recipient.discovery_deadline.min(now + IO_TIMEOUT);
        let check = authority
            .begin_kerberos_document_check(deadline)
            .map_err(ExchangeError::Authority)?;
        let applicable = policy
            .iter()
            .copied()
            .filter(|rule| {
                rule.applies_to(
                    &account.sid,
                    self.request.vault,
                    Some(self.request.resource),
                ) && (rule.operation() == Operation::View
                    || (self.request.mode == vault_protocol::broker::Mode::Edit
                        && rule.operation() == Operation::Edit))
            })
            .collect();
        let grants =
            crate::ipc::windows::shared_managed_rules(&account.native_token, applicable, deadline)
                .map_err(|_| ExchangeError::Authority(coordinator::Error::Unavailable))?;
        let lease = check
            .activate_with_route(
                ledger,
                approval,
                grants
                    .into_iter()
                    .map(|rule| rule.grant_for(recipient.identity.principal))
                    .collect(),
                route,
            )
            .map_err(ExchangeError::Authority)?;
        AuthenticatedRecipientConnection::start_document_lease(
            recipient.connection,
            lease,
            approval,
        )
    }

    fn require_scope(&self, approval: SharedDocumentApproval) -> Result<(), ExchangeError> {
        let approved = document::Open {
            vault: approval.recipient.vault,
            resource: approval.resource,
            profile: approval.profile,
            mode: approval.mode,
        };
        if self.request != approved {
            return Err(ExchangeError::WrongDocumentScope);
        }
        Ok(())
    }
}

pub struct SharedDocumentConnection<'a> {
    active: Option<(Connection, SharedDocumentLease<'a>)>,
    approval: SharedDocumentApproval,
    snapshot: Option<SharedReadSnapshot>,
    pub(super) broker_verified: bool,
    #[cfg(windows)]
    pub(super) hosted_source: Option<HostedDocumentSource>,
    served_version: Option<VersionId>,
    #[cfg_attr(not(windows), allow(dead_code))]
    write_limit: Option<u32>,
    #[cfg(windows)]
    upload: Option<hosted_write::HostUpload>,
    pub(super) reader_renewal: Option<ReaderRenewal>,
}

struct SharedReadSnapshot {
    read: SharedRead,
    snapshot: Snapshot,
    next: u32,
}

impl SharedDocumentConnection<'_> {
    pub fn has_verified_broker(&self) -> bool {
        self.broker_verified
    }

    /// Capture the immutable current document under this connection's lease.
    /// The host supplies storage and a collection key from approved custody.
    pub fn prepare_document_read(
        &mut self,
        ledger: &Ledger,
        store: &Store,
        key: &CollectionKey,
    ) -> Result<SharedRead, ExchangeError> {
        self.prepare_document_read_with_limit(
            ledger,
            store,
            key,
            vault_protocol::document::MAX_OPEN_BYTES,
        )
    }

    fn prepare_document_read_with_limit(
        &mut self,
        ledger: &Ledger,
        store: &Store,
        key: &CollectionKey,
        limit: u32,
    ) -> Result<SharedRead, ExchangeError> {
        self.snapshot = None;
        let approval = self.approval;
        self.with_access(approval.resource, approval.profile, Operation::View, || ())?;
        let route = ledger
            .resource_for_mode(
                approval.resource,
                approval.recipient.record_id,
                approval.mode,
            )
            .map_err(ExchangeError::Ledger)?;
        let mut denied = None;
        let limit = limit.min(vault_protocol::document::MAX_OPEN_BYTES);
        let captured =
            documents::shared::capture(store, key, approval.resource, &route, limit, |object| {
                store.snapshot_object(key, object, limit as usize, || {
                    self.with_access(approval.resource, approval.profile, Operation::View, || ())
                        .map_err(|error| {
                            denied = Some(error);
                            io::ErrorKind::PermissionDenied.into()
                        })
                })
            });
        if let Some(error) = denied {
            return Err(error);
        }
        let (version, length, snapshot) = captured.map_err(ExchangeError::Document)?;
        self.with_access(approval.resource, approval.profile, Operation::View, || ())?;
        Ok(self.install_shared_snapshot(version, length, snapshot))
    }

    fn install_shared_snapshot(
        &mut self,
        version: VersionId,
        length: u32,
        snapshot: Snapshot,
    ) -> SharedRead {
        let read = SharedRead { version, length };
        if length != 0 {
            self.snapshot = Some(SharedReadSnapshot {
                read,
                snapshot,
                next: 0,
            });
        }
        read
    }

    /// Deliver one sequential range into private local staging. The callback
    /// must not perform blocking I/O or re-enter the coordinator.
    pub fn read_document_chunk(
        &mut self,
        version: VersionId,
        offset: u32,
        length: u32,
        deliver: impl FnOnce(&[u8]) -> io::Result<()>,
    ) -> Result<(), ExchangeError> {
        let mut pending = self
            .snapshot
            .take()
            .ok_or(ExchangeError::InvalidDocumentRead)?;
        let end = offset
            .checked_add(length)
            .filter(|&end| end <= pending.read.length)
            .ok_or(ExchangeError::InvalidDocumentRead)?;
        if pending.read.version != version
            || pending.next != offset
            || !(1..=vault_protocol::document::MAX_CONTENT_BYTES).contains(&(length as usize))
        {
            return Err(ExchangeError::InvalidDocumentRead);
        }
        let approval = self.approval;
        self.with_access(approval.resource, approval.profile, Operation::View, || ())?;
        let mut bytes = Zeroizing::new(vec![0; length as usize]);
        pending
            .snapshot
            .read_range(u64::from(offset), &mut bytes)
            .map_err(|error| {
                ExchangeError::Document(DocumentError::Storage(
                    vault_core::storage::sqlite::Error::Object(error),
                ))
            })?;
        self.with_access(approval.resource, approval.profile, Operation::View, || {
            deliver(&bytes)
        })?
        .map_err(ExchangeError::Io)?;
        if end < pending.read.length {
            pending.next = end;
            self.snapshot = Some(pending);
        }
        Ok(())
    }

    /// Serve one liveness query for this connection. A locked reply or a
    /// transport or framing failure ends the connection's lease.
    pub fn serve_status(&mut self) -> Result<lease::Status, ExchangeError> {
        self.serve_status_checked(|| Ok(()))
    }

    pub(crate) fn serve_status_checked(
        &mut self,
        current: impl FnOnce() -> io::Result<()>,
    ) -> Result<lease::Status, ExchangeError> {
        let result = self.exchange_status(current);
        if !matches!(result, Ok(lease::Status::Active)) {
            self.active.take();
            self.snapshot = None;
        }
        result
    }

    /// Accept status or a fresh app and presence proof.
    pub fn serve_reader_heartbeat(
        &mut self,
        ledger: &Ledger,
        current: impl Fn() -> io::Result<()>,
    ) -> Result<lease::Status, ExchangeError> {
        self.serve_reader_message(
            ledger,
            current,
            #[cfg(windows)]
            None,
        )
    }

    #[cfg(windows)]
    pub(crate) fn serve_hosted_messages(
        &mut self,
        ledger: &Ledger,
        current: impl Fn() -> io::Result<()>,
        directory: &std::path::Path,
        write_back: &mut hosted_write::CommitShared<'_>,
    ) -> Result<lease::Status, ExchangeError> {
        self.serve_reader_message(ledger, current, Some((directory, write_back)))
    }

    fn serve_reader_message(
        &mut self,
        ledger: &Ledger,
        current: impl Fn() -> io::Result<()>,
        #[cfg(windows)] write_back: Option<(&std::path::Path, &mut hosted_write::CommitShared<'_>)>,
    ) -> Result<lease::Status, ExchangeError> {
        let result = self.exchange_reader_message(
            ledger,
            current,
            #[cfg(windows)]
            write_back,
        );
        if !matches!(result, Ok(lease::Status::Active)) {
            self.active.take();
            self.snapshot = None;
            #[cfg(windows)]
            {
                self.upload = None;
            }
        }
        result
    }

    fn exchange_reader_message(
        &mut self,
        ledger: &Ledger,
        current: impl Fn() -> io::Result<()>,
        #[cfg(windows)] write_back: Option<(&std::path::Path, &mut hosted_write::CommitShared<'_>)>,
    ) -> Result<lease::Status, ExchangeError> {
        let (connection, document) = self.active.as_mut().ok_or(ExchangeError::Closed)?;
        #[cfg(windows)]
        let hosted = write_back.is_some() && self.broker_verified;
        #[cfg(not(windows))]
        let hosted = false;
        let revoked = || {
            if !hosted {
                return Ok(false);
            }
            #[cfg(windows)]
            if let Some(revoked) =
                protected_hosted_revocation(ledger, self.approval, self.hosted_source)?
            {
                return Ok(revoked);
            }
            ledger
                .hosted_view_allowed(self.approval.recipient.principal, self.approval.resource)
                .map(|allowed| !allowed)
                .map_err(ExchangeError::Ledger)
        };
        let transfer = document.transfer_deadline();
        let previous = match &transfer {
            Ok(previous) => *previous,
            Err(coordinator::Error::Denied(_)) if revoked()? => Instant::now() + IO_TIMEOUT,
            Err(_) => return Err(ExchangeError::Closed),
        };
        connection.0.get_mut().deadline = Some(previous);
        let mut request = [0; lease::FRAME_BYTES];
        connection
            .read_exact(&mut request)
            .map_err(ExchangeError::Io)?;
        if revoked()? {
            if request != lease::STATUS_REQUEST
                && request != vault_protocol::sharing::reader_evidence::RENEW_REQUEST
            {
                return Err(ExchangeError::Closed);
            }
            write_frame(connection, &lease::Status::Revoked.encode())?;
            return Ok(lease::Status::Revoked);
        }
        transfer.map_err(ExchangeError::Authority)?;
        current().map_err(ExchangeError::Io)?;
        if request == lease::STATUS_REQUEST {
            return self.reply_document_status(&request, previous, None);
        }
        #[cfg(windows)]
        if hosted_write::recognizes(request)
            && let Some((directory, write_back)) = write_back
        {
            return self
                .serve_hosted_save(request, previous, ledger, current, directory, write_back);
        }
        if request != vault_protocol::sharing::reader_evidence::RENEW_REQUEST
            || self.served_version.is_none()
        {
            return Err(ExchangeError::InvalidLeaseFrame);
        }
        self.answer_reader_renewal(ledger, previous, current)
    }

    fn answer_reader_renewal(
        &mut self,
        ledger: &Ledger,
        previous: Instant,
        current: impl FnOnce() -> io::Result<()>,
    ) -> Result<lease::Status, ExchangeError> {
        let (connection, document) = self.active.as_mut().ok_or(ExchangeError::Closed)?;
        let renewal = self
            .reader_renewal
            .as_ref()
            .ok_or(ExchangeError::InvalidBrokerProof)?;
        let evidence = renewal.challenge(connection, previous, Instant::now() + IO_TIMEOUT)?;
        current().map_err(ExchangeError::Io)?;
        if !document
            .renew_reader_presence(ledger, evidence.expires_at())
            .map_err(ExchangeError::Authority)?
        {
            return Err(ExchangeError::Closed);
        }
        connection.0.get_mut().deadline = Some(previous.min(evidence.expires_at()));
        write_frame(connection, &lease::Status::Active.encode())?;
        connection
            .0
            .get_mut()
            .finish_handshake()
            .map_err(ExchangeError::Io)?;
        Ok(lease::Status::Active)
    }

    fn exchange_status(
        &mut self,
        current: impl FnOnce() -> io::Result<()>,
    ) -> Result<lease::Status, ExchangeError> {
        let mut query = [0; lease::FRAME_BYTES];
        self.read_request(&mut query)?;
        current().map_err(ExchangeError::Io)?;
        self.reply_document_status(&query, Instant::now() + IO_TIMEOUT, None)
    }

    fn reply_document_status(
        &mut self,
        query: &[u8; lease::FRAME_BYTES],
        deadline: Instant,
        snapshot: Option<VersionId>,
    ) -> Result<lease::Status, ExchangeError> {
        if Instant::now() >= deadline {
            return Err(ExchangeError::Closed);
        }
        lease::check_request(query).map_err(|_| ExchangeError::InvalidLeaseFrame)?;
        let (connection, document) = self.active.as_mut().ok_or(ExchangeError::Closed)?;
        let status = if document
            .confirm_connection_with_snapshot(snapshot)
            .map_err(ExchangeError::Authority)?
        {
            lease::Status::Active
        } else {
            lease::Status::Locked
        };
        connection.0.get_mut().deadline = Some(deadline);
        write_frame(connection, &status.encode())?;
        connection
            .0
            .get_mut()
            .finish_handshake()
            .map_err(ExchangeError::Io)?;
        Ok(status)
    }

    /// Read a bounded request segment into the host's buffer. EOF, timeout,
    /// and other transport errors close the connection and release its lease.
    pub fn read_request(&mut self, buffer: &mut [u8]) -> Result<(), ExchangeError> {
        let (connection, _) = self.active.as_mut().ok_or(ExchangeError::Closed)?;
        connection.0.get_mut().deadline = Some(Instant::now() + IO_TIMEOUT);
        let result = connection
            .read_exact(buffer)
            .and_then(|()| connection.0.get_mut().finish_handshake());
        if result.is_err() {
            self.active.take();
            self.snapshot = None;
        }
        result.map_err(ExchangeError::Io)
    }

    /// Check the exact request and order the local action with revocation.
    pub fn with_access<T>(
        &self,
        resource: ResourceId,
        profile: ProfileId,
        operation: Operation,
        action: impl FnOnce() -> T,
    ) -> Result<T, ExchangeError> {
        let (_, lease) = self.active.as_ref().ok_or(ExchangeError::Closed)?;
        lease
            .with_access(resource, profile, operation, action)
            .map_err(ExchangeError::Authority)
    }
}

#[cfg(windows)]
fn protected_hosted_revocation(
    ledger: &Ledger,
    approval: SharedDocumentApproval,
    source: Option<HostedDocumentSource>,
) -> Result<Option<bool>, ExchangeError> {
    let Some(source) = source else {
        return Ok(None);
    };
    let Some(mount) = source.mount else {
        return Ok(None);
    };
    ledger
        .protected_hosted_grant(
            approval.recipient,
            approval.resource,
            source.caller.principal,
            mount.grant_binding,
            approval.mode,
        )
        .map(|state| Some(state == Some(ledger::ProtectedShareDecision::Revoked)))
        .map_err(ExchangeError::Ledger)
}

pub struct SubmittedRecipientAssertion {
    connection: Connection,
    challenge: [u8; 32],
}

/// A recipient's locally bounded confirmation of host authority. Local key
/// presence and the approved process are checked separately by the broker.
pub struct SharedDocumentClient {
    connection: Option<Connection>,
    host: Arc<SharedHostDeadline>,
    scope: document::Open,
    bound: bool,
    pub(super) broker_identity: Option<BrokerLocalIdentity>,
    snapshot_received: bool,
    pub(super) reader_heartbeat: Option<Box<ReaderHeartbeat>>,
}

pub(super) type ReaderHeartbeat =
    dyn Fn(&mut Connection, Instant) -> Result<Instant, ExchangeError> + Send;

enum MonitorCommand {
    Stop,
    #[cfg(windows)]
    Save(client_save::Upload),
}

#[derive(Clone, Copy)]
pub(super) struct BrokerLocalIdentity {
    pub(super) session: SessionId,
    pub(super) execution: ExecutionIdentity,
    pub(super) recipient: RecipientIdentity,
}

impl SharedDocumentClient {
    /// Return the deadline for a local broker to enforce independently of I/O.
    pub fn deadline(&self) -> Option<Instant> {
        self.host.current()
    }

    pub fn require_current(&mut self) -> Result<(), ExchangeError> {
        if self.deadline().is_some() {
            return Ok(());
        }
        self.host.close();
        self.connection.take();
        Err(ExchangeError::Closed)
    }

    /// Bind this connection to one matching local pending worker, before it
    /// can activate. The local coordinator checks expiry at use and cleanup.
    pub fn bind_local_session(
        &mut self,
        authority: &Coordinator,
        session: SessionId,
        caller: ExecutionIdentity,
    ) -> Result<(), ExchangeError> {
        self.require_current()?;
        if self.bound
            || self
                .broker_identity
                .is_some_and(|expected| (expected.session, expected.execution) != (session, caller))
        {
            return Err(ExchangeError::WrongDocumentScope);
        }
        authority
            .bind_shared_host(session, caller, self.scope, Arc::clone(&self.host))
            .map_err(ExchangeError::Authority)?;
        self.bound = true;
        Ok(())
    }

    /// Keep a single bound connection current independently of the app's
    /// requests. Retain the returned monitor for the local worker's lifetime.
    pub fn monitor_local_session(
        mut self,
        authority: &Coordinator,
        session: SessionId,
        caller: ExecutionIdentity,
    ) -> Result<SharedDocumentMonitor, ExchangeError> {
        if self.bound {
            self.require_current()?;
            let target = coordinator::DocumentTarget {
                session,
                vault: self.scope.vault,
                resource: self.scope.resource,
            };
            authority
                .with_shared_document_view(caller, target, &self.host, || ())
                .map_err(ExchangeError::Authority)?;
        } else {
            self.bind_local_session(authority, session, caller)?;
        }
        let socket = self
            .connection
            .as_ref()
            .ok_or(ExchangeError::Closed)?
            .0
            .get_ref()
            .socket
            .try_clone()
            .map_err(ExchangeError::Io)?;
        let socket = Arc::new(socket);
        let network = Arc::clone(&socket);
        let host = Arc::clone(&self.host);
        let (commands, pending) = mpsc::sync_channel(1);
        let worker = thread::Builder::new()
            .name("mexasafe-shared-recipient".into())
            .spawn(move || {
                let advance = Duration::from_millis(lease::IDLE_TIMEOUT_MS / 2);
                while let Some(deadline) = self.deadline() {
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    let delay = if self.reader_heartbeat.is_some() {
                        (remaining / 2).min(Duration::from_millis(750))
                    } else {
                        remaining
                            .saturating_sub(advance)
                            .max(Duration::from_millis(100).min(remaining / 2))
                    };
                    match pending.recv_timeout(delay) {
                        Err(RecvTimeoutError::Timeout) => {
                            if self.refresh().is_err() {
                                break;
                            }
                        }
                        #[cfg(windows)]
                        Ok(MonitorCommand::Save(upload)) => {
                            if !self.answer_save(upload) {
                                break;
                            }
                        }
                        _ => break,
                    }
                }
                self.host.close();
                let _ = network.shutdown(Shutdown::Both);
            })
            .map_err(ExchangeError::Io)?;
        Ok(SharedDocumentMonitor {
            host,
            socket,
            commands,
            worker,
        })
    }

    /// Refresh on this exact connection without waiting past the previous
    /// local deadline. Any failed exchange consumes this connection.
    pub fn refresh(&mut self) -> Result<(), ExchangeError> {
        self.require_current()?;
        let mut connection = self.connection.take().ok_or(ExchangeError::Closed)?;
        let previous = self.deadline().ok_or(ExchangeError::Closed)?;
        if let Some(heartbeat) = &self.reader_heartbeat
            && self.snapshot_received
        {
            let limit = heartbeat(&mut connection, previous)
                .inspect_err(|error| self.end_host_access(error))?;
            if !self.host.renew(limit) {
                return Err(ExchangeError::Closed);
            }
            self.connection = Some(connection);
            return Ok(());
        }
        let next = Instant::now() + Duration::from_millis(lease::IDLE_TIMEOUT_MS);
        connection
            .exchange_document_status(previous.min(next))
            .inspect_err(|error| self.end_host_access(error))?;
        if !self.host.refresh(next) {
            return Err(ExchangeError::Closed);
        }
        self.connection = Some(connection);
        Ok(())
    }

    fn end_host_access(&self, error: &ExchangeError) {
        if matches!(error, ExchangeError::ShareRevoked) {
            self.host.confirm_revocation();
        } else {
            self.host.close();
        }
    }
}

impl Drop for SharedDocumentClient {
    fn drop(&mut self) {
        self.host.close();
    }
}

/// One heartbeat worker and its cancellation handles. Closing the monitor
/// invalidates the coordinator's deadline before interrupting the socket.
pub struct SharedDocumentMonitor {
    host: Arc<SharedHostDeadline>,
    socket: Arc<TcpStream>,
    commands: SyncSender<MonitorCommand>,
    worker: JoinHandle<()>,
}

impl SharedDocumentMonitor {
    #[cfg(windows)]
    pub(crate) fn confirm_workspace_delivery(
        &self,
        authority: &Coordinator,
        caller: ExecutionIdentity,
        target: coordinator::DocumentTarget,
        version: VersionId,
    ) -> Result<(), coordinator::Error> {
        authority.confirm_shared_workspace_delivery(caller, target, &self.host, version)
    }

    #[cfg(windows)]
    pub(crate) fn record_workspace_save(
        &self,
        authority: &Coordinator,
        caller: ExecutionIdentity,
        target: coordinator::DocumentTarget,
        base: VersionId,
        version: VersionId,
    ) -> Result<(), coordinator::Error> {
        authority.record_shared_workspace_save(caller, target, &self.host, base, version)
    }

    pub fn deadline(&self) -> Option<Instant> {
        self.host.current()
    }

    pub fn is_finished(&self) -> bool {
        self.worker.is_finished()
    }

    pub fn close(&self) {
        self.host.close();
        let _ = self.commands.try_send(MonitorCommand::Stop);
        let _ = self.socket.shutdown(Shutdown::Both);
    }
}

impl Drop for SharedDocumentMonitor {
    fn drop(&mut self) {
        self.close();
    }
}

impl SubmittedRecipientAssertion {
    /// Accept only a verification receipt for this exact challenge.
    pub fn confirm(self) -> Result<Connection, ExchangeError> {
        self.confirm_before(Instant::now() + IO_TIMEOUT)
    }

    pub(crate) fn confirm_before(mut self, deadline: Instant) -> Result<Connection, ExchangeError> {
        self.connection.0.get_mut().deadline = Some(deadline.min(Instant::now() + IO_TIMEOUT));
        let frame = read_frame(&mut self.connection, Message::Verified)?;
        let challenge = protocol::decode_verified(&frame).map_err(ExchangeError::Protocol)?;
        if challenge != self.challenge {
            return Err(ExchangeError::WrongChallenge);
        }
        self.connection
            .0
            .get_mut()
            .finish_handshake()
            .map_err(ExchangeError::Io)?;
        Ok(self.connection)
    }
}

pub struct RecipientChallenge {
    connection: Connection,
    challenge: [u8; 32],
    rp_id: String,
    credential: Vec<u8>,
}

impl RecipientChallenge {
    pub fn challenge(&self) -> Challenge<'_> {
        Challenge {
            challenge: self.challenge,
            rp_id: &self.rp_id,
            credential: &self.credential,
        }
    }

    /// Submit on the same encrypted stream that supplied this challenge.
    /// Dropping a challenge also closes its connection.
    pub fn submit(
        self,
        assertion: Assertion<'_>,
    ) -> Result<SubmittedRecipientAssertion, ExchangeError> {
        self.submit_before(assertion, Instant::now() + IO_TIMEOUT)
    }

    pub(crate) fn submit_before(
        self,
        assertion: Assertion<'_>,
        deadline: Instant,
    ) -> Result<SubmittedRecipientAssertion, ExchangeError> {
        if assertion.credential != self.credential {
            return Err(ExchangeError::WrongEnrollment);
        }
        let mut connection = self.connection;
        connection.0.get_mut().deadline = Some(deadline.min(Instant::now() + IO_TIMEOUT));
        write_frame(
            &mut connection,
            &assertion.encode().map_err(ExchangeError::Protocol)?,
        )?;
        connection
            .0
            .get_mut()
            .finish_handshake()
            .map_err(ExchangeError::Io)?;
        Ok(SubmittedRecipientAssertion {
            connection,
            challenge: self.challenge,
        })
    }
}

impl Connection {
    /// List scoped resource identifiers on the verified recipient connection.
    pub fn request_shared_resources(
        self,
        id: RequestId,
        request: resources::Request,
    ) -> Result<(Self, resources::Page), ExchangeError> {
        self.request_shared_resources_before(id, request, Instant::now() + IO_TIMEOUT)
    }

    pub(crate) fn request_shared_resources_before(
        mut self,
        id: RequestId,
        request: resources::Request,
        deadline: Instant,
    ) -> Result<(Self, resources::Page), ExchangeError> {
        self.0.get_mut().deadline = Some(deadline.min(Instant::now() + IO_TIMEOUT));
        write_frame(&mut self, &request.encode_shared(id))?;
        let mut frame = [0; resources::REPLY_BYTES];
        self.read_exact(&mut frame).map_err(ExchangeError::Io)?;
        let page = resources::decode_shared_reply(id, request, &frame)
            .map_err(ExchangeError::ResourceFrame)?
            .map_err(ExchangeError::ResourceRefused)?;
        self.0
            .get_mut()
            .finish_handshake()
            .map_err(ExchangeError::Io)?;
        Ok((self, page))
    }

    pub fn open_shared_document(
        self,
        scope: document::Open,
    ) -> Result<SharedDocumentClient, ExchangeError> {
        self.request_shared_document(scope)?
            .confirm_document_open(scope)
    }

    pub(super) fn confirm_document_open(
        self,
        scope: document::Open,
    ) -> Result<SharedDocumentClient, ExchangeError> {
        self.confirm_document_open_with_limit(scope, None)
    }

    pub(super) fn confirm_document_open_with_limit(
        mut self,
        scope: document::Open,
        presence_limit: Option<Instant>,
    ) -> Result<SharedDocumentClient, ExchangeError> {
        let idle = Instant::now() + Duration::from_millis(lease::IDLE_TIMEOUT_MS);
        let valid_until = presence_limit.map_or(idle, |limit| idle.min(limit));
        self.exchange_document_status(valid_until)?;
        Ok(SharedDocumentClient {
            connection: Some(self),
            host: Arc::new(SharedHostDeadline::new(valid_until, presence_limit)),
            scope,
            bound: false,
            broker_identity: None,
            snapshot_received: false,
            reader_heartbeat: None,
        })
    }

    /// Send the selected scope on the connection established by recipient
    /// authentication. The lease status exchange confirms host activation.
    pub fn request_shared_document(mut self, scope: document::Open) -> Result<Self, ExchangeError> {
        let frame = scope
            .encode()
            .map_err(|_| ExchangeError::InvalidDocumentScope)?;
        self.0.get_mut().deadline = Some(Instant::now() + IO_TIMEOUT);
        write_frame(&mut self, &frame)?;
        self.0
            .get_mut()
            .finish_handshake()
            .map_err(ExchangeError::Io)?;
        Ok(self)
    }

    /// Ask about the lease on this connection. A locked reply consumes the
    /// connection. Every protected operation still has its own host check.
    pub fn check_shared_document(mut self) -> Result<Self, ExchangeError> {
        self.exchange_document_status(Instant::now() + IO_TIMEOUT)?;
        Ok(self)
    }

    fn exchange_document_status(&mut self, deadline: Instant) -> Result<(), ExchangeError> {
        self.0.get_mut().deadline = Some(deadline);
        write_frame(self, &lease::STATUS_REQUEST)?;
        self.receive_lease_status(deadline)
    }

    pub(super) fn receive_lease_status(&mut self, deadline: Instant) -> Result<(), ExchangeError> {
        self.0.get_mut().deadline = Some(deadline);
        let mut reply = [0; lease::FRAME_BYTES];
        self.read_exact(&mut reply).map_err(ExchangeError::Io)?;
        let status = lease::Status::decode(&reply).map_err(|_| ExchangeError::InvalidLeaseFrame)?;
        match status {
            lease::Status::Active => {}
            lease::Status::Locked => return Err(ExchangeError::Closed),
            lease::Status::Revoked => return Err(ExchangeError::ShareRevoked),
        }
        self.0
            .get_mut()
            .finish_handshake()
            .map_err(ExchangeError::Io)?;
        Ok(())
    }

    /// Host side. Send one challenge and consume this connection with the
    /// response. Every error drops the connection and its pending challenge.
    pub(super) fn receive_recipient_assertion(
        mut self,
        pending: PendingSharedAssertion,
        #[cfg(windows)] kerberos_account: Option<KerberosAccount>,
    ) -> Result<ReceivedRecipientAssertion, ExchangeError> {
        self.0.get_mut().deadline = Some(pending.deadline());
        write_frame(
            &mut self,
            &pending
                .challenge()
                .encode()
                .map_err(ExchangeError::Protocol)?,
        )?;
        let frame = read_frame(&mut self, Message::Assertion)?;
        self.0
            .get_mut()
            .finish_handshake()
            .map_err(ExchangeError::Io)?;
        Ok(ReceivedRecipientAssertion {
            connection: self,
            pending,
            frame,
            #[cfg(windows)]
            kerberos_account,
        })
    }

    /// Recipient side. Check the host-provided fields against the locally
    /// selected enrollment before exposing the challenge to key capture.
    pub fn receive_recipient_challenge(
        mut self,
        expected_rp: &str,
        expected_credential: &[u8],
    ) -> Result<RecipientChallenge, ExchangeError> {
        self.0.get_mut().deadline = Some(Instant::now() + IO_TIMEOUT);
        let frame = read_frame(&mut self, Message::Challenge)?;
        let challenge = protocol::decode_challenge(&frame).map_err(ExchangeError::Protocol)?;
        if !auth::valid_rp(challenge.rp_id)
            || challenge.rp_id != expected_rp
            || challenge.credential != expected_credential
        {
            return Err(ExchangeError::WrongEnrollment);
        }
        self.0
            .get_mut()
            .finish_handshake()
            .map_err(ExchangeError::Io)?;
        Ok(RecipientChallenge {
            connection: self,
            challenge: challenge.challenge,
            rp_id: challenge.rp_id.to_owned(),
            credential: challenge.credential.to_vec(),
        })
    }
}

fn read_frame(connection: &mut Connection, message: Message) -> Result<Vec<u8>, ExchangeError> {
    let mut header = [0; protocol::HEADER_BYTES];
    connection
        .read_exact(&mut header)
        .map_err(ExchangeError::Io)?;
    let length = protocol::body_length(message, &header).map_err(ExchangeError::Protocol)?;
    let mut frame = vec![0; header.len() + length];
    frame[..header.len()].copy_from_slice(&header);
    connection
        .read_exact(&mut frame[header.len()..])
        .map_err(ExchangeError::Io)?;
    Ok(frame)
}

pub(super) fn write_frame(connection: &mut Connection, frame: &[u8]) -> Result<(), ExchangeError> {
    connection
        .write_all(frame)
        .and_then(|()| connection.flush())
        .map_err(ExchangeError::Io)
}
