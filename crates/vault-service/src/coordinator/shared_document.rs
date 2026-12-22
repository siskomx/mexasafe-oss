//! Host authority for one approved document on one live recipient connection.

use std::{
    collections::BTreeSet,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use super::{
    Access, Authority, Coordinator, Denied, Error, ExecutionIdentity, Grant,
    ManagedDocumentObservation, Operation, ProfileId, RecipientIdentity, RecipientKind, Record,
    ResourceId, RevokeReason, SessionId, State, broker, managed_documents::Binding, policy,
};
use crate::auth::ledger::Ledger;
use vault_protocol::sharing::{document, lease::IDLE_TIMEOUT_MS};

#[cfg(any(windows, test))]
const MANAGED_DOCUMENT_VALIDITY: std::time::Duration = std::time::Duration::from_secs(120);

pub(crate) struct SharedHostDeadline {
    window: Mutex<HostWindow>,
}

struct HostWindow {
    until: Option<Instant>,
    limit: Option<Instant>,
    revoked: bool,
}

impl SharedHostDeadline {
    pub(crate) fn new(until: Instant, limit: Option<Instant>) -> Self {
        let until = limit.map_or(until, |limit| until.min(limit));
        Self {
            window: Mutex::new(HostWindow {
                until: Some(until),
                limit,
                revoked: false,
            }),
        }
    }

    pub(crate) fn current(&self) -> Option<Instant> {
        self.window
            .lock()
            .ok()?
            .until
            .filter(|&until| Instant::now() < until)
    }

    pub(crate) fn refresh(&self, next: Instant) -> bool {
        let Ok(mut window) = self.window.lock() else {
            return false;
        };
        let next = window.limit.map_or(next, |limit| next.min(limit));
        let now = Instant::now();
        if window.until.is_some_and(|until| now < until) && now < next {
            window.until = Some(next);
            true
        } else {
            window.until = None;
            false
        }
    }

    pub(crate) fn renew(&self, limit: Instant) -> bool {
        let Ok(mut window) = self.window.lock() else {
            return false;
        };
        let now = Instant::now();
        if window.limit.is_some() && window.until.is_some_and(|until| now < until) && now < limit {
            window.limit = Some(limit);
            window.until = Some(limit);
            true
        } else {
            window.until = None;
            false
        }
    }

    pub(crate) fn confirm_revocation(&self) {
        if let Ok(mut window) = self.window.lock() {
            window.revoked = true;
            window.until = None;
        }
    }

    fn end_reason(&self) -> Option<RevokeReason> {
        let Ok(window) = self.window.lock() else {
            return Some(RevokeReason::SharedHostUnavailable);
        };
        if window.revoked {
            Some(RevokeReason::ShareAccessRevoked)
        } else if window.until.is_some_and(|until| Instant::now() < until) {
            None
        } else {
            Some(RevokeReason::SharedHostUnavailable)
        }
    }

    pub(crate) fn close(&self) {
        if let Ok(mut window) = self.window.lock() {
            window.until = None;
        }
    }
}

impl Record {
    pub(super) fn check_shared_host(&mut self) -> bool {
        if !matches!(self.session.state(), State::Authenticating | State::Active) {
            if let Some(host) = self.shared_host.take() {
                host.close();
            }
            return true;
        }
        if let Some(reason) = self.shared_host.as_ref().and_then(|host| host.end_reason()) {
            self.revoke(reason);
            return false;
        }
        true
    }
}

/// Trusted host input after verifying the enrolled recipient, client enforcement,
/// approved execution and external-key presence on the originating connection.
#[derive(Clone, Copy)]
pub struct SharedDocumentApproval {
    pub recipient: RecipientIdentity,
    pub resource: ResourceId,
    pub profile: ProfileId,
    pub mode: broker::Mode,
    pub expires_at: u64,
    pub presence_valid_until: u64,
}

/// Keep with its originating host connection. No identifier is exported to
/// the recipient. Dropping this lease removes only this connection's authority.
pub struct SharedDocumentLease<'a> {
    authority: &'a Coordinator,
    id: SessionId,
}

/// Identifies the live local session that owns a hosted file's collection key.
#[cfg(any(windows, test))]
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct HostedDocumentSource {
    pub(crate) caller: ExecutionIdentity,
    pub(crate) target: super::DocumentTarget,
    pub(crate) credential: [u8; 16],
    pub(crate) mount: Option<HostedMount>,
}

#[cfg(any(windows, test))]
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct HostedMount {
    pub(crate) collection: vault_core::storage::envelope::CollectionIdentity,
    pub(crate) anchor: ResourceId,
    pub(crate) grant_binding: [u8; 32],
}

/// Internal permit for one connection's exact hosted document and edit base.
#[cfg(windows)]
#[derive(Clone, Copy)]
pub(crate) struct HostedEdit {
    lease: SessionId,
    base: vault_protocol::VersionId,
}

#[cfg(windows)]
impl HostedEdit {
    pub(crate) fn base(self) -> vault_protocol::VersionId {
        self.base
    }

    pub(crate) fn authorize(
        self,
        authority: &Coordinator,
        caller: ExecutionIdentity,
        target: super::DocumentTarget,
    ) -> Result<(), Error> {
        let mut state = authority.authority()?;
        self.require(&mut state, caller, target, authority.now())
            .map(drop)
    }

    fn require(
        self,
        state: &mut Authority,
        caller: ExecutionIdentity,
        target: super::DocumentTarget,
        now: u64,
    ) -> Result<HostedDocumentSource, Error> {
        let source = state.require_hosted_edit(self.lease, now)?;
        if (source.caller, source.target) != (caller, target) {
            return Err(Error::Denied(Denied::WrongCaller));
        }
        // Native publication compares the exact file revision in the store.
        if source.mount.is_none() {
            state
                .sessions
                .get(&target.session)
                .ok_or(Error::UnknownSession)?
                .require_document_version(Some(self.base))?;
        }
        Ok(source)
    }

    pub(crate) fn publish<T>(
        self,
        authority: &Coordinator,
        caller: ExecutionIdentity,
        target: super::DocumentTarget,
        next: vault_protocol::VersionId,
        publish: impl FnOnce(super::EditTarget) -> Result<T, super::sqlite::Error>,
    ) -> Result<T, super::PublishError<super::sqlite::Error>> {
        use super::PublishError;

        let mut state = authority.authority().map_err(PublishError::Authority)?;
        let now = authority.now();
        let source = self
            .require(&mut state, caller, target, now)
            .map_err(PublishError::Authority)?;
        if source.mount.is_some() {
            return Err(PublishError::Authority(Error::Denied(Denied::OutOfScope)));
        }
        let recipient = state
            .shared_documents
            .get(&self.lease)
            .ok_or(PublishError::Authority(Error::Denied(Denied::Inactive)))?
            .approval
            .recipient;
        let result = state.publish_edit_checked(
            caller,
            target,
            Some(super::EditPublication {
                versions: (self.base, next),
                candidate: None,
            }),
            now,
            publish,
            |_| false,
        );
        let unconfirmed = matches!(
            &result,
            Err(PublishError::Storage(
                super::sqlite::Error::DurabilityUnknown(_)
            ))
        );
        if (result.is_ok() || unconfirmed)
            && let Some(sink) = &state.lifecycle_audit
        {
            sink.record(
                self.lease,
                recipient.vault,
                recipient.principal,
                crate::lifecycle_audit::Kind::SharedSave {
                    resource: target.resource,
                    version: next,
                    confirmed: !unconfirmed,
                },
            );
        }
        if unconfirmed {
            state.shared_documents.remove(&self.lease);
        }
        result
    }

    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    pub(crate) fn publish_mounted(
        self,
        authority: &Coordinator,
        source: HostedDocumentSource,
        publish: impl FnOnce() -> Result<super::sqlite::Head, super::sqlite::Error>,
    ) -> Result<super::sqlite::Head, crate::documents::DocumentError> {
        use crate::documents::DocumentError;
        let mut state = authority.authority().map_err(DocumentError::Authority)?;
        let current = self
            .require(&mut state, source.caller, source.target, authority.now())
            .map_err(DocumentError::Authority)?;
        if source != current || source.mount.is_none() {
            return Err(DocumentError::Authority(Error::Denied(Denied::WrongCaller)));
        }
        let result = publish();
        if matches!(result, Err(super::sqlite::Error::DurabilityUnknown(_))) {
            state.shared_documents.remove(&self.lease);
        }
        result.map_err(DocumentError::Storage)
    }
}

#[derive(Clone, Copy)]
#[cfg_attr(
    any(windows, test),
    expect(
        clippy::large_enum_variant,
        reason = "the service rechecks the copied source identity while holding its authority lock"
    )
)]
pub(crate) enum SharedCatalogRoute {
    Recipient,
    #[cfg(any(windows, test))]
    Owner(HostedDocumentSource),
}

impl SharedCatalogRoute {
    fn authorize(
        self,
        state: &mut Authority,
        ledger: &Ledger,
        approval: SharedDocumentApproval,
        now: u64,
    ) -> Result<(), Error> {
        self.require_owner(state, approval, now)?;
        let unavailable = |_| Error::Denied(Denied::PolicyDenied);
        match self {
            Self::Recipient => ledger
                .resource_for_mode(
                    approval.resource,
                    approval.recipient.record_id,
                    approval.mode,
                )
                .map_err(unavailable)?,
            #[cfg(any(windows, test))]
            Self::Owner(source) => {
                let owner = ledger
                    .current(source.credential)
                    .map_err(unavailable)?
                    .credential
                    .recipient();
                if owner.principal != source.caller.principal || owner.vault != source.target.vault
                {
                    return Err(Error::Denied(Denied::WrongCaller));
                }
                if let Some(mount) = source.mount {
                    let decision = ledger
                        .protected_hosted_grant(
                            approval.recipient,
                            approval.resource,
                            source.caller.principal,
                            mount.grant_binding,
                            approval.mode,
                        )
                        .map_err(unavailable)?;
                    return if decision
                        == Some(crate::auth::ledger::ProtectedShareDecision::Accepted)
                    {
                        Ok(())
                    } else {
                        Err(Error::Denied(Denied::PolicyDenied))
                    };
                }
                if !ledger
                    .hosted_view_allowed(approval.recipient.principal, approval.resource)
                    .map_err(unavailable)?
                {
                    return Err(Error::Denied(Denied::PolicyDenied));
                }
                ledger
                    .owned_document_resource(source.target.resource, source.credential)
                    .map_err(unavailable)?
            }
        };
        Ok(())
    }

    fn require_owner(
        self,
        _state: &mut Authority,
        _approval: SharedDocumentApproval,
        _now: u64,
    ) -> Result<(), Error> {
        match self {
            Self::Recipient => Ok(()),
            #[cfg(any(windows, test))]
            Self::Owner(source) => {
                if source.target.vault != _approval.recipient.vault
                    || source.target.resource != _approval.resource
                {
                    return Err(Error::Denied(Denied::OutOfScope));
                }
                let exact = _state
                    .sessions
                    .get(&source.target.session)
                    .is_some_and(|record| record.credential == source.credential);
                if !exact {
                    return Err(Error::Denied(Denied::InvalidApproval));
                }
                if let Some(_mount) = source.mount {
                    #[cfg(all(windows, feature = "winfsp-pilot", mexasafe_native_workspace))]
                    {
                        _state.authorize_folder_metadata(
                            source.caller,
                            super::FolderMetadataTarget {
                                session: source.target.session,
                                vault: source.target.vault,
                                resources: &[_mount.anchor],
                            },
                            _now,
                        )?;
                        let current =
                            _state
                                .sessions
                                .get(&source.target.session)
                                .is_some_and(|record| {
                                    record.protected_mount
                                        == Some(super::ProtectedMountState::Mounted(
                                            _mount.collection,
                                        ))
                                });
                        let allows = |operation| {
                            policy::allows(
                                &_state.grants,
                                Access {
                                    principal: source.caller.principal,
                                    vault: source.target.vault,
                                    resource: source.target.resource,
                                    operation,
                                },
                            )
                        };
                        if !current
                            || !allows(Operation::View)
                            || !allows(Operation::ManageSharing)
                            || (_approval.mode == broker::Mode::Edit && !allows(Operation::Edit))
                        {
                            return Err(Error::Denied(Denied::PolicyDenied));
                        }
                        return Ok(());
                    }
                    #[cfg(not(all(
                        windows,
                        feature = "winfsp-pilot",
                        mexasafe_native_workspace
                    )))]
                    return Err(Error::Denied(Denied::OutOfScope));
                }
                _state.authorize_resource(source.caller, source.target, Operation::View, _now)?;
                if _approval.mode == broker::Mode::Edit {
                    _state.authorize_resource(
                        source.caller,
                        source.target,
                        Operation::Edit,
                        _now,
                    )?;
                }
                Ok(())
            }
        }
    }
}

pub(super) struct SharedDocumentRecord {
    pub(super) approval: SharedDocumentApproval,
    policy: SharedDocumentPolicy,
    route: SharedCatalogRoute,
    connection_valid_until: Option<u64>,
}

impl SharedDocumentRecord {
    pub(super) fn hosted(&self) -> bool {
        match self.route {
            SharedCatalogRoute::Recipient => false,
            #[cfg(any(windows, test))]
            SharedCatalogRoute::Owner(_) => true,
        }
    }
}

enum SharedDocumentPolicy {
    Direct,
    #[cfg(any(windows, test))]
    ProtectedOffer(Grant),
    Local(Binding),
    #[cfg(any(windows, test))]
    Kerberos {
        grants: Vec<Grant>,
        valid_until: Instant,
    },
}

#[cfg(any(windows, test))]
pub(crate) struct KerberosDocumentCheck<'a> {
    authority: &'a Coordinator,
    revision: u64,
    deadline: Instant,
    valid_until: Instant,
}

#[cfg(any(windows, test))]
impl<'a> KerberosDocumentCheck<'a> {
    #[cfg(test)]
    pub(crate) fn activate(
        self,
        ledger: &Ledger,
        approval: SharedDocumentApproval,
        grants: Vec<Grant>,
    ) -> Result<SharedDocumentLease<'a>, Error> {
        self.activate_with_route(ledger, approval, grants, SharedCatalogRoute::Recipient)
    }

    pub(crate) fn activate_with_route(
        self,
        ledger: &Ledger,
        approval: SharedDocumentApproval,
        grants: Vec<Grant>,
        route: SharedCatalogRoute,
    ) -> Result<SharedDocumentLease<'a>, Error> {
        self.authority.activate_shared_document_with_policy(
            ledger,
            approval,
            SharedDocumentPolicy::Kerberos {
                grants,
                valid_until: self.valid_until,
            },
            Some((self.revision, self.deadline)),
            route,
        )
    }
}

impl SharedDocumentApproval {
    fn live(self, now: u64) -> bool {
        now < self.expires_at && now < self.presence_valid_until
    }

    #[cfg(any(windows, test))]
    fn protected_offer_grant(self) -> Grant {
        let mut operations = vec![Operation::View];
        if self.mode == broker::Mode::Edit {
            operations.push(Operation::Edit);
        }
        Grant {
            principal: self.recipient.principal,
            vault: self.recipient.vault,
            resources: vec![self.resource],
            operations,
        }
    }

    fn granted(self, grants: &[Grant], operation: Operation) -> bool {
        policy::allows(
            grants,
            Access {
                principal: self.recipient.principal,
                vault: self.recipient.vault,
                resource: self.resource,
                operation,
            },
        )
    }
}

impl Coordinator {
    pub(crate) fn validate_shared_document_approval(
        &self,
        target: super::DocumentTarget,
        evidence: &super::AuthenticationEvidence,
        mode: broker::Mode,
    ) -> Result<(), Error> {
        self.validate_initial_approval(target, evidence, None, |operations| match mode {
            broker::Mode::View => operations == [Operation::View],
            broker::Mode::Edit => operations == [Operation::View, Operation::Edit],
        })
        .map(|_| ())
    }

    pub(crate) fn require_shared_attachment(
        &self,
        session: SessionId,
        caller: ExecutionIdentity,
        host: &Arc<SharedHostDeadline>,
    ) -> Result<(), Error> {
        let mut state = self.authority()?;
        let record = state.pending_attachment(session, caller, self.now())?;
        if record
            .shared_host
            .as_ref()
            .is_none_or(|bound| !Arc::ptr_eq(bound, host))
            || host.current().is_none()
        {
            return Err(Error::Denied(Denied::InvalidApproval));
        }
        Ok(())
    }

    /// Check active local view authority and the exact bound host before
    /// releasing a staged snapshot to the broker.
    pub(crate) fn with_shared_document_view<T>(
        &self,
        caller: ExecutionIdentity,
        target: super::DocumentTarget,
        host: &Arc<SharedHostDeadline>,
        stage: impl FnOnce() -> T,
    ) -> Result<T, Error> {
        self.with_shared_reader(caller, target, host, Operation::View, |_| stage())
    }

    #[cfg(windows)]
    pub(crate) fn check_shared_document_edit(
        &self,
        caller: ExecutionIdentity,
        target: super::DocumentTarget,
        host: &Arc<SharedHostDeadline>,
    ) -> Result<(), Error> {
        self.with_shared_reader(caller, target, host, Operation::Edit, |_| ())
    }

    #[cfg(any(windows, test))]
    pub(crate) fn deliver_shared_reader<T, E>(
        &self,
        caller: ExecutionIdentity,
        target: super::DocumentTarget,
        host: &Arc<SharedHostDeadline>,
        deliver: impl FnOnce() -> Result<T, E>,
    ) -> Result<Result<T, E>, Error> {
        self.with_shared_reader(caller, target, host, Operation::View, |record| {
            if record.document_delivery_deadline.is_none() {
                return Err(Error::Denied(Denied::InvalidTransition));
            }
            let result = deliver();
            if result.is_ok() {
                record.document_delivery_deadline = None;
            }
            Ok(result)
        })?
    }

    #[cfg(windows)]
    pub(crate) fn confirm_shared_workspace_delivery(
        &self,
        caller: ExecutionIdentity,
        target: super::DocumentTarget,
        host: &Arc<SharedHostDeadline>,
        version: vault_protocol::VersionId,
    ) -> Result<(), Error> {
        self.with_shared_reader(caller, target, host, Operation::View, |record| {
            if version.0 == [0; 16] || record.document_delivery_deadline.is_none() {
                return Err(Error::Denied(Denied::InvalidTransition));
            }
            record.require_document_version(Some(version))?;
            record.document_delivery_deadline = None;
            record.document_version_pin = Some(version);
            Ok(())
        })?
    }

    #[cfg(windows)]
    pub(crate) fn record_shared_workspace_save(
        &self,
        caller: ExecutionIdentity,
        target: super::DocumentTarget,
        host: &Arc<SharedHostDeadline>,
        base: vault_protocol::VersionId,
        version: vault_protocol::VersionId,
    ) -> Result<(), Error> {
        self.with_shared_reader(caller, target, host, Operation::Edit, |record| {
            if version.0 == [0; 16] || version == base || record.document_version_pin != Some(base)
            {
                return Err(Error::Denied(Denied::InvalidTransition));
            }
            record.last_document_save = Some(version);
            record.document_version_pin = Some(version);
            Ok(())
        })?
    }

    fn with_shared_reader<T>(
        &self,
        caller: ExecutionIdentity,
        target: super::DocumentTarget,
        host: &Arc<SharedHostDeadline>,
        operation: Operation,
        action: impl FnOnce(&mut Record) -> T,
    ) -> Result<T, Error> {
        let mut state = self.authority()?;
        let record = state
            .sessions
            .get(&target.session)
            .ok_or(Error::UnknownSession)?;
        if record
            .shared_host
            .as_ref()
            .is_none_or(|bound| !Arc::ptr_eq(bound, host))
        {
            return Err(Error::Denied(Denied::WrongCaller));
        }
        state.authorize_resource(caller, target, Operation::View, self.now())?;
        if operation == Operation::Edit {
            state.authorize_resource(caller, target, Operation::Edit, self.now())?;
        }
        let record = state
            .sessions
            .get_mut(&target.session)
            .ok_or(Error::UnknownSession)?;
        Ok(action(record))
    }

    /// List eligible, view-granted resources for the exact authenticated
    /// credential. The host supplies eligibility and keeps names protected.
    pub(crate) fn shared_resource_page(
        &self,
        ledger: &Ledger,
        recipient: RecipientIdentity,
        request: broker::resources::Request,
        deadline: Instant,
        discovery_grants: &[Grant],
        (includes, editable): (impl Fn(ResourceId) -> bool, impl Fn(ResourceId) -> bool),
    ) -> Result<broker::resources::Page, Error> {
        use broker::resources::{Entry, PAGE_LIMIT, Page};

        let state = self.authority()?;
        if !state.accepting || Instant::now() >= deadline {
            return Err(Error::Unavailable);
        }
        if recipient.vault != request.vault
            || recipient.kind != RecipientKind::Credential
            || ledger
                .current(recipient.record_id)
                .map_err(|_| Error::Denied(Denied::PolicyDenied))?
                .credential
                .recipient()
                != recipient
        {
            return Err(Error::Denied(Denied::WrongCaller));
        }
        let granted = |operation| {
            policy::scope_grants(&state.grants, recipient.principal, request.vault, operation)
                .chain(policy::scope_grants(
                    discovery_grants,
                    recipient.principal,
                    request.vault,
                    operation,
                ))
                .flat_map(|grant| grant.resources.iter().copied())
                .collect::<BTreeSet<_>>()
        };
        let view = granted(Operation::View);
        let edit = granted(Operation::Edit);
        let policy_revision = state.policy_revision;
        // Source eligibility checks consult the same authority for the owner's mount.
        drop(state);

        let after = request.after.unwrap_or(ResourceId([0; 16]));
        let mut entries = Vec::with_capacity(PAGE_LIMIT);
        let mut more = false;
        for &resource in view.range((std::ops::Bound::Excluded(after), std::ops::Bound::Unbounded))
        {
            if Instant::now() >= deadline {
                return Err(Error::Unavailable);
            }
            if includes(resource) {
                if entries.len() == PAGE_LIMIT {
                    more = true;
                    break;
                }
                entries.push(Entry {
                    resource,
                    edit_granted: edit.contains(&resource) && editable(resource),
                });
            }
        }
        let state = self.authority()?;
        if !state.accepting
            || state.policy_revision != policy_revision
            || Instant::now() >= deadline
        {
            return Err(Error::Unavailable);
        }
        if ledger
            .current(recipient.record_id)
            .map_err(|_| Error::Denied(Denied::PolicyDenied))?
            .credential
            .recipient()
            != recipient
        {
            return Err(Error::Denied(Denied::WrongCaller));
        }
        Ok(Page { entries, more })
    }

    /// Add a verified connection as an additional condition on an ordinary
    /// pending recipient document. It never replaces local approval or grants.
    pub(crate) fn bind_shared_host(
        &self,
        session: SessionId,
        caller: ExecutionIdentity,
        scope: document::Open,
        host: Arc<SharedHostDeadline>,
    ) -> Result<(), Error> {
        let mut state = self.authority()?;
        if host.current().is_none() {
            return Err(Error::Denied(Denied::InvalidTransition));
        }
        let record = state.pending_shared_document(session, caller, scope, self.now())?;
        record.shared_host = Some(host);
        Ok(())
    }

    pub(crate) fn check_shared_broker_request(
        &self,
        attempt: super::AuthenticationAttempt,
        caller: ExecutionIdentity,
        scope: document::Open,
        recipient: RecipientIdentity,
    ) -> Result<(), Error> {
        let mut state = self.authority()?;
        let record = state.pending_shared_document(attempt.session, caller, scope, self.now())?;
        if recipient.vault != scope.vault
            || recipient.principal != caller.principal
            || recipient.kind != RecipientKind::Credential
            || recipient.record_id != record.credential
            || record
                .authentication
                .as_ref()
                .is_none_or(|pending| pending.challenge != attempt.challenge)
        {
            return Err(Error::Denied(Denied::WrongCaller));
        }
        Ok(())
    }
}

impl Authority {
    #[cfg(windows)]
    fn require_hosted_edit(
        &mut self,
        lease: SessionId,
        now: u64,
    ) -> Result<HostedDocumentSource, Error> {
        self.expire_document_authority(now);
        let record = self
            .shared_documents
            .get(&lease)
            .ok_or(Error::Denied(Denied::Inactive))?;
        let approval = record.approval;
        let route @ SharedCatalogRoute::Owner(source) = record.route else {
            return Err(Error::Denied(Denied::OutOfScope));
        };
        if approval.mode != broker::Mode::Edit || record.connection_valid_until.is_none() {
            return Err(Error::Denied(Denied::OutOfScope));
        }
        let grants = self.shared_document_grants(&record.policy)?;
        if !approval.granted(grants, Operation::View) || !approval.granted(grants, Operation::Edit)
        {
            return Err(Error::Denied(Denied::PolicyDenied));
        }
        route.require_owner(self, approval, now)?;
        Ok(source)
    }

    fn pending_shared_document(
        &mut self,
        session: SessionId,
        caller: ExecutionIdentity,
        scope: document::Open,
        now: u64,
    ) -> Result<&mut Record, Error> {
        let record = self.pending_attachment(session, caller, now)?;
        if record.shared_host.is_some() {
            return Err(Error::Denied(Denied::InvalidTransition));
        }
        let pending = record
            .authentication
            .as_ref()
            .ok_or(Error::Denied(Denied::InvalidTransition))?;
        let intent = &pending.intent;
        if record.sensitive.is_some()
            || record.folder_metadata
            || pending.handoff.is_some()
            || pending.folder_source.is_some()
            || caller.profile != scope.profile
            || intent.vault != scope.vault
            || intent.resources.as_slice() != [scope.resource]
            || intent.editor_mode() != Some(scope.mode)
        {
            return Err(Error::Denied(Denied::OutOfScope));
        }
        Ok(record)
    }
}

impl Coordinator {
    #[cfg(all(windows, feature = "winfsp-pilot", mexasafe_native_workspace))]
    pub(crate) fn stop_protected_hosting(
        &self,
        owner: ExecutionIdentity,
        vault: super::VaultId,
    ) -> Result<(), Error> {
        self.authority()?.shared_documents.retain(|_, record| {
            !matches!(record.route, SharedCatalogRoute::Owner(source)
                if source.mount.is_some() && source.target.vault == vault
                    && source.caller.same_sign_in(owner))
        });
        Ok(())
    }

    #[cfg(windows)]
    pub(crate) fn live_hosted_connections(
        &self,
        owner: ExecutionIdentity,
        request: broker::share_recipients::HostedConnections,
    ) -> Result<broker::share_recipients::ConnectionCounts, Error> {
        use broker::share_recipients::ConnectionCounts;
        let mut state = self.authority()?;
        let now = self.now();
        if !state.accepting
            || !policy::allows(
                &state.grants,
                Access {
                    principal: owner.principal,
                    vault: request.vault,
                    resource: request.resource,
                    operation: Operation::ManageSharing,
                },
            )
        {
            return Err(Error::Denied(Denied::PolicyDenied));
        }
        state.expire_document_authority(now);
        let candidates: Vec<_> = state
            .shared_documents
            .values()
            .filter_map(|record| {
                let SharedCatalogRoute::Owner(source) = record.route else {
                    return None;
                };
                let approval = record.approval;
                if !source.caller.same_sign_in(owner)
                    || approval.recipient.vault != request.vault
                    || approval.resource != request.resource
                    || record.connection_valid_until.is_none()
                {
                    return None;
                }
                let grants = state.shared_document_grants(&record.policy).ok()?;
                let granted = approval.granted(grants, Operation::View)
                    && (approval.mode == broker::Mode::View
                        || approval.granted(grants, Operation::Edit));
                granted.then_some((record.route, approval))
            })
            .collect();
        let mut counts = ConnectionCounts {
            viewing: 0,
            editing: 0,
        };
        for (route, approval) in candidates {
            if route.require_owner(&mut state, approval, now).is_ok() {
                let count = match approval.mode {
                    broker::Mode::View => &mut counts.viewing,
                    broker::Mode::Edit => &mut counts.editing,
                };
                *count = count.saturating_add(1);
            }
        }
        Ok(counts)
    }

    #[cfg(windows)]
    pub(crate) fn has_direct_shared_grant(
        &self,
        approval: SharedDocumentApproval,
    ) -> Result<bool, Error> {
        let state = self.authority()?;
        Ok(approval.granted(&state.grants, Operation::View)
            && (approval.mode == broker::Mode::View
                || approval.granted(&state.grants, Operation::Edit)))
    }

    pub fn activate_shared_document(
        &self,
        ledger: &Ledger,
        approval: SharedDocumentApproval,
    ) -> Result<SharedDocumentLease<'_>, Error> {
        self.activate_shared_document_with_policy(
            ledger,
            approval,
            SharedDocumentPolicy::Direct,
            None,
            SharedCatalogRoute::Recipient,
        )
    }

    #[cfg(any(windows, test))]
    pub(crate) fn activate_hosted_document(
        &self,
        ledger: &Ledger,
        approval: SharedDocumentApproval,
        source: HostedDocumentSource,
    ) -> Result<SharedDocumentLease<'_>, Error> {
        let policy = if source.mount.is_some() {
            // The owner route below checks the sealed acceptance under the authority lock.
            SharedDocumentPolicy::ProtectedOffer(approval.protected_offer_grant())
        } else {
            SharedDocumentPolicy::Direct
        };
        self.activate_shared_document_with_policy(
            ledger,
            approval,
            policy,
            None,
            SharedCatalogRoute::Owner(source),
        )
    }

    pub fn activate_managed_shared_document(
        &self,
        ledger: &Ledger,
        approval: SharedDocumentApproval,
        observation: &ManagedDocumentObservation<'_>,
    ) -> Result<SharedDocumentLease<'_>, Error> {
        if !std::ptr::eq(self, observation.authority)
            || approval.recipient.principal != observation.execution.principal
            || approval.profile != observation.execution.profile
        {
            return Err(Error::Denied(Denied::WrongCaller));
        }
        self.activate_shared_document_with_policy(
            ledger,
            approval,
            SharedDocumentPolicy::Local(observation.binding),
            None,
            SharedCatalogRoute::Recipient,
        )
    }

    /// Capture the current policy before a bounded directory lookup.
    #[cfg(any(windows, test))]
    pub(crate) fn begin_kerberos_document_check(
        &self,
        deadline: Instant,
    ) -> Result<KerberosDocumentCheck<'_>, Error> {
        let state = self.authority()?;
        let now = Instant::now();
        if !state.accepting || now >= deadline {
            return Err(Error::Unavailable);
        }
        Ok(KerberosDocumentCheck {
            authority: self,
            revision: state.policy_revision,
            deadline,
            valid_until: now + MANAGED_DOCUMENT_VALIDITY,
        })
    }

    fn activate_shared_document_with_policy(
        &self,
        ledger: &Ledger,
        approval: SharedDocumentApproval,
        policy: SharedDocumentPolicy,
        pending_directory: Option<(u64, Instant)>,
        route: SharedCatalogRoute,
    ) -> Result<SharedDocumentLease<'_>, Error> {
        let mut state = self.authority()?;
        if !state.accepting {
            return Err(Error::Unavailable);
        }
        if pending_directory.is_some_and(|(revision, deadline)| {
            revision != state.policy_revision || Instant::now() >= deadline
        }) {
            return Err(Error::Denied(Denied::Inactive));
        }
        let now = self.now();
        state.expire_document_authority(now);
        if approval.recipient.kind != RecipientKind::Credential
            || [
                approval.recipient.vault.0,
                approval.recipient.principal.0,
                approval.recipient.record_id,
                approval.recipient.key_id,
                approval.resource.0,
                approval.profile.0,
            ]
            .contains(&[0; 16])
            || !approval.live(now)
        {
            return Err(Error::Denied(Denied::InvalidApproval));
        }
        let grants = state.shared_document_grants(&policy)?;
        if !approval.granted(grants, Operation::View)
            || (approval.mode == broker::Mode::Edit && !approval.granted(grants, Operation::Edit))
        {
            return Err(Error::Denied(Denied::PolicyDenied));
        }
        // Credential and share removal commit under this same authority lock.
        // Resolve the live enrollment and authenticated catalog route here
        // before accepting any previously captured evidence.
        let current = ledger
            .current(approval.recipient.record_id)
            .map_err(|_| Error::Denied(Denied::PolicyDenied))?;
        if current.credential.recipient() != approval.recipient {
            return Err(Error::Denied(Denied::WrongCaller));
        }
        route.authorize(&mut state, ledger, approval, now)?;
        let now = self.now();
        state.expire_document_authority(now);
        state.shared_document_grants(&policy)?;
        if !approval.live(now)
            || pending_directory.is_some_and(|(_, deadline)| Instant::now() >= deadline)
        {
            return Err(Error::Denied(Denied::Inactive));
        }
        if state.session_count() >= self.capacity {
            return Err(Error::Capacity);
        }
        let id = state.next_id(self.epoch)?;
        state.shared_documents.insert(
            id,
            SharedDocumentRecord {
                approval,
                policy,
                route,
                connection_valid_until: None,
            },
        );
        Ok(SharedDocumentLease {
            authority: self,
            id,
        })
    }
}

impl Authority {
    fn shared_document_grants<'a>(
        &'a self,
        policy: &'a SharedDocumentPolicy,
    ) -> Result<&'a [Grant], Error> {
        match policy {
            SharedDocumentPolicy::Direct => Ok(&self.grants),
            #[cfg(any(windows, test))]
            SharedDocumentPolicy::ProtectedOffer(grant) => Ok(std::slice::from_ref(grant)),
            SharedDocumentPolicy::Local(binding) => self
                .managed_document_grants(*binding)
                .ok_or(Error::Denied(Denied::Inactive)),
            #[cfg(any(windows, test))]
            SharedDocumentPolicy::Kerberos {
                grants,
                valid_until,
            } => {
                if Instant::now() >= *valid_until {
                    return Err(Error::Denied(Denied::Inactive));
                }
                Ok(grants)
            }
        }
    }

    pub(super) fn session_count(&self) -> usize {
        self.sessions
            .len()
            .saturating_add(self.shared_documents.len())
    }

    pub(super) fn expire_document_authority(&mut self, now: u64) {
        self.managed_documents
            .retain(|_, observation| now < observation.valid_until);
        let observations = &self.managed_documents;
        for record in self.sessions.values_mut() {
            record.current_grants(&self.grants, observations, now);
        }
        #[cfg(any(windows, test))]
        let at = Instant::now();
        self.shared_documents.retain(|_, record| {
            record.approval.live(now)
                && record
                    .connection_valid_until
                    .is_none_or(|until| now < until)
                && match &record.policy {
                    SharedDocumentPolicy::Direct => true,
                    #[cfg(any(windows, test))]
                    SharedDocumentPolicy::ProtectedOffer(_) => true,
                    SharedDocumentPolicy::Local(binding) => observations
                        .get(&binding.key)
                        .is_some_and(|observation| observation.sequence == binding.sequence),
                    #[cfg(any(windows, test))]
                    SharedDocumentPolicy::Kerberos { valid_until, .. } => at < *valid_until,
                }
        });
    }
}

impl SharedDocumentLease<'_> {
    #[cfg(windows)]
    pub(crate) fn hosted_edit(&self, base: vault_protocol::VersionId) -> Result<HostedEdit, Error> {
        let mut state = self.authority.authority()?;
        let now = self.authority.now();
        state.require_hosted_edit(self.id, now)?;
        Ok(HostedEdit {
            lease: self.id,
            base,
        })
    }

    pub(crate) fn renew_reader_presence(
        &self,
        ledger: &Ledger,
        until: Instant,
    ) -> Result<bool, Error> {
        let mut state = self.authority.authority()?;
        let now = self.authority.now();
        state.expire_document_authority(now);
        let Some(record) = state.shared_documents.get(&self.id) else {
            return Ok(false);
        };
        let approval = record.approval;
        let grants = state.shared_document_grants(&record.policy)?;
        if !approval.granted(grants, Operation::View)
            || (approval.mode == broker::Mode::Edit && !approval.granted(grants, Operation::Edit))
            || ledger
                .current(approval.recipient.record_id)
                .map_err(|_| Error::Denied(Denied::PolicyDenied))?
                .credential
                .recipient()
                != approval.recipient
        {
            return Ok(false);
        }
        let route = record.route;
        route.authorize(&mut state, ledger, approval, now)?;
        let now = self.authority.now();
        let remaining = until.saturating_duration_since(Instant::now()).as_millis() as u64;
        state.expire_document_authority(now);
        let Some(record) = state.shared_documents.get_mut(&self.id) else {
            return Ok(false);
        };
        if remaining == 0 {
            return Ok(false);
        }
        record.approval.presence_valid_until =
            now.saturating_add(remaining).min(approval.expires_at);
        record.connection_valid_until = Some(now.saturating_add(IDLE_TIMEOUT_MS));
        Ok(true)
    }

    pub(crate) fn transfer_deadline(&self) -> Result<Instant, Error> {
        let mut state = self.authority.authority()?;
        let now = self.authority.now();
        state.expire_document_authority(now);
        let record = state
            .shared_documents
            .get(&self.id)
            .ok_or(Error::Denied(Denied::Inactive))?;
        let idle = record
            .connection_valid_until
            .ok_or(Error::Denied(Denied::Inactive))?;
        let until = idle
            .min(record.approval.expires_at)
            .min(record.approval.presence_valid_until);
        let deadline = self.authority.start + Duration::from_millis(until);
        let deadline = match record.policy {
            SharedDocumentPolicy::Direct => deadline,
            #[cfg(any(windows, test))]
            SharedDocumentPolicy::ProtectedOffer(_) => deadline,
            SharedDocumentPolicy::Local(binding) => {
                let observation = state
                    .managed_documents
                    .get(&binding.key)
                    .ok_or(Error::Denied(Denied::Inactive))?;
                deadline.min(
                    self.authority.start
                        + Duration::from_millis(observation.valid_until.min(until)),
                )
            }
            #[cfg(any(windows, test))]
            SharedDocumentPolicy::Kerberos { valid_until, .. } => deadline.min(valid_until),
        };
        Ok(deadline)
    }

    /// Start or refresh the transport's idle deadline after a validated status
    /// exchange. An expired connection cannot renew its authority.
    pub(crate) fn confirm_connection(&self) -> Result<bool, Error> {
        self.confirm_connection_with_snapshot(None)
    }

    pub(crate) fn confirm_connection_with_snapshot(
        &self,
        version: Option<vault_protocol::VersionId>,
    ) -> Result<bool, Error> {
        if version.is_some_and(|version| version.0 == [0; 16]) {
            return Err(Error::Denied(Denied::InvalidTransition));
        }
        let mut state = self.authority.authority()?;
        let now = self.authority.now();
        state.expire_document_authority(now);
        let Some(record) = state.shared_documents.get_mut(&self.id) else {
            return Ok(false);
        };
        record.connection_valid_until = Some(now.saturating_add(IDLE_TIMEOUT_MS));
        #[cfg(any(windows, test))]
        if record.hosted()
            && let Some(version) = version
        {
            let approval = record.approval;
            if let Some(sink) = &state.lifecycle_audit {
                sink.record(
                    self.id,
                    approval.recipient.vault,
                    approval.recipient.principal,
                    crate::lifecycle_audit::Kind::SharedSnapshot {
                        resource: approval.resource,
                        version,
                        mode: approval.mode,
                    },
                );
            }
        }
        Ok(true)
    }

    /// Order a local action with expiry, policy and revocation checks. The
    /// action must stay local and must not enter the coordinator or use the
    /// network while this authority lock is held.
    pub fn with_access<T>(
        &self,
        resource: ResourceId,
        profile: ProfileId,
        operation: Operation,
        action: impl FnOnce() -> T,
    ) -> Result<T, Error> {
        let mut state = self.authority.authority()?;
        state.expire_document_authority(self.authority.now());
        let record = state
            .shared_documents
            .get(&self.id)
            .ok_or(Error::Denied(Denied::Inactive))?;
        let approval = record.approval;
        if profile != approval.profile
            || resource != approval.resource
            || !(operation == Operation::View
                || (operation == Operation::Edit && approval.mode == broker::Mode::Edit))
        {
            return Err(Error::Denied(Denied::OutOfScope));
        }
        let grants = state.shared_document_grants(&record.policy)?;
        if !approval.granted(grants, Operation::View) || !approval.granted(grants, operation) {
            return Err(Error::Denied(Denied::PolicyDenied));
        }
        let route = record.route;
        route.require_owner(&mut state, approval, self.authority.now())?;
        let result = action();
        drop(state);
        Ok(result)
    }
}

impl Drop for SharedDocumentLease<'_> {
    fn drop(&mut self) {
        if let Ok(mut state) = self.authority.authority() {
            state.shared_documents.remove(&self.id);
        }
    }
}

#[cfg(test)]
mod revocation_tests {
    use super::*;

    #[test]
    fn only_confirmed_host_revocation_changes_the_end_reason() {
        let window = SharedHostDeadline::new(Instant::now() + Duration::from_secs(60), None);
        assert_eq!(window.end_reason(), None);
        window.close();
        assert_eq!(
            window.end_reason(),
            Some(RevokeReason::SharedHostUnavailable)
        );
        window.confirm_revocation();
        window.close();
        assert_eq!(window.end_reason(), Some(RevokeReason::ShareAccessRevoked));
        assert!(window.current().is_none());
        assert!(!window.refresh(Instant::now() + Duration::from_secs(60)));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        coordinator::{
            ApprovalIntent, AuthenticationAttempt, AuthenticationEvidence, DocumentTarget,
        },
        sessions::PresenceProfile,
    };
    use std::time::Duration;
    use vault_core::policy::PrincipalId;
    use vault_protocol::{RequestId, VaultId};

    #[test]
    fn protected_offer_lease_grant_is_limited_to_the_accepted_scope() {
        let approval = SharedDocumentApproval {
            recipient: RecipientIdentity {
                vault: VaultId([1; 16]),
                kind: RecipientKind::Credential,
                principal: PrincipalId([2; 16]),
                record_id: [3; 16],
                key_id: [4; 16],
            },
            resource: ResourceId([5; 16]),
            profile: ProfileId([6; 16]),
            mode: broker::Mode::View,
            expires_at: 10,
            presence_valid_until: 10,
        };
        let grants = [approval.protected_offer_grant()];
        assert!(approval.granted(&grants, Operation::View));
        assert!(!approval.granted(&grants, Operation::Edit));
        assert!(!approval.granted(&grants, Operation::Export));
        let other_file = SharedDocumentApproval {
            resource: ResourceId([8; 16]),
            ..approval
        };
        assert!(!other_file.granted(&grants, Operation::View));

        let edit = SharedDocumentApproval {
            mode: broker::Mode::Edit,
            ..approval
        };
        assert!(edit.granted(&[edit.protected_offer_grant()], Operation::Edit));
    }

    #[cfg(all(windows, feature = "winfsp-pilot", mexasafe_native_workspace))]
    #[test]
    fn native_hosted_owner_requires_the_exact_unlocked_collection_and_file_grant() {
        let owner = ExecutionIdentity {
            principal: PrincipalId([1; 16]),
            logon: 2,
            windows_session: 3,
            process_instance: [4; 16],
            profile: ProfileId([5; 16]),
        };
        let vault = VaultId([6; 16]);
        let anchor = ResourceId([7; 16]);
        let file = ResourceId([8; 16]);
        let credential = [9; 16];
        let collection = vault_core::storage::envelope::CollectionIdentity {
            vault,
            collection: [10; 16],
            key_id: [11; 16],
        };
        let authority = Coordinator::new(
            [12; 8],
            8,
            vec![
                Grant {
                    principal: owner.principal,
                    vault,
                    resources: vec![anchor],
                    operations: vec![Operation::BrowseMetadata],
                },
                Grant {
                    principal: owner.principal,
                    vault,
                    resources: vec![file],
                    operations: vec![Operation::View, Operation::ManageSharing],
                },
            ],
        );
        let attempt = authority
            .begin_protected_folder_authentication(
                u64::MAX,
                ApprovalIntent {
                    execution: owner,
                    vault,
                    resources: vec![anchor],
                    operations: vec![Operation::BrowseMetadata],
                    credential,
                    presence_profile: PresenceProfile::ConnectionMonitored,
                    expires_at: u64::MAX,
                },
                [13; 32],
            )
            .unwrap();
        authority
            .activate_folder_with_apps(
                attempt.session,
                AuthenticationEvidence {
                    challenge: attempt.challenge,
                    credential,
                    execution: owner,
                    presence_profile: PresenceProfile::ConnectionMonitored,
                    presence_valid_until: u64::MAX,
                },
                Arc::new(std::collections::BTreeMap::new()),
            )
            .unwrap();
        let source = HostedDocumentSource {
            caller: owner,
            credential,
            target: DocumentTarget {
                session: attempt.session,
                vault,
                resource: file,
            },
            mount: Some(HostedMount {
                collection,
                anchor,
                grant_binding: [19; 32],
            }),
        };
        let approval = SharedDocumentApproval {
            recipient: RecipientIdentity {
                principal: PrincipalId([14; 16]),
                vault,
                record_id: [15; 16],
                key_id: [16; 16],
                kind: RecipientKind::Credential,
            },
            resource: file,
            profile: ProfileId([17; 16]),
            mode: broker::Mode::View,
            expires_at: u64::MAX,
            presence_valid_until: u64::MAX,
        };
        let admits = |source, approval| {
            SharedCatalogRoute::Owner(source)
                .require_owner(
                    &mut authority.authority().unwrap(),
                    approval,
                    authority.now(),
                )
                .is_ok()
        };
        assert!(!admits(source, approval));
        authority
            .mark_protected_mount_ready(
                owner,
                super::super::FolderMetadataTarget {
                    session: attempt.session,
                    vault,
                    resources: &[anchor],
                },
                collection,
            )
            .unwrap();
        assert!(admits(source, approval));
        assert!(!admits(
            source,
            SharedDocumentApproval {
                mode: broker::Mode::Edit,
                ..approval
            }
        ));
        assert!(!admits(
            HostedDocumentSource {
                mount: Some(HostedMount {
                    collection: vault_core::storage::envelope::CollectionIdentity {
                        collection: [18; 16],
                        ..collection
                    },
                    anchor,
                    grant_binding: [19; 32],
                }),
                ..source
            },
            approval
        ));
        authority
            .revoke(attempt.session, RevokeReason::KeyRemoved)
            .unwrap();
        assert!(!admits(source, approval));
    }

    #[cfg(windows)]
    #[test]
    fn hosted_counts_exclude_pending_connections_other_sign_ins_and_locked_owners() {
        use broker::{
            Mode,
            share_recipients::{ConnectionCounts, HostedConnections},
        };
        let owner = ExecutionIdentity {
            principal: PrincipalId([1; 16]),
            logon: 2,
            windows_session: 3,
            process_instance: [4; 16],
            profile: ProfileId([5; 16]),
        };
        let recipient = PrincipalId([6; 16]);
        let target = HostedConnections {
            vault: VaultId([7; 16]),
            resource: ResourceId([8; 16]),
        };
        let grant = |principal, operations| Grant {
            principal,
            vault: target.vault,
            resources: vec![target.resource],
            operations,
        };
        let authority = Coordinator::new(
            [9; 8],
            8,
            vec![
                grant(
                    owner.principal,
                    vec![Operation::View, Operation::Edit, Operation::ManageSharing],
                ),
                grant(recipient, vec![Operation::View, Operation::Edit]),
            ],
        );
        let credential = [10; 16];
        let attempt = authority
            .begin_authentication(
                u64::MAX,
                ApprovalIntent::for_editor(
                    broker::Open {
                        id: RequestId([11; 16]),
                        vault: target.vault,
                        resource: target.resource,
                        mode: Mode::Edit,
                    },
                    owner,
                    credential,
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
                    credential,
                    execution: owner,
                    presence_profile: PresenceProfile::ConnectionMonitored,
                    presence_valid_until: u64::MAX,
                },
            )
            .unwrap();
        {
            let mut state = authority.authority().unwrap();
            for (mode, connection_valid_until) in [
                (Mode::View, None),
                (Mode::Edit, Some(u64::MAX)),
                (Mode::View, Some(0)),
                (Mode::View, Some(u64::MAX)),
            ] {
                let id = state.next_id(authority.epoch).unwrap();
                state.shared_documents.insert(
                    id,
                    SharedDocumentRecord {
                        approval: SharedDocumentApproval {
                            recipient: RecipientIdentity {
                                principal: recipient,
                                vault: target.vault,
                                record_id: [12; 16],
                                key_id: [13; 16],
                                kind: RecipientKind::Credential,
                            },
                            resource: target.resource,
                            profile: ProfileId([14; 16]),
                            mode,
                            expires_at: u64::MAX,
                            presence_valid_until: u64::MAX,
                        },
                        policy: SharedDocumentPolicy::Direct,
                        route: SharedCatalogRoute::Owner(HostedDocumentSource {
                            caller: owner,
                            credential,
                            mount: None,
                            target: DocumentTarget {
                                session: attempt.session,
                                vault: target.vault,
                                resource: target.resource,
                            },
                        }),
                        connection_valid_until,
                    },
                );
            }
        }
        let empty = ConnectionCounts {
            viewing: 0,
            editing: 0,
        };
        assert_eq!(
            authority.live_hosted_connections(owner, target),
            Ok(ConnectionCounts {
                viewing: 1,
                editing: 1
            })
        );
        let other_sign_in = ExecutionIdentity { logon: 15, ..owner };
        assert_eq!(
            authority.live_hosted_connections(other_sign_in, target),
            Ok(empty)
        );
        let different_file = HostedConnections {
            resource: ResourceId([16; 16]),
            ..target
        };
        assert!(
            authority
                .live_hosted_connections(owner, different_file)
                .is_err()
        );
        authority
            .revoke(attempt.session, RevokeReason::KeyRemoved)
            .unwrap();
        assert_eq!(authority.live_hosted_connections(owner, target), Ok(empty));
    }

    #[test]
    fn expired_kerberos_document_cannot_refresh_while_direct_lease_survives() {
        let approval = SharedDocumentApproval {
            recipient: RecipientIdentity {
                principal: PrincipalId([1; 16]),
                vault: VaultId([2; 16]),
                record_id: [3; 16],
                key_id: [4; 16],
                kind: RecipientKind::Credential,
            },
            resource: ResourceId([5; 16]),
            profile: ProfileId([6; 16]),
            mode: broker::Mode::View,
            expires_at: u64::MAX,
            presence_valid_until: u64::MAX,
        };
        let grants = vec![Grant {
            principal: approval.recipient.principal,
            vault: approval.recipient.vault,
            resources: vec![approval.resource],
            operations: vec![Operation::View],
        }];
        let authority = Coordinator::new([7; 8], 2, grants.clone());
        let (managed, direct) = {
            let mut state = authority.authority().unwrap();
            let mut lease = |policy| {
                let id = state.next_id(authority.epoch).unwrap();
                state.shared_documents.insert(
                    id,
                    SharedDocumentRecord {
                        approval,
                        policy,
                        route: SharedCatalogRoute::Recipient,
                        connection_valid_until: None,
                    },
                );
                SharedDocumentLease {
                    authority: &authority,
                    id,
                }
            };
            (
                lease(SharedDocumentPolicy::Kerberos {
                    grants,
                    valid_until: Instant::now(),
                }),
                lease(SharedDocumentPolicy::Direct),
            )
        };
        assert!(!managed.confirm_connection().unwrap());
        assert!(direct.confirm_connection().unwrap());
        assert!(
            direct
                .with_access(approval.resource, approval.profile, Operation::View, || ())
                .is_ok()
        );
    }

    #[test]
    fn shared_delivery_and_deadline_apply_only_to_the_bound_reader() {
        let caller = ExecutionIdentity {
            principal: PrincipalId([1; 16]),
            logon: 2,
            windows_session: 3,
            process_instance: [4; 16],
            profile: ProfileId([5; 16]),
        };
        let vault = VaultId([6; 16]);
        let resource = ResourceId([7; 16]);
        let mode = broker::Mode::View;
        let authority = Coordinator::new(
            [8; 8],
            2,
            vec![Grant {
                principal: caller.principal,
                vault,
                resources: vec![resource],
                operations: vec![Operation::View],
            }],
        );
        let begin = |caller| {
            authority
                .begin_authentication(
                    u64::MAX,
                    ApprovalIntent::for_editor(
                        broker::Open {
                            id: RequestId([9; 16]),
                            vault,
                            resource,
                            mode,
                        },
                        caller,
                        [10; 16],
                        PresenceProfile::ConnectionMonitored,
                        u64::MAX,
                    ),
                )
                .unwrap()
        };
        let evidence = |attempt: AuthenticationAttempt, execution| AuthenticationEvidence {
            execution,
            challenge: attempt.challenge,
            credential: [10; 16],
            presence_profile: PresenceProfile::ConnectionMonitored,
            presence_valid_until: u64::MAX,
        };
        let target_for = |session| DocumentTarget {
            session,
            vault,
            resource,
        };
        let pending = begin(caller);
        let scope = document::Open {
            vault,
            resource,
            profile: caller.profile,
            mode,
        };
        let deadline = Arc::new(SharedHostDeadline::new(
            Instant::now() + Duration::from_secs(5),
            None,
        ));
        assert!(matches!(
            authority.bind_shared_host(
                pending.session,
                caller,
                document::Open {
                    mode: broker::Mode::Edit,
                    ..scope
                },
                Arc::clone(&deadline)
            ),
            Err(Error::Denied(Denied::OutOfScope))
        ));
        authority
            .bind_shared_host(pending.session, caller, scope, Arc::clone(&deadline))
            .unwrap();
        authority
            .activate_reader(pending.session, evidence(pending, caller))
            .unwrap();
        let target = target_for(pending.session);
        let other = ExecutionIdentity {
            process_instance: [11; 16],
            ..caller
        };
        let other_pending = begin(other);
        authority
            .activate(other_pending.session, evidence(other_pending, other))
            .unwrap();
        let unrelated = target_for(other_pending.session);
        authority.authorize_view(caller, target).unwrap();
        assert_eq!(
            authority.observed_open_state(target.session),
            Ok(broker::OpenState::DeliveringDocument)
        );
        assert!(
            authority
                .deliver_shared_reader(other, target, &deadline, || -> Result<(), ()> {
                    panic!("another reader cannot complete shared delivery")
                })
                .is_err()
        );
        assert_eq!(
            authority.deliver_shared_reader(caller, target, &deadline, || Err::<(), _>(())),
            Ok(Err(()))
        );
        assert_eq!(
            authority.observed_open_state(target.session),
            Ok(broker::OpenState::DeliveringDocument)
        );
        assert_eq!(
            authority.deliver_shared_reader(caller, target, &deadline, || Ok::<_, ()>(())),
            Ok(Ok(()))
        );
        assert_eq!(
            authority.observed_open_state(target.session),
            Ok(broker::OpenState::Active)
        );
        assert!(
            authority
                .deliver_shared_reader(caller, target, &deadline, || -> Result<(), ()> {
                    panic!("shared delivery cannot complete twice")
                })
                .is_err()
        );

        deadline.window.lock().unwrap().until = Some(Instant::now());
        assert!(authority.authorize_view(caller, target).is_err());
        assert_eq!(
            authority.pending_cleanup().unwrap(),
            [(target.session, RevokeReason::SharedHostUnavailable)]
        );
        assert!(!deadline.refresh(Instant::now() + Duration::from_secs(5)));
        authority.authorize_view(other, unrelated).unwrap();
        authority.finish_cleanup(target.session).unwrap();
        assert_eq!(
            authority.observed_open_state(target.session),
            Ok(broker::OpenState::SharedHostUnavailable)
        );
        assert_eq!(
            authority.observed_open_state(unrelated.session),
            Ok(broker::OpenState::Active)
        );
    }
}
