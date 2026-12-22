//! Route one shared snapshot request to a live local owner worker.

use std::{
    collections::{BTreeMap, BTreeSet},
    io,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver, RecvTimeoutError, SyncSender, TryRecvError},
    },
    time::{Duration, Instant},
};

use vault_core::{
    policy::{Grant, PrincipalId},
    storage::envelope::RecipientIdentity,
};
use vault_protocol::{Operation, ResourceId, SessionId, VaultId, broker::Mode};

use crate::{
    auth::ledger::{Ledger, catalog::Resource},
    coordinator::{Coordinator, DocumentTarget, HostedDocumentSource},
    documents::{
        DocumentError, SavedVersion,
        endpoint::{AdapterStage, SessionDocument},
        shared::HostedSnapshot,
    },
    sessions::ExecutionIdentity,
    sharing::{ExchangeError, StagedCommit},
};

use super::interactive::InteractiveSession;

#[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
mod protected;
#[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
use protected::{ProtectedHostSource, ProtectedMounts};

#[derive(Default)]
pub(super) struct Policy {
    pub(super) legacy: BTreeMap<(VaultId, ResourceId), (PrincipalId, bool)>,
    pub(super) protected:
        BTreeMap<(VaultId, ResourceId), crate::installed_policy::ProtectedSnapshotRule>,
}

#[derive(Default)]
pub(super) struct Sources {
    policy: Policy,
    live: Mutex<BTreeMap<SessionId, Source>>,
    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    protected: Mutex<ProtectedMounts>,
}

pub(super) enum HostSource {
    Legacy(Source),
    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    Protected(Box<ProtectedHostSource>),
}

#[derive(Clone)]
pub(super) struct Source {
    caller: ExecutionIdentity,
    target: DocumentTarget,
    credential: [u8; 16],
    send: SyncSender<Request>,
    alive: Arc<AtomicBool>,
}

enum Request {
    Read {
        route: Resource,
        deadline: Instant,
        presence_until: Arc<Mutex<Instant>>,
        limit: u32,
        cancelled: Arc<AtomicBool>,
        reply: SyncSender<Result<HostedSnapshot, ExchangeError>>,
    },
    Write {
        route: Resource,
        commit: StagedCommit,
        cancelled: Arc<AtomicBool>,
        reply: SyncSender<Result<SavedVersion, ExchangeError>>,
    },
}

pub(super) struct Registration {
    sources: Arc<Sources>,
    source: Source,
    receive: Receiver<Request>,
}

impl Sources {
    pub(super) fn permits(
        &self,
        caller: PrincipalId,
        vault: VaultId,
        resource: ResourceId,
    ) -> bool {
        self.policy
            .legacy
            .get(&(vault, resource))
            .is_some_and(|&(owner, _)| owner == caller)
    }

    pub(super) fn permits_edit(
        &self,
        caller: PrincipalId,
        vault: VaultId,
        resource: ResourceId,
    ) -> bool {
        self.policy.legacy.get(&(vault, resource)) == Some(&(caller, true))
    }

    pub(super) fn new(policy: Policy) -> Self {
        Self {
            policy,
            ..Self::default()
        }
    }

    pub(super) fn includes(
        &self,
        authority: &Coordinator,
        vault: VaultId,
        resource: ResourceId,
    ) -> bool {
        if self.policy.protected.contains_key(&(vault, resource)) {
            return self.get(authority, vault, resource, Mode::View).is_some();
        }
        self.policy.legacy.contains_key(&(vault, resource))
    }

    pub(super) fn protected_offer(
        &self,
        authority: &Coordinator,
        ledger: &Ledger,
        recipient: RecipientIdentity,
        resource: ResourceId,
        mode: Mode,
    ) -> Option<bool> {
        use crate::auth::ledger::ProtectedShareDecision;
        self.policy.protected.get(&(recipient.vault, resource))?;
        let Some(source) = self.get(authority, recipient.vault, resource, mode) else {
            return Some(false);
        };
        let binding = source.document();
        let accepted = binding.mount.is_some_and(|mount| {
            ledger
                .protected_hosted_grant(
                    recipient,
                    resource,
                    binding.caller.principal,
                    mount.grant_binding,
                    mode,
                )
                .is_ok_and(|state| {
                    matches!(
                        state,
                        Some(ProtectedShareDecision::Offered | ProtectedShareDecision::Accepted)
                    )
                })
        });
        Some(accepted)
    }

    pub(super) fn protected_discovery_grants(
        &self,
        authority: &Coordinator,
        ledger: &Ledger,
        recipient: RecipientIdentity,
        deadline: Instant,
    ) -> Vec<Grant> {
        self.policy
            .protected
            .keys()
            .filter(|(vault, _)| *vault == recipient.vault)
            .take_while(|_| Instant::now() < deadline)
            .filter_map(|&(vault, resource)| {
                let edit = self.protected_offer(authority, ledger, recipient, resource, Mode::Edit)
                    == Some(true);
                if !edit
                    && self.protected_offer(authority, ledger, recipient, resource, Mode::View)
                        != Some(true)
                {
                    return None;
                }
                let operations = if edit {
                    vec![Operation::View, Operation::Edit]
                } else {
                    vec![Operation::View]
                };
                Some(Grant {
                    principal: recipient.principal,
                    vault,
                    resources: vec![resource],
                    operations,
                })
            })
            .collect()
    }

    pub(super) fn editable_resources(
        &self,
        authority: &Coordinator,
        vault: VaultId,
    ) -> BTreeSet<ResourceId> {
        let Ok(live) = self.live.lock() else {
            return BTreeSet::new();
        };
        let candidates: Vec<_> = live
            .values()
            .filter(|source| {
                source.target.vault == vault
                    && self.permits_edit(source.caller.principal, vault, source.target.resource)
            })
            .cloned()
            .collect();
        drop(live);
        let legacy = candidates.into_iter().filter_map(|source| {
            (source.require_current(authority).is_ok()
                && authority
                    .authorize_edit(source.caller, source.target)
                    .is_ok())
            .then_some(source.target.resource)
        });
        let protected = self
            .policy
            .protected
            .keys()
            .filter_map(|&(current, resource)| {
                (current == vault && self.get(authority, current, resource, Mode::Edit).is_some())
                    .then_some(resource)
            });
        legacy.chain(protected).collect()
    }

    pub(super) fn register(
        self: &Arc<Self>,
        caller: ExecutionIdentity,
        target: DocumentTarget,
        credential: [u8; 16],
    ) -> Option<Registration> {
        if !self.permits(caller.principal, target.vault, target.resource) {
            return None;
        }
        let mut live = self.live.lock().ok()?;
        let std::collections::btree_map::Entry::Vacant(slot) = live.entry(target.session) else {
            return None;
        };
        let (send, receive) = mpsc::sync_channel(1);
        let source = Source {
            caller,
            target,
            credential,
            send,
            alive: Arc::new(AtomicBool::new(true)),
        };
        slot.insert(source.clone());
        Some(Registration {
            sources: Arc::clone(self),
            source,
            receive,
        })
    }

    pub(super) fn get(
        &self,
        authority: &Coordinator,
        vault: VaultId,
        resource: ResourceId,
        mode: Mode,
    ) -> Option<HostSource> {
        if let Some(_rule) = self.policy.protected.get(&(vault, resource)) {
            #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
            return self
                .protected
                .lock()
                .ok()?
                .source(authority, vault, resource, mode, _rule)
                .map(|source| HostSource::Protected(Box::new(source)));
            #[cfg(not(all(feature = "winfsp-pilot", mexasafe_native_workspace)))]
            return None;
        }
        let candidates: Vec<_> = self
            .live
            .lock()
            .ok()?
            .values()
            .filter(|source| source.target.vault == vault && source.target.resource == resource)
            .cloned()
            .collect();
        candidates
            .into_iter()
            .find(|source| {
                source.require_current(authority).is_ok()
                    && (mode == Mode::View
                        || (self.permits_edit(source.caller.principal, vault, resource)
                            && authority
                                .authorize_edit(source.caller, source.target)
                                .is_ok()))
            })
            .map(HostSource::Legacy)
    }

    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    pub(super) fn control_protected(
        &self,
        authority: &Coordinator,
        owner: ExecutionIdentity,
        request: vault_protocol::broker::protected_hosting::Request,
    ) -> Result<vault_protocol::broker::protected_hosting::Status, vault_protocol::broker::Refusal>
    {
        use vault_protocol::broker::{Refusal, protected_hosting::Action};
        let mut collections = BTreeSet::new();
        for (&(vault, resource), rule) in &self.policy.protected {
            if vault == request.vault
                && rule.owner == owner.principal
                && (request.action == Action::Stop
                    || authority
                        .permits_share_review(owner, vault, resource)
                        .map_err(|_| Refusal::Unavailable)?)
            {
                collections.insert(rule.collection);
            }
        }
        if collections.is_empty() {
            return Err(Refusal::Denied);
        }
        let status = self
            .protected
            .lock()
            .map_err(|_| Refusal::Unavailable)?
            .control(
                authority,
                owner,
                request.vault,
                request.action,
                &collections,
            )?;
        if request.action == Action::Stop {
            authority
                .stop_protected_hosting(owner, request.vault)
                .map_err(|_| Refusal::Unavailable)?;
        }
        Ok(status)
    }

    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    pub(super) fn register_mount(
        &self,
        session: SessionId,
        mount: &crate::documents::endpoint::workspace::windows::winfsp::native::protected_mount::ProtectedMount,
        interactive: &InteractiveSession,
    ) {
        if self.policy.protected.is_empty() {
            return;
        }
        if let Ok(source) = mount.hosted_source()
            && let Ok(mut mounts) = self.protected.lock()
            && self.policy.protected.iter().any(|(&(vault, _), rule)| {
                source.matches(vault, rule.collection) && source.caller().principal == rule.owner
            })
        {
            mounts.register(session, source, interactive.clone());
        }
    }

    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    pub(super) fn remove_mount(&self, session: SessionId) {
        if !self.policy.protected.is_empty()
            && let Ok(mut mounts) = self.protected.lock()
        {
            mounts.remove(session);
        }
    }
}

impl HostSource {
    pub(super) fn document(&self) -> HostedDocumentSource {
        match self {
            Self::Legacy(source) => source.document(),
            #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
            Self::Protected(source) => source.document(),
        }
    }

    pub(super) fn require_current(&self, authority: &Coordinator) -> io::Result<()> {
        match self {
            Self::Legacy(source) => source.require_current(authority),
            #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
            Self::Protected(source) => source.require_current(authority).map_err(|_| unavailable()),
        }
    }

    pub(super) fn capture(
        &self,
        authority: &Coordinator,
        ledger: &Ledger,
        deadline: Instant,
        limit: u32,
        still_receiving: &mut dyn FnMut(bool) -> Result<Instant, ExchangeError>,
    ) -> Result<HostedSnapshot, ExchangeError> {
        match self {
            Self::Legacy(source) => {
                source.capture(authority, ledger, deadline, limit, still_receiving)
            }
            #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
            Self::Protected(source) => source.capture(authority, deadline, limit, still_receiving),
        }
    }

    pub(super) fn commit(
        &self,
        authority: &Coordinator,
        ledger: &Ledger,
        commit: StagedCommit,
        still_waiting: &mut dyn FnMut(bool) -> io::Result<()>,
    ) -> Result<SavedVersion, ExchangeError> {
        match self {
            Self::Legacy(source) => source.commit(authority, ledger, commit, still_waiting),
            #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
            Self::Protected(source) => source.commit(authority, commit, still_waiting),
        }
    }
}

impl Source {
    pub(super) fn document(&self) -> HostedDocumentSource {
        HostedDocumentSource {
            caller: self.caller,
            target: self.target,
            credential: self.credential,
            mount: None,
        }
    }

    pub(super) fn require_current(&self, authority: &Coordinator) -> io::Result<()> {
        if !self.alive.load(Ordering::Acquire) {
            return Err(unavailable());
        }
        authority
            .authorize_view(self.caller, self.target)
            .map_err(|_| unavailable())
    }

    pub(super) fn capture(
        &self,
        authority: &Coordinator,
        ledger: &Ledger,
        deadline: Instant,
        limit: u32,
        still_receiving: &mut dyn FnMut(bool) -> Result<Instant, ExchangeError>,
    ) -> Result<HostedSnapshot, ExchangeError> {
        let presence_until = Arc::new(Mutex::new(still_receiving(false)?));
        self.require_current(authority).map_err(ExchangeError::Io)?;
        let route = self.owner_route(ledger).map_err(ExchangeError::Io)?;
        let (reply, response) = mpsc::sync_channel(1);
        let cancelled = Arc::new(AtomicBool::new(false));
        self.send
            .try_send(Request::Read {
                route,
                deadline,
                presence_until: Arc::clone(&presence_until),
                limit,
                cancelled: Arc::clone(&cancelled),
                reply,
            })
            .map_err(|_| ExchangeError::Io(unavailable()))?;
        let capture = (|| {
            loop {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Err(ExchangeError::Io(io::ErrorKind::TimedOut.into()));
                }
                match response.recv_timeout(remaining.min(Duration::from_millis(50))) {
                    Ok(result) => {
                        still_receiving(false)?;
                        return result;
                    }
                    Err(RecvTimeoutError::Timeout) => {
                        let next = still_receiving(true)?;
                        *presence_until.lock().map_err(|_| ExchangeError::Closed)? = next;
                    }
                    Err(RecvTimeoutError::Disconnected) => return Err(ExchangeError::Closed),
                }
            }
        })();
        cancelled.store(true, Ordering::Release);
        capture
    }

    pub(super) fn commit(
        &self,
        authority: &Coordinator,
        ledger: &Ledger,
        commit: StagedCommit,
        still_waiting: &mut dyn FnMut(bool) -> io::Result<()>,
    ) -> Result<SavedVersion, ExchangeError> {
        commit
            .permit
            .authorize(authority, self.caller, self.target)
            .map_err(ExchangeError::Authority)?;
        let route = self.owner_route(ledger).map_err(ExchangeError::Io)?;
        still_waiting(false).map_err(ExchangeError::Io)?;
        let deadline = commit.deadline;
        let (reply, response) = mpsc::sync_channel(1);
        let cancelled = Arc::new(AtomicBool::new(false));
        self.send
            .try_send(Request::Write {
                route,
                commit,
                cancelled: Arc::clone(&cancelled),
                reply,
            })
            .map_err(|_| ExchangeError::Document(DocumentError::SaveBusy))?;
        let result = loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break Err(ExchangeError::SaveUnconfirmed);
            }
            match response.recv_timeout(remaining.min(Duration::from_millis(50))) {
                Ok(result) => break result,
                Err(RecvTimeoutError::Timeout) if still_waiting(true).is_ok() => {}
                Err(_) => break Err(ExchangeError::SaveUnconfirmed),
            }
        };
        cancelled.store(true, Ordering::Release);
        result
    }

    fn owner_route(&self, ledger: &Ledger) -> io::Result<Resource> {
        let enrollment = ledger.current(self.credential).map_err(|_| unavailable())?;
        let owner = enrollment.credential.recipient();
        if owner.principal != self.caller.principal || owner.vault != self.target.vault {
            return Err(unavailable());
        }
        ledger
            .owned_document_resource(self.target.resource, self.credential)
            .map_err(|_| unavailable())
    }
}

impl Registration {
    pub(super) fn poll(
        &self,
        authority: &Coordinator,
        document: &mut SessionDocument,
        interactive: InteractiveSession,
    ) {
        match self.receive.try_recv() {
            Ok(Request::Read {
                route,
                deadline,
                presence_until,
                limit,
                cancelled,
                reply,
            }) => {
                let capture = document
                    .capture_shared_read(
                        authority,
                        self.source.caller,
                        &route,
                        deadline,
                        limit,
                        || {
                            if cancelled.load(Ordering::Acquire) {
                                return Err(io::ErrorKind::ConnectionAborted.into());
                            }
                            let until = *presence_until.lock().map_err(|_| unavailable())?;
                            if Instant::now() >= until {
                                return Err(io::ErrorKind::TimedOut.into());
                            }
                            interactive.require_current().map_err(|_| unavailable())
                        },
                    )
                    .map_err(ExchangeError::Document);
                let _ = reply.send(capture);
            }
            Ok(Request::Write {
                route,
                commit,
                cancelled,
                reply,
            }) => {
                let StagedCommit {
                    permit,
                    stage,
                    length,
                    deadline,
                } = commit;
                let check = || {
                    if cancelled.load(Ordering::Acquire) {
                        return Err(io::ErrorKind::ConnectionAborted.into());
                    }
                    if Instant::now() >= deadline {
                        return Err(io::ErrorKind::TimedOut.into());
                    }
                    interactive.require_current().map_err(|_| unavailable())
                };
                let result = (|| {
                    check().map_err(ExchangeError::Io)?;
                    permit
                        .authorize(authority, self.source.caller, self.source.target)
                        .map_err(ExchangeError::Authority)?;
                    let stage = stage.finish().map_err(ExchangeError::Io)?;
                    document
                        .publish_shared_edit(
                            authority,
                            self.source.caller,
                            &route,
                            permit,
                            length,
                            stage,
                            &check,
                        )
                        .map_err(ExchangeError::Document)
                })();
                let _ = reply.send(result);
            }
            Err(TryRecvError::Empty | TryRecvError::Disconnected) => {}
        }
    }
}

impl Drop for Registration {
    fn drop(&mut self) {
        self.source.alive.store(false, Ordering::Release);
        if let Ok(mut live) = self.sources.live.lock() {
            live.remove(&self.source.target.session);
        }
    }
}

fn unavailable() -> io::Error {
    io::ErrorKind::PermissionDenied.into()
}
