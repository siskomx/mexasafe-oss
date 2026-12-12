//! Browse host-authorized file IDs through the installed recipient broker.

use std::{
    collections::{BTreeMap, BTreeSet},
    io,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use vault_core::storage::envelope::RecipientIdentity;
use vault_protocol::{
    RequestId, ResourceId, SessionId, VaultId,
    broker::{
        Refusal, resources,
        shared_browse::{Entry, PAGE_LIMIT, Page, Reply, Request},
    },
    prompt,
};

use crate::{
    auth::{ledger::windows_key, prompt_cancel::CancellationRelay},
    coordinator::Coordinator,
    ipc::windows::service_user_sid,
    sharing::SharedHostRoute,
    windows_security::pin_service_directory,
};

use super::{
    APPROVAL_MS, Configuration, Enrollment, ExecutionIdentity, InteractiveSession, LaunchIdentity,
    QUEUE_CAPACITY, RECEIPT_CAPACITY, SuspendedProcess, provider::Provider,
};

#[derive(Default)]
pub(super) struct Tracker(BTreeMap<RequestId, Browse>);

struct Browse {
    owner: ExecutionIdentity,
    vault: VaultId,
    deadline: Instant,
    canceled: Arc<AtomicBool>,
    task: Option<JoinHandle<Option<Listing>>>,
    listing: Option<Listing>,
}

struct Listing {
    files: BTreeMap<ResourceId, bool>,
    recipient: RecipientIdentity,
    session: SessionId,
    interactive: InteractiveSession,
}

impl Tracker {
    pub(super) fn handle(
        &mut self,
        settings: &Configuration,
        authority: Arc<Coordinator>,
        id: RequestId,
        request: Request,
        launch: LaunchIdentity,
    ) -> Result<Reply, Refusal> {
        let owner = launch.execution();
        let vault = request.page.vault;
        if request.disconnect {
            return self.disconnect(owner, vault, request.ticket.ok_or(Refusal::Denied)?);
        }
        let configuration = settings.shared_views.as_ref().ok_or(Refusal::Denied)?;
        let enrollment = settings
            .enrollments
            .get(&(owner.principal, vault))
            .copied()
            .ok_or(Refusal::Denied)?;
        let route = settings.shared_hosts.get(&vault).ok_or(Refusal::Denied)?;
        if let Some(ticket) = request.ticket {
            let browse = self
                .0
                .get(&ticket)
                .filter(|browse| {
                    browse.owner.same_sign_in(owner)
                        && browse.vault == vault
                        && !browse.canceled.load(Ordering::Acquire)
                        && Instant::now() < browse.deadline
                })
                .ok_or(Refusal::Denied)?;
            if browse.task.is_some() {
                return Ok(Reply::Pending);
            }
            let listing = browse.listing.as_ref().ok_or(Refusal::Denied)?;
            listing
                .interactive
                .require_current()
                .map_err(|_| Refusal::Denied)?;
            (configuration.provider.observe_presence)(
                &authority,
                listing.session,
                listing.recipient,
                enrollment.presence,
            )
            .map_err(|_| Refusal::Denied)?;
            let after = request.page.after.unwrap_or(ResourceId([0; 16]));
            let mut entries: Vec<_> = listing
                .files
                .keys()
                .copied()
                .filter(|&resource| resource > after)
                .filter_map(|resource| {
                    authority
                        .application_discovery_grant(owner.principal, vault, resource, false)
                        .ok()
                        .flatten()?;
                    let label = configuration.documents.get(&(vault, resource))?.as_str();
                    prompt::validate_label(label).ok()?;
                    Some(Entry {
                        resource,
                        label: label.to_owned(),
                    })
                })
                .take(PAGE_LIMIT + 1)
                .collect();
            let more = entries.len() > PAGE_LIMIT;
            entries.truncate(PAGE_LIMIT);
            return Ok(Reply::Page(Page { entries, more }));
        }
        if self.0.contains_key(&id)
            || self.0.len() >= RECEIPT_CAPACITY
            || self
                .0
                .values()
                .filter(|browse| browse.task.is_some())
                .count()
                >= QUEUE_CAPACITY
            || self
                .0
                .values()
                .any(|browse| browse.owner.same_sign_in(owner) && browse.task.is_some())
        {
            return Err(Refusal::Unavailable);
        }
        let deadline = Instant::now() + Duration::from_millis(APPROVAL_MS);
        let allowed = configuration
            .documents
            .keys()
            .filter_map(|&(configured, resource)| (configured == vault).then_some(resource))
            .collect();
        let provider = Arc::clone(&configuration.provider);
        let route = Arc::clone(route);
        let canceled = Arc::new(AtomicBool::new(false));
        let signal = Arc::clone(&canceled);
        let task = thread::Builder::new()
            .name("mexasafe-shared-browse".into())
            .spawn(move || {
                browse(
                    &provider,
                    &authority,
                    &route,
                    launch,
                    enrollment,
                    allowed,
                    (deadline, signal),
                )
            })
            .map_err(|_| Refusal::Unavailable)?;
        self.0.insert(
            id,
            Browse {
                owner,
                vault,
                deadline,
                canceled,
                task: Some(task),
                listing: None,
            },
        );
        Ok(Reply::Pending)
    }

    pub(super) fn collect(&mut self) {
        self.0.retain(|_, browse| {
            if browse.task.as_ref().is_some_and(JoinHandle::is_finished) {
                browse.listing = browse
                    .task
                    .take()
                    .and_then(|task| task.join().ok().flatten());
            }
            browse.task.is_some()
                || (!browse.canceled.load(Ordering::Acquire) && Instant::now() < browse.deadline)
        });
    }

    fn disconnect(
        &self,
        owner: ExecutionIdentity,
        vault: VaultId,
        ticket: RequestId,
    ) -> Result<Reply, Refusal> {
        let browse = self
            .0
            .get(&ticket)
            .filter(|browse| browse.owner.same_sign_in(owner) && browse.vault == vault)
            .ok_or(Refusal::Denied)?;
        browse.canceled.store(true, Ordering::Release);
        Ok(Reply::Disconnected)
    }

    pub(super) fn permits_edit(
        &self,
        settings: &Configuration,
        authority: &Coordinator,
        owner: ExecutionIdentity,
        vault: VaultId,
        resource: ResourceId,
    ) -> bool {
        let Some(latest) = self
            .0
            .values()
            .filter(|browse| browse.owner.same_sign_in(owner) && browse.vault == vault)
            .max_by_key(|browse| browse.deadline)
        else {
            return false;
        };
        let Some(listing) = latest.listing.as_ref().filter(|listing| {
            !latest.canceled.load(Ordering::Acquire)
                && Instant::now() < latest.deadline
                && listing.files.get(&resource) == Some(&true)
        }) else {
            return false;
        };
        let Some(enrollment) = settings.enrollments.get(&(owner.principal, vault)) else {
            return false;
        };
        let Some(configured) = &settings.shared_views else {
            return false;
        };
        listing.interactive.require_current().is_ok()
            && (configured.provider.observe_presence)(
                authority,
                listing.session,
                listing.recipient,
                enrollment.presence,
            )
            .is_ok()
    }

    pub(super) fn cancel(&self, scope: super::IntakeScope) {
        for browse in self
            .0
            .values()
            .filter(|browse| scope.matches_execution(browse.owner))
        {
            browse.canceled.store(true, Ordering::Release);
        }
    }

    pub(super) fn shutdown(mut self, deadline: Instant) -> io::Result<()> {
        self.cancel(super::IntakeScope::All);
        loop {
            self.collect();
            if self.0.is_empty() {
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err(io::ErrorKind::TimedOut.into());
            }
            thread::sleep(Duration::from_millis(10));
        }
    }
}

impl Drop for Tracker {
    fn drop(&mut self) {
        self.cancel(super::IntakeScope::All);
    }
}

fn browse(
    provider: &Provider,
    authority: &Coordinator,
    route: &SharedHostRoute,
    launch: LaunchIdentity,
    enrollment: Enrollment,
    allowed: BTreeSet<ResourceId>,
    (deadline, canceled): (Instant, Arc<AtomicBool>),
) -> Option<Listing> {
    let identity = launch.execution();
    let interactive = InteractiveSession::observe_operator(&launch).ok()?;
    let current = || {
        !canceled.load(Ordering::Acquire)
            && Instant::now() < deadline
            && interactive.require_current().is_ok()
    };
    let vault = route.vault();
    let directory = &provider.catalog.vaults.get(&vault)?.ledger_directory;
    let _pin = pin_service_directory(directory, &service_user_sid().ok()?).ok()?;
    let ledger = windows_key::open(directory, vault).ok()?;
    let enrolled = ledger.current(enrollment.credential).ok()?;
    let recipient = enrolled.credential.recipient();
    if !current() {
        return None;
    }
    let host = route.begin_broker_recipient(&launch, &enrolled).ok()?;
    let challenge = host.challenge().challenge;
    let assertion = enrolled.request(challenge).ok()?;
    let id = random_id()?;
    let session = SessionId(random_id()?.0);
    let user = provider.catalog.users.get(&identity.principal)?;
    let verify_for_ms = u32::try_from(
        deadline
            .saturating_duration_since(Instant::now())
            .as_millis(),
    )
    .ok()?;
    let offer = prompt::shared_browse::Offer {
        binding: prompt::Binding {
            id,
            session,
            challenge,
        },
        vault,
        verify_for_ms,
        user_label: user,
        host_label: route.display_host(),
        rp_id: assertion.rp_id(),
        credential: assertion.credential_id(),
        prf_input: assertion.prf_input(),
    };
    let native_exchange = |host| {
        let child = SuspendedProcess::start_approval(
            launch.for_profile(provider.prompt_profile).ok()?,
            &provider.executable,
            &provider.workspace_parent,
        )
        .ok()?;
        let relay = CancellationRelay::for_browse(session, Arc::clone(&canceled)).ok()?;
        let (process, endpoint) = relay.launch_prompt(child).ok()?;
        let connection = endpoint
            .exchange_shared_browse(&offer, &enrolled, host, deadline, current)
            .ok()??;
        drop(process);
        Some(connection)
    };
    #[cfg(test)]
    let mut connection = if crate::host::installed::milestone_3_authenticator().is_some() {
        crate::host::installed::exchange_fixture_host_assertion(
            authority,
            &enrolled,
            offer.binding,
            host,
            deadline,
            current,
        )?
    } else {
        native_exchange(host)?
    };
    #[cfg(not(test))]
    let mut connection = native_exchange(host)?;
    let mut files = BTreeMap::new();
    let mut after = None;
    loop {
        if !current() || ledger.require_current(&enrolled).is_err() {
            return None;
        }
        (provider.observe_presence)(authority, session, recipient, enrollment.presence).ok()?;
        let (next, page) = connection
            .request_shared_resources_before(
                random_id()?,
                resources::Request { vault, after },
                deadline,
            )
            .ok()?;
        files.extend(
            page.entries
                .iter()
                .filter(|entry| {
                    allowed.contains(&entry.resource)
                        && authority
                            .application_discovery_grant(
                                identity.principal,
                                vault,
                                entry.resource,
                                false,
                            )
                            .is_ok_and(|grant| grant.is_some())
                })
                .map(|entry| (entry.resource, entry.edit_granted)),
        );
        if !page.more {
            break;
        }
        after = Some(page.entries.last()?.resource);
        connection = next;
    }
    current().then_some(Listing {
        files,
        recipient,
        session,
        interactive,
    })
}

fn random_id() -> Option<RequestId> {
    let mut id = [0; 16];
    getrandom::fill(&mut id).ok()?;
    (id != [0; 16]).then_some(RequestId(id))
}

#[cfg(test)]
mod tests {
    use super::*;
    use vault_core::policy::PrincipalId;
    use vault_protocol::ProfileId;

    #[test]
    fn disconnect_cancels_only_the_matching_sign_in_vault_and_ticket() {
        let owner = ExecutionIdentity {
            principal: PrincipalId([1; 16]),
            logon: 2,
            windows_session: 3,
            process_instance: [4; 16],
            profile: ProfileId([5; 16]),
        };
        let vault = VaultId([6; 16]);
        let exact = RequestId([7; 16]);
        let other = RequestId([8; 16]);
        let browse = || Browse {
            owner,
            vault,
            deadline: Instant::now() + Duration::from_secs(30),
            canceled: Arc::new(AtomicBool::new(false)),
            task: None,
            listing: None,
        };
        let mut tracker = Tracker(BTreeMap::from([(exact, browse()), (other, browse())]));
        assert_eq!(
            tracker.disconnect(ExecutionIdentity { logon: 9, ..owner }, vault, exact),
            Err(Refusal::Denied)
        );
        assert_eq!(
            tracker.disconnect(owner, VaultId([10; 16]), exact),
            Err(Refusal::Denied)
        );
        assert!(!tracker.0[&exact].canceled.load(Ordering::Acquire));
        assert_eq!(
            tracker.disconnect(owner, vault, exact),
            Ok(Reply::Disconnected)
        );
        assert!(tracker.0[&exact].canceled.load(Ordering::Acquire));
        tracker.collect();
        assert!(!tracker.0.contains_key(&exact));
        assert!(!tracker.0[&other].canceled.load(Ordering::Acquire));
    }
}
