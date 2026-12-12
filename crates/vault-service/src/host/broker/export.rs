//! Queue one-shot exports and retain logon-bound status receipts.

use std::{
    collections::VecDeque,
    io,
    panic::{AssertUnwindSafe, catch_unwind},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use vault_protocol::{
    Operation, RequestId, ResourceId, VaultId, VersionId,
    broker::{
        Refusal,
        export::{Receipt, Request, Start, State},
    },
};
use zeroize::Zeroizing;

use crate::{
    auth::ledger::export_receipts::ReceiptOwner,
    coordinator::{ApprovalIntent, Coordinator, ExportScope},
    ipc::windows::LaunchIdentity,
    sessions::{ExecutionIdentity, RevokeReason},
};

use super::{
    APPROVAL_MS, ApprovalRequest, Configuration, Enrollment, InteractiveSession, QUEUE_CAPACITY,
    RECEIPT_CAPACITY, provider::Provider, revoke,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Owner {
    principal: vault_core::policy::PrincipalId,
    logon: u64,
    session: u32,
}

impl From<ExecutionIdentity> for Owner {
    fn from(identity: ExecutionIdentity) -> Self {
        Self {
            principal: identity.principal,
            logon: identity.logon,
            session: identity.windows_session,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Ticket {
    id: RequestId,
    owner: Owner,
}

struct Tracked {
    ticket: Ticket,
    vault: VaultId,
    state: State,
    canceled: Arc<AtomicBool>,
}

pub(super) struct Job {
    ticket: Ticket,
    canceled: Arc<AtomicBool>,
    deadline: u64,
    launch: LaunchIdentity,
    provider: Arc<Provider>,
    enrollment: Enrollment,
    vault: VaultId,
    resource: ResourceId,
    version: VersionId,
    destination: Zeroizing<String>,
}

#[derive(Default)]
pub(super) struct Tracker {
    receipts: VecDeque<Tracked>,
    active: Option<(Ticket, JoinHandle<State>)>,
}

impl Tracker {
    pub(super) fn handle(
        &mut self,
        settings: &Configuration,
        queue: &mut VecDeque<super::Job>,
        now: u64,
        id: RequestId,
        command: Request<'_>,
        launch: LaunchIdentity,
    ) -> Result<Receipt, Refusal> {
        let owner = Owner::from(launch.execution());
        match command {
            Request::Status(id) => self.status(Ticket { id, owner }, None),
            Request::VaultStatus { vault, ticket } => {
                self.vault_status(settings, vault, Ticket { id: ticket, owner })
            }
            Request::Start(Start {
                vault,
                resource,
                version,
                destination,
            }) => {
                let ticket = Ticket { id, owner };
                if self.status(ticket, None).is_ok() {
                    return Err(Refusal::Unavailable);
                }
                if queue.len() >= QUEUE_CAPACITY {
                    return Err(Refusal::Unavailable);
                }
                let provider = settings.export.clone().ok_or(Refusal::Unavailable)?;
                let &enrollment = settings
                    .enrollments
                    .get(&(owner.principal, vault))
                    .ok_or(Refusal::Denied)?;
                if self.receipts.len() >= RECEIPT_CAPACITY {
                    let index = self
                        .receipts
                        .iter()
                        .position(|entry| entry.state != State::Pending)
                        .ok_or(Refusal::Unavailable)?;
                    self.receipts.remove(index);
                }
                let canceled = Arc::new(AtomicBool::new(false));
                self.receipts.push_back(Tracked {
                    ticket,
                    vault,
                    state: State::Pending,
                    canceled: Arc::clone(&canceled),
                });
                queue.push_back(super::Job::Export(Job {
                    ticket,
                    canceled,
                    deadline: now.saturating_add(APPROVAL_MS),
                    launch,
                    provider,
                    enrollment,
                    vault,
                    resource,
                    version,
                    destination: Zeroizing::new(destination.to_owned()),
                }));
                Ok(Receipt {
                    ticket: id,
                    state: State::Pending,
                })
            }
        }
    }

    fn status(&self, ticket: Ticket, vault: Option<VaultId>) -> Result<Receipt, Refusal> {
        self.receipts
            .iter()
            .find(|entry| entry.ticket == ticket && vault.is_none_or(|id| entry.vault == id))
            .map(|entry| Receipt {
                ticket: ticket.id,
                state: entry.state,
            })
            .ok_or(Refusal::Denied)
    }

    fn vault_status(
        &self,
        settings: &Configuration,
        vault: VaultId,
        ticket: Ticket,
    ) -> Result<Receipt, Refusal> {
        if let Ok(receipt) = self.status(ticket, Some(vault)) {
            return Ok(receipt);
        }
        let provider = settings.export.as_ref().ok_or(Refusal::Unavailable)?;
        if !settings
            .enrollments
            .contains_key(&(ticket.owner.principal, vault))
        {
            return Err(Refusal::Denied);
        }
        let interactive =
            InteractiveSession::observe(ticket.owner.session).map_err(|_| Refusal::Denied)?;
        let outcome = provider.catalog.export_receipt(
            vault,
            ticket.id,
            ReceiptOwner {
                principal: ticket.owner.principal,
                logon: ticket.owner.logon,
                windows_session: ticket.owner.session,
                logon_started: interactive.logon_started(),
            },
        );
        interactive.require_current().map_err(|_| Refusal::Denied)?;
        outcome.map(|state| Receipt {
            ticket: ticket.id,
            state,
        })
    }

    pub(super) fn running(&self) -> bool {
        self.active.is_some()
    }

    pub(super) fn start(&mut self, job: Job, authority: Arc<Coordinator>) {
        let ticket = job.ticket;
        match thread::Builder::new()
            .name("mexasafe-export".into())
            .spawn(move || job.run(&authority))
        {
            Ok(task) => self.active = Some((ticket, task)),
            Err(_) => self.finish(ticket, State::Failed),
        }
    }

    pub(super) fn collect(&mut self) {
        if self
            .active
            .as_ref()
            .is_some_and(|(_, task)| task.is_finished())
            && let Some((ticket, task)) = self.active.take()
        {
            self.finish(ticket, task.join().unwrap_or(State::Unconfirmed));
        }
    }

    fn finish(&mut self, ticket: Ticket, state: State) {
        if let Some(entry) = self
            .receipts
            .iter_mut()
            .find(|entry| entry.ticket == ticket)
        {
            entry.state = state;
        }
    }

    pub(super) fn cancel(&mut self, queue: &mut VecDeque<super::Job>, scope: super::IntakeScope) {
        for entry in &self.receipts {
            if entry.state == State::Pending
                && scope.matches(
                    entry.ticket.owner.principal,
                    entry.ticket.owner.logon,
                    entry.ticket.owner.session,
                )
            {
                entry.canceled.store(true, Ordering::Release);
            }
        }
        queue.retain(|job| {
            if let super::Job::Export(job) = job
                && job.canceled.load(Ordering::Acquire)
            {
                self.finish(job.ticket, State::Declined);
                return false;
            }
            true
        });
    }

    pub(super) fn shutdown(self, deadline: Instant) -> io::Result<()> {
        if let Some((_, task)) = self.active {
            while !task.is_finished() {
                if Instant::now() >= deadline {
                    return Err(io::ErrorKind::TimedOut.into());
                }
                thread::sleep(Duration::from_millis(10));
            }
            task.join().map_err(|_| super::fault())?;
        }
        Ok(())
    }
}

impl Job {
    fn run(self, authority: &Coordinator) -> State {
        let identity = self.launch.execution();
        if self.canceled.load(Ordering::Acquire) || authority.now() >= self.deadline {
            return State::Declined;
        }
        let Ok(interactive) = InteractiveSession::observe(identity.windows_session) else {
            return State::Declined;
        };
        let Ok(destination) = self.launch.bind_export_destination(&self.destination) else {
            return State::Failed;
        };
        let intent = ApprovalIntent {
            execution: identity,
            vault: self.vault,
            resources: vec![self.resource],
            operations: vec![Operation::Export],
            credential: self.enrollment.credential,
            presence_profile: self.enrollment.presence,
            expires_at: self.deadline,
        };
        let scope = ExportScope {
            vault: self.vault,
            resource: self.resource,
            version: self.version,
            destination: destination.id(),
        };
        let Ok(attempt) =
            authority.begin_export_authentication(self.deadline, intent.clone(), scope)
        else {
            return State::Declined;
        };
        // A lifecycle change may precede enrollment of this pending session.
        // Check the queued job's flag again after coordinator registration.
        let outcome = catch_unwind(AssertUnwindSafe(|| {
            if self.canceled.load(Ordering::Acquire) {
                return State::Declined;
            }
            let Ok(cancellation) = authority.watch_approval(attempt, identity) else {
                return State::Declined;
            };
            self.provider.run_export(
                authority,
                &self.launch,
                ApprovalRequest {
                    attempt,
                    deadline: self.deadline,
                    intent,
                    cancellation,
                    workspace_name: None,
                    resume_checkpoint: false,
                    protected_initial_prompt: false,
                    interactive,
                },
                destination,
                self.version,
                self.ticket.id,
            )
        }))
        .unwrap_or(State::Unconfirmed);
        if revoke(authority, attempt.session, RevokeReason::VerificationFailed).is_err() {
            return State::Unconfirmed;
        }
        outcome
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn export_receipts_require_the_original_principal_logon_and_session() {
        let owner = Owner {
            principal: vault_core::policy::PrincipalId([1; 16]),
            logon: 2,
            session: 3,
        };
        let ticket = Ticket {
            id: RequestId([4; 16]),
            owner,
        };
        let mut tracker = Tracker::default();
        let vault = VaultId([10; 16]);
        let canceled = Arc::new(AtomicBool::new(false));
        tracker.receipts.push_back(Tracked {
            ticket,
            vault,
            state: State::Pending,
            canceled: Arc::clone(&canceled),
        });
        assert_eq!(
            tracker.status(ticket, Some(vault)).unwrap().state,
            State::Pending
        );
        assert_eq!(
            tracker.status(ticket, Some(VaultId([11; 16]))),
            Err(Refusal::Denied)
        );
        for other in [
            Owner {
                principal: vault_core::policy::PrincipalId([5; 16]),
                ..owner
            },
            Owner { logon: 7, ..owner },
            Owner {
                session: 8,
                ..owner
            },
        ] {
            assert_eq!(
                tracker.status(
                    Ticket {
                        owner: other,
                        ..ticket
                    },
                    None
                ),
                Err(Refusal::Denied)
            );
        }
        tracker.cancel(
            &mut VecDeque::new(),
            super::super::IntakeScope::WindowsSession(8),
        );
        assert!(!canceled.load(Ordering::Acquire));
        tracker.cancel(
            &mut VecDeque::new(),
            super::super::IntakeScope::WindowsSession(3),
        );
        assert!(canceled.load(Ordering::Acquire));
        tracker.finish(ticket, State::Unconfirmed);
        assert_eq!(
            tracker.status(ticket, Some(vault)).unwrap().state,
            State::Unconfirmed
        );
    }
}
