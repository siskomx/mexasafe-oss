//! Manage one interactive hardware association off the service control loop.

use std::{
    collections::{BTreeMap, VecDeque},
    io,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use vault_core::policy::PrincipalId;
use vault_protocol::{
    RequestId, VaultId,
    broker::{Association, AssociationState, Refusal},
};

use crate::{
    auth::presence::Monitor,
    host::{
        devices::{AssociationSender, Publication},
        interactive::InteractiveSession,
    },
    ipc::windows::LaunchIdentity,
    sessions::PresenceProfile,
};

use super::{
    Enrollment,
    catalog::{AssociationError, AssociationRequest, Catalog},
};

const CAPTURE_WINDOW: Duration = Duration::from_secs(30);
const RESULT_WINDOW: Duration = Duration::from_secs(60);
const RESULT_CAPACITY: usize = 8;

type Owner = (PrincipalId, u64, u32);

struct Pending {
    ticket: RequestId,
    owner: Owner,
    cancelled: Arc<AtomicBool>,
    task: JoinHandle<bool>,
}

struct Completed {
    ticket: RequestId,
    owner: Owner,
    expires: Instant,
    state: AssociationState,
}

pub(in crate::host) struct Manager {
    catalog: Arc<Catalog>,
    sender: AssociationSender,
    monitor: Arc<Mutex<Monitor>>,
    pending: Option<Pending>,
    completed: VecDeque<Completed>,
}

impl Manager {
    pub(in crate::host) fn new(
        catalog: Arc<Catalog>,
        sender: AssociationSender,
        monitor: Arc<Mutex<Monitor>>,
    ) -> Self {
        Self {
            catalog,
            sender,
            monitor,
            pending: None,
            completed: VecDeque::with_capacity(RESULT_CAPACITY),
        }
    }

    pub(super) fn is_monitoring(
        &self,
        vault: VaultId,
        credential: [u8; 16],
        principal: PrincipalId,
        now: u64,
    ) -> Result<bool, Refusal> {
        let monitor = self.monitor.lock().map_err(|_| Refusal::Unavailable)?;
        Ok(monitor.monitors(vault, credential, principal, now))
    }

    pub(super) fn handle(
        &mut self,
        id: RequestId,
        command: Association<'_>,
        caller: LaunchIdentity,
        enrollments: &BTreeMap<(PrincipalId, VaultId), Enrollment>,
        now: u64,
    ) -> Result<AssociationState, Refusal> {
        self.collect();
        let identity = caller.execution();
        let owner = (identity.principal, identity.logon, identity.windows_session);
        match command {
            Association::Status { ticket } => self.status(ticket, owner),
            Association::Presence { vault } => {
                let enrollment = enrollments
                    .get(&(identity.principal, vault))
                    .filter(|entry| entry.presence == PresenceProfile::ConnectionMonitored)
                    .ok_or(Refusal::Denied)?;
                self.is_monitoring(vault, enrollment.credential, identity.principal, now)
                    .map(AssociationState::Monitoring)
            }
            Association::Start { vault, instance }
            | Association::StartAssisted { vault, instance }
            | Association::StartReplacement {
                vault, instance, ..
            } => {
                let expected = match command {
                    Association::StartReplacement { credential, .. } => Some(credential),
                    _ => None,
                };
                let enrollment = enrollments
                    .get(&(identity.principal, vault))
                    .filter(|enrollment| {
                        enrollment.presence == PresenceProfile::ConnectionMonitored
                            && expected.is_none_or(|record| enrollment.credential == record)
                    })
                    .ok_or(Refusal::Denied)?;
                if let Ok(state) = self.status(id, owner) {
                    return if expected.is_some() {
                        Err(Refusal::Denied)
                    } else {
                        Ok(state)
                    };
                }
                if self.pending.is_some() {
                    return Err(Refusal::Unavailable);
                }
                let assisted = (!matches!(command, Association::Start { .. })).then_some(id);
                let deadline = Instant::now()
                    + if assisted.is_some() {
                        Duration::from_secs(90)
                    } else {
                        CAPTURE_WINDOW
                    };
                let credential = enrollment.credential;
                let instance = instance.to_owned();
                let catalog = Arc::clone(&self.catalog);
                let sender = self.sender.clone();
                let cancelled = Arc::new(AtomicBool::new(false));
                let signal = Arc::clone(&cancelled);
                let task = thread::Builder::new()
                    .name("mexasafe-associate-key".into())
                    .spawn(move || {
                        capture(
                            &catalog,
                            &sender,
                            &caller,
                            AssociationRequest {
                                vault,
                                principal: identity.principal,
                                credential,
                                instance_id: &instance,
                                deadline,
                            },
                            signal,
                            assisted,
                        )
                    })
                    .map_err(|_| Refusal::Unavailable)?;
                self.pending = Some(Pending {
                    ticket: id,
                    owner,
                    cancelled,
                    task,
                });
                Ok(AssociationState::Pending(id))
            }
        }
    }

    fn status(&self, ticket: RequestId, owner: Owner) -> Result<AssociationState, Refusal> {
        if self
            .pending
            .as_ref()
            .is_some_and(|job| job.ticket == ticket && job.owner == owner)
        {
            return Ok(AssociationState::Pending(ticket));
        }
        self.completed
            .iter()
            .rev()
            .find(|entry| entry.ticket == ticket && entry.owner == owner)
            .map(|entry| entry.state)
            .ok_or(Refusal::Denied)
    }

    pub(super) fn collect(&mut self) {
        let now = Instant::now();
        self.completed.retain(|entry| now < entry.expires);
        let Some(job) = self.pending.take_if(|job| job.task.is_finished()) else {
            return;
        };
        let published = job.task.join().unwrap_or(false) && !job.cancelled.load(Ordering::Acquire);
        if self.completed.len() == RESULT_CAPACITY {
            self.completed.pop_front();
        }
        self.completed.push_back(Completed {
            ticket: job.ticket,
            owner: job.owner,
            expires: now + RESULT_WINDOW,
            state: if published {
                AssociationState::Published
            } else {
                AssociationState::Failed
            },
        });
    }

    pub(in crate::host) fn cancel(&self, scope: super::IntakeScope) {
        if let Some(job) = &self.pending
            && scope.matches(job.owner.0, job.owner.1, job.owner.2)
        {
            job.cancelled.store(true, Ordering::Release);
        }
    }

    pub(super) fn shutdown(mut self, deadline: Instant) -> io::Result<()> {
        self.cancel(super::IntakeScope::All);
        if let Some(job) = self.pending.take() {
            while !job.task.is_finished() {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Err(io::ErrorKind::TimedOut.into());
                }
                thread::sleep(remaining.min(Duration::from_millis(10)));
            }
            let _ = job.task.join();
        }
        Ok(())
    }
}

fn capture(
    catalog: &Catalog,
    sender: &AssociationSender,
    caller: &LaunchIdentity,
    request: AssociationRequest<'_>,
    cancelled: Arc<AtomicBool>,
    assisted: Option<RequestId>,
) -> bool {
    let Ok(Ok(interactive)) =
        caller.with_operator(|| InteractiveSession::observe(caller.execution().windows_session))
    else {
        crate::host::audit_events::publish_association_failure(
            request.vault,
            "interactive-session",
        );
        return false;
    };
    let deadline = request.deadline;
    let vault = request.vault;
    let proof = match catalog.capture_association(
        request,
        &|| cancelled.load(Ordering::Acquire),
        assisted.map(|id| (id, caller)),
    ) {
        Ok(proof) => proof,
        Err(error) => {
            use crate::auth::presence::windows::Error as ConnectionError;
            let reason = match error {
                AssociationError::Connection(ConnectionError::Helper(reason)) => {
                    format!("helper-{reason}")
                }
                AssociationError::Connection(ConnectionError::Io(error)) => {
                    format!("device-win32-{}", error.raw_os_error().unwrap_or(0))
                }
                AssociationError::Connection(ConnectionError::DeviceLookup(status)) => {
                    format!("device-lookup-{status}")
                }
                AssociationError::Connection(ConnectionError::Registration(status)) => {
                    format!("device-notification-{status}")
                }
                AssociationError::Connection(ConnectionError::InvalidDevice) => {
                    "device-interface-missing".into()
                }
                AssociationError::Connection(ConnectionError::AmbiguousInterface) => {
                    "device-interface-ambiguous".into()
                }
                AssociationError::Connection(ConnectionError::Framing(error)) => {
                    format!("device-framing-{error:?}")
                }
                AssociationError::Connection(ConnectionError::ShortReport) => {
                    "device-short-report".into()
                }
                AssociationError::Connection(ConnectionError::Assertion(error)) => {
                    error.audit_reason()
                }
                AssociationError::Connection(ConnectionError::Proof(_)) => "device-proof".into(),
                AssociationError::Connection(ConnectionError::ConnectionEnded)
                | AssociationError::Expired => "device-connection-ended".into(),
                AssociationError::Connection(_) => "device-connection".into(),
                _ => "enrollment-binding".into(),
            };
            crate::host::audit_events::publish_association_failure(vault, &reason);
            return false;
        }
    };
    if !matches!(
        caller.with_operator(|| interactive.require_current()),
        Ok(Ok(()))
    ) || cancelled.load(Ordering::Acquire)
    {
        return false;
    }
    let (result, receiver) = mpsc::channel();
    if !sender.submit(
        proof,
        Publication {
            cancelled: Arc::clone(&cancelled),
            result,
        },
    ) {
        return false;
    }
    while !cancelled.load(Ordering::Acquire) {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            cancelled.store(true, Ordering::Release);
            return false;
        }
        match receiver.recv_timeout(remaining.min(Duration::from_millis(20))) {
            Ok(published) => return published,
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => return false,
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::host::devices;

    #[test]
    fn status_is_bound_to_the_enrolled_caller_and_logon() {
        let (worker, sender) =
            devices::Configuration::new(1, 100, Duration::from_millis(10)).unwrap();
        let mut manager = Manager::new(
            Arc::new(Catalog {
                vaults: BTreeMap::new(),
                users: BTreeMap::new(),
                shared_enrollments: BTreeMap::new(),
                local_enrollment_roots: BTreeMap::new(),
                hosted_share_owners: BTreeMap::new(),
                hosted_share_recipients: BTreeMap::new(),
                protected_share_files: BTreeMap::new(),
                applications: BTreeMap::new(),
                collection_app_scopes: BTreeMap::new(),
                database_connectors: BTreeMap::new(),
            }),
            sender,
            worker.monitor(),
        );
        let owner = (PrincipalId([1; 16]), 2, 3);
        let id = RequestId([6; 16]);
        assert_eq!(manager.status(id, owner), Err(Refusal::Denied));
        manager.completed.push_back(Completed {
            ticket: id,
            owner,
            expires: Instant::now() + Duration::from_secs(2),
            state: AssociationState::Published,
        });
        assert_eq!(manager.status(id, owner), Ok(AssociationState::Published));
        for other in [
            (PrincipalId([9; 16]), owner.1, owner.2),
            (owner.0, 10, owner.2),
            (owner.0, owner.1, 11),
        ] {
            assert_eq!(manager.status(id, other), Err(Refusal::Denied));
        }
    }
}
