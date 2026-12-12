//! Bounded intake and sign-in-scoped observation for local copy imports.

use std::{
    collections::{BTreeMap, VecDeque},
    io,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver, RecvTimeoutError, Sender, TryRecvError},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use vault_protocol::{
    RequestId, VaultId,
    broker::{
        Refusal,
        file_copy::{Request, Source, State},
    },
};
use zeroize::Zeroizing;

use crate::{
    auth::ledger::export_receipts::ReceiptOwner, coordinator::Coordinator,
    ipc::windows::LaunchIdentity,
};

use super::{
    Configuration, InteractiveSession, RECEIPT_CAPACITY,
    catalog::Catalog,
    provider::{FileCopyJob, FileCopySource},
};

pub(super) struct RecoveryWorker {
    stop: Option<Sender<()>>,
    worker: Option<JoinHandle<()>>,
}

impl RecoveryWorker {
    pub(super) fn start(
        catalog: Arc<Catalog>,
        authority: Arc<Coordinator>,
    ) -> io::Result<Option<Self>> {
        if catalog.vaults.is_empty() {
            return Ok(None);
        }
        let owner =
            crate::ipc::windows::service_user_sid().map_err(|_| io::ErrorKind::PermissionDenied)?;
        let (stop, receiver) = mpsc::channel();
        let worker = thread::Builder::new()
            .name("mexasafe-file-copy-recovery".into())
            .spawn(move || recover(&catalog, &authority, &owner, receiver))?;
        Ok(Some(Self {
            stop: Some(stop),
            worker: Some(worker),
        }))
    }

    pub(super) fn request_stop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
    }

    pub(super) fn shutdown(mut self, deadline: Instant) -> io::Result<()> {
        self.request_stop();
        let worker = self
            .worker
            .take()
            .ok_or_else(|| io::Error::other("file copy recovery worker is absent"))?;
        while !worker.is_finished() {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(io::ErrorKind::TimedOut.into());
            }
            thread::sleep(remaining.min(Duration::from_millis(10)));
        }
        worker
            .join()
            .map_err(|_| io::Error::other("file copy recovery worker stopped unexpectedly"))
    }
}

impl Drop for RecoveryWorker {
    fn drop(&mut self) {
        self.request_stop();
    }
}

fn recover(catalog: &Catalog, authority: &Coordinator, owner: &str, stop: Receiver<()>) {
    let mut cursors = BTreeMap::new();
    loop {
        if cursors.is_empty() {
            cursors.extend(
                catalog
                    .vaults
                    .keys()
                    .copied()
                    .flat_map(|vault| [((vault, false), None), ((vault, true), None)]),
            );
        }
        let mut stopped = false;
        cursors.retain(|&(vault, folders), cursor| {
            stopped |= !matches!(stop.try_recv(), Err(TryRecvError::Empty));
            if stopped {
                return false;
            }
            let result =
                catalog.recover_file_copy_page(authority, vault, owner, *cursor, folders, || {
                    stopped |= !matches!(stop.try_recv(), Err(TryRecvError::Empty));
                    stopped
                });
            match result {
                Ok(Some(after)) => {
                    *cursor = Some(after);
                    true
                }
                Ok(None) | Err(_) => false,
            }
        });
        if stopped {
            return;
        }
        let delay = if cursors.is_empty() {
            Duration::from_secs(30)
        } else {
            Duration::from_millis(250)
        };
        if !matches!(stop.recv_timeout(delay), Err(RecvTimeoutError::Timeout)) {
            return;
        }
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct Ticket {
    id: RequestId,
    vault: VaultId,
    owner: ReceiptOwner,
}

struct Pending {
    ticket: Ticket,
    canceled: Arc<AtomicBool>,
    worker: JoinHandle<State>,
}

#[derive(Default)]
pub(super) struct Tracker {
    active: Option<Pending>,
    completed: VecDeque<(Ticket, State)>,
}

impl Tracker {
    pub(super) fn handle(
        &mut self,
        settings: &Configuration,
        authority: Arc<Coordinator>,
        id: RequestId,
        request: Request<'_>,
        launch: LaunchIdentity,
    ) -> Result<State, Refusal> {
        #[cfg(test)]
        let trace = |stage: &str| {
            if crate::host::installed::folder_first_fixture_root().is_some() {
                crate::host::audit_events::record_office_fixture_stage(id.0, stage);
            }
        };
        #[cfg(test)]
        trace("file copy intake entered");
        let execution = launch.execution();
        let interactive = InteractiveSession::observe_operator(&launch).map_err(|_| {
            #[cfg(test)]
            trace("file copy could not observe the Windows sign-in");
            Refusal::Denied
        })?;
        interactive.require_current().map_err(|_| {
            #[cfg(test)]
            trace("file copy Windows sign-in is not current");
            Refusal::Denied
        })?;
        let owner = ReceiptOwner {
            principal: execution.principal,
            logon: execution.logon,
            windows_session: execution.windows_session,
            logon_started: interactive.logon_started(),
        };
        let provider = settings.file_import.as_ref().ok_or(Refusal::Unavailable)?;
        match request {
            Request::Status { vault, ticket } => {
                let ticket = Ticket {
                    id: ticket,
                    vault,
                    owner,
                };
                if self
                    .active
                    .as_ref()
                    .is_some_and(|pending| pending.ticket == ticket)
                {
                    return Ok(State::Pending);
                }
                let cached = self
                    .completed
                    .iter()
                    .find(|(observed, _)| *observed == ticket)
                    .map(|(_, state)| *state);
                if let Some(state) = cached.filter(|&state| state != State::Unconfirmed) {
                    return Ok(state);
                }
                if !settings
                    .enrollments
                    .contains_key(&(execution.principal, vault))
                {
                    return Err(Refusal::Denied);
                }
                let outcome = provider
                    .catalog
                    .observed_file_copy(&authority, vault, ticket.id, owner);
                interactive.require_current().map_err(|_| Refusal::Denied)?;
                outcome.or_else(|refusal| cached.ok_or(refusal))
            }
            request => {
                let (vault, target, source) = match request {
                    Request::Start {
                        vault,
                        anchor,
                        source,
                    } => (vault, Ok(anchor), Source::File(source)),
                    Request::StartFolder {
                        vault,
                        anchor,
                        source,
                    } => (vault, Ok(anchor), Source::Folder(source)),
                    Request::Create {
                        vault,
                        anchor,
                        name,
                    } => (vault, Ok(anchor), Source::Empty(name)),
                    Request::StartInFolder {
                        vault,
                        folder,
                        source,
                    } => (vault, Err(folder), source),
                    Request::Status { .. } => unreachable!(),
                };
                let enrollment = settings
                    .enrollments
                    .get(&(execution.principal, vault))
                    .ok_or({
                        #[cfg(test)]
                        trace("file copy enrollment check failed");
                        Refusal::Denied
                    })?;
                let (anchor, folder) = match target {
                    Ok(anchor) => (anchor, None),
                    Err(folder) => (
                        authority
                            .explorer_copy_destination(
                                execution,
                                folder,
                                vault,
                                enrollment.credential,
                            )
                            .map_err(|_| Refusal::Denied)?
                            .anchor(),
                        Some(folder),
                    ),
                };
                authority
                    .require_file_import_grant(execution, vault, anchor)
                    .map_err(|error| {
                        #[cfg(test)]
                        trace("file copy Create grant check failed");
                        match error {
                            crate::coordinator::Error::Denied(_) => Refusal::Denied,
                            _ => Refusal::Unavailable,
                        }
                    })?;
                let ticket = Ticket { id, vault, owner };
                if self
                    .active
                    .as_ref()
                    .is_some_and(|pending| pending.ticket == ticket)
                {
                    return Ok(State::Pending);
                }
                if let Some((_, state)) = self
                    .completed
                    .iter()
                    .find(|(observed, _)| *observed == ticket)
                {
                    return Ok(*state);
                }
                if self.active.is_some() {
                    return Err(Refusal::Unavailable);
                }
                match provider
                    .catalog
                    .observed_file_copy(&authority, vault, id, owner)
                {
                    Ok(state) => return Ok(state),
                    Err(Refusal::Denied) => {}
                    Err(other) => return Err(other),
                }
                let job = FileCopyJob {
                    ticket: id,
                    vault,
                    anchor,
                    folder,
                    source: match source {
                        Source::Empty(name) => FileCopySource::Empty(
                            vault_core::storage::manifest::Name::new(name)
                                .map_err(|_| Refusal::Denied)?,
                        ),
                        Source::Folder(path) => FileCopySource::Folder(Zeroizing::new(path.into())),
                        Source::File(path) => FileCopySource::Copy(Zeroizing::new(path.into())),
                    },
                    credential: enrollment.credential,
                    presence: enrollment.presence,
                };
                let provider = Arc::clone(provider);
                let canceled = Arc::new(AtomicBool::new(false));
                let cancel = Arc::clone(&canceled);
                let worker = thread::Builder::new()
                    .name("mexasafe-file-copy".into())
                    .spawn(move || {
                        provider.import_file_copy(&authority, &launch, job, || {
                            !cancel.load(Ordering::Acquire)
                        })
                    })
                    .map_err(|_| Refusal::Unavailable)?;
                self.active = Some(Pending {
                    ticket,
                    canceled,
                    worker,
                });
                Ok(State::Pending)
            }
        }
    }

    pub(super) fn collect(&mut self) {
        let Some(pending) = self.active.take_if(|entry| entry.worker.is_finished()) else {
            return;
        };
        let state = pending.worker.join().unwrap_or(State::Unconfirmed);
        if self.completed.len() == RECEIPT_CAPACITY {
            self.completed.pop_front();
        }
        self.completed.push_back((pending.ticket, state));
    }

    pub(super) fn cancel(&self, scope: super::IntakeScope) {
        if let Some(pending) = &self.active
            && scope.matches(
                pending.ticket.owner.principal,
                pending.ticket.owner.logon,
                pending.ticket.owner.windows_session,
            )
        {
            pending.canceled.store(true, Ordering::Release);
        }
    }

    pub(super) fn shutdown(self, deadline: Instant) -> io::Result<()> {
        self.cancel(super::IntakeScope::All);
        if let Some(pending) = self.active {
            while !pending.worker.is_finished() {
                if Instant::now() >= deadline {
                    return Err(io::ErrorKind::TimedOut.into());
                }
                thread::sleep(Duration::from_millis(10));
            }
            pending
                .worker
                .join()
                .map_err(|_| io::Error::other("file import worker stopped unexpectedly"))?;
        }
        Ok(())
    }
}
