use std::{
    cell::Cell,
    collections::VecDeque,
    io,
    sync::{
        Arc,
        mpsc::{self, Receiver},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use vault_protocol::{
    RequestId, VaultId,
    broker::{
        Refusal,
        protected_release::{Request, State, Target},
    },
};

use crate::{
    documents::{
        endpoint::workspace::windows::winfsp::native::protected_mount::StopReviewError,
        protected_folder::StopSpaceError,
    },
    sessions::ExecutionIdentity,
};

use super::{
    Configuration, InteractiveSession, LaunchIdentity, Runtime, fault,
    provider::protected_release::{ReleaseSource, Unmount},
};

struct Receipt {
    owner: ExecutionIdentity,
    target: Target,
    ticket: RequestId,
    vault: VaultId,
}

struct Running {
    receipt: Receipt,
    unmount: Receiver<Unmount>,
    task: JoinHandle<State>,
}

#[derive(Default)]
pub(super) struct Tracker {
    running: Option<Running>,
    recent: VecDeque<(Receipt, State)>,
}

impl Tracker {
    pub(super) fn handle(
        &mut self,
        runtime: &Runtime,
        settings: &Configuration,
        id: RequestId,
        request: Request,
        launch: LaunchIdentity,
        admitted_mount: bool,
    ) -> Result<State, Refusal> {
        let owner = launch.execution();
        let ticket = request.status.unwrap_or(id);
        let matches = |receipt: &Receipt| {
            receipt.target == request.target
                && receipt.ticket == ticket
                && receipt.owner.same_sign_in(owner)
        };
        if self
            .running
            .as_ref()
            .is_some_and(|running| matches(&running.receipt))
        {
            return Ok(State::Pending(ticket));
        }
        if let Some((_, state)) = self.recent.iter().find(|(receipt, _)| matches(receipt)) {
            return Ok(*state);
        }
        if request.status.is_some() {
            return Err(Refusal::Denied);
        }
        if self.running.is_some() {
            return Err(Refusal::Unavailable);
        }
        let (vault, interactive, source) = match request.target {
            Target::Mounted(receipt) => {
                if !admitted_mount {
                    return Err(Refusal::Denied);
                }
                let (mount, interactive) = runtime
                    .live_protected_mount(receipt.session)
                    .ok_or(Refusal::Denied)?;
                let review = match mount.review_stop_folder(owner) {
                    Ok(review) => review,
                    Err(StopReviewError::Space(StopSpaceError::Insufficient {
                        required,
                        free,
                    })) => {
                        return Ok(State::InsufficientSpace { required, free });
                    }
                    Err(StopReviewError::Space(StopSpaceError::Io(_))) => {
                        return Err(Refusal::Unavailable);
                    }
                    Err(StopReviewError::Folder(error)) => {
                        return Err(super::protected_restore::review_refusal(error));
                    }
                };
                (
                    review.source.collection.vault,
                    interactive.clone(),
                    ReleaseSource::Mounted(Arc::new(review)),
                )
            }
            Target::Published { vault, collection } => {
                let path = settings
                    .protected_mount_paths
                    .get(&(vault, collection))
                    .ok_or_else(|| {
                        refused(owner, "refused-mount-path", None);
                        Refusal::Denied
                    })?
                    .clone();
                let interactive = InteractiveSession::observe_operator(&launch).map_err(|_| {
                    refused(owner, "refused-operator", None);
                    Refusal::Denied
                })?;
                (
                    vault,
                    interactive,
                    ReleaseSource::Published {
                        vault,
                        collection,
                        path,
                    },
                )
            }
        };
        let provider = Arc::clone(
            settings
                .history_provider
                .as_ref()
                .ok_or(Refusal::Unavailable)?,
        );
        let authority = runtime.shared_authority();
        let (send, unmount) = mpsc::sync_channel(1);
        let task = thread::Builder::new()
            .name("mexasafe-protected-folder-release".into())
            .spawn(move || {
                provider.run_protected_release(
                    &authority,
                    &launch,
                    interactive,
                    source,
                    ticket,
                    send,
                )
            })
            .map_err(|_| Refusal::Unavailable)?;
        self.running = Some(Running {
            receipt: Receipt {
                owner,
                target: request.target,
                ticket,
                vault,
            },
            unmount,
            task,
        });
        Ok(State::Pending(ticket))
    }

    pub(super) fn collect(
        &mut self,
        runtime: &mut Runtime,
        apply: impl FnOnce(&Runtime, VaultId, &Cell<&'static str>) -> io::Result<()>,
    ) {
        let Some(running) = self.running.as_ref() else {
            return;
        };
        if let Ok(unmount) = running.unmount.try_recv() {
            let removed = runtime.unmount_for_release(&unmount.review);
            let _ = unmount.complete.try_send(removed);
        }
        if !running.task.is_finished() {
            return;
        }
        let Some(running) = self.running.take() else {
            return;
        };
        let mut state = running.task.join().unwrap_or(State::Failed);
        if state == State::Returned {
            // A fixed label for the audit log: the reload step reached, never a path.
            let step = Cell::new("begin");
            if let Err(error) = apply(runtime, running.receipt.vault, &step) {
                refused(
                    running.receipt.owner,
                    &format!("reload-{}", step.get()),
                    error.raw_os_error(),
                );
                state = State::Published;
            }
        }
        if self.recent.len() == 8 {
            self.recent.pop_front();
        }
        self.recent.push_back((running.receipt, state));
    }

    pub(super) fn shutdown(self, deadline: Instant) -> io::Result<()> {
        if let Some(Running { unmount, task, .. }) = self.running {
            drop(unmount);
            while !task.is_finished() {
                if Instant::now() >= deadline {
                    return Err(io::ErrorKind::TimedOut.into());
                }
                thread::sleep(Duration::from_millis(10));
            }
            task.join().map_err(|_| fault())?;
        }
        Ok(())
    }
}

fn refused(owner: ExecutionIdentity, step: &str, code: Option<i32>) {
    crate::host::audit_events::publish_workspace_lifecycle_failure(
        owner.profile,
        vault_protocol::SessionId([0; 16]),
        &format!("protected-folder-release {step}"),
        code.map(|code| code as u32),
    );
}
