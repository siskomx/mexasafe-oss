use std::{
    collections::VecDeque,
    io,
    sync::Arc,
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use vault_protocol::{
    RequestId,
    broker::{OpenReceipt, Refusal, protected_history::Action, restore::State},
};

use super::{APPROVAL_MS, Configuration, LaunchIdentity, Runtime, fault};
use crate::documents::DocumentError;
use crate::sessions::ExecutionIdentity;

struct Receipt {
    owner: ExecutionIdentity,
    mount: OpenReceipt,
    ticket: RequestId,
    path: String,
    current: u64,
    retained: u64,
}

#[derive(Default)]
pub(super) struct Tracker {
    pending: Option<(Receipt, JoinHandle<State>)>,
    completed: VecDeque<(Receipt, State)>,
}

impl Tracker {
    pub(super) fn collect(&mut self) {
        if self
            .pending
            .as_ref()
            .is_some_and(|(_, task)| task.is_finished())
            && let Some((receipt, task)) = self.pending.take()
        {
            if self.completed.len() == 8 {
                self.completed.pop_front();
            }
            self.completed
                .push_back((receipt, task.join().unwrap_or(State::Unconfirmed)));
        }
    }

    pub(super) fn handle(
        &mut self,
        runtime: &Runtime,
        settings: &Configuration,
        mount_id: OpenReceipt,
        id: RequestId,
        action: Action<'_>,
        launch: LaunchIdentity,
    ) -> Result<State, Refusal> {
        let owner = launch.execution();
        let ticket = match action {
            Action::Status(ticket) => ticket,
            Action::Restore { .. } => id,
            Action::Browse { .. } | Action::List { .. } => return Err(Refusal::Denied),
        };
        let existing = self
            .pending
            .as_ref()
            .map(|(receipt, _)| (receipt, State::Pending(ticket)))
            .into_iter()
            .chain(
                self.completed
                    .iter()
                    .map(|(receipt, state)| (receipt, *state)),
            )
            .find(|(receipt, _)| {
                receipt.ticket == ticket
                    && receipt.mount == mount_id
                    && receipt.owner.same_sign_in(owner)
            });
        if let Some((receipt, state)) = existing {
            if let Action::Restore {
                path,
                current,
                retained,
            } = action
                && (path, current, retained)
                    != (receipt.path.as_str(), receipt.current, receipt.retained)
            {
                return Err(Refusal::Denied);
            }
            return Ok(state);
        }
        let Action::Restore {
            path,
            current,
            retained,
        } = action
        else {
            return Err(Refusal::Denied);
        };
        if self.pending.is_some() {
            return Err(Refusal::Unavailable);
        }
        let (mount, interactive) = runtime
            .live_protected_mount(mount_id.session)
            .ok_or(Refusal::Denied)?;
        let restore = mount
            .review_file_restore(owner, path, current, retained)
            .map_err(review_refusal)?;
        let provider = Arc::clone(
            settings
                .history_provider
                .as_ref()
                .ok_or(Refusal::Unavailable)?,
        );
        let authority = runtime.shared_authority();
        let deadline = authority.now().saturating_add(APPROVAL_MS);
        let interactive = interactive.clone();
        let task = thread::Builder::new()
            .name("mexasafe-protected-file-restore".into())
            .spawn(move || {
                provider.run_protected_restore(&authority, &launch, interactive, restore, deadline)
            })
            .map_err(|_| Refusal::Unavailable)?;
        self.pending = Some((
            Receipt {
                owner,
                mount: mount_id,
                ticket,
                path: path.to_owned(),
                current,
                retained,
            },
            task,
        ));
        Ok(State::Pending(ticket))
    }

    pub(super) fn shutdown(self, deadline: Instant) -> io::Result<()> {
        if let Some((_, task)) = self.pending {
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

pub(super) fn review_refusal(error: DocumentError) -> Refusal {
    if matches!(
        error,
        DocumentError::Storage(vault_core::storage::sqlite::Error::CollectionBusy)
    ) {
        Refusal::Unavailable
    } else {
        Refusal::Denied
    }
}
