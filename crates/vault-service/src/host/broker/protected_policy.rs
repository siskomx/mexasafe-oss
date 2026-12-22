use std::{
    collections::VecDeque,
    io,
    sync::Arc,
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use vault_protocol::{
    RequestId, VaultId,
    broker::{
        Refusal,
        protected_policy::{EditAction, EditRequest},
        restore::State,
    },
};

use crate::{host::installed, sessions::ExecutionIdentity};

use super::{APPROVAL_MS, Configuration, InteractiveSession, LaunchIdentity, Runtime, fault};

struct Receipt {
    owner: ExecutionIdentity,
    ticket: RequestId,
    vault: VaultId,
    request: Vec<u8>,
}

#[derive(Default)]
pub(super) struct Tracker {
    pending: Option<(Receipt, JoinHandle<State>)>,
    recent: VecDeque<(Receipt, State)>,
}

impl Tracker {
    pub(super) fn handle(
        &mut self,
        runtime: &Runtime,
        settings: &Configuration,
        id: RequestId,
        request: EditRequest<'_>,
        launch: LaunchIdentity,
    ) -> Result<State, Refusal> {
        let owner = launch.execution();
        let ticket = match request.action {
            EditAction::Start(_) => id,
            EditAction::Status(ticket) => ticket,
        };
        if let Some((receipt, state)) = self
            .pending
            .as_ref()
            .map(|(receipt, _)| (receipt, State::Pending(ticket)))
            .into_iter()
            .chain(self.recent.iter().map(|(receipt, state)| (receipt, *state)))
            .find(|(receipt, _)| receipt.ticket == ticket)
        {
            if receipt.vault != request.vault || !receipt.owner.same_sign_in(owner) {
                return Err(Refusal::Denied);
            }
            if matches!(request.action, EditAction::Start(_))
                && request.encode(id).map_err(|_| Refusal::Denied)? != receipt.request
            {
                return Err(Refusal::Denied);
            }
            return Ok(state);
        }
        if !matches!(request.action, EditAction::Start(_)) {
            return Err(Refusal::Denied);
        }
        if self.pending.is_some() {
            return Err(Refusal::Unavailable);
        }
        if !settings
            .enrollments
            .contains_key(&(owner.principal, request.vault))
        {
            return Err(Refusal::Denied);
        }
        let provider = Arc::clone(
            settings
                .history_provider
                .as_ref()
                .ok_or(Refusal::Unavailable)?,
        );
        let frame = request.encode(id).map_err(|_| Refusal::Denied)?;
        let worker_frame = frame.clone();
        let authority = runtime.shared_authority();
        let deadline = authority.now().saturating_add(APPROVAL_MS);
        let work = thread::Builder::new()
            .name("mexasafe-protected-policy".into())
            .spawn(move || {
                let Ok((_, request)) = EditRequest::decode(&worker_frame) else {
                    return State::Failed;
                };
                let Ok(interactive) = InteractiveSession::observe_operator(&launch) else {
                    return State::Failed;
                };
                let Ok(plan) =
                    installed::protected_policy::review_edit(id, request, owner.principal)
                else {
                    return State::Failed;
                };
                provider.approve_policy_edit(&authority, &launch, interactive, plan, id, deadline)
            })
            .map_err(|_| Refusal::Unavailable)?;
        self.pending = Some((
            Receipt {
                owner,
                ticket,
                vault: request.vault,
                request: frame,
            },
            work,
        ));
        Ok(State::Pending(ticket))
    }

    pub(super) fn collect(&mut self, mut apply: impl FnMut(VaultId) -> io::Result<()>) {
        if self
            .pending
            .as_ref()
            .is_none_or(|(_, work)| !work.is_finished())
        {
            return;
        }
        let Some((receipt, work)) = self.pending.take() else {
            return;
        };
        let mut state = work.join().unwrap_or(State::Unconfirmed);
        if matches!(state, State::Committed(_)) && apply(receipt.vault).is_err() {
            state = State::Unconfirmed;
        }
        if self.recent.len() == 8 {
            self.recent.pop_front();
        }
        self.recent.push_back((receipt, state));
    }

    pub(super) fn shutdown(self, deadline: Instant) -> io::Result<()> {
        if let Some((_, work)) = self.pending {
            while !work.is_finished() {
                if Instant::now() >= deadline {
                    return Err(io::ErrorKind::TimedOut.into());
                }
                thread::sleep(Duration::from_millis(10));
            }
            work.join().map_err(|_| fault())?;
        }
        Ok(())
    }
}
