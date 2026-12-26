use std::{
    sync::mpsc::{self, Receiver, TryRecvError},
    thread,
    time::{Duration, Instant},
};

use vault_protocol::{
    RequestId, VaultId,
    broker::protected_session::{ProgramName, State},
};

#[derive(Default)]
pub(super) struct DashboardSession {
    vault: Option<VaultId>,
    pub(super) burst: bool,
    pub(super) low_capacity: bool,
    pub(super) unsaved: bool,
    pub(super) blocked: Option<(ProgramName, bool)>,
    pub(super) unavailable: bool,
    observed: Option<(State, Instant)>,
    last_request: Option<Instant>,
    pending: Option<Receiver<Option<State>>>,
}

impl DashboardSession {
    pub(super) fn state(&self, vault: VaultId) -> Option<State> {
        let (state, observed) = self.observed?;
        (self.vault == Some(vault) && observed.elapsed() <= Duration::from_secs(3)).then_some(state)
    }

    pub(super) fn refresh(&mut self, vault: VaultId) {
        self.last_request = None;
        self.poll(vault);
    }

    pub(super) fn lock_requested(&mut self, vault: VaultId) {
        *self = Self {
            vault: Some(vault),
            observed: Some((State::Locking, Instant::now())),
            ..Self::default()
        };
    }

    pub(super) fn poll(&mut self, vault: VaultId) {
        if self.vault != Some(vault) {
            *self = Self {
                vault: Some(vault),
                ..Self::default()
            };
        }
        if let Some(pending) = &self.pending {
            let state = match pending.try_recv() {
                Ok(state) => state,
                Err(TryRecvError::Empty) => return,
                Err(TryRecvError::Disconnected) => None,
            };
            self.pending = None;
            self.unavailable = state.is_none();
            self.low_capacity = matches!(state, Some(State::LowCapacity { .. }));
            self.unsaved = matches!(state, Some(State::Unsaved { .. }));
            self.blocked = match state {
                Some(State::Blocked {
                    program, updated, ..
                }) => Some((program, updated)),
                _ => None,
            };
            self.burst = matches!(state, Some(State::BulkChange { .. }));
            self.observed = state.map(|state| {
                let state = match state {
                    State::BulkChange { collection }
                    | State::LowCapacity { collection }
                    | State::Blocked { collection, .. }
                    | State::Unsaved { collection } => State::Unlocked { collection },
                    other => other,
                };
                (state, Instant::now())
            });
        }
        if self
            .last_request
            .is_some_and(|start| start.elapsed() < Duration::from_secs(1))
        {
            return;
        }
        let deadline = Instant::now() + Duration::from_secs(2);
        self.last_request = Some(Instant::now());
        let (send, receive) = mpsc::sync_channel(1);
        if thread::Builder::new()
            .name("mexasafe-dashboard-session".into())
            .spawn(move || {
                let mut id = [0; 16];
                let state = getrandom::fill(&mut id)
                    .ok()
                    .and_then(|()| {
                        vault_protocol::windows::request_machine_protected_session(
                            RequestId(id),
                            vault,
                            deadline,
                        )
                        .ok()
                    })
                    .and_then(Result::ok);
                let _ = send.send(state);
            })
            .is_ok()
        {
            self.pending = Some(receive);
        }
    }
}
