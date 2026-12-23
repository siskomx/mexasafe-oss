use std::{
    collections::{BTreeMap, VecDeque},
    io,
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use vault_protocol::{
    RequestId, VaultId, VersionId,
    broker::{Refusal, protected_backup::Request, restore::State},
};

use crate::{coordinator, host::installed::backup_vault_for_operator, sessions::ExecutionIdentity};

use super::{Configuration, InteractiveSession, LaunchIdentity, Runtime, fault};

struct Receipt {
    owner: ExecutionIdentity,
    vault: VaultId,
    ticket: RequestId,
}

/// A backup needs no approval and blocks unlocking while it runs, so any
/// program of the owner could keep the vault locked by repeating it. Leave at
/// least four times as long for everything else.
fn cooling(took: Duration, ended: Duration) -> bool {
    ended < Duration::from_secs(60).max(took * 4)
}

#[derive(Default)]
pub(super) struct Tracker {
    running: Option<(Receipt, Instant, JoinHandle<State>)>,
    /// How long the last backup of each vault took, and when it ended.
    // ponytail: per vault, so many vaults could still take turns.
    ended: BTreeMap<VaultId, (Duration, Instant)>,
    recent: VecDeque<(Receipt, State)>,
}

impl Tracker {
    pub(super) fn running(&self) -> bool {
        self.running.is_some()
    }

    pub(super) fn handle(
        &mut self,
        runtime: &Runtime,
        configuration: &Configuration,
        approval_idle: bool,
        id: RequestId,
        request: Request,
        launch: LaunchIdentity,
    ) -> Result<State, Refusal> {
        let owner = launch.execution();
        let ticket = request.status.unwrap_or(id);
        let matches = |receipt: &Receipt| {
            receipt.vault == request.vault
                && receipt.ticket == ticket
                && receipt.owner.same_sign_in(owner)
        };
        if self
            .running
            .as_ref()
            .is_some_and(|(receipt, ..)| matches(receipt))
        {
            return Ok(State::Pending(ticket));
        }
        if let Some((_, state)) = self.recent.iter().find(|(receipt, _)| matches(receipt)) {
            return Ok(*state);
        }
        if request.status.is_some()
            || !configuration
                .enrollments
                .contains_key(&(owner.principal, request.vault))
        {
            return Err(Refusal::Denied);
        }
        let cooling = self
            .ended
            .get(&request.vault)
            .is_some_and(|(took, end)| cooling(*took, end.elapsed()));
        if self.running() || cooling || !approval_idle {
            return Err(Refusal::Unavailable);
        }
        let pause = runtime
            .shared_authority()
            .pause_for_protected_backup(owner, request.vault)
            .map_err(|err| match err {
                coordinator::Error::Denied(_) => Refusal::Denied,
                _ => Refusal::Unavailable,
            })?;
        let interactive =
            InteractiveSession::observe_operator(&launch).map_err(|_| Refusal::Denied)?;
        let task = thread::Builder::new()
            .name("mexasafe-protected-backup".into())
            .spawn(move || {
                let _pause = pause;
                if interactive.require_current().is_err() {
                    return State::Declined;
                }
                match backup_vault_for_operator(request.vault, owner.principal) {
                    // The run names the archive under a rotating backup root.
                    Ok(run) => State::Committed(VersionId(run)),
                    Err(_) => State::Failed,
                }
            })
            .map_err(|_| Refusal::Unavailable)?;
        self.running = Some((
            Receipt {
                owner,
                vault: request.vault,
                ticket,
            },
            Instant::now(),
            task,
        ));
        Ok(State::Pending(ticket))
    }

    pub(super) fn collect(&mut self) {
        if self
            .running
            .as_ref()
            .is_none_or(|(.., task)| !task.is_finished())
        {
            return;
        }
        let Some((receipt, started, task)) = self.running.take() else {
            return;
        };
        self.ended
            .insert(receipt.vault, (started.elapsed(), Instant::now()));
        if self.recent.len() == 8 {
            self.recent.pop_front();
        }
        self.recent
            .push_back((receipt, task.join().unwrap_or(State::Unconfirmed)));
    }

    pub(super) fn shutdown(self, deadline: Instant) -> io::Result<()> {
        if let Some((.., task)) = self.running {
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

#[test]
fn repeated_backups_leave_time_to_unlock() {
    let seconds = Duration::from_secs;
    assert!(cooling(seconds(1), seconds(59)));
    assert!(!cooling(seconds(1), seconds(60)));
    assert!(cooling(seconds(600), seconds(2399)));
    assert!(!cooling(seconds(600), seconds(2400)));
}
