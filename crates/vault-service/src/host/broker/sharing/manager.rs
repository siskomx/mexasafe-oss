//! Match a sharing invitation to the intended Windows sign-in.

use std::{
    collections::VecDeque,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use vault_core::policy::PrincipalId;
use vault_protocol::{
    RequestId,
    broker::{
        Refusal,
        share::{Invitation, Request, State},
    },
};

use crate::{host::interactive::InteractiveSession, ipc::windows::LaunchIdentity};

use crate::coordinator::ShareChange;

use super::Error;

const RESULT_CAPACITY: usize = 8;
const INVITATION_WINDOW: Duration = Duration::from_secs(60);
const RESULT_WINDOW: Duration = Duration::from_secs(60);

#[derive(Clone, Copy, PartialEq, Eq)]
struct SignIn {
    principal: PrincipalId,
    logon: u64,
    session: u32,
}

impl From<&LaunchIdentity> for SignIn {
    fn from(caller: &LaunchIdentity) -> Self {
        let execution = caller.execution();
        Self {
            principal: execution.principal,
            logon: execution.logon,
            session: execution.windows_session,
        }
    }
}

#[derive(Clone, Copy)]
struct Ticket {
    id: RequestId,
    scope: Invitation,
    change: Option<ShareChange>,
    owner: SignIn,
    recipient: Option<SignIn>,
}

impl Ticket {
    fn visible(self, caller: SignIn, id: RequestId) -> bool {
        self.id == id && (self.owner == caller || self.recipient == Some(caller))
    }

    fn allows_join(self, caller: SignIn, id: RequestId) -> bool {
        self.change.is_none()
            && self.id == id
            && self.scope.recipient == caller.principal.0
            && self.recipient.is_none_or(|recipient| recipient == caller)
    }
}

struct Waiting {
    ticket: Ticket,
    owner: LaunchIdentity,
    session: InteractiveSession,
    expires: Instant,
}

struct Job {
    ticket: Ticket,
    cancelled: Arc<AtomicBool>,
    worker: JoinHandle<State>,
}

struct Completion {
    ticket: Ticket,
    state: State,
    expires: Instant,
}

#[derive(Default)]
pub(in crate::host::broker) struct Manager {
    waiting: Option<Waiting>,
    active: Option<Job>,
    completed: VecDeque<Completion>,
}

impl Manager {
    pub(in crate::host::broker) fn collect(&mut self) {
        let now = Instant::now();
        self.completed.retain(|result| now < result.expires);
        if let Some(expired) = self.waiting.take_if(|waiting| now >= waiting.expires) {
            self.finish(expired.ticket, State::Failed);
        }
        if let Some(job) = self.active.take_if(|job| job.worker.is_finished()) {
            self.finish(job.ticket, job.worker.join().unwrap_or(State::Unconfirmed));
        }
    }

    pub(in crate::host::broker) fn handle(
        &mut self,
        id: RequestId,
        request: Request,
        caller: LaunchIdentity,
        permits: impl FnOnce(PrincipalId, Invitation, Option<ShareChange>) -> bool,
        run: impl FnOnce(
            (LaunchIdentity, InteractiveSession),
            Option<(LaunchIdentity, InteractiveSession)>,
            Invitation,
            Option<ShareChange>,
            &AtomicBool,
        ) -> Result<bool, Error>
        + Send
        + 'static,
    ) -> Result<State, Refusal> {
        self.collect();
        let sign_in = SignIn::from(&caller);
        match request {
            Request::Start(scope)
            | Request::Remove(scope)
            | Request::RemoveHosted(scope)
            | Request::ReinstateHosted(scope)
            | Request::OfferProtected(scope)
            | Request::RevokeProtected(scope) => {
                let change = match request {
                    Request::Remove(_) => Some(ShareChange::RemoveLocal),
                    Request::RemoveHosted(_) => Some(ShareChange::RevokeHosted),
                    Request::ReinstateHosted(_) => Some(ShareChange::ReinstateHosted),
                    Request::OfferProtected(_) => Some(ShareChange::OfferProtected),
                    Request::RevokeProtected(_) => Some(ShareChange::RevokeProtected),
                    _ => None,
                };
                if let Some((previous, state)) = self.status(id) {
                    return (previous.owner == sign_in
                        && previous.scope == scope
                        && previous.change == change)
                        .then_some(state)
                        .ok_or(Refusal::Denied);
                }
                if !permits(sign_in.principal, scope, change) {
                    return Err(Refusal::Denied);
                }
                if self.waiting.is_some() || self.active.is_some() {
                    return Err(Refusal::Unavailable);
                }
                let session = if matches!(
                    change,
                    Some(ShareChange::OfferProtected | ShareChange::RevokeProtected)
                ) {
                    InteractiveSession::observe_operator(&caller)
                } else {
                    InteractiveSession::observe(sign_in.session)
                }
                .map_err(|_| Refusal::Denied)?;
                let ticket = Ticket {
                    id,
                    scope,
                    change,
                    owner: sign_in,
                    recipient: None,
                };
                if change.is_some() {
                    return self.spawn(ticket, move |cancelled| {
                        run((caller, session), None, scope, change, cancelled)
                    });
                }
                self.waiting = Some(Waiting {
                    ticket,
                    owner: caller,
                    session,
                    expires: Instant::now() + INVITATION_WINDOW,
                });
                Ok(State::Invited(id))
            }
            Request::Join(id) => {
                let (mut ticket, state) = self.status(id).ok_or(Refusal::Denied)?;
                if !ticket.allows_join(sign_in, id) {
                    return Err(Refusal::Denied);
                }
                if state != State::Invited(id) {
                    return ticket
                        .visible(sign_in, id)
                        .then_some(state)
                        .ok_or(Refusal::Denied);
                }
                let session =
                    InteractiveSession::observe(sign_in.session).map_err(|_| Refusal::Denied)?;
                let waiting = self.waiting.take().ok_or(Refusal::Denied)?;
                if Instant::now() >= waiting.expires || waiting.session.require_current().is_err() {
                    self.finish(ticket, State::Failed);
                    return Err(Refusal::Denied);
                }
                ticket.recipient = Some(sign_in);
                self.spawn(ticket, move |cancelled| {
                    run(
                        (waiting.owner, waiting.session),
                        Some((caller, session)),
                        ticket.scope,
                        None,
                        cancelled,
                    )
                })
            }
            Request::Status(id) => self
                .status(id)
                .filter(|(ticket, _)| ticket.visible(sign_in, id))
                .map(|(_, state)| state)
                .ok_or(Refusal::Denied),
        }
    }

    fn spawn(
        &mut self,
        ticket: Ticket,
        run: impl FnOnce(&AtomicBool) -> Result<bool, Error> + Send + 'static,
    ) -> Result<State, Refusal> {
        let cancelled = Arc::new(AtomicBool::new(false));
        let worker_cancelled = Arc::clone(&cancelled);
        let worker = thread::Builder::new()
            .name("local-sharing".into())
            .spawn(move || match run(&worker_cancelled) {
                Ok(true) if ticket.change == Some(ShareChange::ReinstateHosted) => {
                    State::Reinstated
                }
                Ok(true) if ticket.change == Some(ShareChange::OfferProtected) => State::Offered,
                Ok(true) if ticket.change.is_some() => State::Removed,
                Ok(true) => State::Shared,
                Ok(false) => State::Declined,
                Err(Error::Unconfirmed) => State::Unconfirmed,
                Err(Error::Failed) => State::Failed,
            });
        match worker {
            Ok(worker) => {
                self.active = Some(Job {
                    ticket,
                    cancelled,
                    worker,
                });
                Ok(State::Pending(ticket.id))
            }
            Err(_) => {
                self.finish(ticket, State::Failed);
                Err(Refusal::Unavailable)
            }
        }
    }

    pub(in crate::host::broker) fn cancel(&mut self, scope: super::super::IntakeScope) {
        let affected =
            |sign_in: SignIn| scope.matches(sign_in.principal, sign_in.logon, sign_in.session);
        if let Some(waiting) = self
            .waiting
            .take_if(|waiting| affected(waiting.ticket.owner))
        {
            self.finish(waiting.ticket, State::Failed);
        }
        if let Some(job) = &self.active
            && (affected(job.ticket.owner) || job.ticket.recipient.is_some_and(affected))
        {
            job.cancelled.store(true, Ordering::Release);
        }
    }

    pub(in crate::host::broker) fn take_worker(self) -> Option<JoinHandle<State>> {
        self.active.map(|job| job.worker)
    }

    fn status(&self, id: RequestId) -> Option<(Ticket, State)> {
        if let Some(waiting) = self
            .waiting
            .as_ref()
            .filter(|waiting| waiting.ticket.id == id)
        {
            return Some((waiting.ticket, State::Invited(id)));
        }
        if let Some(job) = self.active.as_ref().filter(|job| job.ticket.id == id) {
            return Some((job.ticket, State::Pending(id)));
        }
        self.completed
            .iter()
            .find(|entry| entry.ticket.id == id)
            .map(|entry| (entry.ticket, entry.state))
    }

    fn finish(&mut self, ticket: Ticket, state: State) {
        if self.completed.len() == RESULT_CAPACITY {
            self.completed.pop_front();
        }
        self.completed.push_back(Completion {
            ticket,
            state,
            expires: Instant::now() + RESULT_WINDOW,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vault_protocol::{ResourceId, VaultId, broker::Mode};

    #[test]
    fn the_ticket_allows_only_the_configured_recipient_and_pins_the_joining_sign_in() {
        let owner = SignIn {
            principal: PrincipalId([1; 16]),
            logon: 2,
            session: 3,
        };
        let recipient = SignIn {
            principal: PrincipalId([4; 16]),
            logon: 5,
            session: 3,
        };
        let other_logon = SignIn {
            logon: 6,
            ..recipient
        };
        let other_session = SignIn {
            session: 7,
            ..recipient
        };
        let id = RequestId([8; 16]);
        let mut ticket = Ticket {
            id,
            scope: Invitation {
                vault: VaultId([9; 16]),
                resource: ResourceId([10; 16]),
                recipient: recipient.principal.0,
                mode: Mode::View,
            },
            change: None,
            owner,
            recipient: None,
        };
        assert!(ticket.visible(owner, id));
        assert!(!ticket.visible(recipient, id));
        assert!(!ticket.allows_join(owner, id));
        assert!(!ticket.allows_join(recipient, RequestId([11; 16])));
        assert!(ticket.allows_join(recipient, id));
        assert!(
            !Ticket {
                change: Some(ShareChange::RemoveLocal),
                ..ticket
            }
            .allows_join(recipient, id)
        );
        ticket.recipient = Some(recipient);
        assert!(ticket.visible(recipient, id));
        assert!(ticket.allows_join(recipient, id));
        for wrong_sign_in in [other_logon, other_session] {
            assert!(!ticket.visible(wrong_sign_in, id));
            assert!(!ticket.allows_join(wrong_sign_in, id));
        }
    }
}
