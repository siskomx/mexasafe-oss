use std::{
    collections::VecDeque,
    io,
    sync::Arc,
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use vault_protocol::{RequestId, broker::Refusal, document::retention::State};

use crate::{
    coordinator::{
        CollectionRestoreScope, DocumentTarget, HistoryMaintenanceSource, HistoryPurgeScope,
        RetentionChangeScope,
    },
    documents::endpoint::{RetentionAction, RetentionSubmission},
    sessions::ExecutionIdentity,
};

use super::{
    Configuration, Runtime, fault,
    provider::retention::{HistoryRequest, RetentionFailure},
};

const RECEIPT_LIMIT: usize = 8;
const APPROVAL_TIME: u64 = 60_000;

#[derive(Clone, Copy, Eq, PartialEq)]
struct Receipt {
    ticket: RequestId,
    owner: ExecutionIdentity,
    source: DocumentTarget,
    action: RetentionAction,
}

impl Receipt {
    fn matches(self, other: Self) -> bool {
        self.ticket == other.ticket && self.owner == other.owner && self.source == other.source
    }

    fn reply(self, request: Self, state: State) -> Result<State, Refusal> {
        if matches!(request.action, RetentionAction::Status(_)) || self.action == request.action {
            Ok(state)
        } else {
            Err(Refusal::Denied)
        }
    }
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
        {
            let Some((receipt, task)) = self.pending.take() else {
                return;
            };
            let state = task.join().unwrap_or(State::Unconfirmed);
            if self.completed.len() == RECEIPT_LIMIT {
                self.completed.pop_front();
            }
            self.completed.push_back((receipt, state));
        }
    }

    pub(super) fn handle(
        &mut self,
        runtime: &Runtime,
        settings: &Configuration,
        submission: RetentionSubmission,
    ) -> Result<State, Refusal> {
        let (launch, interactive) = runtime
            .require_history_worker(&submission)
            .ok_or(Refusal::Denied)?;
        let ticket = match submission.action {
            RetentionAction::Start { .. }
            | RetentionAction::StartPurge { .. }
            | RetentionAction::StartRestore { .. } => submission.id,
            RetentionAction::Status(ticket) => ticket,
        };
        let receipt = Receipt {
            ticket,
            owner: submission.caller,
            source: submission.source,
            action: submission.action,
        };
        if let Some((record, state)) = self
            .completed
            .iter()
            .find(|(record, _)| record.matches(receipt))
        {
            return record.reply(receipt, *state);
        }
        if let Some((record, _)) = self
            .pending
            .as_ref()
            .filter(|(record, _)| record.matches(receipt))
        {
            return record.reply(receipt, State::Pending);
        }
        let collection = match submission.action {
            RetentionAction::Start { collection, .. }
            | RetentionAction::StartPurge { collection, .. }
            | RetentionAction::StartRestore { collection, .. } => collection,
            RetentionAction::Status(_) => return Err(Refusal::Denied),
        };
        if self.pending.is_some() {
            return Err(Refusal::Unavailable);
        }
        let provider = settings
            .history_provider
            .as_ref()
            .ok_or(Refusal::Unavailable)?;
        let enrollment = settings
            .enrollments
            .get(&(submission.caller.principal, collection.vault))
            .copied()
            .ok_or(Refusal::Denied)?;
        let binding = HistoryMaintenanceSource {
            source: submission.source,
            source_execution: submission.caller,
            collection,
            credential: enrollment.credential,
        };
        let request = match (submission.action, submission.retirement) {
            (
                RetentionAction::Start {
                    expected, minimum, ..
                },
                None,
            ) => HistoryRequest::Change(RetentionChangeScope {
                binding,
                expected,
                minimum_revisions: minimum,
            }),
            (
                RetentionAction::StartPurge {
                    review,
                    retain_from,
                    ..
                },
                Some(lease),
            ) => HistoryRequest::Purge(
                HistoryPurgeScope {
                    binding,
                    review,
                    retain_from,
                },
                lease,
            ),
            (
                RetentionAction::StartRestore {
                    current, retained, ..
                },
                None,
            ) => HistoryRequest::Restore(CollectionRestoreScope {
                binding,
                current,
                retained,
            }),
            _ => return Err(Refusal::Denied),
        };
        let launch = launch
            .for_profile(settings.intake_profile)
            .map_err(|_| Refusal::Unavailable)?;
        let authority = runtime.shared_authority();
        let deadline = authority.now().saturating_add(APPROVAL_TIME);
        let provider = Arc::clone(provider);
        let task = thread::Builder::new()
            .name("mexasafe-history-maintenance".into())
            .spawn(move || {
                match provider.maintain_history(
                    &authority,
                    &launch,
                    request,
                    enrollment.presence,
                    interactive,
                    deadline,
                ) {
                    Ok(_) => State::Committed,
                    Err(RetentionFailure::Declined) => State::Declined,
                    Err(RetentionFailure::StaleReview) => State::StaleReview,
                    Err(RetentionFailure::Busy) => State::Busy,
                    Err(RetentionFailure::Unconfirmed) => State::Unconfirmed,
                    Err(RetentionFailure::Denied | RetentionFailure::Unavailable) => State::Failed,
                }
            })
            .map_err(|_| Refusal::Unavailable)?;
        self.pending = Some((receipt, task));
        Ok(State::Pending)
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
