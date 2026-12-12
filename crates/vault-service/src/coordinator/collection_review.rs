//! One fresh assertion authorizes one exact held collection save.

use crate::{
    auth::{ledger::DurableAssertion, presence::Observation},
    documents::HeldCollectionChange,
};

use super::*;

pub(super) struct Review {
    candidate: HeldCollectionChange,
    target: DocumentTarget,
    base: VersionId,
    stage: Stage,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Stage {
    Held,
    Prompt { challenge: [u8; 32], deadline: u64 },
    Approved { deadline: u64 },
    Declined,
}

#[derive(Clone)]
pub(crate) struct Attempt {
    pub(crate) target: DocumentTarget,
    pub(crate) candidate: HeldCollectionChange,
    pub(crate) challenge: [u8; 32],
    pub(crate) deadline: u64,
    pub(crate) intent: ApprovalIntent,
}

impl Review {
    pub(super) fn require_publication(
        &self,
        target: DocumentTarget,
        publication: Option<(VersionId, HeldCollectionChange)>,
        now: u64,
    ) -> Result<(), Error> {
        if self.target == target
            && publication == Some((self.base, self.candidate))
            && matches!(self.stage, Stage::Approved { deadline } if deadline > now)
        {
            Ok(())
        } else {
            Err(Error::Denied(Denied::OutOfScope))
        }
    }
}

impl Coordinator {
    pub(crate) fn hold_collection_save(
        &self,
        caller: ExecutionIdentity,
        target: DocumentTarget,
        base: VersionId,
        candidate: HeldCollectionChange,
    ) -> Result<(), Error> {
        let mut authority = self.authority()?;
        authority.authorize_resource(caller, target, Operation::Edit, self.now())?;
        let record = authority
            .sessions
            .get_mut(&target.session)
            .ok_or(Error::UnknownSession)?;
        record.require_document_version(Some(base))?;
        if record.collection_review.is_some() || candidate.collection.vault != target.vault {
            return Err(Error::Denied(Denied::OutOfScope));
        }
        record.collection_review = Some(Review {
            candidate,
            target,
            base,
            stage: Stage::Held,
        });
        Ok(())
    }

    pub(crate) fn require_collection_save_approval(
        &self,
        caller: ExecutionIdentity,
        target: DocumentTarget,
        base: VersionId,
        candidate: HeldCollectionChange,
    ) -> Result<(), Error> {
        let now = self.now();
        let mut authority = self.authority()?;
        authority.authorize_resource(caller, target, Operation::Edit, now)?;
        let record = authority
            .sessions
            .get(&target.session)
            .ok_or(Error::UnknownSession)?;
        record.require_document_version(Some(base))?;
        record
            .collection_review
            .as_ref()
            .ok_or(Error::Denied(Denied::OutOfScope))?
            .require_publication(target, Some((base, candidate)), now)
    }

    #[cfg(windows)]
    pub(crate) fn begin_collection_review(
        &self,
        session: SessionId,
        caller: ExecutionIdentity,
        window: u64,
    ) -> Result<Option<Attempt>, Error> {
        let mut authority = self.authority()?;
        let Some(target) = authority
            .sessions
            .get(&session)
            .and_then(|record| record.collection_review.as_ref())
            .filter(|review| review.stage == Stage::Held)
            .map(|review| review.target)
        else {
            return Ok(None);
        };
        let now = self.now();
        authority.authorize_resource(caller, target, Operation::Edit, now)?;
        let record = authority
            .sessions
            .get_mut(&session)
            .ok_or(Error::UnknownSession)?;
        let review = record
            .collection_review
            .as_mut()
            .ok_or(Error::Denied(Denied::Inactive))?;
        let approval = record
            .session
            .approval()
            .ok_or(Error::Denied(Denied::Inactive))?;
        let deadline = approval.expires_at.min(now.saturating_add(window));
        if deadline <= now {
            return Err(Error::Denied(Denied::Inactive));
        }
        let challenge = new_challenge()?;
        review.stage = Stage::Prompt {
            challenge,
            deadline,
        };
        Ok(Some(Attempt {
            target,
            candidate: review.candidate,
            challenge,
            deadline,
            intent: ApprovalIntent {
                execution: approval.execution,
                vault: target.vault,
                resources: vec![target.resource],
                operations: approval.operations.clone(),
                credential: approval.credential,
                presence_profile: approval.presence_profile,
                expires_at: approval.expires_at,
            },
        }))
    }

    #[cfg(windows)]
    pub(crate) fn watch_collection_review(
        &self,
        attempt: &Attempt,
    ) -> Result<ApprovalCancellation, Error> {
        let mut authority = self.authority()?;
        let record = authority.pending_collection_review(attempt, self.now())?;
        let (cancel, receive) = mpsc::sync_channel(1);
        if record.approval_cancel.is_some() {
            return Err(Error::Denied(Denied::InvalidTransition));
        }
        record.approval_cancel = Some(cancel);
        Ok(ApprovalCancellation {
            session: attempt.target.session,
            receive,
        })
    }

    #[cfg(windows)]
    pub(crate) fn verify_collection_review(&self, attempt: &Attempt) -> Result<(), Error> {
        self.authority()?
            .pending_collection_review(attempt, self.now())?;
        Ok(())
    }

    #[cfg(windows)]
    pub(crate) fn approve_collection_save(
        &self,
        attempt: &Attempt,
        proof: &DurableAssertion,
        presence: &Observation,
    ) -> Result<(), Error> {
        let mut authority = self.authority()?;
        let now = self.now();
        let record = authority.pending_collection_review(attempt, now)?;
        let recipient = proof.recipient();
        if proof.challenge() != attempt.challenge
            || recipient.kind != RecipientKind::Credential
            || recipient.vault != attempt.target.vault
            || recipient.principal != attempt.intent.execution.principal
            || recipient.record_id != attempt.intent.credential
            || presence.session != attempt.target.session
            || presence.recipient != recipient
            || presence.profile != attempt.intent.presence_profile
            || presence.valid_until <= now
        {
            return Err(Error::Denied(Denied::InvalidApproval));
        }
        let review = record
            .collection_review
            .as_mut()
            .ok_or(Error::Denied(Denied::Inactive))?;
        review.stage = Stage::Approved {
            deadline: attempt.deadline.min(presence.valid_until),
        };
        record.approval_cancel = None;
        Ok(())
    }

    #[cfg(windows)]
    pub(crate) fn decline_collection_review(&self, attempt: &Attempt) {
        if let Ok(mut authority) = self.authority()
            && let Some(record) = authority.sessions.get_mut(&attempt.target.session)
            && let Some(review) = record.collection_review.as_mut()
            && review.stage == attempt.prompt()
        {
            review.stage = Stage::Declined;
            record.approval_cancel = None;
        }
    }
}

#[cfg(windows)]
impl Attempt {
    fn prompt(&self) -> Stage {
        Stage::Prompt {
            challenge: self.challenge,
            deadline: self.deadline,
        }
    }
}

#[cfg(windows)]
impl Authority {
    fn pending_collection_review(
        &mut self,
        attempt: &Attempt,
        now: u64,
    ) -> Result<&mut Record, Error> {
        self.authorize_resource(
            attempt.intent.execution,
            attempt.target,
            Operation::Edit,
            now,
        )?;
        let record = self
            .sessions
            .get_mut(&attempt.target.session)
            .ok_or(Error::UnknownSession)?;
        let review = record
            .collection_review
            .as_ref()
            .ok_or(Error::Denied(Denied::OutOfScope))?;
        record.require_document_version(Some(review.base))?;
        if review.stage != attempt.prompt()
            || review.target != attempt.target
            || review.candidate != attempt.candidate
            || attempt.deadline <= now
        {
            return Err(Error::Denied(Denied::OutOfScope));
        }
        Ok(record)
    }
}
