//! One scoped management attempt for the owner and receiving credential.

use vault_core::{
    policy::{self, Access, Grant},
    storage::envelope::{RecipientIdentity, RecipientKind},
};
use vault_protocol::{Operation, ResourceId, SessionId, VaultId, broker::Mode};

use super::{
    ApprovalCancellation, Coordinator, Denied, EnrollmentAttempt, Error, ExecutionIdentity,
    ManagementPurpose, PublishError, RevokeReason, State, new_challenge,
};

/// Exact policy binding for an installed local share.
#[derive(Clone, Copy)]
pub struct ConfiguredShare {
    pub owner_credential: [u8; 16],
    pub recipient_credential: [u8; 16],
    pub mode: Mode,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ShareScope {
    pub owner: RecipientIdentity,
    pub recipient: RecipientIdentity,
    pub resource: ResourceId,
    pub mode: Mode,
}

impl ShareScope {
    pub(super) fn admits_owner(
        self,
        grants: &[Grant],
        vault: VaultId,
        execution: ExecutionIdentity,
    ) -> bool {
        let Self {
            owner,
            recipient,
            resource,
            ..
        } = self;
        owner.vault == vault
            && recipient.vault == vault
            && owner.kind == RecipientKind::Credential
            && recipient.kind == RecipientKind::Credential
            && owner.principal == execution.principal
            && owner.principal != recipient.principal
            && owner.record_id != recipient.record_id
            && owner.record_id != [0; 16]
            && recipient.record_id != [0; 16]
            && owner.key_id != [0; 16]
            && recipient.key_id != [0; 16]
            && resource.0 != [0; 16]
            && policy::allows(
                grants,
                Access {
                    principal: owner.principal,
                    vault,
                    resource,
                    operation: Operation::ManageSharing,
                },
            )
    }

    pub(super) fn includes_credential(self, vault: VaultId, credential: [u8; 16]) -> bool {
        self.owner.vault == vault
            && (self.owner.record_id == credential || self.recipient.record_id == credential)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct SharePurpose {
    pub(super) scope: ShareScope,
    pub(super) recipient_execution: ExecutionIdentity,
    recipient_challenge: [u8; 32],
}

impl SharePurpose {
    pub(super) fn admitted(
        self,
        grants: &[Grant],
        vault: VaultId,
        owner: ExecutionIdentity,
    ) -> bool {
        let ShareScope {
            owner: sender,
            recipient,
            resource,
            mode,
        } = self.scope;
        if !self.scope.admits_owner(grants, vault, owner)
            || recipient.principal != self.recipient_execution.principal
            || self.recipient_execution.windows_session == 0
        {
            return false;
        }
        let allowed = |principal, operation| {
            policy::allows(
                grants,
                Access {
                    principal,
                    vault,
                    resource,
                    operation,
                },
            )
        };
        allowed(sender.principal, Operation::View)
            && (mode != Mode::Edit || allowed(sender.principal, Operation::Edit))
            && allowed(recipient.principal, Operation::View)
            && (allowed(recipient.principal, Operation::Edit) == (mode == Mode::Edit))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ShareAttempt {
    owner: EnrollmentAttempt,
    purpose: SharePurpose,
}

impl ShareAttempt {
    pub fn scope(self) -> ShareScope {
        self.purpose.scope
    }

    pub fn session(self) -> SessionId {
        self.owner.session
    }

    pub fn owner_challenge(self) -> [u8; 32] {
        self.owner.challenge
    }

    pub fn recipient_challenge(self) -> [u8; 32] {
        self.purpose.recipient_challenge
    }

    fn require_recipient(self, recipient: ExecutionIdentity) -> Result<(), Error> {
        if recipient != self.purpose.recipient_execution {
            return Err(Error::Denied(Denied::WrongCaller));
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ShareChange {
    RemoveLocal,
    #[cfg(any(windows, test))]
    RevokeHosted,
    #[cfg(any(windows, test))]
    ReinstateHosted,
    #[cfg(any(windows, test))]
    OfferProtected,
    #[cfg(any(windows, test))]
    RevokeProtected,
}

impl ShareChange {
    pub(crate) fn hosted(self) -> bool {
        self != Self::RemoveLocal
    }

    #[cfg(any(windows, test))]
    pub(crate) fn protected(self) -> bool {
        matches!(self, Self::OfferProtected | Self::RevokeProtected)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ShareRemoval {
    attempt: EnrollmentAttempt,
    scope: ShareScope,
    change: ShareChange,
}

impl ShareRemoval {
    pub fn scope(self) -> ShareScope {
        self.scope
    }

    pub(crate) fn hosted(self) -> bool {
        self.change.hosted()
    }

    #[cfg(any(windows, test))]
    pub(crate) fn change(self) -> ShareChange {
        self.change
    }

    pub fn challenge(self) -> [u8; 32] {
        self.attempt.challenge
    }

    pub fn session(self) -> SessionId {
        self.attempt.session
    }
}

impl Coordinator {
    #[cfg(windows)]
    pub(crate) fn permits_share_review(
        &self,
        owner: ExecutionIdentity,
        vault: VaultId,
        resource: ResourceId,
    ) -> Result<bool, Error> {
        let state = self.authority()?;
        Ok(state.accepting
            && policy::allows(
                &state.grants,
                Access {
                    principal: owner.principal,
                    vault,
                    resource,
                    operation: Operation::ManageSharing,
                },
            ))
    }

    pub fn begin_share_removal(
        &self,
        deadline: u64,
        owner: ExecutionIdentity,
        scope: ShareScope,
    ) -> Result<(ShareRemoval, ApprovalCancellation), Error> {
        self.begin_share_change(deadline, owner, scope, ShareChange::RemoveLocal)
    }

    pub(crate) fn begin_share_change(
        &self,
        deadline: u64,
        owner: ExecutionIdentity,
        scope: ShareScope,
        change: ShareChange,
    ) -> Result<(ShareRemoval, ApprovalCancellation), Error> {
        #[cfg(any(windows, test))]
        let legacy_hosted = change.hosted() && !change.protected();
        #[cfg(not(any(windows, test)))]
        let legacy_hosted = false;
        if legacy_hosted && scope.mode != Mode::View {
            return Err(Error::Denied(Denied::OutOfScope));
        }
        let (attempt, cancellation) = self.begin_management(
            deadline,
            owner,
            scope.owner.vault,
            ManagementPurpose::RemoveShare(scope, change),
        )?;
        Ok((
            ShareRemoval {
                attempt,
                scope,
                change,
            },
            cancellation,
        ))
    }

    pub fn require_share_removal(
        &self,
        removal: ShareRemoval,
        owner: ExecutionIdentity,
    ) -> Result<(), Error> {
        self.authority()?.require_management(
            removal.attempt,
            ManagementPurpose::RemoveShare(removal.scope, removal.change),
            owner,
            self.now(),
        )
    }

    pub fn cancel_share_removal(&self, removal: ShareRemoval) -> Result<(), Error> {
        self.cancel_management(
            removal.attempt,
            ManagementPurpose::RemoveShare(removal.scope, removal.change),
        )
    }

    /// Order share changes, session revocation, and lease activation under
    /// the same authority lock.
    pub(crate) fn commit_share_removal<E>(
        &self,
        removal: ShareRemoval,
        owner: ExecutionIdentity,
        commit: impl FnOnce() -> Result<(), E>,
    ) -> Result<(), PublishError<E>> {
        let mut state = self.authority().map_err(PublishError::Authority)?;
        let ShareScope {
            recipient,
            resource,
            ..
        } = removal.scope;
        state
            .require_management(
                removal.attempt,
                ManagementPurpose::RemoveShare(removal.scope, removal.change),
                owner,
                self.now(),
            )
            .map_err(PublishError::Authority)?;
        state.management.take();
        #[cfg(any(windows, test))]
        if removal.change == ShareChange::ReinstateHosted {
            return commit().map_err(PublishError::Storage);
        }
        if removal.hosted() {
            state.shared_documents.retain(|_, record| {
                !record.hosted()
                    || record.approval.recipient.vault != recipient.vault
                    || record.approval.recipient.principal != recipient.principal
                    || record.approval.resource != resource
            });
            return commit().map_err(PublishError::Storage);
        }
        state.shared_documents.retain(|_, record| {
            record.hosted()
                || record.approval.recipient != recipient
                || record.approval.resource != resource
        });
        let mut affected = Vec::new();
        for record in state.sessions.values_mut() {
            if record.vault == recipient.vault
                && record.credential == recipient.record_id
                && (record.session.covers(resource)
                    || record
                        .authentication
                        .as_ref()
                        .is_some_and(|pending| pending.intent.resources.contains(&resource)))
            {
                let was_open = matches!(
                    record.session.state(),
                    State::Authenticating | State::Active
                );
                record.revoke(RevokeReason::OwnerRevoked);
                if was_open {
                    affected.push(record);
                }
            }
        }
        commit().map_err(PublishError::Storage)?;
        // The existing cancellation happens before the commit. Confirm its cause only after success.
        for record in affected {
            record.session.revoke(RevokeReason::ShareAccessRevoked);
        }
        Ok(())
    }

    /// Open one management slot bound to two verified executions and one file.
    pub fn begin_share(
        &self,
        deadline: u64,
        owner: ExecutionIdentity,
        recipient: ExecutionIdentity,
        scope: ShareScope,
    ) -> Result<(ShareAttempt, ApprovalCancellation), Error> {
        let purpose = SharePurpose {
            scope,
            recipient_execution: recipient,
            recipient_challenge: new_challenge()?,
        };
        let (owner, cancellation) = self.begin_management(
            deadline,
            owner,
            scope.owner.vault,
            ManagementPurpose::Share(purpose),
        )?;
        Ok((ShareAttempt { owner, purpose }, cancellation))
    }

    pub fn require_share(
        &self,
        attempt: ShareAttempt,
        owner: ExecutionIdentity,
        recipient: ExecutionIdentity,
    ) -> Result<(), Error> {
        attempt.require_recipient(recipient)?;
        self.authority()?.require_management(
            attempt.owner,
            ManagementPurpose::Share(attempt.purpose),
            owner,
            self.now(),
        )
    }

    pub fn cancel_share(&self, attempt: ShareAttempt) -> Result<(), Error> {
        self.cancel_management(attempt.owner, ManagementPurpose::Share(attempt.purpose))
    }

    /// Register the one independent cancellation receiver for the receiving
    /// party's pinned prompt. Both receivers expire with the same attempt.
    pub fn observe_share_recipient(
        &self,
        attempt: ShareAttempt,
        owner: ExecutionIdentity,
        recipient: ExecutionIdentity,
    ) -> Result<ApprovalCancellation, Error> {
        attempt.require_recipient(recipient)?;
        let mut state = self.authority()?;
        state.require_management(
            attempt.owner,
            ManagementPurpose::Share(attempt.purpose),
            owner,
            self.now(),
        )?;
        let pending = state.management.as_mut().ok_or(Error::UnknownSession)?;
        if pending.recipient_cancellation.is_some() {
            return Err(Error::Capacity);
        }
        let (send, receive) = super::mpsc::sync_channel(1);
        pending.recipient_cancellation = Some(send);
        Ok(ApprovalCancellation {
            session: attempt.session(),
            receive,
        })
    }

    /// Serialize the trusted ledger's final share commit with revocation.
    /// The caller verifies both hardware assertions against the attempt,
    /// checks live enrollment and stages the transaction before committing.
    pub fn commit_share<T, E>(
        &self,
        attempt: ShareAttempt,
        owner: ExecutionIdentity,
        recipient: ExecutionIdentity,
        commit: impl FnOnce() -> Result<T, E>,
    ) -> Result<T, PublishError<E>> {
        attempt
            .require_recipient(recipient)
            .map_err(PublishError::Authority)?;
        self.commit_management(
            attempt.owner,
            ManagementPurpose::Share(attempt.purpose),
            owner,
            commit,
        )
    }
}
