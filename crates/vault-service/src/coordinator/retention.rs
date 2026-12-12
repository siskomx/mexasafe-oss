//! Authorize one exact history maintenance action from a live metadata session.

use std::num::NonZeroU64;

use vault_protocol::document::HistoryPermissions;

use crate::auth::{ledger::DurableAssertion, presence::Observation};

use super::{
    ApprovalCancellation, Authority, BTreeMap, CollectionIdentity, Coordinator, Denied,
    DocumentTarget, EnrollmentAttempt, Error, ExecutionIdentity, ManagementPurpose, Operation,
    PresenceProfile, PrincipalId, PublishError, RecipientIdentity, RecipientKind, SessionId,
    VaultId, sqlite,
};

pub(crate) type CollectionHistoryGrants =
    BTreeMap<(PrincipalId, VaultId, [u8; 16], [u8; 16]), HistoryPermissions>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct HistoryMaintenanceSource {
    // The service builds this from the authenticated metadata worker and its
    // collection key, which also supply the scope for the final store change.
    pub source: DocumentTarget,
    pub source_execution: ExecutionIdentity,
    pub collection: CollectionIdentity,
    pub credential: [u8; 16],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct RetentionChangeScope {
    pub binding: HistoryMaintenanceSource,
    pub expected: sqlite::RetentionRule,
    pub minimum_revisions: Option<NonZeroU64>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct HistoryPurgeScope {
    pub binding: HistoryMaintenanceSource,
    pub review: sqlite::HistoryReview,
    pub retain_from: sqlite::Head,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct CollectionRestoreScope {
    pub binding: HistoryMaintenanceSource,
    pub current: sqlite::Head,
    pub retained: sqlite::Head,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum HistoryMaintenanceScope {
    Change(RetentionChangeScope),
    Purge(HistoryPurgeScope),
    Restore(CollectionRestoreScope),
}

impl HistoryMaintenanceScope {
    pub(crate) fn binding(self) -> HistoryMaintenanceSource {
        match self {
            Self::Change(scope) => scope.binding,
            Self::Purge(scope) => scope.binding,
            Self::Restore(scope) => scope.binding,
        }
    }

    fn permitted(self, grant: HistoryPermissions) -> bool {
        match self {
            Self::Change(scope) => {
                grant.change_retention
                    && scope.expected.minimum_revisions != scope.minimum_revisions
                    && scope
                        .minimum_revisions
                        .is_none_or(|minimum| minimum.get() <= i64::MAX as u64)
            }
            Self::Purge(scope) => {
                let first = scope.review.oldest.sequence;
                let current = scope.review.current.sequence;
                let keep = scope.retain_from.sequence;
                grant.purge_history
                    && first > 0
                    && first < keep
                    && keep <= current
                    && current <= i64::MAX as u64
                    && scope
                        .review
                        .rule
                        .minimum_revisions
                        .is_some_and(|minimum| current - keep + 1 >= minimum.get())
            }
            Self::Restore(scope) => {
                grant.restore_collection
                    && scope.retained.sequence > 0
                    && scope.retained.sequence < scope.current.sequence
                    && scope.current.sequence < i64::MAX as u64
                    && scope.retained.root != scope.current.root
            }
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) struct HistoryMaintenanceAttempt {
    attempt: EnrollmentAttempt,
    scope: HistoryMaintenanceScope,
}

impl HistoryMaintenanceAttempt {
    pub(crate) fn session(self) -> SessionId {
        self.attempt.session
    }

    pub(crate) fn challenge(self) -> [u8; 32] {
        self.attempt.challenge
    }

    fn purpose(self) -> ManagementPurpose {
        ManagementPurpose::HistoryMaintenance(self.scope)
    }
}

pub(crate) struct HistoryMaintenanceApproval {
    attempt: HistoryMaintenanceAttempt,
    execution: ExecutionIdentity,
    recipient: RecipientIdentity,
    profile: PresenceProfile,
}

impl Coordinator {
    pub(crate) fn with_history_grants(mut self, grants: CollectionHistoryGrants) -> Self {
        if let Ok(state) = self.state.get_mut() {
            state.history_grants = grants;
        }
        self
    }

    pub(crate) fn begin_history_maintenance(
        &self,
        deadline: u64,
        execution: ExecutionIdentity,
        scope: HistoryMaintenanceScope,
    ) -> Result<(HistoryMaintenanceAttempt, ApprovalCancellation), Error> {
        let (attempt, cancel) = self.begin_management(
            deadline,
            execution,
            scope.binding().collection.vault,
            ManagementPurpose::HistoryMaintenance(scope),
        )?;
        Ok((HistoryMaintenanceAttempt { attempt, scope }, cancel))
    }

    pub(crate) fn require_history_maintenance(
        &self,
        attempt: HistoryMaintenanceAttempt,
        execution: ExecutionIdentity,
    ) -> Result<(), Error> {
        self.authority()?
            .require_history_maintenance(attempt, execution, self.now())
            .map(|_| ())
    }

    pub(crate) fn cancel_history_maintenance(
        &self,
        attempt: HistoryMaintenanceAttempt,
    ) -> Result<(), Error> {
        self.cancel_management(attempt.attempt, attempt.purpose())
    }

    pub(crate) fn verify_history_maintenance(
        &self,
        attempt: HistoryMaintenanceAttempt,
        execution: ExecutionIdentity,
        assertion: &DurableAssertion,
        presence: &Observation,
    ) -> Result<HistoryMaintenanceApproval, Error> {
        let mut state = self.authority()?;
        let now = self.now();
        let profile = state.require_history_maintenance(attempt, execution, now)?;
        let binding = attempt.scope.binding();
        let recipient = assertion.recipient();
        if assertion.challenge() != attempt.challenge()
            || recipient.vault != binding.collection.vault
            || recipient.principal != execution.principal
            || recipient.kind != RecipientKind::Credential
            || recipient.record_id != binding.credential
            || presence.recipient != recipient
            || presence.session != attempt.session()
            || presence.profile != profile
            || presence.valid_until <= now
        {
            return Err(Error::Denied(Denied::InvalidApproval));
        }

        Ok(HistoryMaintenanceApproval {
            attempt,
            execution,
            recipient,
            profile,
        })
    }

    pub(crate) fn commit_retention_change(
        &self,
        approval: HistoryMaintenanceApproval,
        change: sqlite::PreparedRetentionChange<'_>,
        presence: &Observation,
    ) -> Result<sqlite::RetentionRule, PublishError<sqlite::Error>> {
        let (collection, expected, minimum_revisions) = change.scope();
        let mut binding = approval.attempt.scope.binding();
        binding.collection = collection;
        self.publish_history_maintenance(
            approval,
            HistoryMaintenanceScope::Change(RetentionChangeScope {
                binding,
                expected,
                minimum_revisions,
            }),
            presence,
            || change.publish(),
        )
    }

    /// The caller must hold exclusive collection access through publication.
    pub(crate) fn commit_history_purge(
        &self,
        approval: HistoryMaintenanceApproval,
        change: sqlite::PreparedHistoryRetirement<'_>,
        presence: &Observation,
    ) -> Result<sqlite::Reclaimed, PublishError<sqlite::Error>> {
        let (collection, review, retain_from) = change.scope();
        let mut binding = approval.attempt.scope.binding();
        binding.collection = collection;
        self.publish_history_maintenance(
            approval,
            HistoryMaintenanceScope::Purge(HistoryPurgeScope {
                binding,
                review,
                retain_from,
            }),
            presence,
            || change.publish(),
        )
    }

    pub(crate) fn commit_collection_restore(
        &self,
        approval: HistoryMaintenanceApproval,
        change: sqlite::PreparedCollectionRestore<'_>,
        presence: &Observation,
    ) -> Result<sqlite::Head, PublishError<sqlite::Error>> {
        let (collection, current, retained) = change.scope();
        let mut binding = approval.attempt.scope.binding();
        binding.collection = collection;
        self.publish_history_maintenance(
            approval,
            HistoryMaintenanceScope::Restore(CollectionRestoreScope {
                binding,
                current,
                retained,
            }),
            presence,
            || change.publish(),
        )
    }

    /// Consume the one-shot approval under the same lock as source revocation.
    fn publish_history_maintenance<T>(
        &self,
        approval: HistoryMaintenanceApproval,
        staged: HistoryMaintenanceScope,
        presence: &Observation,
        publish: impl FnOnce() -> Result<T, sqlite::Error>,
    ) -> Result<T, PublishError<sqlite::Error>> {
        let mut state = self.authority().map_err(PublishError::Authority)?;
        let now = self.now();
        let profile = state
            .require_history_maintenance(approval.attempt, approval.execution, now)
            .map_err(PublishError::Authority)?;
        if now >= presence.valid_until
            || presence.recipient != approval.recipient
            || presence.session != approval.attempt.session()
            || presence.profile != approval.profile
            || profile != approval.profile
            || staged != approval.attempt.scope
        {
            return Err(PublishError::Authority(Error::Denied(
                Denied::InvalidApproval,
            )));
        }
        state.management.take();
        let result = publish().map_err(PublishError::Storage);
        drop(state);
        result
    }
}

impl Authority {
    fn require_history_maintenance(
        &mut self,
        attempt: HistoryMaintenanceAttempt,
        execution: ExecutionIdentity,
        now: u64,
    ) -> Result<PresenceProfile, Error> {
        self.require_management(attempt.attempt, attempt.purpose(), execution, now)?;
        self.authorize_history_maintenance(attempt.scope, execution, now)
    }

    pub(super) fn authorize_history_maintenance(
        &mut self,
        scope: HistoryMaintenanceScope,
        execution: ExecutionIdentity,
        now: u64,
    ) -> Result<PresenceProfile, Error> {
        let binding = scope.binding();
        let collection = binding.collection;
        let grant = (
            execution.principal,
            collection.vault,
            collection.collection,
            collection.key_id,
        );
        if !execution.same_sign_in(binding.source_execution)
            || binding.source.vault != collection.vault
            || !self
                .history_grants
                .get(&grant)
                .is_some_and(|grant| scope.permitted(*grant))
        {
            return Err(Error::Denied(Denied::OutOfScope));
        }

        self.authorize_resource(
            binding.source_execution,
            binding.source,
            Operation::BrowseMetadata,
            now,
        )?;
        let record = self
            .sessions
            .get(&binding.source.session)
            .ok_or(Error::UnknownSession)?;
        let approval = record
            .session
            .approval()
            .ok_or(Error::Denied(Denied::Inactive))?;
        if record.folder_metadata
            || record.sensitive.is_some()
            || approval.operations != [Operation::BrowseMetadata]
            || approval.credential != binding.credential
        {
            return Err(Error::Denied(Denied::OutOfScope));
        }
        Ok(approval.presence_profile)
    }
}
