use sha2::{Digest, Sha256};
use vault_protocol::prompt::document_change::ProtectedPolicyChange;

use super::*;

/// The broker derives the review digest from the exact installed policy and its proposed edit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ProtectedPolicyScope {
    pub(crate) vault: VaultId,
    pub(crate) collection: [u8; 16],
    pub(crate) anchor: ResourceId,
    pub(crate) credential: [u8; 16],
    pub(crate) change: ProtectedPolicyChange,
    pub(crate) review: [u8; 32],
}

impl ProtectedPolicyScope {
    pub(super) fn bind_challenge(self, nonce: [u8; 32]) -> [u8; 32] {
        let action = match self.change {
            ProtectedPolicyChange::AddFolder => 1,
            ProtectedPolicyChange::RemoveFolder => 2,
            ProtectedPolicyChange::AddProgram => 3,
            ProtectedPolicyChange::RemoveProgram => 4,
        };
        let mut digest = Sha256::new();
        digest.update(b"Mexasafe protected policy edit v1\0");
        digest.update(nonce);
        digest.update(self.vault.0);
        digest.update(self.collection);
        digest.update(self.anchor.0);
        digest.update(self.credential);
        digest.update([action]);
        digest.update(self.review);
        digest.finalize().into()
    }
}

impl Coordinator {
    pub(crate) fn finish_protected_policy_reload(
        &self,
        vault: VaultId,
        grants: Vec<Grant>,
        setup_grants: BTreeSet<(PrincipalId, VaultId, [u8; 16])>,
    ) -> Result<(), Error> {
        let mut state = self.authority()?;
        if !state.accepting || !state.protected_policy_reload.remove(&vault) {
            return Err(Error::Unavailable);
        }
        state.grants = grants;
        state.setup_grants = setup_grants;
        Ok(())
    }

    pub(crate) fn begin_protected_policy_edit(
        &self,
        deadline: u64,
        caller: ExecutionIdentity,
        scope: ProtectedPolicyScope,
    ) -> Result<(EnrollmentAttempt, ApprovalCancellation), Error> {
        self.begin_management(
            deadline,
            caller,
            scope.vault,
            ManagementPurpose::ProtectedPolicy(scope),
        )
    }

    pub(crate) fn require_protected_policy_edit(
        &self,
        attempt: EnrollmentAttempt,
        caller: ExecutionIdentity,
        scope: ProtectedPolicyScope,
    ) -> Result<(), Error> {
        self.authority()?
            .require_protected_policy_edit(attempt, caller, scope, self.now())
    }

    pub(crate) fn cancel_protected_policy_edit(
        &self,
        attempt: EnrollmentAttempt,
        scope: ProtectedPolicyScope,
    ) -> Result<(), Error> {
        self.cancel_management(attempt, ManagementPurpose::ProtectedPolicy(scope))
    }

    pub(crate) fn publish_protected_policy_edit<T, E>(
        &self,
        attempt: EnrollmentAttempt,
        caller: ExecutionIdentity,
        scope: ProtectedPolicyScope,
        assertion: &crate::auth::ledger::DurableAssertion,
        presence: &crate::auth::presence::Observation,
        publish: impl FnOnce() -> Result<T, E>,
    ) -> Result<T, PublishError<E>> {
        let mut state = self.authority().map_err(PublishError::Authority)?;
        let now = self.now();
        state
            .require_protected_policy_edit(attempt, caller, scope, now)
            .map_err(PublishError::Authority)?;
        let recipient = assertion.recipient();
        if assertion.challenge() != attempt.challenge
            || recipient.vault != scope.vault
            || recipient.principal != caller.principal
            || recipient.kind != RecipientKind::Credential
            || recipient.record_id != scope.credential
            || presence.recipient != recipient
            || presence.session != attempt.session
            || presence.profile != PresenceProfile::ConnectionMonitored
            || presence.valid_until <= now
        {
            return Err(PublishError::Authority(Error::Denied(
                Denied::InvalidApproval,
            )));
        }
        state.management.take();
        // Retire every affected session under authority before durable publication.
        // A failure can leave the commit outcome unknown, so block the old policy either way.
        state.protected_policy_reload.insert(scope.vault);
        for record in state
            .sessions
            .values_mut()
            .filter(|record| record.vault == scope.vault)
        {
            record.revoke(RevokeReason::PolicyChanged);
        }
        publish().map_err(PublishError::Storage)
    }
}

impl Authority {
    fn require_protected_policy_edit(
        &self,
        attempt: EnrollmentAttempt,
        caller: ExecutionIdentity,
        scope: ProtectedPolicyScope,
        now: u64,
    ) -> Result<(), Error> {
        self.require_management(
            attempt,
            ManagementPurpose::ProtectedPolicy(scope),
            caller,
            now,
        )?;
        if !self.authorizes_protected_policy_edit(caller, scope) {
            return Err(Error::Denied(Denied::PolicyDenied));
        }
        Ok(())
    }

    pub(super) fn authorizes_protected_policy_edit(
        &self,
        caller: ExecutionIdentity,
        scope: ProtectedPolicyScope,
    ) -> bool {
        scope.review != [0; 32]
            && scope.credential != [0; 16]
            && !self.protected_policy_reload.contains(&scope.vault)
            && self
                .setup_grants
                .contains(&(caller.principal, scope.vault, scope.collection))
            && self
                .enrollment_grants
                .contains(&(caller.principal, scope.vault))
            && policy::allows(
                &self.grants,
                Access {
                    principal: caller.principal,
                    vault: scope.vault,
                    resource: scope.anchor,
                    operation: Operation::Create,
                },
            )
    }
}
