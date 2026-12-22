use super::*;
use sha2::{Digest, Sha256};

/// Restore authority is anchored to one live native mount and a digest of
/// the exact path and sealed roots reviewed by the service.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ProtectedRestoreScope {
    pub(crate) mount: DocumentTarget,
    pub(crate) mount_execution: ExecutionIdentity,
    pub(crate) collection: CollectionIdentity,
    pub(crate) credential: [u8; 16],
    pub(crate) review: [u8; 32],
}

impl ProtectedRestoreScope {
    pub(super) fn bind_challenge(self, nonce: [u8; 32]) -> [u8; 32] {
        self.bind(nonce, b"Mexasafe protected file restore approval v1\0")
    }

    pub(super) fn bind_stop_challenge(self, nonce: [u8; 32]) -> [u8; 32] {
        self.bind(nonce, b"Mexasafe stop protecting folder approval v1\0")
    }

    fn bind(self, nonce: [u8; 32], domain: &[u8]) -> [u8; 32] {
        let mut digest = Sha256::new();
        digest.update(domain);
        digest.update(nonce);
        digest.update(self.mount.session.0);
        digest.update(self.mount.resource.0);
        digest.update(self.collection.vault.0);
        digest.update(self.collection.collection);
        digest.update(self.collection.key_id);
        digest.update(self.review);
        digest.finalize().into()
    }
}

impl Coordinator {
    pub(crate) fn protected_mount_credential(
        &self,
        caller: ExecutionIdentity,
        target: FolderMetadataTarget<'_>,
        collection: CollectionIdentity,
    ) -> Result<[u8; 16], Error> {
        let mut state = self.authority()?;
        state.authorize_folder_metadata(caller, target, self.now())?;
        let record = state
            .sessions
            .get(&target.session)
            .ok_or(Error::UnknownSession)?;
        if record.protected_mount != Some(ProtectedMountState::Mounted(collection)) {
            return Err(Error::Denied(Denied::OutOfScope));
        }
        Ok(record.credential)
    }

    pub(crate) fn begin_protected_restore(
        &self,
        deadline: u64,
        caller: ExecutionIdentity,
        scope: ProtectedRestoreScope,
    ) -> Result<(EnrollmentAttempt, ApprovalCancellation), Error> {
        self.begin_management(
            deadline,
            caller,
            scope.collection.vault,
            ManagementPurpose::ProtectedRestore(scope),
        )
    }

    pub(crate) fn require_protected_restore(
        &self,
        attempt: EnrollmentAttempt,
        caller: ExecutionIdentity,
        scope: ProtectedRestoreScope,
    ) -> Result<(), Error> {
        let mut state = self.authority()?;
        let now = self.now();
        state.require_management(
            attempt,
            ManagementPurpose::ProtectedRestore(scope),
            caller,
            now,
        )?;
        state.authorize_protected_restore(scope, caller, now)
    }

    pub(crate) fn cancel_protected_restore(
        &self,
        attempt: EnrollmentAttempt,
        scope: ProtectedRestoreScope,
    ) -> Result<(), Error> {
        self.cancel_management(attempt, ManagementPurpose::ProtectedRestore(scope))
    }

    pub(crate) fn publish_protected_restore<T, E>(
        &self,
        attempt: EnrollmentAttempt,
        caller: ExecutionIdentity,
        scope: ProtectedRestoreScope,
        assertion: &crate::auth::ledger::DurableAssertion,
        presence: &crate::auth::presence::Observation,
        publish: impl FnOnce() -> Result<T, E>,
    ) -> Result<T, PublishError<E>> {
        let mut state = self.authority().map_err(PublishError::Authority)?;
        let now = self.now();
        state
            .require_management(
                attempt,
                ManagementPurpose::ProtectedRestore(scope),
                caller,
                now,
            )
            .and_then(|()| state.authorize_protected_restore(scope, caller, now))
            .map_err(PublishError::Authority)?;
        let recipient = assertion.recipient();
        if assertion.challenge() != attempt.challenge
            || recipient.vault != scope.collection.vault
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
        let result = publish().map_err(PublishError::Storage);
        drop(state);
        result
    }

    pub(crate) fn begin_stop_protected_folder(
        &self,
        deadline: u64,
        caller: ExecutionIdentity,
        scope: ProtectedRestoreScope,
    ) -> Result<(EnrollmentAttempt, ApprovalCancellation), Error> {
        self.begin_management(
            deadline,
            caller,
            scope.collection.vault,
            ManagementPurpose::StopProtectedFolder(scope),
        )
    }

    pub(crate) fn require_stop_protected_folder(
        &self,
        attempt: EnrollmentAttempt,
        caller: ExecutionIdentity,
        scope: ProtectedRestoreScope,
    ) -> Result<(), Error> {
        let mut state = self.authority()?;
        let now = self.now();
        state.require_management(
            attempt,
            ManagementPurpose::StopProtectedFolder(scope),
            caller,
            now,
        )?;
        state.authorize_stop_protected_folder(scope, caller, now)
    }

    pub(crate) fn cancel_stop_protected_folder(
        &self,
        attempt: EnrollmentAttempt,
        scope: ProtectedRestoreScope,
    ) -> Result<(), Error> {
        self.cancel_management(attempt, ManagementPurpose::StopProtectedFolder(scope))
    }

    pub(crate) fn deliver_stop_protected_folder<T, E>(
        &self,
        attempt: EnrollmentAttempt,
        caller: ExecutionIdentity,
        scope: ProtectedRestoreScope,
        assertion: &crate::auth::ledger::DurableAssertion,
        presence: &crate::auth::presence::Observation,
        deliver: impl FnOnce() -> Result<T, E>,
    ) -> Result<T, PublishError<E>> {
        self.deliver_stop(attempt, caller, scope, assertion, presence, false, deliver)
    }

    /// Deliver the step that removes the folder from protected policy. Like a
    /// policy edit, mark the vault for reload before durable publication, so
    /// the broker's reload can finish and an outcome-unknown commit blocks the
    /// old policy until it does.
    pub(crate) fn retire_stop_protected_folder<T, E>(
        &self,
        attempt: EnrollmentAttempt,
        caller: ExecutionIdentity,
        scope: ProtectedRestoreScope,
        assertion: &crate::auth::ledger::DurableAssertion,
        presence: &crate::auth::presence::Observation,
        deliver: impl FnOnce() -> Result<T, E>,
    ) -> Result<T, PublishError<E>> {
        self.deliver_stop(attempt, caller, scope, assertion, presence, true, deliver)
    }

    #[allow(clippy::too_many_arguments)]
    fn deliver_stop<T, E>(
        &self,
        attempt: EnrollmentAttempt,
        caller: ExecutionIdentity,
        scope: ProtectedRestoreScope,
        assertion: &crate::auth::ledger::DurableAssertion,
        presence: &crate::auth::presence::Observation,
        retire: bool,
        deliver: impl FnOnce() -> Result<T, E>,
    ) -> Result<T, PublishError<E>> {
        let mut state = self.authority().map_err(PublishError::Authority)?;
        let now = self.now();
        state
            .require_management(
                attempt,
                ManagementPurpose::StopProtectedFolder(scope),
                caller,
                now,
            )
            .and_then(|()| state.authorize_stop_protected_folder(scope, caller, now))
            .map_err(PublishError::Authority)?;
        let recipient = assertion.recipient();
        if assertion.challenge() != attempt.challenge
            || recipient.vault != scope.collection.vault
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
        if retire {
            state.protected_policy_reload.insert(scope.collection.vault);
        }
        deliver().map_err(PublishError::Storage)
    }
}

impl Authority {
    pub(super) fn authorize_stop_protected_folder(
        &mut self,
        scope: ProtectedRestoreScope,
        caller: ExecutionIdentity,
        now: u64,
    ) -> Result<(), Error> {
        if !self
            .enrollment_grants
            .contains(&(caller.principal, scope.collection.vault))
        {
            return Err(Error::Denied(Denied::PolicyDenied));
        }
        if scope.mount.session == SessionId([0; 16]) {
            let allowed = caller == scope.mount_execution
                && scope.mount.vault == scope.collection.vault
                && scope.review != [0; 32]
                && [Operation::BrowseMetadata, Operation::Restore]
                    .into_iter()
                    .all(|operation| {
                        policy::allows(
                            &self.grants,
                            Access {
                                principal: caller.principal,
                                vault: scope.collection.vault,
                                resource: scope.mount.resource,
                                operation,
                            },
                        )
                    });
            return allowed
                .then_some(())
                .ok_or(Error::Denied(Denied::PolicyDenied));
        }
        self.authorize_protected_restore(scope, caller, now)
    }

    pub(super) fn authorize_protected_restore(
        &mut self,
        scope: ProtectedRestoreScope,
        caller: ExecutionIdentity,
        now: u64,
    ) -> Result<(), Error> {
        let invalid = Error::Denied(Denied::OutOfScope);
        if !caller.same_sign_in(scope.mount_execution)
            || scope.mount.vault != scope.collection.vault
            || scope.review == [0; 32]
            || !policy::allows(
                &self.grants,
                Access {
                    principal: caller.principal,
                    vault: scope.mount.vault,
                    resource: scope.mount.resource,
                    operation: Operation::Restore,
                },
            )
        {
            return Err(invalid);
        }
        self.authorize_folder_metadata(
            scope.mount_execution,
            FolderMetadataTarget {
                session: scope.mount.session,
                vault: scope.mount.vault,
                resources: &[scope.mount.resource],
            },
            now,
        )?;
        let record = self
            .sessions
            .get(&scope.mount.session)
            .ok_or(Error::UnknownSession)?;
        if record.protected_mount != Some(ProtectedMountState::Mounted(scope.collection))
            || record.credential != scope.credential
            || !record.session.approval().is_some_and(|approval| {
                approval.presence_profile == PresenceProfile::ConnectionMonitored
            })
        {
            return Err(invalid);
        }
        Ok(())
    }
}
