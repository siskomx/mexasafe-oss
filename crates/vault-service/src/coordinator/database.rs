//! Authorize bounded calls and order final database effects with revocation.

use vault_core::policy::PrincipalId;
use vault_protocol::{Operation, database::Access};

use super::{
    ApprovalCancellation, ApprovalIntent, AuthenticationAttempt, AuthenticationEvidence,
    AuthenticationScope, Coordinator, Denied, DocumentTarget, Error, ExecutionIdentity,
    PublishError, RevokeReason, SetupAttempt, SetupScope,
};

const MAX_CALLS_PER_APPROVAL: u16 = 64;

#[derive(Clone, Copy)]
pub(crate) enum DatabaseAccess {
    Read,
    Write,
    Create,
    Update,
    Delete,
    Backup,
    Restore,
}

impl DatabaseAccess {
    fn operation(self) -> Operation {
        match self {
            Self::Read => Operation::DatabaseRead,
            Self::Write => Operation::DatabaseWrite,
            Self::Create => Operation::DatabaseCreate,
            Self::Update => Operation::DatabaseUpdate,
            Self::Delete => Operation::DatabaseDelete,
            Self::Backup => Operation::DatabaseBackup,
            Self::Restore => Operation::DatabaseRestore,
        }
    }
}

impl Coordinator {
    /// List only opaque IDs whose grant and configured route support the
    /// requested database permissions. Opening still requires approval.
    #[cfg(any(windows, test))]
    pub(crate) fn database_resource_grants(
        &self,
        principal: PrincipalId,
        request: vault_protocol::broker::resources::Request,
        access: Access,
        configured: impl Fn(vault_protocol::ResourceId) -> bool,
    ) -> Result<vault_protocol::broker::resources::Page, Error> {
        use std::collections::BTreeSet;
        use vault_core::policy::{self, Access as GrantAccess};
        use vault_protocol::{
            ResourceId,
            broker::resources::{Entry, PAGE_LIMIT, Page},
        };

        let state = self.authority()?;
        if !state.accepting {
            return Err(Error::Unavailable);
        }
        let after = request.after.unwrap_or(ResourceId([0; 16]));
        let (first, rest) = access
            .operations()
            .split_first()
            .expect("access has an operation");
        let mut page = BTreeSet::new();
        for grant in policy::scope_grants(&state.grants, principal, request.vault, *first) {
            for &resource in grant.resources.iter().filter(|&&resource| resource > after) {
                if rest.iter().all(|&operation| {
                    policy::allows(
                        &state.grants,
                        GrantAccess {
                            principal,
                            vault: request.vault,
                            resource,
                            operation,
                        },
                    )
                }) && configured(resource)
                {
                    page.insert(resource);
                    if page.len() > PAGE_LIMIT + 1 {
                        page.pop_last();
                    }
                }
            }
        }
        let more = page.len() > PAGE_LIMIT;
        let entries = page
            .into_iter()
            .take(PAGE_LIMIT)
            .map(|resource| Entry {
                resource,
                edit_granted: false,
            })
            .collect();
        Ok(Page { entries, more })
    }

    pub fn with_database_setup_grants(
        mut self,
        grants: impl IntoIterator<Item = (PrincipalId, SetupScope)>,
    ) -> Self {
        self.state
            .get_mut()
            .expect("exclusive coordinator")
            .database_setup_grants = grants
            .into_iter()
            .map(|(operator, scope)| {
                (
                    (
                        operator,
                        scope.collection.vault,
                        scope.collection.collection,
                    ),
                    scope,
                )
            })
            .collect();
        self
    }

    pub fn begin_database_setup(
        &self,
        deadline: u64,
        execution: ExecutionIdentity,
        scope: SetupScope,
    ) -> Result<(SetupAttempt, ApprovalCancellation), Error> {
        self.begin_setup_for(deadline, execution, scope, true)
    }

    /// Start trusted approval for one database with a distinct operation set.
    pub fn begin_database_authentication(
        &self,
        deadline: u64,
        intent: ApprovalIntent,
    ) -> Result<AuthenticationAttempt, Error> {
        if intent.resources.len() != 1 || Access::from_operations(&intent.operations).is_none() {
            return Err(Error::Denied(Denied::InvalidApproval));
        }
        self.begin_scoped_authentication(
            deadline,
            intent,
            &[
                Operation::DatabaseRead,
                Operation::DatabaseWrite,
                Operation::DatabaseCreate,
                Operation::DatabaseUpdate,
                Operation::DatabaseDelete,
                Operation::DatabaseBackup,
                Operation::DatabaseRestore,
            ],
            AuthenticationScope::default(),
        )
    }

    pub(crate) fn validate_database_approval(
        &self,
        target: DocumentTarget,
        evidence: &AuthenticationEvidence,
        access: Access,
    ) -> Result<(), Error> {
        self.validate_initial_approval(target, evidence, None, |operations| {
            Access::from_operations(operations) == Some(access)
        })
        .map(|_| ())
    }

    pub(crate) fn database_access(
        &self,
        caller: ExecutionIdentity,
        target: DocumentTarget,
    ) -> Option<Access> {
        self.with_database_access(caller, target, |access| access)
    }

    /// Keep current authority through delivery of database scope metadata.
    pub(crate) fn with_database_access<T>(
        &self,
        caller: ExecutionIdentity,
        target: DocumentTarget,
        deliver: impl FnOnce(Access) -> T,
    ) -> Option<T> {
        let mut state = self.authority().ok()?;
        let now = self.now();
        let read = state
            .authorize_resource(caller, target, Operation::DatabaseRead, now)
            .is_ok();
        let write = state
            .authorize_resource(caller, target, Operation::DatabaseWrite, now)
            .is_ok();
        let access = match (read, write) {
            (true, true) => Access::ReadWrite,
            (true, false) => Access::Read,
            (false, true) => Access::Write,
            (false, false) => Access::SCOPED_WRITE.into_iter().find(|access| {
                state
                    .authorize_resource(caller, target, access.operations()[0], now)
                    .is_ok()
            })?,
        };
        let result = deliver(access);
        drop(state);
        Some(result)
    }

    /// End only the authenticated caller's current database session. The
    /// bound connector can lock with either of its database operations.
    pub(crate) fn lock_database(
        &self,
        caller: ExecutionIdentity,
        target: DocumentTarget,
    ) -> Result<(), Error> {
        let mut state = self.authority()?;
        let now = self.now();
        if state
            .authorize_resource(caller, target, Operation::DatabaseRead, now)
            .is_err()
            && let Err(denied) =
                state.authorize_resource(caller, target, Operation::DatabaseWrite, now)
        {
            let admitted = Access::SCOPED_WRITE.into_iter().any(|access| {
                state
                    .authorize_resource(caller, target, access.operations()[0], now)
                    .is_ok()
            });
            if !admitted {
                return Err(denied);
            }
        }
        state
            .sessions
            .get_mut(&target.session)
            .ok_or(Error::UnknownSession)?
            .revoke(RevokeReason::UserLocked);
        Ok(())
    }

    pub(crate) fn admit_database_call(
        &self,
        caller: ExecutionIdentity,
        target: DocumentTarget,
        access: DatabaseAccess,
    ) -> Result<(), Error> {
        let mut state = self.authority()?;
        state.authorize_resource(caller, target, access.operation(), self.now())?;
        let record = state
            .sessions
            .get_mut(&target.session)
            .ok_or(Error::UnknownSession)?;
        if record.database_calls >= MAX_CALLS_PER_APPROVAL {
            return Err(Error::Capacity);
        }
        record.database_calls += 1;
        Ok(())
    }

    pub(crate) fn require_database(
        &self,
        caller: ExecutionIdentity,
        target: DocumentTarget,
        access: DatabaseAccess,
    ) -> Result<(), Error> {
        self.authority()?
            .authorize_resource(caller, target, access.operation(), self.now())
    }

    pub(crate) fn deliver_database<T>(
        &self,
        caller: ExecutionIdentity,
        target: DocumentTarget,
        deliver: impl FnOnce() -> T,
    ) -> Result<T, Error> {
        let mut state = self.authority()?;
        state.authorize_resource(caller, target, Operation::DatabaseRead, self.now())?;
        let result = deliver();
        drop(state);
        Ok(result)
    }

    pub(crate) fn publish_database<T, E>(
        &self,
        caller: ExecutionIdentity,
        target: DocumentTarget,
        publish: impl FnOnce() -> Result<T, E>,
    ) -> Result<T, PublishError<E>> {
        let mut state = self.authority().map_err(PublishError::Authority)?;
        state
            .authorize_resource(caller, target, Operation::DatabaseWrite, self.now())
            .map_err(PublishError::Authority)?;
        let result = publish().map_err(PublishError::Storage);
        drop(state);
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vault_core::policy::Grant;
    use vault_protocol::{
        ProfileId, ResourceId, VaultId,
        broker::{OpenCancellation, OpenState, resources::Request},
    };

    #[test]
    fn database_open_cancellation_is_pending_only_and_reports_cleanup() {
        let execution = ExecutionIdentity {
            principal: PrincipalId([1; 16]),
            logon: 1,
            windows_session: 2,
            process_instance: [3; 16],
            profile: ProfileId([4; 16]),
        };
        let vault = VaultId([5; 16]);
        let resource = ResourceId([6; 16]);
        let intent = ApprovalIntent {
            execution,
            vault,
            resources: vec![resource],
            operations: vec![Operation::DatabaseWrite],
            credential: [7; 16],
            presence_profile: crate::sessions::PresenceProfile::ConnectionMonitored,
            expires_at: u64::MAX,
        };
        let authority = Coordinator::new(
            [8; 8],
            2,
            vec![Grant {
                principal: execution.principal,
                vault,
                resources: intent.resources.clone(),
                operations: intent.operations.clone(),
            }],
        );
        let evidence = |challenge| AuthenticationEvidence {
            challenge,
            credential: intent.credential,
            execution,
            presence_profile: intent.presence_profile,
            presence_valid_until: u64::MAX,
        };

        let active = authority
            .begin_database_authentication(u64::MAX, intent.clone())
            .unwrap();
        authority
            .activate(active.session, evidence(active.challenge))
            .unwrap();
        let pending = authority
            .begin_database_authentication(u64::MAX, intent.clone())
            .unwrap();
        let watch = authority.watch_approval(pending, execution).unwrap();
        assert_eq!(
            authority.observed_open_state(pending.session),
            Ok(OpenState::Pending)
        );
        assert_eq!(
            authority.cancel_pending_open(pending.session),
            Ok(OpenCancellation::Canceled)
        );
        assert_eq!(
            watch.wait_timeout(std::time::Duration::ZERO),
            Ok(RevokeReason::UserCanceled)
        );
        assert!(
            authority
                .activate(pending.session, evidence(pending.challenge))
                .is_err()
        );
        assert_eq!(
            authority.observed_open_state(pending.session),
            Ok(OpenState::Revoking)
        );
        authority.finish_cleanup(pending.session).unwrap();
        assert_eq!(
            authority.observed_open_state(pending.session),
            Ok(OpenState::Ended)
        );

        assert_eq!(
            authority.cancel_pending_open(active.session),
            Ok(OpenCancellation::NoLongerPending)
        );
        assert_eq!(
            authority.observed_open_state(active.session),
            Ok(OpenState::Active)
        );
    }

    #[test]
    fn database_discovery_paginates_only_granted_and_configured_resources() {
        let principal = PrincipalId([1; 16]);
        let vault = VaultId([2; 16]);
        let id = |byte| ResourceId([byte; 16]);
        let grant = |resources, operations| Grant {
            principal,
            vault,
            resources,
            operations,
        };
        let authority = Coordinator::new(
            [3; 8],
            1,
            vec![
                grant((1..=20).map(id).collect(), vec![Operation::DatabaseRead]),
                grant(
                    (1..=19).rev().map(id).collect(),
                    vec![Operation::DatabaseWrite],
                ),
                grant(vec![id(21)], vec![Operation::View, Operation::Edit]),
                Grant {
                    principal: PrincipalId([4; 16]),
                    ..grant(vec![id(22)], Access::ReadWrite.operations().to_vec())
                },
                Grant {
                    vault: VaultId([5; 16]),
                    ..grant(vec![id(23)], Access::ReadWrite.operations().to_vec())
                },
            ],
        );
        let list = |after, access| {
            authority
                .database_resource_grants(principal, Request { vault, after }, access, |resource| {
                    resource != id(3)
                })
                .unwrap()
        };
        let first = list(None, Access::ReadWrite);
        assert!(first.more);
        assert_eq!(
            first
                .entries
                .iter()
                .map(|entry| entry.resource)
                .collect::<Vec<_>>(),
            (1..=17)
                .filter(|&byte| byte != 3)
                .map(id)
                .collect::<Vec<_>>()
        );
        assert!(first.entries.iter().all(|entry| !entry.edit_granted));
        let after = first.entries.last().map(|entry| entry.resource);
        let next = list(after, Access::ReadWrite);
        assert!(!next.more);
        assert_eq!(
            next.entries
                .iter()
                .map(|entry| entry.resource)
                .collect::<Vec<_>>(),
            [id(18), id(19)]
        );
        let read = list(after, Access::Read);
        assert!(!read.more);
        assert_eq!(
            read.entries
                .iter()
                .map(|entry| entry.resource)
                .collect::<Vec<_>>(),
            [id(18), id(19), id(20)]
        );
    }
}
