//! Discover scoped files and app profiles without publishing document authority.

use std::{
    thread::JoinHandle,
    time::{Duration, Instant},
};

use vault_protocol::{Operation, ResourceId, VaultId};

use super::InteractiveSession;
use crate::{
    domain::ManagedDocumentGrant,
    ipc::windows::{LaunchIdentity, LaunchIdentityError, ManagedDiscoveryEvidence},
    sessions::ExecutionIdentity,
};

const LOOKUP_WINDOW: Duration = Duration::from_secs(5);
const RESULT_WINDOW: Duration = Duration::from_secs(5);

#[derive(Clone, Eq, PartialEq)]
pub(super) enum Resources {
    Vault,
    File(ResourceId),
    Batch(Vec<ResourceId>),
}

impl Resources {
    fn contains(&self, resource: ResourceId) -> bool {
        match self {
            Self::Vault => true,
            Self::File(id) => *id == resource,
            Self::Batch(ids) => ids.binary_search(&resource).is_ok(),
        }
    }
}

#[derive(Clone, Eq, PartialEq)]
pub(super) struct Target {
    pub(super) vault: VaultId,
    pub(super) resources: Resources,
    pub(super) operation: Operation,
}

impl Target {
    fn covers(&self, target: &Self) -> bool {
        self.vault == target.vault
            && self.operation == target.operation
            && (self.resources == Resources::Vault || self.resources == target.resources)
    }

    fn includes(&self, rule: &ManagedDocumentGrant) -> bool {
        let (vault, resource) = rule.target();
        vault == self.vault
            && self.resources.contains(resource)
            && (rule.operation() == self.operation
                || (self.operation == Operation::View && rule.operation() == Operation::Edit))
    }
}

pub(super) enum Check {
    Ready(Vec<ManagedDocumentGrant>, Instant),
    Waiting,
    Unavailable,
}

struct Scope {
    execution: ExecutionIdentity,
    target: Target,
    interactive: InteractiveSession,
}

impl Scope {
    fn covers(&self, current: ExecutionIdentity, target: &Target) -> bool {
        self.target.covers(target)
            && self.execution.principal == current.principal
            && self.execution.logon == current.logon
            && self.execution.windows_session == current.windows_session
    }
}

struct Pending {
    scope: Scope,
    deadline: Instant,
    lookup: JoinHandle<Result<ManagedDiscoveryEvidence, LaunchIdentityError>>,
}

struct Observed {
    scope: Scope,
    deadline: Instant,
    evidence: Option<ManagedDiscoveryEvidence>,
}

#[derive(Default)]
pub(super) struct Discovery {
    pending: Option<Pending>,
    observed: Option<Observed>,
}

impl Discovery {
    pub(super) fn check(
        &mut self,
        launch: LaunchIdentity,
        target: &Target,
        policy: &[ManagedDocumentGrant],
    ) -> Check {
        let execution = launch.execution();
        if let Some(observed) = &self.observed
            && observed.scope.covers(execution, target)
            && (observed.evidence.is_some() || &observed.scope.target == target)
            && Instant::now() < observed.deadline
        {
            if observed.scope.interactive.require_current().is_err() {
                return Check::Ready(Vec::new(), observed.deadline);
            }
            return observed
                .evidence
                .as_ref()
                .and_then(|evidence| evidence.rules_for(&launch).ok())
                .map_or(Check::Unavailable, |mut rules| {
                    rules.retain(|rule| target.includes(rule));
                    Check::Ready(rules, observed.deadline)
                });
        }
        let account = launch.user_sid();
        let rules: Vec<_> = policy
            .iter()
            .copied()
            .filter(|rule| target.includes(rule) && rule.applies_to(&account, target.vault, None))
            .collect();
        if !rules
            .iter()
            .any(|rule| rule.operation() == target.operation)
        {
            return Check::Ready(Vec::new(), Instant::now());
        }
        if let Some(pending) = &self.pending {
            return if pending.scope.covers(execution, target) {
                Check::Waiting
            } else {
                Check::Unavailable
            };
        }
        let Ok(interactive) = InteractiveSession::observe(execution.windows_session) else {
            return Check::Ready(Vec::new(), Instant::now());
        };
        let deadline = Instant::now() + LOOKUP_WINDOW;
        let Ok(lookup) = launch.inspect_managed_discovery(rules) else {
            return Check::Unavailable;
        };
        self.pending = Some(Pending {
            scope: Scope {
                execution,
                target: target.clone(),
                interactive,
            },
            deadline,
            lookup,
        });
        Check::Waiting
    }

    pub(super) fn collect(&mut self) {
        let now = Instant::now();
        if self
            .observed
            .as_ref()
            .is_some_and(|observed| now >= observed.deadline)
        {
            self.observed.take();
        }
        let Some(pending) = &self.pending else { return };
        if (now >= pending.deadline || pending.lookup.is_finished())
            && let Some(pending) = self.pending.take()
        {
            let evidence = if now < pending.deadline {
                pending.lookup.join().ok().and_then(Result::ok)
            } else {
                None
            };
            self.observed = Some(Observed {
                scope: pending.scope,
                deadline: now + RESULT_WINDOW,
                evidence,
            });
        }
    }

    pub(super) fn cancel(&mut self, intake: super::IntakeScope) {
        let affected = |scope: &Scope| intake.matches_execution(scope.execution);
        if self
            .pending
            .as_ref()
            .is_some_and(|pending| affected(&pending.scope))
        {
            self.pending.take();
        }
        if self
            .observed
            .as_ref()
            .is_some_and(|observed| affected(&observed.scope))
        {
            self.observed.take();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::ManagedDomain;

    #[test]
    fn migrated_folder_lookup_matches_only_its_batch_and_operation() {
        let vault = VaultId([1; 16]);
        let first = ResourceId([2; 16]);
        let second = ResourceId([3; 16]);
        let unrelated = ResourceId([4; 16]);
        let target = Target {
            vault,
            resources: Resources::Batch(vec![first, second]),
            operation: Operation::BrowseMetadata,
        };
        let wide = Target {
            resources: Resources::Vault,
            ..target.clone()
        };
        assert!(wide.covers(&target));
        assert!(!target.covers(&wide));
        assert!(!target.covers(&Target {
            resources: Resources::Batch(vec![first, unrelated]),
            ..target.clone()
        }));
        let group = ManagedDomain::parse("S-1-5-21-1-2-3")
            .unwrap()
            .group("S-1-5-21-1-2-3-1100")
            .unwrap();
        let rule = |vault, resource, operation| {
            ManagedDocumentGrant::new(group, vault, resource, operation).unwrap()
        };
        assert!(target.includes(&rule(vault, first, Operation::BrowseMetadata)));
        assert!(!target.includes(&rule(vault, unrelated, Operation::BrowseMetadata)));
        assert!(!target.includes(&rule(vault, second, Operation::View)));
        assert!(!target.includes(&rule(VaultId([5; 16]), second, Operation::BrowseMetadata)));
    }
}
