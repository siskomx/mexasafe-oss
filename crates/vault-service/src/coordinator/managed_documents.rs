//! Short-lived, logon-specific directory observations.

use std::{collections::BTreeMap, sync::Arc};

use super::{
    ApprovalIntent, AuthenticationAttempt, AuthenticationScope, Authority, Coordinator, Denied,
    DocumentGrants, Error, ExecutionIdentity, Grant, Operation, PrincipalId, Record, ResourceId,
    RevokeReason, SessionId, VaultId,
};

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
struct ManagedLogon {
    principal: PrincipalId,
    logon: u64,
    windows_session: u32,
}

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
pub(super) struct ObservationKey {
    logon: ManagedLogon,
    scope: ScopeKey,
}

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
enum ScopeKey {
    Logon,
    File(VaultId, ResourceId),
    // Only a refresh of the same folder selection supersedes its observation.
    #[cfg(any(windows, test))]
    Folder(VaultId, [u8; 32]),
}

enum Scope {
    Logon,
    File(VaultId, ResourceId),
    #[cfg(any(windows, test))]
    Folder(VaultId, Vec<ResourceId>),
}

impl Scope {
    fn key(&self) -> ScopeKey {
        match *self {
            Self::Logon => ScopeKey::Logon,
            Self::File(vault, resource) => ScopeKey::File(vault, resource),
            #[cfg(any(windows, test))]
            Self::Folder(vault, ref resources) => {
                use sha2::{Digest, Sha256};

                let mut hash = Sha256::new();
                for resource in resources {
                    hash.update(resource.0);
                }
                ScopeKey::Folder(vault, hash.finalize().into())
            }
        }
    }

    fn accepts(&self, grant: &Grant) -> bool {
        match self {
            Self::Logon => true,
            Self::File(vault, resource) => {
                grant.vault == *vault && grant.resources.as_slice() == [*resource]
            }
            #[cfg(any(windows, test))]
            Self::Folder(vault, resources) => {
                grant.vault == *vault
                    && grant.operations == [Operation::BrowseMetadata]
                    && matches!(grant.resources.as_slice(), [id] if resources.binary_search(id).is_ok())
            }
        }
    }
}

impl ObservationKey {
    fn supersedes(self, previous: Self) -> bool {
        self.logon == previous.logon
            && (self.scope == ScopeKey::Logon
                || previous.scope == ScopeKey::Logon
                || self.scope == previous.scope)
    }

    #[cfg(windows)]
    pub(super) fn belongs_to(self, execution: ExecutionIdentity) -> bool {
        self.logon.principal == execution.principal
            && self.logon.logon == execution.logon
            && self.logon.windows_session == execution.windows_session
    }

    pub(super) fn windows_session(self) -> u32 {
        self.logon.windows_session
    }
}

#[derive(Clone, Copy)]
pub(super) struct Binding {
    pub(super) key: ObservationKey,
    pub(super) sequence: SessionId,
}

impl Binding {
    pub(super) fn is_file(self, vault: VaultId, resource: ResourceId) -> bool {
        self.key.scope == ScopeKey::File(vault, resource)
    }
}

pub(super) struct Observation {
    pub(super) sequence: SessionId,
    pub(super) valid_until: u64,
    scope: Scope,
    grants: Option<Vec<Grant>>,
}

pub struct PendingManagedDocumentObservation<'a> {
    observation: ManagedDocumentObservation<'a>,
}

/// A single-use observation reservation that can outlive a broker tick.
pub struct ScheduledManagedDocumentObservation {
    authority: Arc<Coordinator>,
    execution: ExecutionIdentity,
    binding: Binding,
}

pub struct ManagedDocumentObservation<'a> {
    pub(super) authority: &'a Coordinator,
    pub(super) execution: ExecutionIdentity,
    pub(super) binding: Binding,
}

impl Coordinator {
    /// Reserve a receipt and challenge while the native lookup is pending.
    /// The slot cannot attach a worker or accept verification in this state.
    #[cfg(test)]
    pub(crate) fn reserve_directory_open(
        &self,
        deadline: u64,
        intent: ApprovalIntent,
    ) -> Result<AuthenticationAttempt, Error> {
        self.reserve_directory_approval(deadline, intent, false, None)
    }

    #[cfg(any(windows, test))]
    pub(crate) fn reserve_directory_approval(
        &self,
        deadline: u64,
        intent: ApprovalIntent,
        folder_metadata: bool,
        folder_source: Option<super::FolderSource>,
    ) -> Result<AuthenticationAttempt, Error> {
        if if folder_metadata {
            !intent.is_folder_metadata()
        } else {
            intent.resources.len() != 1
        } {
            return Err(Error::Denied(Denied::InvalidApproval));
        }
        let allowed: &[Operation] = if intent.is_metadata_only() {
            &[Operation::BrowseMetadata]
        } else if intent.editor_mode().is_some() {
            &[Operation::View, Operation::Edit]
        } else {
            return Err(Error::Denied(Denied::InvalidApproval));
        };
        self.begin_scoped_authentication(
            deadline,
            intent,
            allowed,
            AuthenticationScope {
                folder_metadata,
                folder_source,
                document_grants: DocumentGrants::AwaitingDirectory,
                ..Default::default()
            },
        )
    }

    #[cfg(any(windows, test))]
    pub(crate) fn admit_directory_open(
        &self,
        attempt: AuthenticationAttempt,
        observation: &ManagedDocumentObservation<'_>,
    ) -> Result<(), Error> {
        if !std::ptr::eq(self, observation.authority) {
            return Err(Error::Denied(Denied::WrongCaller));
        }
        let mut state = self.authority()?;
        let now = self.now();
        state.expire_document_authority(now);
        let record = state
            .sessions
            .get(&attempt.session)
            .ok_or(Error::UnknownSession)?;
        let pending = record
            .authentication
            .as_ref()
            .filter(|_| matches!(record.document_grants, DocumentGrants::AwaitingDirectory))
            .ok_or(Error::Denied(Denied::InvalidTransition))?;
        if pending.intent.execution != observation.execution {
            return Err(Error::Denied(Denied::WrongCaller));
        }
        if !state.accepting
            || pending.challenge != attempt.challenge
            || pending.policy_revision != state.policy_revision
            || now >= pending.deadline
            || now >= pending.intent.expires_at
        {
            return Err(Error::Denied(Denied::InvalidApproval));
        }
        let current = state
            .managed_documents
            .get(&observation.binding.key)
            .filter(|current| current.sequence == observation.binding.sequence)
            .ok_or(Error::Denied(Denied::Inactive))?;
        let matches_batch = match &current.scope {
            Scope::Folder(vault, resources) => {
                record.folder_metadata
                    && *vault == pending.intent.vault
                    && *resources == pending.intent.resources
            }
            _ => !record.folder_metadata,
        };
        if !matches_batch {
            return Err(Error::Denied(Denied::OutOfScope));
        }
        let folder_source = pending.folder_source;
        let preview_source = pending.preview_source;
        let grants = current
            .grants
            .as_deref()
            .ok_or(Error::Denied(Denied::Inactive))?;
        if record.folder_metadata {
            let intent = &pending.intent;
            let principal = intent.execution.principal;
            let vault = intent.vault;
            let (directory, direct): (Vec<_>, Vec<_>) =
                intent.resources.iter().copied().partition(|&resource| {
                    !folder_metadata_allowed(principal, vault, resource, &state.grants)
                });
            if directory.is_empty()
                || !directory
                    .into_iter()
                    .all(|resource| folder_metadata_allowed(principal, vault, resource, grants))
            {
                return Err(Error::Denied(Denied::PolicyDenied));
            }
            if !direct.is_empty() {
                let direct = Grant {
                    principal,
                    vault,
                    resources: direct,
                    operations: vec![Operation::BrowseMetadata],
                };
                // Only project metadata for the exact selected files. Replacing
                // policy clears observations and revokes their attached approvals.
                state
                    .managed_documents
                    .get_mut(&observation.binding.key)
                    .and_then(|current| current.grants.as_mut())
                    .ok_or(Error::Denied(Denied::Inactive))?
                    .push(direct);
            }
        } else if !pending.intent.granted_by(grants) {
            return Err(Error::Denied(Denied::PolicyDenied));
        }
        state.authorize_pending_sources(None, folder_source, preview_source, now)?;
        state
            .sessions
            .get_mut(&attempt.session)
            .ok_or(Error::UnknownSession)?
            .document_grants = DocumentGrants::Managed(observation.binding);
        Ok(())
    }

    #[cfg(any(windows, test))]
    pub(crate) fn folder_directory_requirements(
        &self,
        principal: PrincipalId,
        vault: VaultId,
        resources: &[ResourceId],
    ) -> Result<Vec<ResourceId>, Error> {
        let state = self.authority()?;
        if !state.accepting {
            return Err(Error::Unavailable);
        }
        if !super::valid_folder_resources(resources) {
            return Err(Error::Denied(Denied::InvalidApproval));
        }
        Ok(resources
            .iter()
            .copied()
            .filter(|&resource| !folder_metadata_allowed(principal, vault, resource, &state.grants))
            .collect())
    }

    #[cfg(windows)]
    pub(crate) fn first_direct_folder_grant(
        &self,
        principal: PrincipalId,
        vault: VaultId,
        candidates: impl IntoIterator<Item = ResourceId>,
    ) -> Result<Option<ResourceId>, Error> {
        let state = self.authority()?;
        if !state.accepting {
            return Err(Error::Unavailable);
        }
        Ok(candidates
            .into_iter()
            .find(|&resource| folder_metadata_allowed(principal, vault, resource, &state.grants)))
    }

    /// Reserve before starting an out-of-thread lookup. Lifecycle and
    /// policy changes can invalidate the reservation while lookup runs.
    pub fn schedule_managed_document_observation(
        self: &Arc<Self>,
        execution: ExecutionIdentity,
        valid_until: u64,
    ) -> Result<ScheduledManagedDocumentObservation, Error> {
        self.schedule_managed_observation(execution, Scope::Logon, valid_until)
    }

    /// Reserve a refresh for one exact file in this Windows logon.
    pub fn schedule_managed_document_observation_for_file(
        self: &Arc<Self>,
        execution: ExecutionIdentity,
        vault: VaultId,
        resource: ResourceId,
        valid_until: u64,
    ) -> Result<ScheduledManagedDocumentObservation, Error> {
        if vault.0 == [0; 16] || resource.0 == [0; 16] {
            return Err(Error::Denied(Denied::InvalidApproval));
        }
        self.schedule_managed_observation(execution, Scope::File(vault, resource), valid_until)
    }

    #[cfg(any(windows, test))]
    pub(crate) fn schedule_managed_folder_observation(
        self: &Arc<Self>,
        intent: &ApprovalIntent,
    ) -> Result<ScheduledManagedDocumentObservation, Error> {
        if !intent.is_folder_metadata() || intent.vault.0 == [0; 16] {
            return Err(Error::Denied(Denied::InvalidApproval));
        }
        self.schedule_managed_observation(
            intent.execution,
            Scope::Folder(intent.vault, intent.resources.clone()),
            intent.expires_at,
        )
    }

    fn schedule_managed_observation(
        self: &Arc<Self>,
        execution: ExecutionIdentity,
        scope: Scope,
        valid_until: u64,
    ) -> Result<ScheduledManagedDocumentObservation, Error> {
        let pending = self.begin_managed_observation(execution, scope, valid_until)?;
        Ok(ScheduledManagedDocumentObservation {
            authority: Arc::clone(self),
            execution,
            binding: pending.observation.binding,
        })
    }

    /// Bind a local open to the directory result for the exact approved execution.
    pub fn begin_managed_document_authentication(
        &self,
        deadline: u64,
        intent: ApprovalIntent,
        observation: &ManagedDocumentObservation<'_>,
    ) -> Result<AuthenticationAttempt, Error> {
        if !std::ptr::eq(self, observation.authority) || intent.execution != observation.execution {
            return Err(Error::Denied(Denied::WrongCaller));
        }
        if intent.resources.len() != 1 || !intent.operations.contains(&Operation::View) {
            return Err(Error::Denied(Denied::InvalidApproval));
        }
        self.begin_scoped_authentication(
            deadline,
            intent,
            &[Operation::View, Operation::Edit],
            AuthenticationScope {
                document_grants: DocumentGrants::Managed(observation.binding),
                ..Default::default()
            },
        )
    }

    /// Begin refresh for the exact logon of a verified request token.
    /// A failed or abandoned refresh leaves that logon's directory grants
    /// withdrawn. Direct grants and other logons keep their authority.
    pub fn begin_managed_document_observation(
        &self,
        execution: ExecutionIdentity,
        valid_until: u64,
    ) -> Result<PendingManagedDocumentObservation<'_>, Error> {
        self.begin_managed_observation(execution, Scope::Logon, valid_until)
    }

    fn begin_managed_observation(
        &self,
        execution: ExecutionIdentity,
        scope: Scope,
        valid_until: u64,
    ) -> Result<PendingManagedDocumentObservation<'_>, Error> {
        let mut state = self.authority()?;
        let now = self.now();
        if !state.accepting
            || valid_until <= now
            || execution.logon == 0
            || execution.windows_session == 0
            || execution.principal.0 == [0; 16]
        {
            return Err(Error::Denied(Denied::InvalidApproval));
        }
        state.expire_document_authority(now);
        let key = ObservationKey {
            logon: ManagedLogon {
                principal: execution.principal,
                logon: execution.logon,
                windows_session: execution.windows_session,
            },
            scope: scope.key(),
        };
        if state.managed_documents.len() >= self.capacity
            && !state
                .managed_documents
                .keys()
                .any(|&previous| key.supersedes(previous))
        {
            return Err(Error::Capacity);
        }
        let sequence = state.next_id(self.epoch)?;
        state
            .managed_documents
            .retain(|&previous, _| !key.supersedes(previous));
        state.managed_documents.insert(
            key,
            Observation {
                sequence,
                valid_until,
                scope,
                grants: None,
            },
        );
        state.expire_document_authority(now);
        Ok(PendingManagedDocumentObservation {
            observation: ManagedDocumentObservation {
                authority: self,
                execution,
                binding: Binding { key, sequence },
            },
        })
    }
}

#[cfg(any(windows, test))]
fn folder_metadata_allowed(
    principal: PrincipalId,
    vault: VaultId,
    resource: ResourceId,
    grants: &[Grant],
) -> bool {
    super::policy::allows(
        grants,
        super::Access {
            principal,
            vault,
            resource,
            operation: Operation::BrowseMetadata,
        },
    )
}

impl<'a> PendingManagedDocumentObservation<'a> {
    /// The caller supplies the result of the trusted token and directory check.
    pub fn complete(self, grants: Vec<Grant>) -> Result<ManagedDocumentObservation<'a>, Error> {
        let observation = self.observation;
        observation.publish(grants)?;
        Ok(observation)
    }
}

impl ScheduledManagedDocumentObservation {
    /// Publish a trusted lookup result on the broker thread, then hand its
    /// exact execution binding to the next admission step.
    pub fn complete<T>(
        self,
        grants: Vec<Grant>,
        use_observation: impl FnOnce(&ManagedDocumentObservation<'_>) -> T,
    ) -> Result<T, Error> {
        let observation = ManagedDocumentObservation {
            authority: &self.authority,
            execution: self.execution,
            binding: self.binding,
        };
        observation.publish(grants)?;
        Ok(use_observation(&observation))
    }
}

impl ManagedDocumentObservation<'_> {
    fn publish(&self, grants: Vec<Grant>) -> Result<(), Error> {
        let mut state = self.authority.authority()?;
        state.expire_document_authority(self.authority.now());
        let binding = self.binding;
        let current = state
            .managed_documents
            .get_mut(&binding.key)
            .filter(|current| current.sequence == binding.sequence)
            .ok_or(Error::Denied(Denied::Inactive))?;
        if grants.iter().any(|grant| {
            grant.principal != binding.key.logon.principal
                || !current.scope.accepts(grant)
                || grant.operations.iter().any(|operation| {
                    !matches!(
                        operation,
                        Operation::BrowseMetadata | Operation::View | Operation::Edit
                    )
                })
        }) {
            return Err(Error::Denied(Denied::InvalidApproval));
        }
        current.grants = Some(grants);
        Ok(())
    }
}

impl Authority {
    pub(super) fn managed_document_grants(&self, binding: Binding) -> Option<&[Grant]> {
        self.managed_documents
            .get(&binding.key)
            .filter(|observation| observation.sequence == binding.sequence)
            .and_then(|observation| observation.grants.as_deref())
    }
}

impl Record {
    pub(super) fn current_grants<'a>(
        &mut self,
        direct: &'a [Grant],
        observations: &'a BTreeMap<ObservationKey, Observation>,
        now: u64,
    ) -> &'a [Grant] {
        if !self.check_shared_host() {
            return &[];
        }
        let binding = match self.document_grants {
            DocumentGrants::Direct => return direct,
            #[cfg(any(windows, test))]
            DocumentGrants::AwaitingDirectory => return &[],
            DocumentGrants::Managed(binding) => binding,
        };
        if let Some(grants) = observations
            .get(&binding.key)
            .filter(|current| current.sequence == binding.sequence && now < current.valid_until)
            .and_then(|current| current.grants.as_deref())
        {
            return grants;
        }
        self.revoke(RevokeReason::PolicyChanged);
        &[]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        coordinator::{AuthenticationEvidence, DocumentTarget},
        sessions::{PresenceProfile, State},
    };
    use vault_protocol::{ProfileId, ResourceId, VaultId};

    #[test]
    fn resource_discovery_merges_views_without_combining_edit_authority() {
        use vault_protocol::broker::resources::{Entry, Request};

        let principal = PrincipalId([1; 16]);
        let vault = VaultId([2; 16]);
        let resource = |number| ResourceId([number; 16]);
        let grant = |number, operations| Grant {
            principal,
            vault,
            resources: vec![resource(number)],
            operations,
        };
        let authority = Coordinator::new(
            [3; 8],
            1,
            vec![
                grant(1, vec![Operation::View]),
                grant(2, vec![Operation::Edit]),
                grant(3, vec![Operation::View, Operation::Edit]),
            ],
        );
        let directory = [
            grant(1, vec![Operation::Edit]),
            grant(2, vec![Operation::View]),
            grant(3, vec![Operation::View]),
            grant(4, vec![Operation::View, Operation::Edit]),
            grant(5, vec![Operation::BrowseMetadata]),
            Grant {
                principal: PrincipalId([9; 16]),
                ..grant(6, vec![Operation::View])
            },
            Grant {
                vault: VaultId([8; 16]),
                ..grant(7, vec![Operation::View])
            },
        ];
        let request = Request { vault, after: None };
        let page = authority
            .resource_grants_with_directory(principal, request, &directory, Operation::View)
            .unwrap();
        let entry = |number, edit_granted| Entry {
            resource: resource(number),
            edit_granted,
        };
        assert_eq!(
            page.entries,
            [
                entry(1, false),
                entry(2, false),
                entry(3, true),
                entry(4, true)
            ]
        );
        assert!(!page.more);
        assert_eq!(
            authority
                .resource_grants_with_directory(
                    principal,
                    Request {
                        after: Some(resource(2)),
                        ..request
                    },
                    &directory,
                    Operation::View,
                )
                .unwrap()
                .entries,
            [entry(3, true), entry(4, true)]
        );
        assert!(
            authority
                .metadata_resource_grants(principal, request)
                .unwrap()
                .entries
                .is_empty()
        );
        assert_eq!(
            authority
                .resource_grants_with_directory(
                    principal,
                    request,
                    &directory,
                    Operation::BrowseMetadata,
                )
                .unwrap()
                .entries,
            [entry(5, false)]
        );
    }

    #[test]
    fn managed_file_metadata_requires_exact_grant_and_hardware_approval() {
        let authority = Arc::new(Coordinator::new([1; 8], 1, Vec::new()));
        let caller = ExecutionIdentity {
            principal: PrincipalId([2; 16]),
            logon: 3,
            windows_session: 4,
            process_instance: [5; 16],
            profile: ProfileId([6; 16]),
        };
        let vault = VaultId([7; 16]);
        let resource = ResourceId([8; 16]);
        let deadline = authority.now() + 60_000;
        let intent = ApprovalIntent {
            execution: caller,
            vault,
            resources: vec![resource],
            operations: vec![Operation::BrowseMetadata],
            credential: [9; 16],
            presence_profile: PresenceProfile::ConnectionMonitored,
            expires_at: deadline,
        };
        assert!(matches!(
            authority.reserve_directory_open(
                deadline,
                ApprovalIntent {
                    operations: vec![Operation::View, Operation::BrowseMetadata],
                    ..intent.clone()
                },
            ),
            Err(Error::Denied(Denied::InvalidApproval))
        ));
        let attempt = authority
            .reserve_directory_open(deadline, intent.clone())
            .unwrap();
        let target = DocumentTarget {
            session: attempt.session,
            vault,
            resource,
        };
        let lookup = || {
            authority
                .schedule_managed_document_observation(caller, deadline)
                .unwrap()
        };
        let grant = Grant {
            principal: caller.principal,
            vault,
            resources: vec![resource],
            operations: vec![Operation::BrowseMetadata],
        };
        for unrelated in [
            Grant {
                operations: vec![Operation::View],
                ..grant.clone()
            },
            Grant {
                resources: vec![ResourceId([10; 16])],
                ..grant.clone()
            },
        ] {
            assert!(matches!(
                lookup().complete(vec![unrelated], |observation| {
                    authority.admit_directory_open(attempt, observation)
                }),
                Ok(Err(Error::Denied(Denied::PolicyDenied)))
            ));
        }
        lookup()
            .complete(vec![grant], |observation| {
                authority.admit_directory_open(attempt, observation)
            })
            .unwrap()
            .unwrap();
        assert!(
            authority
                .authority()
                .unwrap()
                .authorize_location(caller, target, authority.now())
                .is_err()
        );
        authority
            .activate(
                attempt.session,
                AuthenticationEvidence {
                    challenge: attempt.challenge,
                    credential: intent.credential,
                    execution: caller,
                    presence_profile: intent.presence_profile,
                    presence_valid_until: deadline,
                },
            )
            .unwrap();
        authority
            .authority()
            .unwrap()
            .authorize_location(caller, target, authority.now())
            .unwrap();
        assert!(authority.authorize_view(caller, target).is_err());
    }

    #[test]
    fn managed_folder_requires_approval_for_the_exact_batch() {
        use crate::coordinator::FolderMetadataTarget;

        let authority = Arc::new(Coordinator::new([1; 8], 2, Vec::new()));
        let caller = ExecutionIdentity {
            principal: PrincipalId([2; 16]),
            logon: 3,
            windows_session: 4,
            process_instance: [5; 16],
            profile: ProfileId([6; 16]),
        };
        let vault = VaultId([7; 16]);
        let files = [ResourceId([8; 16]), ResourceId([9; 16])];
        let deadline = authority.now() + 60_000;
        let intent = ApprovalIntent {
            execution: caller,
            vault,
            resources: files.to_vec(),
            operations: vec![Operation::BrowseMetadata],
            credential: [10; 16],
            presence_profile: PresenceProfile::ConnectionMonitored,
            expires_at: deadline,
        };
        let attempt = authority
            .reserve_directory_approval(deadline, intent.clone(), true, None)
            .unwrap();
        let lookup = || {
            authority
                .schedule_managed_folder_observation(&intent)
                .unwrap()
        };
        let admit = |observation: &ManagedDocumentObservation<'_>| {
            authority.admit_directory_open(attempt, observation)
        };
        let grant = |resource| Grant {
            principal: caller.principal,
            vault,
            resources: vec![resource],
            operations: vec![Operation::BrowseMetadata],
        };
        let folder = |resources| FolderMetadataTarget {
            session: attempt.session,
            vault,
            resources,
        };
        let evidence = AuthenticationEvidence {
            challenge: attempt.challenge,
            credential: intent.credential,
            execution: caller,
            presence_profile: intent.presence_profile,
            presence_valid_until: deadline,
        };
        assert!(
            authority
                .validate_folder_metadata_approval(attempt.session, vault, &files, &evidence)
                .is_err()
        );
        assert!(matches!(
            lookup().complete(vec![grant(files[0])], admit),
            Ok(Err(Error::Denied(Denied::PolicyDenied)))
        ));
        assert!(matches!(
            lookup().complete(vec![grant(ResourceId([11; 16]))], admit),
            Err(Error::Denied(Denied::InvalidApproval))
        ));
        lookup()
            .complete(files.into_iter().map(grant).collect(), admit)
            .unwrap()
            .unwrap();
        assert!(
            authority
                .deliver_folder_metadata(caller, folder(&files), || ())
                .is_err()
        );
        authority
            .validate_folder_metadata_approval(attempt.session, vault, &files, &evidence)
            .unwrap();
        authority.activate(attempt.session, evidence).unwrap();
        assert!(
            authority
                .deliver_folder_metadata(caller, folder(&files[..1]), || ())
                .is_err()
        );
        authority
            .schedule_managed_document_observation_for_file(caller, vault, files[0], deadline)
            .unwrap();
        authority
            .deliver_folder_metadata(caller, folder(&files), || ())
            .unwrap();
        assert!(
            authority
                .authorize_view(
                    caller,
                    DocumentTarget {
                        session: attempt.session,
                        vault,
                        resource: files[0],
                    }
                )
                .is_err()
        );
        lookup();
        assert!(
            authority
                .deliver_folder_metadata(caller, folder(&files), || ())
                .is_err()
        );
    }

    #[test]
    fn a_folder_selection_can_use_an_exact_direct_grant_alongside_directory_grants() {
        use crate::coordinator::FolderMetadataTarget;

        let caller = ExecutionIdentity {
            principal: PrincipalId([2; 16]),
            logon: 3,
            windows_session: 4,
            process_instance: [5; 16],
            profile: ProfileId([6; 16]),
        };
        let vault = VaultId([7; 16]);
        let files = [ResourceId([8; 16]), ResourceId([9; 16])];
        let unrelated = ResourceId([10; 16]);
        let grant = |resources, operations| Grant {
            principal: caller.principal,
            vault,
            resources,
            operations,
        };
        let authority = Arc::new(Coordinator::new(
            [1; 8],
            2,
            vec![
                grant(
                    vec![files[0], unrelated],
                    vec![Operation::BrowseMetadata, Operation::View],
                ),
                grant(vec![files[1]], vec![Operation::View]),
            ],
        ));
        let deadline = authority.now() + 60_000;
        let intent = ApprovalIntent {
            execution: caller,
            vault,
            resources: files.to_vec(),
            operations: vec![Operation::BrowseMetadata],
            credential: [11; 16],
            presence_profile: PresenceProfile::ConnectionMonitored,
            expires_at: deadline,
        };
        assert_eq!(
            authority
                .folder_directory_requirements(caller.principal, vault, &files)
                .unwrap(),
            [files[1]]
        );
        assert!(matches!(
            authority.begin_folder_metadata_authentication(deadline, intent.clone()),
            Err(Error::Denied(Denied::PolicyDenied))
        ));
        let attempt = authority
            .reserve_directory_approval(deadline, intent.clone(), true, None)
            .unwrap();
        let lookup = || {
            authority
                .schedule_managed_folder_observation(&intent)
                .unwrap()
        };
        let admit = |observation: &ManagedDocumentObservation<'_>| {
            authority.admit_directory_open(attempt, observation)
        };
        assert!(matches!(
            lookup().complete(Vec::new(), admit),
            Ok(Err(Error::Denied(Denied::PolicyDenied)))
        ));
        lookup()
            .complete(
                vec![grant(vec![files[1]], vec![Operation::BrowseMetadata])],
                admit,
            )
            .unwrap()
            .unwrap();
        authority
            .activate(
                attempt.session,
                AuthenticationEvidence {
                    challenge: attempt.challenge,
                    credential: intent.credential,
                    execution: caller,
                    presence_profile: intent.presence_profile,
                    presence_valid_until: deadline,
                },
            )
            .unwrap();
        let folder = FolderMetadataTarget {
            session: attempt.session,
            vault,
            resources: &files,
        };
        authority
            .deliver_folder_metadata(caller, folder, || ())
            .unwrap();
        assert!(
            authority
                .authorize_view(
                    caller,
                    DocumentTarget {
                        session: attempt.session,
                        vault,
                        resource: files[0],
                    }
                )
                .is_err()
        );
        assert!(
            authority
                .location_version(
                    caller,
                    DocumentTarget {
                        session: attempt.session,
                        vault,
                        resource: unrelated,
                    }
                )
                .is_err()
        );
        authority.replace_policy(Vec::new()).unwrap();
        assert!(
            authority
                .deliver_folder_metadata(caller, folder, || ())
                .is_err()
        );
    }

    #[test]
    fn managed_navigation_requires_the_source_until_the_destination_is_active() {
        use crate::coordinator::{FolderMetadataTarget, FolderSource};

        let source_execution = ExecutionIdentity {
            principal: PrincipalId([2; 16]),
            logon: 3,
            windows_session: 4,
            process_instance: [5; 16],
            profile: ProfileId([6; 16]),
        };
        let destination_execution = ExecutionIdentity {
            process_instance: [7; 16],
            ..source_execution
        };
        let vault = VaultId([8; 16]);
        let source_resource = ResourceId([9; 16]);
        let destination_resource = ResourceId([10; 16]);
        let authority = Arc::new(Coordinator::new([1; 8], 4, Vec::new()));
        let deadline = authority.now() + 60_000;
        let intent = |execution, resource| ApprovalIntent {
            execution,
            vault,
            resources: vec![resource],
            operations: vec![Operation::BrowseMetadata],
            credential: [11; 16],
            presence_profile: PresenceProfile::ConnectionMonitored,
            expires_at: deadline,
        };
        let evidence = |attempt: AuthenticationAttempt, execution| AuthenticationEvidence {
            challenge: attempt.challenge,
            credential: [11; 16],
            execution,
            presence_profile: PresenceProfile::ConnectionMonitored,
            presence_valid_until: deadline,
        };
        let publish = |intent: &ApprovalIntent, attempt| {
            authority
                .schedule_managed_folder_observation(intent)
                .unwrap()
                .complete(
                    vec![Grant {
                        principal: intent.execution.principal,
                        vault,
                        resources: intent.resources.clone(),
                        operations: vec![Operation::BrowseMetadata],
                    }],
                    |observation| authority.admit_directory_open(attempt, observation),
                )
                .unwrap()
        };
        let source_intent = intent(source_execution, source_resource);
        let source = authority
            .reserve_directory_approval(deadline, source_intent.clone(), true, None)
            .unwrap();
        publish(&source_intent, source).unwrap();
        authority
            .activate(source.session, evidence(source, source_execution))
            .unwrap();

        let source_guard = FolderSource {
            target: DocumentTarget {
                session: source.session,
                vault,
                resource: source_resource,
            },
            execution: source_execution,
            version: None,
        };
        let destination_intent = intent(destination_execution, destination_resource);
        let destination = authority
            .reserve_directory_approval(
                deadline,
                destination_intent.clone(),
                true,
                Some(source_guard),
            )
            .unwrap();
        publish(&destination_intent, destination).unwrap();
        authority
            .deliver_folder_metadata(
                source_execution,
                FolderMetadataTarget {
                    session: source.session,
                    vault,
                    resources: &[source_resource],
                },
                || (),
            )
            .unwrap();
        authority
            .validate_worker_attachment(destination.session, destination_execution)
            .unwrap();

        authority
            .revoke(source.session, RevokeReason::UserLocked)
            .unwrap();
        assert!(
            authority
                .activate(
                    destination.session,
                    evidence(destination, destination_execution)
                )
                .is_err()
        );
        assert!(
            authority
                .reserve_directory_approval(deadline, destination_intent, true, Some(source_guard),)
                .is_err()
        );
    }

    #[test]
    fn managed_file_open_from_folder_requires_the_selected_file_and_live_source() {
        use crate::coordinator::FolderSource;

        let source_execution = ExecutionIdentity {
            principal: PrincipalId([2; 16]),
            logon: 3,
            windows_session: 4,
            process_instance: [5; 16],
            profile: ProfileId([6; 16]),
        };
        let destination_execution = ExecutionIdentity {
            process_instance: [7; 16],
            ..source_execution
        };
        let vault = VaultId([8; 16]);
        let resource = ResourceId([9; 16]);
        let credential = [10; 16];
        let grant = |operations| Grant {
            principal: source_execution.principal,
            vault,
            resources: vec![resource],
            operations,
        };
        let authority = Arc::new(Coordinator::new(
            [1; 8],
            3,
            vec![grant(vec![Operation::BrowseMetadata])],
        ));
        let deadline = authority.now() + 60_000;
        let source_intent = ApprovalIntent {
            execution: source_execution,
            vault,
            resources: vec![resource],
            operations: vec![Operation::BrowseMetadata],
            credential,
            presence_profile: PresenceProfile::ConnectionMonitored,
            expires_at: deadline,
        };
        let evidence = |attempt: AuthenticationAttempt, execution| AuthenticationEvidence {
            challenge: attempt.challenge,
            credential,
            execution,
            presence_profile: PresenceProfile::ConnectionMonitored,
            presence_valid_until: deadline,
        };
        let folder = authority
            .begin_folder_metadata_authentication(deadline, source_intent.clone())
            .unwrap();
        authority
            .activate(folder.session, evidence(folder, source_execution))
            .unwrap();
        let source = FolderSource {
            execution: source_execution,
            version: Some(vault_protocol::VersionId([13; 16])),
            target: DocumentTarget {
                session: folder.session,
                vault,
                resource,
            },
        };
        let intent = ApprovalIntent {
            execution: destination_execution,
            operations: vec![Operation::View, Operation::Edit],
            ..source_intent
        };
        assert!(matches!(
            authority.begin_document_authentication_from_folder(
                deadline,
                intent.clone(),
                Some(source)
            ),
            Err(Error::Denied(Denied::PolicyDenied))
        ));
        assert!(matches!(
            authority.reserve_directory_approval(
                deadline,
                ApprovalIntent {
                    resources: vec![ResourceId([11; 16])],
                    ..intent.clone()
                },
                false,
                Some(source),
            ),
            Err(Error::Denied(Denied::OutOfScope))
        ));
        let attempt = authority
            .reserve_directory_approval(deadline, intent, false, Some(source))
            .unwrap();
        let lookup = || {
            authority
                .schedule_managed_document_observation_for_file(
                    destination_execution,
                    vault,
                    resource,
                    deadline,
                )
                .unwrap()
        };
        let admit = |observation: &ManagedDocumentObservation<'_>| {
            authority.admit_directory_open(attempt, observation)
        };
        assert!(matches!(
            lookup().complete(vec![grant(vec![Operation::View])], admit),
            Ok(Err(Error::Denied(Denied::PolicyDenied)))
        ));
        lookup()
            .complete(vec![grant(vec![Operation::View, Operation::Edit])], admit)
            .unwrap()
            .unwrap();
        authority
            .validate_worker_attachment(attempt.session, destination_execution)
            .unwrap();
        assert_eq!(
            authority.validate_document_approval(
                DocumentTarget {
                    session: attempt.session,
                    vault,
                    resource
                },
                &evidence(attempt, destination_execution),
            ),
            Ok(source.version),
        );
        authority
            .revoke(folder.session, RevokeReason::UserLocked)
            .unwrap();
        assert!(
            authority
                .activate(attempt.session, evidence(attempt, destination_execution))
                .is_err()
        );
    }

    #[test]
    fn handoff_keeps_the_source_directory_observation_for_pending_and_active_recipients() {
        use crate::coordinator::HandoffRoute;
        use vault_protocol::{VersionId, broker::Mode, document::Handoff};

        let source = ExecutionIdentity {
            principal: PrincipalId([2; 16]),
            logon: 3,
            windows_session: 4,
            process_instance: [5; 16],
            profile: ProfileId([6; 16]),
        };
        let recipient = ExecutionIdentity {
            process_instance: [7; 16],
            profile: ProfileId([8; 16]),
            ..source
        };
        let vault = VaultId([9; 16]);
        let resource = ResourceId([10; 16]);
        let version = VersionId([11; 16]);
        let authority = Arc::new(Coordinator::new([1; 8], 5, Vec::new()).with_handoff_routes(
            BTreeMap::from([(
                HandoffRoute {
                    vault,
                    resource,
                    source_profile: source.profile,
                    recipient_profile: recipient.profile,
                },
                Mode::Edit,
            )]),
        ));
        let deadline = authority.now() + 60_000;
        let credential = [12; 16];
        let intent = |execution| ApprovalIntent {
            execution,
            vault,
            resources: vec![resource],
            operations: vec![Operation::View],
            credential,
            presence_profile: PresenceProfile::ConnectionMonitored,
            expires_at: deadline,
        };
        let evidence = |attempt: AuthenticationAttempt, execution| AuthenticationEvidence {
            challenge: attempt.challenge,
            credential,
            execution,
            presence_profile: PresenceProfile::ConnectionMonitored,
            presence_valid_until: deadline,
        };
        let observe = || {
            authority
                .schedule_managed_document_observation_for_file(source, vault, resource, deadline)
                .unwrap()
        };
        let source_open = observe()
            .complete(
                vec![Grant {
                    principal: source.principal,
                    vault,
                    resources: vec![resource],
                    operations: vec![Operation::View],
                }],
                |observation| {
                    authority.begin_managed_document_authentication(
                        deadline,
                        intent(source),
                        observation,
                    )
                },
            )
            .unwrap()
            .unwrap();
        authority
            .activate(source_open.session, evidence(source_open, source))
            .unwrap();
        let target = |attempt: AuthenticationAttempt| DocumentTarget {
            session: attempt.session,
            vault,
            resource,
        };
        authority
            .deliver_document(source, target(source_open), version, true, || {
                Ok::<_, ()>(())
            })
            .unwrap()
            .unwrap();
        assert_eq!(
            authority.authorize_handoff_request(
                source,
                target(source_open),
                Handoff {
                    version,
                    recipient: recipient.profile,
                    mode: Mode::View,
                }
            ),
            Ok(deadline)
        );
        let begin = |intent| {
            authority.begin_handoff_authentication(
                deadline,
                intent,
                source_open.session,
                source,
                version,
            )
        };
        assert!(
            begin(ApprovalIntent {
                operations: vec![Operation::View, Operation::Edit],
                ..intent(recipient)
            })
            .is_err()
        );
        assert!(
            begin(intent(ExecutionIdentity {
                logon: recipient.logon + 1,
                ..recipient
            }))
            .is_err()
        );

        let active = begin(intent(recipient)).unwrap();
        assert!(authority.authorize_view(recipient, target(active)).is_err());
        authority
            .activate(active.session, evidence(active, recipient))
            .unwrap();
        assert!(authority.authorize_view(recipient, target(active)).is_ok());
        assert!(authority.authorize_edit(recipient, target(active)).is_err());
        assert_eq!(
            authority.document_version(recipient, target(active)),
            Ok(Some(version))
        );
        let pending = begin(intent(recipient)).unwrap();

        let _replacement = observe();
        assert!(
            authority
                .authorize_view(source, target(source_open))
                .is_err()
        );
        assert!(authority.authorize_view(recipient, target(active)).is_err());
        assert!(
            authority
                .activate(pending.session, evidence(pending, recipient))
                .is_err()
        );
    }

    #[test]
    fn refreshing_one_file_preserves_another_managed_file_in_the_same_logon() {
        let authority = Arc::new(Coordinator::new([1; 8], 3, Vec::new()));
        let caller = ExecutionIdentity {
            principal: PrincipalId([2; 16]),
            logon: 3,
            windows_session: 4,
            process_instance: [5; 16],
            profile: ProfileId([6; 16]),
        };
        let other = ExecutionIdentity {
            process_instance: [7; 16],
            ..caller
        };
        let vault = VaultId([8; 16]);
        let first = ResourceId([9; 16]);
        let second = ResourceId([10; 16]);
        let deadline = authority.now() + 60_000;
        let credential = [11; 16];
        let grant = |resource| Grant {
            principal: caller.principal,
            vault,
            resources: vec![resource],
            operations: vec![Operation::View],
        };
        let schedule = |execution, resource| {
            authority
                .schedule_managed_document_observation_for_file(
                    execution, vault, resource, deadline,
                )
                .unwrap()
        };
        let open = |execution, resource| {
            let intent = ApprovalIntent {
                execution,
                vault,
                resources: vec![resource],
                operations: vec![Operation::View],
                credential,
                presence_profile: PresenceProfile::ConnectionMonitored,
                expires_at: deadline,
            };
            let attempt = schedule(execution, resource)
                .complete(vec![grant(resource)], |observation| {
                    authority.begin_managed_document_authentication(deadline, intent, observation)
                })
                .unwrap()
                .unwrap();
            authority
                .activate(
                    attempt.session,
                    AuthenticationEvidence {
                        challenge: attempt.challenge,
                        credential,
                        execution,
                        presence_profile: PresenceProfile::ConnectionMonitored,
                        presence_valid_until: deadline,
                    },
                )
                .unwrap();
            DocumentTarget {
                session: attempt.session,
                vault,
                resource,
            }
        };
        let first_open = open(caller, first);
        let second_open = open(other, second);
        authority.authorize_view(caller, first_open).unwrap();
        authority.authorize_view(other, second_open).unwrap();

        let refresh = schedule(caller, first);
        assert!(matches!(
            refresh.complete::<()>(vec![grant(first), grant(second)], |_| {
                panic!("scope-mismatched directory result was published")
            }),
            Err(Error::Denied(Denied::InvalidApproval))
        ));
        assert!(authority.authorize_view(caller, first_open).is_err());
        authority.authorize_view(other, second_open).unwrap();
        authority
            .revoke_for_lifecycle(Some(caller.windows_session), RevokeReason::Logoff)
            .unwrap();
        assert!(authority.authorize_view(other, second_open).is_err());
    }

    #[test]
    fn scheduled_lookup_cannot_publish_after_lifecycle_or_replacement() {
        let authority = Arc::new(Coordinator::new([1; 8], 2, Vec::new()));
        let caller = ExecutionIdentity {
            principal: PrincipalId([2; 16]),
            logon: 3,
            windows_session: 4,
            process_instance: [5; 16],
            profile: ProfileId([6; 16]),
        };
        let deadline = authority.now() + 60_000;
        let schedule = |execution| {
            authority
                .schedule_managed_document_observation(execution, deadline)
                .unwrap()
        };
        let previous = schedule(caller);
        let newer = schedule(caller);
        let unaffected = ExecutionIdentity {
            logon: 20,
            windows_session: 21,
            ..caller
        };
        let unaffected_lookup = schedule(unaffected);
        assert!(matches!(
            previous.complete::<()>(Vec::new(), |_| panic!("superseded lookup completed")),
            Err(Error::Denied(Denied::Inactive))
        ));
        authority
            .revoke_for_lifecycle(Some(caller.windows_session), RevokeReason::Logoff)
            .unwrap();
        assert!(matches!(
            newer.complete::<()>(Vec::new(), |_| panic!("logged-off lookup completed")),
            Err(Error::Denied(Denied::Inactive))
        ));
        assert_eq!(
            unaffected_lookup
                .complete(Vec::new(), |observation| {
                    assert!(std::ptr::eq(observation.authority, authority.as_ref()));
                    observation.execution
                })
                .unwrap(),
            unaffected
        );
        let shutdown = schedule(caller);
        authority.shutdown().unwrap();
        assert!(matches!(
            shutdown.complete::<()>(Vec::new(), |_| panic!("stopped service accepted lookup")),
            Err(Error::Denied(Denied::Inactive))
        ));
    }

    #[test]
    fn directory_open_receipt_cannot_attach_or_activate_until_admitted() {
        let authority = Arc::new(Coordinator::new([1; 8], 2, Vec::new()));
        let caller = ExecutionIdentity {
            principal: PrincipalId([2; 16]),
            logon: 3,
            windows_session: 4,
            process_instance: [5; 16],
            profile: ProfileId([6; 16]),
        };
        let deadline = authority.now() + 60_000;
        let vault = VaultId([7; 16]);
        let resource = ResourceId([8; 16]);
        let credential = [9; 16];
        let intent = ApprovalIntent {
            execution: caller,
            vault,
            resources: vec![resource],
            operations: vec![Operation::View],
            credential,
            presence_profile: PresenceProfile::ConnectionMonitored,
            expires_at: deadline,
        };
        let attempt = authority
            .reserve_directory_open(deadline, intent.clone())
            .unwrap();
        let evidence = || AuthenticationEvidence {
            challenge: attempt.challenge,
            credential,
            execution: caller,
            presence_profile: PresenceProfile::ConnectionMonitored,
            presence_valid_until: deadline,
        };
        assert_eq!(
            authority.observed_open_state(attempt.session).unwrap(),
            vault_protocol::broker::OpenState::CheckingDirectory
        );
        assert!(
            authority
                .validate_worker_attachment(attempt.session, caller)
                .is_err()
        );
        assert!(authority.activate(attempt.session, evidence()).is_err());

        let lookup = || {
            authority
                .schedule_managed_document_observation(caller, deadline)
                .unwrap()
        };
        let grant = Grant {
            principal: caller.principal,
            vault,
            resources: vec![resource],
            operations: vec![Operation::View],
        };
        assert!(matches!(
            lookup().complete(Vec::new(), |observation| {
                authority.admit_directory_open(attempt, observation)
            }),
            Ok(Err(Error::Denied(Denied::PolicyDenied)))
        ));
        lookup()
            .complete(vec![grant.clone()], |observation| {
                authority.admit_directory_open(attempt, observation)
            })
            .unwrap()
            .unwrap();
        assert_eq!(
            authority.observed_open_state(attempt.session).unwrap(),
            vault_protocol::broker::OpenState::Pending
        );
        authority
            .validate_worker_attachment(attempt.session, caller)
            .unwrap();
        authority.activate(attempt.session, evidence()).unwrap();
        authority
            .authorize_view(
                caller,
                DocumentTarget {
                    session: attempt.session,
                    vault,
                    resource,
                },
            )
            .unwrap();

        let next = authority.reserve_directory_open(deadline, intent).unwrap();
        let delayed = lookup();
        authority.cancel_pending_open(next.session).unwrap();
        assert!(
            delayed
                .complete(vec![grant], |observation| {
                    authority.admit_directory_open(next, observation)
                })
                .unwrap()
                .is_err()
        );
    }

    #[test]
    fn directory_observation_expires_at_its_bound() {
        let authority = Coordinator::new([1; 8], 1, Vec::new());
        let caller = ExecutionIdentity {
            principal: PrincipalId([2; 16]),
            logon: 3,
            windows_session: 4,
            process_instance: [5; 16],
            profile: ProfileId([6; 16]),
        };
        let deadline = authority.now() + 60_000;
        let vault = VaultId([7; 16]);
        let resource = ResourceId([8; 16]);
        let observation = authority
            .begin_managed_document_observation(caller, deadline)
            .unwrap()
            .complete(vec![Grant {
                principal: caller.principal,
                vault,
                resources: vec![resource],
                operations: vec![Operation::View],
            }])
            .unwrap();
        let credential = [9; 16];
        let attempt = authority
            .begin_managed_document_authentication(
                deadline,
                ApprovalIntent {
                    execution: caller,
                    vault,
                    resources: vec![resource],
                    operations: vec![Operation::View],
                    credential,
                    presence_profile: PresenceProfile::ConnectionMonitored,
                    expires_at: u64::MAX,
                },
                &observation,
            )
            .unwrap();
        authority
            .activate(
                attempt.session,
                AuthenticationEvidence {
                    challenge: attempt.challenge,
                    credential,
                    execution: caller,
                    presence_profile: PresenceProfile::ConnectionMonitored,
                    presence_valid_until: u64::MAX,
                },
            )
            .unwrap();
        let target = DocumentTarget {
            session: attempt.session,
            vault,
            resource,
        };
        let mut state = authority.authority().unwrap();
        state
            .authorize_resource(caller, target, Operation::View, deadline - 1)
            .unwrap();
        assert!(state.managed_document_grants(observation.binding).is_some());
        assert!(matches!(
            state.authorize_resource(caller, target, Operation::View, deadline),
            Err(Error::Denied(Denied::Inactive))
        ));
        assert_eq!(
            state.sessions[&attempt.session].session.state(),
            State::Revoking(RevokeReason::PolicyChanged)
        );
        state.expire_document_authority(deadline);
        assert!(state.managed_document_grants(observation.binding).is_none());
    }
}
