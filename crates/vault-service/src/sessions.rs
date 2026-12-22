use vault_core::policy::{self, Access, Grant, PrincipalId};
use vault_protocol::{Operation, ProfileId, ResourceId, SessionId, VaultId};

/// Must be resolved by the Windows transport and restricted-process coordinator.
/// A PID, executable path, or client-asserted value cannot establish this identity.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExecutionIdentity {
    pub principal: PrincipalId,
    pub logon: u64,
    pub windows_session: u32,
    pub process_instance: [u8; 16],
    pub profile: ProfileId,
}

#[cfg(windows)]
impl ExecutionIdentity {
    pub(crate) fn same_sign_in(self, other: Self) -> bool {
        self.principal == other.principal
            && self.logon == other.logon
            && self.windows_session == other.windows_session
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PresenceProfile {
    ConnectionMonitored,
    CryptographicallyMonitored,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RevokeReason {
    KeyRemoved,
    PresenceFailed,
    Logoff,
    WorkstationLocked,
    SessionDisconnected,
    SharedHostUnavailable,
    LifecycleUncertain,
    Sleep,
    Expired,
    FolderIdle { minutes: u32 },
    ServiceRestart,
    ServiceStopped,
    OwnerRevoked,
    ShareAccessRevoked,
    UserLocked,
    UserCanceled,
    ExportConsumed,
    RestoreConsumed,
    DeleteConsumed,
    ImportConsumed,
    DocumentRemoved,
    PolicyChanged,
    IsolationFailed,
    VerificationFailed,
    RenewalEnded,
    FolderApprovalCanceled,
    FolderApprovalExpired,
    DocumentIntegrityFailed,
    DocumentSaveUnconfirmed,
    DocumentVersionChanged,
    DocumentDeliveryTimedOut,
    DocumentOverProfileLimit,
    ApplicationLaunchFailed,
    ApplicationDidNotConnect,
    ApplicationModuleUnavailable,
    WorkspaceUnavailable,
    WorkspaceStorageFull,
    HandoffSourceUnavailable,
    KeyMonitoringNeeded,
    CheckpointUnavailable,
    ApplicationChangeRequested,
    FolderImportRequested,
    FolderAppReviewRequested,
    FolderManagementRequested,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum State {
    Locked,
    Authenticating,
    Active,
    Revoking(RevokeReason),
}

/// Monotonic service-clock ticks only. These values must never survive restart.
#[derive(Clone, Debug)]
pub struct Approval {
    pub execution: ExecutionIdentity,
    pub vault: VaultId,
    pub resources: Vec<ResourceId>,
    pub operations: Vec<Operation>,
    pub credential: [u8; 16],
    pub presence_profile: PresenceProfile,
    pub policy_revision: u64,
    pub revocation_generation: u64,
    pub expires_at: u64,
    pub presence_valid_until: u64,
}

#[derive(Debug)]
pub struct Session {
    id: SessionId,
    state: State,
    approval: Option<Approval>,
    last_tick: u64,
    renewal_sequence: u64,
    renewal: Option<Renewal>,
}

/// Internal correlation for a pending verification attempt. The authenticator
/// adapter must bind this attempt to a fresh unpredictable hardware challenge.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Renewal {
    session: SessionId,
    sequence: u64,
    deadline: u64,
}

/// Evidence from the service's verifier and presence adapter.
pub struct VerifiedRenewal<'a> {
    pub credential: [u8; 16],
    pub execution: ExecutionIdentity,
    pub expires_at: u64,
    pub presence_valid_until: u64,
    pub grants: &'a [Grant],
}

pub struct AuthoritySnapshot {
    pub now: u64,
    pub policy_revision: u64,
    pub revocation_generation: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denied {
    InvalidTransition,
    InvalidApproval,
    Inactive,
    WrongCaller,
    OutOfScope,
    PolicyDenied,
}

impl Session {
    pub fn new(id: SessionId) -> Self {
        Self {
            id,
            state: State::Locked,
            approval: None,
            last_tick: 0,
            renewal_sequence: 0,
            renewal: None,
        }
    }

    pub fn id(&self) -> SessionId {
        self.id
    }
    pub fn state(&self) -> State {
        self.state
    }

    pub fn begin_authentication(&mut self) -> Result<(), Denied> {
        if self.state != State::Locked {
            return Err(Denied::InvalidTransition);
        }
        self.state = State::Authenticating;
        Ok(())
    }

    /// Internal service boundary: call only after fresh authentication, usable key
    /// release, presence association, profile qualification, and bound approval.
    /// This is not an IPC enrollment endpoint and does not verify those facts itself.
    pub fn activate(&mut self, approval: Approval, now: u64) -> Result<(), Denied> {
        if self.state != State::Authenticating {
            return Err(Denied::InvalidTransition);
        }
        if now < self.last_tick
            || approval.expires_at <= now
            || approval.presence_valid_until <= now
            || approval.resources.is_empty()
            || approval.operations.is_empty()
        {
            self.approval = None;
            self.state = State::Locked;
            return Err(Denied::InvalidApproval);
        }
        self.last_tick = now;
        self.approval = Some(approval);
        self.state = State::Active;
        Ok(())
    }

    pub(crate) fn is_bound_to(&self, caller: ExecutionIdentity) -> bool {
        self.approval
            .as_ref()
            .is_some_and(|approval| caller == approval.execution)
    }

    pub(crate) fn approval(&self) -> Option<&Approval> {
        self.approval.as_ref()
    }

    /// ADR 0766 stage 3: move a child's expiry together with the folder
    /// session that bounds it. Only an expiry that equals the parent's old one
    /// moves, and it never moves past the parent's new expiry.
    pub(crate) fn extend_expiry(&mut self, from: u64, to: u64, presence_valid_until: u64) {
        if let Some(approval) = self.approval.as_mut()
            && self.state == State::Active
            && approval.expires_at == from
            && to > from
        {
            approval.expires_at = to;
            approval.presence_valid_until = approval
                .presence_valid_until
                .max(presence_valid_until.min(to));
        }
    }

    #[cfg(any(windows, test))]
    pub(crate) fn cap_folder_expiry(&mut self, expires_at: u64, presence_valid_until: u64) {
        if let Some(approval) = self.approval.as_mut() {
            approval.expires_at = approval.expires_at.min(expires_at);
            approval.presence_valid_until = approval.presence_valid_until.min(presence_valid_until);
        }
    }

    pub(crate) fn covers(&self, resource: ResourceId) -> bool {
        self.approval
            .as_ref()
            .is_some_and(|approval| approval.resources.contains(&resource))
    }

    /// Explicit lock from the bound process. UI-wide lock requires a separately
    /// authenticated control path with its own scope.
    pub(crate) fn lock(&mut self, caller: ExecutionIdentity) -> Result<(), Denied> {
        let approval = self.approval.as_ref().ok_or(Denied::Inactive)?;
        if caller != approval.execution {
            return Err(Denied::WrongCaller);
        }
        self.revoke(RevokeReason::UserLocked);
        Ok(())
    }

    /// Enter Revoking before performing fallible editor/handle cleanup.
    /// Cleanup failure must never restore authority.
    pub fn revoke(&mut self, reason: RevokeReason) {
        self.approval = None;
        self.renewal = None;
        self.state = State::Revoking(reason);
    }

    /// Call only after the coordinator has completed containment cleanup.
    pub fn finish_revocation(&mut self) -> Result<(), Denied> {
        if !matches!(self.state, State::Revoking(_)) {
            return Err(Denied::InvalidTransition);
        }
        self.state = State::Locked;
        Ok(())
    }

    fn check_liveness(&mut self, snapshot: AuthoritySnapshot) -> Result<(), Denied> {
        let approval = self.approval.as_ref().ok_or(Denied::Inactive)?;
        let reason = if snapshot.now < self.last_tick {
            Some(RevokeReason::PresenceFailed)
        } else if snapshot.now >= approval.expires_at {
            Some(RevokeReason::Expired)
        } else if snapshot.now >= approval.presence_valid_until {
            Some(RevokeReason::PresenceFailed)
        } else if self
            .renewal
            .is_some_and(|attempt| snapshot.now >= attempt.deadline)
        {
            Some(RevokeReason::RenewalEnded)
        } else if snapshot.policy_revision != approval.policy_revision
            || snapshot.revocation_generation != approval.revocation_generation
        {
            Some(RevokeReason::PolicyChanged)
        } else {
            None
        };
        if let Some(reason) = reason {
            self.revoke(reason);
            return Err(Denied::Inactive);
        }
        self.last_tick = snapshot.now;
        Ok(())
    }

    /// The coordinator also calls this for timers and policy events when no
    /// document request is pending. A revocation still requires OS cleanup.
    pub fn refresh_authority(&mut self, snapshot: AuthoritySnapshot) -> Result<(), Denied> {
        self.check_liveness(snapshot)
    }

    /// Renew only the connection lease. A heartbeat cannot renew the
    /// approval, clear revocation, or change the selected profile.
    pub(crate) fn refresh_connection_presence(
        &mut self,
        snapshot: AuthoritySnapshot,
        valid_until: u64,
    ) {
        if self.check_liveness(snapshot).is_ok()
            && let Some(approval) = self.approval.as_mut()
            && approval.presence_profile == PresenceProfile::ConnectionMonitored
        {
            approval.presence_valid_until = approval
                .presence_valid_until
                .max(valid_until.min(approval.expires_at));
        }
    }

    pub fn begin_renewal(
        &mut self,
        snapshot: AuthoritySnapshot,
        deadline: u64,
    ) -> Result<Renewal, Denied> {
        let now = snapshot.now;
        self.check_liveness(snapshot)?;
        if self.renewal.is_some() || deadline <= now {
            return Err(Denied::InvalidTransition);
        }
        self.renewal_sequence = self
            .renewal_sequence
            .checked_add(1)
            .ok_or(Denied::InvalidTransition)?;
        let attempt = Renewal {
            session: self.id,
            sequence: self.renewal_sequence,
            deadline,
        };
        self.renewal = Some(attempt);
        Ok(attempt)
    }

    /// Call after verifying fresh proof bound to this attempt. Compare the
    /// verifier's identity and credential and recheck the entire retained scope.
    /// Deadlines and grants come from current service policy and presence evidence.
    pub fn complete_renewal(
        &mut self,
        attempt: Renewal,
        snapshot: AuthoritySnapshot,
        verified: VerifiedRenewal<'_>,
    ) -> Result<(), Denied> {
        if self.renewal != Some(attempt) {
            return Err(Denied::InvalidTransition);
        }
        let now = snapshot.now;
        self.check_liveness(snapshot)?;
        let approval = self.approval.as_mut().ok_or(Denied::Inactive)?;
        if verified.expires_at <= now
            || verified.presence_valid_until <= now
            || verified.credential != approval.credential
            || verified.execution != approval.execution
            || !approval.resources.iter().all(|&resource| {
                approval.operations.iter().all(|&operation| {
                    policy::allows(
                        verified.grants,
                        Access {
                            principal: approval.execution.principal,
                            vault: approval.vault,
                            resource,
                            operation,
                        },
                    )
                })
            })
        {
            self.revoke(RevokeReason::VerificationFailed);
            return Err(Denied::InvalidApproval);
        }
        approval.expires_at = verified.expires_at;
        approval.presence_valid_until = verified.presence_valid_until;
        self.renewal = None;
        Ok(())
    }

    pub fn fail_renewal(&mut self, attempt: Renewal) -> Result<(), Denied> {
        if self.renewal != Some(attempt) {
            return Err(Denied::InvalidTransition);
        }
        self.revoke(RevokeReason::RenewalEnded);
        Ok(())
    }

    /// Recheck at request admission AND immediately before durable publication.
    /// The coordinator must serialize publication with revocation.
    pub fn authorize(&mut self, request: Check<'_>) -> Result<(), Denied> {
        self.check_liveness(AuthoritySnapshot {
            now: request.now,
            policy_revision: request.policy_revision,
            revocation_generation: request.revocation_generation,
        })?;
        let approval = self.approval.as_ref().ok_or(Denied::Inactive)?;
        if request.caller != approval.execution {
            return Err(Denied::WrongCaller);
        }
        if request.vault != approval.vault
            || !approval.resources.contains(&request.resource)
            || !approval.operations.contains(&request.operation)
        {
            return Err(Denied::OutOfScope);
        }
        if !policy::allows(
            request.grants,
            Access {
                principal: request.caller.principal,
                vault: request.vault,
                resource: request.resource,
                operation: request.operation,
            },
        ) {
            return Err(Denied::PolicyDenied);
        }
        Ok(())
    }

    pub(crate) fn matches_folder_metadata(&self, vault: VaultId, resources: &[ResourceId]) -> bool {
        self.approval.as_ref().is_some_and(|approval| {
            approval.vault == vault
                && approval.resources == resources
                && approval.operations == [Operation::BrowseMetadata]
        })
    }

    #[cfg(windows)]
    pub(crate) fn replace_folder_resources(
        &mut self,
        resources: Vec<ResourceId>,
    ) -> Result<(), Denied> {
        let approval = self.approval.as_mut().ok_or(Denied::Inactive)?;
        if self.state != State::Active
            || self.renewal.is_some()
            || approval.operations != [Operation::BrowseMetadata]
            || resources.len() > vault_protocol::folder::MAX_FILES
            || resources.windows(2).any(|pair| pair[0] >= pair[1])
            || approval
                .resources
                .iter()
                .any(|id| resources.binary_search(id).is_err())
        {
            return Err(Denied::OutOfScope);
        }
        approval.resources = resources;
        Ok(())
    }
}

/// All identity, time, and policy fields come from the service, never wire claims.
pub struct Check<'a> {
    pub caller: ExecutionIdentity,
    pub vault: VaultId,
    pub resource: ResourceId,
    pub operation: Operation,
    pub now: u64,
    pub policy_revision: u64,
    pub revocation_generation: u64,
    pub grants: &'a [Grant],
}
