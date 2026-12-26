//! Orders session changes and the final publication step within one service.

mod database;
pub(crate) use database::DatabaseAccess;
mod collection_review;
#[cfg(windows)]
pub(crate) use collection_review::Attempt as CollectionReviewAttempt;
mod managed_documents;
#[cfg(all(windows, feature = "winfsp-pilot", mexasafe_native_workspace))]
mod protected_policy;
#[cfg(all(windows, feature = "winfsp-pilot", mexasafe_native_workspace))]
mod protected_restore;
#[cfg(windows)]
mod retention;
pub use managed_documents::{
    ManagedDocumentObservation, PendingManagedDocumentObservation,
    ScheduledManagedDocumentObservation,
};
#[cfg(all(windows, feature = "winfsp-pilot", mexasafe_native_workspace))]
pub(crate) use protected_policy::ProtectedPolicyScope;
#[cfg(all(windows, feature = "winfsp-pilot", mexasafe_native_workspace))]
pub(crate) use protected_restore::ProtectedRestoreScope;
#[cfg(windows)]
pub(crate) use retention::{
    CollectionHistoryGrants, CollectionRestoreScope, HistoryMaintenanceScope,
    HistoryMaintenanceSource, HistoryPurgeScope, RetentionChangeScope,
};
mod share;
pub(crate) use share::ShareChange;
pub use share::{ConfiguredShare, ShareAttempt, ShareRemoval, ShareScope};
mod shared_document;
#[cfg(any(windows, test))]
pub(crate) use shared_document::HostedDocumentSource;
#[cfg(windows)]
pub(crate) use shared_document::HostedEdit;
#[cfg(all(windows, feature = "winfsp-pilot", mexasafe_native_workspace))]
pub(crate) use shared_document::HostedMount;
#[cfg(windows)]
pub(crate) use shared_document::SharedCatalogRoute;
pub(crate) use shared_document::SharedHostDeadline;
pub use shared_document::{SharedDocumentApproval, SharedDocumentLease};

use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver, RecvTimeoutError, SyncSender},
    },
    time::{Duration, Instant},
};

use vault_core::policy::{self, Access, Grant, PrincipalId};
use vault_core::storage::envelope::{CollectionIdentity, RecipientIdentity, RecipientKind};
use vault_core::storage::sqlite;
use vault_protocol::{
    Command, Operation, ProfileId, ResourceId, SessionId, VaultId, VersionId, broker,
    document::Handoff, wire,
};

use crate::{
    ipc,
    sessions::{
        Approval, AuthoritySnapshot, Check, Denied, ExecutionIdentity, PresenceProfile, Renewal,
        RevokeReason, Session, State, VerifiedRenewal,
    },
};

#[cfg(any(windows, test))]
use crate::lifecycle_audit::{self, Kind, Sink};

#[cfg(windows)]
#[derive(Default)]
pub(crate) struct DomainRoleReview {
    pub(crate) assignments: BTreeMap<PrincipalId, u8>,
    pub(crate) management: BTreeSet<(PrincipalId, ResourceId)>,
    pub(crate) recovery: BTreeSet<(PrincipalId, [u8; 16])>,
}

pub struct Coordinator {
    start: Instant,
    epoch: [u8; 8],
    capacity: usize,
    handoffs: BTreeMap<HandoffRoute, broker::Mode>,
    #[cfg(windows)]
    file_copy_access: BTreeMap<(PrincipalId, VaultId, ResourceId), broker::Mode>,
    state: Mutex<Authority>,
}

struct Authority {
    accepting: bool,
    #[cfg(all(windows, feature = "winfsp-pilot", mexasafe_native_workspace))]
    backup_paused: bool,
    next: u64,
    policy_revision: u64,
    #[cfg(all(windows, feature = "winfsp-pilot", mexasafe_native_workspace))]
    protected_policy_reload: BTreeSet<VaultId>,
    grants: Vec<Grant>,
    #[cfg(windows)]
    granted_file_copies: BTreeMap<(PrincipalId, VaultId, ResourceId), FileCopyGrant>,
    sessions: BTreeMap<SessionId, Record>,
    folder_continuations: BTreeMap<SessionId, SessionId>,
    terminal_opens: VecDeque<(SessionId, broker::OpenState, Option<ResourceId>)>,
    closed_document_saves: VecDeque<(SessionId, VersionId)>,
    shared_documents: BTreeMap<SessionId, shared_document::SharedDocumentRecord>,
    managed_documents: BTreeMap<managed_documents::ObservationKey, managed_documents::Observation>,
    enrollment_grants: BTreeSet<(PrincipalId, VaultId)>,
    recovery_grants: BTreeSet<(PrincipalId, VaultId, [u8; 16])>,
    setup_grants: BTreeSet<(PrincipalId, VaultId, [u8; 16])>,
    database_setup_grants: BTreeMap<(PrincipalId, VaultId, [u8; 16]), SetupScope>,
    management: Option<PendingManagement>,
    #[cfg(windows)]
    history_grants: CollectionHistoryGrants,
    #[cfg(any(windows, test))]
    lifecycle_audit: Option<Sink>,
}

#[cfg(all(windows, feature = "winfsp-pilot", mexasafe_native_workspace))]
pub(crate) struct ProtectedBackupPause(Arc<Coordinator>);

#[cfg(all(windows, feature = "winfsp-pilot", mexasafe_native_workspace))]
impl Drop for ProtectedBackupPause {
    fn drop(&mut self) {
        if let Ok(mut state) = self.0.authority()
            && state.backup_paused
        {
            state.backup_paused = false;
            state.accepting = true;
        }
    }
}

struct PendingManagement {
    attempt: EnrollmentAttempt,
    purpose: ManagementPurpose,
    execution: ExecutionIdentity,
    deadline: u64,
    cancellation: SyncSender<RevokeReason>,
    recipient_cancellation: Option<SyncSender<RevokeReason>>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ManagementPurpose {
    Enrollment,
    Recovery([u8; 16]),
    Setup(SetupScope),
    DatabaseSetup(SetupScope),
    Share(share::SharePurpose),
    RemoveShare(ShareScope, ShareChange),
    #[cfg(windows)]
    HistoryMaintenance(HistoryMaintenanceScope),
    #[cfg(all(windows, feature = "winfsp-pilot", mexasafe_native_workspace))]
    ProtectedRestore(ProtectedRestoreScope),
    #[cfg(all(windows, feature = "winfsp-pilot", mexasafe_native_workspace))]
    StopProtectedFolder(ProtectedRestoreScope),
    #[cfg(all(windows, feature = "winfsp-pilot", mexasafe_native_workspace))]
    ProtectedPolicy(ProtectedPolicyScope),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SetupScope {
    pub collection: CollectionIdentity,
    pub credential: [u8; 16],
    pub recovery: RecipientIdentity,
    pub inventory: [u8; 32],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SetupAttempt {
    attempt: EnrollmentAttempt,
    scope: SetupScope,
    database: bool,
}

impl SetupAttempt {
    pub fn session(self) -> SessionId {
        self.attempt.session
    }

    pub fn challenge(self) -> [u8; 32] {
        self.attempt.challenge
    }

    pub fn scope(self) -> SetupScope {
        self.scope
    }

    pub(crate) fn is_database(self) -> bool {
        self.database
    }

    fn purpose(self) -> ManagementPurpose {
        if self.database {
            ManagementPurpose::DatabaseSetup(self.scope)
        } else {
            ManagementPurpose::Setup(self.scope)
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EnrollmentAttempt {
    pub session: SessionId,
    pub vault: VaultId,
    pub challenge: [u8; 32],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RecoveryAttempt {
    attempt: EnrollmentAttempt,
    root: [u8; 16],
    lost: [u8; 16],
}

impl RecoveryAttempt {
    pub fn session(self) -> SessionId {
        self.attempt.session
    }

    pub fn vault(self) -> VaultId {
        self.attempt.vault
    }

    pub fn challenge(self) -> [u8; 32] {
        self.attempt.challenge
    }

    /// The configured enrollment whose recovery grant admitted this attempt.
    pub fn root(self) -> [u8; 16] {
        self.root
    }

    /// The credential to replace: `root` or its authenticated descendant.
    pub fn lost(self) -> [u8; 16] {
        self.lost
    }
}

#[derive(Clone, Copy)]
pub(crate) enum SavePause {
    Capacity,
    EndpointProtection,
    VaultBusy,
}

struct Record {
    session: Session,
    windows_session: u32,
    vault: VaultId,
    credential: [u8; 16],
    authentication: Option<PendingAuthentication>,
    approval_cancel: Option<SyncSender<RevokeReason>>,
    renewal: Option<RenewalAttempt>,
    database_calls: u16,
    folder_metadata: bool,
    #[cfg(all(windows, feature = "winfsp-pilot", mexasafe_native_workspace))]
    protected_mount: Option<ProtectedMountState>,
    folder_apps: Option<Arc<BTreeMap<ProfileId, broker::Mode>>>,
    #[cfg(windows)]
    explorer_copy_destination: Option<ExplorerCopyDestination>,
    #[cfg(windows)]
    file_import_parent: Option<SessionId>,
    sensitive: Option<SensitiveScope>,
    document_change_cancel: Option<Arc<AtomicBool>>,
    delivered_document: Option<DeliveredDocument>,
    last_document_save: Option<VersionId>,
    reduced_desktop_protection: bool,
    unencrypted_companion_profile: bool,
    collection_review: Option<collection_review::Review>,
    handoff_resource: Option<ResourceId>,
    discarded_workspace_changes: bool,
    preview_delivered: bool,
    document_delivery_deadline: Option<u64>,
    folder_presentation_deadline: Option<u64>,
    initial_folder_source: Option<FolderSource>,
    awaiting_application: bool,
    save_pause: Option<SavePause>,
    document_version_pin: Option<VersionId>,
    // Live authority for inherited document access or an Explorer child view.
    document_parent: Option<SessionId>,
    document_grants: DocumentGrants,
    shared_host: Option<Arc<SharedHostDeadline>>,
    /// ADR 0766 stage 4: service-clock time of the last hardware assertion
    /// that approved or renewed this session. `None` for a session that never
    /// had its own assertion, such as one unlocked by its folder.
    hardware_approved_at: Option<u64>,
}

#[cfg(all(windows, feature = "winfsp-pilot", mexasafe_native_workspace))]
#[derive(Clone, Copy, Eq, PartialEq)]
enum ProtectedMountState {
    Preparing,
    Mounted(CollectionIdentity),
}

#[derive(Clone, Copy)]
struct DeliveredDocument {
    resource: ResourceId,
    version: VersionId,
    #[cfg_attr(not(windows), allow(dead_code))]
    length: Option<u64>,
}

#[derive(Clone, Copy, Default)]
enum DocumentGrants {
    #[default]
    Direct,
    #[cfg(any(windows, test))]
    AwaitingDirectory,
    Managed(managed_documents::Binding),
}

#[derive(Default)]
struct AuthenticationScope {
    sensitive: Option<SensitiveScope>,
    handoff: Option<HandoffSource>,
    preview_source: Option<HistoryPreviewSource>,
    folder_metadata: bool,
    folder_source: Option<FolderSource>,
    #[cfg(all(windows, feature = "winfsp-pilot", mexasafe_native_workspace))]
    program_digest: Option<[u8; 32]>,
    #[cfg(windows)]
    file_import_parent: Option<SessionId>,
    document_grants: DocumentGrants,
}

struct PendingAuthentication {
    challenge: [u8; 32],
    deadline: u64,
    policy_revision: u64,
    intent: ApprovalIntent,
    handoff: Option<HandoffSource>,
    preview_source: Option<HistoryPreviewSource>,
    folder_source: Option<FolderSource>,
    #[cfg(all(windows, feature = "winfsp-pilot", mexasafe_native_workspace))]
    program_digest: Option<[u8; 32]>,
}

#[derive(Clone, Copy)]
pub(crate) struct FolderSource {
    pub(crate) target: DocumentTarget,
    pub(crate) execution: ExecutionIdentity,
    pub(crate) version: Option<VersionId>,
}

#[derive(Clone, Copy)]
pub(crate) struct HistoryPreviewSource {
    pub(crate) target: DocumentTarget,
    pub(crate) execution: ExecutionIdentity,
}

#[derive(Clone, Copy)]
struct HandoffSource {
    target: DocumentTarget,
    execution: ExecutionIdentity,
    mode: broker::Mode,
    version: VersionId,
}

const MAX_APPROVAL_RESOURCES: usize = 256;
const TERMINAL_OPEN_CAPACITY: usize = 128;

/// The broker supplies the exact scope shown for approval and the identity
/// of the prepared restricted execution. It passes no document data yet.
#[derive(Clone, Eq, PartialEq)]
pub struct ApprovalIntent {
    pub execution: ExecutionIdentity,
    pub vault: VaultId,
    pub resources: Vec<ResourceId>,
    pub operations: Vec<Operation>,
    pub credential: [u8; 16],
    pub presence_profile: PresenceProfile,
    /// Service-clock upper limit for the session shown in the approval.
    pub expires_at: u64,
}

impl ApprovalIntent {
    fn granted_by(&self, grants: &[Grant]) -> bool {
        self.resources.iter().all(|&resource| {
            self.operations.iter().all(|&operation| {
                policy::allows(
                    grants,
                    Access {
                        principal: self.execution.principal,
                        vault: self.vault,
                        resource,
                        operation,
                    },
                )
            })
        })
    }

    #[cfg(windows)]
    pub(crate) fn is_document_export(&self) -> bool {
        self.operations == [Operation::Export]
    }

    #[cfg(windows)]
    pub(crate) fn is_file_import(&self) -> bool {
        self.operations == [Operation::Create]
    }

    #[cfg(windows)]
    pub(crate) fn is_document_restore(&self) -> bool {
        self.operations == [Operation::Restore]
    }

    #[cfg(windows)]
    pub(crate) fn is_document_delete(&self) -> bool {
        self.operations == [Operation::Delete]
    }

    pub(crate) fn is_metadata_only(&self) -> bool {
        self.operations == [Operation::BrowseMetadata]
    }

    fn is_folder_metadata(&self) -> bool {
        self.is_metadata_only() && valid_folder_resources(&self.resources)
    }

    /// Convert the bounded request using broker-selected identity, enrollment,
    /// expiry and presence policy. The coordinator evaluates the grant later.
    pub fn for_editor(
        request: broker::Open,
        execution: ExecutionIdentity,
        credential: [u8; 16],
        presence_profile: PresenceProfile,
        expires_at: u64,
    ) -> Self {
        let mut operations = vec![Operation::View];
        if request.mode == broker::Mode::Edit {
            operations.push(Operation::Edit);
        }
        Self {
            execution,
            vault: request.vault,
            resources: vec![request.resource],
            operations,
            credential,
            presence_profile,
            expires_at,
        }
    }

    pub(crate) fn editor_mode(&self) -> Option<broker::Mode> {
        match self.operations.as_slice() {
            [Operation::View] => Some(broker::Mode::View),
            [Operation::View, Operation::Edit] | [Operation::Edit, Operation::View] => {
                Some(broker::Mode::Edit)
            }
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AuthenticationAttempt {
    pub session: SessionId,
    pub challenge: [u8; 32],
}

/// One observer for the end of a pending approval. A delivered reason
/// indicates revocation. Disconnection also ends any outstanding prompt,
/// including when the approval has already been consumed.
pub struct ApprovalCancellation {
    session: SessionId,
    receive: Receiver<RevokeReason>,
}

impl ApprovalCancellation {
    pub fn session(&self) -> SessionId {
        self.session
    }

    pub fn wait_timeout(&self, timeout: Duration) -> Result<RevokeReason, RecvTimeoutError> {
        self.receive.recv_timeout(timeout)
    }
}

/// The trusted verifier supplies the challenge it actually verified, after
/// bound approval, external credential verification, key release, and
/// association with the required presence profile.
pub struct AuthenticationEvidence {
    pub challenge: [u8; 32],
    pub credential: [u8; 16],
    pub execution: ExecutionIdentity,
    pub presence_profile: PresenceProfile,
    pub presence_valid_until: u64,
}

/// ADR 0766 stage 1: expiry, presence lease, and approved apps that a folder
/// session reached by navigation inherits from its parent.
type NavigationGrant = (u64, u64, Arc<BTreeMap<ProfileId, broker::Mode>>);

enum ActivationEvidence {
    Hardware {
        proof: AuthenticationEvidence,
        folder_apps: Option<Arc<BTreeMap<ProfileId, broker::Mode>>>,
    },
    #[cfg(any(windows, test))]
    UnlockedFolder {
        execution: ExecutionIdentity,
        credential: [u8; 16],
    },
    /// ADR 0766 stage 1: a folder session reached by navigation from a live,
    /// hardware-approved folder session. No new assertion exists for it.
    #[cfg(any(windows, test))]
    UnlockedFolderNavigation {
        execution: ExecutionIdentity,
        credential: [u8; 16],
        retain_parent: bool,
    },
}

#[derive(Debug, Eq, PartialEq)]
pub enum Error {
    Unavailable,
    UnknownSession,
    Capacity,
    PolicyChanged,
    Denied(Denied),
    Frame(wire::DecodeError),
}

#[derive(Debug, Eq, PartialEq)]
pub enum PublishError<E> {
    Authority(Error),
    Storage(E),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DocumentTarget {
    pub session: SessionId,
    pub vault: VaultId,
    pub resource: ResourceId,
}

#[derive(Clone, Copy)]
pub struct FolderMetadataTarget<'a> {
    pub session: SessionId,
    pub vault: VaultId,
    pub resources: &'a [ResourceId],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExportScope {
    pub vault: VaultId,
    pub resource: ResourceId,
    pub version: vault_protocol::VersionId,
    /// Opaque identity of the exact destination held by the trusted broker.
    pub destination: [u8; 16],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RestoreScope {
    pub vault: VaultId,
    pub resource: ResourceId,
    pub retained: VersionId,
    pub current: VersionId,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DeletedRestoreScope {
    pub vault: VaultId,
    pub resource: ResourceId,
    pub removed: VersionId,
    pub retained: VersionId,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DeleteScope {
    pub vault: VaultId,
    pub resource: ResourceId,
    pub current: VersionId,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct HistoryPreviewScope {
    pub(crate) collection: CollectionIdentity,
    pub(crate) checkpoint: sqlite::Head,
    pub(crate) current: VersionId,
    pub(crate) retained: VersionId,
    pub(crate) length: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct FileImportScope {
    pub(crate) collection: CollectionIdentity,
    pub(crate) anchor: ResourceId,
    pub(crate) resource: ResourceId,
    pub(crate) inventory: [u8; 32],
}

#[cfg(windows)]
#[derive(Clone)]
pub(crate) struct ExplorerCopyDestination {
    source: FolderSource,
    pub(crate) collection: CollectionIdentity,
    pub(crate) directories: Vec<[u8; 16]>,
}

#[cfg(windows)]
impl ExplorerCopyDestination {
    pub(crate) fn anchor(&self) -> ResourceId {
        self.source.target.resource
    }

    fn require_scope(&self, scope: FileImportScope) -> Result<(), Error> {
        if scope.collection != self.collection || scope.anchor != self.anchor() {
            return Err(Error::Denied(Denied::OutOfScope));
        }
        Ok(())
    }
}

#[cfg(windows)]
struct FileCopyGrant {
    scope: FileImportScope,
    live_sign_in: Option<(u64, u32, [u8; 16])>,
    dedicated_route: Option<Vec<[u8; 16]>>,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum SensitiveScope {
    Export(ExportScope),
    Restore(RestoreScope),
    RestoreDeleted(DeletedRestoreScope),
    Delete(DeleteScope),
    HistoryPreview(HistoryPreviewScope),
    FileImport(FileImportScope),
}

/// A directional handoff policy key for one vault resource.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) struct HandoffRoute {
    pub vault: VaultId,
    pub resource: ResourceId,
    pub source_profile: ProfileId,
    pub recipient_profile: ProfileId,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RenewalAttempt {
    token: Renewal,
    pub challenge: [u8; 32],
}

#[cfg(windows)]
pub(crate) struct DocumentRenewal {
    pub(crate) session: SessionId,
    pub(crate) attempt: RenewalAttempt,
    pub(crate) intent: ApprovalIntent,
    pub(crate) deadline: u64,
    pub(crate) managed: bool,
    /// ADR 0766 stage 4: a domain-managed document whose last hardware
    /// assertion still covers the new expiry. Only the group recheck runs.
    pub(crate) retained_hardware: bool,
}

/// ADR 0766 stage 3: one renewal for a folder session that was approved with
/// app access. Child app sessions follow it instead of renewing on their own.
#[cfg(any(windows, test))]
pub(crate) struct FolderRenewal {
    pub(crate) session: SessionId,
    pub(crate) attempt: RenewalAttempt,
    pub(crate) intent: ApprovalIntent,
    pub(crate) deadline: u64,
    pub(crate) apps: Arc<BTreeMap<ProfileId, broker::Mode>>,
}

pub type EditTarget = DocumentTarget;

struct EditPublication {
    versions: (VersionId, VersionId),
    candidate: Option<crate::documents::HeldCollectionChange>,
}

/// Platform evidence after verification of the hardware assertion and presence.
pub struct RenewalEvidence {
    pub challenge: [u8; 32],
    pub credential: [u8; 16],
    pub execution: ExecutionIdentity,
    pub expires_at: u64,
    pub presence_valid_until: u64,
}

impl Coordinator {
    /// The platform supplies a fresh boot epoch from the OS random source.
    /// Session IDs identify records. Authorization always uses the OS caller.
    pub fn new(epoch: [u8; 8], capacity: usize, grants: Vec<Grant>) -> Self {
        Self::with_enrollment_grants(epoch, capacity, grants, BTreeSet::new())
    }

    pub fn with_enrollment_grants(
        epoch: [u8; 8],
        capacity: usize,
        grants: Vec<Grant>,
        enrollment_grants: BTreeSet<(PrincipalId, VaultId)>,
    ) -> Self {
        Self::with_management_grants(epoch, capacity, grants, enrollment_grants, BTreeSet::new())
    }

    /// Supply deployment-approved grants for exact operators, vaults, and lost credentials.
    pub fn with_management_grants(
        epoch: [u8; 8],
        capacity: usize,
        grants: Vec<Grant>,
        enrollment_grants: BTreeSet<(PrincipalId, VaultId)>,
        recovery_grants: BTreeSet<(PrincipalId, VaultId, [u8; 16])>,
    ) -> Self {
        Self::with_setup_grants(
            epoch,
            capacity,
            grants,
            enrollment_grants,
            recovery_grants,
            BTreeSet::new(),
        )
    }

    #[cfg(any(windows, test))]
    pub(crate) fn with_handoff_routes(
        mut self,
        routes: BTreeMap<HandoffRoute, broker::Mode>,
    ) -> Self {
        self.handoffs = routes;
        self
    }

    pub fn with_setup_grants(
        epoch: [u8; 8],
        capacity: usize,
        grants: Vec<Grant>,
        enrollment_grants: BTreeSet<(PrincipalId, VaultId)>,
        recovery_grants: BTreeSet<(PrincipalId, VaultId, [u8; 16])>,
        setup_grants: BTreeSet<(PrincipalId, VaultId, [u8; 16])>,
    ) -> Self {
        Self {
            start: Instant::now(),
            epoch,
            capacity,
            handoffs: BTreeMap::new(),
            #[cfg(windows)]
            file_copy_access: BTreeMap::new(),
            state: Mutex::new(Authority {
                accepting: true,
                #[cfg(all(windows, feature = "winfsp-pilot", mexasafe_native_workspace))]
                backup_paused: false,
                next: 0,
                policy_revision: 0,
                #[cfg(all(windows, feature = "winfsp-pilot", mexasafe_native_workspace))]
                protected_policy_reload: BTreeSet::new(),
                grants,
                #[cfg(windows)]
                granted_file_copies: BTreeMap::new(),
                sessions: BTreeMap::new(),
                terminal_opens: VecDeque::with_capacity(TERMINAL_OPEN_CAPACITY),
                folder_continuations: BTreeMap::new(),
                closed_document_saves: VecDeque::with_capacity(TERMINAL_OPEN_CAPACITY),
                shared_documents: BTreeMap::new(),
                managed_documents: BTreeMap::new(),
                enrollment_grants,
                recovery_grants,
                setup_grants,
                database_setup_grants: BTreeMap::new(),
                management: None,
                #[cfg(windows)]
                history_grants: CollectionHistoryGrants::new(),
                #[cfg(any(windows, test))]
                lifecycle_audit: None,
            }),
        }
    }

    #[cfg(windows)]
    pub(crate) fn with_file_copy_access(
        mut self,
        rules: BTreeMap<(PrincipalId, VaultId, ResourceId), broker::Mode>,
    ) -> Self {
        self.file_copy_access = rules;
        self
    }

    #[cfg(windows)]
    pub(crate) fn needs_file_copy_access(
        &self,
        principal: PrincipalId,
        scope: FileImportScope,
    ) -> bool {
        self.file_copy_access
            .contains_key(&(principal, scope.collection.vault, scope.anchor))
            && self.authority().is_ok_and(|state| {
                state.accepting
                    && !state.granted_file_copies.contains_key(&(
                        principal,
                        scope.collection.vault,
                        scope.resource,
                    ))
            })
    }

    /// Publish access only for an authenticated, completed owner catalog record.
    #[cfg(windows)]
    pub(crate) fn grant_committed_file_copy(
        &self,
        principal: PrincipalId,
        scope: FileImportScope,
    ) -> Result<(), Error> {
        self.grant_committed_copy(principal, scope, None)
    }

    #[cfg(windows)]
    pub(crate) fn grant_committed_folder_file(
        &self,
        principal: PrincipalId,
        scope: FileImportScope,
        directories: Vec<[u8; 16]>,
    ) -> Result<(), Error> {
        if directories.len() > crate::documents::MAX_DIRECTORY_DEPTH
            || directories.contains(&[0; 16])
        {
            return Err(Error::Denied(Denied::OutOfScope));
        }
        self.grant_committed_copy(principal, scope, Some(directories))
    }

    #[cfg(windows)]
    fn grant_committed_copy(
        &self,
        principal: PrincipalId,
        scope: FileImportScope,
        dedicated_route: Option<Vec<[u8; 16]>>,
    ) -> Result<(), Error> {
        let vault = scope.collection.vault;
        let Some(&mode) = self.file_copy_access.get(&(principal, vault, scope.anchor)) else {
            return Ok(());
        };
        let mut state = self.authority()?;
        if !state.accepting
            || !policy::allows(
                &state.grants,
                Access {
                    principal,
                    vault,
                    resource: scope.anchor,
                    operation: Operation::Create,
                },
            )
        {
            return Err(Error::Denied(Denied::PolicyDenied));
        }
        if let std::collections::btree_map::Entry::Vacant(entry) = state
            .granted_file_copies
            .entry((principal, vault, scope.resource))
        {
            entry.insert(FileCopyGrant {
                scope,
                live_sign_in: None,
                dedicated_route,
            });
            let mut operations = vec![Operation::BrowseMetadata, Operation::View];
            if mode == broker::Mode::Edit {
                operations.push(Operation::Edit);
            }
            // A restore grant on the anchor folder extends to its copied files.
            // Each restore still needs its own approval.
            if policy::allows(
                &state.grants,
                Access {
                    principal,
                    vault,
                    resource: scope.anchor,
                    operation: Operation::Restore,
                },
            ) {
                operations.push(Operation::Restore);
            }
            state.grants.push(Grant {
                principal,
                vault,
                resources: vec![scope.resource],
                operations,
            });
        }
        Ok(())
    }

    /// Keep the sign-in of a live copy separate from recovery of a durable grant.
    #[cfg(windows)]
    pub(crate) fn record_live_file_copy(
        &self,
        execution: ExecutionIdentity,
        credential: [u8; 16],
        scope: FileImportScope,
    ) {
        if let Ok(mut state) = self.authority()
            && let Some(grant) = state.granted_file_copies.get_mut(&(
                execution.principal,
                scope.collection.vault,
                scope.resource,
            ))
            && grant.scope == scope
        {
            grant.live_sign_in = Some((execution.logon, execution.windows_session, credential));
        }
    }

    /// Admit only new, separately verified copies anchored in this live folder.
    #[cfg(windows)]
    pub(crate) fn refresh_explorer_copy_batch(
        &self,
        caller: ExecutionIdentity,
        target: FolderMetadataTarget<'_>,
        collection: CollectionIdentity,
        dedicated_route: Option<&[[u8; 16]]>,
    ) -> Result<Option<Vec<ResourceId>>, Error> {
        if target.vault != collection.vault {
            return Err(Error::Denied(Denied::OutOfScope));
        }
        let mut state = self.authority()?;
        let now = self.now();
        state.authorize_folder_metadata(caller, target, now)?;
        let record = state
            .sessions
            .get(&target.session)
            .ok_or(Error::UnknownSession)?;
        let remaining = vault_protocol::folder::MAX_FILES.saturating_sub(target.resources.len());
        if remaining == 0
            || record.folder_apps.is_none()
            || record.renewal.is_some()
            || record.initial_delivery_pending()
            || record.shared_host.is_some()
            || !matches!(record.document_grants, DocumentGrants::Direct)
        {
            return Ok(None);
        }
        let owner = (caller.logon, caller.windows_session, record.credential);
        let mut resources = target.resources.to_vec();
        resources.extend(
            state
                .granted_file_copies
                .range(
                    (caller.principal, target.vault, ResourceId([0; 16]))
                        ..=(caller.principal, target.vault, ResourceId([255; 16])),
                )
                .filter_map(|(&(_, _, resource), grant)| {
                    (grant.live_sign_in == Some(owner)
                        && grant.scope.collection == collection
                        && (grant.dedicated_route.as_deref() == dedicated_route
                            || grant.dedicated_route.is_none() && dedicated_route == Some(&[]))
                        && target.resources.binary_search(&grant.scope.anchor).is_ok()
                        && target.resources.binary_search(&resource).is_err()
                        && policy::allows(
                            &state.grants,
                            Access {
                                principal: caller.principal,
                                vault: target.vault,
                                resource,
                                operation: Operation::BrowseMetadata,
                            },
                        ))
                    .then_some(resource)
                })
                .take(remaining),
        );
        if resources.len() == target.resources.len() {
            return Ok(None);
        }
        resources.sort_unstable();
        state
            .sessions
            .get_mut(&target.session)
            .ok_or(Error::UnknownSession)?
            .session
            .replace_folder_resources(resources.clone())
            .map_err(Error::Denied)?;
        Ok(Some(resources))
    }

    #[cfg(windows)]
    pub(crate) fn migrated_folder_copy_batch(
        &self,
        principal: PrincipalId,
        collection: CollectionIdentity,
        mapped: &[[u8; 16]],
    ) -> Result<Vec<[u8; 16]>, Error> {
        let remaining = vault_protocol::folder::MAX_FILES.saturating_sub(mapped.len());
        let mut files = mapped.to_vec();
        if remaining == 0 {
            return Ok(files);
        }
        let state = self.authority()?;
        let vault = collection.vault;
        files.extend(
            state
                .granted_file_copies
                .range(
                    (principal, vault, ResourceId([0; 16]))
                        ..=(principal, vault, ResourceId([255; 16])),
                )
                .filter_map(|(&(_, _, resource), grant)| {
                    (grant.scope.collection == collection
                        && mapped.binary_search(&grant.scope.anchor.0).is_ok()
                        && grant.dedicated_route.as_ref().is_none_or(Vec::is_empty)
                        && mapped.binary_search(&resource.0).is_err())
                    .then_some(resource.0)
                })
                .take(remaining),
        );
        files.sort_unstable();
        Ok(files)
    }

    #[cfg(windows)]
    pub(crate) fn matches_migrated_folder_batch(
        &self,
        principal: PrincipalId,
        collection: CollectionIdentity,
        mapped: &[[u8; 16]],
        requested: &[ResourceId],
    ) -> Result<bool, Error> {
        if !valid_folder_resources(requested)
            || !mapped
                .iter()
                .all(|id| requested.binary_search(&ResourceId(*id)).is_ok())
        {
            return Ok(false);
        }
        let state = self.authority()?;
        Ok(requested.iter().all(|&resource| {
            mapped.binary_search(&resource.0).is_ok()
                || state
                    .granted_file_copies
                    .get(&(principal, collection.vault, resource))
                    .is_some_and(|grant| {
                        grant.scope.collection == collection
                            && mapped.binary_search(&grant.scope.anchor.0).is_ok()
                            && grant.dedicated_route.as_ref().is_none_or(Vec::is_empty)
                    })
        }))
    }

    #[cfg(windows)]
    pub(crate) fn dedicated_copy_batch(
        &self,
        principal: PrincipalId,
        collection: CollectionIdentity,
        anchor: ResourceId,
        directories: &[[u8; 16]],
    ) -> Result<Vec<ResourceId>, Error> {
        let state = self.authority()?;
        let vault = collection.vault;
        let mut resources = Vec::from([anchor]);
        resources.extend(
            state
                .granted_file_copies
                .range(
                    (principal, vault, ResourceId([0; 16]))
                        ..=(principal, vault, ResourceId([255; 16])),
                )
                .filter_map(|(&(_, _, resource), grant)| {
                    (grant.scope.collection == collection
                        && grant.scope.anchor == anchor
                        && (grant.dedicated_route.as_deref() == Some(directories)
                            || grant.dedicated_route.is_none() && directories.is_empty())
                        && policy::allows(
                            &state.grants,
                            Access {
                                principal,
                                vault,
                                resource,
                                operation: Operation::BrowseMetadata,
                            },
                        ))
                    .then_some(resource)
                })
                .take(vault_protocol::folder::MAX_FILES - 1),
        );
        resources.sort_unstable();
        Ok(resources)
    }

    #[cfg(windows)]
    pub(crate) fn file_copy_anchor(
        &self,
        principal: PrincipalId,
        collection: CollectionIdentity,
        resource: ResourceId,
    ) -> Result<Option<ResourceId>, Error> {
        Ok(self
            .authority()?
            .granted_file_copies
            .get(&(principal, collection.vault, resource))
            .filter(|grant| grant.scope.collection == collection)
            .map(|grant| grant.scope.anchor))
    }

    #[cfg(any(windows, test))]
    pub(crate) fn set_lifecycle_audit(&self, sink: Option<Sink>) -> Result<(), Error> {
        self.authority()?.lifecycle_audit = sink;
        Ok(())
    }

    pub fn now(&self) -> u64 {
        self.start
            .elapsed()
            .as_millis()
            .try_into()
            .unwrap_or(u64::MAX)
    }

    fn authority(&self) -> Result<MutexGuard<'_, Authority>, Error> {
        self.state.lock().map_err(|_| Error::Unavailable)
    }

    pub fn snapshot(&self) -> Result<AuthoritySnapshot, Error> {
        Ok(self.authority()?.snapshot(self.now()))
    }

    /// Authorize one initial enrollment for the authenticated principal.
    /// This attempt is outside the document session registry.
    pub fn begin_enrollment(
        &self,
        deadline: u64,
        execution: ExecutionIdentity,
        vault: VaultId,
    ) -> Result<(EnrollmentAttempt, ApprovalCancellation), Error> {
        self.begin_management(deadline, execution, vault, ManagementPurpose::Enrollment)
    }

    /// Recovery grants apply only to one configured enrollment in the trusted
    /// vault and the credentials that replaced it.
    pub fn begin_recovery(
        &self,
        deadline: u64,
        execution: ExecutionIdentity,
        vault: VaultId,
        lost: [u8; 16],
    ) -> Result<(RecoveryAttempt, ApprovalCancellation), Error> {
        self.begin_descendant_recovery(deadline, execution, vault, lost, lost)
    }

    /// The caller must have resolved `lost` from `root` with
    /// `Ledger::recovery_descendant`. The grant is checked against `root`.
    pub(crate) fn begin_descendant_recovery(
        &self,
        deadline: u64,
        execution: ExecutionIdentity,
        vault: VaultId,
        root: [u8; 16],
        lost: [u8; 16],
    ) -> Result<(RecoveryAttempt, ApprovalCancellation), Error> {
        let (attempt, cancellation) = self.begin_management(
            deadline,
            execution,
            vault,
            ManagementPurpose::Recovery(root),
        )?;
        Ok((
            RecoveryAttempt {
                attempt,
                root,
                lost,
            },
            cancellation,
        ))
    }

    pub fn begin_setup(
        &self,
        deadline: u64,
        execution: ExecutionIdentity,
        scope: SetupScope,
    ) -> Result<(SetupAttempt, ApprovalCancellation), Error> {
        self.begin_setup_for(deadline, execution, scope, false)
    }

    fn begin_setup_for(
        &self,
        deadline: u64,
        execution: ExecutionIdentity,
        scope: SetupScope,
        database: bool,
    ) -> Result<(SetupAttempt, ApprovalCancellation), Error> {
        let purpose = if database {
            ManagementPurpose::DatabaseSetup(scope)
        } else {
            ManagementPurpose::Setup(scope)
        };
        let (attempt, cancellation) =
            self.begin_management(deadline, execution, scope.collection.vault, purpose)?;
        Ok((
            SetupAttempt {
                attempt,
                scope,
                database,
            },
            cancellation,
        ))
    }

    pub fn require_setup(
        &self,
        attempt: SetupAttempt,
        execution: ExecutionIdentity,
    ) -> Result<(), Error> {
        self.authority()?.require_management(
            attempt.attempt,
            attempt.purpose(),
            execution,
            self.now(),
        )
    }

    pub fn cancel_setup(&self, attempt: SetupAttempt) -> Result<(), Error> {
        self.cancel_management(attempt.attempt, attempt.purpose())
    }

    pub(crate) fn commit_setup_step<T, E>(
        &self,
        attempt: SetupAttempt,
        execution: ExecutionIdentity,
        publish: impl FnOnce() -> Result<T, E>,
    ) -> Result<T, PublishError<E>> {
        let state = self.authority().map_err(PublishError::Authority)?;
        state
            .require_management(attempt.attempt, attempt.purpose(), execution, self.now())
            .map_err(PublishError::Authority)?;
        let result = publish().map_err(PublishError::Storage);
        drop(state);
        result
    }

    pub(crate) fn commit_setup<T, E>(
        &self,
        attempt: SetupAttempt,
        execution: ExecutionIdentity,
        commit: impl FnOnce() -> Result<T, E>,
    ) -> Result<T, PublishError<E>> {
        self.commit_management(attempt.attempt, attempt.purpose(), execution, commit)
    }

    fn begin_management(
        &self,
        deadline: u64,
        execution: ExecutionIdentity,
        vault: VaultId,
        purpose: ManagementPurpose,
    ) -> Result<(EnrollmentAttempt, ApprovalCancellation), Error> {
        let challenge = new_challenge()?;
        let mut state = self.authority()?;
        let now = self.now();
        if !state.accepting || deadline <= now || execution.windows_session == 0 {
            return Err(Error::Unavailable);
        }
        let granted = match purpose {
            ManagementPurpose::Recovery(id) => {
                id != [0; 16]
                    && state
                        .recovery_grants
                        .contains(&(execution.principal, vault, id))
            }
            ManagementPurpose::Enrollment => state
                .enrollment_grants
                .contains(&(execution.principal, vault)),
            ManagementPurpose::Setup(scope) | ManagementPurpose::DatabaseSetup(scope) => {
                let binding = (execution.principal, vault, scope.collection.collection);
                let permitted = if matches!(purpose, ManagementPurpose::DatabaseSetup(_)) {
                    state.database_setup_grants.get(&binding) == Some(&scope)
                } else {
                    state.setup_grants.contains(&binding)
                        && !state.database_setup_grants.contains_key(&binding)
                };
                scope.credential != [0; 16]
                    && scope.collection.collection != [0; 16]
                    && scope.collection.key_id != [0; 16]
                    && scope.recovery.vault == vault
                    && scope.recovery.kind == RecipientKind::Recovery
                    && permitted
            }
            ManagementPurpose::Share(share) => share.admitted(&state.grants, vault, execution),
            ManagementPurpose::RemoveShare(scope, _) => {
                scope.admits_owner(&state.grants, vault, execution)
            }
            #[cfg(windows)]
            ManagementPurpose::HistoryMaintenance(scope) => {
                scope.binding().collection.vault == vault
                    && state
                        .authorize_history_maintenance(scope, execution, now)
                        .is_ok()
            }
            #[cfg(all(windows, feature = "winfsp-pilot", mexasafe_native_workspace))]
            ManagementPurpose::ProtectedRestore(scope) => {
                scope.collection.vault == vault
                    && state
                        .authorize_protected_restore(scope, execution, now)
                        .is_ok()
            }
            #[cfg(all(windows, feature = "winfsp-pilot", mexasafe_native_workspace))]
            ManagementPurpose::StopProtectedFolder(scope) => {
                scope.collection.vault == vault
                    && state
                        .authorize_stop_protected_folder(scope, execution, now)
                        .is_ok()
            }
            #[cfg(all(windows, feature = "winfsp-pilot", mexasafe_native_workspace))]
            ManagementPurpose::ProtectedPolicy(scope) => {
                scope.vault == vault && state.authorizes_protected_policy_edit(execution, scope)
            }
        };
        if !granted {
            return Err(Error::Denied(Denied::PolicyDenied));
        }
        if state
            .management
            .as_ref()
            .is_some_and(|pending| pending.deadline <= now)
        {
            state.end_management(RevokeReason::Expired);
        }
        if state.management.is_some() {
            return Err(Error::Capacity);
        }
        let session = state.next_id(self.epoch)?;
        #[cfg(all(windows, feature = "winfsp-pilot", mexasafe_native_workspace))]
        let challenge = match purpose {
            ManagementPurpose::ProtectedRestore(scope) => scope.bind_challenge(challenge),
            ManagementPurpose::StopProtectedFolder(scope) => scope.bind_stop_challenge(challenge),
            ManagementPurpose::ProtectedPolicy(scope) => scope.bind_challenge(challenge),
            _ => challenge,
        };
        let attempt = EnrollmentAttempt {
            session,
            vault,
            challenge,
        };
        let (cancellation, receive) = mpsc::sync_channel(1);
        state.management = Some(PendingManagement {
            attempt,
            purpose,
            execution,
            deadline,
            cancellation,
            recipient_cancellation: None,
        });
        Ok((attempt, ApprovalCancellation { session, receive }))
    }

    pub fn require_enrollment(
        &self,
        attempt: EnrollmentAttempt,
        execution: ExecutionIdentity,
    ) -> Result<(), Error> {
        self.authority()?.require_management(
            attempt,
            ManagementPurpose::Enrollment,
            execution,
            self.now(),
        )
    }

    pub fn require_recovery(
        &self,
        attempt: RecoveryAttempt,
        execution: ExecutionIdentity,
    ) -> Result<(), Error> {
        self.authority()?.require_management(
            attempt.attempt,
            ManagementPurpose::Recovery(attempt.root),
            execution,
            self.now(),
        )
    }

    pub fn cancel_enrollment(&self, attempt: EnrollmentAttempt) -> Result<(), Error> {
        self.cancel_management(attempt, ManagementPurpose::Enrollment)
    }

    pub fn cancel_recovery(&self, attempt: RecoveryAttempt) -> Result<(), Error> {
        self.cancel_management(attempt.attempt, ManagementPurpose::Recovery(attempt.root))
    }

    fn cancel_management(
        &self,
        attempt: EnrollmentAttempt,
        purpose: ManagementPurpose,
    ) -> Result<(), Error> {
        let mut state = self.authority()?;
        if state
            .management
            .as_ref()
            .is_some_and(|pending| pending.attempt == attempt && pending.purpose == purpose)
        {
            state.end_management(RevokeReason::VerificationFailed);
        }
        Ok(())
    }

    /// Order only the final staged ledger commit with lifecycle and policy
    /// changes. A failed or uncertain commit consumes the pending attempt.
    pub(crate) fn commit_enrollment<T, E>(
        &self,
        attempt: EnrollmentAttempt,
        execution: ExecutionIdentity,
        commit: impl FnOnce() -> Result<T, E>,
    ) -> Result<T, PublishError<E>> {
        self.commit_management(attempt, ManagementPurpose::Enrollment, execution, commit)
    }

    /// Order inactive enrollment staging with lifecycle without consuming
    /// the management attempt needed for final publication.
    #[cfg(any(windows, test))]
    pub(crate) fn commit_enrollment_stage<E>(
        &self,
        attempt: EnrollmentAttempt,
        execution: ExecutionIdentity,
        commit: impl FnOnce() -> Result<(), E>,
    ) -> Result<(), PublishError<E>> {
        let state = self.authority().map_err(PublishError::Authority)?;
        state
            .require_management(
                attempt,
                ManagementPurpose::Enrollment,
                execution,
                self.now(),
            )
            .map_err(PublishError::Authority)?;
        let result = commit().map_err(PublishError::Storage);
        drop(state);
        result
    }

    pub(crate) fn commit_recovery<T, E>(
        &self,
        attempt: RecoveryAttempt,
        execution: ExecutionIdentity,
        commit: impl FnOnce() -> Result<T, E>,
    ) -> Result<T, PublishError<E>> {
        self.commit_management(
            attempt.attempt,
            ManagementPurpose::Recovery(attempt.root),
            execution,
            commit,
        )
    }

    /// Order the durable lock with ordinary activation, publication and
    /// recovery cancellation. A successful lock keeps the attempt current.
    pub(crate) fn commit_recovery_lock<E>(
        &self,
        attempt: RecoveryAttempt,
        execution: ExecutionIdentity,
        commit: impl FnOnce() -> Result<(), E>,
    ) -> Result<(), PublishError<E>> {
        let mut state = self.authority().map_err(PublishError::Authority)?;
        state
            .require_management(
                attempt.attempt,
                ManagementPurpose::Recovery(attempt.root),
                execution,
                self.now(),
            )
            .map_err(PublishError::Authority)?;
        state.revoke_credential(attempt.vault(), attempt.lost, RevokeReason::OwnerRevoked);
        let result = commit().map_err(PublishError::Storage);
        if result.is_err() {
            state.end_management(RevokeReason::VerificationFailed);
        }
        result
    }

    fn commit_management<T, E>(
        &self,
        attempt: EnrollmentAttempt,
        purpose: ManagementPurpose,
        execution: ExecutionIdentity,
        commit: impl FnOnce() -> Result<T, E>,
    ) -> Result<T, PublishError<E>> {
        let mut state = self.authority().map_err(PublishError::Authority)?;
        state
            .require_management(attempt, purpose, execution, self.now())
            .map_err(PublishError::Authority)?;
        state.management.take();
        let result = commit().map_err(PublishError::Storage);
        drop(state);
        result
    }

    /// Register the attempt before acquiring external verification evidence.
    /// The adapter must address removal or cancellation to this ID, including
    /// while the challenge is pending. The initial path handles document view
    /// and edit. Sensitive operations need their own approval parameters.
    pub fn begin_authentication(
        &self,
        deadline: u64,
        intent: ApprovalIntent,
    ) -> Result<AuthenticationAttempt, Error> {
        self.begin_document_authentication_from_folder(deadline, intent, None)
    }

    pub(crate) fn begin_document_authentication_from_folder(
        &self,
        deadline: u64,
        intent: ApprovalIntent,
        source: Option<FolderSource>,
    ) -> Result<AuthenticationAttempt, Error> {
        self.begin_scoped_authentication(
            deadline,
            intent,
            &[Operation::View, Operation::Edit],
            AuthenticationScope {
                folder_source: source,
                ..Default::default()
            },
        )
    }

    pub fn begin_export_authentication(
        &self,
        deadline: u64,
        intent: ApprovalIntent,
        scope: ExportScope,
    ) -> Result<AuthenticationAttempt, Error> {
        if intent.vault != scope.vault
            || intent.resources != [scope.resource]
            || intent.operations != [Operation::Export]
            || scope.destination == [0; 16]
            || scope.version.0 == [0; 16]
        {
            return Err(Error::Denied(Denied::InvalidApproval));
        }
        self.begin_scoped_authentication(
            deadline,
            intent,
            &[Operation::Export],
            AuthenticationScope {
                sensitive: Some(SensitiveScope::Export(scope)),
                ..Default::default()
            },
        )
    }

    #[cfg(windows)]
    pub(crate) fn require_file_import_grant(
        &self,
        caller: ExecutionIdentity,
        vault: VaultId,
        anchor: ResourceId,
    ) -> Result<(), Error> {
        let state = self.authority()?;
        if !state.accepting {
            return Err(Error::Unavailable);
        }
        if !policy::allows(
            &state.grants,
            Access {
                principal: caller.principal,
                vault,
                resource: anchor,
                operation: Operation::Create,
            },
        ) {
            return Err(Error::Denied(Denied::PolicyDenied));
        }
        Ok(())
    }

    #[cfg(any(windows, test))]
    pub(crate) fn begin_file_import_authentication(
        &self,
        deadline: u64,
        intent: ApprovalIntent,
        scope: FileImportScope,
    ) -> Result<AuthenticationAttempt, Error> {
        self.begin_file_copy(deadline, intent, scope, None)
    }

    #[cfg(windows)]
    pub(crate) fn begin_scoped_file_import(
        &self,
        deadline: u64,
        intent: ApprovalIntent,
        scope: FileImportScope,
        folder: SessionId,
    ) -> Result<AuthenticationAttempt, Error> {
        self.begin_file_copy(deadline, intent, scope, Some(folder))
    }

    #[cfg(any(windows, test))]
    fn begin_file_copy(
        &self,
        deadline: u64,
        intent: ApprovalIntent,
        scope: FileImportScope,
        folder: Option<SessionId>,
    ) -> Result<AuthenticationAttempt, Error> {
        #[cfg(not(windows))]
        debug_assert!(folder.is_none());
        if intent.vault != scope.collection.vault
            || intent.resources != [scope.anchor]
            || intent.operations != [Operation::Create]
            || [
                scope.collection.vault.0,
                scope.collection.collection,
                scope.collection.key_id,
                scope.anchor.0,
                scope.resource.0,
            ]
            .contains(&[0; 16])
            || scope.anchor == scope.resource
            || scope.inventory == [0; 32]
        {
            return Err(Error::Denied(Denied::InvalidApproval));
        }
        self.begin_scoped_authentication(
            deadline,
            intent,
            &[Operation::Create],
            AuthenticationScope {
                sensitive: Some(SensitiveScope::FileImport(scope)),
                #[cfg(windows)]
                file_import_parent: folder,
                ..Default::default()
            },
        )
    }

    pub fn begin_restore_authentication(
        &self,
        deadline: u64,
        intent: ApprovalIntent,
        scope: RestoreScope,
    ) -> Result<AuthenticationAttempt, Error> {
        if intent.vault != scope.vault
            || intent.resources != [scope.resource]
            || intent.operations != [Operation::Restore]
            || scope.resource.0 == [0; 16]
            || scope.retained.0 == [0; 16]
            || scope.current.0 == [0; 16]
            || scope.retained == scope.current
        {
            return Err(Error::Denied(Denied::InvalidApproval));
        }
        self.begin_scoped_authentication(
            deadline,
            intent,
            &[Operation::Restore],
            AuthenticationScope {
                sensitive: Some(SensitiveScope::Restore(scope)),
                ..Default::default()
            },
        )
    }

    pub fn begin_delete_authentication(
        &self,
        deadline: u64,
        intent: ApprovalIntent,
        scope: DeleteScope,
    ) -> Result<AuthenticationAttempt, Error> {
        if intent.vault != scope.vault
            || intent.resources != [scope.resource]
            || intent.operations != [Operation::Delete]
            || scope.resource.0 == [0; 16]
            || scope.current.0 == [0; 16]
        {
            return Err(Error::Denied(Denied::InvalidApproval));
        }
        self.begin_scoped_authentication(
            deadline,
            intent,
            &[Operation::Delete],
            AuthenticationScope {
                sensitive: Some(SensitiveScope::Delete(scope)),
                ..Default::default()
            },
        )
    }

    pub fn begin_deleted_restore_authentication(
        &self,
        deadline: u64,
        intent: ApprovalIntent,
        scope: DeletedRestoreScope,
    ) -> Result<AuthenticationAttempt, Error> {
        if intent.vault != scope.vault
            || intent.resources != [scope.resource]
            || intent.operations != [Operation::Restore]
            || scope.resource.0 == [0; 16]
            || scope.removed.0 == [0; 16]
            || scope.retained.0 == [0; 16]
        {
            return Err(Error::Denied(Denied::InvalidApproval));
        }
        self.begin_scoped_authentication(
            deadline,
            intent,
            &[Operation::Restore],
            AuthenticationScope {
                sensitive: Some(SensitiveScope::RestoreDeleted(scope)),
                ..Default::default()
            },
        )
    }

    /// Start a fresh scoped approval for one resource's display metadata.
    pub fn begin_metadata_authentication(
        &self,
        deadline: u64,
        intent: ApprovalIntent,
    ) -> Result<AuthenticationAttempt, Error> {
        if intent.resources.len() != 1 || !intent.is_metadata_only() {
            return Err(Error::Denied(Denied::InvalidApproval));
        }
        self.begin_scoped_authentication(
            deadline,
            intent,
            &[Operation::BrowseMetadata],
            AuthenticationScope::default(),
        )
    }

    #[cfg(any(windows, test))]
    pub(crate) fn begin_history_preview_authentication(
        &self,
        deadline: u64,
        intent: ApprovalIntent,
        source: HistoryPreviewSource,
        scope: HistoryPreviewScope,
    ) -> Result<AuthenticationAttempt, Error> {
        let recipient = intent.execution;
        if intent.operations != [Operation::View]
            || intent.resources != [source.target.resource]
            || intent.vault != source.target.vault
            || scope.collection.vault != intent.vault
            || recipient.principal != source.execution.principal
            || recipient.logon != source.execution.logon
            || recipient.windows_session != source.execution.windows_session
            || recipient.process_instance == source.execution.process_instance
            || scope.current.0 == [0; 16]
            || scope.retained.0 == [0; 16]
            || scope.checkpoint.sequence == 0
        {
            return Err(Error::Denied(Denied::OutOfScope));
        }
        self.begin_scoped_authentication(
            deadline,
            intent,
            &[Operation::View],
            AuthenticationScope {
                sensitive: Some(SensitiveScope::HistoryPreview(scope)),
                preview_source: Some(source),
                ..Default::default()
            },
        )
    }

    /// Begin a trusted folder-metadata challenge for a strictly ordered list
    /// of resource IDs resolved in one folder by the broker. The verifier
    /// must validate the exact list before preparing storage access.
    pub fn begin_folder_metadata_authentication(
        &self,
        deadline: u64,
        intent: ApprovalIntent,
    ) -> Result<AuthenticationAttempt, Error> {
        self.begin_folder_metadata_with_source(deadline, intent, None)
    }

    pub(crate) fn begin_folder_metadata_with_source(
        &self,
        deadline: u64,
        intent: ApprovalIntent,
        source: Option<FolderSource>,
    ) -> Result<AuthenticationAttempt, Error> {
        if !intent.is_folder_metadata() {
            return Err(Error::Denied(Denied::InvalidApproval));
        }
        self.begin_scoped_authentication(
            deadline,
            intent,
            &[Operation::BrowseMetadata],
            AuthenticationScope {
                folder_metadata: true,
                folder_source: source,
                ..Default::default()
            },
        )
    }

    /// Start a folder unlock bound to the immutable allow-list review.
    #[cfg(all(windows, feature = "winfsp-pilot", mexasafe_native_workspace))]
    pub(crate) fn begin_protected_folder_authentication(
        &self,
        deadline: u64,
        intent: ApprovalIntent,
        program_digest: [u8; 32],
    ) -> Result<AuthenticationAttempt, Error> {
        if !intent.is_folder_metadata()
            || intent.presence_profile != PresenceProfile::ConnectionMonitored
            || program_digest == [0; 32]
        {
            return Err(Error::Denied(Denied::InvalidApproval));
        }
        self.begin_scoped_authentication(
            deadline,
            intent,
            &[Operation::BrowseMetadata],
            AuthenticationScope {
                folder_metadata: true,
                program_digest: Some(program_digest),
                ..Default::default()
            },
        )
    }

    #[cfg(all(windows, feature = "winfsp-pilot", mexasafe_native_workspace))]
    pub(crate) fn require_protected_folder_programs(
        &self,
        attempt: AuthenticationAttempt,
        deadline: u64,
        intent: &ApprovalIntent,
        program_digest: [u8; 32],
    ) -> Result<(), Error> {
        let mut state = self.authority()?;
        let record = state.review_attachment(attempt, deadline, intent, self.now())?;
        if record
            .authentication
            .as_ref()
            .and_then(|pending| pending.program_digest)
            != Some(program_digest)
        {
            return Err(Error::Denied(Denied::InvalidApproval));
        }
        Ok(())
    }

    /// Register a separate approval for a broker-prepared recipient execution.
    pub fn begin_handoff_authentication(
        &self,
        deadline: u64,
        intent: ApprovalIntent,
        source_session: SessionId,
        source_execution: ExecutionIdentity,
        version: VersionId,
    ) -> Result<AuthenticationAttempt, Error> {
        let mode = intent
            .editor_mode()
            .ok_or(Error::Denied(Denied::InvalidApproval))?;
        let recipient = intent.execution;
        let [resource] = intent.resources.as_slice() else {
            return Err(Error::Denied(Denied::InvalidApproval));
        };
        if recipient.process_instance == source_execution.process_instance
            || recipient.principal != source_execution.principal
            || recipient.logon != source_execution.logon
            || recipient.windows_session != source_execution.windows_session
        {
            return Err(Error::Denied(Denied::OutOfScope));
        }
        let source = self.handoff_source(
            source_execution,
            DocumentTarget {
                session: source_session,
                vault: intent.vault,
                resource: *resource,
            },
            Handoff {
                version,
                recipient: recipient.profile,
                mode,
            },
        )?;
        self.begin_scoped_authentication(
            deadline,
            intent,
            &[Operation::View, Operation::Edit],
            AuthenticationScope {
                handoff: Some(source),
                ..Default::default()
            },
        )
    }

    #[cfg(any(windows, test))]
    pub(crate) fn authorize_handoff_request(
        &self,
        execution: ExecutionIdentity,
        target: DocumentTarget,
        request: Handoff,
    ) -> Result<u64, Error> {
        let source = self.handoff_source(execution, target, request)?;
        let mut state = self.authority()?;
        if !state.accepting {
            return Err(Error::Unavailable);
        }
        let now = self.now();
        let grants = state.authorize_handoff_source(source, now)?;
        state.require_document_child_slot(source.target.session, now)?;
        match grants {
            DocumentGrants::Managed(binding) => state
                .managed_documents
                .get(&binding.key)
                .filter(|current| current.sequence == binding.sequence && now < current.valid_until)
                .map(|current| current.valid_until)
                .ok_or(Error::Denied(Denied::Inactive)),
            _ => Ok(u64::MAX),
        }
    }

    fn handoff_source(
        &self,
        execution: ExecutionIdentity,
        target: DocumentTarget,
        request: Handoff,
    ) -> Result<HandoffSource, Error> {
        let route = HandoffRoute {
            vault: target.vault,
            resource: target.resource,
            source_profile: execution.profile,
            recipient_profile: request.recipient,
        };
        let maximum_mode = self
            .handoffs
            .get(&route)
            .ok_or(Error::Denied(Denied::OutOfScope))?;
        if route.source_profile == route.recipient_profile
            || (request.mode == broker::Mode::Edit && *maximum_mode != broker::Mode::Edit)
        {
            return Err(Error::Denied(Denied::OutOfScope));
        }
        Ok(HandoffSource {
            target,
            execution,
            mode: request.mode,
            version: request.version,
        })
    }

    fn begin_scoped_authentication(
        &self,
        deadline: u64,
        intent: ApprovalIntent,
        allowed: &[Operation],
        scope: AuthenticationScope,
    ) -> Result<AuthenticationAttempt, Error> {
        let challenge = new_challenge()?;
        #[cfg(all(windows, feature = "winfsp-pilot", mexasafe_native_workspace))]
        let challenge = if let Some(program_digest) = scope.program_digest {
            use sha2::{Digest, Sha256};
            let mut bound = Sha256::new();
            bound.update(b"Mexasafe protected-folder unlock v1\0");
            bound.update(challenge);
            bound.update(program_digest);
            bound.finalize().into()
        } else {
            challenge
        };
        let mut state = self.authority()?;
        if !state.accepting {
            return Err(Error::Unavailable);
        }
        let now = self.now();
        if deadline <= now
            || intent.expires_at <= now
            || intent.resources.is_empty()
            || intent.resources.len() > MAX_APPROVAL_RESOURCES
            || intent.operations.is_empty()
            || intent.operations.len() > 2
            || !intent.operations.iter().all(|op| allowed.contains(op))
        {
            return Err(Error::Denied(Denied::InvalidApproval));
        }
        #[cfg(all(windows, feature = "winfsp-pilot", mexasafe_native_workspace))]
        if scope.program_digest.is_some() && state.protected_policy_reload.contains(&intent.vault) {
            return Err(Error::Unavailable);
        }
        state.expire_document_authority(now);
        let document_grants = if let Some(source) = scope.handoff {
            let grants = state.authorize_handoff_source(source, now)?;
            state.require_document_child_slot(source.target.session, now)?;
            grants
        } else {
            scope.document_grants
        };
        let grants = match document_grants {
            DocumentGrants::Managed(binding) => Some(
                state
                    .managed_document_grants(binding)
                    .ok_or(Error::Denied(Denied::Inactive))?,
            ),
            DocumentGrants::Direct => Some(state.grants.as_slice()),
            #[cfg(any(windows, test))]
            DocumentGrants::AwaitingDirectory => None,
        };
        if grants.is_some_and(|grants| !intent.granted_by(grants)) {
            return Err(Error::Denied(Denied::PolicyDenied));
        }
        if let Some(source) = scope.folder_source {
            let destination = intent.execution;
            let same_file = intent.editor_mode().is_some()
                && intent.resources.as_slice() == [source.target.resource]
                && source.version.is_some_and(|version| version.0 != [0; 16]);
            if (!scope.folder_metadata && !same_file)
                || (scope.folder_metadata && source.version.is_some())
                || intent.vault != source.target.vault
                || destination.principal != source.execution.principal
                || destination.logon != source.execution.logon
                || destination.windows_session != source.execution.windows_session
                || destination.process_instance == source.execution.process_instance
            {
                return Err(Error::Denied(Denied::OutOfScope));
            }
            state.authorize_folder_source(source, now)?;
        }
        if let Some(source) = scope.preview_source {
            state.authorize_history_preview_source(source, now)?;
            state.require_document_child_slot(source.target.session, now)?;
        }
        #[cfg(windows)]
        if let (Some(folder), Some(SensitiveScope::FileImport(import))) =
            (scope.file_import_parent, scope.sensitive)
        {
            state
                .authorize_explorer_copy(
                    intent.execution,
                    folder,
                    import.collection.vault,
                    intent.credential,
                    now,
                )?
                .require_scope(import)?;
        }
        if state.session_count() >= self.capacity {
            return Err(Error::Capacity);
        }
        let id = state.next_id(self.epoch)?;
        let mut session = Session::new(id);
        session.begin_authentication().map_err(Error::Denied)?;
        let policy_revision = state.policy_revision;
        state.sessions.insert(
            id,
            Record {
                session,
                windows_session: intent.execution.windows_session,
                vault: intent.vault,
                credential: intent.credential,
                authentication: Some(PendingAuthentication {
                    challenge,
                    deadline,
                    policy_revision,
                    intent,
                    handoff: scope.handoff,
                    preview_source: scope.preview_source,
                    folder_source: scope.folder_source,
                    #[cfg(all(windows, feature = "winfsp-pilot", mexasafe_native_workspace))]
                    program_digest: scope.program_digest,
                }),
                approval_cancel: None,
                renewal: None,
                database_calls: 0,
                folder_metadata: scope.folder_metadata,
                #[cfg(all(windows, feature = "winfsp-pilot", mexasafe_native_workspace))]
                protected_mount: scope.program_digest.map(|_| ProtectedMountState::Preparing),
                folder_apps: None,
                #[cfg(windows)]
                explorer_copy_destination: None,
                #[cfg(windows)]
                file_import_parent: scope.file_import_parent,
                sensitive: scope.sensitive,
                document_change_cancel: None,
                delivered_document: None,
                last_document_save: None,
                reduced_desktop_protection: false,
                unencrypted_companion_profile: false,
                collection_review: None,
                handoff_resource: None,
                discarded_workspace_changes: false,
                preview_delivered: false,
                document_delivery_deadline: None,
                folder_presentation_deadline: None,
                initial_folder_source: None,
                awaiting_application: false,
                save_pause: None,
                document_version_pin: None,
                document_parent: None,
                document_grants,
                shared_host: None,
                hardware_approved_at: None,
            },
        );
        Ok(AuthenticationAttempt {
            session: id,
            challenge,
        })
    }

    /// Only a current pending approval may attach the exact execution it
    /// proposed. The host calls this before and after preparing the worker.
    pub fn validate_worker_attachment(
        &self,
        id: SessionId,
        identity: ExecutionIdentity,
    ) -> Result<(), Error> {
        let mut state = self.authority()?;
        state.pending_attachment(id, identity, self.now())?;
        Ok(())
    }

    /// Read the display scope from the same pending approval used for key release.
    #[cfg(any(windows, test))]
    pub(crate) fn pending_handoff_review(
        &self,
        attempt: AuthenticationAttempt,
        deadline: u64,
        intent: &ApprovalIntent,
    ) -> Result<Option<(ProfileId, VersionId)>, Error> {
        let mut state = self.authority()?;
        let record = state.review_attachment(attempt, deadline, intent, self.now())?;
        Ok(record
            .authentication
            .as_ref()
            .and_then(|pending| pending.handoff)
            .map(|source| (source.execution.profile, source.version)))
    }

    #[cfg(windows)]
    pub(crate) fn pending_folder_open_version(
        &self,
        attempt: AuthenticationAttempt,
        deadline: u64,
        intent: &ApprovalIntent,
    ) -> Result<Option<VersionId>, Error> {
        let mut state = self.authority()?;
        let record = state.review_attachment(attempt, deadline, intent, self.now())?;
        Ok(record
            .authentication
            .as_ref()
            .and_then(|pending| pending.folder_source)
            .and_then(|folder| folder.version))
    }

    #[cfg(windows)]
    pub(crate) fn pending_history_preview_review(
        &self,
        attempt: AuthenticationAttempt,
        deadline: u64,
        intent: &ApprovalIntent,
    ) -> Result<Option<HistoryPreviewScope>, Error> {
        let mut state = self.authority()?;
        let record = state.review_attachment(attempt, deadline, intent, self.now())?;
        Ok(record.history_preview_scope())
    }

    #[cfg(windows)]
    pub(crate) fn pending_file_import_review(
        &self,
        attempt: AuthenticationAttempt,
        deadline: u64,
        intent: &ApprovalIntent,
    ) -> Result<FileImportScope, Error> {
        let mut state = self.authority()?;
        let record = state.review_attachment(attempt, deadline, intent, self.now())?;
        match record.sensitive {
            Some(SensitiveScope::FileImport(scope)) => Ok(scope),
            _ => Err(Error::Denied(Denied::OutOfScope)),
        }
    }

    #[cfg(any(windows, test))]
    pub(crate) fn pending_restore_review(
        &self,
        attempt: AuthenticationAttempt,
        deadline: u64,
        intent: &ApprovalIntent,
    ) -> Result<RestoreScope, Error> {
        let mut state = self.authority()?;
        let record = state.review_attachment(attempt, deadline, intent, self.now())?;
        match record.sensitive {
            Some(SensitiveScope::Restore(scope)) => Ok(scope),
            _ => Err(Error::Denied(Denied::OutOfScope)),
        }
    }

    #[cfg(windows)]
    pub(crate) fn pending_delete_review(
        &self,
        attempt: AuthenticationAttempt,
        deadline: u64,
        intent: &ApprovalIntent,
    ) -> Result<DeleteScope, Error> {
        let mut state = self.authority()?;
        let record = state.review_attachment(attempt, deadline, intent, self.now())?;
        match record.sensitive {
            Some(SensitiveScope::Delete(scope)) => Ok(scope),
            _ => Err(Error::Denied(Denied::OutOfScope)),
        }
    }

    #[cfg(windows)]
    pub(crate) fn pending_deleted_restore_review(
        &self,
        attempt: AuthenticationAttempt,
        deadline: u64,
        intent: &ApprovalIntent,
    ) -> Result<DeletedRestoreScope, Error> {
        let mut state = self.authority()?;
        let record = state.review_attachment(attempt, deadline, intent, self.now())?;
        match record.sensitive {
            Some(SensitiveScope::RestoreDeleted(scope)) => Ok(scope),
            _ => Err(Error::Denied(Denied::OutOfScope)),
        }
    }

    /// Bind one cancellation observer to this exact challenge and execution.
    /// Registration and revocation are ordered by the authority lock.
    pub fn watch_approval(
        &self,
        attempt: AuthenticationAttempt,
        identity: ExecutionIdentity,
    ) -> Result<ApprovalCancellation, Error> {
        let mut state = self.authority()?;
        let record = state.pending_attachment(attempt.session, identity, self.now())?;
        let pending = record
            .authentication
            .as_ref()
            .ok_or(Error::Denied(Denied::InvalidTransition))?;
        if pending.challenge != attempt.challenge {
            return Err(Error::Denied(Denied::InvalidApproval));
        }
        if record.approval_cancel.is_some() {
            return Err(Error::Denied(Denied::InvalidTransition));
        }
        let (send, receive) = mpsc::sync_channel(1);
        record.approval_cancel = Some(send);
        Ok(ApprovalCancellation {
            session: attempt.session,
            receive,
        })
    }

    #[cfg(any(windows, test))]
    pub(crate) fn watch_document_change_cancel(
        &self,
        attempt: AuthenticationAttempt,
        execution: ExecutionIdentity,
    ) -> Result<Arc<AtomicBool>, Error> {
        let mut state = self.authority()?;
        let record = state.pending_attachment(attempt.session, execution, self.now())?;
        if !matches!(
            record.sensitive,
            Some(
                SensitiveScope::Restore(_)
                    | SensitiveScope::RestoreDeleted(_)
                    | SensitiveScope::Delete(_)
            )
        ) || record.document_change_cancel.is_some()
            || record
                .authentication
                .as_ref()
                .is_none_or(|pending| pending.challenge != attempt.challenge)
        {
            return Err(Error::Denied(Denied::OutOfScope));
        }
        let flag = Arc::new(AtomicBool::new(false));
        record.document_change_cancel = Some(Arc::clone(&flag));
        Ok(flag)
    }

    /// Check the exact document scope before accepting an assertion or
    /// unwrapping a collection key. Activation rechecks the same challenge.
    #[cfg(any(windows, test))]
    pub(crate) fn validate_document_approval(
        &self,
        target: DocumentTarget,
        evidence: &AuthenticationEvidence,
    ) -> Result<Option<VersionId>, Error> {
        self.validate_initial_approval(target, evidence, None, |operations| {
            operations.contains(&Operation::View)
        })
    }

    #[cfg(any(windows, test))]
    pub(crate) fn validate_history_preview_approval(
        &self,
        target: DocumentTarget,
        evidence: &AuthenticationEvidence,
        scope: HistoryPreviewScope,
    ) -> Result<(), Error> {
        self.validate_initial_approval(
            target,
            evidence,
            Some(SensitiveScope::HistoryPreview(scope)),
            |operations| operations == [Operation::View],
        )
        .map(|_| ())
    }

    #[cfg(any(windows, test))]
    pub(crate) fn validate_file_import_approval(
        &self,
        session: SessionId,
        evidence: &AuthenticationEvidence,
        scope: FileImportScope,
    ) -> Result<(), Error> {
        self.validate_initial_approval(
            DocumentTarget {
                session,
                vault: scope.collection.vault,
                resource: scope.anchor,
            },
            evidence,
            Some(SensitiveScope::FileImport(scope)),
            |operations| operations == [Operation::Create],
        )
        .map(|_| ())
    }

    #[cfg(any(windows, test))]
    pub(crate) fn validate_metadata_approval(
        &self,
        target: DocumentTarget,
        evidence: &AuthenticationEvidence,
    ) -> Result<Option<VersionId>, Error> {
        self.validate_initial_approval(target, evidence, None, |operations| {
            operations == [Operation::BrowseMetadata]
        })
    }

    #[cfg(any(windows, test))]
    pub(crate) fn validate_export_approval(
        &self,
        target: DocumentTarget,
        evidence: &AuthenticationEvidence,
        scope: ExportScope,
    ) -> Result<(), Error> {
        self.validate_initial_approval(
            target,
            evidence,
            Some(SensitiveScope::Export(scope)),
            |operations| operations == [Operation::Export],
        )
        .map(|_| ())
    }

    #[cfg(any(windows, test))]
    pub(crate) fn validate_restore_approval(
        &self,
        target: DocumentTarget,
        evidence: &AuthenticationEvidence,
        scope: RestoreScope,
    ) -> Result<(), Error> {
        self.validate_initial_approval(
            target,
            evidence,
            Some(SensitiveScope::Restore(scope)),
            |operations| operations == [Operation::Restore],
        )
        .map(|_| ())
    }

    #[cfg(any(windows, test))]
    pub(crate) fn validate_delete_approval(
        &self,
        target: DocumentTarget,
        evidence: &AuthenticationEvidence,
        scope: DeleteScope,
    ) -> Result<(), Error> {
        self.validate_initial_approval(
            target,
            evidence,
            Some(SensitiveScope::Delete(scope)),
            |operations| operations == [Operation::Delete],
        )
        .map(|_| ())
    }

    #[cfg(any(windows, test))]
    pub(crate) fn validate_deleted_restore_approval(
        &self,
        target: DocumentTarget,
        evidence: &AuthenticationEvidence,
        scope: DeletedRestoreScope,
    ) -> Result<(), Error> {
        self.validate_initial_approval(
            target,
            evidence,
            Some(SensitiveScope::RestoreDeleted(scope)),
            |operations| operations == [Operation::Restore],
        )
        .map(|_| ())
    }

    fn validate_initial_approval(
        &self,
        target: DocumentTarget,
        evidence: &AuthenticationEvidence,
        sensitive: Option<SensitiveScope>,
        permits: impl FnOnce(&[Operation]) -> bool,
    ) -> Result<Option<VersionId>, Error> {
        self.validate_initial_scope(
            FolderMetadataTarget {
                session: target.session,
                vault: target.vault,
                resources: std::slice::from_ref(&target.resource),
            },
            evidence,
            sensitive,
            false,
            permits,
        )
    }

    /// Check the exact ordered set approved for the restricted folder worker.
    pub fn validate_folder_metadata_approval(
        &self,
        session: SessionId,
        vault: VaultId,
        resources: &[ResourceId],
        evidence: &AuthenticationEvidence,
    ) -> Result<(), Error> {
        self.validate_initial_scope(
            FolderMetadataTarget {
                session,
                vault,
                resources,
            },
            evidence,
            None,
            true,
            |operations| operations == [Operation::BrowseMetadata],
        )
        .map(|_| ())
    }

    fn validate_initial_scope(
        &self,
        target: FolderMetadataTarget<'_>,
        evidence: &AuthenticationEvidence,
        sensitive: Option<SensitiveScope>,
        folder_metadata: bool,
        permits: impl FnOnce(&[Operation]) -> bool,
    ) -> Result<Option<VersionId>, Error> {
        let mut state = self.authority()?;
        if !state.accepting {
            return Err(Error::Unavailable);
        }
        let revision = state.policy_revision;
        let now = self.now();
        state.expire_document_authority(now);
        let record = state
            .sessions
            .get_mut(&target.session)
            .ok_or(Error::UnknownSession)?;
        record.expire_pending(now);
        record.require_directory_admission()?;
        let pending = record
            .authentication
            .as_ref()
            .ok_or(Error::Denied(Denied::InvalidTransition))?;
        if pending.policy_revision != revision {
            return Err(Error::PolicyChanged);
        }
        let intent = &pending.intent;
        if intent.execution != evidence.execution
            || intent.credential != evidence.credential
            || intent.presence_profile != evidence.presence_profile
            || pending.challenge != evidence.challenge
            || evidence.presence_valid_until <= now
        {
            return Err(Error::Denied(Denied::InvalidApproval));
        }
        if intent.vault != target.vault
            || intent.resources.as_slice() != target.resources
            || record.sensitive != sensitive
            || record.folder_metadata != folder_metadata
            || !permits(&intent.operations)
        {
            return Err(Error::Denied(Denied::OutOfScope));
        }
        let source = pending.handoff;
        let folder_source = pending.folder_source;
        let preview_source = pending.preview_source;
        state.recheck_pending_sources(
            target.session,
            source,
            folder_source,
            preview_source,
            now,
        )?;
        Ok(source
            .map(|source| source.version)
            .or_else(|| folder_source.and_then(|source| source.version)))
    }

    /// Consume verification for this pending ID. Scope and expiry come from
    /// the stored approval, never from the verifier callback.
    pub fn activate(&self, id: SessionId, evidence: AuthenticationEvidence) -> Result<(), Error> {
        self.activate_with_delivery(
            id,
            ActivationEvidence::Hardware {
                proof: evidence,
                folder_apps: None,
            },
            false,
        )
    }

    #[cfg(any(windows, test))]
    pub(crate) fn activate_reader(
        &self,
        id: SessionId,
        evidence: AuthenticationEvidence,
    ) -> Result<(), Error> {
        self.activate_with_delivery(
            id,
            ActivationEvidence::Hardware {
                proof: evidence,
                folder_apps: None,
            },
            true,
        )
    }

    #[cfg(any(windows, test))]
    pub(crate) fn activate_folder_with_apps(
        &self,
        id: SessionId,
        proof: AuthenticationEvidence,
        folder_apps: Arc<BTreeMap<ProfileId, broker::Mode>>,
    ) -> Result<(), Error> {
        self.activate_with_delivery(
            id,
            ActivationEvidence::Hardware {
                proof,
                folder_apps: Some(folder_apps),
            },
            false,
        )
    }

    #[cfg(any(windows, test))]
    pub(crate) fn activate_unlocked_folder_document(
        &self,
        id: SessionId,
        execution: ExecutionIdentity,
        credential: [u8; 16],
        await_first_delivery: bool,
    ) -> Result<(), Error> {
        self.activate_with_delivery(
            id,
            ActivationEvidence::UnlockedFolder {
                execution,
                credential,
            },
            await_first_delivery,
        )
    }

    /// ADR 0766 stage 1: activate a folder session reached by navigation
    /// without a new hardware assertion. The parent must be a live,
    /// hardware-approved folder session of the same principal, logon,
    /// credential, and vault that carries a navigation grant. The grant's
    /// app map can be empty for Explorer. The child's expiry and presence
    /// lease come from the parent.
    #[cfg(any(windows, test))]
    pub(crate) fn activate_unlocked_folder_navigation(
        &self,
        id: SessionId,
        execution: ExecutionIdentity,
        credential: [u8; 16],
        retain_parent: bool,
    ) -> Result<(), Error> {
        self.activate_with_delivery(
            id,
            ActivationEvidence::UnlockedFolderNavigation {
                execution,
                credential,
                retain_parent,
            },
            false,
        )
    }

    fn activate_with_delivery(
        &self,
        id: SessionId,
        evidence: ActivationEvidence,
        await_first_delivery: bool,
    ) -> Result<(), Error> {
        let mut state = self.authority()?;
        let revision = state.policy_revision;
        let now = self.now();
        state.expire_document_authority(now);
        let record = state.sessions.get_mut(&id).ok_or(Error::UnknownSession)?;
        record.require_directory_admission()?;
        let pending = record
            .authentication
            .take()
            .ok_or(Error::Denied(Denied::InvalidTransition))?;
        let source_authority = state.authorize_pending_sources(
            pending.handoff,
            pending.folder_source,
            pending.preview_source,
            now,
        );
        let explorer_parent = match &evidence {
            #[cfg(any(windows, test))]
            ActivationEvidence::UnlockedFolderNavigation {
                retain_parent: true,
                ..
            } => pending.folder_source.map(|source| source.target.session),
            _ => None,
        };
        // ADR 0766 stage 1: scope inherited from the navigation parent.
        let navigation_grant: Option<NavigationGrant> = match &evidence {
            #[cfg(any(windows, test))]
            ActivationEvidence::UnlockedFolderNavigation {
                execution,
                credential,
                ..
            } => pending
                .folder_source
                .filter(|source| {
                    source.version.is_none()
                        && pending.intent.is_folder_metadata()
                        && pending.intent.execution == *execution
                        && source.execution.principal == execution.principal
                        && source.execution.logon == execution.logon
                        && source.execution.windows_session == execution.windows_session
                        && pending.intent.credential == *credential
                        && pending.intent.presence_profile == PresenceProfile::ConnectionMonitored
                })
                .and_then(|source| {
                    let parent_record = state.sessions.get(&source.target.session)?;
                    let apps = parent_record.folder_apps.clone()?;
                    let parent = parent_record.session.approval()?;
                    (parent_record.folder_metadata
                        && parent.execution == source.execution
                        && parent.vault == pending.intent.vault
                        && parent.credential == *credential
                        && parent.presence_profile == PresenceProfile::ConnectionMonitored)
                        .then_some((parent.expires_at, parent.presence_valid_until, apps))
                }),
            _ => None,
        };
        let folder_grant: Option<(SessionId, u64, u64)> = match &evidence {
            ActivationEvidence::Hardware { .. } => None,
            #[cfg(any(windows, test))]
            ActivationEvidence::UnlockedFolderNavigation { .. } => None,
            #[cfg(any(windows, test))]
            ActivationEvidence::UnlockedFolder {
                execution,
                credential,
            } => pending
                .folder_source
                .filter(|source| {
                    source.version.is_some()
                        && pending.intent.editor_mode().is_some()
                        && pending.intent.execution == *execution
                        && source.execution.principal == execution.principal
                        && source.execution.logon == execution.logon
                        && source.execution.windows_session == execution.windows_session
                        && pending.intent.credential == *credential
                        && pending.intent.presence_profile == PresenceProfile::ConnectionMonitored
                })
                .and_then(|source| {
                    let mode = pending.intent.editor_mode()?;
                    let parent_record = state.sessions.get(&source.target.session)?;
                    let allowed = parent_record
                        .folder_apps
                        .as_ref()?
                        .get(&execution.profile)?;
                    if mode == broker::Mode::Edit && *allowed != mode {
                        return None;
                    }
                    let parent = parent_record.session.approval()?;
                    (parent.execution == source.execution
                        && parent.credential == *credential
                        && parent.presence_profile == PresenceProfile::ConnectionMonitored)
                        .then_some((
                            source.target.session,
                            parent.expires_at,
                            parent.presence_valid_until,
                        ))
                }),
        };
        let record = state.sessions.get_mut(&id).ok_or(Error::UnknownSession)?;
        if now >= pending.deadline || now >= pending.intent.expires_at {
            let reason = if record.folder_metadata || pending.folder_source.is_some() {
                RevokeReason::FolderApprovalExpired
            } else {
                RevokeReason::Expired
            };
            record.revoke(reason);
            return Err(Error::Denied(Denied::InvalidApproval));
        }
        if revision != pending.policy_revision {
            record.revoke(RevokeReason::PolicyChanged);
            return Err(Error::PolicyChanged);
        }
        if let Err(error) = source_authority {
            record.revoke(if pending.handoff.is_some() {
                RevokeReason::HandoffSourceUnavailable
            } else {
                RevokeReason::VerificationFailed
            });
            return Err(error);
        }
        let intent = pending.intent;
        let hardware_proof = matches!(evidence, ActivationEvidence::Hardware { .. });
        let (expires_at, presence_valid_until, folder_apps) = match evidence {
            ActivationEvidence::Hardware {
                proof: evidence,
                folder_apps,
            } if evidence.challenge == pending.challenge
                && evidence.credential == intent.credential
                && evidence.execution == intent.execution
                && evidence.presence_profile == intent.presence_profile
                && (folder_apps.is_none()
                    || (record.folder_metadata
                        && intent.presence_profile == PresenceProfile::ConnectionMonitored)) =>
            {
                (
                    intent.expires_at,
                    evidence.presence_valid_until,
                    folder_apps,
                )
            }
            #[cfg(any(windows, test))]
            ActivationEvidence::UnlockedFolder { .. } => {
                let Some((_, expires_at, presence_valid_until)) = folder_grant else {
                    record.revoke(RevokeReason::VerificationFailed);
                    return Err(Error::Denied(Denied::InvalidApproval));
                };
                (
                    intent.expires_at.min(expires_at),
                    presence_valid_until,
                    None,
                )
            }
            #[cfg(any(windows, test))]
            ActivationEvidence::UnlockedFolderNavigation { .. } => {
                let Some((expires_at, presence_valid_until, apps)) =
                    navigation_grant.filter(|_| record.folder_metadata)
                else {
                    record.revoke(RevokeReason::VerificationFailed);
                    return Err(Error::Denied(Denied::InvalidApproval));
                };
                (
                    intent.expires_at.min(expires_at),
                    presence_valid_until,
                    Some(apps),
                )
            }
            _ => {
                record.revoke(RevokeReason::VerificationFailed);
                return Err(Error::Denied(Denied::InvalidApproval));
            }
        };
        #[cfg(any(windows, test))]
        let report_started = lifecycle_audit::is_access_session(&intent.operations);
        let approval = Approval {
            execution: intent.execution,
            vault: intent.vault,
            resources: intent.resources,
            operations: intent.operations,
            credential: intent.credential,
            presence_profile: intent.presence_profile,
            policy_revision: revision,
            revocation_generation: 0,
            expires_at,
            presence_valid_until,
        };
        record
            .session
            .activate(approval, now)
            .inspect_err(|_| record.revoke(RevokeReason::VerificationFailed))
            .map_err(Error::Denied)?;
        record.approval_cancel = None;
        record.folder_apps = folder_apps;
        record.hardware_approved_at = hardware_proof.then_some(now);
        record.awaiting_application = false;
        record.document_delivery_deadline = (await_first_delivery
            || pending
                .folder_source
                .is_some_and(|source| source.version.is_some()))
        .then(|| now.saturating_add(broker::INITIAL_DOCUMENT_DELIVERY_MS));
        record.folder_presentation_deadline = (record.folder_metadata
            && pending.folder_source.is_some())
        .then(|| now.saturating_add(broker::INITIAL_FOLDER_PRESENTATION_MS));
        if record.document_delivery_deadline.is_some()
            || record.folder_presentation_deadline.is_some()
        {
            record.initial_folder_source = pending.folder_source;
        }
        record.document_version_pin = pending
            .handoff
            .map(|source| source.version)
            .or_else(|| pending.folder_source.and_then(|source| source.version));
        record.document_parent = folder_grant
            .map(|(session, _, _)| session)
            .or(explorer_parent)
            .or_else(|| {
                pending
                    .handoff
                    .map(|source| source.target.session)
                    .or_else(|| pending.preview_source.map(|source| source.target.session))
            });
        #[cfg(any(windows, test))]
        if report_started && let Some(sink) = &state.lifecycle_audit {
            sink.record(
                id,
                intent.vault,
                intent.execution.principal,
                Kind::SessionStarted,
            );
        }
        Ok(())
    }

    /// The transport supplies a fresh OS-established caller for each request.
    pub fn dispatch_frame(
        &self,
        caller: ExecutionIdentity,
        frame: &[u8],
    ) -> Result<[u8; wire::RESPONSE_BYTES], Error> {
        let request = wire::decode_request(frame).map_err(Error::Frame)?;
        let id = match request.command {
            Command::Status => None,
            Command::Lock { session }
            | Command::SessionStatus { session }
            | Command::CheckAccess { session, .. } => Some(session),
        };
        let mut state = self.authority()?;
        if !state.accepting {
            return Err(Error::Unavailable);
        }
        let now = self.now();
        if let Some(id) = id {
            let _ = state.refresh_document_ancestors(id, now);
        }
        let Authority {
            policy_revision,
            grants,
            sessions,
            managed_documents,
            ..
        } = &mut *state;
        let mut record = id.and_then(|id| sessions.get_mut(&id));
        let grants = if let Some(record) = record.as_mut() {
            record.expire_pending(now);
            record.current_grants(grants, managed_documents, now)
        } else {
            grants
        };
        let pending_execution = record
            .as_ref()
            .and_then(|record| record.authentication.as_ref())
            .map(|pending| pending.intent.execution);
        let response = ipc::dispatch(
            request,
            record.as_deref_mut().map(|record| &mut record.session),
            ipc::Context {
                caller,
                pending_execution,
                now,
                policy_revision: *policy_revision,
                revocation_generation: 0,
                grants,
            },
        );
        if let Some(record) = record
            && record.session.state() == State::Revoking(RevokeReason::UserLocked)
        {
            record.revoke(RevokeReason::UserLocked);
        }
        Ok(response)
    }

    /// Replace the current policy and revoke existing authority together.
    pub fn replace_policy(&self, grants: Vec<Grant>) -> Result<(), Error> {
        let mut state = self.authority()?;
        state.policy_revision = state
            .policy_revision
            .checked_add(1)
            .ok_or(Error::Unavailable)?;
        state.grants = grants;
        #[cfg(windows)]
        state.granted_file_copies.clear();
        state.managed_documents.clear();
        state.shared_documents.clear();
        state.end_management(RevokeReason::PolicyChanged);
        for record in state.sessions.values_mut() {
            record.revoke(RevokeReason::PolicyChanged);
        }
        Ok(())
    }

    /// List only opaque IDs in current view grants. This creates no session
    /// and does not access the encrypted approval catalog.
    pub fn resource_grants(
        &self,
        principal: PrincipalId,
        request: broker::resources::Request,
    ) -> Result<broker::resources::Page, Error> {
        self.resource_grants_for(principal, request, Operation::View, &[])
    }

    #[cfg(any(windows, test))]
    pub(crate) fn resource_grants_with_directory(
        &self,
        principal: PrincipalId,
        request: broker::resources::Request,
        directory: &[Grant],
        operation: Operation,
    ) -> Result<broker::resources::Page, Error> {
        self.resource_grants_for(principal, request, operation, directory)
    }

    /// Discover metadata grants without opening a session or exposing names.
    pub fn metadata_resource_grants(
        &self,
        principal: PrincipalId,
        request: broker::resources::Request,
    ) -> Result<broker::resources::Page, Error> {
        self.resource_grants_for(principal, request, Operation::BrowseMetadata, &[])
    }

    fn resource_grants_for(
        &self,
        principal: PrincipalId,
        request: broker::resources::Request,
        operation: Operation,
        directory: &[Grant],
    ) -> Result<broker::resources::Page, Error> {
        use broker::resources::{Entry, PAGE_LIMIT, Page};

        let state = self.authority()?;
        if !state.accepting {
            return Err(Error::Unavailable);
        }
        let after = request.after.unwrap_or(ResourceId([0; 16]));
        let sources = [state.grants.as_slice(), directory];
        let mut page = BTreeSet::new();
        for grant in sources
            .into_iter()
            .flat_map(|grants| policy::scope_grants(grants, principal, request.vault, operation))
        {
            for &resource in grant.resources.iter().filter(|&&resource| resource > after) {
                page.insert(resource);
                if page.len() > PAGE_LIMIT + 1 {
                    page.pop_last();
                }
            }
        }
        let more = page.len() > PAGE_LIMIT;
        let entries = page
            .into_iter()
            .take(PAGE_LIMIT)
            .map(|resource| {
                let view = Access {
                    principal,
                    vault: request.vault,
                    resource,
                    operation: Operation::View,
                };
                let edit = Access {
                    operation: Operation::Edit,
                    ..view
                };
                Entry {
                    resource,
                    edit_granted: operation == Operation::View
                        && sources.into_iter().any(|grants| {
                            policy::allows(grants, view) && policy::allows(grants, edit)
                        }),
                }
            })
            .collect();
        Ok(Page { entries, more })
    }

    #[cfg(windows)]
    pub(crate) fn permits_activity_review(
        &self,
        principal: PrincipalId,
        vault: VaultId,
    ) -> Result<bool, Error> {
        let state = self.authority()?;
        Ok(state.accepting
            && state
                .recovery_grants
                .iter()
                .any(|&(operator, scope, _)| operator == principal && scope == vault))
    }

    #[cfg(windows)]
    pub(crate) fn permits_managed_policy_review(
        &self,
        principal: PrincipalId,
        vault: VaultId,
    ) -> Result<bool, Error> {
        let state = self.authority()?;
        Ok(state.accepting
            && policy::scope_grants(&state.grants, principal, vault, Operation::ManagePolicy)
                .any(|grant| !grant.resources.is_empty()))
    }

    #[cfg(windows)]
    pub(crate) fn domain_role_assignments(
        &self,
        vault: VaultId,
    ) -> Result<BTreeMap<PrincipalId, u8>, Error> {
        Ok(self.domain_role_review(vault)?.assignments)
    }

    #[cfg(windows)]
    pub(crate) fn domain_role_review(&self, vault: VaultId) -> Result<DomainRoleReview, Error> {
        use vault_protocol::broker::domain_review::{MANAGE_POLICY, RECOVER};
        let state = self.authority()?;
        if !state.accepting {
            return Err(Error::Unavailable);
        }
        let mut review = DomainRoleReview::default();
        for grant in state.grants.iter().filter(|grant| {
            grant.vault == vault
                && !grant.resources.is_empty()
                && grant.operations.contains(&Operation::ManagePolicy)
        }) {
            *review.assignments.entry(grant.principal).or_default() |= MANAGE_POLICY;
            review.management.extend(
                grant
                    .resources
                    .iter()
                    .map(|&resource| (grant.principal, resource)),
            );
        }
        for &(principal, scope, credential) in &state.recovery_grants {
            if scope == vault {
                *review.assignments.entry(principal).or_default() |= RECOVER;
                review.recovery.insert((principal, credential));
            }
        }
        Ok(review)
    }

    /// Return the editing flag for an eligible application discovery scope.
    #[cfg(windows)]
    pub(crate) fn application_discovery_grant(
        &self,
        principal: PrincipalId,
        vault: VaultId,
        resource: ResourceId,
        metadata: bool,
    ) -> Result<Option<bool>, Error> {
        let state = self.authority()?;
        if !state.accepting {
            return Err(Error::Unavailable);
        }
        let allows = |operation| {
            policy::allows(
                &state.grants,
                Access {
                    principal,
                    vault,
                    resource,
                    operation,
                },
            )
        };
        Ok(if metadata {
            allows(Operation::BrowseMetadata).then_some(false)
        } else {
            allows(Operation::View).then(|| allows(Operation::Edit))
        })
    }

    /// Called only after the broker authenticates the submitting logon and
    /// validates its open receipt. This grants no worker operations.
    pub(crate) fn observed_open_state(&self, id: SessionId) -> Result<broker::OpenState, Error> {
        self.observed_open(id).map(|open| open.state)
    }

    pub(crate) fn observed_open(&self, id: SessionId) -> Result<broker::OpenObservation, Error> {
        self.observe_open(id, false)
    }

    #[cfg(any(windows, test))]
    pub(crate) fn observed_launcher_open(
        &self,
        id: SessionId,
    ) -> Result<broker::OpenObservation, Error> {
        self.observe_open(id, true)
    }

    #[cfg(windows)]
    pub(crate) fn mark_companion_workspace_protection(
        &self,
        id: SessionId,
        reduced_desktop_protection: bool,
        unencrypted_companion_profile: bool,
    ) -> Result<(), Error> {
        let mut state = self.authority()?;
        let record = state.sessions.get_mut(&id).ok_or(Error::UnknownSession)?;
        record.reduced_desktop_protection = reduced_desktop_protection;
        record.unencrypted_companion_profile = unencrypted_companion_profile;
        Ok(())
    }

    fn observe_open(
        &self,
        id: SessionId,
        follow_folder: bool,
    ) -> Result<broker::OpenObservation, Error> {
        use broker::{OpenObservation, OpenState};

        let mut state = self.authority()?;
        let id = if follow_folder {
            state.folder_continuations.get(&id).copied().unwrap_or(id)
        } else {
            id
        };
        let snapshot = state.snapshot(self.now());
        state.expire_document_authority(snapshot.now);
        let _ = state.refresh_document_ancestors(id, snapshot.now);
        let handoff = state.sessions.get_mut(&id).and_then(|record| {
            record.expire_pending(snapshot.now);
            record
                .authentication
                .as_ref()
                .and_then(|pending| pending.handoff)
        });
        if let Some(source) = handoff {
            let _ = state.recheck_pending_sources(id, Some(source), None, None, snapshot.now);
        }
        let Some(record) = state.sessions.get_mut(&id) else {
            let (status, handoff_resource) = state
                .terminal_opens
                .iter()
                .find_map(|&(session, status, anchor)| (session == id).then_some((status, anchor)))
                .unwrap_or((OpenState::Ended, None));
            return Ok(OpenObservation {
                state: status,
                last_save: state.closed_open_save(id),
                handoff_resource,
                reduced_desktop_protection: false,
                unencrypted_companion_profile: false,
            });
        };
        if record.session.state() == State::Active {
            let _ = record.session.refresh_authority(snapshot);
        }
        let status = match record.session.state() {
            State::Authenticating
                if matches!(record.document_grants, DocumentGrants::AwaitingDirectory) =>
            {
                OpenState::CheckingDirectory
            }
            State::Authenticating if record.awaiting_application => {
                OpenState::ConnectingApplication
            }
            State::Authenticating => OpenState::Pending,
            #[cfg(all(windows, feature = "winfsp-pilot", mexasafe_native_workspace))]
            State::Active if record.protected_mount == Some(ProtectedMountState::Preparing) => {
                OpenState::ConnectingApplication
            }
            State::Active if record.folder_presentation_deadline.is_some() => {
                OpenState::ConnectingApplication
            }
            State::Active if record.document_delivery_deadline.is_some() => {
                OpenState::DeliveringDocument
            }
            State::Active
                if record.history_preview_scope().is_some() && !record.preview_delivered =>
            {
                OpenState::ConnectingApplication
            }
            State::Active if record.renewal.is_some() => OpenState::Reverifying,
            State::Active => match record.save_pause {
                Some(SavePause::Capacity) => OpenState::SavePaused,
                Some(SavePause::EndpointProtection) => OpenState::SaveBlockedByProtection,
                Some(SavePause::VaultBusy) => OpenState::SaveBusy,
                None => OpenState::Active,
            },
            State::Revoking(RevokeReason::ApplicationModuleUnavailable) => {
                OpenState::ApplicationModuleUnavailable
            }
            State::Revoking(RevokeReason::WorkspaceUnavailable) => OpenState::WorkspaceUnavailable,
            State::Revoking(RevokeReason::WorkspaceStorageFull) => OpenState::WorkspaceStorageFull,
            State::Revoking(RevokeReason::HandoffSourceUnavailable) => {
                // Keep the observer polling until the worker reports any discarded edits.
                OpenState::Revoking
            }
            State::Revoking(RevokeReason::DocumentIntegrityFailed) => OpenState::IntegrityFailed,
            State::Revoking(RevokeReason::DocumentSaveUnconfirmed) => OpenState::SaveUnconfirmed,
            State::Revoking(RevokeReason::DocumentVersionChanged) => OpenState::VersionChanged,
            State::Revoking(RevokeReason::RenewalEnded) => OpenState::ReverificationEnded,
            State::Revoking(RevokeReason::DocumentDeliveryTimedOut) => OpenState::DeliveryTimedOut,
            State::Revoking(RevokeReason::DocumentOverProfileLimit) => {
                OpenState::DeliveryOverProfileLimit
            }
            State::Revoking(RevokeReason::KeyMonitoringNeeded) => OpenState::KeyMonitoringNeeded,
            State::Revoking(RevokeReason::CheckpointUnavailable) => {
                OpenState::CheckpointUnavailable
            }
            State::Revoking(RevokeReason::FolderApprovalCanceled) => OpenState::ApprovalCanceled,
            State::Revoking(RevokeReason::FolderApprovalExpired) => OpenState::ApprovalExpired,
            State::Revoking(RevokeReason::FolderImportRequested) => {
                OpenState::FolderImportRequested
            }
            State::Revoking(_) => OpenState::Revoking,
            _ => OpenState::Ended,
        };
        Ok(OpenObservation {
            state: status,
            last_save: record.last_document_save,
            reduced_desktop_protection: record.reduced_desktop_protection,
            unencrypted_companion_profile: record.unencrypted_companion_profile,
            handoff_resource: if status.folder_handoff().is_some() {
                record.handoff_resource
            } else {
                None
            },
        })
    }

    #[cfg(all(windows, feature = "winfsp-pilot", mexasafe_native_workspace))]
    pub(crate) fn mark_protected_mount_ready(
        &self,
        caller: ExecutionIdentity,
        target: FolderMetadataTarget<'_>,
        collection: CollectionIdentity,
    ) -> Result<(), Error> {
        if target.vault != collection.vault {
            return Err(Error::Denied(Denied::OutOfScope));
        }
        let mut state = self.authority()?;
        state.authorize_folder_metadata(caller, target, self.now())?;
        let record = state
            .sessions
            .get_mut(&target.session)
            .ok_or(Error::UnknownSession)?;
        if record.protected_mount != Some(ProtectedMountState::Preparing) {
            return Err(Error::Denied(Denied::InvalidTransition));
        }
        record.protected_mount = Some(ProtectedMountState::Mounted(collection));
        Ok(())
    }

    pub(crate) fn report_save_pause(
        &self,
        caller: ExecutionIdentity,
        target: DocumentTarget,
        pause: Option<SavePause>,
    ) {
        if let Ok(mut state) = self.authority()
            && state
                .authorize_resource(caller, target, Operation::Edit, self.now())
                .is_ok()
            && let Some(record) = state.sessions.get_mut(&target.session)
        {
            record.save_pause = pause;
        }
    }

    /// Cancellation is ordered with activation and initial delivery.
    /// The broker has already authenticated this request's receipt.
    #[cfg(any(windows, test))]
    pub(crate) fn cancel_pending_open(
        &self,
        id: SessionId,
    ) -> Result<broker::OpenCancellation, Error> {
        self.cancel_open(id, false)
    }

    #[cfg(windows)]
    pub(crate) fn cancel_active_open(
        &self,
        id: SessionId,
    ) -> Result<broker::OpenCancellation, Error> {
        self.cancel_open(id, true)
    }

    /// The broker has already verified ownership of this exact open receipt.
    #[cfg(any(windows, test))]
    pub(crate) fn lock_open(&self, id: SessionId) -> Result<(), Error> {
        self.authority()?.lock_open(id)
    }

    #[cfg(windows)]
    pub(crate) fn lock_folder_file(
        &self,
        caller: ExecutionIdentity,
        source: FolderMetadataTarget<'_>,
        destination: SessionId,
    ) -> Result<(), Error> {
        let mut state = self.authority()?;
        state.authorize_folder_metadata(caller, source, self.now())?;
        state.lock_open(destination)
    }

    #[cfg(windows)]
    pub(crate) fn tracks_session(&self, id: SessionId) -> Result<bool, Error> {
        Ok(self.authority()?.sessions.contains_key(&id))
    }

    #[cfg(any(windows, test))]
    fn cancel_open(
        &self,
        id: SessionId,
        active_allowed: bool,
    ) -> Result<broker::OpenCancellation, Error> {
        self.authority()?
            .cancel_open(id, active_allowed, self.now())
    }

    #[cfg(windows)]
    pub(crate) fn cancel_folder_navigation(
        &self,
        caller: ExecutionIdentity,
        source: FolderMetadataTarget<'_>,
        destination: SessionId,
    ) -> Result<(), Error> {
        let mut state = self.authority()?;
        let now = self.now();
        state.authorize_folder_metadata(caller, source, now)?;
        if let Some(record) = state.sessions.get(&destination)
            && (record.session.state() == State::Authenticating
                || record.initial_delivery_pending())
            && !record
                .initial_folder_source
                .or_else(|| {
                    record
                        .authentication
                        .as_ref()
                        .and_then(|pending| pending.folder_source)
                })
                .is_some_and(|folder| {
                    folder.target.session == source.session && folder.execution == caller
                })
        {
            return Err(Error::Denied(Denied::OutOfScope));
        }
        state.cancel_open(destination, false, now)?;
        Ok(())
    }

    #[cfg(windows)]
    pub(crate) fn local_vault_assigned(
        &self,
        principal: PrincipalId,
        vault: VaultId,
        configured_enrollment: bool,
    ) -> Result<bool, Error> {
        let state = self.authority()?;
        if !state.accepting {
            return Err(Error::Unavailable);
        }
        Ok(configured_enrollment
            || state.enrollment_grants.contains(&(principal, vault))
            || state
                .recovery_grants
                .range((principal, vault, [0; 16])..=(principal, vault, [255; 16]))
                .next()
                .is_some())
    }

    #[cfg(all(windows, feature = "winfsp-pilot", mexasafe_native_workspace))]
    pub(crate) fn pause_for_protected_backup(
        self: &Arc<Self>,
        caller: ExecutionIdentity,
        vault: VaultId,
    ) -> Result<ProtectedBackupPause, Error> {
        let mut state = self.authority()?;
        if !state.enrollment_grants.contains(&(caller.principal, vault)) {
            return Err(Error::Denied(Denied::PolicyDenied));
        }
        if !state.accepting
            || state.management.is_some()
            || !state.sessions.is_empty()
            || !state.managed_documents.is_empty()
            || !state.shared_documents.is_empty()
        {
            return Err(Error::Capacity);
        }
        state.accepting = false;
        state.backup_paused = true;
        Ok(ProtectedBackupPause(Arc::clone(self)))
    }

    #[cfg(windows)]
    pub(crate) fn document_setup_assigned(
        &self,
        principal: PrincipalId,
        vault: VaultId,
        collection: [u8; 16],
    ) -> Result<bool, Error> {
        let state = self.authority()?;
        if !state.accepting {
            return Err(Error::Unavailable);
        }
        Ok(state.setup_grants.contains(&(principal, vault, collection))
            && !state
                .database_setup_grants
                .contains_key(&(principal, vault, collection)))
    }

    pub fn revoke(&self, id: SessionId, reason: RevokeReason) -> Result<(), Error> {
        let mut state = self.authority()?;
        state
            .sessions
            .get_mut(&id)
            .ok_or(Error::UnknownSession)?
            .revoke(reason);
        Ok(())
    }

    #[cfg(any(windows, test))]
    pub(crate) fn request_application_change(&self, id: SessionId) -> Result<(), Error> {
        let mut state = self.authority()?;
        let record = state.sessions.get_mut(&id).ok_or(Error::UnknownSession)?;
        if record.session.state() != State::Authenticating || record.authentication.is_none() {
            return Err(Error::Denied(Denied::OutOfScope));
        }
        record.revoke(RevokeReason::ApplicationChangeRequested);
        Ok(())
    }

    pub(crate) fn request_folder_handoff(
        &self,
        caller: ExecutionIdentity,
        target: DocumentTarget,
        kind: vault_protocol::folder::selection::Handoff,
    ) -> Result<(), Error> {
        let mut state = self.authority()?;
        state.authorize_folder_source(
            FolderSource {
                target,
                execution: caller,
                version: None,
            },
            self.now(),
        )?;
        let record = state
            .sessions
            .get_mut(&target.session)
            .ok_or(Error::UnknownSession)?;
        record.handoff_resource = Some(target.resource);
        record.revoke(match kind {
            vault_protocol::folder::selection::Handoff::Import => {
                RevokeReason::FolderImportRequested
            }
            vault_protocol::folder::selection::Handoff::AppReview => {
                RevokeReason::FolderAppReviewRequested
            }
            vault_protocol::folder::selection::Handoff::ManageVault => {
                RevokeReason::FolderManagementRequested
            }
        });
        Ok(())
    }

    /// Record a mismatch detected while preparing or reading a pinned open.
    pub(crate) fn revoke_stale_open(&self, id: SessionId) -> Result<bool, Error> {
        let mut state = self.authority()?;
        let record = state.sessions.get_mut(&id).ok_or(Error::UnknownSession)?;
        let pinned = match record.session.state() {
            State::Authenticating => record.authentication.as_ref().is_some_and(|pending| {
                pending.handoff.is_some()
                    || pending.preview_source.is_some()
                    || pending
                        .folder_source
                        .is_some_and(|source| source.version.is_some())
            }),
            State::Active => record.pinned_version().is_some(),
            _ => false,
        };
        if pinned {
            record.revoke(RevokeReason::DocumentVersionChanged);
        }
        Ok(pinned)
    }

    /// Close an edit when the store proves that its actual working base changed.
    /// An arbitrary version supplied by the app cannot stand in for that base.
    pub(crate) fn revoke_stale_save(
        &self,
        caller: ExecutionIdentity,
        target: EditTarget,
        expected: VersionId,
    ) -> Result<(), Error> {
        let mut state = self.authority()?;
        state.authorize_resource(caller, target, Operation::Edit, self.now())?;
        let record = state
            .sessions
            .get_mut(&target.session)
            .ok_or(Error::UnknownSession)?;
        let base = record
            .delivered_document
            .filter(|document| document.resource == target.resource)
            .map(|document| document.version)
            .or(record.last_document_save)
            .or(record.document_version_pin);
        if base == Some(expected) {
            record.revoke(RevokeReason::DocumentVersionChanged);
        }
        Ok(())
    }

    /// Apply a native lifecycle event to its affected Windows session. An
    /// all-session event passes None. Logon LUID and Windows session ID are
    /// distinct and must both come from the verified token.
    pub fn revoke_for_lifecycle(
        &self,
        windows_session: Option<u32>,
        reason: RevokeReason,
    ) -> Result<(), Error> {
        let mut state = self.authority()?;
        if state.management.as_ref().is_some_and(|pending| {
            windows_session.is_none_or(|id| {
                id == pending.execution.windows_session
                    || matches!(pending.purpose, ManagementPurpose::Share(share) if share.recipient_execution.windows_session == id)
            })
        }) {
            state.end_management(reason);
        }
        for record in state.sessions.values_mut() {
            if windows_session.is_none_or(|id| id == record.windows_session) {
                record.revoke(reason);
            }
        }
        if windows_session.is_none() {
            state.shared_documents.clear();
        }
        state.managed_documents.retain(|key, _| {
            windows_session.is_some_and(|session| session != key.windows_session())
        });
        state.expire_document_authority(self.now());
        Ok(())
    }

    /// Revoke authority held by the verified broker caller's Windows sign-in,
    /// except sessions in `saving`, whose folders already refuse programs.
    #[cfg(windows)]
    pub(crate) fn lock_sign_in(
        &self,
        caller: ExecutionIdentity,
        saving: &[SessionId],
    ) -> Result<(), Error> {
        let reason = RevokeReason::UserLocked;
        let mut state = self.authority()?;
        if state.management.as_ref().is_some_and(|pending| {
            caller.same_sign_in(pending.execution)
                || matches!(pending.purpose, ManagementPurpose::Share(share)
                    if caller.same_sign_in(share.recipient_execution))
        }) {
            state.end_management(reason);
        }
        for (id, record) in &mut state.sessions {
            let execution = record
                .authentication
                .as_ref()
                .map(|pending| pending.intent.execution)
                .or_else(|| record.session.approval().map(|approval| approval.execution));
            if execution.is_some_and(|execution| caller.same_sign_in(execution))
                && !saving.contains(id)
            {
                record.revoke(reason);
            }
        }
        state
            .managed_documents
            .retain(|key, _| !key.belongs_to(caller));
        state.expire_document_authority(self.now());
        Ok(())
    }

    /// Target both pending and active sessions for a monitored credential.
    pub fn revoke_for_credential(
        &self,
        vault: VaultId,
        credential: [u8; 16],
        reason: RevokeReason,
    ) -> Result<(), Error> {
        self.authority()?
            .revoke_credential(vault, credential, reason);
        Ok(())
    }

    pub(crate) fn refresh_connection_presence(
        &self,
        vault: VaultId,
        credential: [u8; 16],
        valid_until: u64,
    ) -> Result<(), Error> {
        let mut state = self.authority()?;
        let snapshot = state.snapshot(self.now());
        if !state.accepting || valid_until <= snapshot.now {
            return Err(Error::Unavailable);
        }
        for record in state.sessions.values_mut() {
            if record.vault == vault
                && record.credential == credential
                && record.session.state() == State::Active
            {
                record.session.refresh_connection_presence(
                    AuthoritySnapshot {
                        now: snapshot.now,
                        policy_revision: snapshot.policy_revision,
                        revocation_generation: snapshot.revocation_generation,
                    },
                    valid_until,
                );
            }
        }
        Ok(())
    }

    /// Order the already-staged tombstone commit with activation and saves.
    /// The callback may only commit the local ledger transaction.
    pub(crate) fn commit_credential_revocation<E>(
        &self,
        vault: VaultId,
        credential: [u8; 16],
        commit: impl FnOnce() -> Result<(), E>,
    ) -> Result<Result<(), E>, Error> {
        let mut state = self.authority()?;
        state.revoke_credential(vault, credential, RevokeReason::OwnerRevoked);
        let result = commit();
        drop(state);
        Ok(result)
    }

    /// Quiesce new requests, revoke live and pending sessions, and hold
    /// that state until the host completes containment cleanup.
    pub fn shutdown(&self) -> Result<(), Error> {
        let mut state = self.authority()?;
        state.accepting = false;
        #[cfg(all(windows, feature = "winfsp-pilot", mexasafe_native_workspace))]
        {
            state.backup_paused = false;
        }
        state.managed_documents.clear();
        state.shared_documents.clear();
        state.end_management(RevokeReason::ServiceStopped);
        for record in state.sessions.values_mut() {
            record.revoke(RevokeReason::ServiceStopped);
        }
        Ok(())
    }

    /// Poll from the service timer and after dispatch. Perform OS cleanup
    /// outside this coordinator, then acknowledge completion for each ID.
    pub fn pending_cleanup(&self) -> Result<Vec<(SessionId, RevokeReason)>, Error> {
        let mut state = self.authority()?;
        let now = self.now();
        state.expire_document_authority(now);
        let recipients: Vec<_> = state
            .sessions
            .iter()
            .filter_map(|(&id, record)| record.document_parent.map(|_| id))
            .collect();
        for id in recipients {
            let _ = state.refresh_document_ancestors(id, now);
        }
        if state
            .management
            .as_ref()
            .is_some_and(|pending| pending.deadline <= now)
        {
            state.end_management(RevokeReason::Expired);
        }
        let revision = state.policy_revision;
        let mut pending = Vec::new();
        for (&id, record) in &mut state.sessions {
            record.expire_pending(now);
            let session = &mut record.session;
            if session.state() == State::Active {
                let _ = session.refresh_authority(AuthoritySnapshot {
                    now,
                    policy_revision: revision,
                    revocation_generation: 0,
                });
            }
            if let State::Revoking(reason) = session.state() {
                pending.push((id, reason));
            }
        }
        Ok(pending)
    }

    /// Used only after the broker authorizes a local open receipt.
    #[cfg(any(windows, test))]
    pub(crate) fn last_open_save(&self, id: SessionId) -> Result<Option<VersionId>, Error> {
        let state = self.authority()?;
        if let Some(record) = state.sessions.get(&id) {
            return Ok(record.last_document_save);
        }
        Ok(state.closed_open_save(id))
    }

    #[cfg(any(windows, test))]
    pub(crate) fn report_discarded_workspace_changes(&self, id: SessionId) -> Result<(), Error> {
        self.authority()?
            .sessions
            .get_mut(&id)
            .ok_or(Error::UnknownSession)?
            .discarded_workspace_changes = true;
        Ok(())
    }

    pub fn finish_cleanup(&self, id: SessionId) -> Result<(), Error> {
        let mut state = self.authority()?;
        let record = state.sessions.get_mut(&id).ok_or(Error::UnknownSession)?;
        let outcome = match record.session.state() {
            State::Revoking(RevokeReason::DocumentSaveUnconfirmed) => {
                Some(broker::OpenState::SaveUnconfirmed)
            }
            State::Revoking(RevokeReason::RenewalEnded) => {
                Some(broker::OpenState::ReverificationEnded)
            }
            State::Revoking(RevokeReason::DocumentIntegrityFailed) => {
                Some(broker::OpenState::IntegrityFailed)
            }
            State::Revoking(RevokeReason::DocumentVersionChanged) => {
                Some(broker::OpenState::VersionChanged)
            }
            State::Revoking(RevokeReason::DocumentDeliveryTimedOut) => {
                Some(broker::OpenState::DeliveryTimedOut)
            }
            State::Revoking(RevokeReason::DocumentOverProfileLimit) => {
                Some(broker::OpenState::DeliveryOverProfileLimit)
            }
            State::Revoking(RevokeReason::SharedHostUnavailable) => {
                Some(broker::OpenState::SharedHostUnavailable)
            }
            State::Revoking(RevokeReason::ApplicationLaunchFailed) => {
                Some(broker::OpenState::ApplicationLaunchFailed)
            }
            State::Revoking(RevokeReason::ApplicationDidNotConnect) => {
                Some(broker::OpenState::ApplicationDidNotConnect)
            }
            State::Revoking(RevokeReason::ApplicationModuleUnavailable) => {
                Some(broker::OpenState::ApplicationModuleUnavailable)
            }
            State::Revoking(RevokeReason::WorkspaceUnavailable) => {
                Some(broker::OpenState::WorkspaceUnavailable)
            }
            State::Revoking(RevokeReason::WorkspaceStorageFull) => {
                Some(broker::OpenState::WorkspaceStorageFull)
            }
            State::Revoking(RevokeReason::HandoffSourceUnavailable)
                if !record.discarded_workspace_changes =>
            {
                Some(broker::OpenState::HandoffSourceUnavailable)
            }
            State::Revoking(RevokeReason::CheckpointUnavailable) => {
                Some(broker::OpenState::CheckpointUnavailable)
            }
            State::Revoking(RevokeReason::ApplicationChangeRequested) => {
                Some(broker::OpenState::ApplicationChangeRequested)
            }
            State::Revoking(RevokeReason::FolderImportRequested) => {
                Some(broker::OpenState::FolderImportRequested)
            }
            State::Revoking(RevokeReason::FolderAppReviewRequested) => {
                Some(broker::OpenState::FolderAppReviewRequested)
            }
            State::Revoking(RevokeReason::FolderManagementRequested) => {
                Some(broker::OpenState::FolderManagementRequested)
            }
            State::Revoking(RevokeReason::KeyMonitoringNeeded) => {
                Some(broker::OpenState::KeyMonitoringNeeded)
            }
            State::Revoking(RevokeReason::FolderApprovalCanceled) => {
                Some(broker::OpenState::ApprovalCanceled)
            }
            State::Revoking(RevokeReason::FolderApprovalExpired) => {
                Some(broker::OpenState::ApprovalExpired)
            }
            State::Revoking(RevokeReason::KeyRemoved) => {
                Some(if record.discarded_workspace_changes {
                    broker::OpenState::KeyRemovedWithUnsavedChanges
                } else {
                    broker::OpenState::KeyRemoved
                })
            }
            State::Revoking(RevokeReason::ShareAccessRevoked) => {
                Some(if record.discarded_workspace_changes {
                    broker::OpenState::ShareAccessRevokedWithUnsavedChanges
                } else {
                    broker::OpenState::ShareAccessRevoked
                })
            }
            State::Revoking(_) if record.discarded_workspace_changes => {
                Some(broker::OpenState::UnsavedChangesDiscarded)
            }
            _ => None,
        };
        record.session.finish_revocation().map_err(Error::Denied)?;
        let last_save = record.last_document_save;
        let handoff_resource = if outcome
            .and_then(broker::OpenState::folder_handoff)
            .is_some()
        {
            record.handoff_resource
        } else {
            None
        };
        state.sessions.remove(&id);
        let folder_origin = state
            .folder_continuations
            .iter()
            .find_map(|(&origin, &destination)| (destination == id).then_some(origin));
        if let Some(origin) = folder_origin {
            state.folder_continuations.remove(&origin);
        }
        if let Some(version) = last_save {
            if state.closed_document_saves.len() == TERMINAL_OPEN_CAPACITY {
                state.closed_document_saves.pop_front();
            }
            state.closed_document_saves.push_back((id, version));
        }
        if let Some(outcome) = outcome {
            for session in [Some(id), folder_origin].into_iter().flatten() {
                if state.terminal_opens.len() == TERMINAL_OPEN_CAPACITY {
                    state.terminal_opens.pop_front();
                }
                state
                    .terminal_opens
                    .push_back((session, outcome, handoff_resource));
            }
        }
        Ok(())
    }

    #[cfg(any(windows, test))]
    pub(crate) fn set_application_connecting(
        &self,
        id: SessionId,
        execution: ExecutionIdentity,
        connecting: bool,
    ) -> Result<(), Error> {
        let mut state = self.authority()?;
        state
            .pending_attachment(id, execution, self.now())?
            .awaiting_application = connecting;
        Ok(())
    }

    #[cfg(windows)]
    pub(crate) fn revoke_exited_worker(
        &self,
        id: SessionId,
        application_exited: bool,
    ) -> Result<bool, Error> {
        let mut state = self.authority()?;
        let record = state.sessions.get_mut(&id).ok_or(Error::UnknownSession)?;
        let interrupted_delivery =
            record.session.state() == State::Active && record.document_delivery_deadline.is_some();
        let reason = if record.awaiting_application || (application_exited && interrupted_delivery)
        {
            RevokeReason::ApplicationDidNotConnect
        } else {
            RevokeReason::IsolationFailed
        };
        record.revoke(reason);
        Ok(interrupted_delivery)
    }

    #[cfg(windows)]
    pub(crate) fn is_live_folder_child(
        &self,
        parent: SessionId,
        child: SessionId,
    ) -> Result<bool, Error> {
        Ok(self
            .authority()?
            .sessions
            .get(&child)
            .is_some_and(|record| {
                record.document_parent == Some(parent) && record.session.state() == State::Active
            }))
    }

    #[cfg(windows)]
    pub(crate) fn begin_due_document_renewal(
        &self,
        id: SessionId,
        execution: ExecutionIdentity,
        window_ms: u64,
        duration_ms: u64,
        managed_duration_ms: u64,
        hardware_ms: u64,
    ) -> Result<Option<DocumentRenewal>, Error> {
        let mut state = self.authority()?;
        let now = self.now();
        let snapshot = state.snapshot(now);
        let Some(record) = state.sessions.get_mut(&id) else {
            return Ok(None);
        };
        if record.renewal.is_some()
            || record.sensitive.is_some()
            || record.document_parent.is_some()
            || record.shared_host.is_some()
        {
            return Ok(None);
        }
        let Some(approval) = record.session.approval() else {
            return Ok(None);
        };
        let deadline = approval.expires_at;
        if approval.execution != execution
            || approval.presence_profile != PresenceProfile::ConnectionMonitored
            || approval.resources.len() != 1
            || deadline <= now
            || deadline > now.saturating_add(window_ms)
        {
            return Ok(None);
        }
        let managed = match record.document_grants {
            DocumentGrants::Direct => false,
            DocumentGrants::Managed(binding)
                if binding.is_file(approval.vault, approval.resources[0]) =>
            {
                true
            }
            _ => return Ok(None),
        };
        let expires_at = now.saturating_add(if managed {
            managed_duration_ms
        } else {
            duration_ms
        });
        if expires_at <= deadline {
            return Ok(None);
        }
        // ADR 0766 stage 4: a managed document keeps its last hardware
        // approval for `hardware_ms`. Inside that window the short group
        // recheck renews without another assertion. The coordinator enforces
        // the same bound again when the renewal completes.
        let retained_hardware = managed
            && record
                .hardware_approved_at
                .is_some_and(|at| at.saturating_add(hardware_ms) >= expires_at);
        let intent = ApprovalIntent {
            execution,
            vault: approval.vault,
            resources: approval.resources.clone(),
            operations: approval.operations.clone(),
            credential: approval.credential,
            presence_profile: approval.presence_profile,
            expires_at,
        };
        if intent.editor_mode().is_none() {
            return Ok(None);
        }
        let challenge = new_challenge()?;
        let token = match record.session.begin_renewal(snapshot, deadline) {
            Ok(token) => token,
            Err(Denied::Inactive) => {
                if let State::Revoking(reason) = record.session.state() {
                    record.revoke(reason);
                }
                return Ok(None);
            }
            Err(denial) => return Err(Error::Denied(denial)),
        };
        let attempt = RenewalAttempt { token, challenge };
        record.renewal = Some(attempt);
        Ok(Some(DocumentRenewal {
            session: id,
            attempt,
            intent,
            deadline,
            managed,
            retained_hardware,
        }))
    }

    /// ADR 0766 stage 3: start the one renewal of a folder session that holds
    /// approved apps. Only the folder session renews. Its child app sessions
    /// are capped at its expiry and move with it when it completes.
    #[cfg(any(windows, test))]
    pub(crate) fn begin_due_folder_renewal(
        &self,
        id: SessionId,
        execution: ExecutionIdentity,
        window_ms: u64,
        duration_ms: u64,
    ) -> Result<Option<FolderRenewal>, Error> {
        let mut state = self.authority()?;
        let now = self.now();
        let snapshot = state.snapshot(now);
        let Some(record) = state.sessions.get_mut(&id) else {
            return Ok(None);
        };
        if record.renewal.is_some()
            || record.sensitive.is_some()
            || record.document_parent.is_some()
            || record.shared_host.is_some()
            || !record.folder_metadata
            || record.initial_delivery_pending()
        {
            return Ok(None);
        }
        let Some(apps) = record.folder_apps.clone() else {
            return Ok(None);
        };
        let Some(approval) = record.session.approval() else {
            return Ok(None);
        };
        let deadline = approval.expires_at;
        let expires_at = now.saturating_add(duration_ms);
        let intent = ApprovalIntent {
            execution,
            vault: approval.vault,
            resources: approval.resources.clone(),
            operations: approval.operations.clone(),
            credential: approval.credential,
            presence_profile: approval.presence_profile,
            expires_at,
        };
        if approval.execution != execution
            || approval.presence_profile != PresenceProfile::ConnectionMonitored
            || deadline <= now
            || deadline > now.saturating_add(window_ms)
            || expires_at <= deadline
            || !intent.is_folder_metadata()
        {
            return Ok(None);
        }
        let challenge = new_challenge()?;
        let token = match record.session.begin_renewal(snapshot, deadline) {
            Ok(token) => token,
            Err(Denied::Inactive) => {
                if let State::Revoking(reason) = record.session.state() {
                    record.revoke(reason);
                }
                return Ok(None);
            }
            Err(denial) => return Err(Error::Denied(denial)),
        };
        let attempt = RenewalAttempt { token, challenge };
        record.renewal = Some(attempt);
        Ok(Some(FolderRenewal {
            session: id,
            attempt,
            intent,
            deadline,
            apps,
        }))
    }

    /// ADR 0766 stage 3: complete a folder renewal and move the child app
    /// sessions that were capped at the old expiry to the new one.
    #[cfg(any(windows, test))]
    pub(crate) fn complete_folder_renewal(
        &self,
        id: SessionId,
        attempt: RenewalAttempt,
        evidence: RenewalEvidence,
    ) -> Result<(), Error> {
        self.complete_renewal_inner(id, attempt, evidence, None, None, true)
    }

    pub fn begin_renewal(&self, id: SessionId, deadline: u64) -> Result<RenewalAttempt, Error> {
        let challenge = new_challenge()?;
        let mut state = self.authority()?;
        let snapshot = state.snapshot(self.now());
        state.expire_document_authority(snapshot.now);
        state.refresh_document_ancestors(id, snapshot.now)?;
        let record = state.sessions.get_mut(&id).ok_or(Error::UnknownSession)?;
        record.check_shared_host();
        if record.sensitive.is_some() {
            return Err(Error::Denied(Denied::InvalidTransition));
        }
        let token = record
            .session
            .begin_renewal(snapshot, deadline)
            .map_err(Error::Denied)?;
        let attempt = RenewalAttempt { token, challenge };
        record.renewal = Some(attempt);
        Ok(attempt)
    }

    pub fn complete_renewal(
        &self,
        id: SessionId,
        attempt: RenewalAttempt,
        evidence: RenewalEvidence,
    ) -> Result<(), Error> {
        self.complete_renewal_inner(id, attempt, evidence, None, None, false)
    }

    /// `retained_hardware` carries the hardware window in milliseconds when
    /// the renewal reused the session's last assertion (ADR 0766 stage 4).
    #[cfg(any(windows, test))]
    pub(crate) fn complete_managed_document_renewal(
        &self,
        id: SessionId,
        attempt: RenewalAttempt,
        evidence: RenewalEvidence,
        target: DocumentTarget,
        grants: &[Grant],
        retained_hardware: Option<u64>,
    ) -> Result<(), Error> {
        if target.session != id {
            return Err(Error::Denied(Denied::OutOfScope));
        }
        self.complete_renewal_inner(
            id,
            attempt,
            evidence,
            Some((target, grants)),
            retained_hardware,
            false,
        )
    }

    fn complete_renewal_inner(
        &self,
        id: SessionId,
        attempt: RenewalAttempt,
        evidence: RenewalEvidence,
        refresh: Option<(DocumentTarget, &[Grant])>,
        retained_hardware: Option<u64>,
        renew_folder_children: bool,
    ) -> Result<(), Error> {
        let mut state = self.authority()?;
        let snapshot = state.snapshot(self.now());
        let renewed_at = snapshot.now;
        state.refresh_document_ancestors(id, snapshot.now)?;
        let Authority {
            grants,
            sessions,
            managed_documents,
            ..
        } = &mut *state;
        let record = sessions.get_mut(&id).ok_or(Error::UnknownSession)?;
        let previous_folder_expiry = if renew_folder_children {
            if !record.folder_metadata || record.folder_apps.is_none() {
                return Err(Error::Denied(Denied::InvalidTransition));
            }
            Some(
                record
                    .session
                    .approval()
                    .ok_or(Error::UnknownSession)?
                    .expires_at,
            )
        } else {
            None
        };
        let grants = record.current_grants(grants, managed_documents, snapshot.now);
        record.consume_renewal(attempt)?;
        if evidence.challenge != attempt.challenge {
            record.revoke(RevokeReason::VerificationFailed);
            return Err(Error::Denied(Denied::InvalidApproval));
        }
        // ADR 0766 stage 4: only a domain-managed document may renew without a
        // new assertion, and never past the window of its last one.
        if let Some(window) = retained_hardware
            && (!matches!(record.document_grants, DocumentGrants::Managed(_))
                || record
                    .hardware_approved_at
                    .is_none_or(|at| at.saturating_add(window) < evidence.expires_at))
        {
            record.revoke(RevokeReason::VerificationFailed);
            return Err(Error::Denied(Denied::InvalidApproval));
        }
        let (verified_grants, refreshed_binding) = match refresh {
            Some((target, fresh)) => match record.document_grants {
                DocumentGrants::Managed(binding)
                    if binding.is_file(target.vault, target.resource)
                        && record.vault == target.vault
                        && fresh.iter().all(|grant| {
                            grant.principal == evidence.execution.principal
                                && grant.vault == target.vault
                                && grant.resources.as_slice() == [target.resource]
                        })
                        && grants.iter().all(|previous| {
                            previous.principal == evidence.execution.principal
                                && previous.vault == target.vault
                                && previous.resources.as_slice() == [target.resource]
                                && previous.operations.iter().all(|operation| {
                                    fresh
                                        .iter()
                                        .any(|grant| grant.operations.contains(operation))
                                })
                        }) =>
                {
                    (fresh, Some(binding))
                }
                _ => {
                    record.revoke(RevokeReason::VerificationFailed);
                    return Err(Error::Denied(Denied::InvalidApproval));
                }
            },
            None => (grants, None),
        };
        let result = record
            .session
            .complete_renewal(
                attempt.token,
                snapshot,
                VerifiedRenewal {
                    credential: evidence.credential,
                    execution: evidence.execution,
                    expires_at: evidence.expires_at,
                    presence_valid_until: evidence.presence_valid_until,
                    grants: verified_grants,
                },
            )
            .map_err(Error::Denied);
        if let State::Revoking(reason) = record.session.state() {
            record.revoke(reason);
        } else if result.is_ok() {
            if let Some(binding) = refreshed_binding {
                // current_grants already verified this exact, live sequence
                // under the same authority lock. Only its deadline changes.
                let observation = managed_documents
                    .get_mut(&binding.key)
                    .filter(|observation| observation.sequence == binding.sequence);
                let Some(observation) = observation else {
                    record.revoke(RevokeReason::PolicyChanged);
                    return Err(Error::Denied(Denied::Inactive));
                };
                observation.valid_until = evidence.expires_at;
            }
            record.approval_cancel = None;
            if retained_hardware.is_none() {
                record.hardware_approved_at = Some(renewed_at);
            }
            if let Some(previous) = previous_folder_expiry {
                let mut folders = vec![id];
                let mut seen = BTreeSet::from([id]);
                while let Some(parent) = folders.pop() {
                    for (&id, child) in sessions
                        .iter_mut()
                        .filter(|(_, child)| child.document_parent == Some(parent))
                    {
                        child.session.extend_expiry(
                            previous,
                            evidence.expires_at,
                            evidence.presence_valid_until,
                        );
                        if child.folder_metadata
                            && child.session.state() == State::Active
                            && child
                                .session
                                .approval()
                                .is_some_and(|approval| approval.expires_at == evidence.expires_at)
                            && seen.insert(id)
                        {
                            folders.push(id);
                        }
                    }
                }
            }
        }
        result
    }

    /// Attach the prompt cancellation relay to the current renewal for this worker.
    pub fn watch_renewal(
        &self,
        id: SessionId,
        attempt: RenewalAttempt,
        execution: ExecutionIdentity,
    ) -> Result<ApprovalCancellation, Error> {
        let mut state = self.authority()?;
        let record = state.pending_renewal(id, attempt, execution, self.now())?;
        if record.approval_cancel.is_some() {
            return Err(Error::Denied(Denied::InvalidTransition));
        }
        let (send, receive) = mpsc::sync_channel(1);
        record.approval_cancel = Some(send);
        Ok(ApprovalCancellation {
            session: id,
            receive,
        })
    }

    /// Use during prompt I/O and again before accepting a captured assertion.
    pub fn validate_renewal(
        &self,
        id: SessionId,
        attempt: RenewalAttempt,
        execution: ExecutionIdentity,
    ) -> Result<(), Error> {
        self.authority()?
            .pending_renewal(id, attempt, execution, self.now())?;
        Ok(())
    }

    pub fn fail_renewal(&self, id: SessionId, attempt: RenewalAttempt) -> Result<(), Error> {
        let mut state = self.authority()?;
        let record = state.sessions.get_mut(&id).ok_or(Error::UnknownSession)?;
        record.consume_renewal(attempt)?;
        record
            .session
            .fail_renewal(attempt.token)
            .map_err(Error::Denied)?;
        record.revoke(RevokeReason::RenewalEnded);
        Ok(())
    }

    pub fn authorize_view(
        &self,
        caller: ExecutionIdentity,
        target: DocumentTarget,
    ) -> Result<(), Error> {
        let mut state = self.authority()?;
        state.authorize_resource(caller, target, Operation::View, self.now())
    }

    pub(crate) fn authorize_export(
        &self,
        caller: ExecutionIdentity,
        session: SessionId,
        scope: ExportScope,
    ) -> Result<(), Error> {
        self.authority()?
            .export_record(caller, session, scope, self.now())?;
        Ok(())
    }

    pub(crate) fn authorize_file_import(
        &self,
        caller: ExecutionIdentity,
        session: SessionId,
        scope: FileImportScope,
    ) -> Result<(), Error> {
        self.authority()?
            .file_import_record(caller, session, scope, self.now())
            .map(|_| ())
    }

    pub(crate) fn publish_file_import<T, E>(
        &self,
        caller: ExecutionIdentity,
        session: SessionId,
        scope: FileImportScope,
        publish: impl FnOnce() -> Result<T, E>,
    ) -> Result<T, PublishError<E>> {
        let mut state = self.authority().map_err(PublishError::Authority)?;
        state
            .file_import_record(caller, session, scope, self.now())
            .map_err(PublishError::Authority)?
            .revoke(RevokeReason::ImportConsumed);
        let result = publish().map_err(PublishError::Storage);
        drop(state);
        result
    }

    pub(crate) fn authorize_restore(
        &self,
        caller: ExecutionIdentity,
        session: SessionId,
        scope: RestoreScope,
    ) -> Result<(), Error> {
        self.authority()?.restore_record(
            caller,
            session,
            SensitiveScope::Restore(scope),
            self.now(),
        )?;
        Ok(())
    }

    pub(crate) fn authorize_deleted_restore(
        &self,
        caller: ExecutionIdentity,
        session: SessionId,
        scope: DeletedRestoreScope,
    ) -> Result<(), Error> {
        self.authority()?.restore_record(
            caller,
            session,
            SensitiveScope::RestoreDeleted(scope),
            self.now(),
        )?;
        Ok(())
    }

    pub(crate) fn publish_restore<T, E>(
        &self,
        caller: ExecutionIdentity,
        session: SessionId,
        scope: RestoreScope,
        publish: impl FnOnce() -> Result<T, E>,
    ) -> Result<T, PublishError<E>> {
        self.consume_restore(caller, session, SensitiveScope::Restore(scope), publish)
    }

    pub(crate) fn publish_deleted_restore<T, E>(
        &self,
        caller: ExecutionIdentity,
        session: SessionId,
        scope: DeletedRestoreScope,
        publish: impl FnOnce() -> Result<T, E>,
    ) -> Result<T, PublishError<E>> {
        self.consume_restore(
            caller,
            session,
            SensitiveScope::RestoreDeleted(scope),
            publish,
        )
    }

    fn consume_restore<T, E>(
        &self,
        caller: ExecutionIdentity,
        session: SessionId,
        scope: SensitiveScope,
        publish: impl FnOnce() -> Result<T, E>,
    ) -> Result<T, PublishError<E>> {
        let mut state = self.authority().map_err(PublishError::Authority)?;
        let record = state
            .restore_record(caller, session, scope, self.now())
            .map_err(PublishError::Authority)?;
        record.revoke(RevokeReason::RestoreConsumed);
        let result = publish().map_err(PublishError::Storage);
        drop(state);
        result
    }

    pub(crate) fn authorize_delete(
        &self,
        caller: ExecutionIdentity,
        session: SessionId,
        scope: DeleteScope,
    ) -> Result<(), Error> {
        self.authority()?
            .delete_record(caller, session, scope, self.now())?;
        Ok(())
    }

    /// Consume the one-use authorization and revoke other access to the
    /// affected file when the current manifest changed or may have changed.
    pub(crate) fn publish_delete(
        &self,
        caller: ExecutionIdentity,
        session: SessionId,
        scope: DeleteScope,
        publish: impl FnOnce() -> Result<sqlite::Head, sqlite::Error>,
    ) -> Result<sqlite::Head, PublishError<sqlite::Error>> {
        let mut state = self.authority().map_err(PublishError::Authority)?;
        state
            .delete_record(caller, session, scope, self.now())
            .map_err(PublishError::Authority)?
            .revoke(RevokeReason::DeleteConsumed);
        let outcome = publish();
        let reason = match &outcome {
            Ok(_) => RevokeReason::DocumentRemoved,
            Err(sqlite::Error::DurabilityUnknown(_)) => RevokeReason::VerificationFailed,
            Err(_) => return outcome.map_err(PublishError::Storage),
        };
        state.shared_documents.retain(|_, record| {
            record.approval.recipient.vault != scope.vault
                || record.approval.resource != scope.resource
        });
        for record in state.sessions.values_mut() {
            if record.vault == scope.vault
                && (record.session.covers(scope.resource)
                    || record
                        .authentication
                        .as_ref()
                        .is_some_and(|pending| pending.intent.resources.contains(&scope.resource)))
            {
                record.revoke(reason);
            }
        }
        outcome.map_err(PublishError::Storage)
    }

    /// Consume the approval at its publication boundary. Delivery must be
    /// bounded and must not re-enter the coordinator.
    pub(crate) fn deliver_export<T>(
        &self,
        caller: ExecutionIdentity,
        session: SessionId,
        scope: ExportScope,
        deliver: impl FnOnce() -> T,
    ) -> Result<T, Error> {
        let mut state = self.authority()?;
        let record = state.export_record(caller, session, scope, self.now())?;
        record.revoke(RevokeReason::ExportConsumed);
        let delivered = deliver();
        drop(state);
        Ok(delivered)
    }

    pub(crate) fn document_version(
        &self,
        caller: ExecutionIdentity,
        target: DocumentTarget,
    ) -> Result<Option<VersionId>, Error> {
        let mut state = self.authority()?;
        state.authorize_resource(caller, target, Operation::View, self.now())?;
        let record = state
            .sessions
            .get(&target.session)
            .ok_or(Error::UnknownSession)?;
        Ok(record.pinned_version())
    }

    #[cfg(windows)]
    pub(crate) fn delivered_workspace_document(
        &self,
        caller: ExecutionIdentity,
        target: DocumentTarget,
    ) -> Result<(VersionId, u64), Error> {
        let mut state = self.authority()?;
        state.authorize_resource(caller, target, Operation::View, self.now())?;
        state
            .sessions
            .get(&target.session)
            .and_then(|record| record.delivered_document)
            .filter(|document| document.resource == target.resource)
            .and_then(|document| Some((document.version, document.length?)))
            .ok_or(Error::Denied(Denied::OutOfScope))
    }

    pub(crate) fn document_history_preview(
        &self,
        caller: ExecutionIdentity,
        target: DocumentTarget,
    ) -> Result<Option<HistoryPreviewScope>, Error> {
        let mut state = self.authority()?;
        state.authorize_resource(caller, target, Operation::View, self.now())?;
        Ok(state
            .sessions
            .get(&target.session)
            .ok_or(Error::UnknownSession)?
            .history_preview_scope())
    }

    pub(crate) fn location_version(
        &self,
        caller: ExecutionIdentity,
        target: DocumentTarget,
    ) -> Result<Option<VersionId>, Error> {
        let mut state = self.authority()?;
        state.authorize_location(caller, target, self.now())?;
        let record = state
            .sessions
            .get(&target.session)
            .ok_or(Error::UnknownSession)?;
        Ok(record.pinned_version())
    }

    pub(crate) fn deliver_location<T>(
        &self,
        caller: ExecutionIdentity,
        target: DocumentTarget,
        version: VersionId,
        offer_delete: bool,
        deliver: impl FnOnce(bool) -> T,
    ) -> Result<T, Error> {
        let mut state = self.authority()?;
        state.authorize_location(caller, target, self.now())?;
        let record = state
            .sessions
            .get(&target.session)
            .ok_or(Error::UnknownSession)?;
        record.require_document_version(Some(version))?;
        let can_delete = offer_delete
            && state
                .authorize_resource(caller, target, Operation::BrowseMetadata, self.now())
                .is_ok()
            && policy::allows(
                &state.grants,
                Access {
                    principal: caller.principal,
                    vault: target.vault,
                    resource: target.resource,
                    operation: Operation::Delete,
                },
            );
        Ok(deliver(can_delete))
    }

    #[cfg(any(windows, test))]
    pub(crate) fn confirm_folder_presented<E>(
        &self,
        caller: ExecutionIdentity,
        target: FolderMetadataTarget<'_>,
        confirm: impl FnOnce() -> Result<(), E>,
    ) -> Result<Result<(), E>, Error> {
        let mut state = self.authority()?;
        state.authorize_folder_metadata(caller, target, self.now())?;
        let source = state
            .sessions
            .get(&target.session)
            .ok_or(Error::UnknownSession)?
            .initial_folder_source;
        if let Some(source) = source {
            state.authorize_folder_source(source, self.now())?;
        }
        let result = confirm();
        if result.is_ok() {
            let record = state
                .sessions
                .get_mut(&target.session)
                .ok_or(Error::UnknownSession)?;
            record.folder_presentation_deadline = None;
            record.initial_folder_source = None;
            if let Some(source) = source {
                let parent = source.target.session;
                // A Shell folder keeps its parent available for Back and other
                // views. The child and its documents remain linked to that approval.
                if record.document_parent == Some(parent) {
                    return Ok(result);
                }
                let inherited = record.folder_apps.clone().zip(
                    record
                        .session
                        .approval()
                        .map(|approval| (approval.expires_at, approval.presence_valid_until)),
                );
                // Only navigation under the same approval carries open editors forward.
                if let Some((apps, (expires_at, presence_valid_until))) = inherited
                    && state
                        .sessions
                        .get(&parent)
                        .and_then(|record| record.folder_apps.as_ref())
                        .is_some_and(|approved| Arc::ptr_eq(approved, &apps))
                {
                    for child in state.sessions.values_mut().filter(|child| {
                        child.document_parent == Some(parent) && !child.initial_delivery_pending()
                    }) {
                        child.document_parent = Some(target.session);
                        child
                            .session
                            .cap_folder_expiry(expires_at, presence_valid_until);
                    }
                }
                let origin = state
                    .folder_continuations
                    .iter()
                    .find_map(|(&origin, &destination)| (destination == parent).then_some(origin))
                    .unwrap_or(parent);
                state.folder_continuations.insert(origin, target.session);
                state
                    .sessions
                    .get_mut(&parent)
                    .ok_or(Error::UnknownSession)?
                    .revoke(RevokeReason::UserLocked);
            }
        }
        Ok(result)
    }

    pub(crate) fn deliver_folder_metadata<T>(
        &self,
        caller: ExecutionIdentity,
        target: FolderMetadataTarget<'_>,
        deliver: impl FnOnce() -> T,
    ) -> Result<T, Error> {
        self.deliver_folder_metadata_with_grants(caller, target, |_| deliver())
    }

    pub(crate) fn deliver_history<T>(
        &self,
        caller: ExecutionIdentity,
        target: DocumentTarget,
        deliver: impl FnOnce(bool) -> T,
    ) -> Result<T, Error> {
        self.deliver_metadata_action(caller, target, Operation::Restore, deliver)
    }

    pub(crate) fn deliver_document_metadata<T>(
        &self,
        caller: ExecutionIdentity,
        target: DocumentTarget,
        deliver: impl FnOnce() -> T,
    ) -> Result<T, Error> {
        self.with_document_metadata(caller, target, |_| deliver())
    }

    fn with_document_metadata<T>(
        &self,
        caller: ExecutionIdentity,
        target: DocumentTarget,
        deliver: impl FnOnce(&[Grant]) -> T,
    ) -> Result<T, Error> {
        let mut state = self.authority()?;
        state.authorize_resource(caller, target, Operation::BrowseMetadata, self.now())?;
        state
            .sessions
            .get(&target.session)
            .ok_or(Error::UnknownSession)?
            .require_document_version(None)?;
        Ok(deliver(&state.grants))
    }

    pub(crate) fn deliver_metadata_action<T>(
        &self,
        caller: ExecutionIdentity,
        target: DocumentTarget,
        operation: Operation,
        deliver: impl FnOnce(bool) -> T,
    ) -> Result<T, Error> {
        self.with_document_metadata(caller, target, |grants| {
            deliver(policy::allows(
                grants,
                Access {
                    principal: caller.principal,
                    vault: target.vault,
                    resource: target.resource,
                    operation,
                },
            ))
        })
    }

    pub(crate) fn deliver_folder_metadata_with_grants<T>(
        &self,
        caller: ExecutionIdentity,
        target: FolderMetadataTarget<'_>,
        deliver: impl FnOnce(&[Grant]) -> T,
    ) -> Result<T, Error> {
        let mut state = self.authority()?;
        state.authorize_folder_metadata(caller, target, self.now())?;
        Ok(deliver(&state.grants))
    }

    #[cfg(windows)]
    pub(crate) fn offer_explorer_copy(
        &self,
        caller: ExecutionIdentity,
        target: FolderMetadataTarget<'_>,
        collection: CollectionIdentity,
        anchor: ResourceId,
        directories: &[[u8; 16]],
    ) -> Result<(), Error> {
        let mut state = self.authority()?;
        state.authorize_folder_metadata(caller, target, self.now())?;
        if collection.vault != target.vault
            || target.resources.binary_search(&anchor).is_err()
            || !policy::allows(
                &state.grants,
                Access {
                    principal: caller.principal,
                    vault: target.vault,
                    resource: anchor,
                    operation: Operation::Create,
                },
            )
        {
            return Err(Error::Denied(Denied::OutOfScope));
        }
        let record = state
            .sessions
            .get_mut(&target.session)
            .ok_or(Error::UnknownSession)?;
        if record.initial_delivery_pending() || record.shared_host.is_some() {
            return Err(Error::Denied(Denied::Inactive));
        }
        record.explorer_copy_destination = Some(ExplorerCopyDestination {
            source: FolderSource {
                target: DocumentTarget {
                    session: target.session,
                    vault: target.vault,
                    resource: anchor,
                },
                execution: caller,
                version: None,
            },
            collection,
            directories: directories.to_vec(),
        });
        Ok(())
    }

    #[cfg(windows)]
    pub(crate) fn explorer_copy_destination(
        &self,
        caller: ExecutionIdentity,
        folder: SessionId,
        vault: VaultId,
        credential: [u8; 16],
    ) -> Result<ExplorerCopyDestination, Error> {
        self.authority()?
            .authorize_explorer_copy(caller, folder, vault, credential, self.now())
            .cloned()
    }

    #[cfg(windows)]
    pub(crate) fn authorize_folder_selection(
        &self,
        caller: ExecutionIdentity,
        target: DocumentTarget,
    ) -> Result<(), Error> {
        self.authority()?.authorize_folder_source(
            FolderSource {
                target,
                execution: caller,
                version: None,
            },
            self.now(),
        )
    }

    /// Deliver an unversioned view for an ordinary session.
    pub fn deliver_view<T>(
        &self,
        caller: ExecutionIdentity,
        target: DocumentTarget,
        deliver: impl FnOnce() -> T,
    ) -> Result<T, Error> {
        let mut state = self.authority()?;
        state.authorize_resource(caller, target, Operation::View, self.now())?;
        let record = state
            .sessions
            .get(&target.session)
            .ok_or(Error::UnknownSession)?;
        record.require_document_version(None)?;
        let result = deliver();
        drop(state);
        Ok(result)
    }

    /// Bind delivery to the approved version and remember completed opens.
    /// Delivery must be bounded and must not re-enter the coordinator.
    pub(crate) fn deliver_document<T, E>(
        &self,
        caller: ExecutionIdentity,
        target: DocumentTarget,
        version: VersionId,
        complete: bool,
        deliver: impl FnOnce() -> Result<T, E>,
    ) -> Result<Result<T, E>, Error> {
        self.deliver_document_binding(caller, target, version, complete, None, deliver)
    }

    #[cfg(windows)]
    pub(crate) fn acknowledge_sized_document(
        &self,
        caller: ExecutionIdentity,
        target: DocumentTarget,
        version: VersionId,
        length: u64,
    ) -> Result<(), Error> {
        self.deliver_document_binding(caller, target, version, true, Some(length), || Ok(()))?
    }

    /// Initial delivery of a private draft clears the launch deadline.
    /// Only a confirmed publication can become a saved-version handoff source.
    #[cfg(windows)]
    pub(crate) fn acknowledge_checkpoint(
        &self,
        caller: ExecutionIdentity,
        target: DocumentTarget,
        base: VersionId,
    ) -> Result<(), Error> {
        let mut state = self.authority()?;
        state.authorize_resource(caller, target, Operation::Edit, self.now())?;
        let record = state
            .sessions
            .get_mut(&target.session)
            .ok_or(Error::UnknownSession)?;
        record.require_document_version(Some(base))?;
        record.document_delivery_deadline = None;
        record.initial_folder_source = None;
        Ok(())
    }

    fn deliver_document_binding<T, E>(
        &self,
        caller: ExecutionIdentity,
        target: DocumentTarget,
        version: VersionId,
        complete: bool,
        length: Option<u64>,
        deliver: impl FnOnce() -> Result<T, E>,
    ) -> Result<Result<T, E>, Error> {
        let mut state = self.authority()?;
        state.authorize_resource(caller, target, Operation::View, self.now())?;
        let record = state
            .sessions
            .get_mut(&target.session)
            .ok_or(Error::UnknownSession)?;
        record.require_document_version(Some(version))?;
        let result = deliver();
        if complete && result.is_ok() {
            record.document_delivery_deadline = None;
            record.initial_folder_source = None;
            if record.history_preview_scope().is_some() {
                record.preview_delivered = true;
            } else {
                record.delivered_document = Some(DeliveredDocument {
                    resource: target.resource,
                    version,
                    length,
                });
            }
        }
        Ok(result)
    }

    #[cfg(any(windows, test))]
    pub(crate) fn fail_initial_document_delivery(
        &self,
        caller: ExecutionIdentity,
        target: DocumentTarget,
        reason: RevokeReason,
    ) -> Result<(), Error> {
        let mut state = self.authority()?;
        state.authorize_resource(caller, target, Operation::View, self.now())?;
        let record = state
            .sessions
            .get_mut(&target.session)
            .ok_or(Error::UnknownSession)?;
        if record.document_delivery_deadline.is_some() {
            record.revoke(reason);
        }
        Ok(())
    }

    /// Admit an edit before touching storage or reading its source. The
    /// final publication call checks the same authority again.
    pub fn authorize_edit(
        &self,
        caller: ExecutionIdentity,
        target: EditTarget,
    ) -> Result<(), Error> {
        let mut state = self.authority()?;
        state.authorize_resource(caller, target, Operation::Edit, self.now())
    }

    pub(crate) fn authorize_edit_version(
        &self,
        caller: ExecutionIdentity,
        target: EditTarget,
        version: VersionId,
    ) -> Result<(), Error> {
        let mut state = self.authority()?;
        state.authorize_resource(caller, target, Operation::Edit, self.now())?;
        let record = state
            .sessions
            .get(&target.session)
            .ok_or(Error::UnknownSession)?;
        record.require_document_version(Some(version))
    }

    /// Publish already-staged ciphertext for exactly this target. The callback
    /// is the final bounded storage transaction. It must not re-enter this
    /// coordinator, invoke external services, or perform bulk staging.
    ///
    /// Revocation ordered first cancels publication. Publication ordered first
    /// holds the authority lock through the commit result. The platform must
    /// measure this transaction as part of its revocation latency budget.
    pub fn publish_edit<T, E>(
        &self,
        caller: ExecutionIdentity,
        target: EditTarget,
        publish: impl FnOnce(EditTarget) -> Result<T, E>,
    ) -> Result<T, PublishError<E>> {
        self.publish_edit_checked(caller, target, None, publish, |_| false)
    }

    /// Final commit for a private checkpoint. It leaves delivery and the
    /// published version untouched.
    #[cfg(windows)]
    pub(crate) fn publish_document_checkpoint<T>(
        &self,
        caller: ExecutionIdentity,
        target: EditTarget,
        base: VersionId,
        commit: impl FnOnce() -> Result<T, sqlite::Error>,
    ) -> Result<T, PublishError<sqlite::Error>> {
        let mut state = self.authority().map_err(PublishError::Authority)?;
        state
            .authorize_resource(caller, target, Operation::Edit, self.now())
            .map_err(PublishError::Authority)?;
        state
            .sessions
            .get(&target.session)
            .ok_or(PublishError::Authority(Error::UnknownSession))?
            .require_document_version(Some(base))
            .map_err(PublishError::Authority)?;
        let result = commit().map_err(PublishError::Storage);
        drop(state);
        result
    }

    pub(crate) fn publish_document_edit<T>(
        &self,
        caller: ExecutionIdentity,
        target: EditTarget,
        versions: (VersionId, VersionId),
        publish: impl FnOnce(EditTarget) -> Result<T, sqlite::Error>,
    ) -> Result<T, PublishError<sqlite::Error>> {
        self.publish_document_revision(
            caller,
            target,
            EditPublication {
                versions,
                candidate: None,
            },
            publish,
        )
    }

    pub(crate) fn publish_reviewed_collection_save<T>(
        &self,
        caller: ExecutionIdentity,
        target: EditTarget,
        versions: (VersionId, VersionId),
        candidate: crate::documents::HeldCollectionChange,
        publish: impl FnOnce(EditTarget) -> Result<T, sqlite::Error>,
    ) -> Result<T, PublishError<sqlite::Error>> {
        self.publish_document_revision(
            caller,
            target,
            EditPublication {
                versions,
                candidate: Some(candidate),
            },
            publish,
        )
    }

    fn publish_document_revision<T>(
        &self,
        caller: ExecutionIdentity,
        target: EditTarget,
        revision: EditPublication,
        publish: impl FnOnce(EditTarget) -> Result<T, sqlite::Error>,
    ) -> Result<T, PublishError<sqlite::Error>> {
        self.publish_edit_checked(caller, target, Some(revision), publish, |error| {
            matches!(error, sqlite::Error::DurabilityUnknown(_))
        })
    }

    fn publish_edit_checked<T, E>(
        &self,
        caller: ExecutionIdentity,
        target: EditTarget,
        revision: Option<EditPublication>,
        publish: impl FnOnce(EditTarget) -> Result<T, E>,
        unconfirmed: impl FnOnce(&E) -> bool,
    ) -> Result<T, PublishError<E>> {
        let mut state = self.authority().map_err(PublishError::Authority)?;
        state.publish_edit_checked(caller, target, revision, self.now(), publish, unconfirmed)
    }
}

impl Authority {
    fn publish_edit_checked<T, E>(
        &mut self,
        caller: ExecutionIdentity,
        target: EditTarget,
        revision: Option<EditPublication>,
        now: u64,
        publish: impl FnOnce(EditTarget) -> Result<T, E>,
        unconfirmed: impl FnOnce(&E) -> bool,
    ) -> Result<T, PublishError<E>> {
        self.authorize_resource(caller, target, Operation::Edit, now)
            .map_err(PublishError::Authority)?;
        let record = self
            .sessions
            .get_mut(&target.session)
            .ok_or(PublishError::Authority(Error::UnknownSession))?;
        record
            .require_document_version(revision.as_ref().map(|revision| revision.versions.0))
            .map_err(PublishError::Authority)?;
        let candidate = revision.as_ref().and_then(|revision| {
            revision
                .candidate
                .map(|candidate| (revision.versions.0, candidate))
        });
        match &record.collection_review {
            Some(review) => review
                .require_publication(target, candidate, now)
                .map_err(PublishError::Authority)?,
            None if candidate.is_some() => {
                return Err(PublishError::Authority(Error::Denied(Denied::OutOfScope)));
            }
            None => {}
        }
        let result = publish(target).map_err(|error| {
            if unconfirmed(&error) {
                record.revoke(RevokeReason::DocumentSaveUnconfirmed);
            }
            PublishError::Storage(error)
        })?;
        if candidate.is_some() {
            record.collection_review = None;
        }
        if let Some(EditPublication {
            versions: (_, next),
            ..
        }) = revision
        {
            record.last_document_save = Some(next);
            if record.document_version_pin.is_some() {
                record.document_version_pin = Some(next);
            }
        }
        if record
            .delivered_document
            .is_some_and(|document| document.resource == target.resource)
        {
            record.delivered_document = None;
        }
        Ok(result)
    }
}

impl Authority {
    #[cfg(any(windows, test))]
    fn lock_open(&mut self, id: SessionId) -> Result<(), Error> {
        if let Some(record) = self.sessions.get_mut(&id) {
            match record.session.state() {
                State::Active => record.revoke(RevokeReason::UserLocked),
                State::Authenticating => return Err(Error::Denied(Denied::InvalidTransition)),
                _ => {}
            }
        }
        Ok(())
    }

    fn closed_open_save(&self, id: SessionId) -> Option<VersionId> {
        self.closed_document_saves
            .iter()
            .find_map(|&(session, version)| (session == id).then_some(version))
    }

    #[cfg(any(windows, test))]
    fn cancel_open(
        &mut self,
        id: SessionId,
        active_allowed: bool,
        now: u64,
    ) -> Result<broker::OpenCancellation, Error> {
        use broker::OpenCancellation;

        let Some(record) = self.sessions.get_mut(&id) else {
            return Ok(OpenCancellation::NoLongerPending);
        };
        record.expire_pending(now);
        let pending =
            record.session.state() == State::Authenticating || record.initial_delivery_pending();
        #[cfg(all(windows, feature = "winfsp-pilot", mexasafe_native_workspace))]
        let pending = pending
            || (record.session.state() == State::Active
                && record.protected_mount == Some(ProtectedMountState::Preparing));
        if !(pending || active_allowed && record.session.state() == State::Active) {
            return Ok(OpenCancellation::NoLongerPending);
        }
        record.revoke(if pending && record.is_folder_open_request() {
            RevokeReason::FolderApprovalCanceled
        } else {
            RevokeReason::UserCanceled
        });
        Ok(OpenCancellation::Canceled)
    }

    fn authorize_folder_metadata(
        &mut self,
        caller: ExecutionIdentity,
        target: FolderMetadataTarget<'_>,
        now: u64,
    ) -> Result<(), Error> {
        let record = self
            .sessions
            .get(&target.session)
            .ok_or(Error::UnknownSession)?;
        if !record.folder_metadata
            || !record
                .session
                .matches_folder_metadata(target.vault, target.resources)
        {
            return Err(Error::Denied(Denied::OutOfScope));
        }
        for &resource in target.resources {
            self.authorize_resource(
                caller,
                DocumentTarget {
                    session: target.session,
                    vault: target.vault,
                    resource,
                },
                Operation::BrowseMetadata,
                now,
            )?;
        }
        Ok(())
    }

    #[cfg(any(windows, test))]
    fn review_attachment(
        &mut self,
        attempt: AuthenticationAttempt,
        deadline: u64,
        intent: &ApprovalIntent,
        now: u64,
    ) -> Result<&Record, Error> {
        let record = self.pending_attachment(attempt.session, intent.execution, now)?;
        let pending = record
            .authentication
            .as_ref()
            .ok_or(Error::Denied(Denied::InvalidTransition))?;
        if pending.challenge != attempt.challenge
            || pending.deadline != deadline
            || &pending.intent != intent
        {
            return Err(Error::Denied(Denied::InvalidApproval));
        }
        Ok(record)
    }

    fn authorize_location(
        &mut self,
        caller: ExecutionIdentity,
        target: DocumentTarget,
        now: u64,
    ) -> Result<(), Error> {
        match self.authorize_resource(caller, target, Operation::View, now) {
            Err(Error::Denied(Denied::OutOfScope)) => {
                self.authorize_resource(caller, target, Operation::BrowseMetadata, now)
            }
            outcome => outcome,
        }
    }

    fn export_record(
        &mut self,
        caller: ExecutionIdentity,
        session: SessionId,
        scope: ExportScope,
        now: u64,
    ) -> Result<&mut Record, Error> {
        let target = DocumentTarget {
            session,
            vault: scope.vault,
            resource: scope.resource,
        };
        self.authorize_resource(caller, target, Operation::Export, now)?;
        let record = self
            .sessions
            .get_mut(&session)
            .ok_or(Error::UnknownSession)?;
        if record.sensitive != Some(SensitiveScope::Export(scope)) {
            return Err(Error::Denied(Denied::OutOfScope));
        }
        Ok(record)
    }

    fn file_import_record(
        &mut self,
        caller: ExecutionIdentity,
        session: SessionId,
        scope: FileImportScope,
        now: u64,
    ) -> Result<&mut Record, Error> {
        #[cfg(windows)]
        let (parent, credential) = self
            .sessions
            .get(&session)
            .map(|record| (record.file_import_parent, record.credential))
            .ok_or(Error::UnknownSession)?;
        #[cfg(windows)]
        if let Some(folder) = parent {
            self.authorize_explorer_copy(caller, folder, scope.collection.vault, credential, now)?
                .require_scope(scope)?;
        }
        self.authorize_resource(
            caller,
            DocumentTarget {
                session,
                vault: scope.collection.vault,
                resource: scope.anchor,
            },
            Operation::Create,
            now,
        )?;
        let record = self
            .sessions
            .get_mut(&session)
            .ok_or(Error::UnknownSession)?;
        if record.sensitive != Some(SensitiveScope::FileImport(scope)) {
            return Err(Error::Denied(Denied::OutOfScope));
        }
        Ok(record)
    }

    fn restore_record(
        &mut self,
        caller: ExecutionIdentity,
        session: SessionId,
        scope: SensitiveScope,
        now: u64,
    ) -> Result<&mut Record, Error> {
        let (vault, resource) = match scope {
            SensitiveScope::Restore(scope) => (scope.vault, scope.resource),
            SensitiveScope::RestoreDeleted(scope) => (scope.vault, scope.resource),
            _ => return Err(Error::Denied(Denied::OutOfScope)),
        };
        let target = DocumentTarget {
            session,
            vault,
            resource,
        };
        self.authorize_resource(caller, target, Operation::Restore, now)?;
        let record = self
            .sessions
            .get_mut(&session)
            .ok_or(Error::UnknownSession)?;
        if record.sensitive != Some(scope) {
            return Err(Error::Denied(Denied::OutOfScope));
        }
        Ok(record)
    }

    fn delete_record(
        &mut self,
        caller: ExecutionIdentity,
        session: SessionId,
        scope: DeleteScope,
        now: u64,
    ) -> Result<&mut Record, Error> {
        self.authorize_resource(
            caller,
            DocumentTarget {
                session,
                vault: scope.vault,
                resource: scope.resource,
            },
            Operation::Delete,
            now,
        )?;
        let record = self
            .sessions
            .get_mut(&session)
            .ok_or(Error::UnknownSession)?;
        if record.sensitive != Some(SensitiveScope::Delete(scope)) {
            return Err(Error::Denied(Denied::OutOfScope));
        }
        Ok(record)
    }
    fn next_id(&mut self, epoch: [u8; 8]) -> Result<SessionId, Error> {
        self.next = self.next.checked_add(1).ok_or(Error::Unavailable)?;
        let mut bytes = [0; 16];
        bytes[..8].copy_from_slice(&epoch);
        bytes[8..].copy_from_slice(&self.next.to_le_bytes());
        Ok(SessionId(bytes))
    }

    fn require_management(
        &self,
        attempt: EnrollmentAttempt,
        purpose: ManagementPurpose,
        execution: ExecutionIdentity,
        now: u64,
    ) -> Result<(), Error> {
        let pending = self.management.as_ref().ok_or(Error::UnknownSession)?;
        if !self.accepting
            || pending.deadline <= now
            || pending.attempt != attempt
            || pending.purpose != purpose
        {
            return Err(Error::Denied(Denied::InvalidApproval));
        }
        if pending.execution != execution {
            return Err(Error::Denied(Denied::WrongCaller));
        }
        Ok(())
    }

    fn end_management(&mut self, reason: RevokeReason) {
        if let Some(pending) = self.management.take() {
            let _ = pending.cancellation.try_send(reason);
            if let Some(recipient) = pending.recipient_cancellation {
                let _ = recipient.try_send(reason);
            }
        }
    }
    fn pending_attachment(
        &mut self,
        id: SessionId,
        identity: ExecutionIdentity,
        now: u64,
    ) -> Result<&mut Record, Error> {
        if !self.accepting {
            return Err(Error::Unavailable);
        }
        let record = self.sessions.get_mut(&id).ok_or(Error::UnknownSession)?;
        record.current_grants(&self.grants, &self.managed_documents, now);
        record.require_directory_admission()?;
        let pending = record
            .authentication
            .as_ref()
            .ok_or(Error::Denied(Denied::InvalidTransition))?;
        if now >= pending.deadline || now >= pending.intent.expires_at {
            record.revoke(record.pending_timeout_reason());
            return Err(Error::Denied(Denied::InvalidApproval));
        }
        if pending.intent.execution != identity {
            return Err(Error::Denied(Denied::WrongCaller));
        }
        let source = pending.handoff;
        let folder_source = pending.folder_source;
        let preview_source = pending.preview_source;
        self.recheck_pending_sources(id, source, folder_source, preview_source, now)?;
        self.sessions.get_mut(&id).ok_or(Error::UnknownSession)
    }

    fn recheck_pending_sources(
        &mut self,
        id: SessionId,
        handoff: Option<HandoffSource>,
        folder: Option<FolderSource>,
        preview: Option<HistoryPreviewSource>,
        now: u64,
    ) -> Result<(), Error> {
        if let Err(error) = self.authorize_pending_sources(handoff, folder, preview, now) {
            if let Some(record) = self.sessions.get_mut(&id) {
                record.revoke(if handoff.is_some() {
                    RevokeReason::HandoffSourceUnavailable
                } else {
                    RevokeReason::VerificationFailed
                });
            }
            return Err(error);
        }
        Ok(())
    }

    fn authorize_pending_sources(
        &mut self,
        handoff: Option<HandoffSource>,
        folder: Option<FolderSource>,
        preview: Option<HistoryPreviewSource>,
        now: u64,
    ) -> Result<(), Error> {
        if let Some(source) = handoff {
            self.authorize_handoff_source(source, now)?;
        }
        if let Some(source) = folder {
            self.authorize_folder_source(source, now)?;
        }
        if let Some(source) = preview {
            self.authorize_history_preview_source(source, now)?;
        }
        Ok(())
    }

    fn authorize_history_preview_source(
        &mut self,
        source: HistoryPreviewSource,
        now: u64,
    ) -> Result<(), Error> {
        self.authorize_resource(
            source.execution,
            source.target,
            Operation::BrowseMetadata,
            now,
        )?;
        let record = self
            .sessions
            .get(&source.target.session)
            .ok_or(Error::UnknownSession)?;
        if record.folder_metadata
            || record.sensitive.is_some()
            || record
                .session
                .approval()
                .is_none_or(|approval| approval.operations != [Operation::BrowseMetadata])
            || !policy::allows(
                &self.grants,
                Access {
                    principal: source.execution.principal,
                    vault: source.target.vault,
                    resource: source.target.resource,
                    operation: Operation::View,
                },
            )
        {
            return Err(Error::Denied(Denied::OutOfScope));
        }
        Ok(())
    }

    fn authorize_folder_source(&mut self, source: FolderSource, now: u64) -> Result<(), Error> {
        if !self
            .sessions
            .get(&source.target.session)
            .ok_or(Error::UnknownSession)?
            .folder_metadata
        {
            return Err(Error::Denied(Denied::OutOfScope));
        }
        self.authorize_resource(
            source.execution,
            source.target,
            Operation::BrowseMetadata,
            now,
        )
    }

    #[cfg(windows)]
    fn authorize_explorer_copy(
        &mut self,
        caller: ExecutionIdentity,
        folder: SessionId,
        vault: VaultId,
        credential: [u8; 16],
        now: u64,
    ) -> Result<&ExplorerCopyDestination, Error> {
        let record = self.sessions.get(&folder).ok_or(Error::UnknownSession)?;
        let destination = record
            .explorer_copy_destination
            .as_ref()
            .filter(|destination| {
                destination.collection.vault == vault
                    && record.credential == credential
                    && caller.same_sign_in(destination.source.execution)
            })
            .ok_or(Error::Denied(Denied::OutOfScope))?;
        let source = destination.source;
        self.authorize_folder_source(source, now)?;
        self.sessions
            .get(&folder)
            .and_then(|record| record.explorer_copy_destination.as_ref())
            .ok_or(Error::Denied(Denied::Inactive))
    }

    fn require_document_child_slot(&self, source: SessionId, now: u64) -> Result<(), Error> {
        if self.sessions.values().any(|record| {
            record.authentication.as_ref().is_some_and(|pending| {
                now < pending.deadline
                    && now < pending.intent.expires_at
                    && (pending
                        .handoff
                        .is_some_and(|handoff| handoff.target.session == source)
                        || pending
                            .preview_source
                            .is_some_and(|preview| preview.target.session == source))
            })
        }) {
            return Err(Error::Capacity);
        }
        Ok(())
    }

    fn authorize_handoff_source(
        &mut self,
        source: HandoffSource,
        now: u64,
    ) -> Result<DocumentGrants, Error> {
        self.authorize_resource(source.execution, source.target, Operation::View, now)?;
        if source.mode == broker::Mode::Edit {
            self.authorize_resource(source.execution, source.target, Operation::Edit, now)?;
        }
        let record = self
            .sessions
            .get(&source.target.session)
            .ok_or(Error::UnknownSession)?;
        if !record.delivered_document.is_some_and(|document| {
            document.resource == source.target.resource && document.version == source.version
        }) {
            return Err(Error::Denied(Denied::OutOfScope));
        }
        Ok(record.document_grants)
    }

    fn revoke_credential(&mut self, vault: VaultId, credential: [u8; 16], reason: RevokeReason) {
        self.shared_documents.retain(|_, record| {
            record.approval.recipient.vault != vault
                || record.approval.recipient.record_id != credential
        });
        if self
            .management
            .as_ref()
            .is_some_and(|pending| match pending.purpose {
                ManagementPurpose::Setup(scope) | ManagementPurpose::DatabaseSetup(scope) => {
                    scope.collection.vault == vault && scope.credential == credential
                }
                ManagementPurpose::Share(share) => {
                    share.scope.includes_credential(vault, credential)
                }
                ManagementPurpose::RemoveShare(scope, _) => {
                    scope.includes_credential(vault, credential)
                }
                #[cfg(windows)]
                ManagementPurpose::HistoryMaintenance(scope) => {
                    let binding = scope.binding();
                    binding.collection.vault == vault && binding.credential == credential
                }
                #[cfg(all(windows, feature = "winfsp-pilot", mexasafe_native_workspace))]
                ManagementPurpose::ProtectedRestore(scope)
                | ManagementPurpose::StopProtectedFolder(scope) => {
                    scope.collection.vault == vault && scope.credential == credential
                }
                #[cfg(all(windows, feature = "winfsp-pilot", mexasafe_native_workspace))]
                ManagementPurpose::ProtectedPolicy(scope) => {
                    scope.vault == vault && scope.credential == credential
                }
                _ => false,
            })
        {
            self.end_management(reason);
        }
        for record in self.sessions.values_mut() {
            if record.vault == vault && record.credential == credential {
                #[cfg(any(windows, test))]
                let actor = record
                    .session
                    .approval()
                    .filter(|approval| {
                        reason == RevokeReason::KeyRemoved
                            && lifecycle_audit::is_access_session(&approval.operations)
                    })
                    .map(|approval| approval.execution.principal);
                record.revoke(reason);
                #[cfg(any(windows, test))]
                if let (Some(principal), Some(sink)) = (actor, &self.lifecycle_audit) {
                    sink.record(record.session.id(), vault, principal, Kind::KeyRemoved);
                }
            }
        }
    }

    fn authorize_resource(
        &mut self,
        caller: ExecutionIdentity,
        target: DocumentTarget,
        operation: Operation,
        now: u64,
    ) -> Result<(), Error> {
        self.refresh_document_ancestors(target.session, now)?;
        let record = self
            .sessions
            .get_mut(&target.session)
            .ok_or(Error::UnknownSession)?;
        record.check_shared_host();
        record.expire_initial_delivery(now);
        let grants = record.current_grants(&self.grants, &self.managed_documents, now);
        record
            .session
            .authorize(Check {
                caller,
                vault: target.vault,
                resource: target.resource,
                operation,
                now,
                policy_revision: self.policy_revision,
                revocation_generation: 0,
                grants,
            })
            .map_err(Error::Denied)
    }

    fn pending_renewal(
        &mut self,
        id: SessionId,
        attempt: RenewalAttempt,
        execution: ExecutionIdentity,
        now: u64,
    ) -> Result<&mut Record, Error> {
        self.expire_document_authority(now);
        self.refresh_document_ancestors(id, now)?;
        let snapshot = self.snapshot(now);
        let record = self.sessions.get_mut(&id).ok_or(Error::UnknownSession)?;
        record.current_grants(&self.grants, &self.managed_documents, now);
        if record.renewal != Some(attempt) {
            return Err(Error::Denied(Denied::InvalidTransition));
        }
        if !record.session.is_bound_to(execution) {
            return Err(Error::Denied(Denied::WrongCaller));
        }
        if let Err(denial) = record.session.refresh_authority(snapshot) {
            if let State::Revoking(reason) = record.session.state() {
                record.revoke(reason);
            }
            return Err(Error::Denied(denial));
        }
        Ok(record)
    }

    fn refresh_document_ancestors(&mut self, id: SessionId, now: u64) -> Result<(), Error> {
        fn walk(state: &mut Authority, id: SessionId, now: u64) -> Result<(), RevokeReason> {
            let mut parent = state
                .sessions
                .get(&id)
                .and_then(|record| record.document_parent);
            // Every parent predates its child. Bound the walk even if that
            // invariant is broken by a future record construction path.
            for _ in 0..state.sessions.len() {
                let Some(id) = parent else { return Ok(()) };
                let snapshot = state.snapshot(now);
                let record = state
                    .sessions
                    .get_mut(&id)
                    .ok_or(RevokeReason::VerificationFailed)?;
                record.current_grants(&state.grants, &state.managed_documents, now);
                if record.session.refresh_authority(snapshot).is_err() {
                    return Err(match record.session.state() {
                        State::Revoking(reason) => reason,
                        _ => RevokeReason::VerificationFailed,
                    });
                }
                parent = record.document_parent;
            }
            Err(RevokeReason::VerificationFailed)
        }

        if let Err(reason) = walk(self, id, now) {
            if let Some(record) = self.sessions.get_mut(&id) {
                record.revoke(if record.history_preview_scope().is_none() {
                    RevokeReason::HandoffSourceUnavailable
                } else {
                    reason
                });
            }
            return Err(Error::Denied(Denied::Inactive));
        }
        Ok(())
    }

    fn snapshot(&self, now: u64) -> AuthoritySnapshot {
        AuthoritySnapshot {
            now,
            policy_revision: self.policy_revision,
            revocation_generation: 0,
        }
    }
}

fn valid_folder_resources(resources: &[ResourceId]) -> bool {
    !resources.is_empty()
        && resources.len() <= vault_protocol::folder::MAX_FILES
        && resources[0].0 != [0; 16]
        && resources.windows(2).all(|pair| pair[0] < pair[1])
}

fn new_challenge() -> Result<[u8; 32], Error> {
    let mut challenge = [0; 32];
    getrandom::fill(&mut challenge).map_err(|_| Error::Unavailable)?;
    Ok(challenge)
}

impl Record {
    fn initial_delivery_pending(&self) -> bool {
        self.session.state() == State::Active
            && (self.document_delivery_deadline.is_some()
                || self.folder_presentation_deadline.is_some())
    }

    fn is_folder_open_request(&self) -> bool {
        self.folder_metadata
            || self.initial_folder_source.is_some()
            || self
                .authentication
                .as_ref()
                .is_some_and(|pending| pending.folder_source.is_some())
    }

    fn pending_timeout_reason(&self) -> RevokeReason {
        if self.awaiting_application {
            RevokeReason::ApplicationDidNotConnect
        } else if self.is_folder_open_request() {
            RevokeReason::FolderApprovalExpired
        } else {
            RevokeReason::Expired
        }
    }
    fn require_directory_admission(&self) -> Result<(), Error> {
        #[cfg(any(windows, test))]
        if matches!(self.document_grants, DocumentGrants::AwaitingDirectory) {
            return Err(Error::Denied(Denied::Inactive));
        }
        Ok(())
    }

    fn require_document_version(&self, version: Option<VersionId>) -> Result<(), Error> {
        let expected = self.pinned_version();
        if expected.is_some() && expected != version {
            return Err(Error::Denied(Denied::OutOfScope));
        }
        Ok(())
    }

    fn pinned_version(&self) -> Option<VersionId> {
        self.history_preview_scope()
            .map(|scope| scope.retained)
            .or(self.document_version_pin)
    }

    fn history_preview_scope(&self) -> Option<HistoryPreviewScope> {
        match self.sensitive {
            Some(SensitiveScope::HistoryPreview(scope)) => Some(scope),
            _ => None,
        }
    }

    fn expire_pending(&mut self, now: u64) {
        self.check_shared_host();
        self.expire_initial_delivery(now);
        if self
            .authentication
            .as_ref()
            .is_some_and(|pending| now >= pending.deadline || now >= pending.intent.expires_at)
        {
            self.revoke(self.pending_timeout_reason());
        }
    }

    fn expire_initial_delivery(&mut self, now: u64) {
        if self
            .document_delivery_deadline
            .is_some_and(|deadline| now >= deadline)
        {
            self.revoke(RevokeReason::DocumentDeliveryTimedOut);
        } else if self
            .folder_presentation_deadline
            .is_some_and(|deadline| now >= deadline)
        {
            self.revoke(RevokeReason::ApplicationDidNotConnect);
        }
    }

    fn consume_renewal(&mut self, attempt: RenewalAttempt) -> Result<(), Error> {
        if self.renewal != Some(attempt) || self.session.state() != State::Active {
            return Err(Error::Denied(Denied::InvalidTransition));
        }
        self.renewal = None;
        Ok(())
    }

    fn revoke(&mut self, reason: RevokeReason) {
        self.authentication = None;
        self.folder_apps = None;
        self.renewal = None;
        self.sensitive = None;
        if let Some(flag) = self.document_change_cancel.take() {
            flag.store(true, Ordering::Release);
        }
        self.delivered_document = None;
        self.preview_delivered = false;
        self.document_delivery_deadline = None;
        self.folder_presentation_deadline = None;
        self.initial_folder_source = None;
        self.awaiting_application = false;
        self.document_version_pin = None;
        self.document_parent = None;
        self.collection_review = None;
        if let Some(host) = self.shared_host.take() {
            host.close();
        }
        if matches!(self.session.state(), State::Authenticating | State::Active) {
            self.session.revoke(reason);
        }
        self.signal_approval_cancel(reason);
    }

    fn signal_approval_cancel(&mut self, reason: RevokeReason) {
        if let Some(observer) = self.approval_cancel.take() {
            let _ = observer.try_send(reason);
        }
    }
}

#[cfg(test)]
mod approval_scope_tests {
    use super::*;

    #[test]
    fn unlocked_folder_edit_is_profile_scoped_and_ends_with_its_parent() {
        let folder = ExecutionIdentity {
            principal: PrincipalId([1; 16]),
            logon: 2,
            windows_session: 3,
            process_instance: [4; 16],
            profile: ProfileId([5; 16]),
        };
        let editor = ExecutionIdentity {
            profile: ProfileId([6; 16]),
            process_instance: [7; 16],
            ..folder
        };
        let vault = VaultId([8; 16]);
        let file = ResourceId([9; 16]);
        let second_file = ResourceId([16; 16]);
        let credential = [10; 16];
        let authority = Coordinator::new(
            [11; 8],
            12,
            vec![Grant {
                principal: folder.principal,
                vault,
                resources: vec![file, second_file],
                operations: vec![Operation::BrowseMetadata, Operation::View, Operation::Edit],
            }],
        );
        let intent = |execution, resources, operations| ApprovalIntent {
            execution,
            vault,
            resources,
            operations,
            credential,
            presence_profile: PresenceProfile::ConnectionMonitored,
            expires_at: u64::MAX,
        };
        let unlock = |apps| {
            let parent = authority
                .begin_folder_metadata_with_source(
                    u64::MAX,
                    intent(
                        folder,
                        vec![file, second_file],
                        vec![Operation::BrowseMetadata],
                    ),
                    None,
                )
                .unwrap();
            let proof = AuthenticationEvidence {
                challenge: parent.challenge,
                credential,
                execution: folder,
                presence_profile: PresenceProfile::ConnectionMonitored,
                presence_valid_until: u64::MAX,
            };
            if let Some(apps) = apps {
                authority
                    .activate_folder_with_apps(parent.session, proof, apps)
                    .unwrap();
            } else {
                authority.activate(parent.session, proof).unwrap();
            }
            parent.session
        };
        let version = VersionId([12; 16]);
        let begin = |parent, caller, resource| {
            authority
                .begin_document_authentication_from_folder(
                    u64::MAX,
                    intent(
                        caller,
                        vec![resource],
                        vec![Operation::View, Operation::Edit],
                    ),
                    Some(FolderSource {
                        target: DocumentTarget {
                            session: parent,
                            vault,
                            resource,
                        },
                        execution: folder,
                        version: Some(version),
                    }),
                )
                .unwrap()
                .session
        };
        for apps in [
            None,
            Some(Arc::new(BTreeMap::from([(
                editor.profile,
                broker::Mode::View,
            )]))),
        ] {
            let parent = unlock(apps);
            let child = begin(parent, editor, file);
            assert!(
                authority
                    .activate_unlocked_folder_document(child, editor, credential, true)
                    .is_err()
            );
        }
        let parent = unlock(Some(Arc::new(BTreeMap::from([(
            editor.profile,
            broker::Mode::Edit,
        )]))));
        let other = ExecutionIdentity {
            profile: ProfileId([13; 16]),
            ..editor
        };
        let unlisted = begin(parent, other, file);
        assert!(
            authority
                .activate_unlocked_folder_document(unlisted, other, credential, true)
                .is_err()
        );
        let child = begin(parent, editor, file);
        let target = DocumentTarget {
            session: child,
            vault,
            resource: file,
        };
        authority
            .activate_unlocked_folder_document(child, editor, credential, true)
            .unwrap();
        #[cfg(windows)]
        {
            assert!(authority.is_live_folder_child(parent, child).unwrap());
            assert!(!authority.is_live_folder_child(parent, parent).unwrap());
        }
        authority
            .deliver_document(editor, target, version, true, || Ok::<_, ()>(()))
            .unwrap()
            .unwrap();
        let saved = VersionId([14; 16]);
        authority
            .publish_document_edit(editor, target, (version, saved), |_| Ok(()))
            .unwrap();
        let pending = begin(parent, editor, file);
        authority.revoke(parent, RevokeReason::UserLocked).unwrap();
        assert!(
            authority
                .activate_unlocked_folder_document(pending, editor, credential, true)
                .is_err()
        );
        assert!(
            authority
                .publish_document_edit(
                    editor,
                    target,
                    (saved, VersionId([15; 16])),
                    |_| -> Result<(), sqlite::Error> {
                        panic!("a locked folder's child must not publish")
                    }
                )
                .is_err()
        );

        let second_editor = ExecutionIdentity {
            profile: ProfileId([17; 16]),
            process_instance: [18; 16],
            ..editor
        };
        let parent = unlock(Some(Arc::new(BTreeMap::from([
            (editor.profile, broker::Mode::Edit),
            (second_editor.profile, broker::Mode::Edit),
        ]))));
        let targets = [(editor, file), (second_editor, second_file)].map(|(caller, resource)| {
            let child = begin(parent, caller, resource);
            let target = DocumentTarget {
                session: child,
                vault,
                resource,
            };
            authority
                .activate_unlocked_folder_document(child, caller, credential, true)
                .unwrap();
            authority
                .deliver_document(caller, target, version, true, || Ok::<_, ()>(()))
                .unwrap()
                .unwrap();
            authority
                .publish_document_edit(caller, target, (version, saved), |_| Ok(()))
                .unwrap();
            (caller, target)
        });
        authority
            .revoke_for_credential(vault, credential, RevokeReason::KeyRemoved)
            .unwrap();
        for (caller, target) in targets {
            assert!(authority.authorize_edit(caller, target).is_err());
        }
        for session in [parent, targets[0].1.session, targets[1].1.session] {
            assert_eq!(
                authority.observed_open_state(session),
                Ok(broker::OpenState::Revoking)
            );
            authority.finish_cleanup(session).unwrap();
            assert_eq!(
                authority.observed_open_state(session),
                Ok(broker::OpenState::KeyRemoved)
            );
        }
    }

    // ADR 0766 stage 1: navigation between folders of one approved collection.
    #[test]
    fn unlocked_folder_navigation_inherits_its_parents_scope_and_never_outlives_it() {
        let folder = ExecutionIdentity {
            principal: PrincipalId([1; 16]),
            logon: 2,
            windows_session: 3,
            process_instance: [4; 16],
            profile: ProfileId([5; 16]),
        };
        let next_folder = ExecutionIdentity {
            process_instance: [6; 16],
            ..folder
        };
        let vault = VaultId([8; 16]);
        let file = ResourceId([9; 16]);
        let workbook = ResourceId([15; 16]);
        let nested = ResourceId([16; 16]);
        let deeper = ResourceId([17; 16]);
        let credential = [10; 16];
        let authority = Coordinator::new(
            [11; 8],
            64,
            vec![Grant {
                principal: folder.principal,
                vault,
                resources: vec![file, workbook, nested, deeper],
                operations: vec![Operation::BrowseMetadata, Operation::View, Operation::Edit],
            }],
        );
        let intent = |execution, resource, expires_at| ApprovalIntent {
            execution,
            vault,
            resources: vec![resource],
            operations: vec![Operation::BrowseMetadata],
            credential,
            presence_profile: PresenceProfile::ConnectionMonitored,
            expires_at,
        };
        let editors = [
            ExecutionIdentity {
                profile: ProfileId([7; 16]),
                process_instance: [18; 16],
                ..folder
            },
            ExecutionIdentity {
                profile: ProfileId([14; 16]),
                process_instance: [19; 16],
                ..folder
            },
        ];
        let apps = Arc::new(BTreeMap::from(
            editors.map(|editor| (editor.profile, broker::Mode::Edit)),
        ));
        let parent_expiry = authority.now() + 60_000;
        let unlock = |apps: Option<Arc<BTreeMap<ProfileId, broker::Mode>>>| {
            let parent = authority
                .begin_folder_metadata_with_source(
                    u64::MAX,
                    ApprovalIntent {
                        resources: vec![file, workbook],
                        ..intent(folder, file, parent_expiry)
                    },
                    None,
                )
                .unwrap();
            let proof = AuthenticationEvidence {
                challenge: parent.challenge,
                credential,
                execution: folder,
                presence_profile: PresenceProfile::ConnectionMonitored,
                presence_valid_until: parent_expiry,
            };
            match apps {
                Some(apps) => authority
                    .activate_folder_with_apps(parent.session, proof, apps)
                    .unwrap(),
                None => authority.activate(parent.session, proof).unwrap(),
            }
            parent.session
        };
        let try_navigate = |parent, from: (ExecutionIdentity, ResourceId), caller, to, version| {
            authority.begin_folder_metadata_with_source(
                u64::MAX,
                intent(caller, to, u64::MAX),
                Some(FolderSource {
                    target: DocumentTarget {
                        session: parent,
                        vault,
                        resource: from.1,
                    },
                    execution: from.0,
                    version,
                }),
            )
        };
        let navigate = |parent, source, caller| {
            try_navigate(parent, source, caller, nested, None)
                .unwrap()
                .session
        };
        let approval_of = |session| {
            let state = authority.authority().unwrap();
            let record = state.sessions.get(&session).unwrap();
            let approval = record.session.approval().unwrap();
            (
                approval.expires_at,
                approval.presence_valid_until,
                record.folder_apps.clone(),
            )
        };

        // A desktop metadata-only unlock keeps asking.
        let metadata_only = unlock(None);
        let child = navigate(metadata_only, (folder, file), next_folder);
        assert!(
            authority
                .activate_unlocked_folder_navigation(child, next_folder, credential, false)
                .is_err()
        );

        // Only the exact pending execution and credential can activate.
        let parent = unlock(Some(Arc::clone(&apps)));
        let wrong_caller = navigate(parent, (folder, file), next_folder);
        assert!(
            authority
                .activate_unlocked_folder_navigation(wrong_caller, folder, credential, false)
                .is_err()
        );
        let parent = unlock(Some(Arc::clone(&apps)));
        let wrong_credential = navigate(parent, (folder, file), next_folder);
        assert!(
            authority
                .activate_unlocked_folder_navigation(wrong_credential, next_folder, [99; 16], false)
                .is_err()
        );

        // A source that stands for a document open is not a folder parent.
        let parent = unlock(Some(Arc::clone(&apps)));
        assert!(
            try_navigate(
                parent,
                (folder, file),
                next_folder,
                nested,
                Some(VersionId([12; 16]))
            )
            .is_err()
        );

        // A revoked parent cannot hand authority to a pending navigation.
        let parent = unlock(Some(Arc::clone(&apps)));
        let pending = navigate(parent, (folder, file), next_folder);
        authority.revoke(parent, RevokeReason::UserLocked).unwrap();
        assert!(
            authority
                .activate_unlocked_folder_navigation(pending, next_folder, credential, false)
                .is_err()
        );

        // A live parent hands over its apps, expiry, and presence lease.
        let parent = unlock(Some(Arc::clone(&apps)));
        let (parent_expires, parent_presence, _) = approval_of(parent);
        assert_eq!(parent_expires, parent_expiry);
        let version = VersionId([20; 16]);
        let documents = [(editors[0], file), (editors[1], workbook)].map(|(editor, resource)| {
            let target = DocumentTarget {
                session: parent,
                vault,
                resource,
            };
            let session = authority
                .begin_document_authentication_from_folder(
                    u64::MAX,
                    ApprovalIntent {
                        operations: vec![Operation::View, Operation::Edit],
                        ..intent(editor, resource, u64::MAX)
                    },
                    Some(FolderSource {
                        target,
                        execution: folder,
                        version: Some(version),
                    }),
                )
                .unwrap()
                .session;
            let target = DocumentTarget { session, ..target };
            authority
                .activate_unlocked_folder_document(session, editor, credential, true)
                .unwrap();
            authority
                .deliver_document(editor, target, version, true, || Ok::<_, ()>(()))
                .unwrap()
                .unwrap();
            (editor, target)
        });
        let child = navigate(parent, (folder, file), next_folder);
        authority
            .activate_unlocked_folder_navigation(child, next_folder, credential, false)
            .unwrap();
        let (expires, presence, inherited) = approval_of(child);
        assert_eq!(expires, parent_expiry);
        assert_eq!(presence, parent_presence);
        assert_eq!(inherited.as_deref(), Some(&*apps));
        let folder_target = FolderMetadataTarget {
            session: child,
            vault,
            resources: &[nested],
        };
        authority
            .confirm_folder_presented(next_folder, folder_target, || Ok::<_, ()>(()))
            .unwrap()
            .unwrap();
        authority.finish_cleanup(parent).unwrap();
        for (editor, target) in documents {
            authority.authorize_edit(editor, target).unwrap();
        }

        // The chain continues from the child and never extends the approval.
        let following = ExecutionIdentity {
            process_instance: [13; 16],
            ..folder
        };
        let grandchild = try_navigate(child, (next_folder, nested), following, deeper, None)
            .unwrap()
            .session;
        authority
            .activate_unlocked_folder_navigation(grandchild, following, credential, false)
            .unwrap();
        let (expires, _, inherited) = approval_of(grandchild);
        assert_eq!(expires, parent_expiry);
        assert_eq!(inherited.as_deref(), Some(&*apps));
        let folder_target = FolderMetadataTarget {
            session: grandchild,
            vault,
            resources: &[deeper],
        };
        authority
            .confirm_folder_presented(following, folder_target, || Ok::<_, ()>(()))
            .unwrap()
            .unwrap();
        authority.finish_cleanup(child).unwrap();
        authority
            .refresh_connection_presence(vault, credential, parent_expiry)
            .unwrap();
        let renewal = authority
            .begin_due_folder_renewal(grandchild, following, 60_000, 7_200_000)
            .unwrap()
            .unwrap();
        let renewed_presence = parent_expiry + 30_000;
        authority
            .complete_folder_renewal(
                grandchild,
                renewal.attempt,
                RenewalEvidence {
                    challenge: renewal.attempt.challenge,
                    credential,
                    execution: following,
                    expires_at: renewal.intent.expires_at,
                    presence_valid_until: renewed_presence,
                },
            )
            .unwrap();
        let saved = VersionId([21; 16]);
        for (editor, target) in documents {
            let (expiry, presence, _) = approval_of(target.session);
            assert_eq!(expiry, renewal.intent.expires_at);
            assert_eq!(presence, renewed_presence);
            authority
                .publish_document_edit(editor, target, (version, saved), |_| Ok(()))
                .unwrap();
        }

        // Shell views keep both levels live. Only their common root renews.
        let explorer_root = unlock(Some(Arc::clone(&apps)));
        let explorer_child = navigate(explorer_root, (folder, file), next_folder);
        let present = |session, caller, resource| {
            authority
                .confirm_folder_presented(
                    caller,
                    FolderMetadataTarget {
                        session,
                        vault,
                        resources: &[resource],
                    },
                    || Ok::<_, ()>(()),
                )
                .unwrap()
                .unwrap();
        };
        let explorer_metadata_root = unlock(Some(Arc::new(BTreeMap::new())));
        let explorer_metadata_child = navigate(explorer_metadata_root, (folder, file), next_folder);
        authority
            .activate_unlocked_folder_navigation(
                explorer_metadata_child,
                next_folder,
                credential,
                true,
            )
            .unwrap();
        present(explorer_metadata_child, next_folder, nested);
        let (_, _, inherited) = approval_of(explorer_metadata_child);
        assert!(inherited.unwrap().is_empty());
        let metadata_source = FolderSource {
            target: DocumentTarget {
                session: explorer_metadata_child,
                vault,
                resource: nested,
            },
            execution: next_folder,
            version: Some(version),
        };
        let metadata_editor = editors[0];
        let metadata_open = authority
            .begin_document_authentication_from_folder(
                u64::MAX,
                ApprovalIntent {
                    operations: vec![Operation::View, Operation::Edit],
                    ..intent(metadata_editor, nested, u64::MAX)
                },
                Some(metadata_source),
            )
            .unwrap()
            .session;
        assert!(
            authority
                .activate_unlocked_folder_document(
                    metadata_open,
                    metadata_editor,
                    credential,
                    true,
                )
                .is_err()
        );
        authority
            .revoke(explorer_metadata_root, RevokeReason::UserLocked)
            .unwrap();
        assert_eq!(
            authority.observed_open_state(explorer_metadata_child),
            Ok(broker::OpenState::Revoking)
        );
        authority
            .activate_unlocked_folder_navigation(explorer_child, next_folder, credential, true)
            .unwrap();
        present(explorer_child, next_folder, nested);
        let explorer_nested = try_navigate(
            explorer_child,
            (next_folder, nested),
            following,
            deeper,
            None,
        )
        .unwrap()
        .session;
        authority
            .activate_unlocked_folder_navigation(explorer_nested, following, credential, true)
            .unwrap();
        present(explorer_nested, following, deeper);
        for session in [explorer_root, explorer_child, explorer_nested] {
            assert_eq!(
                authority.observed_open_state(session),
                Ok(broker::OpenState::Active)
            );
        }
        assert!(
            authority
                .begin_due_folder_renewal(explorer_child, next_folder, 60_000, 7_200_000)
                .unwrap()
                .is_none()
        );
        let editor = editors[0];
        let source = DocumentTarget {
            session: explorer_nested,
            vault,
            resource: deeper,
        };
        let editor_session = authority
            .begin_document_authentication_from_folder(
                u64::MAX,
                ApprovalIntent {
                    operations: vec![Operation::View, Operation::Edit],
                    ..intent(editor, deeper, u64::MAX)
                },
                Some(FolderSource {
                    target: source,
                    execution: following,
                    version: Some(version),
                }),
            )
            .unwrap()
            .session;
        let edit = DocumentTarget {
            session: editor_session,
            ..source
        };
        authority
            .activate_unlocked_folder_document(editor_session, editor, credential, true)
            .unwrap();
        authority
            .deliver_document(editor, edit, version, true, || Ok::<_, ()>(()))
            .unwrap()
            .unwrap();
        let renewal = authority
            .begin_due_folder_renewal(explorer_root, folder, 60_000, 7_200_000)
            .unwrap()
            .unwrap();
        authority
            .complete_folder_renewal(
                explorer_root,
                renewal.attempt,
                RenewalEvidence {
                    challenge: renewal.attempt.challenge,
                    credential,
                    execution: folder,
                    expires_at: renewal.intent.expires_at,
                    presence_valid_until: renewed_presence,
                },
            )
            .unwrap();
        for session in [explorer_child, explorer_nested, editor_session] {
            let (expires, presence, _) = approval_of(session);
            assert_eq!(expires, renewal.intent.expires_at);
            assert_eq!(presence, renewed_presence);
        }
        authority.authorize_edit(editor, edit).unwrap();
        authority
            .revoke(explorer_root, RevokeReason::UserLocked)
            .unwrap();
        assert!(authority.authorize_edit(editor, edit).is_err());
        for session in [explorer_child, explorer_nested, editor_session] {
            assert_eq!(
                authority.observed_open_state(session),
                Ok(broker::OpenState::Revoking)
            );
        }

        // Removing the key still ends every session of the credential.
        authority
            .revoke_for_credential(vault, credential, RevokeReason::KeyRemoved)
            .unwrap();
        for session in [grandchild, documents[0].1.session, documents[1].1.session] {
            assert_eq!(
                authority.observed_open_state(session),
                Ok(broker::OpenState::Revoking)
            );
        }
        for (editor, target) in documents {
            assert!(
                authority
                    .publish_document_edit(
                        editor,
                        target,
                        (saved, version),
                        |_| -> Result<(), sqlite::Error> {
                            panic!("a revoked editor must not publish")
                        }
                    )
                    .is_err()
            );
        }
    }

    // ADR 0766 stage 3: one renewal per folder session.
    #[test]
    fn folder_renewal_extends_the_folder_and_its_app_sessions_once() {
        let folder = ExecutionIdentity {
            principal: PrincipalId([1; 16]),
            logon: 2,
            windows_session: 3,
            process_instance: [4; 16],
            profile: ProfileId([5; 16]),
        };
        let editor = ExecutionIdentity {
            profile: ProfileId([6; 16]),
            process_instance: [7; 16],
            ..folder
        };
        let vault = VaultId([8; 16]);
        let file = ResourceId([9; 16]);
        let credential = [10; 16];
        let authority = Coordinator::new(
            [11; 8],
            32,
            vec![Grant {
                principal: folder.principal,
                vault,
                resources: vec![file],
                operations: vec![Operation::BrowseMetadata, Operation::View, Operation::Edit],
            }],
        );
        let apps = Arc::new(BTreeMap::from([(editor.profile, broker::Mode::Edit)]));
        let soon = authority.now() + 30_000;
        let intent = |execution, operations: Vec<Operation>, expires_at| ApprovalIntent {
            execution,
            vault,
            resources: vec![file],
            operations,
            credential,
            presence_profile: PresenceProfile::ConnectionMonitored,
            expires_at,
        };
        let unlock = |apps: Option<Arc<BTreeMap<ProfileId, broker::Mode>>>, expires_at| {
            let parent = authority
                .begin_folder_metadata_with_source(
                    u64::MAX,
                    intent(folder, vec![Operation::BrowseMetadata], expires_at),
                    None,
                )
                .unwrap();
            let proof = AuthenticationEvidence {
                challenge: parent.challenge,
                credential,
                execution: folder,
                presence_profile: PresenceProfile::ConnectionMonitored,
                presence_valid_until: u64::MAX - 1,
            };
            match apps {
                Some(apps) => authority
                    .activate_folder_with_apps(parent.session, proof, apps)
                    .unwrap(),
                None => authority.activate(parent.session, proof).unwrap(),
            }
            parent.session
        };
        // ADR 0776: a monitored local folder does not schedule a renewal prompt.
        let until_lock = unlock(Some(Arc::clone(&apps)), u64::MAX);
        assert!(
            authority
                .begin_due_folder_renewal(until_lock, folder, 60_000, 7_200_000)
                .unwrap()
                .is_none()
        );
        authority
            .revoke(until_lock, RevokeReason::WorkstationLocked)
            .unwrap();
        let expiry = |session| {
            let state = authority.authority().unwrap();
            state
                .sessions
                .get(&session)
                .unwrap()
                .session
                .approval()
                .unwrap()
                .expires_at
        };
        let evidence = |renewal: &FolderRenewal, challenge| RenewalEvidence {
            challenge,
            credential,
            execution: folder,
            expires_at: renewal.intent.expires_at,
            presence_valid_until: u64::MAX - 1,
        };

        // Only a folder with approved apps renews, and only inside the window.
        let metadata_only = unlock(None, soon);
        assert!(
            authority
                .begin_due_folder_renewal(metadata_only, folder, 60_000, 7_200_000)
                .unwrap()
                .is_none()
        );
        let far = unlock(Some(Arc::clone(&apps)), authority.now() + 3_600_000);
        assert!(
            authority
                .begin_due_folder_renewal(far, folder, 60_000, 7_200_000)
                .unwrap()
                .is_none()
        );

        let parent = unlock(Some(Arc::clone(&apps)), soon);
        let version = VersionId([12; 16]);
        let child = authority
            .begin_document_authentication_from_folder(
                u64::MAX,
                intent(editor, vec![Operation::View, Operation::Edit], u64::MAX),
                Some(FolderSource {
                    target: DocumentTarget {
                        session: parent,
                        vault,
                        resource: file,
                    },
                    execution: folder,
                    version: Some(version),
                }),
            )
            .unwrap()
            .session;
        authority
            .activate_unlocked_folder_document(child, editor, credential, true)
            .unwrap();
        assert_eq!(expiry(child), soon);

        // The app session never asks for a renewal of its own.
        assert!(
            authority
                .begin_due_folder_renewal(child, editor, 60_000, 7_200_000)
                .unwrap()
                .is_none()
        );
        // Only the exact execution can start the folder's renewal.
        assert!(
            authority
                .begin_due_folder_renewal(parent, editor, 60_000, 7_200_000)
                .unwrap()
                .is_none()
        );
        let renewal = authority
            .begin_due_folder_renewal(parent, folder, 60_000, 7_200_000)
            .unwrap()
            .unwrap();
        assert_eq!(renewal.apps, apps);
        assert!(
            authority
                .begin_due_folder_renewal(parent, folder, 60_000, 7_200_000)
                .unwrap()
                .is_none()
        );
        authority
            .complete_folder_renewal(
                parent,
                renewal.attempt,
                evidence(&renewal, renewal.attempt.challenge),
            )
            .unwrap();
        assert_eq!(expiry(parent), renewal.intent.expires_at);
        assert!(renewal.intent.expires_at > soon);
        assert_eq!(expiry(child), renewal.intent.expires_at);

        // A renewal that proves another challenge ends the folder.
        let wrong = unlock(Some(Arc::clone(&apps)), soon);
        let renewal = authority
            .begin_due_folder_renewal(wrong, folder, 60_000, 7_200_000)
            .unwrap()
            .unwrap();
        assert!(
            authority
                .complete_folder_renewal(wrong, renewal.attempt, evidence(&renewal, [99; 32]))
                .is_err()
        );
        assert_eq!(
            authority.observed_open_state(wrong),
            Ok(broker::OpenState::Revoking)
        );
    }

    // ADR 0766 stage 4: managed documents renew their group check silently.
    #[cfg(windows)]
    #[test]
    fn managed_document_renewal_reuses_its_hardware_approval_only_inside_the_window() {
        let execution = ExecutionIdentity {
            principal: PrincipalId([1; 16]),
            logon: 2,
            windows_session: 3,
            process_instance: [4; 16],
            profile: ProfileId([5; 16]),
        };
        let vault = VaultId([8; 16]);
        let resource = ResourceId([9; 16]);
        let credential = [10; 16];
        let grant = Grant {
            principal: execution.principal,
            vault,
            resources: vec![resource],
            operations: vec![Operation::View],
        };
        let authority = Arc::new(Coordinator::new([11; 8], 8, vec![grant.clone()]));
        let hardware_window = 7_200_000;
        let target = |session| DocumentTarget {
            session,
            vault,
            resource,
        };
        let open = || {
            let deadline = authority.now() + 60_000;
            let intent = ApprovalIntent {
                execution,
                vault,
                resources: vec![resource],
                operations: vec![Operation::View],
                credential,
                presence_profile: PresenceProfile::ConnectionMonitored,
                expires_at: deadline - 30_000,
            };
            let attempt = authority
                .schedule_managed_document_observation_for_file(
                    execution, vault, resource, deadline,
                )
                .unwrap()
                .complete(vec![grant.clone()], |observed| {
                    authority.begin_managed_document_authentication(deadline, intent, observed)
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
                        presence_valid_until: u64::MAX - 1,
                    },
                )
                .unwrap();
            attempt.session
        };
        let begin = |session, window| {
            authority
                .begin_due_document_renewal(session, execution, 60_000, 7_200_000, 120_000, window)
                .unwrap()
                .unwrap()
        };
        let evidence = |renewal: &DocumentRenewal| RenewalEvidence {
            challenge: renewal.attempt.challenge,
            credential,
            execution,
            expires_at: renewal.intent.expires_at,
            presence_valid_until: u64::MAX - 1,
        };
        let hardware_at = |session| {
            authority
                .authority()
                .unwrap()
                .sessions
                .get(&session)
                .unwrap()
                .hardware_approved_at
        };

        // Inside the window the group recheck alone renews the document.
        let session = open();
        let approved = hardware_at(session);
        assert!(approved.is_some());
        let renewal = begin(session, hardware_window);
        assert!(renewal.managed && renewal.retained_hardware);
        authority
            .complete_managed_document_renewal(
                session,
                renewal.attempt,
                evidence(&renewal),
                target(session),
                std::slice::from_ref(&grant),
                Some(hardware_window),
            )
            .unwrap();
        assert_eq!(hardware_at(session), approved);
        authority
            .authorize_view(execution, target(session))
            .unwrap();

        // A window that does not reach the new expiry is refused.
        let session = open();
        let renewal = begin(session, hardware_window);
        assert!(
            authority
                .complete_managed_document_renewal(
                    session,
                    renewal.attempt,
                    evidence(&renewal),
                    target(session),
                    std::slice::from_ref(&grant),
                    Some(1),
                )
                .is_err()
        );
        assert!(
            authority
                .authorize_view(execution, target(session))
                .is_err()
        );

        // Past the window the renewal needs a new assertion, and a new
        // assertion restarts the window.
        let session = open();
        let renewal = begin(session, 1);
        assert!(renewal.managed && !renewal.retained_hardware);
        authority
            .complete_managed_document_renewal(
                session,
                renewal.attempt,
                evidence(&renewal),
                target(session),
                std::slice::from_ref(&grant),
                None,
            )
            .unwrap();
        assert!(hardware_at(session) >= approved);
        authority
            .authorize_view(execution, target(session))
            .unwrap();

        // A document that is not domain-managed cannot skip the assertion.
        let direct = authority
            .begin_authentication(
                u64::MAX,
                ApprovalIntent {
                    execution: ExecutionIdentity {
                        process_instance: [40; 16],
                        ..execution
                    },
                    vault,
                    resources: vec![resource],
                    operations: vec![Operation::View],
                    credential,
                    presence_profile: PresenceProfile::ConnectionMonitored,
                    expires_at: authority.now() + 30_000,
                },
            )
            .unwrap();
        let direct_execution = ExecutionIdentity {
            process_instance: [40; 16],
            ..execution
        };
        authority
            .activate(
                direct.session,
                AuthenticationEvidence {
                    challenge: direct.challenge,
                    credential,
                    execution: direct_execution,
                    presence_profile: PresenceProfile::ConnectionMonitored,
                    presence_valid_until: u64::MAX - 1,
                },
            )
            .unwrap();
        let attempt = authority
            .begin_renewal(direct.session, authority.now() + 60_000)
            .unwrap();
        assert!(
            authority
                .complete_managed_document_renewal(
                    direct.session,
                    attempt,
                    RenewalEvidence {
                        challenge: attempt.challenge,
                        credential,
                        execution: direct_execution,
                        expires_at: authority.now() + 120_000,
                        presence_valid_until: u64::MAX - 1,
                    },
                    target(direct.session),
                    &[grant],
                    Some(hardware_window),
                )
                .is_err()
        );
    }

    #[cfg(windows)]
    #[test]
    fn managed_delivery_review_requires_policy_management_in_the_exact_vault() {
        let principal = PrincipalId([1; 16]);
        let vault = VaultId([2; 16]);
        let other = VaultId([3; 16]);
        let authority = Coordinator::with_management_grants(
            [4; 8],
            2,
            vec![
                Grant {
                    principal,
                    vault,
                    resources: vec![ResourceId([5; 16])],
                    operations: vec![Operation::ManagePolicy],
                },
                Grant {
                    principal,
                    vault: other,
                    resources: vec![ResourceId([6; 16])],
                    operations: vec![Operation::View],
                },
            ],
            BTreeSet::new(),
            BTreeSet::from([
                (PrincipalId([7; 16]), vault, [8; 16]),
                (principal, other, [9; 16]),
            ]),
        );
        assert!(
            authority
                .permits_managed_policy_review(principal, vault)
                .unwrap()
        );
        assert!(
            !authority
                .permits_managed_policy_review(principal, other)
                .unwrap()
        );
        assert!(
            !authority
                .permits_managed_policy_review(PrincipalId([7; 16]), vault)
                .unwrap()
        );
        let review = authority.domain_role_review(vault).unwrap();
        assert_eq!(
            review.management,
            BTreeSet::from([(principal, ResourceId([5; 16]))])
        );
        assert_eq!(
            review.recovery,
            BTreeSet::from([(PrincipalId([7; 16]), [8; 16])])
        );
        assert_eq!(
            authority.domain_role_assignments(vault).unwrap(),
            BTreeMap::from([
                (
                    principal,
                    vault_protocol::broker::domain_review::MANAGE_POLICY
                ),
                (
                    PrincipalId([7; 16]),
                    vault_protocol::broker::domain_review::RECOVER
                ),
            ])
        );
    }

    #[test]
    fn lifecycle_audit_records_activation_and_observed_removal_once() {
        let caller = ExecutionIdentity {
            principal: PrincipalId([1; 16]),
            logon: 2,
            windows_session: 3,
            process_instance: [4; 16],
            profile: ProfileId([5; 16]),
        };
        let vault = VaultId([6; 16]);
        let resource = ResourceId([7; 16]);
        let credential = [8; 16];
        let authority = Coordinator::new(
            [9; 8],
            2,
            vec![Grant {
                principal: caller.principal,
                vault,
                resources: vec![resource],
                operations: vec![Operation::View],
            }],
        );
        let (sink, events, _) = Sink::channel();
        authority.set_lifecycle_audit(Some(sink)).unwrap();
        let intent = ApprovalIntent {
            execution: caller,
            vault,
            resources: vec![resource],
            operations: vec![Operation::View],
            credential,
            presence_profile: PresenceProfile::ConnectionMonitored,
            expires_at: u64::MAX,
        };
        let started = authority
            .begin_authentication(u64::MAX, intent.clone())
            .unwrap();
        let waiting = authority.begin_authentication(u64::MAX, intent).unwrap();
        assert!(events.try_recv().is_err());
        authority
            .activate(
                started.session,
                AuthenticationEvidence {
                    challenge: started.challenge,
                    credential,
                    execution: caller,
                    presence_profile: PresenceProfile::ConnectionMonitored,
                    presence_valid_until: u64::MAX,
                },
            )
            .unwrap();

        for _ in 0..2 {
            authority
                .revoke_for_credential(vault, credential, RevokeReason::KeyRemoved)
                .unwrap();
        }
        for expected in [Kind::SessionStarted, Kind::KeyRemoved] {
            let event = events.try_recv().unwrap();
            assert_eq!(
                (event.vault, event.principal, event.session),
                (vault, caller.principal, started.session)
            );
            assert_eq!(event.kind, expected);
        }
        assert!(events.try_recv().is_err());
        assert_eq!(
            authority.observed_open_state(waiting.session),
            Ok(broker::OpenState::Revoking)
        );
        for attempt in [waiting, started] {
            authority.finish_cleanup(attempt.session).unwrap();
            assert_eq!(
                authority.observed_open_state(attempt.session),
                Ok(broker::OpenState::KeyRemoved)
            );
        }
    }

    #[test]
    fn restore_review_and_key_release_require_the_exact_pending_scope() {
        let execution = ExecutionIdentity {
            principal: PrincipalId([1; 16]),
            logon: 2,
            windows_session: 3,
            process_instance: [4; 16],
            profile: ProfileId([5; 16]),
        };
        let scope = RestoreScope {
            vault: VaultId([6; 16]),
            resource: ResourceId([7; 16]),
            retained: VersionId([8; 16]),
            current: VersionId([9; 16]),
        };
        let intent = ApprovalIntent {
            execution,
            vault: scope.vault,
            resources: vec![scope.resource],
            operations: vec![Operation::Restore],
            credential: [10; 16],
            presence_profile: PresenceProfile::ConnectionMonitored,
            expires_at: u64::MAX,
        };
        let authority = Coordinator::new(
            [11; 8],
            1,
            vec![Grant {
                principal: execution.principal,
                vault: scope.vault,
                resources: vec![scope.resource],
                operations: vec![Operation::Restore],
            }],
        );
        let attempt = authority
            .begin_restore_authentication(u64::MAX, intent.clone(), scope)
            .unwrap();
        assert_eq!(
            authority.pending_restore_review(attempt, u64::MAX, &intent),
            Ok(scope)
        );
        assert!(
            authority
                .pending_restore_review(attempt, u64::MAX - 1, &intent)
                .is_err()
        );
        assert!(
            authority
                .pending_restore_review(
                    AuthenticationAttempt {
                        challenge: [12; 32],
                        ..attempt
                    },
                    u64::MAX,
                    &intent
                )
                .is_err()
        );
        let target = DocumentTarget {
            session: attempt.session,
            vault: scope.vault,
            resource: scope.resource,
        };
        let evidence = AuthenticationEvidence {
            challenge: attempt.challenge,
            credential: intent.credential,
            execution,
            presence_profile: intent.presence_profile,
            presence_valid_until: u64::MAX,
        };
        assert!(
            authority
                .validate_document_approval(target, &evidence)
                .is_err()
        );
        for changed in [
            RestoreScope {
                retained: VersionId([13; 16]),
                ..scope
            },
            RestoreScope {
                current: VersionId([14; 16]),
                ..scope
            },
        ] {
            assert!(
                authority
                    .validate_restore_approval(target, &evidence, changed)
                    .is_err()
            );
        }
        assert_eq!(
            authority.validate_restore_approval(target, &evidence, scope),
            Ok(())
        );
        let canceled = authority
            .watch_document_change_cancel(attempt, execution)
            .unwrap();
        authority.activate(attempt.session, evidence).unwrap();
        assert!(!canceled.load(Ordering::Acquire));
        authority
            .revoke(attempt.session, RevokeReason::KeyRemoved)
            .unwrap();
        assert!(canceled.load(Ordering::Acquire));
        assert!(
            authority
                .pending_restore_review(attempt, u64::MAX, &intent)
                .is_err()
        );
        assert!(
            authority
                .authorize_restore(execution, attempt.session, scope)
                .is_err()
        );
    }

    #[test]
    fn history_preview_is_read_only_and_bound_to_its_version_and_metadata_session() {
        for selected in [VersionId([14; 16]), VersionId([15; 16])] {
            check_history_preview(selected);
        }
    }

    fn check_history_preview(selected: VersionId) {
        let owner = ExecutionIdentity {
            principal: PrincipalId([1; 16]),
            logon: 2,
            windows_session: 3,
            process_instance: [4; 16],
            profile: ProfileId([5; 16]),
        };
        let app = ExecutionIdentity {
            process_instance: [6; 16],
            profile: ProfileId([7; 16]),
            ..owner
        };
        let vault = VaultId([8; 16]);
        let resource = ResourceId([9; 16]);
        let authority = Coordinator::new(
            [10; 8],
            2,
            vec![Grant {
                principal: owner.principal,
                vault,
                resources: vec![resource],
                operations: vec![Operation::BrowseMetadata, Operation::View, Operation::Edit],
            }],
        );
        let intent = ApprovalIntent {
            execution: owner,
            vault,
            resources: vec![resource],
            operations: vec![Operation::BrowseMetadata],
            credential: [11; 16],
            presence_profile: PresenceProfile::ConnectionMonitored,
            expires_at: u64::MAX,
        };
        let evidence = |attempt: AuthenticationAttempt, execution| AuthenticationEvidence {
            challenge: attempt.challenge,
            credential: [11; 16],
            execution,
            presence_profile: PresenceProfile::ConnectionMonitored,
            presence_valid_until: u64::MAX,
        };
        let metadata = authority
            .begin_metadata_authentication(u64::MAX, intent.clone())
            .unwrap();
        authority
            .activate(metadata.session, evidence(metadata, owner))
            .unwrap();
        let target = DocumentTarget {
            session: metadata.session,
            vault,
            resource,
        };
        let scope = HistoryPreviewScope {
            collection: CollectionIdentity {
                vault,
                collection: [16; 16],
                key_id: [17; 16],
            },
            checkpoint: sqlite::Head {
                sequence: 1,
                root: vault_core::storage::manifest::ManifestId {
                    directory: [12; 16],
                    revision: [13; 16],
                },
            },
            current: VersionId([14; 16]),
            retained: selected,
            length: 17,
        };
        let preview = authority
            .begin_history_preview_authentication(
                u64::MAX,
                ApprovalIntent {
                    execution: app,
                    operations: vec![Operation::View],
                    ..intent
                },
                HistoryPreviewSource {
                    target,
                    execution: owner,
                },
                scope,
            )
            .unwrap();
        let target = DocumentTarget {
            session: preview.session,
            ..target
        };
        let verified = evidence(preview, app);
        assert!(
            authority
                .validate_document_approval(target, &verified)
                .is_err()
        );
        assert!(
            authority
                .validate_history_preview_approval(
                    target,
                    &verified,
                    HistoryPreviewScope {
                        length: 18,
                        ..scope
                    },
                )
                .is_err()
        );
        assert!(
            authority
                .validate_history_preview_approval(
                    target,
                    &verified,
                    HistoryPreviewScope {
                        collection: CollectionIdentity {
                            collection: [18; 16],
                            ..scope.collection
                        },
                        ..scope
                    },
                )
                .is_err()
        );
        authority
            .validate_history_preview_approval(target, &verified, scope)
            .unwrap();
        authority.activate(preview.session, verified).unwrap();
        assert_eq!(
            authority.observed_open_state(preview.session),
            Ok(broker::OpenState::ConnectingApplication)
        );
        assert_eq!(
            authority.document_version(app, target),
            Ok(Some(scope.retained))
        );
        assert!(authority.authorize_edit(app, target).is_err());
        assert!(
            authority
                .deliver_document(app, target, VersionId([99; 16]), true, || Ok::<_, ()>(()))
                .is_err()
        );
        assert_eq!(
            authority.deliver_document(app, target, scope.retained, true, || Ok::<_, ()>(())),
            Ok(Ok(()))
        );
        assert_eq!(
            authority.observed_open_state(preview.session),
            Ok(broker::OpenState::Active)
        );
        authority
            .revoke(metadata.session, RevokeReason::KeyRemoved)
            .unwrap();
        assert!(authority.authorize_view(app, target).is_err());
    }

    #[cfg(windows)]
    #[test]
    fn copied_files_inherit_restore_only_from_a_restore_grant_on_the_anchor() {
        let principal = PrincipalId([1; 16]);
        let vault = VaultId([2; 16]);
        let anchor = ResourceId([3; 16]);
        let collection = CollectionIdentity {
            vault,
            collection: [5; 16],
            key_id: [6; 16],
        };
        let copy = |resource| FileImportScope {
            collection,
            anchor,
            resource,
            inventory: [8; 32],
        };
        let restores = |operations: Vec<Operation>, file: ResourceId| {
            let authority = Coordinator::new(
                [7; 8],
                2,
                vec![Grant {
                    principal,
                    vault,
                    resources: vec![anchor],
                    operations,
                }],
            )
            .with_file_copy_access(BTreeMap::from([(
                (principal, vault, anchor),
                broker::Mode::Edit,
            )]));
            authority
                .grant_committed_file_copy(principal, copy(file))
                .unwrap();
            let state = authority.authority().unwrap();
            let access = |operation| {
                policy::allows(
                    &state.grants,
                    Access {
                        principal,
                        vault,
                        resource: file,
                        operation,
                    },
                )
            };
            assert!(access(Operation::Edit));
            assert!(!access(Operation::Delete) && !access(Operation::Export));
            access(Operation::Restore)
        };
        assert!(!restores(vec![Operation::Create], ResourceId([4; 16])));
        assert!(restores(
            vec![Operation::Create, Operation::Restore],
            ResourceId([4; 16])
        ));
    }

    #[cfg(windows)]
    #[test]
    fn migrated_folder_batch_admits_only_mapped_files_and_eligible_owner_copies() {
        let principal = PrincipalId([1; 16]);
        let vault = VaultId([2; 16]);
        let anchor = ResourceId([3; 16]);
        let resource = ResourceId([4; 16]);
        let collection = CollectionIdentity {
            vault,
            collection: [5; 16],
            key_id: [6; 16],
        };
        let authority = Coordinator::new(
            [7; 8],
            2,
            vec![Grant {
                principal,
                vault,
                resources: vec![anchor],
                operations: vec![Operation::Create],
            }],
        )
        .with_file_copy_access(BTreeMap::from([(
            (principal, vault, anchor),
            broker::Mode::View,
        )]));
        let copy = FileImportScope {
            collection,
            anchor,
            resource,
            inventory: [8; 32],
        };
        let mapped = [anchor.0];
        authority
            .grant_committed_file_copy(principal, copy)
            .unwrap();
        assert_eq!(
            authority
                .migrated_folder_copy_batch(principal, collection, &mapped)
                .unwrap(),
            vec![anchor.0, resource.0],
        );
        authority
            .grant_committed_file_copy(
                principal,
                FileImportScope {
                    resource: ResourceId([1; 16]),
                    ..copy
                },
            )
            .unwrap();
        // A newer copy arriving while approval is pending cannot expand the batch under review.
        assert!(
            authority
                .matches_migrated_folder_batch(principal, collection, &mapped, &[anchor, resource])
                .unwrap()
        );
        assert!(
            !authority
                .matches_migrated_folder_batch(
                    PrincipalId([9; 16]),
                    collection,
                    &mapped,
                    &[anchor, resource],
                )
                .unwrap()
        );
        assert!(
            !authority
                .matches_migrated_folder_batch(
                    principal,
                    CollectionIdentity {
                        key_id: [9; 16],
                        ..collection
                    },
                    &mapped,
                    &[anchor, resource],
                )
                .unwrap()
        );
        assert!(
            !authority
                .matches_migrated_folder_batch(principal, collection, &mapped, &[resource])
                .unwrap()
        );
    }

    #[cfg(windows)]
    #[test]
    fn explorer_refresh_admits_only_live_copies_for_the_approved_sign_in_and_collection() {
        let caller = ExecutionIdentity {
            principal: PrincipalId([1; 16]),
            logon: 2,
            windows_session: 3,
            process_instance: [4; 16],
            profile: ProfileId([5; 16]),
        };
        let vault = VaultId([6; 16]);
        let anchor = ResourceId([7; 16]);
        let resource = ResourceId([8; 16]);
        let credential = [9; 16];
        let collection = CollectionIdentity {
            vault,
            collection: [10; 16],
            key_id: [11; 16],
        };
        let authority = Coordinator::new(
            [12; 8],
            8,
            vec![Grant {
                principal: caller.principal,
                vault,
                resources: vec![anchor],
                operations: vec![Operation::BrowseMetadata, Operation::Create],
            }],
        )
        .with_file_copy_access(BTreeMap::from([(
            (caller.principal, vault, anchor),
            broker::Mode::View,
        )]));
        let attempt = authority
            .begin_folder_metadata_with_source(
                u64::MAX,
                ApprovalIntent {
                    execution: caller,
                    vault,
                    resources: vec![anchor],
                    operations: vec![Operation::BrowseMetadata],
                    credential,
                    presence_profile: PresenceProfile::ConnectionMonitored,
                    expires_at: u64::MAX,
                },
                None,
            )
            .unwrap();
        authority
            .activate_folder_with_apps(
                attempt.session,
                AuthenticationEvidence {
                    challenge: attempt.challenge,
                    execution: caller,
                    credential,
                    presence_profile: PresenceProfile::ConnectionMonitored,
                    presence_valid_until: u64::MAX,
                },
                Arc::new(BTreeMap::new()),
            )
            .unwrap();
        let target = FolderMetadataTarget {
            session: attempt.session,
            vault,
            resources: &[anchor],
        };
        authority
            .confirm_folder_presented(caller, target, || Ok::<_, ()>(()))
            .unwrap()
            .unwrap();
        let copy = FileImportScope {
            collection,
            anchor,
            resource,
            inventory: [13; 32],
        };
        authority
            .grant_committed_file_copy(caller.principal, copy)
            .unwrap();
        assert_eq!(
            authority.refresh_explorer_copy_batch(caller, target, collection, Some(&[])),
            Ok(None)
        );

        let different_sign_in = ExecutionIdentity {
            logon: 14,
            ..caller
        };
        authority.record_live_file_copy(different_sign_in, credential, copy);
        assert_eq!(
            authority.refresh_explorer_copy_batch(caller, target, collection, Some(&[])),
            Ok(None)
        );
        authority.record_live_file_copy(caller, [15; 16], copy);
        assert_eq!(
            authority.refresh_explorer_copy_batch(caller, target, collection, Some(&[])),
            Ok(None)
        );
        let nested = FileImportScope {
            resource: ResourceId([17; 16]),
            ..copy
        };
        let route = [[18; 16]];
        authority
            .grant_committed_folder_file(caller.principal, nested, route.to_vec())
            .unwrap();
        authority.record_live_file_copy(caller, credential, nested);
        assert_eq!(
            authority.refresh_explorer_copy_batch(caller, target, collection, Some(&[])),
            Ok(None)
        );
        assert_eq!(
            authority
                .dedicated_copy_batch(caller.principal, collection, anchor, &[])
                .unwrap(),
            vec![anchor, resource]
        );
        assert_eq!(
            authority
                .dedicated_copy_batch(caller.principal, collection, anchor, &route)
                .unwrap(),
            vec![anchor, nested.resource]
        );
        authority.record_live_file_copy(caller, credential, copy);
        assert_eq!(
            authority.refresh_explorer_copy_batch(
                caller,
                target,
                CollectionIdentity {
                    key_id: [16; 16],
                    ..collection
                },
                Some(&[]),
            ),
            Ok(None)
        );
        assert_eq!(
            authority.refresh_explorer_copy_batch(caller, target, collection, Some(&[])),
            Ok(Some(vec![anchor, resource]))
        );
        let expanded = FolderMetadataTarget {
            resources: &[anchor, resource],
            ..target
        };
        authority
            .deliver_folder_metadata(caller, expanded, || ())
            .unwrap();
        let new_file = DocumentTarget {
            session: target.session,
            vault,
            resource,
        };
        authority
            .authorize_folder_selection(caller, new_file)
            .unwrap();
        assert!(authority.authorize_view(caller, new_file).is_err());
        authority
            .revoke(target.session, RevokeReason::KeyRemoved)
            .unwrap();
        assert!(
            authority
                .authorize_folder_selection(caller, new_file)
                .is_err()
        );
    }

    #[test]
    fn launcher_receipt_follows_the_presented_folder_and_retains_its_handoff_resource() {
        use vault_protocol::folder::selection::Handoff;
        check_nested_folder_handoff(Handoff::Import, broker::OpenState::FolderImportRequested);
        check_nested_folder_handoff(
            Handoff::AppReview,
            broker::OpenState::FolderAppReviewRequested,
        );
        check_nested_folder_handoff(
            Handoff::ManageVault,
            broker::OpenState::FolderManagementRequested,
        );
    }

    fn check_nested_folder_handoff(
        kind: vault_protocol::folder::selection::Handoff,
        terminal: broker::OpenState,
    ) {
        let execution = ExecutionIdentity {
            principal: PrincipalId([1; 16]),
            logon: 2,
            windows_session: 3,
            process_instance: [4; 16],
            profile: ProfileId([5; 16]),
        };
        let vault = VaultId([6; 16]);
        let root_resource = ResourceId([7; 16]);
        let child_resource = ResourceId([8; 16]);
        let nested_resource = ResourceId([12; 16]);
        let authority = Coordinator::new(
            [9; 8],
            4,
            vec![Grant {
                principal: execution.principal,
                vault,
                resources: vec![root_resource, child_resource, nested_resource],
                operations: vec![Operation::BrowseMetadata],
            }],
        );
        let start = |execution, resource, source| {
            let attempt = authority
                .begin_folder_metadata_with_source(
                    u64::MAX,
                    ApprovalIntent {
                        execution,
                        vault,
                        resources: vec![resource],
                        operations: vec![Operation::BrowseMetadata],
                        credential: [10; 16],
                        presence_profile: PresenceProfile::ConnectionMonitored,
                        expires_at: u64::MAX,
                    },
                    source,
                )
                .unwrap();
            authority
                .activate(
                    attempt.session,
                    AuthenticationEvidence {
                        execution,
                        credential: [10; 16],
                        challenge: attempt.challenge,
                        presence_profile: PresenceProfile::ConnectionMonitored,
                        presence_valid_until: u64::MAX,
                    },
                )
                .unwrap();
            attempt.session
        };
        let root = start(execution, root_resource, None);
        let child_execution = ExecutionIdentity {
            process_instance: [11; 16],
            ..execution
        };
        let child = start(
            child_execution,
            child_resource,
            Some(FolderSource {
                target: DocumentTarget {
                    session: root,
                    vault,
                    resource: root_resource,
                },
                execution,
                version: None,
            }),
        );
        let target = FolderMetadataTarget {
            session: child,
            vault,
            resources: &[child_resource],
        };
        assert!(
            authority
                .confirm_folder_presented(execution, target, || Ok::<_, ()>(()))
                .is_err()
        );
        assert_eq!(
            authority
                .confirm_folder_presented(child_execution, target, || Err::<(), _>("failed send"))
                .unwrap(),
            Err("failed send")
        );
        assert_eq!(
            authority.observed_open_state(root),
            Ok(broker::OpenState::Active)
        );
        authority
            .confirm_folder_presented(child_execution, target, || Ok::<_, ()>(()))
            .unwrap()
            .unwrap();
        authority.finish_cleanup(root).unwrap();
        assert_eq!(
            authority.observed_open_state(root),
            Ok(broker::OpenState::Ended)
        );
        assert_eq!(
            authority.observed_launcher_open(root).unwrap().state,
            broker::OpenState::Active
        );

        let nested_execution = ExecutionIdentity {
            process_instance: [13; 16],
            ..execution
        };
        let nested = start(
            nested_execution,
            nested_resource,
            Some(FolderSource {
                target: DocumentTarget {
                    session: child,
                    vault,
                    resource: child_resource,
                },
                execution: child_execution,
                version: None,
            }),
        );
        let nested_target = FolderMetadataTarget {
            session: nested,
            vault,
            resources: &[nested_resource],
        };
        authority
            .confirm_folder_presented(nested_execution, nested_target, || Ok::<_, ()>(()))
            .unwrap()
            .unwrap();
        authority.finish_cleanup(child).unwrap();
        assert_eq!(
            authority.observed_launcher_open(root).unwrap().state,
            broker::OpenState::Active
        );

        authority
            .request_folder_handoff(
                nested_execution,
                DocumentTarget {
                    session: nested,
                    vault,
                    resource: nested_resource,
                },
                kind,
            )
            .unwrap();
        let handoff = broker::OpenObservation {
            state: terminal,
            last_save: None,
            handoff_resource: Some(nested_resource),
            reduced_desktop_protection: false,
            unencrypted_companion_profile: false,
        };
        let before_cleanup = authority.observed_launcher_open(root).unwrap();
        if kind != vault_protocol::folder::selection::Handoff::Import {
            assert_eq!(before_cleanup.state, broker::OpenState::Revoking);
            assert_eq!(before_cleanup.handoff_resource, None);
        } else {
            assert_eq!(before_cleanup, handoff);
        }
        authority.finish_cleanup(nested).unwrap();
        assert_eq!(authority.observed_launcher_open(root), Ok(handoff));
    }

    #[test]
    fn folder_metadata_requires_an_exact_granted_batch_and_live_worker() {
        let execution = ExecutionIdentity {
            principal: PrincipalId([1; 16]),
            logon: 2,
            windows_session: 3,
            process_instance: [4; 16],
            profile: ProfileId([5; 16]),
        };
        let vault = VaultId([6; 16]);
        let resources = [ResourceId([7; 16]), ResourceId([8; 16])];
        let sibling = ResourceId([9; 16]);
        let unrelated = ResourceId([10; 16]);
        let authority = Coordinator::new(
            [11; 8],
            3,
            vec![
                Grant {
                    principal: execution.principal,
                    vault,
                    resources: [resources.as_slice(), &[sibling]].concat(),
                    operations: vec![Operation::BrowseMetadata],
                },
                Grant {
                    principal: execution.principal,
                    vault,
                    resources: resources.to_vec(),
                    operations: vec![Operation::View, Operation::Edit],
                },
            ],
        );
        let deadline = authority.now() + 60_000;
        assert!(
            authority
                .folder_directory_requirements(execution.principal, vault, &resources)
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            authority
                .folder_directory_requirements(
                    execution.principal,
                    vault,
                    &[resources[0], unrelated]
                )
                .unwrap(),
            [unrelated]
        );
        assert!(
            authority
                .folder_directory_requirements(execution.principal, vault, &[])
                .is_err()
        );
        let intent = ApprovalIntent {
            execution,
            vault,
            resources: resources.to_vec(),
            operations: vec![Operation::BrowseMetadata],
            credential: [12; 16],
            presence_profile: PresenceProfile::ConnectionMonitored,
            expires_at: deadline,
        };
        assert!(
            authority
                .begin_metadata_authentication(deadline, intent.clone())
                .is_err()
        );
        for invalid in [
            vec![],
            vec![resources[0]; 2],
            vec![resources[1], resources[0]],
        ] {
            assert!(matches!(
                authority.begin_folder_metadata_authentication(
                    deadline,
                    ApprovalIntent {
                        resources: invalid,
                        ..intent.clone()
                    }
                ),
                Err(Error::Denied(Denied::InvalidApproval))
            ));
        }
        assert!(matches!(
            authority.begin_folder_metadata_authentication(
                deadline,
                ApprovalIntent {
                    resources: vec![resources[0], unrelated],
                    ..intent.clone()
                }
            ),
            Err(Error::Denied(Denied::PolicyDenied))
        ));

        let single = ApprovalIntent {
            resources: vec![resources[0]],
            ..intent.clone()
        };
        for folder in [false, true] {
            let attempt = if folder {
                authority.begin_folder_metadata_authentication(deadline, single.clone())
            } else {
                authority.begin_metadata_authentication(deadline, single.clone())
            }
            .unwrap();
            let evidence = AuthenticationEvidence {
                execution,
                credential: intent.credential,
                challenge: attempt.challenge,
                presence_profile: intent.presence_profile,
                presence_valid_until: deadline,
            };
            let target = DocumentTarget {
                session: attempt.session,
                vault,
                resource: resources[0],
            };
            let folder_target = FolderMetadataTarget {
                session: attempt.session,
                vault,
                resources: &single.resources,
            };
            assert_eq!(
                authority
                    .validate_metadata_approval(target, &evidence)
                    .is_ok(),
                !folder,
            );
            assert_eq!(
                authority
                    .validate_folder_metadata_approval(
                        attempt.session,
                        vault,
                        &single.resources,
                        &evidence,
                    )
                    .is_ok(),
                folder,
            );
            authority.activate(attempt.session, evidence).unwrap();
            assert!(authority.authorize_view(execution, target).is_err());
            assert_eq!(
                authority
                    .deliver_folder_metadata(execution, folder_target, || ())
                    .is_ok(),
                folder,
            );
        }

        let attempt = authority
            .begin_folder_metadata_authentication(deadline, intent.clone())
            .unwrap();
        let evidence = AuthenticationEvidence {
            execution,
            credential: intent.credential,
            challenge: attempt.challenge,
            presence_profile: intent.presence_profile,
            presence_valid_until: deadline,
        };
        let target = |resource| DocumentTarget {
            session: attempt.session,
            vault,
            resource,
        };
        assert!(
            authority
                .validate_metadata_approval(target(resources[0]), &evidence)
                .is_err()
        );
        assert!(
            authority
                .validate_folder_metadata_approval(
                    attempt.session,
                    vault,
                    &[resources[0], sibling],
                    &evidence
                )
                .is_err()
        );
        assert!(
            authority
                .validate_folder_metadata_approval(attempt.session, vault, &resources, &evidence)
                .is_ok()
        );
        authority.activate(attempt.session, evidence).unwrap();

        for resource in resources {
            assert!(
                authority
                    .location_version(execution, target(resource))
                    .is_ok()
            );
            assert!(
                authority
                    .authorize_view(execution, target(resource))
                    .is_err()
            );
        }
        assert!(
            authority
                .location_version(execution, target(sibling))
                .is_err()
        );
        let other = ExecutionIdentity {
            process_instance: [13; 16],
            ..execution
        };
        assert!(
            authority
                .location_version(other, target(resources[0]))
                .is_err()
        );
        authority.replace_policy(Vec::new()).unwrap();
        assert!(
            authority
                .location_version(execution, target(resources[0]))
                .is_err()
        );
    }

    #[test]
    fn handoff_requires_the_configured_pair_and_fresh_live_scoped_authority() {
        let source = ExecutionIdentity {
            principal: PrincipalId([1; 16]),
            logon: 2,
            windows_session: 3,
            process_instance: [4; 16],
            profile: ProfileId([5; 16]),
        };
        let recipient = ExecutionIdentity {
            process_instance: [6; 16],
            profile: ProfileId([7; 16]),
            ..source
        };
        let edit_profile = ProfileId([15; 16]);
        let route = HandoffRoute {
            vault: VaultId([8; 16]),
            resource: ResourceId([9; 16]),
            source_profile: source.profile,
            recipient_profile: recipient.profile,
        };
        let another_resource = ResourceId([10; 16]);
        let service = Coordinator::new(
            [11; 8],
            8,
            vec![Grant {
                principal: source.principal,
                vault: route.vault,
                resources: vec![route.resource, another_resource],
                operations: vec![Operation::View, Operation::Edit],
            }],
        )
        .with_handoff_routes(BTreeMap::from([
            (route, broker::Mode::View),
            (
                HandoffRoute {
                    recipient_profile: edit_profile,
                    ..route
                },
                broker::Mode::Edit,
            ),
            (
                HandoffRoute {
                    source_profile: edit_profile,
                    ..route
                },
                broker::Mode::View,
            ),
        ]));
        let source_intent = ApprovalIntent {
            execution: source,
            vault: route.vault,
            resources: vec![route.resource],
            operations: vec![Operation::View],
            credential: [12; 16],
            presence_profile: PresenceProfile::ConnectionMonitored,
            expires_at: u64::MAX,
        };
        let recipient_intent = ApprovalIntent {
            execution: recipient,
            credential: [13; 16],
            ..source_intent.clone()
        };
        let evidence =
            |attempt: AuthenticationAttempt, intent: &ApprovalIntent| AuthenticationEvidence {
                challenge: attempt.challenge,
                credential: intent.credential,
                execution: intent.execution,
                presence_profile: intent.presence_profile,
                presence_valid_until: u64::MAX,
            };
        let origin = service
            .begin_authentication(u64::MAX, source_intent.clone())
            .unwrap();
        service
            .activate(origin.session, evidence(origin, &source_intent))
            .unwrap();
        let target = |attempt: AuthenticationAttempt| DocumentTarget {
            session: attempt.session,
            vault: route.vault,
            resource: route.resource,
        };
        let version = VersionId([16; 16]);
        let begin = |intent| {
            service.begin_handoff_authentication(u64::MAX, intent, origin.session, source, version)
        };
        assert!(begin(recipient_intent.clone()).is_err());
        service
            .deliver_document(source, target(origin), version, false, || Ok::<_, ()>(()))
            .unwrap()
            .unwrap();
        assert!(begin(recipient_intent.clone()).is_err());
        assert_eq!(
            service.deliver_document(source, target(origin), version, true, || Err::<(), _>(())),
            Ok(Err(())),
        );
        assert!(begin(recipient_intent.clone()).is_err());
        service
            .deliver_document(source, target(origin), version, true, || Ok::<_, ()>(()))
            .unwrap()
            .unwrap();
        assert!(
            service
                .begin_handoff_authentication(
                    u64::MAX,
                    recipient_intent.clone(),
                    origin.session,
                    source,
                    VersionId([17; 16])
                )
                .is_err()
        );
        for invalid in [
            ApprovalIntent {
                execution: ExecutionIdentity {
                    profile: ProfileId([14; 16]),
                    ..recipient
                },
                ..recipient_intent.clone()
            },
            ApprovalIntent {
                execution: ExecutionIdentity {
                    process_instance: source.process_instance,
                    ..recipient
                },
                ..recipient_intent.clone()
            },
            ApprovalIntent {
                execution: ExecutionIdentity {
                    logon: source.logon + 1,
                    ..recipient
                },
                ..recipient_intent.clone()
            },
            ApprovalIntent {
                resources: vec![another_resource],
                ..recipient_intent.clone()
            },
            ApprovalIntent {
                operations: vec![Operation::View, Operation::Edit],
                ..recipient_intent.clone()
            },
        ] {
            assert_eq!(begin(invalid), Err(Error::Denied(Denied::OutOfScope)));
        }
        assert_eq!(
            begin(ApprovalIntent {
                execution: ExecutionIdentity {
                    profile: edit_profile,
                    ..recipient
                },
                operations: vec![Operation::View, Operation::Edit],
                ..recipient_intent.clone()
            }),
            Err(Error::Denied(Denied::OutOfScope)),
        );

        let replay = begin(recipient_intent.clone()).unwrap();
        assert_eq!(
            service.activate(replay.session, evidence(origin, &recipient_intent)),
            Err(Error::Denied(Denied::InvalidApproval)),
        );
        let accepted = begin(recipient_intent.clone()).unwrap();
        assert_eq!(
            service.pending_handoff_review(accepted, u64::MAX, &recipient_intent),
            Ok(Some((source.profile, version)))
        );
        assert_eq!(
            service.pending_handoff_review(accepted, u64::MAX, &source_intent),
            Err(Error::Denied(Denied::WrongCaller))
        );
        assert_eq!(
            service.pending_handoff_review(
                AuthenticationAttempt {
                    challenge: origin.challenge,
                    ..accepted
                },
                u64::MAX,
                &recipient_intent,
            ),
            Err(Error::Denied(Denied::InvalidApproval))
        );
        let wider = ApprovalIntent {
            operations: vec![Operation::View, Operation::Edit],
            ..recipient_intent.clone()
        };
        assert_eq!(
            service.pending_handoff_review(accepted, u64::MAX, &wider),
            Err(Error::Denied(Denied::InvalidApproval))
        );
        assert_eq!(
            service.validate_document_approval(
                target(accepted),
                &evidence(accepted, &recipient_intent)
            ),
            Ok(Some(version)),
        );
        service
            .activate(accepted.session, evidence(accepted, &recipient_intent))
            .unwrap();
        assert!(service.authorize_view(recipient, target(accepted)).is_ok());
        assert!(service.authorize_edit(recipient, target(accepted)).is_err());
        assert!(service.authorize_view(source, target(accepted)).is_err());
        assert_eq!(
            service.document_version(recipient, target(accepted)),
            Ok(Some(version))
        );
        assert!(
            service
                .deliver_document(
                    recipient,
                    target(accepted),
                    VersionId([17; 16]),
                    true,
                    || -> Result<(), ()> { panic!("unexpected version") }
                )
                .is_err()
        );

        let interrupted = begin(recipient_intent.clone()).unwrap();
        assert_eq!(begin(recipient_intent.clone()), Err(Error::Capacity));
        assert_eq!(
            service.authorize_handoff_request(
                source,
                target(origin),
                Handoff {
                    version,
                    recipient: recipient.profile,
                    mode: broker::Mode::View,
                }
            ),
            Err(Error::Capacity)
        );
        let watch = service.watch_approval(interrupted, recipient).unwrap();
        service
            .revoke(origin.session, RevokeReason::UserLocked)
            .unwrap();
        assert!(service.authorize_view(recipient, target(accepted)).is_err());
        assert_eq!(
            service.observed_open_state(accepted.session),
            Ok(broker::OpenState::Revoking)
        );
        assert!(
            service
                .pending_cleanup()
                .unwrap()
                .contains(&(accepted.session, RevokeReason::HandoffSourceUnavailable))
        );
        assert!(
            service
                .activate(
                    interrupted.session,
                    evidence(interrupted, &recipient_intent)
                )
                .is_err()
        );
        assert!(
            service
                .validate_worker_attachment(interrupted.session, recipient)
                .is_err()
        );
        assert_eq!(
            watch.wait_timeout(Duration::ZERO),
            Ok(RevokeReason::HandoffSourceUnavailable),
        );
        assert_eq!(
            service.observed_open_state(interrupted.session),
            Ok(broker::OpenState::Revoking)
        );
        service.finish_cleanup(accepted.session).unwrap();
        assert_eq!(
            service.observed_open_state(accepted.session),
            Ok(broker::OpenState::HandoffSourceUnavailable)
        );
        assert!(
            service
                .authorize_view(recipient, target(interrupted))
                .is_err()
        );
        assert!(begin(recipient_intent).is_err());

        let source_edit = ApprovalIntent {
            operations: vec![Operation::View, Operation::Edit],
            ..source_intent
        };
        let editable_origin = service
            .begin_authentication(u64::MAX, source_edit.clone())
            .unwrap();
        service
            .activate(
                editable_origin.session,
                evidence(editable_origin, &source_edit),
            )
            .unwrap();
        service
            .deliver_document(source, target(editable_origin), version, true, || {
                Ok::<_, ()>(())
            })
            .unwrap()
            .unwrap();
        let recipient_edit = ApprovalIntent {
            execution: ExecutionIdentity {
                profile: edit_profile,
                ..recipient
            },
            ..source_edit
        };
        let edit = service
            .begin_handoff_authentication(
                u64::MAX,
                recipient_edit.clone(),
                editable_origin.session,
                source,
                version,
            )
            .unwrap();
        service
            .activate(edit.session, evidence(edit, &recipient_edit))
            .unwrap();
        let editor = recipient_edit.execution;
        let new_version = VersionId([18; 16]);
        let edit_target = target(edit);
        assert!(
            service
                .publish_edit(editor, edit_target, |_| -> Result<(), ()> {
                    panic!("unversioned publication bypassed handoff")
                })
                .is_err()
        );
        assert!(matches!(
            service.publish_document_edit(editor, edit_target, (version, new_version), |_| Err::<
                (),
                _,
            >(
                sqlite::Error::Conflict
            )),
            Err(PublishError::Storage(sqlite::Error::Conflict)),
        ));
        assert_eq!(
            service.document_version(editor, edit_target),
            Ok(Some(version))
        );
        assert_eq!(service.last_open_save(edit.session), Ok(None));
        service
            .publish_document_edit(editor, edit_target, (version, new_version), |_| Ok(()))
            .unwrap();
        assert_eq!(
            service.document_version(editor, edit_target),
            Ok(Some(new_version))
        );
        assert_eq!(service.last_open_save(edit.session), Ok(Some(new_version)));
        assert_eq!(
            service.observed_open(edit.session).unwrap().last_save,
            Some(new_version)
        );
        assert!(
            service
                .authorize_edit_version(editor, edit_target, version)
                .is_err()
        );

        let origin_target = target(editable_origin);
        let saved = Handoff {
            version: new_version,
            recipient: editor.profile,
            mode: broker::Mode::Edit,
        };
        service
            .publish_document_edit(source, origin_target, (version, new_version), |_| Ok(()))
            .unwrap();
        assert_eq!(
            service.deliver_document(
                source,
                origin_target,
                new_version,
                true,
                || Err::<(), _>(())
            ),
            Ok(Err(()))
        );
        assert!(
            service
                .authorize_handoff_request(source, origin_target, saved)
                .is_err()
        );
        service
            .deliver_document(source, origin_target, new_version, true, || Ok::<_, ()>(()))
            .unwrap()
            .unwrap();
        assert!(
            service
                .authorize_handoff_request(source, origin_target, saved)
                .is_ok()
        );
        assert!(
            service
                .authorize_handoff_request(source, origin_target, Handoff { version, ..saved })
                .is_err()
        );
        service
            .deliver_document(editor, edit_target, new_version, true, || Ok::<_, ()>(()))
            .unwrap()
            .unwrap();
        let next_recipient = ExecutionIdentity {
            process_instance: [20; 16],
            ..recipient
        };
        let next_intent = ApprovalIntent {
            execution: next_recipient,
            operations: vec![Operation::View],
            ..recipient_edit
        };
        let next = service
            .begin_handoff_authentication(
                u64::MAX,
                next_intent.clone(),
                edit.session,
                editor,
                new_version,
            )
            .unwrap();
        service
            .activate(next.session, evidence(next, &next_intent))
            .unwrap();
        service
            .revoke(editable_origin.session, RevokeReason::IsolationFailed)
            .unwrap();
        assert!(
            service
                .authorize_view(next_recipient, target(next))
                .is_err()
        );
        let cleanup = service.pending_cleanup().unwrap();
        assert!(cleanup.contains(&(edit.session, RevokeReason::HandoffSourceUnavailable)));
        assert!(cleanup.contains(&(next.session, RevokeReason::HandoffSourceUnavailable)));
        assert_eq!(
            service.observed_open_state(edit.session),
            Ok(broker::OpenState::Revoking)
        );
        assert!(matches!(
            service.publish_document_edit(
                editor,
                edit_target,
                (new_version, VersionId([19; 16])),
                |_| -> Result<(), sqlite::Error> { panic!("revoked recipient reached storage") }
            ),
            Err(PublishError::Authority(_))
        ));
        service
            .report_discarded_workspace_changes(edit.session)
            .unwrap();
        service.finish_cleanup(edit.session).unwrap();
        assert_eq!(service.last_open_save(edit.session), Ok(Some(new_version)));
        assert_eq!(
            service.observed_open_state(edit.session),
            Ok(broker::OpenState::UnsavedChangesDiscarded),
        );
    }

    #[test]
    fn uncertain_document_commit_locks_the_session_and_preserves_the_confirmed_save() {
        let execution = ExecutionIdentity {
            principal: PrincipalId([1; 16]),
            logon: 2,
            windows_session: 3,
            process_instance: [4; 16],
            profile: ProfileId([5; 16]),
        };
        let vault = VaultId([6; 16]);
        let resource = ResourceId([7; 16]);
        let credential = [8; 16];
        let authority = Coordinator::new(
            [9; 8],
            1,
            vec![Grant {
                principal: execution.principal,
                vault,
                resources: vec![resource],
                operations: vec![Operation::View, Operation::Edit],
            }],
        );
        let attempt = authority
            .begin_authentication(
                u64::MAX,
                ApprovalIntent::for_editor(
                    broker::Open {
                        id: vault_protocol::RequestId([10; 16]),
                        vault,
                        resource,
                        mode: broker::Mode::Edit,
                    },
                    execution,
                    credential,
                    PresenceProfile::ConnectionMonitored,
                    u64::MAX,
                ),
            )
            .unwrap();
        let session = attempt.session;
        authority
            .activate(
                session,
                AuthenticationEvidence {
                    execution,
                    credential,
                    challenge: attempt.challenge,
                    presence_profile: PresenceProfile::ConnectionMonitored,
                    presence_valid_until: u64::MAX,
                },
            )
            .unwrap();
        let target = DocumentTarget {
            session,
            vault,
            resource,
        };
        let confirmed = VersionId([11; 16]);
        let uncertain = VersionId([12; 16]);
        authority
            .publish_document_edit(execution, target, (VersionId([13; 16]), confirmed), |_| {
                Ok(())
            })
            .unwrap();
        assert!(matches!(
            authority.publish_document_edit(execution, target, (confirmed, uncertain), |_| {
                Err::<(), _>(sqlite::Error::DurabilityUnknown(
                    rusqlite::Error::InvalidQuery,
                ))
            }),
            Err(PublishError::Storage(sqlite::Error::DurabilityUnknown(_)))
        ));
        assert!(
            authority
                .authorize_edit_version(execution, target, confirmed)
                .is_err()
        );
        authority.revoke(session, RevokeReason::KeyRemoved).unwrap();
        let expected = broker::OpenObservation {
            state: broker::OpenState::SaveUnconfirmed,
            last_save: Some(confirmed),
            handoff_resource: None,
            reduced_desktop_protection: false,
            unencrypted_companion_profile: false,
        };
        assert_eq!(authority.observed_open(session), Ok(expected));
        authority
            .report_discarded_workspace_changes(session)
            .unwrap();
        authority.finish_cleanup(session).unwrap();
        assert_eq!(authority.observed_open(session), Ok(expected));
    }

    #[test]
    fn export_key_release_checks_the_pending_version_and_destination() {
        let execution = ExecutionIdentity {
            principal: PrincipalId([1; 16]),
            logon: 5,
            windows_session: 6,
            process_instance: [7; 16],
            profile: vault_protocol::ProfileId([8; 16]),
        };
        let scope = ExportScope {
            vault: VaultId([2; 16]),
            resource: ResourceId([3; 16]),
            version: vault_protocol::VersionId([4; 16]),
            destination: [5; 16],
        };
        let intent = ApprovalIntent {
            execution,
            vault: scope.vault,
            resources: vec![scope.resource],
            operations: vec![Operation::Export],
            credential: [9; 16],
            presence_profile: PresenceProfile::ConnectionMonitored,
            expires_at: u64::MAX,
        };
        let authority = Coordinator::new(
            [10; 8],
            2,
            vec![Grant {
                principal: execution.principal,
                vault: scope.vault,
                resources: vec![scope.resource],
                operations: vec![Operation::Export],
            }],
        );
        let attempt = authority
            .begin_export_authentication(u64::MAX, intent.clone(), scope)
            .unwrap();
        let target = DocumentTarget {
            session: attempt.session,
            vault: scope.vault,
            resource: scope.resource,
        };
        let evidence = AuthenticationEvidence {
            challenge: attempt.challenge,
            credential: intent.credential,
            execution,
            presence_profile: intent.presence_profile,
            presence_valid_until: u64::MAX,
        };
        assert!(
            authority
                .validate_document_approval(target, &evidence)
                .is_err()
        );
        for mismatch in [
            ExportScope {
                version: vault_protocol::VersionId([11; 16]),
                ..scope
            },
            ExportScope {
                destination: [12; 16],
                ..scope
            },
        ] {
            assert_eq!(
                authority.validate_export_approval(target, &evidence, mismatch),
                Err(Error::Denied(Denied::OutOfScope))
            );
        }
        assert_eq!(
            authority.validate_export_approval(target, &evidence, scope),
            Ok(())
        );
    }

    #[test]
    fn observed_open_tracks_approval_and_revocation_through_cleanup() {
        use broker::{OpenCancellation, OpenState};

        let execution = ExecutionIdentity {
            principal: PrincipalId([1; 16]),
            logon: 5,
            windows_session: 6,
            process_instance: [7; 16],
            profile: vault_protocol::ProfileId([8; 16]),
        };
        let vault = VaultId([2; 16]);
        let resource = ResourceId([3; 16]);
        let intent = ApprovalIntent::for_editor(
            broker::Open {
                id: vault_protocol::RequestId([4; 16]),
                vault,
                resource,
                mode: broker::Mode::View,
            },
            execution,
            [9; 16],
            PresenceProfile::ConnectionMonitored,
            u64::MAX,
        );
        let authority = Coordinator::new(
            [10; 8],
            2,
            vec![Grant {
                principal: execution.principal,
                vault,
                resources: vec![resource],
                operations: vec![Operation::View],
            }],
        );
        let attempt = authority
            .begin_authentication(u64::MAX, intent.clone())
            .unwrap();
        let id = attempt.session;
        assert_eq!(authority.observed_open_state(id), Ok(OpenState::Pending));
        authority
            .activate(
                id,
                AuthenticationEvidence {
                    challenge: attempt.challenge,
                    credential: intent.credential,
                    execution,
                    presence_profile: intent.presence_profile,
                    presence_valid_until: u64::MAX,
                },
            )
            .unwrap();
        assert_eq!(authority.observed_open_state(id), Ok(OpenState::Active));
        assert_eq!(
            authority.cancel_pending_open(id),
            Ok(OpenCancellation::NoLongerPending)
        );
        assert!(authority.request_application_change(id).is_err());
        let app_change = authority
            .begin_authentication(u64::MAX, intent.clone())
            .unwrap();
        authority
            .request_application_change(app_change.session)
            .unwrap();
        assert_eq!(
            authority.observed_open_state(app_change.session),
            Ok(OpenState::Revoking)
        );
        assert!(
            authority
                .activate(
                    app_change.session,
                    AuthenticationEvidence {
                        challenge: app_change.challenge,
                        credential: intent.credential,
                        execution,
                        presence_profile: intent.presence_profile,
                        presence_valid_until: u64::MAX,
                    },
                )
                .is_err()
        );
        authority.finish_cleanup(app_change.session).unwrap();
        assert_eq!(
            authority.observed_open_state(app_change.session),
            Ok(OpenState::ApplicationChangeRequested)
        );
        assert_eq!(authority.observed_open_state(id), Ok(OpenState::Active));
        let pending = authority
            .begin_authentication(u64::MAX, intent.clone())
            .unwrap();
        assert_eq!(
            authority.lock_open(pending.session),
            Err(Error::Denied(Denied::InvalidTransition))
        );
        let watch = authority.watch_approval(pending, execution).unwrap();
        assert_eq!(
            authority.cancel_pending_open(pending.session),
            Ok(OpenCancellation::Canceled)
        );
        assert_eq!(
            watch.wait_timeout(Duration::ZERO),
            Ok(RevokeReason::UserCanceled)
        );
        assert_eq!(
            authority.observed_open_state(pending.session),
            Ok(OpenState::Revoking)
        );
        assert!(
            authority
                .activate(
                    pending.session,
                    AuthenticationEvidence {
                        challenge: pending.challenge,
                        credential: intent.credential,
                        execution,
                        presence_profile: intent.presence_profile,
                        presence_valid_until: u64::MAX,
                    }
                )
                .is_err()
        );
        assert_eq!(authority.observed_open_state(id), Ok(OpenState::Active));
        authority.finish_cleanup(pending.session).unwrap();
        let second = authority
            .begin_authentication(u64::MAX, intent.clone())
            .unwrap();
        authority
            .activate(
                second.session,
                AuthenticationEvidence {
                    challenge: second.challenge,
                    credential: intent.credential,
                    execution,
                    presence_profile: intent.presence_profile,
                    presence_valid_until: u64::MAX,
                },
            )
            .unwrap();
        authority.lock_open(id).unwrap();
        assert_eq!(authority.observed_open_state(id), Ok(OpenState::Revoking));
        assert_eq!(
            authority.observed_open_state(second.session),
            Ok(OpenState::Active)
        );
        authority.finish_cleanup(id).unwrap();
        authority.lock_open(id).unwrap();
        assert_eq!(authority.observed_open_state(id), Ok(OpenState::Ended));
        let renewal = authority.begin_renewal(second.session, u64::MAX).unwrap();
        assert_eq!(
            authority.observed_open_state(second.session),
            Ok(OpenState::Reverifying)
        );
        authority.fail_renewal(second.session, renewal).unwrap();
        authority.finish_cleanup(second.session).unwrap();
        assert_eq!(
            authority.observed_open_state(second.session),
            Ok(OpenState::ReverificationEnded)
        );
        let connecting = authority
            .begin_authentication(u64::MAX, intent.clone())
            .unwrap();
        authority
            .set_application_connecting(connecting.session, execution, true)
            .unwrap();
        assert_eq!(
            authority.observed_open_state(connecting.session),
            Ok(OpenState::ConnectingApplication)
        );
        authority
            .revoke(connecting.session, RevokeReason::ApplicationDidNotConnect)
            .unwrap();
        authority.finish_cleanup(connecting.session).unwrap();
        assert_eq!(
            authority.observed_open_state(connecting.session),
            Ok(OpenState::ApplicationDidNotConnect)
        );

        let no_workspace = authority
            .begin_authentication(u64::MAX, intent.clone())
            .unwrap();
        authority
            .revoke(no_workspace.session, RevokeReason::WorkspaceUnavailable)
            .unwrap();
        assert_eq!(
            authority.observed_open_state(no_workspace.session),
            Ok(OpenState::WorkspaceUnavailable)
        );
        authority.finish_cleanup(no_workspace.session).unwrap();
        assert_eq!(
            authority.observed_open_state(no_workspace.session),
            Ok(OpenState::WorkspaceUnavailable)
        );

        let start_reader = || {
            let reader = authority
                .begin_authentication(u64::MAX, intent.clone())
                .unwrap();
            authority
                .activate_reader(
                    reader.session,
                    AuthenticationEvidence {
                        challenge: reader.challenge,
                        credential: intent.credential,
                        execution,
                        presence_profile: intent.presence_profile,
                        presence_valid_until: u64::MAX,
                    },
                )
                .unwrap();
            DocumentTarget {
                session: reader.session,
                vault,
                resource,
            }
        };
        let target = start_reader();
        let version = VersionId([11; 16]);
        assert_eq!(
            authority.observed_open_state(target.session),
            Ok(OpenState::DeliveringDocument)
        );
        assert_eq!(
            authority.deliver_document(execution, target, version, true, || Err::<(), _>(())),
            Ok(Err(()))
        );
        assert_eq!(
            authority.observed_open_state(target.session),
            Ok(OpenState::DeliveringDocument)
        );
        assert_eq!(
            authority.deliver_document(execution, target, version, true, || Ok::<_, ()>(())),
            Ok(Ok(()))
        );
        assert_eq!(
            authority.observed_open_state(target.session),
            Ok(OpenState::Active)
        );
        assert_eq!(
            authority.cancel_pending_open(target.session),
            Ok(OpenCancellation::NoLongerPending)
        );

        let canceled = start_reader();
        assert_eq!(
            authority.cancel_pending_open(canceled.session),
            Ok(OpenCancellation::Canceled)
        );
        assert!(
            authority
                .deliver_document(execution, canceled, version, true, || -> Result<(), ()> {
                    panic!("canceled open reached delivery")
                })
                .is_err()
        );
        authority.finish_cleanup(canceled.session).unwrap();
        let over_limit = start_reader();
        let reason = RevokeReason::DocumentOverProfileLimit;
        let other_process = ExecutionIdentity {
            process_instance: [12; 16],
            ..execution
        };
        assert!(
            authority
                .fail_initial_document_delivery(other_process, over_limit, reason)
                .is_err()
        );
        assert_eq!(
            authority.observed_open_state(over_limit.session),
            Ok(OpenState::DeliveringDocument)
        );
        authority
            .fail_initial_document_delivery(execution, over_limit, reason)
            .unwrap();
        authority.finish_cleanup(over_limit.session).unwrap();
        assert_eq!(
            authority.observed_open_state(over_limit.session),
            Ok(OpenState::DeliveryOverProfileLimit)
        );
        #[cfg(windows)]
        for (application_exited, outcome) in [
            (true, OpenState::ApplicationDidNotConnect),
            (false, OpenState::Ended),
        ] {
            let interrupted = start_reader();
            assert!(
                authority
                    .revoke_exited_worker(interrupted.session, application_exited)
                    .unwrap()
            );
            authority.finish_cleanup(interrupted.session).unwrap();
            assert_eq!(
                authority.observed_open_state(interrupted.session),
                Ok(outcome)
            );
        }
    }

    #[test]
    fn editor_scope_has_an_exact_operation_set() {
        let request = broker::Open {
            id: vault_protocol::RequestId([1; 16]),
            vault: VaultId([2; 16]),
            resource: ResourceId([3; 16]),
            mode: broker::Mode::Edit,
        };
        let execution = ExecutionIdentity {
            principal: PrincipalId([4; 16]),
            logon: 5,
            windows_session: 6,
            process_instance: [7; 16],
            profile: vault_protocol::ProfileId([8; 16]),
        };
        let mut intent = ApprovalIntent::for_editor(
            request,
            execution,
            [9; 16],
            PresenceProfile::ConnectionMonitored,
            10,
        );
        assert_eq!(intent.editor_mode(), Some(broker::Mode::Edit));
        intent.operations.swap(0, 1);
        assert_eq!(intent.editor_mode(), Some(broker::Mode::Edit));
        intent.operations.push(Operation::Export);
        assert_eq!(intent.editor_mode(), None);
        intent.operations = vec![Operation::Edit];
        assert_eq!(intent.editor_mode(), None);
        intent.operations = vec![Operation::View];
        assert_eq!(intent.editor_mode(), Some(broker::Mode::View));
    }
}
