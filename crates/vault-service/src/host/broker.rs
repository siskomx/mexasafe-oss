//! Orchestrate trusted approval and suspended launch outside the SCM loop.

use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    io,
    num::NonZeroU32,
    path::PathBuf,
    sync::Arc,
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use vault_core::{
    policy::{Grant, PrincipalId},
    storage::{envelope::CollectionIdentity, manifest::Name},
};
use vault_protocol::{
    Operation, ProfileId, RequestId, ResourceId, SessionId, VaultId,
    broker::{
        self, Command, DatabaseOpen, FolderOpen, MetadataOpen, Mode, Open, OpenCancellation,
        OpenReceipt, Refusal, Reply,
    },
    document::app_policy::{Integration, VerificationIssue},
    folder,
    windows::companion::WorkspaceReview,
};

use crate::{
    application_image::CodePolicy,
    coordinator::{
        self, ApprovalCancellation, ApprovalIntent, AuthenticationAttempt, Coordinator,
        FolderSource, HistoryPreviewScope, HistoryPreviewSource,
    },
    documents::{
        approval::Prepared,
        endpoint::{
            FileActionRequest, HandoffSubmission, HistoryPreviewSubmission,
            workspace::{
                edit_workspace_budget, local_edit_workspace_budget,
                windows::{WindowsWorkspace, pool::VolumeLease},
            },
        },
        folder::{ChildDirectorySnapshot, FolderAction, FolderChildren},
    },
    domain::ManagedDocumentGrant,
    installed_policy::{
        AppIsolation, HOST_SNAPSHOT_PROFILE, RequiredAppSetting, WorkspaceBackend,
        WorkspaceHelperStart,
    },
    ipc::windows::{
        LaunchIdentity, ManagedDirectoryLookup,
        endpoint::broker::{Endpoint, ReplyFrame},
    },
    isolation::windows::{
        Error as LaunchError, LaunchPolicy, ReadyProcess, SuspendedProcess,
        WorkspaceHelperAdmission, WorkspaceHelperStartup, WorkspaceImage,
        named_workspace::{Error as WorkspaceError, WorkspaceLaunch},
    },
    sessions::{ExecutionIdentity, PresenceProfile, RevokeReason},
    sharing::{SharedHostRoute, SharedSnapshotRequest, WindowsBrokerSigningKey},
    windows_security::{ApplicationFileIdentity, pin_application_image},
};

use super::{
    audit_events::{
        publish_workspace_helper_unavailable, publish_workspace_launch_failure,
        publish_workspace_lifecycle_failure,
    },
    interactive::InteractiveSession,
    workers::{Error as WorkerError, MetadataCommand, Runtime, WorkerApproval},
};

pub(super) fn workspace_process_failure(
    profile: ProfileId,
    session: SessionId,
    error: LaunchError,
) -> RevokeReason {
    let (stage, status) = match error {
        LaunchError::Windows(error) => ("process-preparation", error.raw_os_error()),
        LaunchError::ProcessPreparation(stage, error) => (stage, error.raw_os_error()),
        LaunchError::AppContainer(status) => ("app-container", Some(status)),
        LaunchError::RuntimeProfile(stage, status) => (stage, Some(status)),
        LaunchError::LowBoxToken(error) => ("app-container-token", error.raw_os_error()),
        LaunchError::RequiredHelperExited(code) => ("workspace-helper-exited", Some(code as i32)),
        LaunchError::LaunchProcess {
            error,
            workspace_directory_error,
        } => {
            if let Some(status) = workspace_directory_error {
                publish_workspace_launch_failure(
                    profile,
                    "workspace-working-directory-probe",
                    Some(status),
                );
            }
            ("process-creation", error.raw_os_error())
        }
        LaunchError::CompanionRuntime(vault_protocol::windows::Error::Io(error)) => {
            ("companion-runtime", error.raw_os_error())
        }
        LaunchError::CompanionRuntime(_) => ("companion-runtime", None),
        LaunchError::WorkspaceRuntime(stage, error) => {
            let status = match error {
                vault_protocol::windows::Error::Io(error) => error.raw_os_error(),
                _ => None,
            };
            (stage, status)
        }
        LaunchError::InvalidInput => ("process-configuration", None),
        _ => ("process-verification", None),
    };
    publish_workspace_launch_failure(profile, stage, status);
    if matches!(
        stage,
        "helper-resume"
            | "workspace-helper-exited"
            | "workspace-helper-status"
            | "companion-com-readiness-start"
            | "companion-com-readiness"
    ) {
        publish_workspace_lifecycle_failure(
            profile,
            session,
            stage,
            status.map(|code| code as u32),
        );
    }
    RevokeReason::ApplicationLaunchFailed
}

fn workspace_attach_failure(profile: ProfileId, session: SessionId, error: WorkerError) {
    use crate::documents::endpoint::workspace::windows::lifecycle::Error as ProviderError;
    let (stage, status) = match error {
        WorkerError::Workspace(WorkspaceError::Provider(error)) => match error {
            #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
            ProviderError::WinFsp(stage, status) => (stage, Some(status)),
            #[cfg(all(feature = "dokany-pilot", mexasafe_native_workspace))]
            ProviderError::Dokany(error) => ("dokany-start", error.raw_os_error()),
            ProviderError::VolumeAccess(error) => ("volume-access", error.raw_os_error()),
            ProviderError::WorkerStart(error) => ("workspace-worker", error.raw_os_error()),
            _ => ("workspace-provider", None),
        },
        WorkerError::Workspace(WorkspaceError::Isolation(error)) => {
            workspace_process_failure(profile, session, error);
            return;
        }
        WorkerError::Workspace(WorkspaceError::Binding(_)) => ("workspace-binding", None),
        WorkerError::Workspace(WorkspaceError::WorkerExited) => ("workspace-exited", None),
        _ => ("workspace-attachment", None),
    };
    publish_workspace_launch_failure(profile, stage, status);
}

mod activity;
pub(super) mod app_review;
pub(super) mod association;
pub mod catalog;
pub mod database;
mod directory_discovery;
mod domain_review;
pub mod enrollment;
mod export;
mod file_copy;
mod managed_review;
#[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
mod protected_backup;
#[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
mod protected_folder;
#[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
mod protected_policy;
#[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
mod protected_release;
#[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
mod protected_restore;
#[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
mod protected_shared;
pub mod provider;
pub mod recovery;
mod retention;
pub mod setup;
mod share_recipients;
mod shared_browse;
pub mod sharing;

const QUEUE_CAPACITY: usize = 4;
const RECEIPT_CAPACITY: usize = 128;
pub(super) const APPROVAL_MS: u64 = 60_000;
const SESSION_MS: u64 = 2 * 60 * 60 * 1_000;
const DIRECTORY_LOOKUP_MS: u64 = 5_000;
const DIRECTORY_DOCUMENT_MS: u64 = 120_000;

#[derive(Clone, Copy)]
pub struct Enrollment {
    pub credential: [u8; 16],
    pub presence: PresenceProfile,
}

pub struct ApprovalRequest {
    pub attempt: AuthenticationAttempt,
    pub deadline: u64,
    pub intent: ApprovalIntent,
    pub cancellation: ApprovalCancellation,
    workspace_name: Option<String>,
    resume_checkpoint: bool,
    protected_initial_prompt: bool,
    interactive: InteractiveSession,
}

impl ApprovalRequest {
    /// Check while waiting for user interaction and stop the prompt on error.
    pub fn require_current(&self, authority: &Coordinator) -> Result<(), RevokeReason> {
        authority
            .validate_worker_attachment(self.attempt.session, self.intent.execution)
            .map_err(|_| RevokeReason::VerificationFailed)?;
        self.interactive.require_current()
    }
}

pub struct ApprovalDeclined;

pub type Approver = dyn Fn(&Coordinator, &LaunchIdentity, ApprovalRequest) -> Result<Prepared, ApprovalDeclined>
    + Send
    + Sync;

/// Trusted installed-service configuration. Values originate in protected
/// deployment policy and never come from the broker pipe. The approver
/// must stop a pending prompt when authority is lost.
pub struct Configuration {
    pub grants: Vec<Grant>,
    pub managed_document_grants: Vec<ManagedDocumentGrant>,
    pub(crate) managed_directory_reviews: BTreeMap<VaultId, crate::domain::DirectoryReview>,
    pub(crate) managed_audit_bindings: BTreeMap<VaultId, [u8; 32]>,
    pub accounts: BTreeMap<String, PrincipalId>,
    pub enrollments: BTreeMap<(PrincipalId, VaultId), Enrollment>,
    pub intake_profile: ProfileId,
    pub reference_editor: Option<ReferenceEditor>,
    pub document_profiles: BTreeMap<ProfileId, DocumentLaunch>,
    pub(crate) normal_desktop_folders: Arc<BTreeSet<crate::installed_policy::FolderDesktopScope>>,
    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    pub(crate) protected_programs:
        BTreeMap<String, crate::installed_policy::ProtectedFolderProgram>,
    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    pub(crate) protected_mount_paths: BTreeMap<(VaultId, [u8; 16]), PathBuf>,
    pub(crate) profile_review: BTreeMap<ProfileId, DocumentAppReview>,
    pub shared_hosts: BTreeMap<VaultId, Arc<SharedHostRoute>>,
    pub shared_views: Option<Arc<SharedViewConfiguration>>,
    pub host_provider: Option<Arc<provider::Provider>>,
    pub workspace_parent: PathBuf,
    pub approve: Arc<Approver>,
    pub renewal: Option<Arc<provider::Provider>>,
    pub database: Option<Arc<database::Provider>>,
    pub export: Option<Arc<provider::Provider>>,
    pub folder: Option<Arc<provider::Provider>>,
    pub file_import: Option<Arc<provider::Provider>>,
    pub history_provider: Option<Arc<provider::Provider>>,
    pub catalog: Option<Arc<catalog::Catalog>>,
}

pub struct SharedViewConfiguration {
    pub(crate) provider: Arc<provider::Provider>,
    pub(crate) signer: crate::installed_policy::SharedBrokerSigner,
    pub(crate) service_image: Option<[u8; 32]>,
    pub(crate) documents: BTreeMap<(VaultId, ResourceId), Name>,
    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    pub(crate) mount_paths: BTreeMap<(VaultId, ResourceId), PathBuf>,
    pub(crate) reader_pins: BTreeMap<ProfileId, ([u8; 32], [u8; 32])>,
}

pub struct ReferenceEditor {
    pub profile: ProfileId,
    pub executable: PathBuf,
    pub label: String,
}

pub struct DocumentLaunch {
    pub executable: PathBuf,
    pub label: String,
    pub allow_view: bool,
    pub allow_edit: bool,
    pub handoff_helper: bool,
    pub read_handle: bool,
    pub named_workspace: bool,
    pub(crate) workspace_provider: Option<WorkspaceBackend>,
    pub(crate) workspace_working_directory: bool,
    pub(crate) workspace_app_helpers: BTreeMap<ProfileId, WorkspaceHelperStart>,
    pub workspace_name: Option<String>,
    pub workspace_temp: bool,
    pub transfer_limit: u32,
    pub(crate) launch_policy: LaunchPolicy,
    pub resources: BTreeSet<(VaultId, ResourceId)>,
    pub collections: Vec<CollectionIdentity>,
    /// Lowercase extensions this app lists for; empty lists for every file.
    pub file_types: BTreeSet<String>,
}

struct VerifiedWorkspaceHelper {
    profile: ProfileId,
    path: PathBuf,
    image: ApplicationFileIdentity,
    provider: Option<WorkspaceBackend>,
    required: bool,
    launcher_successor: bool,
    startup: Option<(String, Vec<String>, Option<WorkspaceReview>)>,
    required_settings: Vec<RequiredAppSetting>,
    code: CodePolicy,
}

fn workspace_helper_for_launch(
    helper: Option<&DocumentLaunch>,
    required: bool,
    collection: Option<CollectionIdentity>,
    approved: Option<Mode>,
    mode: Mode,
) -> Result<Option<(&DocumentLaunch, ApplicationFileIdentity)>, &'static str> {
    let Some(collection) = collection else {
        return if required {
            Err("folder-approval-missing")
        } else {
            Ok(None)
        };
    };
    let helper = helper.ok_or("profile-unavailable")?;
    if !helper.collections.contains(&collection) {
        return if required {
            Err("collection-not-approved")
        } else {
            Ok(None)
        };
    }
    let approved = approved.ok_or("folder-approval-missing")?;
    if mode == Mode::Edit && (approved != Mode::Edit || !helper.allow_edit) {
        return Err("edit-not-approved");
    }
    helper
        .launch_policy
        .verified_image
        .map(|image| Some((helper, image)))
        .ok_or("image-unverified")
}

pub(crate) struct DocumentAppReview {
    pub(crate) digest: [u8; 32],
    pub(crate) revision: [u8; 32],
    pub(crate) label: String,
    pub(crate) editable: bool,
    pub(crate) issue: Option<VerificationIssue>,
    pub(crate) integration: Integration,
    pub(crate) resources: BTreeSet<(VaultId, ResourceId)>,
    pub(crate) collections: Vec<CollectionIdentity>,
}

impl DocumentLaunch {
    /// Whether the app lists for a file with this name (policy
    /// `document-profile-file-type` rows; none means every file).
    pub(crate) fn lists_file_named(&self, name: &str) -> bool {
        self.file_types.is_empty()
            || name.rsplit_once('.').is_some_and(|(_, suffix)| {
                self.file_types
                    .contains(&format!(".{}", suffix.to_ascii_lowercase()))
            })
    }

    fn permits_local_file(
        &self,
        target: (VaultId, ResourceId),
        collection: Option<CollectionIdentity>,
    ) -> bool {
        self.resources.contains(&target)
            || collection.is_some_and(|scope| self.collections.contains(&scope))
    }

    fn permits_checkpoint_resume(&self) -> bool {
        self.named_workspace && self.allow_view && self.allow_edit && !self.handoff_helper
    }

    fn permits_metadata(
        &self,
        target: (VaultId, ResourceId),
        collection: Option<CollectionIdentity>,
    ) -> bool {
        !self.handoff_helper
            && !self.read_handle
            && !self.named_workspace
            && self.permits_local_file(target, collection.filter(|_| !self.allow_view))
    }

    fn permits_folder(
        &self,
        request: FolderOpen<'_>,
        collection: Option<CollectionIdentity>,
    ) -> bool {
        !self.allow_view
            && !self.allow_edit
            && !request.resources.is_empty()
            && request.resources.iter().all(|&resource| {
                self.permits_metadata((request.vault, ResourceId(resource)), collection)
            })
    }

    fn permits_history_preview(
        &self,
        target: (VaultId, ResourceId),
        collection: CollectionIdentity,
        length: u64,
    ) -> bool {
        self.allow_view
            && !self.handoff_helper
            && (self.read_handle || self.named_workspace)
            && collection.vault == target.0
            && self.permits_local_file(target, Some(collection))
            && if self.named_workspace && self.launch_policy.companion_workspace {
                crate::documents::endpoint::workspace::windows::pool::generic_file_bytes(length)
                    .is_ok()
            } else {
                length <= u64::from(self.transfer_limit)
            }
    }
}

fn select_folder_profile<'a>(
    profiles: &'a BTreeMap<ProfileId, DocumentLaunch>,
    request: FolderOpen<'_>,
    preferred: Option<ProfileId>,
    collection: Option<CollectionIdentity>,
) -> Result<(ProfileId, &'a DocumentLaunch), Refusal> {
    let covers_batch = |profile: &DocumentLaunch| profile.permits_folder(request, collection);
    if let Some(id) = request.profile.or(preferred) {
        if let Some(profile) = profiles.get(&id).filter(|profile| covers_batch(profile)) {
            return Ok((id, profile));
        }
        if request.profile.is_some() {
            return Err(Refusal::Denied);
        }
    }
    let mut eligible = profiles.iter().filter(|(_, profile)| covers_batch(profile));
    let (&id, profile) = eligible.next().ok_or(Refusal::Denied)?;
    if eligible.next().is_some() {
        return Err(Refusal::Denied);
    }
    Ok((id, profile))
}

/// ADR 0766 stage 2: collection-scoped app profiles that a folder unlock can
/// cover. A migrated folder names its collection. Any other exact batch,
/// such as the Local vault names unlock, offers every collection-scoped
/// profile of the vault and the approval provider keeps only those that match
/// the batch's resolved collection. Profiles scoped to individual resources
/// are never offered, so opening their files still asks for its own approval.
fn folder_app_profiles(
    profiles: &BTreeMap<ProfileId, DocumentLaunch>,
    vault: VaultId,
    migrated_collection: Option<[u8; 16]>,
) -> Vec<FolderAppProfile> {
    profiles
        .iter()
        .filter(|&(_, profile)| {
            profile.allow_view
                && !profile.handoff_helper
                && profile.collections.iter().any(|collection| {
                    collection.vault == vault
                        && migrated_collection.is_none_or(|wanted| collection.collection == wanted)
                })
        })
        .map(|(&id, profile)| FolderAppProfile {
            id,
            label: profile.label.clone(),
            companion_workspace: profile.launch_policy.companion_workspace,
            mode: if profile.allow_edit {
                Mode::Edit
            } else {
                Mode::View
            },
            collections: profile.collections.clone(),
        })
        .collect()
}

impl Configuration {
    fn document_transfer_limit(&self, profile: ProfileId) -> u32 {
        self.document_profiles.get(&profile).map_or(
            vault_protocol::document::DEFAULT_LOCAL_TRANSFER_BYTES,
            |profile| profile.transfer_limit,
        )
    }

    /// Resolve a shared view before any worker opens a network connection.
    /// Local access grants and hardware approval are evaluated separately.
    pub fn shared_view_route(
        &self,
        principal: PrincipalId,
        scope: vault_protocol::sharing::document::Open,
    ) -> Option<(&Arc<SharedHostRoute>, &DocumentLaunch, Enrollment)> {
        let configuration = self.shared_views.as_ref()?;
        configuration.service_image?;
        configuration
            .documents
            .get(&(scope.vault, scope.resource))?;
        configuration.reader_pins.get(&scope.profile)?;
        let host = self.shared_hosts.get(&scope.vault)?;
        let application = self.document_profiles.get(&scope.profile)?;
        if host.vault() != scope.vault
            || application.handoff_helper
            || !(application.named_workspace
                || (application.read_handle && !application.allow_edit))
            || (scope.mode == broker::Mode::Edit
                && !(application.named_workspace && application.allow_edit))
            || !application.allow_view
            || !application
                .resources
                .contains(&(scope.vault, scope.resource))
        {
            return None;
        }
        let enrollment = *self.enrollments.get(&(principal, scope.vault))?;
        Some((host, application, enrollment))
    }

    fn document_executable(
        &self,
        profile: ProfileId,
        open: Open,
        principal: PrincipalId,
        allow_collection: bool,
        for_handoff: bool,
    ) -> Option<&std::path::Path> {
        if let Some(editor) = &self.reference_editor
            && profile == editor.profile
        {
            return Some(&editor.executable);
        }
        self.document_profiles
            .get(&profile)
            .filter(|entry| {
                (for_handoff || !entry.handoff_helper)
                    && entry.allow_view
                    && (entry.allow_edit || open.mode == broker::Mode::View)
            })
            .filter(|entry| {
                let target = (open.vault, open.resource);
                entry.permits_local_file(target, None)
                    || (allow_collection
                        && entry
                            .collections
                            .iter()
                            .any(|scope| scope.vault == open.vault)
                        && entry.permits_local_file(
                            target,
                            self.owned_document_collection(principal, open.vault, open.resource),
                        ))
            })
            .map(|entry| entry.executable.as_path())
    }

    fn owned_document_collection(
        &self,
        principal: PrincipalId,
        vault: VaultId,
        resource: ResourceId,
    ) -> Option<CollectionIdentity> {
        let credential = self.enrollments.get(&(principal, vault))?.credential;
        self.catalog
            .as_ref()?
            .owned_document_collection(vault, resource, principal, credential)
    }

    fn metadata_executable(
        &self,
        execution: ExecutionIdentity,
        open: Open,
    ) -> Option<&std::path::Path> {
        let profile = self.document_profiles.get(&execution.profile)?;
        let target = (open.vault, open.resource);
        let eligible = profile.permits_metadata(target, None)
            || (!profile.allow_view
                && profile
                    .collections
                    .iter()
                    .any(|scope| scope.vault == open.vault)
                && profile.permits_metadata(
                    target,
                    self.owned_document_collection(execution.principal, open.vault, open.resource),
                ));
        eligible.then_some(profile.executable.as_path())
    }

    fn owned_folder_collection(
        &self,
        principal: PrincipalId,
        request: FolderOpen<'_>,
    ) -> Option<CollectionIdentity> {
        if !self.document_profiles.iter().any(|(&id, profile)| {
            request.profile.is_none_or(|requested| requested == id)
                && !profile.allow_view
                && profile
                    .collections
                    .iter()
                    .any(|scope| scope.vault == request.vault)
        }) {
            return None;
        }
        let credential = self
            .enrollments
            .get(&(principal, request.vault))?
            .credential;
        self.catalog.as_ref()?.owned_folder_collection(
            request.vault,
            request.resources,
            principal,
            credential,
        )
    }
}

struct OpenJob {
    launch: LaunchIdentity,
    attempt: AuthenticationAttempt,
    deadline: u64,
    intent: ApprovalIntent,
    executable: Option<PathBuf>,
    source_interactive: Option<InteractiveSession>,
    folder: Option<FolderJob>,
    unlocked_key: Option<Arc<vault_core::storage::envelope::CollectionKey>>,
    unlocked_apps: Option<Arc<BTreeMap<ProfileId, Mode>>>,
    resume_checkpoint: bool,
}

struct DirectoryOpen {
    task: ManagedDirectoryLookup,
    attempt: AuthenticationAttempt,
    lookup_deadline: u64,
    approval_deadline: u64,
    intent: ApprovalIntent,
    executable: PathBuf,
    interactive: InteractiveSession,
    folder: Option<FolderJob>,
    resume_checkpoint: bool,
}

struct FolderJob {
    migration: Option<MigratedDirectory>,
    dedicated: Option<crate::documents::folder::DedicatedDirectory>,
    explorer: bool,
    scoped_explorer: bool,
    allow_app_access: bool,
    /// ADR 0766 stage 1: set when this folder was reached by navigation from a
    /// hardware-approved folder session. The job's `unlocked_key` is that
    /// session's collection key. Both are absent for every other folder job.
    unlocked_apps: Option<Arc<BTreeMap<ProfileId, Mode>>>,
}

struct FolderAppProfile {
    companion_workspace: bool,
    id: ProfileId,
    label: String,
    mode: Mode,
    collections: Vec<CollectionIdentity>,
}

#[derive(Default)]
struct FolderOpenContext {
    migration: Option<MigratedDirectory>,
    dedicated: Option<crate::documents::folder::DedicatedDirectory>,
    explorer: bool,
    scoped_explorer: bool,
    source: Option<(FolderSource, InteractiveSession)>,
    /// ADR 0766 stage 1: key and approved apps handed over by a live,
    /// hardware-approved folder session for navigation inside its collection.
    unlocked: Option<UnlockedFolder>,
}

struct UnlockedFolder {
    key: Arc<vault_core::storage::envelope::CollectionKey>,
    apps: Arc<BTreeMap<ProfileId, Mode>>,
}

#[derive(Default)]
struct DirectoryOpenContext {
    folder: Option<FolderJob>,
    source: Option<(FolderSource, InteractiveSession)>,
    resume_checkpoint: bool,
}

#[derive(Clone, Copy)]
pub(super) struct MigratedDirectory {
    collection: [u8; 16],
    anchor: Option<ResourceId>,
    depth: Option<usize>,
}

#[expect(
    clippy::large_enum_variant,
    reason = "the bounded broker queue holds the common open request inline"
)]
enum Job {
    Open(OpenJob),
    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    ProtectedFolder(Box<protected_folder::Unlock>),
    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    ProtectedShared(Box<protected_shared::Unlock>),
    SharedView(Box<SharedViewJob>),
    Hosting(Box<HostingJob>),
    Export(export::Job),
}

struct HostingJob {
    launch: LaunchIdentity,
    attempt: AuthenticationAttempt,
    deadline: u64,
    intent: ApprovalIntent,
    provider: Arc<provider::Provider>,
}

struct SharedViewJob {
    launch: LaunchIdentity,
    attempt: AuthenticationAttempt,
    deadline: u64,
    intent: ApprovalIntent,
    executable: PathBuf,
    transfer_limit: NonZeroU32,
    route: Arc<SharedHostRoute>,
    configuration: Arc<SharedViewConfiguration>,
    name: Name,
    pins: ([u8; 32], [u8; 32]),
}

enum DocumentPurpose {
    Open {
        resume_checkpoint: bool,
    },
    Metadata,
    FolderSelection {
        source: FolderSource,
        interactive: InteractiveSession,
        resume_checkpoint: bool,
        unlocked_key: Option<Arc<vault_core::storage::envelope::CollectionKey>>,
        unlocked_apps: Option<Arc<BTreeMap<ProfileId, Mode>>>,
    },
    Handoff(HandoffSubmission, InteractiveSession, u64),
    HistoryPreview(HistoryPreviewSubmission, InteractiveSession),
}

type Preparation = Result<PreparedWorker, RevokeReason>;

#[expect(
    clippy::large_enum_variant,
    reason = "the preparation result transfers ownership of native launch resources once"
)]
enum PreparedWorker {
    App(ReadyProcess, WorkerApproval, InteractiveSession),
    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    ProtectedFolder(Box<protected_folder::Approved>),
    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    ProtectedShared(Box<protected_shared::Mount>, InteractiveSession),
    Workspace(
        SuspendedProcess,
        Prepared,
        InteractiveSession,
        WorkspaceLaunch,
    ),
    SharedWorkspace(
        SuspendedProcess,
        WindowsWorkspace,
        InteractiveSession,
        VolumeLease,
    ),
    Hosting(Prepared, InteractiveSession),
    RenewalFinished,
    CollectionReviewFinished,
}

#[derive(Clone, Copy)]
struct TrackedOpen {
    receipt: OpenReceipt,
    owner: ExecutionIdentity,
    cancel_active: bool,
}

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
struct HostingScope {
    principal: PrincipalId,
    logon: u64,
    windows_session: u32,
    vault: VaultId,
    resource: ResourceId,
}

impl HostingScope {
    fn from_request(owner: ExecutionIdentity, open: Open) -> Self {
        Self {
            principal: owner.principal,
            logon: owner.logon,
            windows_session: owner.windows_session,
            vault: open.vault,
            resource: open.resource,
        }
    }
}

impl TrackedOpen {
    fn matches(&self, receipt: OpenReceipt, owner: ExecutionIdentity) -> bool {
        self.receipt == receipt && self.owner.same_sign_in(owner)
    }
}

#[derive(Clone, Copy)]
pub(in crate::host) enum IntakeScope {
    All,
    WindowsSession(u32),
    SignIn(ExecutionIdentity),
}

impl IntakeScope {
    fn matches(self, principal: PrincipalId, logon: u64, session: u32) -> bool {
        match self {
            Self::All => true,
            Self::WindowsSession(id) => id == session,
            Self::SignIn(caller) => {
                caller.principal == principal
                    && caller.logon == logon
                    && caller.windows_session == session
            }
        }
    }

    fn matches_execution(self, execution: ExecutionIdentity) -> bool {
        self.matches(
            execution.principal,
            execution.logon,
            execution.windows_session,
        )
    }
}

struct PendingIntake<'a> {
    queue: &'a mut VecDeque<Job>,
    shared_browse: &'a shared_browse::Tracker,
    share_recipients: &'a mut share_recipients::Discovery,
    directory_open: &'a mut Option<DirectoryOpen>,
    directory_discovery: &'a mut directory_discovery::Discovery,
    exports: &'a mut export::Tracker,
    file_copies: &'a file_copy::Tracker,
    associations: Option<&'a association::Manager>,
    enrollment: Option<&'a mut enrollment::manager::Manager>,
}

impl PendingIntake<'_> {
    fn cancel(self, scope: IntakeScope) {
        self.shared_browse.cancel(scope);
        self.share_recipients.cancel(scope);
        self.exports.cancel(self.queue, scope);
        self.file_copies.cancel(scope);
        self.directory_discovery.cancel(scope);
        self.directory_open
            .take_if(|open| scope.matches_execution(open.intent.execution));
        if let Some(manager) = self.associations {
            manager.cancel(scope);
        }
        if let Some(manager) = self.enrollment {
            manager.cancel_pending(scope);
        }
    }
}

pub(super) struct Broker {
    endpoint: Endpoint,
    configuration: Configuration,
    queue: VecDeque<Job>,
    receipts: VecDeque<TrackedOpen>,
    shared_opens: BTreeMap<SessionId, TrackedOpen>,
    shared_browse: shared_browse::Tracker,
    share_recipients: share_recipients::Discovery,
    activity: activity::Tracker,
    managed_review: managed_review::Tracker,
    audit_delivery: super::audit_worker::DeliveryHealth,
    hosting: BTreeMap<HostingScope, TrackedOpen>,
    in_flight: Option<(SessionId, JoinHandle<Preparation>)>,
    directory_open: Option<DirectoryOpen>,
    directory_discovery: directory_discovery::Discovery,
    exports: export::Tracker,
    file_copies: file_copy::Tracker,
    copy_recovery: Option<file_copy::RecoveryWorker>,
    retention: retention::Tracker,
    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    protected_restore: protected_restore::Tracker,
    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    protected_release: protected_release::Tracker,
    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    protected_opens: protected_folder::Opens,
    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    protected_backup: protected_backup::Tracker,
    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    protected_policy: protected_policy::Tracker,
    associations: Option<association::Manager>,
    enrollment: Option<enrollment::manager::Manager>,
}

impl Broker {
    pub(super) fn start(
        configuration: Configuration,
        associations: Option<association::Manager>,
        enrollment: Option<enrollment::manager::Manager>,
        authority: Arc<Coordinator>,
        audit_delivery: super::audit_worker::DeliveryHealth,
    ) -> io::Result<Self> {
        let endpoint = Endpoint::create().map_err(|_| fault())?;
        let managed_review = managed_review::Tracker::new(&authority, &configuration);
        let copy_recovery = match &configuration.file_import {
            Some(provider) => {
                file_copy::RecoveryWorker::start(Arc::clone(&provider.catalog), authority)?
            }
            None => None,
        };
        Ok(Self {
            endpoint,
            configuration,
            queue: VecDeque::with_capacity(QUEUE_CAPACITY),
            receipts: VecDeque::with_capacity(RECEIPT_CAPACITY),
            shared_opens: BTreeMap::new(),
            shared_browse: shared_browse::Tracker::default(),
            share_recipients: share_recipients::Discovery::default(),
            activity: activity::Tracker::default(),
            managed_review,
            audit_delivery,
            hosting: BTreeMap::new(),
            in_flight: None,
            directory_open: None,
            directory_discovery: directory_discovery::Discovery::default(),
            exports: export::Tracker::default(),
            file_copies: file_copy::Tracker::default(),
            copy_recovery,
            retention: retention::Tracker::default(),
            #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
            protected_restore: protected_restore::Tracker::default(),
            #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
            protected_release: protected_release::Tracker::default(),
            #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
            protected_opens: protected_folder::Opens::default(),
            #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
            protected_backup: protected_backup::Tracker::default(),
            #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
            protected_policy: protected_policy::Tracker::default(),
            associations,
            enrollment,
        })
    }

    pub(super) fn tick(&mut self, runtime: &mut Runtime) -> io::Result<()> {
        self.collect(runtime)?;
        #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
        self.protected_opens.reap(
            runtime.authority(),
            self.in_flight.as_ref().map(|(id, _)| *id),
        );
        self.shared_browse.collect();
        let receipts = &mut self.receipts;
        self.shared_opens.retain(|&session, open| {
            if runtime.authority().tracks_session(session).unwrap_or(true) {
                return true;
            }
            remember_open(receipts, *open);
            false
        });
        self.hosting.retain(|_, tracked| {
            if runtime
                .authority()
                .tracks_session(tracked.receipt.session)
                .unwrap_or(true)
            {
                return true;
            }
            remember_open(receipts, *tracked);
            false
        });
        self.collect_directory_open(runtime.authority())?;
        self.directory_discovery.collect();
        self.exports.collect();
        self.file_copies.collect();
        self.retention.collect();
        #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
        self.protected_restore.collect();
        #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
        self.protected_backup.collect();
        #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
        {
            let settings = &mut self.configuration;
            let enrollment = &mut self.enrollment;
            let mut reload =
                |authority: &Coordinator, vault, step: &std::cell::Cell<&'static str>| {
                    reload_protected_policy(authority, settings, enrollment.as_mut(), vault, step)?;
                    self.managed_review.observe(authority, settings, vault);
                    Ok(())
                };
            self.protected_release
                .collect(runtime, |runtime, vault, step| {
                    reload(runtime.authority(), vault, step)
                });
            self.protected_policy.collect(|vault| {
                let step = std::cell::Cell::new("");
                reload(runtime.authority(), vault, &step)
            });
        }
        if let Some(publication) = self
            .enrollment
            .as_mut()
            .and_then(|manager| manager.collect(runtime.authority()))
        {
            use enrollment::manager::EnrollmentPublication;
            let (recipient, replace) = match publication {
                EnrollmentPublication::Initial(recipient) => (recipient, false),
                EnrollmentPublication::Replacement(recipient) => (recipient, true),
            };
            let enrollment = Enrollment {
                credential: recipient.record_id,
                presence: PresenceProfile::ConnectionMonitored,
            };
            let scope = (recipient.principal, recipient.vault);
            if replace {
                self.configuration.enrollments.insert(scope, enrollment);
            } else {
                self.configuration
                    .enrollments
                    .entry(scope)
                    .or_insert(enrollment);
            }
        }
        let settings = &self.configuration;
        #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
        let approval_idle = self.in_flight.is_none();
        let queue = &mut self.queue;
        let receipts = &mut self.receipts;
        let shared_opens = &mut self.shared_opens;
        let shared_browse = &mut self.shared_browse;
        let share_recipients = &mut self.share_recipients;
        let activity = &mut self.activity;
        let managed_review = &mut self.managed_review;
        let audit_delivery = &self.audit_delivery;
        let hosting = &mut self.hosting;
        let directory_open = &mut self.directory_open;
        let directory_discovery = &mut self.directory_discovery;
        let exports = &mut self.exports;
        let file_copies = &mut self.file_copies;
        let associations = &mut self.associations;
        if let Some(manager) = associations {
            manager.collect();
        }
        let enrollment = &mut self.enrollment;
        #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
        let protected_restore = &mut self.protected_restore;
        #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
        let protected_release = &mut self.protected_release;
        #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
        let protected_opens = &mut self.protected_opens;
        #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
        let protected_backup = &mut self.protected_backup;
        #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
        let protected_policy = &mut self.protected_policy;
        self.endpoint
            .poll_commands(
                settings.intake_profile,
                |sid| settings.accounts.get(sid).copied(),
                |command, launch| {
                    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
                    if protected_backup.running()
                        && !matches!(
                            &command,
                            Command::Status(_)
                                | Command::BackUpProtectedVault { .. }
                                | Command::BackupDestination { .. }
                                | Command::ProtectedSession { .. }
                        )
                    {
                        return crate::ipc::windows::endpoint::broker::denied(command);
                    }
                    let reply = match command {
                        Command::Status(id) => {
                            return ReplyFrame::Status(vault_protocol::wire::encode_response(
                                vault_protocol::Response {
                                    id,
                                    outcome: Ok(vault_protocol::Success::ServiceResponding),
                                },
                            ));
                        }
                        Command::BackUpProtectedVault {
                            id,
                            request: _request,
                        } => {
                            #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
                            let result = protected_backup.handle(
                                runtime,
                                settings,
                                approval_idle && queue.is_empty(),
                                id,
                                _request,
                                launch,
                            );
                            #[cfg(not(all(feature = "winfsp-pilot", mexasafe_native_workspace)))]
                            let result = Err(Refusal::Unavailable);
                            broker::restore::encode_reply(id, result)
                        }
                        Command::BackupDestination { id, vault: _vault } => {
                            #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
                            let outcome = {
                                let owner = launch.execution();
                                if settings
                                    .enrollments
                                    .contains_key(&(owner.principal, _vault))
                                {
                                    crate::host::installed::backup_destination(_vault)
                                        .map(|path| {
                                            path.map(|path| path.to_string_lossy().into_owned())
                                        })
                                        .map_err(|_| Refusal::Unavailable)
                                } else {
                                    Err(Refusal::Denied)
                                }
                            };
                            #[cfg(not(all(feature = "winfsp-pilot", mexasafe_native_workspace)))]
                            let outcome = Err(Refusal::Unavailable);
                            return ReplyFrame::BackupDestination(Box::new(
                                broker::protected_backup::encode_destination_reply(id, outcome),
                            ));
                        }
                        Command::ProtectedSession { id, vault: _vault } => {
                            #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
                            let outcome = {
                                let owner = launch.execution();
                                if settings
                                    .enrollments
                                    .contains_key(&(owner.principal, _vault))
                                    && InteractiveSession::observe_operator(&launch)
                                        .and_then(|session| session.require_current())
                                        .is_ok()
                                {
                                    protected_opens.state(runtime, _vault, owner)
                                } else {
                                    Err(Refusal::Denied)
                                }
                            };
                            #[cfg(not(all(feature = "winfsp-pilot", mexasafe_native_workspace)))]
                            let outcome = Err(Refusal::Unavailable);
                            return ReplyFrame::ProtectedSession(
                                broker::protected_session::encode_reply(id, outcome),
                            );
                        }
                        Command::StopProtectingFolder {
                            id,
                            request: _request,
                        } => {
                            #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
                            let outcome = {
                                let admitted_mount = matches!(_request.target,
                                    broker::protected_release::Target::Mounted(mount)
                                    if protected_opens.owns(mount, launch.execution()));
                                protected_release.handle(
                                    runtime,
                                    settings,
                                    id,
                                    _request,
                                    launch,
                                    admitted_mount,
                                )
                            };
                            #[cfg(not(all(feature = "winfsp-pilot", mexasafe_native_workspace)))]
                            let outcome = Err(Refusal::Unavailable);
                            broker::protected_release::encode_reply(id, outcome)
                        }
                        Command::ProtectedHistory { id, request } => {
                            use broker::protected_history::Action;
                            if let Action::Browse {
                                directory: _directory,
                                retained: _retained,
                                offset: _offset,
                            } = request.action
                            {
                                #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
                                let result = (|| {
                                    let owner = launch.execution();
                                    if !protected_opens.owns(request.mount, owner) {
                                        return Err(Refusal::Denied);
                                    }
                                    let (mount, _) = runtime
                                        .live_protected_mount(request.mount.session)
                                        .ok_or(Refusal::Denied)?;
                                    mount
                                        .history_contents(owner, _directory, _retained, _offset)
                                        .map_err(protected_restore::review_refusal)
                                })();
                                #[cfg(not(all(
                                    feature = "winfsp-pilot",
                                    mexasafe_native_workspace
                                )))]
                                let result = Err(Refusal::Unavailable);
                                return ReplyFrame::HistoryContents(
                                    broker::protected_history::encode_contents(id, result),
                                );
                            }
                            if let Action::List {
                                path: _path,
                                before: _before,
                            } = request.action
                            {
                                #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
                                let page = (|| {
                                    let owner = launch.execution();
                                    if !protected_opens.owns(request.mount, owner) {
                                        return Err(Refusal::Denied);
                                    }
                                    let (mount, _) = runtime
                                        .live_protected_mount(request.mount.session)
                                        .ok_or(Refusal::Denied)?;
                                    mount
                                        .file_history(owner, _path, _before)
                                        .map_err(protected_restore::review_refusal)
                                })();
                                #[cfg(not(all(
                                    feature = "winfsp-pilot",
                                    mexasafe_native_workspace
                                )))]
                                let page = Err(Refusal::Unavailable);
                                return ReplyFrame::ProtectedHistory(Box::new(
                                    broker::protected_history::encode_page(id, page),
                                ));
                            }
                            #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
                            let outcome = if protected_opens.owns(request.mount, launch.execution())
                                || matches!(request.action, Action::Status(_))
                            {
                                protected_restore.handle(
                                    runtime,
                                    settings,
                                    request.mount,
                                    id,
                                    request.action,
                                    launch,
                                )
                            } else {
                                Err(Refusal::Denied)
                            };
                            #[cfg(not(all(feature = "winfsp-pilot", mexasafe_native_workspace)))]
                            let outcome = Err(Refusal::Unavailable);
                            broker::restore::encode_reply(id, outcome)
                        }
                        Command::Open(open) => broker::encode_reply(Reply {
                            id: open.id,
                            outcome: register(
                                runtime,
                                settings,
                                queue,
                                directory_open,
                                broker::ApplicationOpen {
                                    open,
                                    profile: None,
                                    resume_checkpoint: false,
                                },
                                launch,
                            ),
                        }),
                        Command::ApplicationOpen(request) => {
                            let owner = launch.execution();
                            let outcome =
                                register(runtime, settings, queue, directory_open, request, launch);
                            track_open(receipts, owner, request.open.id, outcome);
                            broker::encode_application_open_reply(Reply {
                                id: request.open.id,
                                outcome,
                            })
                        }
                        Command::SharedView(request) => {
                            let owner = launch.execution();
                            let outcome = register_shared_view(
                                runtime.authority(),
                                settings,
                                queue,
                                request,
                                launch,
                            );
                            if let Ok(session) = outcome {
                                shared_opens.insert(
                                    session,
                                    TrackedOpen {
                                        receipt: OpenReceipt {
                                            request: request.id,
                                            session,
                                        },
                                        owner,
                                        cancel_active: true,
                                    },
                                );
                            }
                            broker::encode_shared_view_reply(Reply {
                                id: request.id,
                                outcome,
                            })
                        }
                        Command::ProtectedHosting {
                            id,
                            request: _request,
                        } => {
                            #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
                            let result = InteractiveSession::observe_operator(&launch)
                                .and_then(|interactive| interactive.require_current())
                                .map_err(|_| Refusal::Denied)
                                .and_then(|()| {
                                    runtime.shared_sources().control_protected(
                                        runtime.authority(),
                                        launch.execution(),
                                        _request,
                                    )
                                });
                            #[cfg(not(all(feature = "winfsp-pilot", mexasafe_native_workspace)))]
                            let result = Err(Refusal::Unavailable);
                            broker::protected_hosting::encode_reply(id, result)
                        }
                        Command::ProtectedShareSource {
                            id,
                            request: _request,
                        } => {
                            #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
                            let result = (|| {
                                let owner = launch.execution();
                                if !protected_opens.owns(_request.mount, owner) {
                                    return Err(Refusal::Denied);
                                }
                                let (mount, interactive) = runtime
                                    .live_protected_mount(_request.mount.session)
                                    .ok_or(Refusal::Denied)?;
                                let resource = mount
                                    .share_source_resource(owner, _request.path)
                                    .map_err(protected_restore::review_refusal)?;
                                interactive.require_current().map_err(|_| Refusal::Denied)?;
                                Ok(resource)
                            })();
                            #[cfg(not(all(feature = "winfsp-pilot", mexasafe_native_workspace)))]
                            let result = Err(Refusal::Unavailable);
                            broker::protected_hosting::encode_source_reply(id, result)
                        }
                        Command::HostedConnections { id, request } => {
                            let owner = launch.execution();
                            let configured = settings
                                .catalog
                                .as_ref()
                                .and_then(|catalog| {
                                    catalog
                                        .hosted_share_owners
                                        .get(&(request.vault, request.resource))
                                })
                                .is_some_and(|&(principal, _)| principal == owner.principal);
                            let outcome = if configured {
                                runtime
                                    .authority()
                                    .live_hosted_connections(owner, request)
                                    .map_err(|error| match error {
                                        crate::coordinator::Error::Denied(_) => Refusal::Denied,
                                        _ => Refusal::Unavailable,
                                    })
                            } else {
                                Err(Refusal::Denied)
                            };
                            broker::share_recipients::encode_connections(id, outcome)
                        }
                        Command::HostSnapshot(open) => {
                            let owner = ExecutionIdentity {
                                profile: HOST_SNAPSHOT_PROFILE,
                                ..launch.execution()
                            };
                            let scope = HostingScope::from_request(owner, open);
                            let outcome = match hosting.entry(scope) {
                                std::collections::btree_map::Entry::Occupied(entry) => {
                                    if entry.get().receipt.request == open.id {
                                        Ok(entry.get().receipt.session)
                                    } else {
                                        Err(Refusal::Unavailable)
                                    }
                                }
                                std::collections::btree_map::Entry::Vacant(entry) => {
                                    register_host_snapshot(runtime, settings, queue, open, launch)
                                        .inspect(|&session| {
                                            entry.insert(TrackedOpen {
                                                receipt: OpenReceipt {
                                                    request: open.id,
                                                    session,
                                                },
                                                owner,
                                                cancel_active: true,
                                            });
                                        })
                                }
                            };
                            broker::encode_host_snapshot_reply(Reply {
                                id: open.id,
                                outcome,
                            })
                        }
                        Command::HostSnapshotControl { open, stop } => {
                            let scope = HostingScope::from_request(launch.execution(), open);
                            let outcome = control_host_snapshot(
                                runtime,
                                queue,
                                scope,
                                hosting.get(&scope),
                                stop,
                            );
                            broker::encode_open_status_reply(open.id, outcome)
                        }
                        Command::MetadataOpen(request) => {
                            let owner = launch.execution();
                            let outcome = register_metadata(
                                runtime,
                                settings,
                                queue,
                                directory_open,
                                request,
                                launch,
                            );
                            track_open(receipts, owner, request.id, outcome);
                            broker::encode_metadata_open_reply(Reply {
                                id: request.id,
                                outcome,
                            })
                        }
                        #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
                        Command::ExplorerFolderOpen(request)
                            if request.resources.is_empty()
                                && settings
                                    .protected_mount_paths
                                    .keys()
                                    .any(|(vault, _)| *vault == request.vault) =>
                        {
                            let outcome = protected_folder::register_default(
                                runtime.authority(),
                                settings,
                                queue,
                                protected_opens,
                                request,
                                &launch,
                            );
                            track_open(receipts, launch.execution(), request.id, outcome);
                            broker::encode_folder_open_reply(Reply {
                                id: request.id,
                                outcome,
                            })
                        }
                        Command::FolderOpen(request) | Command::ExplorerFolderOpen(request) => {
                            let owner = launch.execution();
                            let explorer = matches!(command, Command::ExplorerFolderOpen(_));
                            let outcome = (|| {
                                let dedicated = if explorer {
                                    explorer_dedicated_batch(
                                        runtime.authority(),
                                        settings,
                                        launch.execution().principal,
                                        request,
                                    )?
                                } else {
                                    None
                                };
                                if request.resources.is_empty() && dedicated.is_none() {
                                    return Err(Refusal::Denied);
                                }
                                let root = if explorer && dedicated.is_none() {
                                    explorer_root_selection(
                                        runtime.authority(),
                                        settings,
                                        directory_discovery,
                                        &launch,
                                        request,
                                    )
                                } else {
                                    None
                                };
                                let (request, migration) = match (&dedicated, &root) {
                                    (Some(resources), _) => (
                                        FolderOpen {
                                            resources,
                                            ..request
                                        },
                                        None,
                                    ),
                                    (_, Some((directory, resources, profile))) => (
                                        FolderOpen {
                                            resources,
                                            profile: Some(*profile),
                                            ..request
                                        },
                                        Some(*directory),
                                    ),
                                    _ => (request, None),
                                };
                                register_folder(
                                    runtime,
                                    settings,
                                    queue,
                                    directory_open,
                                    request,
                                    &launch,
                                    FolderOpenContext {
                                        explorer,
                                        migration,
                                        ..FolderOpenContext::default()
                                    },
                                )
                            })();
                            track_open(receipts, owner, request.id, outcome);
                            broker::encode_folder_open_reply(Reply {
                                id: request.id,
                                outcome,
                            })
                        }
                        Command::UnlockProtectedFolder(request) => {
                            #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
                            let outcome = match protected_folder::register(
                                runtime.authority(),
                                settings,
                                queue,
                                protected_opens,
                                request,
                                &launch,
                            ) {
                                Err(protected_folder::IntakeError::StillLocking) => {
                                    return ReplyFrame::Standard(
                                        broker::protected_session::encode_still_locking(request.id),
                                    );
                                }
                                result => result.map_err(protected_folder::IntakeError::refusal),
                            };
                            #[cfg(not(all(feature = "winfsp-pilot", mexasafe_native_workspace)))]
                            let outcome = Err(Refusal::Unavailable);
                            track_open(receipts, launch.execution(), request.id, outcome);
                            broker::encode_migrated_folder_open_reply(Reply {
                                id: request.id,
                                outcome,
                            })
                        }
                        #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
                        Command::ScopedExplorerMigratedFolderOpen(request)
                            if settings
                                .protected_mount_paths
                                .contains_key(&(request.vault, request.collection)) =>
                        {
                            let outcome = protected_folder::register(
                                runtime.authority(),
                                settings,
                                queue,
                                protected_opens,
                                request,
                                &launch,
                            )
                            .map_err(protected_folder::IntakeError::refusal);
                            track_open(receipts, launch.execution(), request.id, outcome);
                            broker::encode_migrated_folder_open_reply(Reply {
                                id: request.id,
                                outcome,
                            })
                        }
                        Command::MigratedFolderOpen(request)
                        | Command::ExplorerMigratedFolderOpen(request)
                        | Command::ScopedExplorerMigratedFolderOpen(request) => {
                            #[cfg(test)]
                            let trace =
                                matches!(command, Command::ScopedExplorerMigratedFolderOpen(_))
                                    && super::installed::folder_first_fixture_root().is_some();
                            #[cfg(test)]
                            if trace {
                                super::audit_events::record_office_fixture_stage(
                                    request.id.0,
                                    "scoped Explorer intake entered",
                                );
                            }
                            let owner = launch.execution();
                            let directory = MigratedDirectory {
                                collection: request.collection,
                                anchor: request.anchor,
                                depth: None,
                            };
                            let outcome = select_migrated_batch(
                                runtime.authority(),
                                settings,
                                directory_discovery,
                                &launch,
                                FolderOpen {
                                    id: request.id,
                                    vault: request.vault,
                                    profile: request.profile,
                                    resources: &[],
                                },
                                directory,
                                None,
                            )
                            .and_then(|selection| selection.ok_or(Refusal::Unavailable))
                            .and_then(|(resources, profile)| {
                                register_folder(
                                    runtime,
                                    settings,
                                    queue,
                                    directory_open,
                                    FolderOpen {
                                        id: request.id,
                                        vault: request.vault,
                                        profile: Some(profile),
                                        resources: &resources,
                                    },
                                    &launch,
                                    FolderOpenContext {
                                        migration: Some(directory),
                                        explorer: matches!(
                                            command,
                                            Command::ExplorerMigratedFolderOpen(_)
                                                | Command::ScopedExplorerMigratedFolderOpen(_)
                                        ),
                                        scoped_explorer: matches!(
                                            command,
                                            Command::ScopedExplorerMigratedFolderOpen(_)
                                        ),
                                        ..FolderOpenContext::default()
                                    },
                                )
                            });
                            track_open(receipts, owner, request.id, outcome);
                            #[cfg(test)]
                            if trace {
                                super::audit_events::record_office_fixture_stage(
                                    request.id.0,
                                    &format!("scoped Explorer intake reply: {outcome:?}"),
                                );
                            }
                            broker::encode_migrated_folder_open_reply(Reply {
                                id: request.id,
                                outcome,
                            })
                        }
                        Command::Activity { id, vault, filter } => {
                            let result = activity.handle(
                                runtime.authority(),
                                settings,
                                &launch,
                                vault,
                                id,
                                filter,
                            );
                            return ReplyFrame::Activity(broker::activity::encode_reply(
                                id, result,
                            ));
                        }
                        Command::AuditDelivery { id, vault } => {
                            let result =
                                domain_review::require_review(runtime.authority(), &launch, vault)
                                    .map(|_| {
                                        broker::activity::Reply::Delivery(
                                            audit_delivery.status(vault, Instant::now()),
                                        )
                                    });
                            return ReplyFrame::Activity(broker::activity::encode_reply(
                                id, result,
                            ));
                        }
                        Command::DomainReview { id, request } => {
                            let result = domain_review::require_review(
                                runtime.authority(),
                                &launch,
                                request.vault,
                            )
                            .and_then(|_| {
                                domain_review::page(runtime.authority(), settings, request)
                            });
                            return ReplyFrame::DomainReview(Box::new(
                                request.encode_reply(id, result),
                            ));
                        }
                        Command::ManagedReview { id, request } => {
                            let result = managed_review.page(
                                runtime.authority(),
                                settings,
                                &launch,
                                id,
                                request,
                            );
                            return ReplyFrame::ManagedReview(request.encode_reply(id, result));
                        }
                        Command::PolicyRevision { id, vault } => {
                            let result =
                                domain_review::require_review(runtime.authority(), &launch, vault)
                                    .and_then(|_| {
                                        domain_review::revision(
                                            runtime.authority(),
                                            settings,
                                            vault,
                                        )
                                    });
                            return ReplyFrame::PolicyRevision(
                                broker::domain_review::encode_revision_reply(id, vault, result),
                            );
                        }
                        Command::LockSignIn(id) => {
                            let caller = launch.execution();
                            let outcome = InteractiveSession::observe_operator(&launch)
                                .and_then(|interactive| interactive.require_current())
                                .map_err(|_| Refusal::Denied)
                                .and_then(|()| {
                                    managed_review.cancel(caller);
                                    PendingIntake {
                                        queue,
                                        shared_browse,
                                        share_recipients,
                                        directory_open,
                                        directory_discovery,
                                        exports,
                                        file_copies,
                                        associations: associations.as_ref(),
                                        enrollment: enrollment.as_mut(),
                                    }
                                    .cancel(IntakeScope::SignIn(caller));
                                    #[cfg(all(
                                        feature = "winfsp-pilot",
                                        mexasafe_native_workspace
                                    ))]
                                    let saving = runtime.begin_folder_lock(caller);
                                    #[cfg(not(all(
                                        feature = "winfsp-pilot",
                                        mexasafe_native_workspace
                                    )))]
                                    let saving = [];
                                    #[cfg(all(
                                        feature = "winfsp-pilot",
                                        mexasafe_native_workspace
                                    ))]
                                    protected_opens.lock(&saving);
                                    runtime
                                        .authority()
                                        .lock_sign_in(caller, &saving)
                                        .map_err(|_| Refusal::Unavailable)
                                });
                            broker::encode_lock_sign_in_reply(id, outcome)
                        }
                        Command::MigratedFolderCheck(request) => {
                            let outcome = check_migrated_folder(
                                runtime.authority(),
                                settings,
                                directory_discovery,
                                launch,
                                request,
                            );
                            broker::encode_migrated_folder_check_reply(request.id, outcome)
                        }
                        Command::WorkspaceHandoffProfiles(request) => {
                            let outcome = discover_workspace_handoff(
                                runtime,
                                settings,
                                receipts,
                                launch.execution(),
                                request,
                            );
                            return ReplyFrame::HandoffProfiles(Box::new(
                                broker::profiles::encode_workspace_handoff_reply(
                                    request.id, outcome,
                                ),
                            ));
                        }
                        Command::WorkspaceHandoff(request) => {
                            let owner = launch.execution();
                            let outcome = request_workspace_handoff(
                                runtime, settings, queue, receipts, owner, request,
                            );
                            track_open(receipts, owner, request.id, outcome);
                            broker::encode_workspace_handoff_reply(Reply {
                                id: request.id,
                                outcome,
                            })
                        }
                        Command::ObserveOpen { id, receipt } => {
                            let owner = launch.execution();
                            let result = receipts
                                .iter()
                                .find(|open| open.matches(receipt, owner))
                                .ok_or(Refusal::Denied)
                                .and_then(|_| {
                                    runtime
                                        .authority()
                                        .observed_launcher_open(receipt.session)
                                        .map_err(|_| Refusal::Unavailable)
                                });
                            return ReplyFrame::OpenObservation(broker::encode_open_observation(
                                id, result,
                            ));
                        }
                        Command::OpenLastSave { id, receipt } => {
                            let owner = launch.execution();
                            let outcome = receipts
                                .iter()
                                .find(|open| open.matches(receipt, owner))
                                .ok_or(Refusal::Denied)
                                .and_then(|_| {
                                    runtime
                                        .authority()
                                        .last_open_save(receipt.session)
                                        .map_err(|_| Refusal::Unavailable)
                                });
                            broker::encode_open_last_save_reply(id, outcome)
                        }
                        Command::LockOpen { id, receipt } => {
                            let owner = launch.execution();
                            let outcome = (|| {
                                if !receipts.iter().any(|open| open.matches(receipt, owner)) {
                                    return Err(Refusal::Denied);
                                }
                                InteractiveSession::observe(owner.windows_session)
                                    .and_then(|interactive| interactive.require_current())
                                    .map_err(|_| Refusal::Denied)?;
                                runtime
                                    .authority()
                                    .lock_open(receipt.session)
                                    .map_err(|error| match error {
                                        coordinator::Error::Denied(_) => Refusal::Denied,
                                        _ => Refusal::Unavailable,
                                    })
                            })();
                            broker::encode_lock_open_reply(id, outcome)
                        }
                        Command::OpenStatus { id, receipt }
                        | Command::CancelOpen { id, receipt } => {
                            let owner = launch.execution();
                            let authorized = receipts
                                .iter()
                                .chain(hosting.values())
                                .chain(shared_opens.values())
                                .find(|open| open.matches(receipt, owner))
                                .ok_or(Refusal::Denied);
                            if matches!(command, Command::CancelOpen { .. }) {
                                let outcome = authorized.and_then(|tracked| {
                                    let authority = runtime.authority();
                                    if !authority
                                        .tracks_session(receipt.session)
                                        .map_err(|_| Refusal::Unavailable)?
                                    {
                                        return Ok(OpenCancellation::NoLongerPending);
                                    }
                                    if tracked.cancel_active {
                                        authority.cancel_active_open(receipt.session)
                                    } else {
                                        authority.cancel_pending_open(receipt.session)
                                    }
                                    .map_err(|_| Refusal::Unavailable)
                                });
                                if outcome == Ok(OpenCancellation::Canceled) {
                                    queue.retain(|job| match job {
                                        Job::Open(open) => open.attempt.session != receipt.session,
                                        #[cfg(all(
                                            feature = "winfsp-pilot",
                                            mexasafe_native_workspace
                                        ))]
                                        Job::ProtectedFolder(open) => {
                                            open.attempt.session != receipt.session
                                        }
                                        #[cfg(all(
                                            feature = "winfsp-pilot",
                                            mexasafe_native_workspace
                                        ))]
                                        Job::ProtectedShared(open) => {
                                            open.attempt.session != receipt.session
                                        }
                                        Job::SharedView(open) => {
                                            open.attempt.session != receipt.session
                                        }
                                        Job::Hosting(open) => {
                                            open.attempt.session != receipt.session
                                        }
                                        Job::Export(_) => true,
                                    });
                                    if directory_open
                                        .as_ref()
                                        .is_some_and(|open| open.attempt.session == receipt.session)
                                    {
                                        directory_open.take();
                                    }
                                }
                                broker::encode_cancel_open_reply(id, outcome)
                            } else {
                                broker::encode_open_status_reply(
                                    id,
                                    authorized.and_then(|_| {
                                        runtime
                                            .open_state(receipt.session)
                                            .map_err(|_| Refusal::Unavailable)
                                    }),
                                )
                            }
                        }
                        Command::LocalVaults { id, after } => {
                            let outcome = discover_local_vaults(
                                runtime.authority(),
                                settings,
                                launch.execution().principal,
                                after,
                            );
                            return ReplyFrame::Catalog(Box::new(broker::catalog::encode_reply(
                                id, outcome,
                            )));
                        }
                        Command::ShareRecipients { id, request } => {
                            let outcome = share_recipients.page(
                                runtime.authority(),
                                settings,
                                &launch,
                                request,
                            );
                            return ReplyFrame::Catalog(Box::new(
                                broker::share_recipients::encode_reply(id, outcome),
                            ));
                        }
                        Command::SetupCollections { id, request } => {
                            let outcome = discover_setup_collections(
                                runtime.authority(),
                                settings,
                                launch.execution().principal,
                                request,
                            );
                            return ReplyFrame::Catalog(Box::new(
                                request.kind.encode_reply(id, outcome),
                            ));
                        }
                        Command::ProtectedPolicy {
                            id,
                            request: _request,
                        } => {
                            #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
                            let outcome = discover_protected_policy(
                                runtime.authority(),
                                settings,
                                launch.execution().principal,
                                _request,
                            );
                            #[cfg(not(all(feature = "winfsp-pilot", mexasafe_native_workspace)))]
                            let outcome = Err(Refusal::Unavailable);
                            return ReplyFrame::ProtectedPolicy(Box::new(
                                broker::protected_policy::encode_reply(id, outcome),
                            ));
                        }
                        Command::ProtectedPolicyEdit {
                            id,
                            request: _request,
                        } => {
                            #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
                            let outcome =
                                protected_policy.handle(runtime, settings, id, _request, launch);
                            #[cfg(not(all(feature = "winfsp-pilot", mexasafe_native_workspace)))]
                            let outcome = Err(Refusal::Unavailable);
                            broker::restore::encode_reply(id, outcome)
                        }
                        Command::AppReview { id, request } => {
                            let outcome = app_review::handle(
                                runtime.authority(),
                                settings,
                                id,
                                launch.execution().principal,
                                request,
                            );
                            return ReplyFrame::AppReview(Box::new(
                                broker::app_review::encode_reply(id, outcome),
                            ));
                        }
                        Command::Resources { id, request }
                        | Command::MetadataResources { id, request } => {
                            let metadata = matches!(command, Command::MetadataResources { .. });
                            let outcome = discover_resources(
                                runtime.authority(),
                                settings,
                                directory_discovery,
                                launch,
                                request,
                                metadata,
                            );
                            let reply = if metadata {
                                broker::resources::encode_metadata_reply(id, outcome)
                            } else {
                                broker::resources::encode_reply(id, outcome)
                            };
                            return ReplyFrame::Resources(Box::new(reply));
                        }
                        Command::DatabaseResources {
                            id,
                            request,
                            access,
                        } => {
                            let outcome = discover_databases(
                                runtime.authority(),
                                settings,
                                launch,
                                request,
                                access,
                            );
                            return ReplyFrame::Resources(Box::new(
                                broker::resources::encode_database_reply(id, outcome),
                            ));
                        }
                        Command::Profiles { id, request }
                        | Command::MetadataProfiles { id, request } => {
                            let lookup = if matches!(command, Command::MetadataProfiles { .. }) {
                                ProfileLookup::Metadata
                            } else {
                                ProfileLookup::Application
                            };
                            let page = discover_profiles(
                                runtime.authority(),
                                settings,
                                directory_discovery,
                                launch,
                                request,
                                lookup,
                            );
                            let reply = if matches!(lookup, ProfileLookup::Metadata) {
                                broker::profiles::encode_metadata_reply(id, page)
                            } else {
                                broker::profiles::encode_reply(id, page)
                            };
                            return ReplyFrame::Profiles(Box::new(reply));
                        }
                        Command::SharedProfiles { id, request } => {
                            let owner = launch.execution();
                            let host_edit = shared_browse.permits_edit(
                                settings,
                                runtime.authority(),
                                owner,
                                request.vault,
                                request.resource,
                            );
                            let page = discover_shared_profiles(
                                runtime.authority(),
                                settings,
                                owner.principal,
                                request,
                                host_edit,
                            );
                            return ReplyFrame::Profiles(Box::new(
                                broker::profiles::encode_shared_reply(id, page),
                            ));
                        }
                        Command::SharedBrowse { id, request } => {
                            let reply = shared_browse.handle(
                                settings,
                                runtime.shared_authority(),
                                id,
                                request,
                                launch,
                            );
                            return ReplyFrame::SharedBrowse(Box::new(
                                broker::shared_browse::encode_reply(id, reply),
                            ));
                        }
                        Command::DatabaseOpen(open) => {
                            let owner = launch.execution();
                            let outcome = register_database(
                                runtime.authority(),
                                settings,
                                queue,
                                open,
                                launch,
                            );
                            track_open(receipts, owner, open.id, outcome);
                            broker::encode_database_open_reply(Reply {
                                id: open.id,
                                outcome,
                            })
                        }
                        Command::Association { id, command } => broker::encode_association_reply(
                            id,
                            associations
                                .as_mut()
                                .ok_or(Refusal::Denied)
                                .and_then(|manager| {
                                    manager.handle(
                                        id,
                                        command,
                                        launch,
                                        &settings.enrollments,
                                        runtime.authority().now(),
                                    )
                                }),
                        ),
                        Command::Enrollment { id, command } => broker::enrollment::encode_reply(
                            id,
                            enrollment
                                .as_mut()
                                .ok_or(Refusal::Denied)
                                .and_then(|manager| {
                                    manager.handle(
                                        runtime.shared_authority(),
                                        settings,
                                        id,
                                        command,
                                        launch,
                                    )
                                }),
                        ),
                        Command::Recovery { id, command } => broker::recovery::encode_reply(
                            id,
                            enrollment
                                .as_mut()
                                .ok_or(Refusal::Denied)
                                .and_then(|manager| {
                                    manager.handle_recovery(
                                        runtime.shared_authority(),
                                        id,
                                        command,
                                        launch,
                                    )
                                }),
                        ),
                        Command::FileCopy { id, command } => broker::file_copy::encode_reply(
                            id,
                            file_copies.handle(
                                settings,
                                runtime.shared_authority(),
                                id,
                                command,
                                launch,
                            ),
                        ),
                        Command::Import {
                            id,
                            command: request,
                        }
                        | Command::Migration {
                            id,
                            command: request,
                        }
                        | Command::SqliteSetup {
                            id,
                            command: request,
                        }
                        | Command::PostgresSetup {
                            id,
                            command: request,
                        }
                        | Command::SqlServerSetup {
                            id,
                            command: request,
                        }
                        | Command::DedicatedRootSetup {
                            id,
                            command: request,
                        } => {
                            let kind = match command {
                                Command::SqliteSetup { .. } => broker::import::Kind::Sqlite,
                                Command::PostgresSetup { .. } => broker::import::Kind::Postgres,
                                Command::SqlServerSetup { .. } => broker::import::Kind::SqlServer,
                                Command::DedicatedRootSetup { .. } => {
                                    broker::import::Kind::DedicatedRoot
                                }
                                Command::Migration { .. } => broker::import::Kind::Folder,
                                _ => broker::import::Kind::Document,
                            };
                            broker::import::encode_setup_reply(
                                kind,
                                id,
                                enrollment
                                    .as_mut()
                                    .ok_or(Refusal::Denied)
                                    .and_then(|manager| {
                                        manager.handle_import(
                                            runtime.shared_authority(),
                                            id,
                                            kind,
                                            request,
                                            launch,
                                            #[cfg(test)]
                                            settings.folder.as_ref().and_then(|provider| {
                                                provider.software_authenticator.clone()
                                            }),
                                        )
                                    }),
                            )
                        }
                        Command::Export { id, command } => broker::export::encode_reply(
                            id,
                            exports.handle(
                                settings,
                                queue,
                                runtime.authority().now(),
                                id,
                                command,
                                launch,
                            ),
                        ),
                        Command::Restore { id, command } => broker::restore::encode_reply(
                            id,
                            enrollment
                                .as_mut()
                                .ok_or(Refusal::Denied)
                                .and_then(|manager| {
                                    manager.handle_restore(
                                        runtime.shared_authority(),
                                        settings,
                                        id,
                                        command,
                                        launch,
                                    )
                                }),
                        ),
                        Command::Delete { id, command } => broker::delete::encode_reply(
                            id,
                            enrollment
                                .as_mut()
                                .ok_or(Refusal::Denied)
                                .and_then(|manager| {
                                    manager.handle_delete(
                                        runtime.shared_authority(),
                                        settings,
                                        id,
                                        command,
                                        launch,
                                    )
                                }),
                        ),
                        Command::Inventory { id, command } => {
                            return ReplyFrame::Inventory(broker::inventory::encode_reply(
                                id,
                                enrollment
                                    .as_mut()
                                    .ok_or(Refusal::Denied)
                                    .and_then(|manager| {
                                        manager.handle_inventory(id, command, launch)
                                    }),
                            ));
                        }
                        Command::Share { id, command } => broker::share::encode_reply(
                            id,
                            enrollment
                                .as_mut()
                                .ok_or(Refusal::Denied)
                                .and_then(|manager| {
                                    manager.handle_share(
                                        runtime.shared_authority(),
                                        id,
                                        command,
                                        launch,
                                    )
                                }),
                        ),
                        Command::InventoryReport { id, command } => {
                            let report =
                                enrollment
                                    .as_ref()
                                    .ok_or(Refusal::Denied)
                                    .and_then(|manager| {
                                        manager.inventory_report(command.ticket, &launch)
                                    });
                            return ReplyFrame::InventoryReport(Box::new(
                                broker::inventory::encode_report_reply(id, command, report),
                            ));
                        }
                    };
                    ReplyFrame::Standard(reply)
                },
            )
            .map_err(|error| fault_with_detail("broker endpoint poll", error))?;
        if queue.len() < QUEUE_CAPACITY
            && let Some(intake) = runtime.next_handoff()
            && let Some((launch, interactive)) = runtime.handoff_launch(&intake.submission)
        {
            let submission = intake.submission;
            let open = Open {
                id: submission.id,
                vault: submission.target.vault,
                resource: submission.target.resource,
                mode: submission.request.mode,
            };
            let _ = queue_document(
                runtime.authority(),
                settings,
                queue,
                open,
                launch,
                DocumentPurpose::Handoff(submission, interactive, intake.deadline),
                None,
            );
        }
        if let Some(intake) = runtime.next_metadata_command() {
            handle_metadata_command(
                runtime,
                settings,
                queue,
                receipts,
                directory_open,
                directory_discovery,
                exports,
                &mut self.retention,
                enrollment.as_mut(),
                intake,
            );
        }
        #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
        if self.protected_backup.running() {
            return Ok(());
        }
        if self.in_flight.is_none() && !self.exports.running() {
            self.start_due_collection_review(runtime)?;
            if self.in_flight.is_none() {
                self.start_due_renewal(runtime)?;
            }
            if self.in_flight.is_none() {
                self.start_next(runtime)?;
            }
        }
        Ok(())
    }

    fn collect(&mut self, runtime: &mut Runtime) -> io::Result<()> {
        if !self
            .in_flight
            .as_ref()
            .is_some_and(|(_, task)| task.is_finished())
        {
            return Ok(());
        }
        let (session, task) = self.in_flight.take().ok_or_else(fault)?;
        let prepared = task.join().map_err(|panic| {
            fault_with_detail(
                "approval worker panicked",
                panic
                    .downcast_ref::<&str>()
                    .copied()
                    .or_else(|| panic.downcast_ref::<String>().map(String::as_str)),
            )
        })?;
        match prepared {
            #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
            Ok(PreparedWorker::ProtectedFolder(approved)) => {
                if approved
                    .activate(runtime, &self.configuration.workspace_parent)
                    .is_err()
                {
                    revoke(
                        runtime.authority(),
                        session,
                        RevokeReason::WorkspaceUnavailable,
                    )?;
                }
            }
            #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
            Ok(PreparedWorker::ProtectedShared(mount, interactive)) => {
                if runtime
                    .attach_protected_share(session, *mount, interactive)
                    .is_err()
                {
                    revoke(
                        runtime.authority(),
                        session,
                        RevokeReason::WorkspaceUnavailable,
                    )?;
                }
            }
            Ok(PreparedWorker::App(ready, approval, interactive)) => {
                if runtime
                    .attach_ready(session, ready, interactive, approval)
                    .is_err()
                {
                    revoke(runtime.authority(), session, RevokeReason::IsolationFailed)?;
                }
            }
            Ok(PreparedWorker::Hosting(approval, interactive)) => {
                if runtime
                    .attach_hosting(session, approval, interactive)
                    .is_err()
                {
                    revoke(runtime.authority(), session, RevokeReason::IsolationFailed)?;
                }
            }
            Ok(PreparedWorker::Workspace(child, approval, interactive, launch)) => {
                let profile = child.execution().profile;
                if let Err(error) =
                    runtime.attach_named_workspace(child, interactive, approval, launch)
                {
                    #[cfg(test)]
                    if super::installed::folder_first_fixture_root().is_some() {
                        super::audit_events::record_office_fixture_stage(
                            session.0,
                            &format!("workspace attachment failed: {error:?}"),
                        );
                    }
                    workspace_attach_failure(profile, session, error);
                    revoke(
                        runtime.authority(),
                        session,
                        RevokeReason::ApplicationLaunchFailed,
                    )?;
                }
            }
            Ok(PreparedWorker::SharedWorkspace(child, workspace, interactive, volume)) => {
                if runtime
                    .attach_shared_workspace(child, interactive, workspace, volume)
                    .is_err()
                {
                    revoke(
                        runtime.authority(),
                        session,
                        RevokeReason::ApplicationLaunchFailed,
                    )?;
                }
            }
            Ok(PreparedWorker::RenewalFinished) => {}
            Ok(PreparedWorker::CollectionReviewFinished) => {}
            Err(reason) => revoke(runtime.authority(), session, reason)?,
        }
        Ok(())
    }

    fn start_due_collection_review(&mut self, runtime: &Runtime) -> io::Result<()> {
        let Some(provider) = &self.configuration.renewal else {
            return Ok(());
        };
        for (session, launch, interactive) in runtime.renewal_workers() {
            let attempt = match runtime.authority().begin_collection_review(
                session,
                launch.execution(),
                APPROVAL_MS,
            ) {
                Ok(Some(attempt)) => attempt,
                Ok(None) | Err(coordinator::Error::Denied(_)) => continue,
                Err(error) => return Err(fault_with_detail("collection save review", error)),
            };
            let authority = runtime.shared_authority();
            let provider = Arc::clone(provider);
            let Ok(launch) = launch.for_profile(provider.prompt_profile) else {
                runtime.authority().decline_collection_review(&attempt);
                continue;
            };
            let Some(retry) = runtime.collection_save_retry(session) else {
                runtime.authority().decline_collection_review(&attempt);
                continue;
            };
            let Ok(desktop) = runtime.credential_desktop(session) else {
                runtime.authority().decline_collection_review(&attempt);
                continue;
            };
            let pending = attempt.clone();
            let task = thread::Builder::new()
                .name("mexasafe-collection-review".into())
                .spawn(move || {
                    if provider
                        .review_collection_save(
                            &authority,
                            launch,
                            &interactive,
                            &pending,
                            desktop.as_ref(),
                        )
                        .is_err()
                    {
                        authority.decline_collection_review(&pending);
                    } else {
                        let deadline = Instant::now()
                            + Duration::from_millis(
                                pending.deadline.saturating_sub(authority.now()),
                            );
                        let result = retry(deadline, &|| interactive.require_current().is_ok());
                        #[cfg(test)]
                        if super::installed::folder_first_fixture_root().is_some_and(|root| {
                            root.join("enable-collection-save-review-fixture").is_file()
                        }) {
                            super::audit_events::record_office_fixture_stage(
                                session.0,
                                if result.is_ok() {
                                    "mounted collection save retry completed"
                                } else {
                                    "mounted collection save retry failed"
                                },
                            );
                        }
                        let _ = result;
                    }
                    Ok(PreparedWorker::CollectionReviewFinished)
                });
            match task {
                Ok(task) => self.in_flight = Some((session, task)),
                Err(_) => runtime.authority().decline_collection_review(&attempt),
            }
            break;
        }
        Ok(())
    }

    fn start_due_renewal(&mut self, runtime: &Runtime) -> io::Result<()> {
        let Some(provider) = &self.configuration.renewal else {
            return Ok(());
        };
        for (session, launch, interactive) in runtime.renewal_workers() {
            let Some(renewal) = runtime
                .authority()
                .begin_due_document_renewal(
                    session,
                    launch.execution(),
                    APPROVAL_MS,
                    SESSION_MS,
                    DIRECTORY_DOCUMENT_MS,
                    SESSION_MS,
                )
                .map_err(|error| fault_with_detail("document renewal", error))?
            else {
                // ADR 0766 stage 3: a folder session approved with app access
                // renews once for itself and its child app sessions.
                let Some(folder) = runtime
                    .authority()
                    .begin_due_folder_renewal(session, launch.execution(), APPROVAL_MS, SESSION_MS)
                    .map_err(|error| fault_with_detail("folder renewal", error))?
                else {
                    continue;
                };
                let attempt = folder.attempt;
                let Ok(prompt_launch) = launch.for_profile(provider.prompt_profile) else {
                    return revoke(runtime.authority(), session, RevokeReason::IsolationFailed);
                };
                let Ok(desktop) = runtime.folder_credential_desktop(session) else {
                    return revoke(runtime.authority(), session, RevokeReason::IsolationFailed);
                };
                let authority = runtime.shared_authority();
                let provider = Arc::clone(provider);
                let task = thread::Builder::new()
                    .name("mexasafe-folder-renewal".into())
                    .spawn(move || {
                        if provider
                            .renew_folder(
                                &authority,
                                (prompt_launch, desktop.as_ref()),
                                interactive,
                                folder,
                            )
                            .is_err()
                        {
                            let _ = authority.fail_renewal(session, attempt);
                        }
                        Ok(PreparedWorker::RenewalFinished)
                    });
                match task {
                    Ok(task) => self.in_flight = Some((session, task)),
                    Err(_) => revoke(runtime.authority(), session, RevokeReason::IsolationFailed)?,
                }
                break;
            };
            let attempt = renewal.attempt;
            let directory = if renewal.managed {
                let Some(rules) = managed_open_rules(
                    &self.configuration,
                    launch,
                    &renewal.intent,
                    &renewal.intent.resources,
                ) else {
                    return revoke(runtime.authority(), session, RevokeReason::PolicyChanged);
                };
                let Ok(directory_launch) = launch.for_profile(launch.execution().profile) else {
                    return revoke(runtime.authority(), session, RevokeReason::IsolationFailed);
                };
                Some((directory_launch, rules.to_vec()))
            } else {
                None
            };
            let Ok(prompt_launch) = launch.for_profile(provider.prompt_profile) else {
                return revoke(runtime.authority(), session, RevokeReason::IsolationFailed);
            };
            let Ok(desktop) = runtime.credential_desktop(session) else {
                return revoke(runtime.authority(), session, RevokeReason::IsolationFailed);
            };
            let authority = runtime.shared_authority();
            let provider = Arc::clone(provider);
            let task = thread::Builder::new()
                .name("mexasafe-session-renewal".into())
                .spawn(move || {
                    if provider
                        .renew_document(
                            &authority,
                            (prompt_launch, desktop.as_ref()),
                            interactive,
                            renewal,
                            directory,
                            SESSION_MS,
                        )
                        .is_err()
                    {
                        let _ = authority.fail_renewal(session, attempt);
                    }
                    Ok(PreparedWorker::RenewalFinished)
                });
            match task {
                Ok(task) => self.in_flight = Some((session, task)),
                Err(_) => revoke(runtime.authority(), session, RevokeReason::IsolationFailed)?,
            }
            break;
        }
        Ok(())
    }

    fn collect_directory_open(&mut self, authority: &Coordinator) -> io::Result<()> {
        let Some(open) = &self.directory_open else {
            return Ok(());
        };
        let session = open.attempt.session;
        if authority
            .observed_open_state(session)
            .map_err(|_| fault())?
            != broker::OpenState::CheckingDirectory
        {
            self.directory_open.take();
            return Ok(());
        }
        if authority.now() >= open.lookup_deadline {
            let reason = if open.folder.is_some() {
                RevokeReason::FolderApprovalExpired
            } else {
                RevokeReason::Expired
            };
            self.directory_open.take();
            return revoke(authority, session, reason);
        }
        if !open.task.is_finished() || self.queue.len() >= QUEUE_CAPACITY {
            return Ok(());
        }
        let open = self.directory_open.take().ok_or_else(fault)?;
        if let Err(reason) = open.interactive.require_current() {
            return revoke(authority, session, reason);
        }
        match open.task.complete(|launch, observation| {
            authority.admit_directory_open(open.attempt, observation)?;
            Ok::<_, coordinator::Error>(launch)
        }) {
            Ok(Ok(launch)) => self.queue.push_back(Job::Open(OpenJob {
                launch,
                attempt: open.attempt,
                deadline: open.approval_deadline,
                intent: open.intent,
                executable: Some(open.executable),
                source_interactive: Some(open.interactive),
                folder: open.folder,
                unlocked_key: None,
                unlocked_apps: None,
                resume_checkpoint: open.resume_checkpoint,
            })),
            _ => return revoke(authority, session, RevokeReason::VerificationFailed),
        }
        Ok(())
    }

    fn ready_for_approval(
        &self,
        authority: &Coordinator,
        session: SessionId,
        execution: ExecutionIdentity,
        intent: &ApprovalIntent,
    ) -> io::Result<bool> {
        if authority
            .validate_worker_attachment(session, execution)
            .is_err()
        {
            return Ok(false);
        }
        let Some(associations) = self
            .associations
            .as_ref()
            .filter(|_| intent.presence_profile == PresenceProfile::ConnectionMonitored)
        else {
            return Ok(true);
        };
        let reason = match associations.is_monitoring(
            intent.vault,
            intent.credential,
            intent.execution.principal,
            authority.now(),
        ) {
            Ok(true) => return Ok(true),
            Ok(false) => RevokeReason::KeyMonitoringNeeded,
            Err(_) => RevokeReason::VerificationFailed,
        };
        revoke(authority, session, reason)?;
        Ok(false)
    }

    fn start_next(&mut self, runtime: &Runtime) -> io::Result<()> {
        let Some(job) = self.queue.pop_front() else {
            return Ok(());
        };
        let job = match job {
            Job::Open(job) => job,
            #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
            Job::ProtectedFolder(job) => return self.start_protected_folder(runtime, *job),
            #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
            Job::ProtectedShared(job) => return self.start_protected_share(runtime, *job),
            Job::SharedView(job) => return self.start_shared_view(runtime, *job),
            Job::Hosting(job) => return self.start_host_snapshot(runtime, *job),
            Job::Export(job) => {
                self.exports.start(job, runtime.shared_authority());
                return Ok(());
            }
        };
        let session = job.attempt.session;
        let identity = job.launch.execution();
        if !self.ready_for_approval(runtime.authority(), session, identity, &job.intent)? {
            return Ok(());
        }
        let authority = runtime.shared_authority();
        let approve = Arc::clone(&self.configuration.approve);
        let database = self.configuration.database.clone();
        let folder = self.configuration.folder.clone();
        let folder_apps =
            if let Some(folder) = job.folder.as_ref().filter(|folder| folder.allow_app_access) {
                folder_app_profiles(
                    &self.configuration.document_profiles,
                    job.intent.vault,
                    folder.migration.map(|migration| migration.collection),
                )
            } else {
                Vec::new()
            };
        let workspace = self.configuration.workspace_parent.clone();
        let profile = self.configuration.document_profiles.get(&identity.profile);
        let desktop_application = profile
            .filter(|profile| profile.launch_policy.workspace_review.is_some())
            .map(|profile| profile.label.clone());
        let normal_desktop_folders = Arc::clone(&self.configuration.normal_desktop_folders);
        let mode = job.intent.editor_mode();
        let mut workspace_app_helpers = Vec::new();
        if let (Some(profile), Some(mode)) = (profile, mode) {
            let collection = job.unlocked_key.as_ref().map(|key| key.identity());
            for (id, start) in &profile.workspace_app_helpers {
                let helper = self.configuration.document_profiles.get(id);
                let approved = job
                    .unlocked_apps
                    .as_ref()
                    .and_then(|apps| apps.get(id))
                    .copied();
                let (helper, image) = match workspace_helper_for_launch(
                    helper,
                    start.required(),
                    collection,
                    approved,
                    mode,
                ) {
                    Ok(Some(verified)) => verified,
                    Ok(None) => continue,
                    Err(reason) => {
                        publish_workspace_helper_unavailable(identity.profile, *id, reason);
                        if start.required() {
                            publish_workspace_launch_failure(
                                identity.profile,
                                "required-workspace-helper",
                                None,
                            );
                            revoke(&authority, session, RevokeReason::ApplicationLaunchFailed)?;
                            return Ok(());
                        }
                        continue;
                    }
                };
                let startup = match start {
                    WorkspaceHelperStart::LocalComServer(prog_id) => Some((
                        prog_id.clone(),
                        helper.launch_policy.arguments.clone(),
                        helper.launch_policy.workspace_review,
                    )),
                    WorkspaceHelperStart::OnDemand | WorkspaceHelperStart::LauncherSuccessor => {
                        None
                    }
                };
                workspace_app_helpers.push(VerifiedWorkspaceHelper {
                    profile: *id,
                    path: helper.executable.clone(),
                    image,
                    provider: helper.workspace_provider,
                    required: start.required(),
                    launcher_successor: *start == WorkspaceHelperStart::LauncherSuccessor,
                    startup,
                    required_settings: helper.launch_policy.required_settings.clone(),
                    code: helper.launch_policy.code,
                });
            }
        }
        let read_handle_mode =
            mode.filter(|_| profile.is_some_and(|configured| configured.read_handle));
        let named_workspace =
            mode.is_some() && profile.is_some_and(|configured| configured.named_workspace);
        let workspace_temp_configured = profile.is_some_and(|configured| configured.workspace_temp);
        let view_scratch = mode == Some(broker::Mode::View)
            && profile.is_some_and(|configured| configured.launch_policy.companion_workspace);
        let workspace_temp =
            view_scratch || (mode == Some(broker::Mode::Edit) && workspace_temp_configured);
        let workspace_name = profile
            .filter(|_| named_workspace)
            .and_then(|configured| configured.workspace_name.clone());
        let workspace_pool = runtime.workspace_pool();
        let transfer_limit = self.configuration.document_transfer_limit(identity.profile);
        // ADR 0776: Contained editors can hold a lock and a replacement at once.
        let contained = profile
            .is_some_and(|profile| profile.launch_policy.isolation == AppIsolation::Contained);
        let contained_edit = mode == Some(broker::Mode::Edit) && contained;
        let folder_write = mode == Some(broker::Mode::Edit)
            && profile.is_some_and(|configured| configured.launch_policy.folder_wide_edit);
        let workspace_budget = if folder_write {
            vault_protocol::document::edit_workspace::EditWorkspace::collection_temporary_budget(
                u64::from(transfer_limit),
            )
        } else {
            local_edit_workspace_budget(
                transfer_limit,
                contained_edit,
                workspace_temp || folder_write,
            )
        };
        let uses_disk_scratch =
            transfer_limit > vault_protocol::document::DEFAULT_LOCAL_TRANSFER_BYTES;
        let mut launch_policy = profile
            .map(|configured| configured.launch_policy.clone())
            .unwrap_or_default();
        launch_policy.folder_wide_edit = folder_write;
        let workspace_provider = workspace_app_helpers
            .iter()
            .filter(|helper| helper.required)
            .try_fold(
                profile.and_then(|configured| configured.workspace_provider),
                |required, helper| {
                    WorkspaceBackend::combine_requirements(required, helper.provider)
                },
            );
        let workspace_working_directory =
            profile.is_some_and(|configured| configured.workspace_working_directory);
        let task = thread::Builder::new()
            .name("mexasafe-open-approval".into())
            .spawn(move || {
                let interactive = match job.source_interactive {
                    Some(source) => {
                        source.require_current()?;
                        source
                    }
                    None => InteractiveSession::observe_operator(&job.launch)?,
                };
                let cancellation = authority
                    .watch_approval(job.attempt, identity)
                    .map_err(|_| RevokeReason::VerificationFailed)?;
                let request = ApprovalRequest {
                    attempt: job.attempt,
                    deadline: job.deadline,
                    intent: job.intent,
                    cancellation,
                    workspace_name: workspace_name.clone(),
                    resume_checkpoint: job.resume_checkpoint,
                    protected_initial_prompt: launch_policy.companion_workspace,
                    interactive: interactive.clone(),
                };
                let Some(executable) = job.executable else {
                    let provider = database.ok_or(RevokeReason::IsolationFailed)?;
                    let (child, approval) = provider
                        .prepare(&authority, job.launch, request)
                        .map_err(|_| RevokeReason::VerificationFailed)?;
                    interactive.require_current()?;
                    return Ok(PreparedWorker::App(
                        child,
                        WorkerApproval::Database(approval),
                        interactive,
                    ));
                };
                let volume = if named_workspace {
                    Some(
                        workspace_pool
                            .acquire(
                                &workspace,
                                transfer_limit,
                                workspace_budget,
                                // ADR 0776: Office must open the local workspace path in edit mode.
                                launch_policy.isolation,
                                launch_policy.companion_workspace,
                                workspace_provider
                                    .map_err(|()| RevokeReason::WorkspaceUnavailable)?,
                            )
                            .map_err(|error| match error.kind() {
                                io::ErrorKind::ResourceBusy => RevokeReason::WorkspaceUnavailable,
                                io::ErrorKind::StorageFull => RevokeReason::WorkspaceStorageFull,
                                _ => {
                                    publish_workspace_launch_failure(
                                        identity.profile,
                                        "workspace-reservation",
                                        error.raw_os_error(),
                                    );
                                    RevokeReason::ApplicationLaunchFailed
                                }
                            })?,
                    )
                } else {
                    None
                };
                #[cfg(test)]
                let office_fixture = folder
                    .as_ref()
                    .is_some_and(|provider| provider.software_authenticator.is_some());
                let approval = if let Some(folder_job) = job.folder {
                    let provider = folder.ok_or(RevokeReason::IsolationFailed)?;
                    // ADR 0766 stage 1: navigation inside an unlocked folder
                    // session needs no new assertion. Every other folder job
                    // still asks for the hardware key.
                    let prepared = match (job.unlocked_key, folder_job.unlocked_apps) {
                        (Some(key), Some(apps)) => provider.prepare_unlocked_folder(
                            &authority,
                            &job.launch,
                            request,
                            folder_job.migration,
                            folder_job.dedicated.as_ref(),
                            key,
                            apps,
                        ),
                        _ => provider.approve_folder(
                            &authority,
                            &job.launch,
                            request,
                            folder_job.migration,
                            folder_apps,
                            folder_job.explorer,
                        ),
                    };
                    let approved = prepared.map_err(|outcome| match outcome {
                        provider::FolderApprovalError::Failed => RevokeReason::VerificationFailed,
                        provider::FolderApprovalError::Canceled => {
                            RevokeReason::FolderApprovalCanceled
                        }
                        provider::FolderApprovalError::Expired => {
                            RevokeReason::FolderApprovalExpired
                        }
                    })?;
                    let approved = if folder_job.scoped_explorer {
                        approved.for_scoped_explorer()
                    } else {
                        approved.for_explorer(folder_job.explorer)
                    };
                    WorkerApproval::Folder(approved)
                } else {
                    let prepared = if let Some(key) = job.unlocked_key {
                        folder
                            .ok_or(RevokeReason::IsolationFailed)?
                            .prepare_unlocked_document(&authority, &job.launch, request, key)
                    } else {
                        approve(&authority, &job.launch, request)
                    };
                    let approved = prepared.map_err(|_| {
                        if named_workspace {
                            publish_workspace_launch_failure(
                                identity.profile,
                                "document-approval-incomplete",
                                None,
                            );
                        }
                        RevokeReason::VerificationFailed
                    })?;
                    WorkerApproval::Document(
                        approved
                            .with_transfer_directory(workspace.clone())
                            .with_transfer_limit(transfer_limit),
                    )
                };
                if approval.binding() != (session, identity) {
                    return Err(RevokeReason::VerificationFailed);
                }
                if matches!(&approval, WorkerApproval::Folder(folder) if folder.is_explorer()) {
                    launch_policy
                        .arguments
                        .push("--explorer-companion".to_owned());
                }
                authority
                    .validate_worker_attachment(session, identity)
                    .map_err(|_| RevokeReason::VerificationFailed)?;
                interactive.require_current()?;
                if let Some(mut volume) = volume {
                    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
                    {
                        launch_policy.use_interactive_launch_context = volume.is_native_mount();
                    }
                    let WorkerApproval::Document(approval) = approval else {
                        return Err(RevokeReason::IsolationFailed);
                    };
                    let (approval, transfer_limit, workspace_budget) =
                        if launch_policy.companion_workspace {
                            let original = approval
                                .workspace_original_bytes()
                                .ok_or(RevokeReason::VerificationFailed)?;
                            let limits = volume
                                .reserve_generic_staging(&workspace, original)
                                .map_err(|_| RevokeReason::WorkspaceStorageFull)?;
                            (
                                approval.with_generic_staging(limits.file_bytes),
                                limits.file_bytes,
                                limits.aggregate_bytes,
                            )
                        } else {
                            (approval, u64::from(transfer_limit), workspace_budget)
                        };
                    let (name, version) = approval
                        .workspace_source()
                        .ok_or(RevokeReason::ApplicationLaunchFailed)?;
                    let leaf = workspace_name.as_deref().unwrap_or(name);
                    let path = volume
                        .document_path(leaf)
                        .map_err(|_| RevokeReason::ApplicationLaunchFailed)?;
                    let path = path.to_str().ok_or(RevokeReason::ApplicationLaunchFailed)?;
                    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
                    let launch_form = {
                        use crate::installed_policy::WorkspaceFileArgument;

                        if !launch_policy.arguments.is_empty()
                            || !workspace_app_helpers.is_empty()
                            || !launch_policy.required_settings.is_empty()
                            || !launch_policy.required_loaded_modules.is_empty()
                            || launch_policy.less_privileged_container
                            || launch_policy.windows_system_environment
                            || launch_policy.workspace_desktop_hooks
                            || launch_policy.code != CodePolicy::default()
                            || workspace_name.is_some()
                            || workspace_temp_configured
                            || folder_write
                        {
                            "custom"
                        } else {
                            match (workspace_working_directory, launch_policy.file_argument) {
                                (
                                    false,
                                    WorkspaceFileArgument::Append | WorkspaceFileArgument::Index(0),
                                ) => "app-directory",
                                (
                                    true,
                                    WorkspaceFileArgument::Append | WorkspaceFileArgument::Index(0),
                                ) => "workspace-file",
                                (true, WorkspaceFileArgument::Omit) => "workspace-omit",
                                _ => "custom",
                            }
                        }
                    };
                    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
                    let launch_observation = launch_policy.verified_build.map(|build| {
                        use crate::isolation::windows::named_workspace::WorkspaceLaunchObservation;
                        WorkspaceLaunchObservation {
                            form: launch_form,
                            build,
                            extension: WorkspaceLaunchObservation::extension_fingerprint(
                                name, build,
                            ),
                            profile_revision: if launch_form == "custom" {
                                launch_policy.verified_profile_revision
                            } else {
                                None
                            },
                        }
                    });
                    launch_policy
                        .place_workspace_path(path)
                        .map_err(|_| RevokeReason::ApplicationLaunchFailed)?;
                    if workspace_temp {
                        launch_policy.workspace_temp_root =
                            Some(volume.workspace_root().to_owned());
                        // Explorer folder opens arrive here: keep app temp out of the root.
                        launch_policy.collection_temp = approval.is_collection_workspace();
                    }
                    if workspace_working_directory {
                        launch_policy.workspace_working_directory = Some(
                            volume
                                .mount_working_directory()
                                .ok_or(RevokeReason::WorkspaceUnavailable)?
                                .to_owned(),
                        );
                    }
                    for VerifiedWorkspaceHelper {
                        profile: helper_id,
                        path,
                        image,
                        provider,
                        required,
                        launcher_successor,
                        startup,
                        required_settings,
                        code,
                    } in workspace_app_helpers
                    {
                        if provider.is_some_and(|required| required != volume.backend()) {
                            publish_workspace_helper_unavailable(
                                identity.profile,
                                helper_id,
                                "provider-mismatch",
                            );
                            if required {
                                return Err(RevokeReason::WorkspaceUnavailable);
                            }
                            continue;
                        }
                        let pin = pin_application_image(&path, None)
                            .map_err(|_| RevokeReason::ApplicationLaunchFailed)?;
                        if pin
                            .file_identity()
                            .map_err(|_| RevokeReason::ApplicationLaunchFailed)?
                            != image
                        {
                            return Err(RevokeReason::ApplicationLaunchFailed);
                        }
                        let image = WorkspaceImage {
                            pin: Arc::new(pin),
                            code,
                            launcher_successor,
                        };
                        if let Some((prog_id, arguments, review)) = startup {
                            launch_policy
                                .workspace_helper_startups
                                .push(WorkspaceHelperStartup {
                                    review: review.ok_or(RevokeReason::ApplicationLaunchFailed)?,
                                    path,
                                    prog_id,
                                    image: image.clone(),
                                    arguments,
                                    required_settings,
                                });
                        } else if !required_settings.is_empty() {
                            launch_policy.workspace_on_demand_helpers.push(
                                WorkspaceHelperAdmission {
                                    image,
                                    required,
                                    required_settings,
                                },
                            );
                            continue;
                        }
                        launch_policy.workspace_helpers.push(image);
                    }
                    let child = if launch_policy.companion_workspace {
                        let application = desktop_application
                            .as_deref()
                            .ok_or(RevokeReason::ApplicationLaunchFailed)?;
                        let (scope, folder) = approval
                            .workspace_folder()
                            .map_err(|_| RevokeReason::ApplicationLaunchFailed)?;
                        SuspendedProcess::start_companion_workspace(
                            job.launch,
                            &executable,
                            &workspace,
                            launch_policy,
                            (
                                vault_protocol::windows::companion::WorkspaceTarget {
                                    slot: vault_protocol::windows::companion::workspace_slot_id(
                                        volume.workspace_root(),
                                    ),
                                    leaf,
                                },
                                scope,
                            ),
                            Instant::now()
                                + Duration::from_millis(broker::INITIAL_DOCUMENT_DELIVERY_MS),
                            (!normal_desktop_folders.contains(&scope)).then_some(
                                vault_protocol::windows::companion::DesktopLabels {
                                    application,
                                    folder: &folder,
                                },
                            ),
                        )
                    } else {
                        // ADR 0801: Contained apps run on the signed-in user's
                        // normal desktop. The protected-desktop start
                        // (`start_signed_in_workspace`) is parked.
                        SuspendedProcess::start_with_policy(
                            job.launch,
                            &executable,
                            &workspace,
                            launch_policy,
                        )
                    }
                    .map_err(|error| workspace_process_failure(identity.profile, session, error))?;
                    interactive.require_current()?;
                    return Ok(PreparedWorker::Workspace(
                        child,
                        approval,
                        interactive,
                        WorkspaceLaunch {
                            version,
                            workspace_name,
                            stream_capacity: transfer_limit,
                            workspace_budget,
                            view_scratch,
                            request_timeout_ms: if uses_disk_scratch
                                || transfer_limit
                                    > u64::from(
                                        vault_protocol::document::DEFAULT_LOCAL_TRANSFER_BYTES,
                                    ) {
                                45_000
                            } else {
                                5_000
                            },
                            volume,
                            #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
                            launch_observation,
                        },
                    ));
                }
                let start = if matches!(&approval, WorkerApproval::Folder(_)) {
                    SuspendedProcess::start_folder_browser
                } else {
                    SuspendedProcess::start_with_policy
                };
                let child = start(job.launch, &executable, &workspace, launch_policy)
                    .and_then(|child| {
                        if let Some(mode) = read_handle_mode {
                            child.prepare_read_handle_connection(session, workspace, mode)
                        } else {
                            child.prepare_connection(session)
                        }
                    })
                    .map_err(|error| {
                        if matches!(&approval, WorkerApproval::Folder(_)) {
                            #[cfg(test)]
                            if office_fixture {
                                super::audit_events::record_office_fixture_stage(
                                    session.0,
                                    &format!("folder app launch or connection: {error:?}"),
                                );
                            }
                            return workspace_process_failure(identity.profile, session, error);
                        }
                        if matches!(&approval, WorkerApproval::Document(_)) {
                            RevokeReason::ApplicationLaunchFailed
                        } else {
                            RevokeReason::IsolationFailed
                        }
                    })?;
                interactive.require_current()?;
                Ok(PreparedWorker::App(child, approval, interactive))
            });
        match task {
            Ok(task) => self.in_flight = Some((session, task)),
            Err(_) => revoke(runtime.authority(), session, RevokeReason::IsolationFailed)?,
        }
        Ok(())
    }

    fn start_shared_view(&mut self, runtime: &Runtime, job: SharedViewJob) -> io::Result<()> {
        let session = job.attempt.session;
        let identity = job.launch.execution();
        if !self.ready_for_approval(runtime.authority(), session, identity, &job.intent)? {
            return Ok(());
        }
        let authority = runtime.shared_authority();
        let workspace = self.configuration.workspace_parent.clone();
        let profile = self.configuration.document_profiles.get(&identity.profile);
        let named_workspace = profile.is_some_and(|profile| profile.named_workspace);
        let workspace_provider = profile.and_then(|profile| profile.workspace_provider);
        let workspace_name = profile.and_then(|profile| profile.workspace_name.clone());
        let workspace_temp = job.intent.editor_mode() == Some(broker::Mode::Edit)
            && profile.is_some_and(|profile| profile.workspace_temp);
        let mut launch_policy = profile
            .map(|profile| profile.launch_policy.clone())
            .unwrap_or_default();
        let workspace_pool = runtime.workspace_pool();
        let task = thread::Builder::new()
            .name("mexasafe-shared-approval".into())
            .spawn(move || {
                let interactive = InteractiveSession::observe(identity.windows_session)?;
                let cancellation = authority
                    .watch_approval(job.attempt, identity)
                    .map_err(|_| RevokeReason::VerificationFailed)?;
                let configured = &job.configuration.signer;
                let signer = Arc::new(
                    WindowsBrokerSigningKey::open(
                        &configured.owner,
                        configured.slot,
                        &configured.public_key,
                    )
                    .map_err(|_| RevokeReason::VerificationFailed)?,
                );
                let edit = job.intent.editor_mode() == Some(broker::Mode::Edit);
                let ceiling =
                    vault_protocol::sharing::snapshot::Delivery::PolledCapture.byte_ceiling();
                let transfer_limit = job.transfer_limit.get().min(ceiling);
                let volume = if named_workspace {
                    let scratch = if edit {
                        let workspace_budget =
                            edit_workspace_budget(transfer_limit, workspace_temp);
                        workspace_budget + u64::from(transfer_limit)
                    } else {
                        u64::from(transfer_limit)
                    };
                    Some(
                        workspace_pool
                            .acquire_with_scratch(&workspace, scratch, workspace_provider)
                            .map_err(|error| match error.kind() {
                                io::ErrorKind::ResourceBusy => RevokeReason::WorkspaceUnavailable,
                                io::ErrorKind::StorageFull => RevokeReason::WorkspaceStorageFull,
                                _ => RevokeReason::ApplicationLaunchFailed,
                            })?,
                    )
                } else {
                    None
                };
                let logical_name = workspace_name
                    .as_deref()
                    .unwrap_or(job.name.as_str())
                    .to_owned();
                if let Some(volume) = &volume {
                    let path = volume
                        .document_path(&logical_name)
                        .map_err(|_| RevokeReason::ApplicationLaunchFailed)?;
                    let path = path.to_str().ok_or(RevokeReason::ApplicationLaunchFailed)?;
                    launch_policy
                        .place_workspace_path(path)
                        .map_err(|_| RevokeReason::ApplicationLaunchFailed)?;
                    if workspace_temp {
                        launch_policy.workspace_temp_root =
                            Some(volume.workspace_root().to_owned());
                    }
                }
                let mut child = SuspendedProcess::start_with_policy(
                    job.launch,
                    &job.executable,
                    &workspace,
                    launch_policy,
                )
                .map_err(|_| RevokeReason::ApplicationLaunchFailed)?;
                child
                    .verify_shared_image(job.pins.0, job.pins.1)
                    .map_err(|_| RevokeReason::ApplicationLaunchFailed)?;
                let evidence_pins = job.configuration.service_image.map(|broker_image| {
                    vault_protocol::sharing::reader_evidence::ReaderPins {
                        broker_image,
                        reader_image: job.pins.0,
                        publisher: job.pins.1,
                    }
                });
                let approval = job
                    .configuration
                    .provider
                    .prepare_shared_view(
                        &authority,
                        child.launch_identity(),
                        ApprovalRequest {
                            attempt: job.attempt,
                            deadline: job.deadline,
                            intent: job.intent,
                            cancellation,
                            workspace_name,
                            resume_checkpoint: false,
                            protected_initial_prompt: false,
                            interactive: interactive.clone(),
                        },
                        &job.route,
                        job.name,
                        (
                            &signer,
                            evidence_pins.map(crate::sharing::EndpointPins::Reader),
                        ),
                    )
                    .map_err(|_| RevokeReason::VerificationFailed)?;
                interactive.require_current()?;
                if let Some(volume) = volume {
                    let peer = child
                        .bind_workspace_peer(session)
                        .map_err(|_| RevokeReason::ApplicationLaunchFailed)?;
                    let (_, client, _) = approval
                        .activate_reader(&authority)
                        .map_err(|_| RevokeReason::VerificationFailed)?;
                    client
                        .deadline()
                        .ok_or(RevokeReason::SharedHostUnavailable)?;
                    let deadline = Instant::now()
                        + Duration::from_millis(broker::INITIAL_DOCUMENT_DELIVERY_MS);
                    let snapshot = client
                        .stage_shared_snapshot(
                            &authority,
                            SharedSnapshotRequest {
                                session,
                                caller: identity,
                                directory: &workspace,
                                byte_limit: transfer_limit,
                                deadline,
                            },
                        )
                        .map_err(|_| RevokeReason::IsolationFailed)?;
                    interactive.require_current()?;
                    let workspace =
                        WindowsWorkspace::new_shared(peer, &logical_name, snapshot, workspace_temp)
                            .map_err(|_| RevokeReason::WorkspaceUnavailable)?;
                    return Ok(PreparedWorker::SharedWorkspace(
                        child,
                        workspace,
                        interactive,
                        volume,
                    ));
                }
                let ready = child
                    .prepare_shared_reader(
                        session,
                        workspace,
                        job.pins.0,
                        job.pins.1,
                        job.transfer_limit,
                    )
                    .map_err(|_| RevokeReason::ApplicationLaunchFailed)?;
                Ok(PreparedWorker::App(
                    ready.ready,
                    WorkerApproval::SharedView(approval),
                    interactive,
                ))
            });
        match task {
            Ok(task) => self.in_flight = Some((session, task)),
            Err(_) => revoke(runtime.authority(), session, RevokeReason::IsolationFailed)?,
        }
        Ok(())
    }

    fn start_host_snapshot(&mut self, runtime: &Runtime, job: HostingJob) -> io::Result<()> {
        let session = job.attempt.session;
        let execution = job.launch.execution();
        if !self.ready_for_approval(runtime.authority(), session, execution, &job.intent)? {
            return Ok(());
        }
        let authority = runtime.shared_authority();
        let workspace = self.configuration.workspace_parent.clone();
        let task = thread::Builder::new()
            .name("mexasafe-host-approval".into())
            .spawn(move || {
                let interactive = InteractiveSession::observe(execution.windows_session)?;
                let cancellation = authority
                    .watch_approval(job.attempt, execution)
                    .map_err(|_| RevokeReason::VerificationFailed)?;
                let approval = job
                    .provider
                    .approve_host_snapshot(
                        &authority,
                        &job.launch,
                        ApprovalRequest {
                            attempt: job.attempt,
                            deadline: job.deadline,
                            intent: job.intent,
                            cancellation,
                            workspace_name: None,
                            resume_checkpoint: false,
                            protected_initial_prompt: false,
                            interactive: interactive.clone(),
                        },
                    )
                    .map_err(|_| RevokeReason::VerificationFailed)?;
                interactive.require_current()?;
                Ok(PreparedWorker::Hosting(
                    approval
                        .with_transfer_directory(workspace)
                        .with_transfer_limit(
                            vault_protocol::sharing::snapshot::MAX_EXTENDED_SHARED_BYTES,
                        ),
                    interactive,
                ))
            });
        match task {
            Ok(task) => self.in_flight = Some((session, task)),
            Err(_) => revoke(runtime.authority(), session, RevokeReason::IsolationFailed)?,
        }
        Ok(())
    }

    /// The coordinator must already have revoked authority. A result is
    /// dropped without resuming the suspended child during shutdown.
    pub(super) fn shutdown(self, deadline: Instant) -> io::Result<()> {
        let Self {
            endpoint,
            queue,
            in_flight,
            directory_open,
            exports,
            file_copies,
            mut copy_recovery,
            retention,
            #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
            protected_restore,
            #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
            protected_release,
            #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
            protected_backup,
            #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
            protected_policy,
            shared_browse,
            activity,
            associations,
            enrollment,
            ..
        } = self;
        drop((endpoint, queue, directory_open));
        file_copies.cancel(IntakeScope::All);
        if let Some(recovery) = &mut copy_recovery {
            recovery.request_stop();
        }
        let stopped = associations.map_or(Ok(()), |manager| manager.shutdown(deadline));
        let enrollment_stopped = enrollment.map_or(Ok(()), |manager| manager.shutdown(deadline));
        if let Some((_, task)) = in_flight {
            while !task.is_finished() {
                if Instant::now() >= deadline {
                    return Err(io::ErrorKind::TimedOut.into());
                }
                thread::sleep(Duration::from_millis(10));
            }
            let _ = task.join().map_err(|_| fault())?;
        }
        #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
        let stopped = stopped.and(protected_restore.shutdown(deadline));
        #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
        let stopped = stopped.and(protected_release.shutdown(deadline));
        #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
        let stopped = stopped.and(protected_backup.shutdown(deadline));
        #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
        let stopped = stopped.and(protected_policy.shutdown(deadline));
        stopped
            .and(enrollment_stopped)
            .and(exports.shutdown(deadline))
            .and(file_copies.shutdown(deadline))
            .and(retention.shutdown(deadline))
            .and(copy_recovery.map_or(Ok(()), |recovery| recovery.shutdown(deadline)))
            .and(shared_browse.shutdown(deadline))
            .and(activity.shutdown(deadline))
    }

    pub(super) fn cancel_pending_intake(&mut self, session: Option<u32>) {
        PendingIntake {
            queue: &mut self.queue,
            shared_browse: &self.shared_browse,
            share_recipients: &mut self.share_recipients,
            directory_open: &mut self.directory_open,
            directory_discovery: &mut self.directory_discovery,
            exports: &mut self.exports,
            file_copies: &self.file_copies,
            associations: self.associations.as_ref(),
            enrollment: self.enrollment.as_mut(),
        }
        .cancel(session.map_or(IntakeScope::All, IntakeScope::WindowsSession));
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "the dispatcher passes separate operation handlers and broker state"
)]
fn handle_metadata_command(
    runtime: &Runtime,
    settings: &Configuration,
    queue: &mut VecDeque<Job>,
    receipts: &mut VecDeque<TrackedOpen>,
    directory_open: &mut Option<DirectoryOpen>,
    discovery: &mut directory_discovery::Discovery,
    exports: &mut export::Tracker,
    retention: &mut retention::Tracker,
    enrollment: Option<&mut enrollment::manager::Manager>,
    intake: super::workers::MetadataIntake,
) {
    let deadline = intake.deadline;
    match intake.command {
        MetadataCommand::Export(submission, reply) => {
            use crate::documents::endpoint::ExportAction;
            let outcome = (|| {
                if Instant::now() >= deadline {
                    return Err(Refusal::Unavailable);
                }
                let source = submission.source;
                let (launch, _) = runtime
                    .require_metadata_worker(submission.caller, source, Operation::Export)
                    .ok_or(Refusal::Denied)?;
                let launch = launch
                    .for_profile(settings.intake_profile)
                    .map_err(|_| Refusal::Unavailable)?;
                let request = match &submission.action {
                    ExportAction::Start {
                        version,
                        destination,
                    } => broker::export::Request::Start(broker::export::Start {
                        vault: source.vault,
                        resource: source.resource,
                        version: *version,
                        destination,
                    }),
                    ExportAction::Status(ticket) => broker::export::Request::VaultStatus {
                        vault: source.vault,
                        ticket: *ticket,
                    },
                };
                if Instant::now() >= deadline {
                    return Err(Refusal::Unavailable);
                }
                exports.handle(
                    settings,
                    queue,
                    runtime.authority().now(),
                    submission.id,
                    request,
                    launch,
                )
            })();
            let _ = reply.try_send(outcome);
        }
        MetadataCommand::AppPolicy(lookup, reply) => {
            let outcome = (|| {
                use vault_protocol::document::app_policy::{Entry, PAGE_LIMIT, Page};
                if Instant::now() >= deadline {
                    return Err(Refusal::Unavailable);
                }
                runtime
                    .require_metadata_worker(lookup.caller, lookup.source, Operation::ManagePolicy)
                    .ok_or(Refusal::Denied)?;
                let target = (lookup.source.vault, lookup.source.resource);
                let after = lookup.after.unwrap_or(ProfileId([0; 16]));
                let mut entries = settings.profile_review.iter().filter(|&(id, profile)| {
                    *id > after
                        && (profile.resources.contains(&target)
                            || profile.collections.contains(&lookup.collection))
                });
                let page = entries
                    .by_ref()
                    .take(PAGE_LIMIT)
                    .map(|(&profile, configured)| Entry {
                        profile,
                        label: configured.label.clone(),
                        editable: configured.editable,
                        verified: settings.document_profiles.contains_key(&profile),
                        issue: configured.issue,
                        integration: Some(configured.integration),
                    })
                    .collect();
                Ok(Page {
                    entries: page,
                    more: entries.next().is_some(),
                })
            })();
            let _ = reply.try_send(outcome);
        }
        MetadataCommand::HistoryPreview(submission, reply) => {
            let request = submission.request;
            let owner = submission.caller;
            let outcome = (|| {
                if Instant::now() >= deadline || queue.len() >= QUEUE_CAPACITY {
                    return Err(Refusal::Unavailable);
                }
                let (launch, interactive) = runtime
                    .require_metadata_worker(owner, submission.source, Operation::View)
                    .ok_or(Refusal::Denied)?;
                if request.session != submission.source.session
                    || submission.checkpoint.sequence == 0
                {
                    return Err(Refusal::Denied);
                }
                let open = Open {
                    id: request.id,
                    vault: submission.source.vault,
                    resource: submission.source.resource,
                    mode: broker::Mode::View,
                };
                let launch = launch
                    .for_profile(request.profile)
                    .map_err(|_| Refusal::Unavailable)?;
                if Instant::now() >= deadline {
                    return Err(Refusal::Unavailable);
                }
                queue_document(
                    runtime.authority(),
                    settings,
                    queue,
                    open,
                    launch,
                    DocumentPurpose::HistoryPreview(submission, interactive),
                    None,
                )
            })();
            if reply.try_send(outcome).is_ok() {
                track_open(receipts, owner, request.id, outcome);
            } else if let Ok(session) = outcome {
                queue.retain(
                    |job| !matches!(job, Job::Open(open) if open.attempt.session == session),
                );
                let _ = runtime
                    .authority()
                    .revoke(session, RevokeReason::VerificationFailed);
            }
        }
        MetadataCommand::HistoryPreviewProfiles(lookup, reply) => {
            let outcome = (|| {
                use broker::profiles::{Entry, PAGE_LIMIT, Page};
                if Instant::now() >= deadline {
                    return Err(Refusal::Unavailable);
                }
                runtime
                    .require_metadata_worker(lookup.caller, lookup.source, Operation::View)
                    .ok_or(Refusal::Denied)?;
                let target = (lookup.source.vault, lookup.source.resource);
                if !settings
                    .enrollments
                    .contains_key(&(lookup.caller.principal, lookup.source.vault))
                {
                    return Err(Refusal::Denied);
                }
                let after = lookup.after.unwrap_or(ProfileId([0; 16]));
                let mut candidates = settings.document_profiles.iter().filter(|&(id, profile)| {
                    *id > after
                        && profile.permits_history_preview(target, lookup.collection, lookup.length)
                });
                let entries = candidates
                    .by_ref()
                    .take(PAGE_LIMIT)
                    .map(|(&profile, config)| Entry {
                        profile,
                        label: config.label.clone(),
                        edit_granted: false,
                        checkpoint_resume: false,
                    })
                    .collect();
                Ok(Page {
                    entries,
                    more: candidates.next().is_some(),
                })
            })();
            let _ = reply.try_send(outcome);
        }
        MetadataCommand::Retention(submission, reply) => {
            let outcome = if Instant::now() >= deadline {
                Err(Refusal::Unavailable)
            } else {
                retention.handle(runtime, settings, submission)
            };
            let _ = reply.try_send(outcome);
        }
        MetadataCommand::FileAction(submission, reply) => {
            let outcome = (|| {
                if Instant::now() >= deadline {
                    return Err(Refusal::Unavailable);
                }
                let launch = runtime
                    .require_file_action_worker(&submission)
                    .ok_or(Refusal::Denied)?
                    .for_profile(settings.intake_profile)
                    .map_err(|_| Refusal::Denied)?;
                if Instant::now() >= deadline {
                    return Err(Refusal::Unavailable);
                }
                let manager = enrollment.ok_or(Refusal::Unavailable)?;
                let authority = runtime.shared_authority();
                match submission.request {
                    FileActionRequest::Restore(request) => {
                        manager.handle_restore(authority, settings, submission.id, request, launch)
                    }
                    FileActionRequest::Delete(request) => {
                        manager.handle_delete(authority, settings, submission.id, request, launch)
                    }
                }
            })();
            let _ = reply.try_send(outcome);
        }
        MetadataCommand::Submit(submission, reply) => {
            #[cfg(test)]
            let trace = submission.explorer_navigation
                && super::installed::folder_first_fixture_root().is_some();
            #[cfg(test)]
            let trace_session = submission.source.session;
            let outcome = (|| {
                if Instant::now() >= deadline || queue.len() >= QUEUE_CAPACITY {
                    return Err(folder::Failure::Unavailable);
                }
                let (launch, interactive) = runtime
                    .require_folder_worker(submission.caller, submission.source)
                    .ok_or(folder::Failure::AccessDenied)?;
                if Instant::now() >= deadline {
                    return Err(folder::Failure::Unavailable);
                }
                let authority = runtime.authority();
                let vault = submission.source.vault;
                let resource = submission.source.resource;
                match submission.action {
                    FolderAction::Open(request) => {
                        if !submission.length.is_some_and(|length| {
                            length <= u64::from(settings.document_transfer_limit(request.profile))
                        }) {
                            return Err(folder::Failure::AccessDenied);
                        }
                        let launch = launch
                            .for_profile(request.profile)
                            .map_err(|_| folder::Failure::AccessDenied)?;
                        queue_document(
                            authority,
                            settings,
                            queue,
                            Open {
                                id: request.id,
                                vault,
                                resource,
                                mode: request.mode,
                            },
                            launch,
                            DocumentPurpose::FolderSelection {
                                source: FolderSource {
                                    target: submission.source,
                                    execution: submission.caller,
                                    version: Some(request.version),
                                },
                                interactive,
                                resume_checkpoint: request.resume_checkpoint,
                                unlocked_key: submission.unlocked_key,
                                unlocked_apps: submission.unlocked_apps,
                            },
                            Some((runtime, directory_open)),
                        )
                    }
                    FolderAction::DedicatedChild { id, directory } => {
                        let resources: Vec<_> = authority
                            .dedicated_copy_batch(
                                submission.caller.principal,
                                directory.collection,
                                directory.anchor,
                                &directory.directories,
                            )
                            .map_err(|_| folder::Failure::AccessDenied)?
                            .into_iter()
                            .map(|id| id.0)
                            .collect();
                        let (Some(key), Some(apps)) =
                            (submission.unlocked_key, submission.unlocked_apps)
                        else {
                            return Err(folder::Failure::AccessDenied);
                        };
                        if !submission.explorer_navigation
                            || directory.collection != key.identity()
                            || directory.anchor != resource
                            || Instant::now() >= deadline
                        {
                            return Err(folder::Failure::AccessDenied);
                        }
                        register_folder(
                            runtime,
                            settings,
                            queue,
                            directory_open,
                            FolderOpen {
                                id,
                                vault,
                                profile: Some(submission.caller.profile),
                                resources: &resources,
                            },
                            launch,
                            FolderOpenContext {
                                dedicated: Some(directory),
                                explorer: true,
                                source: Some((
                                    FolderSource {
                                        target: submission.source,
                                        execution: submission.caller,
                                        version: None,
                                    },
                                    interactive,
                                )),
                                unlocked: Some(UnlockedFolder { key, apps }),
                                ..FolderOpenContext::default()
                            },
                        )
                    }
                    ref navigation @ (FolderAction::Parent {
                        id,
                        collection,
                        depth,
                    }
                    | FolderAction::Child {
                        id,
                        collection,
                        depth,
                        ..
                    }) => {
                        let catalog = &settings
                            .folder
                            .as_ref()
                            .ok_or(folder::Failure::AccessDenied)?
                            .catalog;
                        let child = match navigation {
                            FolderAction::Child { name, .. } => Some(name.as_str()),
                            _ => None,
                        };
                        let anchor = authority
                            .file_copy_anchor(submission.caller.principal, collection, resource)
                            .map_err(|_| folder::Failure::Unavailable)?
                            .unwrap_or(resource);
                        let directory = catalog
                            .migrated_neighbor(collection, anchor, depth, child)
                            .ok_or(folder::Failure::AccessDenied)?;
                        let (resources, profile) = select_migrated_batch(
                            authority,
                            settings,
                            discovery,
                            launch,
                            FolderOpen {
                                id,
                                vault,
                                profile: None,
                                resources: &[],
                            },
                            directory,
                            Some(submission.caller.profile),
                        )
                        .map_err(|refusal| match refusal {
                            Refusal::Denied => folder::Failure::AccessDenied,
                            Refusal::Unavailable => folder::Failure::Unavailable,
                        })?
                        .ok_or(folder::Failure::CheckingDirectory)?;
                        let request = FolderOpen {
                            id,
                            vault,
                            profile: Some(profile),
                            resources: &resources,
                        };
                        if Instant::now() >= deadline {
                            return Err(folder::Failure::Unavailable);
                        }
                        register_folder(
                            runtime,
                            settings,
                            queue,
                            directory_open,
                            request,
                            launch,
                            FolderOpenContext {
                                explorer: submission.explorer_navigation,
                                scoped_explorer: false,
                                migration: Some(directory),
                                dedicated: None,
                                source: Some((
                                    FolderSource {
                                        target: submission.source,
                                        execution: submission.caller,
                                        version: None,
                                    },
                                    interactive,
                                )),
                                // ADR 0766 stage 1: a folder session that
                                // carries approved apps hands its key on, so
                                // moving to another folder needs no touch.
                                unlocked: submission
                                    .unlocked_key
                                    .zip(submission.unlocked_apps)
                                    .map(|(key, apps)| UnlockedFolder { key, apps }),
                            },
                        )
                    }
                }
                .map_err(|refusal| match refusal {
                    Refusal::Denied => folder::Failure::AccessDenied,
                    Refusal::Unavailable => folder::Failure::Unavailable,
                })
            })();
            #[cfg(test)]
            if trace {
                super::audit_events::record_office_fixture_stage(
                    trace_session.0,
                    &format!("Explorer child intake reply: {outcome:?}"),
                );
            }
            // This reply channel is a bounded rendezvous. A dropped
            // receiver means the folder worker never got the receipt.
            if reply.send(outcome).is_err()
                && let Ok(session) = outcome
            {
                let _ = runtime.authority().cancel_pending_open(session);
            }
        }
        MetadataCommand::Applications(lookup, reply) => {
            let outcome = (|| {
                if Instant::now() >= deadline {
                    return Err(Refusal::Unavailable);
                }
                let (launch, _) = runtime
                    .require_folder_worker(lookup.caller, lookup.source)
                    .ok_or(Refusal::Denied)?;
                let launch = launch
                    .for_profile(lookup.caller.profile)
                    .map_err(|_| Refusal::Unavailable)?;
                let page = discover_profiles(
                    runtime.authority(),
                    settings,
                    discovery,
                    launch,
                    broker::profiles::Request {
                        vault: lookup.source.vault,
                        resource: lookup.source.resource,
                        after: lookup.after,
                    },
                    ProfileLookup::FolderFile {
                        length: lookup.length,
                        approved: lookup.approved_apps.as_deref(),
                        name: &lookup.name,
                    },
                );
                page.or_else(|refusal| match refusal {
                    Refusal::Denied => Ok(broker::profiles::Page {
                        entries: Vec::new(),
                        more: false,
                    }),
                    Refusal::Unavailable => Err(refusal),
                })
            })();
            let _ = reply.try_send(outcome);
        }
        MetadataCommand::Children(lookup, reply) => {
            let outcome = if Instant::now() >= deadline {
                Ok(None)
            } else {
                discover_folder_children(runtime, settings, discovery, lookup)
            };
            let _ = reply.try_send(outcome);
        }
    }
}

fn discover_folder_children(
    runtime: &Runtime,
    settings: &Configuration,
    discovery: &mut directory_discovery::Discovery,
    lookup: FolderChildren,
) -> Result<Option<ChildDirectorySnapshot>, folder::Failure> {
    use directory_discovery::{Check, Resources, Target};

    if settings.managed_document_grants.is_empty() {
        return Ok(None);
    }
    let (launch, _) = runtime
        .require_folder_worker(lookup.caller, lookup.source)
        .ok_or(folder::Failure::AccessDenied)?;
    let launch = launch
        .for_profile(lookup.caller.profile)
        .map_err(|_| folder::Failure::Unavailable)?;
    let target = Target {
        vault: lookup.source.vault,
        resources: Resources::Batch(lookup.resources),
        operation: Operation::BrowseMetadata,
    };
    match discovery.check(launch, &target, &settings.managed_document_grants) {
        Check::Ready(rules, deadline) if !rules.is_empty() => Ok(Some(ChildDirectorySnapshot {
            resources: rules.into_iter().map(|rule| rule.target().1).collect(),
            deadline,
        })),
        Check::Ready(..) | Check::Unavailable => Ok(None),
        Check::Waiting => Err(folder::Failure::Unavailable),
    }
}

fn explorer_dedicated_batch(
    authority: &Coordinator,
    settings: &Configuration,
    principal: PrincipalId,
    request: FolderOpen<'_>,
) -> Result<Option<Vec<[u8; 16]>>, Refusal> {
    let Some(paths) = settings
        .catalog
        .as_ref()
        .and_then(|catalog| catalog.vaults.get(&request.vault))
    else {
        return Ok(None);
    };
    if !paths
        .first_imports
        .values()
        .any(|import| import.operator == principal)
    {
        return Ok(None);
    }
    let ready = discover_setup_collections(
        authority,
        settings,
        principal,
        broker::catalog::SetupRequest {
            kind: broker::catalog::SetupKind::ReadyDedicatedFolders,
            vault: request.vault,
            after: None,
        },
    )?;
    let entry = match ready.entries.as_slice() {
        [] => return Ok(None),
        [entry] if !ready.more => entry,
        _ => return Err(Refusal::Denied),
    };
    let import = paths.first_imports.get(&entry.id).ok_or(Refusal::Denied)?;
    if !request.resources.is_empty() && request.resources.binary_search(&import.resource.0).is_err()
    {
        return Ok(None);
    }
    let mut resources: Vec<_> = authority
        .dedicated_copy_batch(principal, import.collection, import.resource, &[])
        .map_err(|_| Refusal::Unavailable)?
        .into_iter()
        .map(|id| id.0)
        .collect();
    if !request.resources.is_empty() {
        resources.retain(|id| request.resources.binary_search(id).is_ok());
    }
    Ok(Some(resources))
}

fn explorer_root_selection(
    authority: &Coordinator,
    settings: &Configuration,
    discovery: &mut directory_discovery::Discovery,
    launch: &LaunchIdentity,
    request: FolderOpen<'_>,
) -> Option<(MigratedDirectory, Vec<[u8; 16]>, ProfileId)> {
    let directory = settings
        .folder
        .as_ref()?
        .catalog
        .explorer_migrated_root(request.vault, request.resources)?;
    let (resources, profile) = select_migrated_batch(
        authority, settings, discovery, launch, request, directory, None,
    )
    .ok()??;
    // The choice of a folder route may reduce the root's item batch. It
    // may not add a file the Explorer unlock did not request.
    resources
        .iter()
        .all(|id| request.resources.binary_search(id).is_ok())
        .then_some((directory, resources, profile))
}

type MigratedBatch = (Vec<[u8; 16]>, ProfileId);

/// A missing selection means a directory lookup is still running.
fn select_migrated_batch(
    authority: &Coordinator,
    settings: &Configuration,
    discovery: &mut directory_discovery::Discovery,
    launch: &LaunchIdentity,
    request: FolderOpen<'_>,
    directory: MigratedDirectory,
    preferred: Option<ProfileId>,
) -> Result<Option<MigratedBatch>, Refusal> {
    use crate::documents::migration::FolderGrantScope;
    use directory_discovery::{Check, Resources, Target};

    let principal = launch.execution().principal;
    if !settings
        .enrollments
        .contains_key(&(principal, request.vault))
    {
        return Err(Refusal::Denied);
    }
    let (collection, grants) = settings
        .folder
        .as_ref()
        .and_then(|provider| {
            provider
                .catalog
                .migrated_directory_grants(request.vault, principal, directory)
        })
        .ok_or(Refusal::Denied)?;
    let profile_for = |resources: &[[u8; 16]]| {
        select_folder_profile(
            &settings.document_profiles,
            FolderOpen {
                id: request.id,
                vault: request.vault,
                profile: request.profile,
                resources,
            },
            preferred,
            collection,
        )
        .map(|(profile, _)| profile)
    };
    let descendants = match grants {
        FolderGrantScope::Direct(batch) => {
            if let Some(collection) = collection {
                let expanded = authority
                    .migrated_folder_copy_batch(principal, collection, &batch)
                    .map_err(|_| Refusal::Unavailable)?;
                if expanded.len() > batch.len()
                    && let Ok(profile) = profile_for(&expanded)
                {
                    return Ok(Some((expanded, profile)));
                }
            }
            let profile = profile_for(&batch)?;
            return Ok(Some((batch, profile)));
        }
        FolderGrantScope::Navigation(descendants) => descendants,
    };
    let candidates: Vec<_> = descendants
        .into_iter()
        .filter_map(|resource| {
            let profile = profile_for(std::slice::from_ref(&resource)).ok()?;
            Some((ResourceId(resource), profile))
        })
        .collect();
    match candidates.as_slice() {
        [] => return Err(Refusal::Denied),
        [(resource, profile)] => return Ok(Some((vec![resource.0], *profile))),
        _ => {}
    }
    let direct = authority
        .first_direct_folder_grant(
            principal,
            request.vault,
            candidates.iter().map(|(resource, _)| *resource),
        )
        .map_err(|_| Refusal::Unavailable)?;
    let resource = match direct {
        Some(resource) => resource,
        None => {
            let launch = launch
                .for_profile(settings.intake_profile)
                .map_err(|_| Refusal::Unavailable)?;
            let target = Target {
                vault: request.vault,
                resources: Resources::Vault,
                operation: Operation::BrowseMetadata,
            };
            let eligible: BTreeSet<_> =
                match discovery.check(launch, &target, &settings.managed_document_grants) {
                    Check::Ready(rules, deadline) if Instant::now() < deadline => {
                        rules.into_iter().map(|rule| rule.target().1).collect()
                    }
                    Check::Ready(..) => return Err(Refusal::Denied),
                    Check::Waiting => return Ok(None),
                    Check::Unavailable => return Err(Refusal::Unavailable),
                };
            candidates
                .iter()
                .map(|(resource, _)| *resource)
                .find(|resource| eligible.contains(resource))
                .ok_or(Refusal::Denied)?
        }
    };
    let (_, profile) = candidates
        .into_iter()
        .find(|(candidate, _)| *candidate == resource)
        .ok_or(Refusal::Denied)?;
    Ok(Some((vec![resource.0], profile)))
}

fn check_migrated_folder(
    authority: &Coordinator,
    settings: &Configuration,
    discovery: &mut directory_discovery::Discovery,
    launch: LaunchIdentity,
    request: broker::MigratedFolderOpen,
) -> Result<(), Refusal> {
    use directory_discovery::{Check, Resources, Target};

    let principal = launch.execution().principal;
    let directory = MigratedDirectory {
        collection: request.collection,
        anchor: request.anchor,
        depth: None,
    };
    let (resources, profile) = select_migrated_batch(
        authority,
        settings,
        discovery,
        &launch,
        FolderOpen {
            id: request.id,
            vault: request.vault,
            profile: request.profile,
            resources: &[],
        },
        directory,
        None,
    )?
    .ok_or(Refusal::Unavailable)?;
    let selected = FolderOpen {
        id: request.id,
        vault: request.vault,
        profile: Some(profile),
        resources: &resources,
    };
    let configured = settings
        .document_profiles
        .get(&profile)
        .ok_or(Refusal::Denied)?;
    if !configured.permits_folder(selected, None)
        && !configured.permits_folder(
            selected,
            settings.owned_folder_collection(principal, selected),
        )
    {
        return Err(Refusal::Denied);
    }
    let resources: Vec<_> = resources.into_iter().map(ResourceId).collect();
    let required = authority
        .folder_directory_requirements(principal, request.vault, &resources)
        .map_err(|_| Refusal::Unavailable)?;
    if required.is_empty() {
        return Ok(());
    }
    let target = Target {
        vault: request.vault,
        resources: Resources::Batch(required.clone()),
        operation: Operation::BrowseMetadata,
    };
    match discovery.check(launch, &target, &settings.managed_document_grants) {
        Check::Ready(rules, _) => required
            .iter()
            .all(|&resource| {
                rules
                    .iter()
                    .any(|rule| rule.target() == (request.vault, resource))
            })
            .then_some(())
            .ok_or(Refusal::Denied),
        Check::Waiting | Check::Unavailable => Err(Refusal::Unavailable),
    }
}

fn discover_local_vaults(
    authority: &Coordinator,
    settings: &Configuration,
    principal: PrincipalId,
    after: Option<VaultId>,
) -> Result<broker::catalog::Page, Refusal> {
    let catalog = settings.catalog.as_ref().ok_or(Refusal::Unavailable)?;
    let mut entries = Vec::with_capacity(broker::catalog::PAGE_LIMIT);
    let mut more = false;
    for (&vault, paths) in &catalog.vaults {
        if after.is_some_and(|after| vault <= after)
            || !authority
                .local_vault_assigned(
                    principal,
                    vault,
                    settings.enrollments.contains_key(&(principal, vault)),
                )
                .map_err(|_| Refusal::Unavailable)?
        {
            continue;
        }
        if entries.len() == broker::catalog::PAGE_LIMIT {
            more = true;
            break;
        }
        let label = paths
            .registration
            .as_ref()
            .map_or("Local vault", |registration| registration.label());
        entries.push(broker::catalog::Entry {
            id: vault.0,
            label: label.to_owned(),
        });
    }
    Ok(broker::catalog::Page { entries, more })
}

#[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
fn discover_protected_policy(
    authority: &Coordinator,
    settings: &Configuration,
    principal: PrincipalId,
    request: broker::protected_policy::Request,
) -> Result<Option<broker::protected_policy::Row>, Refusal> {
    use broker::protected_policy::Row;
    let vault = request.vault;
    let scopes = settings
        .folder
        .as_ref()
        .and_then(|provider| provider.catalog.vaults.get(&vault))
        .ok_or(Refusal::Denied)?;
    if !settings.enrollments.contains_key(&(principal, vault))
        || !authority
            .local_vault_assigned(principal, vault, true)
            .map_err(|_| Refusal::Unavailable)?
    {
        return Err(Refusal::Denied);
    }
    if request.index == broker::protected_policy::FEATURES_INDEX {
        // This is a display hint after the same caller/vault checks as the
        // policy rows. Each operation independently checks its own grants.
        let catalog = &settings
            .folder
            .as_ref()
            .ok_or(Refusal::Unavailable)?
            .catalog;
        return Ok(Some(Row::Features(broker::protected_policy::Features {
            sharing: settings.shared_hosts.contains_key(&vault)
                || catalog.shared_enrollments.contains_key(&(principal, vault))
                || catalog
                    .hosted_share_recipients
                    .contains_key(&(principal, vault))
                || catalog
                    .hosted_share_owners
                    .iter()
                    .any(|((id, _), (owner, _))| *id == vault && *owner == principal)
                || scopes
                    .local_shares
                    .keys()
                    .any(|(owner, recipient, _)| *owner == principal || *recipient == principal),
            database: !scopes.databases.is_empty()
                || !scopes.postgres.is_empty()
                || !scopes.database_setups.is_empty()
                || !scopes.postgres_setups.is_empty(),
            sql_server: !scopes.sql_server.is_empty() || !scopes.sql_server_setups.is_empty(),
            directory: settings.managed_directory_reviews.contains_key(&vault),
            audit: settings.managed_audit_bindings.contains_key(&vault),
        })));
    }
    let mut index = request.index as usize;
    for (&(id, collection), path) in &settings.protected_mount_paths {
        if id != vault
            || scopes
                .first_imports
                .get(&collection)
                .is_none_or(|scope| scope.operator != principal)
            || !authority
                .document_setup_assigned(principal, vault, collection)
                .map_err(|_| Refusal::Unavailable)?
        {
            continue;
        }
        if index == 0 {
            return Ok(Some(Row::Folder {
                collection,
                path: path.to_str().ok_or(Refusal::Unavailable)?.to_owned(),
            }));
        }
        index -= 1;
    }
    settings
        .protected_programs
        .values()
        .nth(index)
        .map(|program| {
            Ok(Row::Program {
                path: program
                    .path
                    .to_str()
                    .ok_or(Refusal::Unavailable)?
                    .to_owned(),
                signer: program.signer_sha256,
            })
        })
        .transpose()
}

#[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
fn reload_protected_policy(
    authority: &Coordinator,
    settings: &mut Configuration,
    enrollment: Option<&mut enrollment::manager::Manager>,
    vault: VaultId,
    step: &std::cell::Cell<&'static str>,
) -> io::Result<()> {
    step.set("installed");
    let loaded = super::installed::reload()?;
    let new = loaded.broker;
    step.set("catalog");
    let catalog = new.catalog.ok_or_else(fault)?;
    let refresh = |provider: &mut Option<Arc<provider::Provider>>| {
        if let Some(provider) = provider {
            let mut copy = (**provider).clone();
            copy.catalog = Arc::clone(&catalog);
            *provider = Arc::new(copy);
        }
    };
    refresh(&mut settings.folder);
    refresh(&mut settings.history_provider);
    if let Some(enrollment) = enrollment {
        enrollment.replace_catalog(Arc::clone(&catalog));
    }
    settings.catalog = Some(catalog);
    settings.protected_mount_paths = new.protected_mount_paths;
    settings.protected_programs = new.protected_programs;
    settings.grants = new.grants;
    step.set("finish");
    authority
        .finish_protected_policy_reload(vault, settings.grants.clone(), loaded.setup_grants)
        .map_err(|_| fault())
}

fn discover_setup_collections(
    authority: &Coordinator,
    settings: &Configuration,
    principal: PrincipalId,
    request: broker::catalog::SetupRequest,
) -> Result<broker::catalog::Page, Refusal> {
    use broker::catalog::SetupKind;
    let catalog = settings.catalog.as_ref().ok_or(Refusal::Unavailable)?;
    let paths = catalog.vaults.get(&request.vault).ok_or(Refusal::Denied)?;
    let enrolled = settings
        .enrollments
        .contains_key(&(principal, request.vault));
    let published = match request.kind {
        SetupKind::ImportedFolders | SetupKind::ReadyDedicatedFolders => Some(true),
        SetupKind::PendingFolderMigrations => Some(false),
        SetupKind::FirstFile | SetupKind::FolderMigration => None,
    };
    let publication = if let Some(published) = published {
        if !enrolled {
            return Err(Refusal::Denied);
        }
        let service = crate::ipc::windows::service_user_sid().map_err(|_| Refusal::Unavailable)?;
        let pin = crate::windows_security::pin_service_directory(&paths.ledger_directory, &service)
            .map_err(|_| Refusal::Unavailable)?;
        let ledger = crate::auth::ledger::windows_key::open(&paths.ledger_directory, request.vault)
            .map_err(|_| Refusal::Unavailable)?;
        Some((pin, ledger, published))
    } else {
        None
    };
    let assignments: Box<dyn Iterator<Item = ([u8; 16], PrincipalId)>> = match request.kind {
        SetupKind::FirstFile | SetupKind::ReadyDedicatedFolders => Box::new(
            paths
                .first_imports
                .iter()
                .map(|(&collection, import)| (collection, import.operator)),
        ),
        SetupKind::FolderMigration
        | SetupKind::ImportedFolders
        | SetupKind::PendingFolderMigrations => Box::new(
            paths
                .folder_migrations
                .iter()
                .map(|(&collection, migration)| (collection, migration.operator)),
        ),
    };
    let mut entries = Vec::with_capacity(broker::catalog::PAGE_LIMIT);
    let mut more = false;
    for (collection, operator) in assignments {
        if request.after.is_some_and(|after| collection <= after)
            || principal != operator
            || !authority
                .document_setup_assigned(principal, request.vault, collection)
                .map_err(|_| Refusal::Unavailable)?
        {
            continue;
        }
        if let Some((_pin, ledger, published)) = &publication {
            let review = app_review::review_collection(
                &paths.folder_migrations,
                &paths.first_imports,
                collection,
            )
            .ok_or(Refusal::Unavailable)?;
            use crate::auth::ledger::Error as LedgerError;
            match review.published(ledger) {
                Ok(value) if value == *published => {}
                Ok(_)
                | Err(
                    LedgerError::Revoked
                    | LedgerError::MissingCredential
                    | LedgerError::ApprovalMismatch
                    | LedgerError::CollectionSetupConflict,
                ) => continue,
                Err(_) => return Err(Refusal::Unavailable),
            }
        }
        let label = match request.kind {
            SetupKind::FolderMigration
            | SetupKind::ImportedFolders
            | SetupKind::PendingFolderMigrations
                if enrolled =>
            {
                paths
                    .folder_migrations
                    .get(&collection)
                    .ok_or(Refusal::Unavailable)?
                    .folder_label
                    .as_str()
            }
            SetupKind::ReadyDedicatedFolders => "Mexasafe folder",
            _ => "Protected folder",
        };
        if entries.len() == broker::catalog::PAGE_LIMIT {
            more = true;
            break;
        }
        entries.push(broker::catalog::Entry {
            id: collection,
            label: label.to_owned(),
        });
    }
    Ok(broker::catalog::Page { entries, more })
}

fn discover_databases(
    authority: &Coordinator,
    settings: &Configuration,
    launch: LaunchIdentity,
    request: broker::resources::Request,
    access: vault_protocol::database::Access,
) -> Result<broker::resources::Page, Refusal> {
    let principal = launch.execution().principal;
    if !settings
        .enrollments
        .contains_key(&(principal, request.vault))
    {
        return Err(Refusal::Denied);
    }
    let provider = settings.database.as_ref().ok_or(Refusal::Unavailable)?;
    let catalog = &provider.catalog;
    authority
        .database_resource_grants(principal, request, access, |resource| {
            catalog
                .configured_database(request.vault, resource, access)
                .and_then(|(database, _)| catalog.database_connectors.get(&database.connector))
                .is_some_and(|profile| profile.sha256 != [0; 32])
        })
        .map_err(|_| Refusal::Unavailable)
}

fn discover_resources(
    authority: &Coordinator,
    settings: &Configuration,
    discovery: &mut directory_discovery::Discovery,
    launch: LaunchIdentity,
    request: broker::resources::Request,
    metadata: bool,
) -> Result<broker::resources::Page, Refusal> {
    use directory_discovery::{Check, Resources, Target};

    let principal = launch.execution().principal;
    if !settings
        .enrollments
        .contains_key(&(principal, request.vault))
    {
        return Err(Refusal::Denied);
    }
    let target = Target {
        vault: request.vault,
        resources: Resources::Vault,
        operation: if metadata {
            Operation::BrowseMetadata
        } else {
            Operation::View
        },
    };
    match discovery.check(launch, &target, &settings.managed_document_grants) {
        Check::Ready(rules, _) => {
            let grants: Vec<_> = rules
                .into_iter()
                .map(|rule| rule.grant_for(principal))
                .collect();
            authority
                .resource_grants_with_directory(principal, request, &grants, target.operation)
                .map_err(|_| Refusal::Unavailable)
        }
        Check::Unavailable => (if metadata {
            authority.metadata_resource_grants(principal, request)
        } else {
            authority.resource_grants(principal, request)
        })
        .map_err(|_| Refusal::Unavailable)
        .and_then(|page| {
            (!page.entries.is_empty())
                .then_some(page)
                .ok_or(Refusal::Unavailable)
        }),
        Check::Waiting => Err(Refusal::Unavailable),
    }
}

#[derive(Clone, Copy)]
enum ProfileLookup<'a> {
    Application,
    Metadata,
    FolderFile {
        length: u64,
        approved: Option<&'a BTreeMap<ProfileId, Mode>>,
        name: &'a str,
    },
}

fn discover_profiles(
    authority: &Coordinator,
    settings: &Configuration,
    discovery: &mut directory_discovery::Discovery,
    launch: LaunchIdentity,
    request: broker::profiles::Request,
    lookup: ProfileLookup<'_>,
) -> Result<broker::profiles::Page, Refusal> {
    use directory_discovery::{Check, Resources, Target};

    let metadata = matches!(lookup, ProfileLookup::Metadata);
    let principal = launch.execution().principal;
    if !settings
        .enrollments
        .contains_key(&(principal, request.vault))
    {
        return Err(Refusal::Denied);
    }
    let direct = authority
        .application_discovery_grant(principal, request.vault, request.resource, metadata)
        .map_err(|_| Refusal::Unavailable)?;
    let collection = || {
        if settings.document_profiles.values().any(|profile| {
            profile.allow_view != metadata
                && profile
                    .collections
                    .iter()
                    .any(|scope| scope.vault == request.vault)
        }) {
            settings.owned_document_collection(principal, request.vault, request.resource)
        } else {
            None
        }
    };
    if let Some(edit) = direct
        && (metadata || edit)
    {
        return Ok(profile_page(settings, request, lookup, edit, collection()));
    }
    let target = Target {
        vault: request.vault,
        resources: Resources::File(request.resource),
        operation: if metadata {
            Operation::BrowseMetadata
        } else {
            Operation::View
        },
    };
    let edit = match discovery.check(launch, &target, &settings.managed_document_grants) {
        Check::Ready(rules, _) if metadata => rules
            .iter()
            .any(|rule| {
                rule.operation() == Operation::BrowseMetadata
                    && rule.target() == (request.vault, request.resource)
            })
            .then_some(false)
            .ok_or(Refusal::Denied)?,
        Check::Ready(rules, _) => {
            crate::domain::file_edit_access(&rules, (request.vault, request.resource))
                .or(direct)
                .ok_or(Refusal::Denied)?
        }
        Check::Unavailable => direct.ok_or(Refusal::Unavailable)?,
        Check::Waiting => return Err(Refusal::Unavailable),
    };
    Ok(profile_page(settings, request, lookup, edit, collection()))
}

fn discover_shared_profiles(
    authority: &Coordinator,
    settings: &Configuration,
    principal: PrincipalId,
    request: broker::profiles::Request,
    host_edit: bool,
) -> Result<broker::profiles::Page, Refusal> {
    use broker::profiles::{Entry, PAGE_LIMIT, Page};
    let can_edit = authority
        .application_discovery_grant(principal, request.vault, request.resource, false)
        .map_err(|_| Refusal::Unavailable)?
        .ok_or(Refusal::Denied)?;
    let after = request.after.unwrap_or(ProfileId([0; 16]));
    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    if let Some(path) = settings.shared_views.as_ref().and_then(|configuration| {
        configuration
            .mount_paths
            .get(&(request.vault, request.resource))
    }) {
        let profile = crate::installed_policy::PROTECTED_SHARE_PROFILE;
        let entries = (profile > after
            && protected_shared::configured(settings, principal, request.vault, request.resource)
                .is_some())
        .then(|| Entry {
            profile,
            label: path.display().to_string(),
            checkpoint_resume: false,
            edit_granted: host_edit && can_edit,
        })
        .into_iter()
        .collect();
        return Ok(Page {
            entries,
            more: false,
        });
    }
    let mut entries: Vec<_> = settings
        .document_profiles
        .keys()
        .copied()
        .filter(|&profile| profile > after)
        .filter_map(|profile| {
            let scope = vault_protocol::sharing::document::Open {
                vault: request.vault,
                resource: request.resource,
                profile,
                mode: broker::Mode::View,
            };
            let (_, application, _) = settings.shared_view_route(principal, scope)?;
            Some(Entry {
                profile,
                label: application.label.clone(),
                checkpoint_resume: false,
                edit_granted: host_edit
                    && can_edit
                    && settings
                        .shared_view_route(
                            principal,
                            vault_protocol::sharing::document::Open {
                                mode: broker::Mode::Edit,
                                ..scope
                            },
                        )
                        .is_some(),
            })
        })
        .take(PAGE_LIMIT + 1)
        .collect();
    let more = entries.len() > PAGE_LIMIT;
    entries.truncate(PAGE_LIMIT);
    Ok(Page { entries, more })
}

fn profile_page(
    settings: &Configuration,
    request: broker::profiles::Request,
    lookup: ProfileLookup<'_>,
    edit_granted: bool,
    collection: Option<CollectionIdentity>,
) -> broker::profiles::Page {
    use broker::profiles::{Entry, PAGE_LIMIT, Page};
    let metadata = matches!(lookup, ProfileLookup::Metadata);
    let (length, approved, name) = match lookup {
        ProfileLookup::FolderFile {
            length,
            approved,
            name,
        } => (Some(length), approved, Some(name)),
        _ => (None, None, None),
    };
    let checkpoint_resume = edit_granted && !metadata;
    let after = request.after.unwrap_or(ProfileId([0; 16]));
    let configured = settings
        .document_profiles
        .iter()
        .filter_map(|(&id, profile)| {
            let target = (request.vault, request.resource);
            let eligible = if metadata {
                profile.permits_metadata(target, collection)
            } else {
                !profile.handoff_helper
                    && profile.allow_view
                    && profile.permits_local_file(target, collection)
                    && name.is_none_or(|name| profile.lists_file_named(name))
            };
            (eligible && length.is_none_or(|length| length <= u64::from(profile.transfer_limit)))
                .then_some((
                    id,
                    profile.label.as_str(),
                    profile.allow_edit,
                    profile.permits_checkpoint_resume(),
                ))
        });
    let candidates = settings
        .reference_editor
        .iter()
        .filter(|editor| {
            !metadata
                && length.is_none_or(|length| {
                    length <= u64::from(settings.document_transfer_limit(editor.profile))
                })
        })
        .map(|editor| (editor.profile, editor.label.as_str(), true, false))
        .chain(configured);
    let mut page = BTreeMap::new();
    for (profile, label, allow_edit, allow_checkpoint) in
        candidates.filter(|candidate| candidate.0 > after)
    {
        let can_edit = match approved {
            Some(apps) => match apps.get(&profile) {
                Some(mode) => allow_edit && *mode == Mode::Edit,
                None => continue,
            },
            None => allow_edit,
        };
        page.insert(
            profile,
            (label, can_edit, allow_checkpoint && approved.is_none()),
        );
        if page.len() > PAGE_LIMIT + 1 {
            page.pop_last();
        }
    }
    let more = page.len() > PAGE_LIMIT;
    let entries = page
        .into_iter()
        .take(PAGE_LIMIT)
        .map(|(profile, (label, allow_edit, allow_checkpoint))| Entry {
            profile,
            label: label.to_owned(),
            edit_granted: edit_granted && allow_edit,
            checkpoint_resume: checkpoint_resume && allow_checkpoint,
        })
        .collect();
    Page { entries, more }
}

fn control_host_snapshot(
    runtime: &Runtime,
    queue: &mut VecDeque<Job>,
    scope: HostingScope,
    tracked: Option<&TrackedOpen>,
    stop: bool,
) -> Result<broker::OpenState, Refusal> {
    if !runtime.permits_hosting(scope.principal, scope.vault, scope.resource) {
        return Err(Refusal::Denied);
    }
    let Some(tracked) = tracked else {
        return Ok(broker::OpenState::Ended);
    };
    let session = tracked.receipt.session;
    let authority = runtime.authority();
    if stop
        && authority
            .cancel_active_open(session)
            .map_err(|_| Refusal::Unavailable)?
            == OpenCancellation::Canceled
    {
        queue.retain(|job| !matches!(job, Job::Hosting(open) if open.attempt.session == session));
    }
    authority
        .observed_open_state(session)
        .map_err(|_| Refusal::Unavailable)
}

fn register_host_snapshot(
    runtime: &Runtime,
    settings: &Configuration,
    queue: &mut VecDeque<Job>,
    open: Open,
    login: LaunchIdentity,
) -> Result<SessionId, Refusal> {
    if queue.len() >= QUEUE_CAPACITY {
        return Err(Refusal::Unavailable);
    }
    let principal = login.execution().principal;
    if !runtime.permits_hosting(principal, open.vault, open.resource)
        || (open.mode == broker::Mode::Edit
            && !runtime.permits_hosting_edit(principal, open.vault, open.resource))
    {
        return Err(Refusal::Denied);
    }
    let provider = settings.host_provider.as_ref().ok_or(Refusal::Denied)?;
    let enrollment = settings
        .enrollments
        .get(&(principal, open.vault))
        .ok_or(Refusal::Denied)?;
    let launch = login
        .for_profile(HOST_SNAPSHOT_PROFILE)
        .map_err(|_| Refusal::Unavailable)?;
    let authority = runtime.authority();
    let now = authority.now();
    let deadline = now.saturating_add(APPROVAL_MS);
    let intent = ApprovalIntent::for_editor(
        open,
        launch.execution(),
        enrollment.credential,
        enrollment.presence,
        now.saturating_add(SESSION_MS),
    );
    let attempt = authority
        .begin_authentication(deadline, intent.clone())
        .map_err(|error| match error {
            coordinator::Error::Denied(_) => Refusal::Denied,
            _ => Refusal::Unavailable,
        })?;
    queue.push_back(Job::Hosting(Box::new(HostingJob {
        launch,
        attempt,
        deadline,
        intent,
        provider: Arc::clone(provider),
    })));
    Ok(attempt.session)
}

fn register_shared_view(
    authority: &Coordinator,
    settings: &Configuration,
    queue: &mut VecDeque<Job>,
    request: broker::SharedView,
    login: LaunchIdentity,
) -> Result<SessionId, Refusal> {
    if queue.len() >= QUEUE_CAPACITY {
        return Err(Refusal::Unavailable);
    }
    let scope = vault_protocol::sharing::document::Open {
        vault: request.vault,
        resource: request.resource,
        profile: request.profile,
        mode: request.mode,
    };
    if request.profile == crate::installed_policy::PROTECTED_SHARE_PROFILE {
        #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
        return protected_shared::register(authority, settings, queue, request, login);
        #[cfg(not(all(feature = "winfsp-pilot", mexasafe_native_workspace)))]
        return Err(Refusal::Unavailable);
    }
    let (route, app, enrollment) = settings
        .shared_view_route(login.execution().principal, scope)
        .ok_or(Refusal::Denied)?;
    let transfer_limit = NonZeroU32::new(app.transfer_limit).ok_or(Refusal::Denied)?;
    let configuration = settings.shared_views.as_ref().ok_or(Refusal::Denied)?;
    let name = configuration
        .documents
        .get(&(request.vault, request.resource))
        .and_then(|name| Name::new(name.as_str()).ok())
        .ok_or(Refusal::Denied)?;
    let pins = *configuration
        .reader_pins
        .get(&request.profile)
        .ok_or(Refusal::Denied)?;
    let launch = login
        .for_profile(request.profile)
        .map_err(|_| Refusal::Unavailable)?;
    let now = authority.now();
    let deadline = now.saturating_add(APPROVAL_MS);
    let intent = ApprovalIntent::for_editor(
        Open {
            id: request.id,
            vault: request.vault,
            resource: request.resource,
            mode: request.mode,
        },
        launch.execution(),
        enrollment.credential,
        enrollment.presence,
        now.saturating_add(SESSION_MS),
    );
    let attempt = authority
        .begin_authentication(deadline, intent.clone())
        .map_err(|error| match error {
            coordinator::Error::Denied(_) => Refusal::Denied,
            _ => Refusal::Unavailable,
        })?;
    queue.push_back(Job::SharedView(Box::new(SharedViewJob {
        launch,
        attempt,
        deadline,
        intent,
        executable: app.executable.clone(),
        transfer_limit,
        route: Arc::clone(route),
        configuration: Arc::clone(configuration),
        name,
        pins,
    })));
    Ok(attempt.session)
}

fn register(
    runtime: &Runtime,
    settings: &Configuration,
    queue: &mut VecDeque<Job>,
    directory_open: &mut Option<DirectoryOpen>,
    request: broker::ApplicationOpen,
    launch: LaunchIdentity,
) -> Result<SessionId, Refusal> {
    if queue.len() >= QUEUE_CAPACITY {
        return Err(Refusal::Unavailable);
    }
    let broker::ApplicationOpen {
        open,
        profile: requested,
        resume_checkpoint,
    } = request;
    if resume_checkpoint && requested.is_none() {
        return Err(Refusal::Denied);
    }
    let profile = requested
        .or_else(|| {
            settings
                .reference_editor
                .as_ref()
                .map(|editor| editor.profile)
        })
        .ok_or(Refusal::Denied)?;
    let launch = if launch.execution().profile == profile {
        launch
    } else {
        launch
            .for_profile(profile)
            .map_err(|_| Refusal::Unavailable)?
    };
    queue_document(
        runtime.authority(),
        settings,
        queue,
        open,
        launch,
        DocumentPurpose::Open { resume_checkpoint },
        Some((runtime, directory_open)),
    )
}

fn register_metadata(
    runtime: &Runtime,
    settings: &Configuration,
    queue: &mut VecDeque<Job>,
    directory_open: &mut Option<DirectoryOpen>,
    request: MetadataOpen,
    launch: LaunchIdentity,
) -> Result<SessionId, Refusal> {
    if queue.len() >= QUEUE_CAPACITY {
        return Err(Refusal::Unavailable);
    }
    if !settings.document_profiles.contains_key(&request.profile) {
        return Err(Refusal::Denied);
    }
    let launch = launch
        .for_profile(request.profile)
        .map_err(|_| Refusal::Unavailable)?;
    let open = Open {
        id: request.id,
        vault: request.vault,
        resource: request.resource,
        mode: broker::Mode::View,
    };
    queue_document(
        runtime.authority(),
        settings,
        queue,
        open,
        launch,
        DocumentPurpose::Metadata,
        Some((runtime, directory_open)),
    )
}

fn register_folder(
    runtime: &Runtime,
    settings: &Configuration,
    queue: &mut VecDeque<Job>,
    directory_open: &mut Option<DirectoryOpen>,
    request: FolderOpen<'_>,
    launch: &LaunchIdentity,
    context: FolderOpenContext,
) -> Result<SessionId, Refusal> {
    let authority = runtime.authority();
    if queue.len() >= QUEUE_CAPACITY {
        return Err(Refusal::Unavailable);
    }
    if settings.folder.is_none() {
        return Err(Refusal::Denied);
    }
    let collection = context
        .dedicated
        .as_ref()
        .map(|directory| directory.collection)
        .or_else(|| settings.owned_folder_collection(launch.execution().principal, request));
    let (profile_id, profile) =
        select_folder_profile(&settings.document_profiles, request, None, collection)?;
    let resources = request.resources.iter().copied().map(ResourceId).collect();
    let launch = launch
        .for_profile(profile_id)
        .map_err(|_| Refusal::Unavailable)?;
    let execution = launch.execution();
    let enrollment = settings
        .enrollments
        .get(&(execution.principal, request.vault))
        .ok_or(Refusal::Denied)?;
    if context.explorer && enrollment.presence != PresenceProfile::ConnectionMonitored {
        return Err(Refusal::Denied);
    }
    let now = authority.now();
    let deadline = now.saturating_add(APPROVAL_MS);
    let intent = ApprovalIntent {
        execution,
        vault: request.vault,
        resources,
        operations: vec![Operation::BrowseMetadata],
        credential: enrollment.credential,
        presence_profile: enrollment.presence,
        // ADR 0776: connection-monitored local folders end on revocation,
        // rather than asking for a second assertion after a wall-clock limit.
        expires_at: if enrollment.presence == PresenceProfile::ConnectionMonitored {
            u64::MAX
        } else {
            now.saturating_add(SESSION_MS)
        },
    };
    let attempt = authority.begin_folder_metadata_with_source(
        deadline,
        intent.clone(),
        context.source.as_ref().map(|(source, _)| *source),
    );
    if matches!(
        attempt,
        Err(coordinator::Error::Denied(
            crate::sessions::Denied::PolicyDenied
        ))
    ) && !context.explorer
    {
        let required = authority
            .folder_directory_requirements(execution.principal, intent.vault, &intent.resources)
            .map_err(|_| Refusal::Unavailable)?;
        if let Some(rules) = managed_open_rules(settings, &launch, &intent, &required) {
            return start_directory_open(
                runtime,
                directory_open,
                launch,
                intent,
                profile.executable.clone(),
                rules,
                DirectoryOpenContext {
                    // Managed directory lookups keep the hardware prompt.
                    folder: Some(FolderJob {
                        migration: context.migration,
                        dedicated: None,
                        explorer: false,
                        scoped_explorer: false,
                        allow_app_access: false,
                        unlocked_apps: None,
                    }),
                    source: context.source,
                    resume_checkpoint: false,
                },
            );
        }
    }
    let attempt = attempt.map_err(|error| match error {
        coordinator::Error::Denied(_) => Refusal::Denied,
        _ => Refusal::Unavailable,
    })?;
    queue.push_back(Job::Open(OpenJob {
        launch,
        attempt,
        deadline,
        intent,
        executable: Some(profile.executable.clone()),
        source_interactive: context.source.map(|(_, interactive)| interactive),
        resume_checkpoint: false,
        folder: Some(FolderJob {
            migration: context.migration,
            dedicated: context.dedicated,
            explorer: context.explorer,
            scoped_explorer: context.scoped_explorer,
            allow_app_access: true,
            unlocked_apps: context
                .unlocked
                .as_ref()
                .map(|unlocked| Arc::clone(&unlocked.apps)),
        }),
        unlocked_key: context.unlocked.map(|unlocked| unlocked.key),
        unlocked_apps: None,
    }));
    Ok(attempt.session)
}

fn workspace_handoff_binding(
    runtime: &Runtime,
    receipts: &VecDeque<TrackedOpen>,
    owner: ExecutionIdentity,
    receipt: OpenReceipt,
) -> Result<
    (
        crate::coordinator::DocumentTarget,
        ExecutionIdentity,
        vault_protocol::VersionId,
        u64,
    ),
    Refusal,
> {
    if !receipts.iter().any(|open| open.matches(receipt, owner)) {
        return Err(Refusal::Denied);
    }
    let (target, caller) = runtime
        .workspace_handoff_source(receipt.session, owner)
        .ok_or(Refusal::Denied)?;
    let authority = runtime.authority();
    let (version, length) = authority
        .delivered_workspace_document(caller, target)
        .map_err(|error| match error {
            coordinator::Error::Denied(_) | coordinator::Error::UnknownSession => Refusal::Denied,
            _ => Refusal::Unavailable,
        })?;
    Ok((target, caller, version, length))
}

fn discover_workspace_handoff(
    runtime: &Runtime,
    settings: &Configuration,
    receipts: &VecDeque<TrackedOpen>,
    owner: ExecutionIdentity,
    request: broker::WorkspaceHandoffProfiles,
) -> Result<broker::profiles::WorkspaceHandoffPage, Refusal> {
    let (target, caller, version, length) =
        workspace_handoff_binding(runtime, receipts, owner, request.source)?;
    if request.version.is_some_and(|expected| expected != version) {
        return Err(Refusal::Denied);
    }
    if !settings
        .enrollments
        .contains_key(&(caller.principal, target.vault))
    {
        return Err(Refusal::Denied);
    }
    let after = request.after.unwrap_or(ProfileId([0; 16]));
    let authority = runtime.authority();
    let mut candidates = settings
        .document_profiles
        .iter()
        .filter_map(|(&recipient, profile)| {
            if recipient <= after
                || !profile.allow_view
                || !profile.resources.contains(&(target.vault, target.resource))
                || length > u64::from(profile.transfer_limit)
            {
                return None;
            }
            let permitted = |mode| {
                authority
                    .authorize_handoff_request(
                        caller,
                        target,
                        vault_protocol::document::Handoff {
                            recipient,
                            version,
                            mode,
                        },
                    )
                    .is_ok()
            };
            permitted(Mode::View).then(|| broker::profiles::Entry {
                profile: recipient,
                label: profile.label.clone(),
                edit_granted: profile.allow_edit && permitted(Mode::Edit),
                checkpoint_resume: false,
            })
        });
    Ok(broker::profiles::WorkspaceHandoffPage {
        version,
        apps: broker::profiles::Page {
            entries: candidates
                .by_ref()
                .take(broker::profiles::PAGE_LIMIT)
                .collect(),
            more: candidates.next().is_some(),
        },
    })
}

fn request_workspace_handoff(
    runtime: &Runtime,
    settings: &Configuration,
    queue: &mut VecDeque<Job>,
    receipts: &VecDeque<TrackedOpen>,
    owner: ExecutionIdentity,
    request: broker::WorkspaceHandoff,
) -> Result<SessionId, Refusal> {
    if queue.len() >= QUEUE_CAPACITY {
        return Err(Refusal::Unavailable);
    }
    let (target, caller, version, length) =
        workspace_handoff_binding(runtime, receipts, owner, request.source)?;
    if version != request.version {
        return Err(Refusal::Denied);
    }
    let authority = runtime.authority();
    let submission = HandoffSubmission {
        caller,
        target,
        id: request.id,
        request: vault_protocol::document::Handoff {
            recipient: request.recipient,
            version,
            mode: request.mode,
        },
        length,
    };
    let (launch, interactive) = runtime.handoff_launch(&submission).ok_or(Refusal::Denied)?;
    let deadline = authority.now().saturating_add(APPROVAL_MS);
    queue_document(
        authority,
        settings,
        queue,
        Open {
            id: request.id,
            vault: target.vault,
            resource: target.resource,
            mode: request.mode,
        },
        launch,
        DocumentPurpose::Handoff(submission, interactive, deadline),
        None,
    )
}

fn track_open(
    receipts: &mut VecDeque<TrackedOpen>,
    owner: ExecutionIdentity,
    request: RequestId,
    outcome: Result<SessionId, Refusal>,
) {
    if let Ok(session) = outcome {
        remember_open(
            receipts,
            TrackedOpen {
                receipt: OpenReceipt { request, session },
                owner,
                cancel_active: false,
            },
        );
    }
}

fn remember_open(receipts: &mut VecDeque<TrackedOpen>, open: TrackedOpen) {
    if receipts.len() == RECEIPT_CAPACITY {
        receipts.pop_front();
    }
    receipts.push_back(open);
}

fn queue_document(
    authority: &Coordinator,
    settings: &Configuration,
    queue: &mut VecDeque<Job>,
    open: Open,
    launch: LaunchIdentity,
    purpose: DocumentPurpose,
    directory: Option<(&Runtime, &mut Option<DirectoryOpen>)>,
) -> Result<SessionId, Refusal> {
    let execution = launch.execution();
    let resume_checkpoint = matches!(
        &purpose,
        DocumentPurpose::Open {
            resume_checkpoint: true
        } | DocumentPurpose::FolderSelection {
            resume_checkpoint: true,
            ..
        }
    );
    if resume_checkpoint
        && (open.mode != broker::Mode::Edit
            || !settings
                .document_profiles
                .get(&execution.profile)
                .is_some_and(DocumentLaunch::permits_checkpoint_resume))
    {
        return Err(Refusal::Denied);
    }
    let executable = match &purpose {
        DocumentPurpose::Metadata => settings.metadata_executable(execution, open),
        DocumentPurpose::HistoryPreview(submission, _) => settings
            .document_profiles
            .get(&execution.profile)
            .filter(|configured| {
                configured.permits_history_preview(
                    (open.vault, open.resource),
                    submission.collection,
                    submission.length,
                )
            })
            .map(|configured| configured.executable.as_path()),
        DocumentPurpose::Handoff(submission, _, _)
            if submission.length
                > u64::from(settings.document_transfer_limit(execution.profile)) =>
        {
            return Err(Refusal::Denied);
        }
        _ => settings.document_executable(
            execution.profile,
            open,
            execution.principal,
            matches!(
                &purpose,
                DocumentPurpose::Open { .. } | DocumentPurpose::FolderSelection { .. }
            ),
            matches!(&purpose, DocumentPurpose::Handoff(..)),
        ),
    }
    .ok_or(Refusal::Denied)?;
    let enrollment = settings
        .enrollments
        .get(&(execution.principal, open.vault))
        .ok_or(Refusal::Denied)?;
    let now = authority.now();
    let (deadline, expires_at) = match &purpose {
        DocumentPurpose::Handoff(submission, _, queued_deadline) => {
            let grant_deadline =
                submission
                    .check_authority(authority)
                    .map_err(|failure| match failure {
                        vault_protocol::document::Failure::Unavailable => Refusal::Unavailable,
                        _ => Refusal::Denied,
                    })?;
            (
                (*queued_deadline).min(grant_deadline),
                now.saturating_add(SESSION_MS).min(grant_deadline),
            )
        }
        // ADR 0776: the coordinator caps this at the verified folder session.
        DocumentPurpose::FolderSelection {
            unlocked_key: Some(_),
            ..
        } => (now.saturating_add(APPROVAL_MS), u64::MAX),
        _ => (
            now.saturating_add(APPROVAL_MS),
            now.saturating_add(SESSION_MS),
        ),
    };
    #[cfg(test)]
    let expires_at = if matches!(purpose, DocumentPurpose::Open { .. })
        && open.mode == Mode::View
        && super::installed::media_renewal_fixture_enabled(
            open.vault,
            open.resource,
            execution.profile,
        ) {
        // Leave fifteen seconds to establish the workspace before the normal renewal window.
        now.saturating_add(APPROVAL_MS + 15_000)
    } else {
        expires_at
    };
    let mut intent = ApprovalIntent::for_editor(
        open,
        execution,
        enrollment.credential,
        enrollment.presence,
        expires_at,
    );
    let folder_source = match &purpose {
        DocumentPurpose::FolderSelection {
            source,
            interactive,
            ..
        } => Some((*source, interactive.clone())),
        _ => None,
    };
    let unlocked_key = match &purpose {
        DocumentPurpose::FolderSelection { unlocked_key, .. } => unlocked_key.clone(),
        _ => None,
    };
    let unlocked_apps = match &purpose {
        DocumentPurpose::FolderSelection { unlocked_apps, .. } => unlocked_apps.clone(),
        _ => None,
    };
    let attempt = match &purpose {
        DocumentPurpose::Handoff(submission, _, _) => authority.begin_handoff_authentication(
            deadline,
            intent.clone(),
            submission.target.session,
            submission.caller,
            submission.request.version,
        ),
        DocumentPurpose::Metadata => {
            intent.operations = vec![Operation::BrowseMetadata];
            authority.begin_metadata_authentication(deadline, intent.clone())
        }
        DocumentPurpose::Open { .. } => authority.begin_authentication(deadline, intent.clone()),
        DocumentPurpose::HistoryPreview(submission, _) => authority
            .begin_history_preview_authentication(
                deadline,
                intent.clone(),
                HistoryPreviewSource {
                    target: submission.source,
                    execution: submission.caller,
                },
                HistoryPreviewScope {
                    collection: submission.collection,
                    checkpoint: submission.checkpoint,
                    current: submission.request.current,
                    retained: submission.request.retained,
                    length: submission.length,
                },
            ),
        DocumentPurpose::FolderSelection { source, .. } => authority
            .begin_document_authentication_from_folder(deadline, intent.clone(), Some(*source)),
    };
    if !matches!(
        purpose,
        DocumentPurpose::Handoff(..) | DocumentPurpose::HistoryPreview(..)
    ) && unlocked_key.is_none()
        && matches!(
            attempt,
            Err(coordinator::Error::Denied(
                crate::sessions::Denied::PolicyDenied
            ))
        )
        && let Some((runtime, pending)) = directory
        && let Some(rules) = managed_open_rules(settings, &launch, &intent, &intent.resources)
    {
        return start_directory_open(
            runtime,
            pending,
            launch,
            intent,
            executable.to_owned(),
            rules,
            DirectoryOpenContext {
                source: folder_source,
                resume_checkpoint,
                ..Default::default()
            },
        );
    }
    let attempt = attempt.map_err(|error| match error {
        coordinator::Error::Denied(_) => Refusal::Denied,
        _ => Refusal::Unavailable,
    })?;
    queue.push_back(Job::Open(OpenJob {
        launch,
        attempt,
        deadline,
        intent,
        executable: Some(executable.to_owned()),
        source_interactive: match purpose {
            DocumentPurpose::Handoff(_, interactive, _)
            | DocumentPurpose::FolderSelection { interactive, .. }
            | DocumentPurpose::HistoryPreview(_, interactive) => Some(interactive),
            _ => None,
        },
        folder: None,
        unlocked_key,
        unlocked_apps,
        resume_checkpoint,
    }));
    Ok(attempt.session)
}

fn managed_open_rules(
    settings: &Configuration,
    launch: &LaunchIdentity,
    intent: &ApprovalIntent,
    required: &[ResourceId],
) -> Option<Arc<[ManagedDocumentGrant]>> {
    if required.is_empty() {
        return None;
    }
    let account = launch.user_sid();
    let rules: Vec<_> = settings
        .managed_document_grants
        .iter()
        .copied()
        .filter(|rule| {
            let (_, resource) = rule.target();
            required.binary_search(&resource).is_ok()
                && intent.operations.contains(&rule.operation())
                && rule.applies_to_open(&account, (intent.vault, resource), rule.operation())
        })
        .collect();
    required
        .iter()
        .all(|&resource| {
            intent.operations.iter().all(|&operation| {
                rules.iter().any(|rule| {
                    rule.target() == (intent.vault, resource) && rule.operation() == operation
                })
            })
        })
        .then(|| rules.into())
}

fn start_directory_open(
    runtime: &Runtime,
    pending: &mut Option<DirectoryOpen>,
    launch: LaunchIdentity,
    mut intent: ApprovalIntent,
    executable: PathBuf,
    rules: Arc<[ManagedDocumentGrant]>,
    context: DirectoryOpenContext,
) -> Result<SessionId, Refusal> {
    if pending.is_some() {
        return Err(Refusal::Unavailable);
    }
    let source = context.source;
    let interactive = if let Some((_, interactive)) = &source {
        interactive.require_current().map_err(|_| Refusal::Denied)?;
        interactive.clone()
    } else {
        InteractiveSession::observe(intent.execution.windows_session)
            .map_err(|_| Refusal::Denied)?
    };
    let authority = runtime.shared_authority();
    let now = authority.now();
    let approval_deadline = now.saturating_add(APPROVAL_MS);
    let lookup_deadline = now.saturating_add(DIRECTORY_LOOKUP_MS);
    intent.expires_at = now.saturating_add(DIRECTORY_DOCUMENT_MS);
    let attempt = authority
        .reserve_directory_approval(
            approval_deadline,
            intent.clone(),
            context.folder.is_some(),
            source.map(|(source, _)| source),
        )
        .map_err(|_| Refusal::Unavailable)?;
    let task = match launch.schedule_managed_document_lookup(
        &authority,
        rules,
        &intent,
        context.folder.is_some(),
    ) {
        Ok(task) => task,
        Err(_) => {
            let _ = authority.revoke(attempt.session, RevokeReason::VerificationFailed);
            return Err(Refusal::Unavailable);
        }
    };
    *pending = Some(DirectoryOpen {
        task,
        attempt,
        lookup_deadline,
        approval_deadline,
        intent,
        executable,
        interactive,
        folder: context.folder,
        resume_checkpoint: context.resume_checkpoint,
    });
    Ok(attempt.session)
}

fn register_database(
    authority: &Coordinator,
    settings: &Configuration,
    queue: &mut VecDeque<Job>,
    open: DatabaseOpen,
    launch: LaunchIdentity,
) -> Result<SessionId, Refusal> {
    if queue.len() >= QUEUE_CAPACITY {
        return Err(Refusal::Unavailable);
    }
    let provider = settings.database.as_ref().ok_or(Refusal::Denied)?;
    let (database, _) = provider
        .catalog
        .configured_database(open.vault, open.resource, open.access)
        .ok_or(Refusal::Denied)?;
    let enrollment = settings
        .enrollments
        .get(&(launch.execution().principal, open.vault))
        .ok_or(Refusal::Denied)?;
    let launch = launch
        .for_profile(database.connector)
        .map_err(|_| Refusal::Unavailable)?;
    let now = authority.now();
    let deadline = now.saturating_add(APPROVAL_MS);
    let intent = ApprovalIntent {
        execution: launch.execution(),
        vault: open.vault,
        resources: vec![open.resource],
        operations: open.access.operations().to_vec(),
        credential: enrollment.credential,
        presence_profile: enrollment.presence,
        expires_at: now.saturating_add(SESSION_MS),
    };
    let attempt = authority
        .begin_database_authentication(deadline, intent.clone())
        .map_err(|error| match error {
            coordinator::Error::Denied(_) => Refusal::Denied,
            _ => Refusal::Unavailable,
        })?;
    queue.push_back(Job::Open(OpenJob {
        launch,
        attempt,
        deadline,
        intent,
        executable: None,
        source_interactive: None,
        folder: None,
        unlocked_key: None,
        unlocked_apps: None,
        resume_checkpoint: false,
    }));
    Ok(attempt.session)
}

fn revoke(authority: &Coordinator, session: SessionId, reason: RevokeReason) -> io::Result<()> {
    match authority.revoke(session, reason) {
        Ok(()) | Err(coordinator::Error::UnknownSession) => Ok(()),
        Err(error) => Err(fault_with_detail("session revoke", error)),
    }
}

fn fault_with_detail(operation: &str, error: impl std::fmt::Debug) -> io::Error {
    #[cfg(test)]
    return io::Error::other(format!(
        "interactive broker failed during {operation}: {error:?}"
    ));
    #[cfg(not(test))]
    {
        let _ = (operation, error);
        fault()
    }
}

#[track_caller]
fn fault() -> io::Error {
    #[cfg(test)]
    return io::Error::other(format!(
        "interactive broker failed at {}",
        std::panic::Location::caller()
    ));
    #[cfg(not(test))]
    io::Error::other("interactive broker failed")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ipc::windows::service_user_sid;
    use std::{
        os::windows::io::{FromRawHandle, OwnedHandle},
        sync::atomic::{AtomicBool, AtomicUsize, Ordering},
    };
    use vault_protocol::{
        Operation, RequestId, ResourceId,
        broker::{ApplicationOpen, Mode, OpenState, resources},
        windows::{
            request_application_open, request_broker_resources, request_cancel_open,
            request_metadata_open, request_open_status,
        },
    };
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcessId, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
    };

    #[test]
    fn required_workspace_helper_needs_approval_in_the_current_collection() {
        let approved = CollectionIdentity {
            vault: VaultId([1; 16]),
            collection: [2; 16],
            key_id: [3; 16],
        };
        let other = CollectionIdentity {
            collection: [4; 16],
            ..approved
        };
        let helper = DocumentLaunch {
            file_types: Default::default(),
            executable: PathBuf::new(),
            label: String::new(),
            allow_view: true,
            allow_edit: true,
            handoff_helper: false,
            read_handle: false,
            named_workspace: true,
            workspace_provider: None,
            workspace_working_directory: false,
            workspace_app_helpers: BTreeMap::new(),
            workspace_name: None,
            workspace_temp: false,
            transfer_limit: 128,
            launch_policy: LaunchPolicy::default(),
            resources: BTreeSet::new(),
            collections: vec![approved],
        };
        let check = |required, collection, approved, mode| {
            workspace_helper_for_launch(Some(&helper), required, collection, approved, mode)
        };
        assert!(matches!(
            check(true, Some(other), Some(Mode::View), Mode::View),
            Err("collection-not-approved")
        ));
        assert!(matches!(
            check(false, Some(other), Some(Mode::View), Mode::View),
            Ok(None)
        ));
        assert!(matches!(
            check(true, None, None, Mode::View),
            Err("folder-approval-missing")
        ));
        assert!(matches!(check(false, None, None, Mode::View), Ok(None)));
        assert!(matches!(
            check(true, Some(approved), None, Mode::View),
            Err("folder-approval-missing")
        ));
        assert!(matches!(
            check(true, Some(approved), Some(Mode::View), Mode::Edit),
            Err("edit-not-approved")
        ));
        assert!(matches!(
            check(true, Some(approved), Some(Mode::View), Mode::View),
            Err("image-unverified")
        ));
    }

    #[test]
    fn history_preview_applies_the_named_workspace_collection_and_size_limits() {
        let vault = VaultId([1; 16]);
        let resource = ResourceId([2; 16]);
        let collection = CollectionIdentity {
            vault,
            collection: [3; 16],
            key_id: [4; 16],
        };
        let mut profile = DocumentLaunch {
            file_types: Default::default(),
            executable: PathBuf::new(),
            label: String::new(),
            allow_view: true,
            allow_edit: true,
            handoff_helper: false,
            read_handle: false,
            named_workspace: true,
            workspace_provider: None,
            workspace_working_directory: false,
            workspace_app_helpers: BTreeMap::new(),
            workspace_name: None,
            workspace_temp: false,
            transfer_limit: 128,
            launch_policy: LaunchPolicy::default(),
            resources: BTreeSet::new(),
            collections: vec![collection],
        };
        assert!(profile.permits_history_preview((vault, resource), collection, 128));
        assert!(!profile.permits_history_preview((vault, resource), collection, 129));
        profile.launch_policy.companion_workspace = true;
        assert!(profile.permits_history_preview((vault, resource), collection, 129));
        let other_collection = CollectionIdentity {
            collection: [5; 16],
            ..collection
        };
        assert!(!profile.permits_history_preview((vault, resource), other_collection, 128));
        profile.handoff_helper = true;
        assert!(!profile.permits_history_preview((vault, resource), collection, 128));
    }

    // ADR 0766 stage 2.
    #[test]
    fn folder_unlock_offers_only_collection_scoped_apps_for_the_batch() {
        let vault = VaultId([1; 16]);
        let collection = CollectionIdentity {
            vault,
            collection: [3; 16],
            key_id: [4; 16],
        };
        let other_collection = CollectionIdentity {
            collection: [5; 16],
            ..collection
        };
        let foreign_vault = CollectionIdentity {
            vault: VaultId([9; 16]),
            ..collection
        };
        let configured = |allow_view, allow_edit, handoff_helper, collections| DocumentLaunch {
            file_types: Default::default(),
            executable: PathBuf::new(),
            label: String::new(),
            allow_view,
            allow_edit,
            handoff_helper,
            read_handle: false,
            named_workspace: false,
            workspace_provider: None,
            workspace_working_directory: false,
            workspace_app_helpers: BTreeMap::new(),
            workspace_name: None,
            workspace_temp: false,
            transfer_limit: vault_protocol::document::DEFAULT_LOCAL_TRANSFER_BYTES,
            launch_policy: LaunchPolicy::default(),
            resources: BTreeSet::from([(vault, ResourceId([2; 16]))]),
            collections,
        };
        let editor = ProfileId([1; 16]);
        let reader = ProfileId([2; 16]);
        let profiles = BTreeMap::from([
            (editor, configured(true, true, false, vec![collection])),
            (
                reader,
                configured(true, false, false, vec![other_collection]),
            ),
            (
                ProfileId([3; 16]),
                configured(true, true, false, vec![foreign_vault]),
            ),
            (
                ProfileId([4; 16]),
                configured(true, true, false, Vec::new()),
            ),
            (
                ProfileId([5; 16]),
                configured(true, true, true, vec![collection]),
            ),
            (
                ProfileId([6; 16]),
                configured(false, false, false, vec![collection]),
            ),
        ]);
        let offered = |migrated| {
            folder_app_profiles(&profiles, vault, migrated)
                .into_iter()
                .map(|app| (app.id, app.mode))
                .collect::<Vec<_>>()
        };

        assert_eq!(offered(Some(collection.collection)), [(editor, Mode::Edit)]);
        // A batch that is not a migrated folder offers every collection-scoped
        // profile of the vault. The provider narrows it to the batch's
        // collection. Per-resource, helper, view-less and other-vault profiles
        // never qualify.
        assert_eq!(offered(None), [(editor, Mode::Edit), (reader, Mode::View)]);
        assert!(folder_app_profiles(&profiles, VaultId([7; 16]), None).is_empty());
    }

    #[test]
    fn folder_approval_filters_before_paging_and_caps_operation() {
        let vault = VaultId([1; 16]);
        let resource = ResourceId([2; 16]);
        let profile = |id| DocumentLaunch {
            file_types: Default::default(),
            executable: PathBuf::new(),
            label: format!("App {id}"),
            allow_view: true,
            allow_edit: true,
            handoff_helper: false,
            read_handle: false,
            named_workspace: false,
            workspace_provider: None,
            workspace_working_directory: false,
            workspace_app_helpers: BTreeMap::new(),
            workspace_name: None,
            workspace_temp: false,
            transfer_limit: 1024,
            launch_policy: LaunchPolicy::default(),
            resources: BTreeSet::from([(vault, resource)]),
            collections: Vec::new(),
        };
        let settings = Configuration {
            grants: Vec::new(),
            managed_document_grants: Vec::new(),
            managed_directory_reviews: BTreeMap::new(),
            managed_audit_bindings: BTreeMap::new(),
            accounts: BTreeMap::new(),
            enrollments: BTreeMap::new(),
            intake_profile: ProfileId([1; 16]),
            reference_editor: None,
            normal_desktop_folders: Arc::default(),
            #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
            protected_programs: BTreeMap::new(),
            #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
            protected_mount_paths: BTreeMap::new(),
            document_profiles: (1..=32)
                .map(|id| (ProfileId([id; 16]), profile(id)))
                .collect(),
            profile_review: BTreeMap::new(),
            shared_hosts: BTreeMap::new(),
            shared_views: None,
            host_provider: None,
            workspace_parent: PathBuf::new(),
            approve: Arc::new(|_, _, _| panic!("discovery must not request hardware approval")),
            renewal: None,
            database: None,
            export: None,
            folder: None,
            file_import: None,
            history_provider: None,
            catalog: None,
        };
        let view = ProfileId([31; 16]);
        let edit = ProfileId([32; 16]);
        let approved = BTreeMap::from([(view, Mode::View), (edit, Mode::Edit)]);
        let page = profile_page(
            &settings,
            broker::profiles::Request {
                vault,
                resource,
                after: None,
            },
            ProfileLookup::FolderFile {
                length: 20,
                approved: Some(&approved),
                name: "notes.txt",
            },
            true,
            None,
        );
        assert!(!page.more);
        assert_eq!(
            page.entries
                .iter()
                .map(|app| (app.profile, app.edit_granted, app.checkpoint_resume))
                .collect::<Vec<_>>(),
            [(view, false, false), (edit, true, false)]
        );
        // Policy file types narrow the list: a spreadsheet offers only the app typed for it.
        let mut typed = settings;
        typed
            .document_profiles
            .get_mut(&view)
            .unwrap()
            .file_types
            .insert(".docx".to_owned());
        typed
            .document_profiles
            .get_mut(&edit)
            .unwrap()
            .file_types
            .insert(".xlsx".to_owned());
        let listed = |name| {
            profile_page(
                &typed,
                broker::profiles::Request {
                    vault,
                    resource,
                    after: None,
                },
                ProfileLookup::FolderFile {
                    length: 20,
                    approved: Some(&approved),
                    name,
                },
                true,
                None,
            )
            .entries
            .into_iter()
            .map(|app| app.profile)
            .collect::<Vec<_>>()
        };
        assert_eq!(listed("Run1 budget.XLSX"), [edit]);
        assert_eq!(listed("Run1 report.docx"), [view]);
        assert!(listed("notes.txt").is_empty());
    }

    #[test]
    fn parent_navigation_prefers_the_current_metadata_profile_for_the_full_batch() {
        let vault = VaultId([1; 16]);
        let resources = [[2; 16], [3; 16]];
        let current = ProfileId([4; 16]);
        let other = ProfileId([5; 16]);
        let content = ProfileId([6; 16]);
        let configured = |allow_view| DocumentLaunch {
            file_types: Default::default(),
            collections: Vec::new(),
            executable: PathBuf::new(),
            label: String::new(),
            allow_view,
            allow_edit: false,
            handoff_helper: false,
            read_handle: false,
            named_workspace: false,
            workspace_provider: None,
            workspace_working_directory: false,
            workspace_app_helpers: BTreeMap::new(),
            workspace_name: None,
            workspace_temp: false,
            transfer_limit: vault_protocol::document::DEFAULT_LOCAL_TRANSFER_BYTES,
            launch_policy: LaunchPolicy::default(),
            resources: resources
                .into_iter()
                .map(|id| (vault, ResourceId(id)))
                .collect(),
        };
        let mut profiles = BTreeMap::from([
            (current, configured(false)),
            (other, configured(false)),
            (content, configured(true)),
        ]);
        let request = FolderOpen {
            id: RequestId([7; 16]),
            vault,
            profile: None,
            resources: &resources,
        };
        assert_eq!(
            select_folder_profile(&profiles, request, Some(current), None)
                .unwrap()
                .0,
            current
        );
        assert!(matches!(
            select_folder_profile(&profiles, request, None, None),
            Err(Refusal::Denied)
        ));
        profiles
            .get_mut(&current)
            .unwrap()
            .resources
            .remove(&(vault, ResourceId(resources[1])));
        assert_eq!(
            select_folder_profile(&profiles, request, Some(current), None)
                .unwrap()
                .0,
            other
        );
        let explicit = FolderOpen {
            profile: Some(current),
            ..request
        };
        assert!(matches!(
            select_folder_profile(&profiles, explicit, Some(other), None),
            Err(Refusal::Denied)
        ));
        profiles.remove(&other);
        assert!(matches!(
            select_folder_profile(&profiles, request, Some(current), None),
            Err(Refusal::Denied)
        ));
        let collection = CollectionIdentity {
            vault,
            collection: [8; 16],
            key_id: [9; 16],
        };
        profiles
            .get_mut(&current)
            .unwrap()
            .collections
            .push(collection);
        assert_eq!(
            select_folder_profile(&profiles, explicit, None, Some(collection))
                .unwrap()
                .0,
            current
        );
        let other_generation = CollectionIdentity {
            key_id: [10; 16],
            ..collection
        };
        assert!(matches!(
            select_folder_profile(&profiles, explicit, None, Some(other_generation)),
            Err(Refusal::Denied)
        ));
    }

    #[test]
    fn tracked_open_matches_the_receipt_and_submitting_logon() {
        let owner = ExecutionIdentity {
            principal: PrincipalId([1; 16]),
            logon: 2,
            windows_session: 3,
            process_instance: [4; 16],
            profile: ProfileId([5; 16]),
        };
        let receipt = OpenReceipt {
            request: RequestId([6; 16]),
            session: SessionId([7; 16]),
        };
        let tracked = TrackedOpen {
            receipt,
            owner,
            cancel_active: false,
        };
        assert!(tracked.matches(
            receipt,
            ExecutionIdentity {
                process_instance: [8; 16],
                ..owner
            }
        ));
        assert!(!tracked.matches(receipt, ExecutionIdentity { logon: 9, ..owner }));
        assert!(!tracked.matches(
            receipt,
            ExecutionIdentity {
                windows_session: 10,
                ..owner
            }
        ));
        assert!(!tracked.matches(
            receipt,
            ExecutionIdentity {
                principal: PrincipalId([11; 16]),
                ..owner
            }
        ));
        assert!(!tracked.matches(
            OpenReceipt {
                request: RequestId([12; 16]),
                ..receipt
            },
            owner
        ));
    }

    #[test]
    #[ignore = "requires an interactive standard user on Windows and an unused broker pipe"]
    fn declined_approval_releases_the_host_session_slot() {
        let principal = PrincipalId([1; 16]);
        let vault = VaultId([2; 16]);
        let resource = ResourceId([3; 16]);
        let grants = vec![Grant {
            principal,
            vault,
            resources: vec![resource],
            operations: vec![Operation::View, Operation::BrowseMetadata],
        }];
        let calls = Arc::new(AtomicUsize::new(0));
        let observed = Arc::clone(&calls);
        let credential = [4; 16];
        let review = ProfileId([22; 16]);
        let configuration = Configuration {
            profile_review: BTreeMap::new(),
            grants: Vec::new(),
            managed_document_grants: Vec::new(),
            managed_directory_reviews: BTreeMap::new(),
            managed_audit_bindings: BTreeMap::new(),
            accounts: BTreeMap::from([(service_user_sid().unwrap(), principal)]),
            enrollments: BTreeMap::from([(
                (principal, vault),
                Enrollment {
                    credential,
                    presence: PresenceProfile::ConnectionMonitored,
                },
            )]),
            intake_profile: ProfileId([5; 16]),
            reference_editor: Some(ReferenceEditor {
                profile: ProfileId([5; 16]),
                executable: PathBuf::new(),
                label: "Built-in editor".to_owned(),
            }),
            normal_desktop_folders: Arc::default(),
            #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
            protected_programs: BTreeMap::new(),
            #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
            protected_mount_paths: BTreeMap::new(),
            document_profiles: BTreeMap::from([(
                review,
                DocumentLaunch {
                    file_types: Default::default(),
                    collections: Vec::new(),
                    executable: PathBuf::from(r"C:\Apps\review.exe"),
                    label: "Review tool".to_owned(),
                    allow_view: true,
                    allow_edit: false,
                    handoff_helper: false,
                    read_handle: false,
                    named_workspace: false,
                    workspace_provider: None,
                    workspace_working_directory: false,
                    workspace_app_helpers: BTreeMap::new(),
                    workspace_name: None,
                    workspace_temp: false,
                    transfer_limit: vault_protocol::document::DEFAULT_LOCAL_TRANSFER_BYTES,
                    launch_policy: LaunchPolicy::default(),
                    resources: BTreeSet::from([(vault, resource)]),
                },
            )]),
            workspace_parent: PathBuf::new(),
            shared_hosts: BTreeMap::new(),
            shared_views: None,
            host_provider: None,
            renewal: None,
            database: None,
            export: None,
            folder: None,
            file_import: None,
            history_provider: None,
            catalog: None,
            approve: Arc::new(move |authority, _, request| {
                assert_eq!(request.intent.credential, credential);
                assert_eq!(request.intent.resources, [resource]);
                assert!(request.deadline > authority.now());
                let call = observed.fetch_add(1, Ordering::Release);
                if call == 1 {
                    assert_eq!(request.intent.execution.profile, review);
                }
                if call == 2 {
                    assert_eq!(
                        request.cancellation.wait_timeout(Duration::from_secs(3)),
                        Ok(RevokeReason::UserCanceled)
                    );
                }
                if call == 3 {
                    assert_eq!(request.intent.execution.profile, review);
                    assert_eq!(request.intent.operations, [Operation::BrowseMetadata]);
                }
                Err(ApprovalDeclined)
            }),
        };
        let mut runtime = Runtime::new(Coordinator::new([6; 8], 1, grants));
        let mut broker = Broker::start(
            configuration,
            None,
            None,
            runtime.shared_authority(),
            crate::host::audit_worker::DeliveryHealth::new(&[]),
        )
        .unwrap();
        let stop = AtomicBool::new(false);
        thread::scope(|scope| {
            let worker = scope.spawn(|| {
                let deadline = Instant::now() + Duration::from_secs(12);
                while Instant::now() < deadline && !stop.load(Ordering::Acquire) {
                    runtime.tick().unwrap();
                    broker.tick(&mut runtime).unwrap();
                    thread::sleep(Duration::from_millis(2));
                }
                runtime.shutdown(Duration::from_secs(1)).unwrap();
            });
            let request = |nonce, profile| ApplicationOpen {
                resume_checkpoint: false,
                open: Open {
                    id: RequestId([nonce; 16]),
                    vault,
                    resource,
                    mode: Mode::View,
                },
                profile,
            };
            let service_handle = || {
                // SAFETY: a separate limited handle to the loopback server.
                let raw = unsafe {
                    OpenProcess(
                        PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
                        0,
                        GetCurrentProcessId(),
                    )
                };
                assert!(!raw.is_null());
                // SAFETY: OpenProcess successfully transferred ownership.
                unsafe { OwnedHandle::from_raw_handle(raw) }
            };
            let ask = |request, deadline| {
                request_application_open(request, service_handle(), deadline)
                    .unwrap()
                    .outcome
            };
            let list = |nonce, vault| {
                request_broker_resources(
                    RequestId([nonce; 16]),
                    resources::Request { vault, after: None },
                    service_handle(),
                    Instant::now() + Duration::from_secs(3),
                )
                .unwrap()
            };
            assert_eq!(
                list(10, vault),
                Ok(resources::Page {
                    entries: vec![resources::Entry {
                        resource,
                        edit_granted: false
                    }],
                    more: false,
                })
            );
            assert_eq!(list(11, VaultId([9; 16])), Err(Refusal::Denied));
            for (nonce, profile) in [(1, ProfileId([21; 16])), (2, ProfileId([255; 16]))] {
                assert_eq!(
                    ask(
                        request(nonce, Some(profile)),
                        Instant::now() + Duration::from_secs(3)
                    ),
                    Err(Refusal::Denied)
                );
            }
            assert_eq!(calls.load(Ordering::Acquire), 0);
            let mut last_session = None;
            let mut last_receipt = None;
            let mut wrong_mode = request(6, Some(review));
            wrong_mode.open.mode = Mode::Edit;
            assert_eq!(
                ask(wrong_mode, Instant::now() + Duration::from_secs(3)),
                Err(Refusal::Denied)
            );
            for (nonce, profile) in [(7, None), (8, Some(review))] {
                let request = request(nonce, profile);
                let deadline = Instant::now() + Duration::from_secs(3);
                let session = loop {
                    match ask(request, deadline) {
                        Ok(session) => break session,
                        Err(Refusal::Unavailable)
                            if last_session.is_some() && Instant::now() < deadline =>
                        {
                            thread::sleep(Duration::from_millis(2));
                        }
                        Err(error) => panic!("broker refused loopback request: {error:?}"),
                    }
                };
                assert_ne!(Some(session), last_session);
                last_session = Some(session);
                last_receipt = Some(OpenReceipt {
                    request: request.open.id,
                    session,
                });
            }
            let deadline = Instant::now() + Duration::from_secs(1);
            while calls.load(Ordering::Acquire) < 2 && Instant::now() < deadline {
                thread::sleep(Duration::from_millis(2));
            }
            let receipt = last_receipt.unwrap();
            let state = |ticket| {
                request_open_status(
                    RequestId([13; 16]),
                    ticket,
                    service_handle(),
                    Instant::now() + Duration::from_secs(2),
                )
                .unwrap()
            };
            assert_eq!(
                state(OpenReceipt {
                    request: RequestId([14; 16]),
                    ..receipt
                }),
                Err(Refusal::Denied)
            );
            let deadline = Instant::now() + Duration::from_secs(2);
            loop {
                match state(receipt) {
                    Ok(OpenState::Ended) => break,
                    Ok(OpenState::Pending | OpenState::Revoking) if Instant::now() < deadline => {
                        thread::sleep(Duration::from_millis(10))
                    }
                    other => panic!("unexpected open state: {other:?}"),
                }
            }
            let cancel = |ticket| {
                request_cancel_open(
                    RequestId([15; 16]),
                    ticket,
                    service_handle(),
                    Instant::now() + Duration::from_secs(2),
                )
                .unwrap()
            };
            assert_eq!(cancel(receipt), Ok(OpenCancellation::NoLongerPending));
            let open = request(16, None);
            let session = ask(open, Instant::now() + Duration::from_secs(2)).unwrap();
            let receipt = OpenReceipt {
                request: open.open.id,
                session,
            };
            let deadline = Instant::now() + Duration::from_secs(1);
            while calls.load(Ordering::Acquire) < 3 && Instant::now() < deadline {
                thread::sleep(Duration::from_millis(2));
            }
            assert_eq!(calls.load(Ordering::Acquire), 3);
            assert_eq!(
                cancel(OpenReceipt {
                    request: RequestId([17; 16]),
                    ..receipt
                }),
                Err(Refusal::Denied)
            );
            assert_eq!(cancel(receipt), Ok(OpenCancellation::Canceled));
            let deadline = Instant::now() + Duration::from_secs(2);
            while state(receipt) != Ok(OpenState::Ended) {
                assert!(Instant::now() < deadline);
                thread::sleep(Duration::from_millis(10));
            }
            let metadata = MetadataOpen {
                id: RequestId([18; 16]),
                vault,
                resource,
                profile: review,
            };
            let ask_metadata = |request| {
                request_metadata_open(
                    request,
                    service_handle(),
                    Instant::now() + Duration::from_secs(2),
                )
                .unwrap()
                .outcome
            };
            assert_eq!(
                ask_metadata(MetadataOpen {
                    profile: ProfileId([5; 16]),
                    ..metadata
                }),
                Err(Refusal::Denied),
            );
            let session = ask_metadata(metadata).unwrap();
            let receipt = OpenReceipt {
                request: metadata.id,
                session,
            };
            let deadline = Instant::now() + Duration::from_secs(2);
            while state(receipt) != Ok(OpenState::Ended) {
                assert!(Instant::now() < deadline);
                thread::sleep(Duration::from_millis(10));
            }
            stop.store(true, Ordering::Release);
            worker.join().unwrap();
        });
        assert_eq!(calls.load(Ordering::Acquire), 4);
        broker
            .shutdown(Instant::now() + Duration::from_secs(1))
            .unwrap();
    }
}
