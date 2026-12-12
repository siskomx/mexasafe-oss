//! Bounded interactive requests for the local broker pipe.

use crate::{
    PROTOCOL_VERSION, ProfileId, RequestId, ResourceId, SessionId, VaultId, VersionId,
    database::Access, wire,
};
pub mod activity;
pub mod app_review;
pub mod catalog;
pub mod delete;
pub mod domain_review;
pub mod managed_review;
pub mod enrollment;
pub mod export;
pub mod file_copy;
pub mod import;
pub mod inventory;
pub mod profiles;
pub mod protected_history;
pub mod protected_hosting;
pub mod protected_policy;
pub mod protected_backup;
pub mod protected_release;
pub mod protected_session;
pub mod recovery;
pub mod resources;
pub mod restore;
pub mod share;
pub mod share_recipients;
pub mod shared_browse;

pub const SERVICE_NAME: &str = "Mexasafe";
pub const PIPE_NAME: &str = r"\\.\pipe\Mexasafe.Broker.v1";
pub const REQUEST_BYTES: usize = wire::HEADER + 33;
pub const APPLICATION_OPEN_BYTES: usize = REQUEST_BYTES + 16;
pub const METADATA_OPEN_BYTES: usize = wire::HEADER + 48;
pub const RESPONSE_BYTES: usize = wire::HEADER + 16;
pub const MAX_DEVICE_INSTANCE_UNITS: usize = 199;
const MAX_ASSOCIATION_REQUEST_BYTES: usize = wire::HEADER + 32 + 3 * MAX_DEVICE_INSTANCE_UNITS;
pub const MAX_REQUEST_BYTES: usize = if import::MAX_REQUEST_BYTES > MAX_ASSOCIATION_REQUEST_BYTES {
    import::MAX_REQUEST_BYTES
} else {
    MAX_ASSOCIATION_REQUEST_BYTES
};

const OPEN: u8 = 9;
const PENDING: u8 = 9;
const ASSOCIATE: u8 = 10;
const ASSOCIATE_ASSISTED: u8 = 243;
const ASSOCIATE_REPLACEMENT: u8 = 244;
const ASSOCIATION_STATUS: u8 = 11;
const ASSOCIATION_PENDING: u8 = 10;
const ASSOCIATION_PUBLISHED: u8 = 11;
const ASSOCIATION_FAILED: u8 = 12;
const ASSOCIATION_PRESENCE: u8 = 250;
const ASSOCIATION_PRESENCE_RESULT: u8 = 251;
const DATABASE_OPEN: u8 = 34;
const DATABASE_PENDING: u8 = 67;
const APPLICATION_OPEN: u8 = 89;
const CHECKPOINT_OPEN: u8 = 252;
const APPLICATION_PENDING: u8 = 80;
const METADATA_OPEN: u8 = 104;
const METADATA_PENDING: u8 = 105;
const FOLDER_OPEN: u8 = 115;
const EXPLORER_FOLDER_OPEN: u8 = 118;
const FOLDER_PENDING: u8 = 116;
const MIGRATED_FOLDER_OPEN: u8 = 121;
const MIGRATED_FOLDER_PENDING: u8 = 122;
const SCOPED_EXPLORER_MIGRATED_FOLDER_OPEN: u8 = 123;
const EXPLORER_MIGRATED_FOLDER_OPEN: u8 = 124;
const MIGRATED_FOLDER_CHECK: u8 = 125;
const MIGRATED_FOLDER_ELIGIBLE: u8 = 126;
const UNLOCK_PROTECTED_FOLDER: u8 = 128;
const OPEN_STATUS: u8 = 85;
const OPEN_STATE: u8 = 86;
const CANCEL_OPEN: u8 = 87;
const CANCEL_RESULT: u8 = 88;
const LOCK_OPEN: u8 = 246;
const OPEN_LOCKED: u8 = 247;
const SHARED_VIEW: u8 = 170;
const SHARED_EDIT: u8 = 249;
const SHARED_VIEW_PENDING: u8 = 171;
const HOST_SNAPSHOT: u8 = 172;
const HOST_SNAPSHOT_PENDING: u8 = 173;
const HOST_SNAPSHOT_STATUS: u8 = 174;
const HOST_SNAPSHOT_STOP: u8 = 175;
const DENIED: u8 = 129;
const UNAVAILABLE: u8 = 130;
const LOCK_SIGN_IN: u8 = 220;
const SIGN_IN_LOCKED: u8 = 221;
const WORKSPACE_HANDOFF: u8 = 231;
const WORKSPACE_HANDOFF_PENDING: u8 = 232;
const WORKSPACE_HANDOFF_PROFILES: u8 = 233;
const OPEN_LAST_SAVE: u8 = 235;
const OPEN_LAST_SAVE_RESULT: u8 = 236;
const OBSERVE_OPEN: u8 = 238;
pub const OPEN_OBSERVATION_BYTES: usize = RESPONSE_BYTES + 16;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Mode {
    View,
    Edit,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Open {
    pub id: RequestId,
    pub vault: VaultId,
    pub resource: ResourceId,
    pub mode: Mode,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ApplicationOpen {
    pub open: Open,
    /// Select an installed execution profile or use the protected default.
    pub profile: Option<ProfileId>,
    pub resume_checkpoint: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WorkspaceHandoff {
    pub id: RequestId,
    pub source: OpenReceipt,
    pub recipient: ProfileId,
    pub mode: Mode,
    pub version: VersionId,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WorkspaceHandoffProfiles {
    pub id: RequestId,
    pub source: OpenReceipt,
    pub after: Option<ProfileId>,
    pub version: Option<VersionId>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MetadataOpen {
    pub id: RequestId,
    pub vault: VaultId,
    pub resource: ResourceId,
    pub profile: ProfileId,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SharedView {
    pub id: RequestId,
    pub vault: VaultId,
    pub resource: ResourceId,
    pub profile: ProfileId,
    pub mode: Mode,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FolderOpen<'a> {
    pub id: RequestId,
    pub vault: VaultId,
    pub profile: Option<ProfileId>,
    pub resources: &'a [[u8; 16]],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MigratedFolderOpen {
    pub id: RequestId,
    pub vault: VaultId,
    pub collection: [u8; 16],
    pub profile: Option<ProfileId>,
    pub anchor: Option<ResourceId>,
}

/// Observe or cancel a pending application open without acquiring worker
/// authority. The service also checks the requesting logon.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OpenReceipt {
    pub request: RequestId,
    pub session: SessionId,
}

/// Bound the first delivery for a protected file open with delivery status.
pub const INITIAL_DOCUMENT_DELIVERY_MS: u64 = 60_000;

pub const INITIAL_FOLDER_FILE_DELIVERY_MS: u64 = INITIAL_DOCUMENT_DELIVERY_MS;

/// Bound initial presentation of a folder reached through protected navigation.
pub const INITIAL_FOLDER_PRESENTATION_MS: u64 = 60_000;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OpenState {
    Pending,
    Active,
    Revoking,
    Ended,
    CheckingDirectory,
    IntegrityFailed,
    SharedHostUnavailable,
    SavePaused,
    ConnectingApplication,
    ApplicationLaunchFailed,
    ApplicationDidNotConnect,
    ApprovalCanceled,
    ApprovalExpired,
    VersionChanged,
    DeliveringDocument,
    DeliveryTimedOut,
    SaveBlockedByProtection,
    ApplicationModuleUnavailable,
    DeliveryOverProfileLimit,
    WorkspaceUnavailable,
    WorkspaceStorageFull,
    HandoffSourceUnavailable,
    SaveUnconfirmed,
    SaveBusy,
    Reverifying,
    ReverificationEnded,
    UnsavedChangesDiscarded,
    KeyMonitoringNeeded,
    KeyRemoved,
    KeyRemovedWithUnsavedChanges,
    CheckpointUnavailable,
    ApplicationChangeRequested,
    FolderImportRequested,
    ShareAccessRevoked,
    ShareAccessRevokedWithUnsavedChanges,
    FolderAppReviewRequested,
    FolderManagementRequested,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OpenObservation {
    pub state: OpenState,
    pub last_save: Option<VersionId>,
    pub handoff_resource: Option<ResourceId>,
    pub reduced_desktop_protection: bool,
    pub unencrypted_companion_profile: bool,
}

const OBSERVATION_REDUCED_DESKTOP: u8 = 0x80;
const OBSERVATION_UNENCRYPTED_PROFILE: u8 = 0x40;

impl OpenState {
    pub fn folder_handoff(self) -> Option<crate::folder::selection::Handoff> {
        use crate::folder::selection::Handoff;
        match self {
            Self::FolderImportRequested => Some(Handoff::Import),
            Self::FolderAppReviewRequested => Some(Handoff::AppReview),
            Self::FolderManagementRequested => Some(Handoff::ManageVault),
            _ => None,
        }
    }

    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Ended
                | Self::IntegrityFailed
                | Self::SharedHostUnavailable
                | Self::ApplicationLaunchFailed
                | Self::ApplicationDidNotConnect
                | Self::ApplicationModuleUnavailable
                | Self::ApprovalCanceled
                | Self::ApprovalExpired
                | Self::VersionChanged
                | Self::DeliveryTimedOut
                | Self::DeliveryOverProfileLimit
                | Self::WorkspaceUnavailable
                | Self::WorkspaceStorageFull
                | Self::HandoffSourceUnavailable
                | Self::SaveUnconfirmed
                | Self::ReverificationEnded
                | Self::UnsavedChangesDiscarded
                | Self::KeyMonitoringNeeded
                | Self::KeyRemoved
                | Self::KeyRemovedWithUnsavedChanges
                | Self::CheckpointUnavailable
                | Self::ApplicationChangeRequested
                | Self::FolderImportRequested
                | Self::FolderAppReviewRequested
                | Self::FolderManagementRequested
                | Self::ShareAccessRevoked
                | Self::ShareAccessRevokedWithUnsavedChanges
        )
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OpenCancellation {
    Canceled,
    NoLongerPending,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DatabaseOpen {
    pub id: RequestId,
    pub vault: VaultId,
    pub resource: ResourceId,
    pub access: Access,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Association<'a> {
    Start {
        vault: VaultId,
        instance: &'a str,
    },
    StartAssisted {
        vault: VaultId,
        instance: &'a str,
    },
    StartReplacement {
        vault: VaultId,
        credential: [u8; 16],
        instance: &'a str,
    },
    Status {
        ticket: RequestId,
    },
    Presence {
        vault: VaultId,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Command<'a> {
    Status(RequestId),
    LockSignIn(RequestId),
    AppReview {
        id: RequestId,
        request: app_review::Request<'a>,
    },
    Activity {
        id: RequestId,
        vault: VaultId,
        filter: activity::Filter,
    },
    AuditDelivery {
        id: RequestId,
        vault: VaultId,
    },
    DomainReview {
        id: RequestId,
        request: domain_review::Request,
    },
    PolicyRevision {
        id: RequestId,
        vault: VaultId,
    },
    ManagedReview {
        id: RequestId,
        request: managed_review::Request,
    },
    Open(Open),
    ApplicationOpen(ApplicationOpen),
    WorkspaceHandoff(WorkspaceHandoff),
    WorkspaceHandoffProfiles(WorkspaceHandoffProfiles),
    MetadataOpen(MetadataOpen),
    SharedView(SharedView),
    HostSnapshot(Open),
    HostSnapshotControl {
        open: Open,
        stop: bool,
    },
    FolderOpen(FolderOpen<'a>),
    ExplorerFolderOpen(FolderOpen<'a>),
    MigratedFolderOpen(MigratedFolderOpen),
    ExplorerMigratedFolderOpen(MigratedFolderOpen),
    ScopedExplorerMigratedFolderOpen(MigratedFolderOpen),
    UnlockProtectedFolder(MigratedFolderOpen),
    ProtectedSession {
        id: RequestId,
        vault: VaultId,
    },
    StopProtectingFolder {
        id: RequestId,
        request: protected_release::Request,
    },
    BackUpProtectedVault {
        id: RequestId,
        request: protected_backup::Request,
    },
    BackupDestination {
        id: RequestId,
        vault: VaultId,
    },
    ProtectedHistory {
        id: RequestId,
        request: protected_history::Request<'a>,
    },
    MigratedFolderCheck(MigratedFolderOpen),
    OpenStatus {
        id: RequestId,
        receipt: OpenReceipt,
    },
    ObserveOpen {
        id: RequestId,
        receipt: OpenReceipt,
    },
    OpenLastSave {
        id: RequestId,
        receipt: OpenReceipt,
    },
    CancelOpen {
        id: RequestId,
        receipt: OpenReceipt,
    },
    LockOpen {
        id: RequestId,
        receipt: OpenReceipt,
    },
    LocalVaults {
        id: RequestId,
        after: Option<VaultId>,
    },
    SetupCollections {
        id: RequestId,
        request: catalog::SetupRequest,
    },
    ProtectedHosting {
        id: RequestId,
        request: protected_hosting::Request,
    },
    ProtectedShareSource {
        id: RequestId,
        request: protected_hosting::SourceRequest<'a>,
    },
    HostedConnections {
        id: RequestId,
        request: share_recipients::HostedConnections,
    },
    ShareRecipients {
        id: RequestId,
        request: share_recipients::Request,
    },
    ProtectedPolicy {
        id: RequestId,
        request: protected_policy::Request,
    },
    ProtectedPolicyEdit {
        id: RequestId,
        request: protected_policy::EditRequest<'a>,
    },
    Resources {
        id: RequestId,
        request: resources::Request,
    },
    MetadataResources {
        id: RequestId,
        request: resources::Request,
    },
    DatabaseResources {
        id: RequestId,
        request: resources::Request,
        access: Access,
    },
    Profiles {
        id: RequestId,
        request: profiles::Request,
    },
    MetadataProfiles {
        id: RequestId,
        request: profiles::Request,
    },
    SharedProfiles {
        id: RequestId,
        request: profiles::Request,
    },
    SharedBrowse {
        id: RequestId,
        request: shared_browse::Request,
    },
    DatabaseOpen(DatabaseOpen),
    Association {
        id: RequestId,
        command: Association<'a>,
    },
    Enrollment {
        id: RequestId,
        command: enrollment::Request,
    },
    Recovery {
        id: RequestId,
        command: recovery::Request<'a>,
    },
    Import {
        id: RequestId,
        command: import::Request<'a>,
    },
    FileCopy {
        id: RequestId,
        command: file_copy::Request<'a>,
    },
    Export {
        id: RequestId,
        command: export::Request<'a>,
    },
    Restore {
        id: RequestId,
        command: restore::Request,
    },
    Delete {
        id: RequestId,
        command: delete::Request,
    },
    Migration {
        id: RequestId,
        command: import::Request<'a>,
    },
    SqliteSetup {
        id: RequestId,
        command: import::Request<'a>,
    },
    PostgresSetup {
        id: RequestId,
        command: import::Request<'a>,
    },
    SqlServerSetup {
        id: RequestId,
        command: import::Request<'a>,
    },
    DedicatedRootSetup {
        id: RequestId,
        command: import::Request<'a>,
    },
    Inventory {
        id: RequestId,
        command: inventory::Request<'a>,
    },
    Share {
        id: RequestId,
        command: share::Request,
    },
    InventoryReport {
        id: RequestId,
        command: inventory::ReportRequest,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AssociationState {
    Pending(RequestId),
    Published,
    Failed,
    Monitoring(bool),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Refusal {
    Denied,
    Unavailable,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Reply {
    pub id: RequestId,
    pub outcome: Result<SessionId, Refusal>,
}

pub fn encode_open(open: Open) -> [u8; REQUEST_BYTES] {
    let mut bytes = [0; REQUEST_BYTES];
    bytes[..wire::HEADER].copy_from_slice(&wire::header(PROTOCOL_VERSION, open.id, OPEN));
    let (vault, tail) = bytes[wire::HEADER..].split_at_mut(16);
    let (resource, mode) = tail.split_at_mut(16);
    vault.copy_from_slice(&open.vault.0);
    resource.copy_from_slice(&open.resource.0);
    mode[0] = match open.mode {
        Mode::View => 1,
        Mode::Edit => 2,
    };
    bytes
}

pub fn decode_open(bytes: &[u8]) -> Result<Open, wire::DecodeError> {
    use wire::DecodeError::{InvalidLength, UnknownTag};
    if bytes.len() != REQUEST_BYTES {
        return Err(InvalidLength);
    }
    let (id, tag, payload) = wire::split_header(bytes)?;
    if tag != OPEN {
        return Err(UnknownTag);
    }
    decode_open_scope(id, payload)
}

pub fn encode_host_snapshot(request: Open) -> [u8; REQUEST_BYTES] {
    let mut frame = encode_open(request);
    frame[wire::HEADER - 1] = HOST_SNAPSHOT;
    frame
}

pub fn encode_host_snapshot_control(request: Open, stop: bool) -> [u8; REQUEST_BYTES] {
    let mut frame = encode_open(request);
    frame[wire::HEADER - 1] = if stop {
        HOST_SNAPSHOT_STOP
    } else {
        HOST_SNAPSHOT_STATUS
    };
    frame
}

fn decode_open_scope(id: RequestId, payload: &[u8]) -> Result<Open, wire::DecodeError> {
    use wire::DecodeError::{InvalidLength, UnknownTag};
    let (vault, tail) = payload.split_first_chunk().ok_or(InvalidLength)?;
    let (resource, mode) = tail.split_first_chunk().ok_or(InvalidLength)?;
    let mode = match mode {
        [1] => Mode::View,
        [2] => Mode::Edit,
        _ => return Err(UnknownTag),
    };
    Ok(Open {
        id,
        vault: VaultId(*vault),
        resource: ResourceId(*resource),
        mode,
    })
}

pub fn encode_application_open(request: ApplicationOpen) -> [u8; APPLICATION_OPEN_BYTES] {
    let mut frame = [0; APPLICATION_OPEN_BYTES];
    let standard = encode_open(request.open);
    frame[..REQUEST_BYTES].copy_from_slice(&standard);
    frame[wire::HEADER - 1] = if request.resume_checkpoint {
        CHECKPOINT_OPEN
    } else {
        APPLICATION_OPEN
    };
    frame[REQUEST_BYTES..].copy_from_slice(&request.profile.map_or([0; 16], |profile| profile.0));
    frame
}

pub fn encode_workspace_handoff(request: WorkspaceHandoff) -> [u8; wire::HEADER + 65] {
    let mut frame = [0; wire::HEADER + 65];
    frame[..wire::HEADER].copy_from_slice(&wire::header(
        PROTOCOL_VERSION,
        request.id,
        WORKSPACE_HANDOFF,
    ));
    let payload = &mut frame[wire::HEADER..];
    payload[..16].copy_from_slice(&request.source.request.0);
    payload[16..32].copy_from_slice(&request.source.session.0);
    payload[32..48].copy_from_slice(&request.recipient.0);
    payload[48] = match request.mode {
        Mode::View => 1,
        Mode::Edit => 2,
    };
    payload[49..].copy_from_slice(&request.version.0);
    frame
}

pub fn encode_workspace_handoff_profiles(
    request: WorkspaceHandoffProfiles,
) -> [u8; wire::HEADER + 64] {
    let mut frame = [0; wire::HEADER + 64];
    let (source, cursor) = frame.split_at_mut(wire::HEADER + 32);
    source.copy_from_slice(&encode_open_control(
        request.id,
        request.source,
        WORKSPACE_HANDOFF_PROFILES,
    ));
    cursor[..16].copy_from_slice(&request.after.map_or([0; 16], |profile| profile.0));
    cursor[16..].copy_from_slice(&request.version.map_or([0; 16], |version| version.0));
    frame
}

pub fn encode_metadata_open(request: MetadataOpen) -> [u8; METADATA_OPEN_BYTES] {
    let mut frame = [0; METADATA_OPEN_BYTES];
    let (header, payload) = frame.split_at_mut(wire::HEADER);
    header.copy_from_slice(&wire::header(PROTOCOL_VERSION, request.id, METADATA_OPEN));
    payload[..16].copy_from_slice(&request.vault.0);
    payload[16..32].copy_from_slice(&request.resource.0);
    payload[32..].copy_from_slice(&request.profile.0);
    frame
}

pub fn encode_shared_view(request: SharedView) -> [u8; METADATA_OPEN_BYTES] {
    let mut frame = encode_metadata_open(MetadataOpen {
        id: request.id,
        vault: request.vault,
        resource: request.resource,
        profile: request.profile,
    });
    frame[wire::HEADER - 1] = match request.mode {
        Mode::View => SHARED_VIEW,
        Mode::Edit => SHARED_EDIT,
    };
    frame
}

fn decode_metadata_open(id: RequestId, payload: &[u8]) -> Result<MetadataOpen, wire::DecodeError> {
    use wire::DecodeError::InvalidLength;
    let (vault, rest) = payload.split_first_chunk::<16>().ok_or(InvalidLength)?;
    let (resource, rest) = rest.split_first_chunk::<16>().ok_or(InvalidLength)?;
    let profile: [u8; 16] = rest.try_into().map_err(|_| InvalidLength)?;
    if [id.0, *vault, *resource, profile].contains(&[0; 16]) {
        return Err(InvalidLength);
    }
    Ok(MetadataOpen {
        id,
        vault: VaultId(*vault),
        resource: ResourceId(*resource),
        profile: ProfileId(profile),
    })
}

pub fn encode_open_status(id: RequestId, receipt: OpenReceipt) -> [u8; wire::HEADER + 32] {
    encode_open_control(id, receipt, OPEN_STATUS)
}

pub fn encode_folder_open(request: FolderOpen<'_>) -> Result<Vec<u8>, wire::DecodeError> {
    encode_folder_open_for(request, FOLDER_OPEN)
}

/// An empty resource list asks the broker to resolve the caller's dedicated root.
pub fn encode_explorer_folder_open(request: FolderOpen<'_>) -> Result<Vec<u8>, wire::DecodeError> {
    encode_folder_open_for(request, EXPLORER_FOLDER_OPEN)
}

fn encode_folder_open_for(request: FolderOpen<'_>, tag: u8) -> Result<Vec<u8>, wire::DecodeError> {
    validate_folder_open(request, tag == EXPLORER_FOLDER_OPEN)?;
    let mut frame = Vec::with_capacity(wire::HEADER + 32 + 16 * request.resources.len());
    frame.extend(wire::header(PROTOCOL_VERSION, request.id, tag));
    frame.extend(request.vault.0);
    frame.extend(request.profile.map_or([0; 16], |profile| profile.0));
    for resource in request.resources {
        frame.extend(resource);
    }
    Ok(frame)
}

pub fn encode_migrated_folder_open(request: MigratedFolderOpen) -> Vec<u8> {
    encode_migrated_folder_request(request, MIGRATED_FOLDER_OPEN)
}

pub fn encode_explorer_migrated_folder_open(request: MigratedFolderOpen) -> Vec<u8> {
    encode_migrated_folder_request(request, EXPLORER_MIGRATED_FOLDER_OPEN)
}

pub fn encode_scoped_explorer_migrated_folder_open(request: MigratedFolderOpen) -> Vec<u8> {
    encode_migrated_folder_request(request, SCOPED_EXPLORER_MIGRATED_FOLDER_OPEN)
}

pub fn encode_unlock_protected_folder(request: MigratedFolderOpen) -> Vec<u8> {
    encode_migrated_folder_request(request, UNLOCK_PROTECTED_FOLDER)
}

pub fn encode_lock_sign_in(id: RequestId) -> [u8; wire::HEADER] {
    wire::header(PROTOCOL_VERSION, id, LOCK_SIGN_IN)
}

pub fn encode_migrated_folder_check(request: MigratedFolderOpen) -> Vec<u8> {
    encode_migrated_folder_request(request, MIGRATED_FOLDER_CHECK)
}

fn encode_migrated_folder_request(request: MigratedFolderOpen, tag: u8) -> Vec<u8> {
    let mut frame =
        Vec::with_capacity(METADATA_OPEN_BYTES + 16 * usize::from(request.anchor.is_some()));
    frame.extend(wire::header(PROTOCOL_VERSION, request.id, tag));
    frame.extend(request.vault.0);
    frame.extend(request.collection);
    frame.extend(request.profile.map_or([0; 16], |profile| profile.0));
    if let Some(anchor) = request.anchor {
        frame.extend(anchor.0);
    }
    frame
}

fn decode_migrated_folder_open(
    id: RequestId,
    payload: &[u8],
) -> Result<MigratedFolderOpen, wire::DecodeError> {
    use wire::DecodeError::InvalidLength;
    let (vault, tail) = payload.split_first_chunk().ok_or(InvalidLength)?;
    let (collection, tail) = tail.split_first_chunk().ok_or(InvalidLength)?;
    let (profile, tail) = tail.split_first_chunk().ok_or(InvalidLength)?;
    let anchor = if tail.is_empty() {
        None
    } else {
        let id: [u8; 16] = tail.try_into().map_err(|_| InvalidLength)?;
        if id == [0; 16] {
            return Err(InvalidLength);
        }
        Some(ResourceId(id))
    };
    if [id.0, *vault, *collection].contains(&[0; 16]) {
        return Err(InvalidLength);
    }
    Ok(MigratedFolderOpen {
        id,
        vault: VaultId(*vault),
        collection: *collection,
        profile: (*profile != [0; 16]).then_some(ProfileId(*profile)),
        anchor,
    })
}

fn decode_folder_open(
    id: RequestId,
    payload: &[u8],
    explorer: bool,
) -> Result<FolderOpen<'_>, wire::DecodeError> {
    use wire::DecodeError::InvalidLength;
    let (vault, rest) = payload.split_first_chunk().ok_or(InvalidLength)?;
    let (profile, rest) = rest.split_first_chunk().ok_or(InvalidLength)?;
    let (resources, tail) = rest.as_chunks();
    if !tail.is_empty() {
        return Err(InvalidLength);
    }
    let request = FolderOpen {
        id,
        vault: VaultId(*vault),
        profile: (*profile != [0; 16]).then_some(ProfileId(*profile)),
        resources,
    };
    validate_folder_open(request, explorer)?;
    Ok(request)
}

fn validate_folder_open(request: FolderOpen<'_>, explorer: bool) -> Result<(), wire::DecodeError> {
    if [request.id.0, request.vault.0].contains(&[0; 16])
        || request.profile.is_some_and(|profile| profile.0 == [0; 16])
        || (request.resources.is_empty() && !(explorer && request.profile.is_none()))
        || request.resources.len() > crate::folder::MAX_FILES
        || request.resources.first() == Some(&[0; 16])
        || !request.resources.windows(2).all(|pair| pair[0] < pair[1])
    {
        return Err(wire::DecodeError::InvalidLength);
    }
    Ok(())
}

pub fn encode_observe_open(id: RequestId, receipt: OpenReceipt) -> [u8; wire::HEADER + 32] {
    encode_open_control(id, receipt, OBSERVE_OPEN)
}

pub fn encode_open_last_save(id: RequestId, receipt: OpenReceipt) -> [u8; wire::HEADER + 32] {
    encode_open_control(id, receipt, OPEN_LAST_SAVE)
}

pub fn encode_cancel_open(id: RequestId, receipt: OpenReceipt) -> [u8; wire::HEADER + 32] {
    encode_open_control(id, receipt, CANCEL_OPEN)
}

pub fn encode_lock_open(id: RequestId, receipt: OpenReceipt) -> [u8; wire::HEADER + 32] {
    encode_open_control(id, receipt, LOCK_OPEN)
}

fn encode_open_control(id: RequestId, receipt: OpenReceipt, tag: u8) -> [u8; wire::HEADER + 32] {
    let mut frame = [0; wire::HEADER + 32];
    frame[..wire::HEADER].copy_from_slice(&wire::header(PROTOCOL_VERSION, id, tag));
    frame[wire::HEADER..wire::HEADER + 16].copy_from_slice(&receipt.request.0);
    frame[wire::HEADER + 16..].copy_from_slice(&receipt.session.0);
    frame
}

fn decode_application_open(
    id: RequestId,
    payload: &[u8],
    resume_checkpoint: bool,
) -> Result<ApplicationOpen, wire::DecodeError> {
    use wire::DecodeError::InvalidLength;
    if payload.len() != APPLICATION_OPEN_BYTES - wire::HEADER {
        return Err(InvalidLength);
    }
    let (scope, profile) = payload.split_at(REQUEST_BYTES - wire::HEADER);
    let profile: [u8; 16] = profile.try_into().map_err(|_| InvalidLength)?;
    let open = decode_open_scope(id, scope)?;
    if [open.id.0, open.vault.0, open.resource.0].contains(&[0; 16]) {
        return Err(InvalidLength);
    }
    let profile = (profile != [0; 16]).then_some(ProfileId(profile));
    if resume_checkpoint && (open.mode != Mode::Edit || profile.is_none()) {
        return Err(InvalidLength);
    }
    Ok(ApplicationOpen {
        open,
        profile,
        resume_checkpoint,
    })
}

pub fn encode_database_open(open: DatabaseOpen) -> [u8; REQUEST_BYTES] {
    let mut bytes = [0; REQUEST_BYTES];
    bytes[..wire::HEADER].copy_from_slice(&wire::header(PROTOCOL_VERSION, open.id, DATABASE_OPEN));
    let (vault, tail) = bytes[wire::HEADER..].split_at_mut(16);
    let (resource, access) = tail.split_at_mut(16);
    vault.copy_from_slice(&open.vault.0);
    resource.copy_from_slice(&open.resource.0);
    access[0] = database_access_tag(open.access);
    bytes
}

fn database_access_tag(access: Access) -> u8 {
    access.wire_tag()
}

fn decode_database_access(bytes: &[u8]) -> Result<Access, wire::DecodeError> {
    match bytes {
        [tag] => Access::from_tag(*tag).ok_or(wire::DecodeError::UnknownTag),
        _ => Err(wire::DecodeError::InvalidLength),
    }
}

fn decode_database_open(id: RequestId, payload: &[u8]) -> Result<DatabaseOpen, wire::DecodeError> {
    use wire::DecodeError::InvalidLength;
    let (vault, tail) = payload.split_first_chunk().ok_or(InvalidLength)?;
    let (resource, access) = tail.split_first_chunk().ok_or(InvalidLength)?;
    if [id.0, *vault, *resource].contains(&[0; 16]) {
        return Err(InvalidLength);
    }
    let access = decode_database_access(access)?;
    Ok(DatabaseOpen {
        id,
        vault: VaultId(*vault),
        resource: ResourceId(*resource),
        access,
    })
}

pub fn encode_association(
    id: RequestId,
    command: Association<'_>,
) -> Result<Vec<u8>, wire::DecodeError> {
    use wire::DecodeError::InvalidLength;
    let (tag, binding, credential, instance) = match command {
        Association::Start { vault, instance } if valid_instance_id(instance) => {
            (ASSOCIATE, vault.0, &[][..], instance.as_bytes())
        }
        Association::StartAssisted { vault, instance } if valid_instance_id(instance) => {
            (ASSOCIATE_ASSISTED, vault.0, &[][..], instance.as_bytes())
        }
        Association::StartReplacement {
            ref credential,
            vault,
            instance,
        } if *credential != [0; 16] && valid_instance_id(instance) => (
            ASSOCIATE_REPLACEMENT,
            vault.0,
            &credential[..],
            instance.as_bytes(),
        ),
        Association::Status { ticket } => (ASSOCIATION_STATUS, ticket.0, &[][..], &[][..]),
        Association::Presence { vault } => (ASSOCIATION_PRESENCE, vault.0, &[][..], &[][..]),
        _ => return Err(InvalidLength),
    };
    if id.0 == [0; 16] || binding == [0; 16] {
        return Err(InvalidLength);
    }
    let mut frame =
        Vec::with_capacity(wire::HEADER + binding.len() + credential.len() + instance.len());
    frame.extend(wire::header(PROTOCOL_VERSION, id, tag));
    frame.extend(binding);
    frame.extend(credential);
    frame.extend(instance);
    Ok(frame)
}

fn decode_open_receipt(id: RequestId, payload: &[u8]) -> Result<OpenReceipt, wire::DecodeError> {
    use wire::DecodeError::InvalidLength;
    let (request, session) = payload.split_first_chunk::<16>().ok_or(InvalidLength)?;
    let session: [u8; 16] = session.try_into().map_err(|_| InvalidLength)?;
    if [id.0, *request, session].contains(&[0; 16]) {
        return Err(InvalidLength);
    }
    Ok(OpenReceipt {
        request: RequestId(*request),
        session: SessionId(session),
    })
}

pub fn decode_command(bytes: &[u8]) -> Result<Command<'_>, wire::DecodeError> {
    use wire::DecodeError::{InvalidLength, UnknownTag};
    if bytes.len() > MAX_REQUEST_BYTES {
        return Err(InvalidLength);
    }
    let (id, tag, payload) = wire::split_header(bytes)?;
    let command = match tag {
        wire::STATUS if payload.is_empty() && id.0 != [0; 16] => return Ok(Command::Status(id)),
        LOCK_SIGN_IN if payload.is_empty() && id.0 != [0; 16] => {
            return Ok(Command::LockSignIn(id));
        }
        wire::STATUS | LOCK_SIGN_IN => return Err(InvalidLength),
        app_review::REQUEST => {
            return app_review::Request::decode(id, payload)
                .map(|request| Command::AppReview { id, request });
        }
        activity::REQUEST => {
            if payload.get(16) == Some(&managed_review::SELECTOR) {
                return managed_review::Request::decode(id, payload)
                    .map(|request| Command::ManagedReview { id, request });
            }
            if payload.get(16) == Some(&domain_review::REVISION_SELECTOR) {
                return domain_review::decode_revision_request(id, payload)
                    .map(|vault| Command::PolicyRevision { id, vault });
            }
            if payload.get(16) == Some(&domain_review::SELECTOR) {
                return domain_review::Request::decode(id, payload)
                    .map(|request| Command::DomainReview { id, request });
            }
            if let Some(vault) = activity::decode_delivery_request(id, payload) {
                return Ok(Command::AuditDelivery { id, vault });
            }
            return activity::decode_request(id, payload)
                .map(|(vault, filter)| Command::Activity { id, vault, filter });
        }
        OPEN => return decode_open(bytes).map(Command::Open),
        HOST_SNAPSHOT | HOST_SNAPSHOT_STATUS | HOST_SNAPSHOT_STOP => {
            let open = decode_open_scope(id, payload)?;
            if [open.id.0, open.vault.0, open.resource.0].contains(&[0; 16]) {
                return Err(InvalidLength);
            }
            return Ok(if tag == HOST_SNAPSHOT {
                Command::HostSnapshot(open)
            } else {
                Command::HostSnapshotControl {
                    open,
                    stop: tag == HOST_SNAPSHOT_STOP,
                }
            });
        }
        WORKSPACE_HANDOFF_PROFILES => {
            let (source, cursor) = payload.split_first_chunk::<32>().ok_or(InvalidLength)?;
            let (after, version) = cursor.split_first_chunk::<16>().ok_or(InvalidLength)?;
            let version: [u8; 16] = version.try_into().map_err(|_| InvalidLength)?;
            if *after != [0; 16] && version == [0; 16] {
                return Err(InvalidLength);
            }
            return Ok(Command::WorkspaceHandoffProfiles(
                WorkspaceHandoffProfiles {
                    id,
                    source: decode_open_receipt(id, source)?,
                    after: (*after != [0; 16]).then_some(ProfileId(*after)),
                    version: (version != [0; 16]).then_some(VersionId(version)),
                },
            ));
        }
        WORKSPACE_HANDOFF => {
            let payload: &[u8; 65] = payload.try_into().map_err(|_| InvalidLength)?;
            let source = decode_open_receipt(id, &payload[..32])?;
            let recipient = payload[32..48].try_into().expect("sized recipient");
            let version = payload[49..].try_into().expect("sized version");
            if recipient == [0; 16] || version == [0; 16] {
                return Err(InvalidLength);
            }
            let mode = match payload[48] {
                1 => Mode::View,
                2 => Mode::Edit,
                _ => return Err(InvalidLength),
            };
            return Ok(Command::WorkspaceHandoff(WorkspaceHandoff {
                id,
                source,
                recipient: ProfileId(recipient),
                mode,
                version: VersionId(version),
            }));
        }
        OPEN_STATUS | OBSERVE_OPEN | OPEN_LAST_SAVE | CANCEL_OPEN | LOCK_OPEN => {
            let receipt = decode_open_receipt(id, payload)?;
            return Ok(match tag {
                OPEN_STATUS => Command::OpenStatus { id, receipt },
                OBSERVE_OPEN => Command::ObserveOpen { id, receipt },
                OPEN_LAST_SAVE => Command::OpenLastSave { id, receipt },
                LOCK_OPEN => Command::LockOpen { id, receipt },
                _ => Command::CancelOpen { id, receipt },
            });
        }
        catalog::LIST => {
            return catalog::decode_after(id, payload)
                .map(|after| Command::LocalVaults { id, after });
        }
        protected_backup::START | protected_backup::STATUS => {
            return protected_backup::decode_request(id, tag, payload)
                .map(|request| Command::BackUpProtectedVault { id, request });
        }
        protected_backup::DESTINATION => {
            return protected_backup::decode_destination_request(id, payload)
                .map(|vault| Command::BackupDestination { id, vault });
        }
        protected_release::START | protected_release::STATUS => {
            return protected_release::decode_request(bytes)
                .map(|(id, request)| Command::StopProtectingFolder { id, request });
        }
        protected_session::STATE => {
            return protected_session::decode_request(id, payload)
                .map(|vault| Command::ProtectedSession { id, vault });
        }
        protected_policy::READ => {
            return protected_policy::Request::decode(id, payload)
                .map(|request| Command::ProtectedPolicy { id, request });
        }
        protected_policy::EDIT | protected_policy::EDIT_STATUS => {
            return protected_policy::EditRequest::decode(bytes)
                .map(|(id, request)| Command::ProtectedPolicyEdit { id, request });
        }
        catalog::LIST_FIRST_IMPORTS
        | catalog::LIST_FOLDER_MIGRATIONS
        | catalog::LIST_IMPORTED_FOLDERS
        | catalog::LIST_READY_DEDICATED_FOLDERS
        | catalog::LIST_PENDING_FOLDER_MIGRATIONS => {
            return catalog::SetupRequest::decode(id, tag, payload)
                .map(|request| Command::SetupCollections { id, request });
        }
        protected_hosting::CONTROL => {
            return protected_hosting::Request::decode(id, payload)
                .map(|request| Command::ProtectedHosting { id, request });
        }
        protected_hosting::IDENTIFY_SOURCE => {
            return protected_hosting::SourceRequest::decode(id, payload)
                .map(|request| Command::ProtectedShareSource { id, request });
        }
        share_recipients::HOSTED_CONNECTIONS => {
            return share_recipients::HostedConnections::decode(id, payload)
                .map(|request| Command::HostedConnections { id, request });
        }
        share_recipients::LIST => {
            return share_recipients::Request::decode(id, payload)
                .map(|request| Command::ShareRecipients { id, request });
        }
        resources::LIST => {
            return resources::Request::decode(id, payload)
                .map(|request| Command::Resources { id, request });
        }
        resources::LIST_METADATA => {
            return resources::Request::decode(id, payload)
                .map(|request| Command::MetadataResources { id, request });
        }
        resources::LIST_DATABASE => {
            let (request, access) = payload.split_first_chunk::<32>().ok_or(InvalidLength)?;
            return Ok(Command::DatabaseResources {
                id,
                request: resources::Request::decode(id, request)?,
                access: decode_database_access(access)?,
            });
        }
        profiles::LIST => {
            return profiles::Request::decode(id, payload)
                .map(|request| Command::Profiles { id, request });
        }
        profiles::LIST_METADATA => {
            return profiles::Request::decode(id, payload)
                .map(|request| Command::MetadataProfiles { id, request });
        }
        profiles::LIST_SHARED => {
            return profiles::Request::decode(id, payload)
                .map(|request| Command::SharedProfiles { id, request });
        }
        shared_browse::COMMAND => {
            return shared_browse::Request::decode(id, payload)
                .map(|request| Command::SharedBrowse { id, request });
        }
        APPLICATION_OPEN | CHECKPOINT_OPEN => {
            return decode_application_open(id, payload, tag == CHECKPOINT_OPEN)
                .map(Command::ApplicationOpen);
        }
        METADATA_OPEN => return decode_metadata_open(id, payload).map(Command::MetadataOpen),
        SHARED_VIEW | SHARED_EDIT => {
            let scope = decode_metadata_open(id, payload)?;
            return Ok(Command::SharedView(SharedView {
                id: scope.id,
                vault: scope.vault,
                resource: scope.resource,
                profile: scope.profile,
                mode: if tag == SHARED_EDIT {
                    Mode::Edit
                } else {
                    Mode::View
                },
            }));
        }
        FOLDER_OPEN => return decode_folder_open(id, payload, false).map(Command::FolderOpen),
        EXPLORER_FOLDER_OPEN => {
            return decode_folder_open(id, payload, true).map(Command::ExplorerFolderOpen);
        }
        MIGRATED_FOLDER_OPEN => {
            return decode_migrated_folder_open(id, payload).map(Command::MigratedFolderOpen);
        }
        EXPLORER_MIGRATED_FOLDER_OPEN => {
            return decode_migrated_folder_open(id, payload)
                .map(Command::ExplorerMigratedFolderOpen);
        }
        SCOPED_EXPLORER_MIGRATED_FOLDER_OPEN => {
            return decode_migrated_folder_open(id, payload)
                .map(Command::ScopedExplorerMigratedFolderOpen);
        }
        UNLOCK_PROTECTED_FOLDER => {
            return decode_migrated_folder_open(id, payload).map(Command::UnlockProtectedFolder);
        }
        protected_history::LIST | protected_history::RESTORE | protected_history::STATUS => {
            return protected_history::decode_request(bytes)
                .map(|(id, request)| Command::ProtectedHistory { id, request });
        }
        MIGRATED_FOLDER_CHECK => {
            return decode_migrated_folder_open(id, payload).map(Command::MigratedFolderCheck);
        }
        DATABASE_OPEN => return decode_database_open(id, payload).map(Command::DatabaseOpen),
        enrollment::START | enrollment::START_SHARED | enrollment::STATUS => {
            return enrollment::decode_request(id, tag, payload)
                .map(|command| Command::Enrollment { id, command });
        }
        recovery::START | recovery::STATUS | recovery::DETAILED_STATUS | recovery::INSPECT => {
            return recovery::decode_request(id, tag, payload)
                .map(|command| Command::Recovery { id, command });
        }
        import::START | import::STATUS | import::INSPECT => {
            return import::decode_request(id, tag, payload)
                .map(|command| Command::Import { id, command });
        }
        file_copy::START
        | file_copy::STATUS
        | file_copy::CREATE
        | file_copy::START_FOLDER
        | file_copy::START_IN_FOLDER => {
            return file_copy::decode_request(id, tag, payload)
                .map(|command| Command::FileCopy { id, command });
        }
        export::START | export::STATUS | export::VAULT_STATUS => {
            return export::decode_request(id, tag, payload)
                .map(|command| Command::Export { id, command });
        }
        restore::START | restore::START_DELETED | restore::STATUS | restore::VAULT_STATUS => {
            return restore::decode_request(id, tag, payload)
                .map(|command| Command::Restore { id, command });
        }
        delete::START | delete::STATUS | delete::VAULT_STATUS => {
            return delete::decode_request(id, tag, payload)
                .map(|command| Command::Delete { id, command });
        }
        import::MIGRATE
        | import::MIGRATE_REVIEWED
        | import::MIGRATION_STATUS
        | import::MIGRATION_INSPECT
        | import::MIGRATION_INSPECT_PROGRESS
        | import::REVIEW_FOLDER_INVENTORY => {
            return import::decode_request(id, tag, payload)
                .map(|command| Command::Migration { id, command });
        }
        import::SQLITE_START | import::SQLITE_STATUS | import::SQLITE_INSPECT => {
            return import::decode_request(id, tag, payload)
                .map(|command| Command::SqliteSetup { id, command });
        }
        import::POSTGRES_START | import::POSTGRES_STATUS | import::POSTGRES_INSPECT => {
            return import::decode_request(id, tag, payload)
                .map(|command| Command::PostgresSetup { id, command });
        }
        import::SQL_SERVER_START | import::SQL_SERVER_STATUS | import::SQL_SERVER_INSPECT => {
            return import::decode_request(id, tag, payload)
                .map(|command| Command::SqlServerSetup { id, command });
        }
        import::DEDICATED_START | import::DEDICATED_STATUS | import::DEDICATED_INSPECT => {
            return import::decode_request(id, tag, payload)
                .map(|command| Command::DedicatedRootSetup { id, command });
        }
        inventory::START
        | inventory::STATUS
        | inventory::START_REVIEW
        | inventory::START_WITH_BLOCKERS
        | inventory::REVIEW_WITH_BLOCKERS => {
            return inventory::decode_request(id, tag, payload)
                .map(|command| Command::Inventory { id, command });
        }
        share::START
        | share::JOIN
        | share::STATUS
        | share::REMOVE
        | share::REMOVE_HOSTED
        | share::REINSTATE_HOSTED
        | share::OFFER_PROTECTED
        | share::REVOKE_PROTECTED => {
            return share::decode_request(id, tag, payload)
                .map(|command| Command::Share { id, command });
        }
        inventory::REPORT => {
            return inventory::ReportRequest::decode(id, payload)
                .map(|command| Command::InventoryReport { id, command });
        }
        ASSOCIATE | ASSOCIATE_ASSISTED if id.0 != [0; 16] => {
            let (vault, text) = payload.split_first_chunk().ok_or(InvalidLength)?;
            let instance = std::str::from_utf8(text).map_err(|_| InvalidLength)?;
            if *vault == [0; 16] || !valid_instance_id(instance) {
                return Err(InvalidLength);
            }
            if tag == ASSOCIATE_ASSISTED {
                Association::StartAssisted {
                    vault: VaultId(*vault),
                    instance,
                }
            } else {
                Association::Start {
                    vault: VaultId(*vault),
                    instance,
                }
            }
        }
        ASSOCIATE_REPLACEMENT if id.0 != [0; 16] => {
            let (vault, remaining) = payload.split_first_chunk::<16>().ok_or(InvalidLength)?;
            let (credential, text) = remaining.split_first_chunk::<16>().ok_or(InvalidLength)?;
            let instance = std::str::from_utf8(text).map_err(|_| InvalidLength)?;
            if *vault == [0; 16] || *credential == [0; 16] || !valid_instance_id(instance) {
                return Err(InvalidLength);
            }
            Association::StartReplacement {
                vault: VaultId(*vault),
                credential: *credential,
                instance,
            }
        }
        ASSOCIATION_STATUS if id.0 != [0; 16] => {
            let ticket: [u8; 16] = payload.try_into().map_err(|_| InvalidLength)?;
            if ticket == [0; 16] {
                return Err(InvalidLength);
            }
            Association::Status {
                ticket: RequestId(ticket),
            }
        }
        ASSOCIATION_PRESENCE if id.0 != [0; 16] => {
            let vault: [u8; 16] = payload.try_into().map_err(|_| InvalidLength)?;
            if vault == [0; 16] {
                return Err(InvalidLength);
            }
            Association::Presence {
                vault: VaultId(vault),
            }
        }
        _ => return Err(UnknownTag),
    };
    Ok(Command::Association { id, command })
}

pub fn valid_instance_id(instance: &str) -> bool {
    !instance.is_empty()
        && instance.encode_utf16().count() <= MAX_DEVICE_INSTANCE_UNITS
        && !instance.chars().any(char::is_control)
}

pub fn encode_association_reply(
    id: RequestId,
    result: Result<AssociationState, Refusal>,
) -> [u8; RESPONSE_BYTES] {
    let (tag, payload) = match result {
        Ok(AssociationState::Pending(ticket)) => (ASSOCIATION_PENDING, ticket.0),
        Ok(AssociationState::Published) => (ASSOCIATION_PUBLISHED, [0; 16]),
        Ok(AssociationState::Failed) => (ASSOCIATION_FAILED, [0; 16]),
        Ok(AssociationState::Monitoring(active)) => {
            let mut payload = [0; 16];
            payload[0] = u8::from(active);
            (ASSOCIATION_PRESENCE_RESULT, payload)
        }
        Err(Refusal::Denied) => (DENIED, [0; 16]),
        Err(Refusal::Unavailable) => (UNAVAILABLE, [0; 16]),
    };
    let mut frame = [0; RESPONSE_BYTES];
    frame[..wire::HEADER].copy_from_slice(&wire::header(PROTOCOL_VERSION, id, tag));
    frame[wire::HEADER..].copy_from_slice(&payload);
    frame
}

pub fn decode_association_reply(
    expected: RequestId,
    bytes: &[u8],
) -> Result<Result<AssociationState, Refusal>, wire::DecodeError> {
    use wire::DecodeError::{InvalidLength, UnknownTag};
    if bytes.len() != RESPONSE_BYTES {
        return Err(InvalidLength);
    }
    let (id, tag, payload) = wire::split_header(bytes)?;
    if id != expected || id.0 == [0; 16] {
        return Err(UnknownTag);
    }
    match tag {
        ASSOCIATION_PENDING if payload != [0; 16] => Ok(Ok(AssociationState::Pending(RequestId(
            payload.try_into().map_err(|_| InvalidLength)?,
        )))),
        ASSOCIATION_PUBLISHED if payload == [0; 16] => Ok(Ok(AssociationState::Published)),
        ASSOCIATION_FAILED if payload == [0; 16] => Ok(Ok(AssociationState::Failed)),
        ASSOCIATION_PRESENCE_RESULT if payload[0] <= 1 && payload[1..] == [0; 15] => {
            Ok(Ok(AssociationState::Monitoring(payload[0] == 1)))
        }
        DENIED if payload == [0; 16] => Ok(Err(Refusal::Denied)),
        UNAVAILABLE if payload == [0; 16] => Ok(Err(Refusal::Unavailable)),
        _ => Err(UnknownTag),
    }
}

pub fn encode_reply(reply: Reply) -> [u8; RESPONSE_BYTES] {
    encode_open_reply(reply, PENDING)
}

pub fn encode_database_open_reply(reply: Reply) -> [u8; RESPONSE_BYTES] {
    encode_open_reply(reply, DATABASE_PENDING)
}

pub fn encode_application_open_reply(reply: Reply) -> [u8; RESPONSE_BYTES] {
    encode_open_reply(reply, APPLICATION_PENDING)
}

pub fn encode_workspace_handoff_reply(reply: Reply) -> [u8; RESPONSE_BYTES] {
    encode_open_reply(reply, WORKSPACE_HANDOFF_PENDING)
}

pub fn encode_metadata_open_reply(reply: Reply) -> [u8; RESPONSE_BYTES] {
    encode_open_reply(reply, METADATA_PENDING)
}

pub fn encode_folder_open_reply(reply: Reply) -> [u8; RESPONSE_BYTES] {
    encode_open_reply(reply, FOLDER_PENDING)
}

pub fn encode_migrated_folder_open_reply(reply: Reply) -> [u8; RESPONSE_BYTES] {
    encode_open_reply(reply, MIGRATED_FOLDER_PENDING)
}

pub fn encode_lock_sign_in_reply(
    id: RequestId,
    result: Result<(), Refusal>,
) -> [u8; RESPONSE_BYTES] {
    encode_open_control_reply(id, SIGN_IN_LOCKED, result.map(|()| 1))
}

pub fn encode_lock_open_reply(id: RequestId, result: Result<(), Refusal>) -> [u8; RESPONSE_BYTES] {
    encode_open_control_reply(id, OPEN_LOCKED, result.map(|()| 1))
}

pub fn decode_lock_open_reply(
    id: RequestId,
    frame: &[u8],
) -> Result<Result<(), Refusal>, wire::DecodeError> {
    decode_open_control_reply(id, frame, OPEN_LOCKED, |value| (value == 1).then_some(()))
}

pub fn decode_lock_sign_in_reply(
    id: RequestId,
    frame: &[u8],
) -> Result<Result<(), Refusal>, wire::DecodeError> {
    decode_open_control_reply(id, frame, SIGN_IN_LOCKED, |value| {
        (value == 1).then_some(())
    })
}

pub fn encode_migrated_folder_check_reply(
    id: RequestId,
    result: Result<(), Refusal>,
) -> [u8; RESPONSE_BYTES] {
    encode_open_control_reply(id, MIGRATED_FOLDER_ELIGIBLE, result.map(|()| 1))
}

pub fn decode_migrated_folder_check_reply(
    id: RequestId,
    frame: &[u8],
) -> Result<Result<(), Refusal>, wire::DecodeError> {
    decode_open_control_reply(id, frame, MIGRATED_FOLDER_ELIGIBLE, |value| {
        (value == 1).then_some(())
    })
}

pub fn encode_open_last_save_reply(
    id: RequestId,
    result: Result<Option<VersionId>, Refusal>,
) -> [u8; RESPONSE_BYTES] {
    let mut frame = [0; RESPONSE_BYTES];
    let tag = match result {
        Ok(version) => {
            frame[wire::HEADER..].copy_from_slice(&version.map_or([0; 16], |version| version.0));
            OPEN_LAST_SAVE_RESULT
        }
        Err(Refusal::Denied) => DENIED,
        Err(Refusal::Unavailable) => UNAVAILABLE,
    };
    frame[..wire::HEADER].copy_from_slice(&wire::header(PROTOCOL_VERSION, id, tag));
    frame
}

pub fn decode_open_last_save_reply(
    expected: RequestId,
    frame: &[u8],
) -> Result<Result<Option<VersionId>, Refusal>, wire::DecodeError> {
    use wire::DecodeError::{InvalidLength, UnknownTag};
    let (id, tag, payload) = wire::split_header(frame)?;
    let version: [u8; 16] = payload.try_into().map_err(|_| InvalidLength)?;
    if id != expected || id.0 == [0; 16] {
        return Err(InvalidLength);
    }
    match tag {
        OPEN_LAST_SAVE_RESULT => Ok(Ok((version != [0; 16]).then_some(VersionId(version)))),
        DENIED if version == [0; 16] => Ok(Err(Refusal::Denied)),
        UNAVAILABLE if version == [0; 16] => Ok(Err(Refusal::Unavailable)),
        _ => Err(UnknownTag),
    }
}

pub fn encode_open_status_reply(
    id: RequestId,
    state: Result<OpenState, Refusal>,
) -> [u8; RESPONSE_BYTES] {
    encode_open_status_as(id, state, OPEN_STATE)
}

pub fn encode_open_observation(
    id: RequestId,
    result: Result<OpenObservation, Refusal>,
) -> [u8; OPEN_OBSERVATION_BYTES] {
    let mut frame = [0; OPEN_OBSERVATION_BYTES];
    let (state, version) = frame.split_at_mut(RESPONSE_BYTES);
    state.copy_from_slice(&encode_open_status_reply(id, result.map(|open| open.state)));
    if let Ok(open) = result {
        if open.reduced_desktop_protection {
            state[wire::HEADER] |= OBSERVATION_REDUCED_DESKTOP;
        }
        if open.unencrypted_companion_profile {
            state[wire::HEADER] |= OBSERVATION_UNENCRYPTED_PROFILE;
        }
        if open.state.folder_handoff().is_some() {
            if let Some(anchor) = open.handoff_resource {
                version.copy_from_slice(&anchor.0);
            }
        } else if let Some(save) = open.last_save {
            version.copy_from_slice(&save.0);
        }
    }
    frame
}

pub fn decode_open_observation(
    id: RequestId,
    frame: &[u8],
) -> Result<Result<OpenObservation, Refusal>, wire::DecodeError> {
    use wire::DecodeError::InvalidLength;
    let (state, version) = frame
        .split_at_checked(RESPONSE_BYTES)
        .ok_or(InvalidLength)?;
    let version: [u8; 16] = version.try_into().map_err(|_| InvalidLength)?;
    let mut state: [u8; RESPONSE_BYTES] = state.try_into().map_err(|_| InvalidLength)?;
    let reduced_desktop_protection = state[wire::HEADER] & OBSERVATION_REDUCED_DESKTOP != 0;
    let unencrypted_companion_profile = state[wire::HEADER] & OBSERVATION_UNENCRYPTED_PROFILE != 0;
    state[wire::HEADER] &= !(OBSERVATION_REDUCED_DESKTOP | OBSERVATION_UNENCRYPTED_PROFILE);
    match decode_open_status_reply(id, &state)? {
        Ok(state) if state.folder_handoff().is_some() => {
            if version == [0; 16] {
                return Err(InvalidLength);
            }
            Ok(Ok(OpenObservation {
                state,
                last_save: None,
                handoff_resource: Some(ResourceId(version)),
                reduced_desktop_protection,
                unencrypted_companion_profile,
            }))
        }
        Ok(state) => Ok(Ok(OpenObservation {
            state,
            last_save: (version != [0; 16]).then_some(VersionId(version)),
            handoff_resource: None,
            reduced_desktop_protection,
            unencrypted_companion_profile,
        })),
        Err(reason)
            if version == [0; 16]
                && !reduced_desktop_protection
                && !unencrypted_companion_profile =>
        {
            Ok(Err(reason))
        }
        Err(_) => Err(InvalidLength),
    }
}

pub(crate) fn encode_open_status_as(
    id: RequestId,
    state: Result<OpenState, Refusal>,
    tag: u8,
) -> [u8; RESPONSE_BYTES] {
    encode_open_control_reply(
        id,
        tag,
        state.map(|state| match state {
            OpenState::Pending => 1,
            OpenState::Active => 2,
            OpenState::Revoking => 3,
            OpenState::Ended => 4,
            OpenState::CheckingDirectory => 5,
            OpenState::IntegrityFailed => 6,
            OpenState::SharedHostUnavailable => 7,
            OpenState::SavePaused => 8,
            OpenState::ConnectingApplication => 9,
            OpenState::ApplicationLaunchFailed => 10,
            OpenState::ApplicationDidNotConnect => 11,
            OpenState::ApprovalCanceled => 12,
            OpenState::ApprovalExpired => 13,
            OpenState::VersionChanged => 14,
            OpenState::DeliveringDocument => 15,
            OpenState::DeliveryTimedOut => 16,
            OpenState::SaveBlockedByProtection => 17,
            OpenState::ApplicationModuleUnavailable => 18,
            OpenState::DeliveryOverProfileLimit => 19,
            OpenState::WorkspaceUnavailable => 20,
            OpenState::WorkspaceStorageFull => 21,
            OpenState::HandoffSourceUnavailable => 22,
            OpenState::SaveUnconfirmed => 23,
            OpenState::SaveBusy => 24,
            OpenState::Reverifying => 25,
            OpenState::ReverificationEnded => 26,
            OpenState::UnsavedChangesDiscarded => 27,
            OpenState::KeyMonitoringNeeded => 28,
            OpenState::KeyRemoved => 29,
            OpenState::KeyRemovedWithUnsavedChanges => 30,
            OpenState::CheckpointUnavailable => 31,
            OpenState::ApplicationChangeRequested => 32,
            OpenState::FolderImportRequested => 33,
            OpenState::ShareAccessRevoked => 34,
            OpenState::ShareAccessRevokedWithUnsavedChanges => 35,
            OpenState::FolderAppReviewRequested => 36,
            OpenState::FolderManagementRequested => 37,
        }),
    )
}

pub fn encode_cancel_open_reply(
    id: RequestId,
    outcome: Result<OpenCancellation, Refusal>,
) -> [u8; RESPONSE_BYTES] {
    encode_open_control_reply(
        id,
        CANCEL_RESULT,
        outcome.map(|outcome| match outcome {
            OpenCancellation::Canceled => 1,
            OpenCancellation::NoLongerPending => 2,
        }),
    )
}

fn encode_open_control_reply(
    id: RequestId,
    success_tag: u8,
    value: Result<u8, Refusal>,
) -> [u8; RESPONSE_BYTES] {
    let mut frame = [0; RESPONSE_BYTES];
    let tag = match value {
        Ok(value) => {
            frame[wire::HEADER] = value;
            success_tag
        }
        Err(Refusal::Denied) => DENIED,
        Err(Refusal::Unavailable) => UNAVAILABLE,
    };
    frame[..wire::HEADER].copy_from_slice(&wire::header(PROTOCOL_VERSION, id, tag));
    frame
}

pub fn decode_open_status_reply(
    expected: RequestId,
    frame: &[u8],
) -> Result<Result<OpenState, Refusal>, wire::DecodeError> {
    decode_open_status_as(expected, frame, OPEN_STATE)
}

pub(crate) fn decode_open_status_as(
    expected: RequestId,
    frame: &[u8],
    tag: u8,
) -> Result<Result<OpenState, Refusal>, wire::DecodeError> {
    decode_open_control_reply(expected, frame, tag, |value| match value {
        1 => Some(OpenState::Pending),
        2 => Some(OpenState::Active),
        3 => Some(OpenState::Revoking),
        4 => Some(OpenState::Ended),
        5 => Some(OpenState::CheckingDirectory),
        6 => Some(OpenState::IntegrityFailed),
        7 => Some(OpenState::SharedHostUnavailable),
        8 => Some(OpenState::SavePaused),
        9 => Some(OpenState::ConnectingApplication),
        10 => Some(OpenState::ApplicationLaunchFailed),
        11 => Some(OpenState::ApplicationDidNotConnect),
        12 => Some(OpenState::ApprovalCanceled),
        13 => Some(OpenState::ApprovalExpired),
        14 => Some(OpenState::VersionChanged),
        15 => Some(OpenState::DeliveringDocument),
        16 => Some(OpenState::DeliveryTimedOut),
        17 => Some(OpenState::SaveBlockedByProtection),
        18 => Some(OpenState::ApplicationModuleUnavailable),
        19 => Some(OpenState::DeliveryOverProfileLimit),
        20 => Some(OpenState::WorkspaceUnavailable),
        21 => Some(OpenState::WorkspaceStorageFull),
        22 => Some(OpenState::HandoffSourceUnavailable),
        23 => Some(OpenState::SaveUnconfirmed),
        24 => Some(OpenState::SaveBusy),
        25 => Some(OpenState::Reverifying),
        26 => Some(OpenState::ReverificationEnded),
        27 => Some(OpenState::UnsavedChangesDiscarded),
        28 => Some(OpenState::KeyMonitoringNeeded),
        29 => Some(OpenState::KeyRemoved),
        30 => Some(OpenState::KeyRemovedWithUnsavedChanges),
        31 => Some(OpenState::CheckpointUnavailable),
        32 => Some(OpenState::ApplicationChangeRequested),
        33 => Some(OpenState::FolderImportRequested),
        34 => Some(OpenState::ShareAccessRevoked),
        35 => Some(OpenState::ShareAccessRevokedWithUnsavedChanges),
        36 => Some(OpenState::FolderAppReviewRequested),
        37 => Some(OpenState::FolderManagementRequested),
        _ => None,
    })
}

pub fn decode_cancel_open_reply(
    expected: RequestId,
    frame: &[u8],
) -> Result<Result<OpenCancellation, Refusal>, wire::DecodeError> {
    decode_open_control_reply(expected, frame, CANCEL_RESULT, |value| match value {
        1 => Some(OpenCancellation::Canceled),
        2 => Some(OpenCancellation::NoLongerPending),
        _ => None,
    })
}

fn decode_open_control_reply<T>(
    expected: RequestId,
    frame: &[u8],
    success_tag: u8,
    decode: impl FnOnce(u8) -> Option<T>,
) -> Result<Result<T, Refusal>, wire::DecodeError> {
    use wire::DecodeError::{InvalidLength, UnknownTag};
    if frame.len() != RESPONSE_BYTES {
        return Err(InvalidLength);
    }
    let (id, tag, payload) = wire::split_header(frame)?;
    if id != expected || id.0 == [0; 16] {
        return Err(UnknownTag);
    }
    let (&state, padding) = payload.split_first().ok_or(InvalidLength)?;
    if padding.iter().any(|&byte| byte != 0) {
        return Err(InvalidLength);
    }
    match (tag, state) {
        (tag, value) if tag == success_tag => decode(value).map(Ok).ok_or(UnknownTag),
        (DENIED, 0) => Ok(Err(Refusal::Denied)),
        (UNAVAILABLE, 0) => Ok(Err(Refusal::Unavailable)),
        _ => Err(UnknownTag),
    }
}

pub(crate) fn encode_open_reply(reply: Reply, pending: u8) -> [u8; RESPONSE_BYTES] {
    let mut bytes = [0; RESPONSE_BYTES];
    let tag = match reply.outcome {
        Ok(session) => {
            bytes[wire::HEADER..].copy_from_slice(&session.0);
            pending
        }
        Err(Refusal::Denied) => DENIED,
        Err(Refusal::Unavailable) => UNAVAILABLE,
    };
    bytes[..wire::HEADER].copy_from_slice(&wire::header(PROTOCOL_VERSION, reply.id, tag));
    bytes
}

pub fn decode_reply(expected: RequestId, bytes: &[u8]) -> Result<Reply, wire::DecodeError> {
    decode_open_reply(expected, bytes, PENDING)
}

pub fn decode_database_open_reply(
    expected: RequestId,
    bytes: &[u8],
) -> Result<Reply, wire::DecodeError> {
    decode_open_reply(expected, bytes, DATABASE_PENDING)
}

pub fn decode_application_open_reply(
    expected: RequestId,
    bytes: &[u8],
) -> Result<Reply, wire::DecodeError> {
    decode_open_reply(expected, bytes, APPLICATION_PENDING)
}

pub fn decode_workspace_handoff_reply(
    expected: RequestId,
    frame: &[u8],
) -> Result<Reply, wire::DecodeError> {
    decode_open_reply(expected, frame, WORKSPACE_HANDOFF_PENDING)
}

pub fn decode_metadata_open_reply(
    expected: RequestId,
    bytes: &[u8],
) -> Result<Reply, wire::DecodeError> {
    decode_open_reply(expected, bytes, METADATA_PENDING)
}

pub fn encode_shared_view_reply(reply: Reply) -> [u8; RESPONSE_BYTES] {
    encode_open_reply(reply, SHARED_VIEW_PENDING)
}

pub fn encode_host_snapshot_reply(reply: Reply) -> [u8; RESPONSE_BYTES] {
    encode_open_reply(reply, HOST_SNAPSHOT_PENDING)
}

pub fn decode_host_snapshot_reply(
    expected: RequestId,
    bytes: &[u8],
) -> Result<Reply, wire::DecodeError> {
    decode_open_reply(expected, bytes, HOST_SNAPSHOT_PENDING)
}

pub fn decode_shared_view_reply(
    expected: RequestId,
    bytes: &[u8],
) -> Result<Reply, wire::DecodeError> {
    decode_open_reply(expected, bytes, SHARED_VIEW_PENDING)
}

pub fn decode_folder_open_reply(
    expected: RequestId,
    bytes: &[u8],
) -> Result<Reply, wire::DecodeError> {
    decode_open_reply(expected, bytes, FOLDER_PENDING)
}

pub fn decode_migrated_folder_open_reply(
    expected: RequestId,
    bytes: &[u8],
) -> Result<Reply, wire::DecodeError> {
    decode_open_reply(expected, bytes, MIGRATED_FOLDER_PENDING)
}

pub(crate) fn decode_open_reply(
    expected: RequestId,
    bytes: &[u8],
    pending: u8,
) -> Result<Reply, wire::DecodeError> {
    use wire::DecodeError::{InvalidLength, UnknownTag};
    if bytes.len() != RESPONSE_BYTES {
        return Err(InvalidLength);
    }
    let (id, tag, payload) = wire::split_header(bytes)?;
    let outcome = match tag {
        tag if tag == pending => Ok(SessionId(payload.try_into().map_err(|_| InvalidLength)?)),
        DENIED if payload == [0; 16] => Err(Refusal::Denied),
        UNAVAILABLE if payload == [0; 16] => Err(Refusal::Unavailable),
        DENIED | UNAVAILABLE => return Err(InvalidLength),
        _ => return Err(UnknownTag),
    };
    if id != expected {
        return Err(UnknownTag);
    }
    Ok(Reply { id, outcome })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn broker_status_accepts_only_a_bounded_status_request() {
        let id = RequestId([1; 16]);
        let request = crate::Request {
            version: PROTOCOL_VERSION,
            id,
            command: crate::Command::Status,
        };
        let mut frame = wire::encode_request(&request).unwrap();
        assert_eq!(decode_command(&frame), Ok(Command::Status(id)));
        frame.push(0);
        assert!(decode_command(&frame).is_err());
        frame.pop();
        frame[2..18].fill(0);
        assert!(decode_command(&frame).is_err());
        let session_status = crate::Request {
            command: crate::Command::SessionStatus {
                session: SessionId([2; 16]),
            },
            ..request
        };
        assert!(decode_command(&wire::encode_request(&session_status).unwrap()).is_err());
    }

    #[test]
    fn shared_view_has_its_own_fixed_scope_and_pending_receipt() {
        let request = SharedView {
            id: RequestId([1; 16]),
            vault: VaultId([2; 16]),
            resource: ResourceId([3; 16]),
            profile: ProfileId([4; 16]),
            mode: Mode::View,
        };
        let frame = encode_shared_view(request);
        assert_eq!(decode_command(&frame), Ok(Command::SharedView(request)));
        assert!(decode_command(&[frame.as_slice(), &[1]].concat()).is_err());
        for start in [wire::HEADER, wire::HEADER + 16, wire::HEADER + 32] {
            let mut invalid = frame;
            invalid[start..start + 16].fill(0);
            assert!(decode_command(&invalid).is_err());
        }
        let reply = Reply {
            id: request.id,
            outcome: Ok(SessionId([5; 16])),
        };
        let reply_frame = encode_shared_view_reply(reply);
        assert_eq!(
            decode_shared_view_reply(request.id, &reply_frame),
            Ok(reply)
        );
        assert!(decode_application_open_reply(request.id, &reply_frame).is_err());
        assert!(decode_shared_view_reply(request.id, &encode_metadata_open_reply(reply)).is_err());
        let edit = SharedView {
            mode: Mode::Edit,
            ..request
        };
        assert_eq!(
            decode_command(&encode_shared_view(edit)),
            Ok(Command::SharedView(edit))
        );
    }

    #[test]
    fn migrated_folder_open_names_a_collection_and_has_its_own_receipt() {
        let request = MigratedFolderOpen {
            id: RequestId([1; 16]),
            vault: VaultId([2; 16]),
            collection: [3; 16],
            profile: None,
            anchor: None,
        };
        let frame = encode_migrated_folder_open(request);
        assert_eq!(
            decode_command(&frame),
            Ok(Command::MigratedFolderOpen(request))
        );
        let anchored = MigratedFolderOpen {
            anchor: Some(ResourceId([7; 16])),
            ..request
        };
        let frame = encode_migrated_folder_open(anchored);
        assert_eq!(
            decode_command(&frame),
            Ok(Command::MigratedFolderOpen(anchored))
        );
        for request in [request, anchored] {
            let explorer = encode_explorer_migrated_folder_open(request);
            assert_eq!(
                decode_command(&explorer),
                Ok(Command::ExplorerMigratedFolderOpen(request))
            );
            assert!(decode_command(&explorer[..explorer.len() - 1]).is_err());
            let scoped = encode_scoped_explorer_migrated_folder_open(request);
            assert_eq!(
                decode_command(&scoped),
                Ok(Command::ScopedExplorerMigratedFolderOpen(request))
            );
            assert!(decode_command(&scoped[..scoped.len() - 1]).is_err());
            let protected = encode_unlock_protected_folder(request);
            assert_eq!(
                decode_command(&protected),
                Ok(Command::UnlockProtectedFolder(request))
            );
            assert!(decode_command(&protected[..protected.len() - 1]).is_err());
        }
        assert!(decode_command(&frame[..frame.len() - 1]).is_err());
        assert!(
            decode_command(&encode_migrated_folder_open(MigratedFolderOpen {
                anchor: Some(ResourceId([0; 16])),
                ..request
            }))
            .is_err()
        );
        assert!(
            decode_command(&encode_migrated_folder_open(MigratedFolderOpen {
                collection: [0; 16],
                ..request
            }))
            .is_err()
        );
        let reply = Reply {
            id: request.id,
            outcome: Ok(SessionId([4; 16])),
        };
        let frame = encode_migrated_folder_open_reply(reply);
        assert_eq!(
            decode_migrated_folder_open_reply(request.id, &frame),
            Ok(reply)
        );
        assert!(decode_folder_open_reply(request.id, &frame).is_err());
        let check = encode_migrated_folder_check(anchored);
        assert_eq!(
            decode_command(&check),
            Ok(Command::MigratedFolderCheck(anchored))
        );
        assert!(decode_command(&check[..check.len() - 1]).is_err());
        for outcome in [Ok(()), Err(Refusal::Denied), Err(Refusal::Unavailable)] {
            let frame = encode_migrated_folder_check_reply(request.id, outcome);
            assert_eq!(
                decode_migrated_folder_check_reply(request.id, &frame),
                Ok(outcome)
            );
            assert!(decode_migrated_folder_check_reply(RequestId([9; 16]), &frame).is_err());
        }
        let eligible = encode_migrated_folder_check_reply(request.id, Ok(()));
        assert!(decode_migrated_folder_open_reply(request.id, &eligible).is_err());
    }

    #[test]
    fn folder_open_requires_a_sorted_exact_batch_and_distinct_reply() {
        let resources: Vec<_> = (1..=crate::folder::MAX_FILES)
            .map(|index| {
                let mut id = [0; 16];
                id[..2].copy_from_slice(&(index as u16).to_be_bytes());
                id
            })
            .collect();
        let request = FolderOpen {
            id: RequestId([1; 16]),
            vault: VaultId([2; 16]),
            profile: Some(ProfileId([3; 16])),
            resources: &resources,
        };
        let frame = encode_folder_open(request).unwrap();
        assert_eq!(decode_command(&frame), Ok(Command::FolderOpen(request)));
        let automatic = FolderOpen {
            profile: None,
            ..request
        };
        let automatic_frame = encode_folder_open(automatic).unwrap();
        assert_eq!(
            decode_command(&automatic_frame),
            Ok(Command::FolderOpen(automatic))
        );
        assert!(decode_command(&frame[..frame.len() - 1]).is_err());
        let wrong = [resources[1], resources[0]];
        let single = FolderOpen {
            resources: &resources[..1],
            ..automatic
        };
        assert_eq!(
            decode_command(&encode_folder_open(single).unwrap()),
            Ok(Command::FolderOpen(single))
        );
        assert!(
            encode_folder_open(FolderOpen {
                resources: &[],
                ..single
            })
            .is_err()
        );
        assert!(
            encode_folder_open(FolderOpen {
                resources: &wrong,
                ..request
            })
            .is_err()
        );
        let reply = Reply {
            id: request.id,
            outcome: Ok(SessionId([4; 16])),
        };
        let frame = encode_folder_open_reply(reply);
        assert_eq!(decode_folder_open_reply(request.id, &frame), Ok(reply));
        assert!(decode_metadata_open_reply(request.id, &frame).is_err());
    }

    #[test]
    fn explorer_root_open_without_files_uses_only_the_vault() {
        let request = FolderOpen {
            id: RequestId([1; 16]),
            vault: VaultId([2; 16]),
            profile: None,
            resources: &[],
        };
        let frame = encode_explorer_folder_open(request).unwrap();
        assert_eq!(
            decode_command(&frame),
            Ok(Command::ExplorerFolderOpen(request))
        );
        assert!(encode_folder_open(request).is_err());
        let mut claimed_profile = frame;
        claimed_profile[wire::HEADER + 16..].copy_from_slice(&[3; 16]);
        assert!(decode_command(&claimed_profile).is_err());
        assert!(
            encode_explorer_folder_open(FolderOpen {
                profile: Some(ProfileId([3; 16])),
                ..request
            })
            .is_err()
        );
    }

    #[test]
    fn locking_an_open_uses_its_exact_receipt_and_a_distinct_reply() {
        let id = RequestId([1; 16]);
        let receipt = OpenReceipt {
            request: RequestId([2; 16]),
            session: SessionId([3; 16]),
        };
        let request = encode_lock_open(id, receipt);
        assert_eq!(
            decode_command(&request),
            Ok(Command::LockOpen { id, receipt })
        );
        assert!(decode_command(&request[..request.len() - 1]).is_err());
        let reply = encode_lock_open_reply(id, Ok(()));
        assert_eq!(decode_lock_open_reply(id, &reply), Ok(Ok(())));
        assert!(decode_cancel_open_reply(id, &reply).is_err());
        assert!(decode_lock_sign_in_reply(id, &reply).is_err());
    }

    #[test]
    fn cancel_open_is_distinct_from_status_and_rejects_unbound_receipts() {
        let id = RequestId([1; 16]);
        let receipt = OpenReceipt {
            request: RequestId([2; 16]),
            session: SessionId([3; 16]),
        };
        let frame = encode_cancel_open(id, receipt);
        assert_eq!(
            decode_command(&frame),
            Ok(Command::CancelOpen { id, receipt })
        );
        let frame = encode_cancel_open(
            id,
            OpenReceipt {
                session: SessionId([0; 16]),
                ..receipt
            },
        );
        assert!(decode_command(&frame).is_err());
        for result in [
            OpenCancellation::Canceled,
            OpenCancellation::NoLongerPending,
        ] {
            let reply = encode_cancel_open_reply(id, Ok(result));
            assert_eq!(decode_cancel_open_reply(id, &reply), Ok(Ok(result)));
            assert!(decode_open_status_reply(id, &reply).is_err());
            assert!(decode_cancel_open_reply(RequestId([4; 16]), &reply).is_err());
        }
    }

    #[test]
    fn open_status_is_correlated_and_carries_only_a_lifecycle_state() {
        let id = RequestId([1; 16]);
        let receipt = OpenReceipt {
            request: RequestId([2; 16]),
            session: SessionId([3; 16]),
        };
        let frame = encode_open_status(id, receipt);
        assert_eq!(
            decode_command(&frame),
            Ok(Command::OpenStatus { id, receipt })
        );
        assert!(decode_command(&frame[..frame.len() - 1]).is_err());
        let empty = encode_open_status(
            id,
            OpenReceipt {
                request: RequestId([0; 16]),
                ..receipt
            },
        );
        assert!(decode_command(&empty).is_err());
        for state in [
            OpenState::Pending,
            OpenState::Active,
            OpenState::Revoking,
            OpenState::Ended,
            OpenState::CheckingDirectory,
            OpenState::IntegrityFailed,
            OpenState::SharedHostUnavailable,
            OpenState::SavePaused,
            OpenState::ConnectingApplication,
            OpenState::ApplicationLaunchFailed,
            OpenState::ApplicationDidNotConnect,
            OpenState::ApprovalCanceled,
            OpenState::ApprovalExpired,
            OpenState::VersionChanged,
            OpenState::DeliveringDocument,
            OpenState::DeliveryTimedOut,
            OpenState::SaveBlockedByProtection,
            OpenState::ApplicationModuleUnavailable,
            OpenState::DeliveryOverProfileLimit,
            OpenState::WorkspaceUnavailable,
            OpenState::WorkspaceStorageFull,
            OpenState::HandoffSourceUnavailable,
            OpenState::SaveUnconfirmed,
            OpenState::SaveBusy,
            OpenState::Reverifying,
            OpenState::ReverificationEnded,
            OpenState::UnsavedChangesDiscarded,
            OpenState::KeyMonitoringNeeded,
            OpenState::KeyRemoved,
            OpenState::KeyRemovedWithUnsavedChanges,
            OpenState::CheckpointUnavailable,
            OpenState::ShareAccessRevoked,
            OpenState::ShareAccessRevokedWithUnsavedChanges,
        ] {
            let mut reply = encode_open_status_reply(id, Ok(state));
            assert_eq!(decode_open_status_reply(id, &reply), Ok(Ok(state)));
            assert!(decode_open_status_reply(RequestId([4; 16]), &reply).is_err());
            assert!(decode_application_open_reply(id, &reply).is_err());
            reply[RESPONSE_BYTES - 1] = 1;
            assert!(decode_open_status_reply(id, &reply).is_err());
        }
    }

    #[test]
    fn workspace_handoff_requires_an_exact_source_receipt_and_recipient() {
        let id = RequestId([1; 16]);
        let source = OpenReceipt {
            request: RequestId([2; 16]),
            session: SessionId([3; 16]),
        };
        let request = WorkspaceHandoff {
            id,
            source,
            recipient: ProfileId([4; 16]),
            mode: Mode::Edit,
            version: VersionId([6; 16]),
        };
        let frame = encode_workspace_handoff(request);
        assert_eq!(
            decode_command(&frame),
            Ok(Command::WorkspaceHandoff(request))
        );
        assert!(decode_command(&frame[..frame.len() - 1]).is_err());
        let mut malformed = frame;
        malformed[wire::HEADER + 16..wire::HEADER + 32].fill(0);
        assert!(decode_command(&malformed).is_err());
        let mut malformed = frame;
        malformed[wire::HEADER + 49..].fill(0);
        assert!(decode_command(&malformed).is_err());
        let reply = Reply {
            id,
            outcome: Ok(SessionId([5; 16])),
        };
        let encoded = encode_workspace_handoff_reply(reply);
        assert_eq!(decode_workspace_handoff_reply(id, &encoded), Ok(reply));
        assert!(decode_application_open_reply(id, &encoded).is_err());
    }

    #[test]
    fn open_observation_binds_status_and_save_to_the_receipt_request() {
        let id = RequestId([1; 16]);
        let receipt = OpenReceipt {
            request: RequestId([2; 16]),
            session: SessionId([3; 16]),
        };
        let frame = encode_observe_open(id, receipt);
        assert_eq!(
            decode_command(&frame),
            Ok(Command::ObserveOpen { id, receipt })
        );
        let observed = OpenObservation {
            state: OpenState::Active,
            last_save: Some(VersionId([4; 16])),
            handoff_resource: None,
            reduced_desktop_protection: true,
            unencrypted_companion_profile: true,
        };
        let encoded = encode_open_observation(id, Ok(observed));
        assert_eq!(decode_open_observation(id, &encoded), Ok(Ok(observed)));
        for state in [
            OpenState::FolderImportRequested,
            OpenState::FolderAppReviewRequested,
            OpenState::FolderManagementRequested,
        ] {
            let handoff = OpenObservation {
                state,
                last_save: None,
                handoff_resource: Some(ResourceId([6; 16])),
                reduced_desktop_protection: false,
                unencrypted_companion_profile: false,
            };
            let mut encoded_handoff = encode_open_observation(id, Ok(handoff));
            assert_eq!(
                decode_open_observation(id, &encoded_handoff),
                Ok(Ok(handoff))
            );
            assert!(decode_open_observation(RequestId([5; 16]), &encoded_handoff).is_err());
            encoded_handoff[RESPONSE_BYTES..].fill(0);
            assert_eq!(
                decode_open_observation(id, &encoded_handoff),
                Err(wire::DecodeError::InvalidLength)
            );
        }
        assert!(decode_open_observation(id, &encoded[..RESPONSE_BYTES]).is_err());
        assert!(decode_open_observation(RequestId([5; 16]), &encoded).is_err());
        let mut denied = encode_open_observation(id, Err(Refusal::Denied));
        assert_eq!(
            decode_open_observation(id, &denied),
            Ok(Err(Refusal::Denied))
        );
        denied[RESPONSE_BYTES] = 1;
        assert!(decode_open_observation(id, &denied).is_err());
    }

    #[test]
    fn last_save_receipt_reports_only_confirmed_versions() {
        let id = RequestId([1; 16]);
        let receipt = OpenReceipt {
            request: RequestId([2; 16]),
            session: SessionId([3; 16]),
        };
        let frame = encode_open_last_save(id, receipt);
        assert_eq!(
            decode_command(&frame),
            Ok(Command::OpenLastSave { id, receipt })
        );
        for outcome in [Ok(None), Ok(Some(VersionId([4; 16]))), Err(Refusal::Denied)] {
            let reply = encode_open_last_save_reply(id, outcome);
            assert_eq!(decode_open_last_save_reply(id, &reply), Ok(outcome));
            assert!(decode_open_last_save_reply(RequestId([8; 16]), &reply).is_err());
        }
    }

    #[test]
    fn workspace_handoff_profile_page_is_bound_to_its_request_and_cursor() {
        let request = WorkspaceHandoffProfiles {
            id: RequestId([1; 16]),
            source: OpenReceipt {
                request: RequestId([2; 16]),
                session: SessionId([3; 16]),
            },
            after: Some(ProfileId([4; 16])),
            version: Some(VersionId([6; 16])),
        };
        let frame = encode_workspace_handoff_profiles(request);
        assert_eq!(
            decode_command(&frame),
            Ok(Command::WorkspaceHandoffProfiles(request))
        );
        let page = profiles::Page {
            entries: vec![profiles::Entry {
                profile: ProfileId([5; 16]),
                label: "Approved app".into(),
                edit_granted: true,
                checkpoint_resume: false,
            }],
            more: false,
        };
        let offered = profiles::WorkspaceHandoffPage {
            version: VersionId([6; 16]),
            apps: page,
        };
        let reply = profiles::encode_workspace_handoff_reply(request.id, Ok(offered));
        assert!(
            profiles::decode_workspace_handoff_reply(request, &reply)
                .unwrap()
                .is_ok()
        );
        assert!(
            profiles::decode_workspace_handoff_reply(
                WorkspaceHandoffProfiles {
                    id: RequestId([9; 16]),
                    ..request
                },
                &reply
            )
            .is_err()
        );
        assert!(
            profiles::decode_workspace_handoff_reply(
                WorkspaceHandoffProfiles {
                    after: Some(ProfileId([5; 16])),
                    ..request
                },
                &reply
            )
            .is_err()
        );
        assert!(
            profiles::decode_workspace_handoff_reply(
                WorkspaceHandoffProfiles {
                    version: Some(VersionId([7; 16])),
                    ..request
                },
                &reply
            )
            .is_err()
        );
    }

    #[test]
    fn metadata_open_requires_four_exact_ids_and_a_distinct_reply() {
        let request = MetadataOpen {
            id: RequestId([1; 16]),
            vault: VaultId([2; 16]),
            resource: ResourceId([3; 16]),
            profile: ProfileId([4; 16]),
        };
        let frame = encode_metadata_open(request);
        assert_eq!(decode_command(&frame), Ok(Command::MetadataOpen(request)));
        assert!(decode_command(&frame[..frame.len() - 1]).is_err());
        let absent = encode_metadata_open(MetadataOpen {
            profile: ProfileId([0; 16]),
            ..request
        });
        assert!(decode_command(&absent).is_err());
        let reply = Reply {
            id: request.id,
            outcome: Ok(SessionId([5; 16])),
        };
        let frame = encode_metadata_open_reply(reply);
        assert_eq!(decode_metadata_open_reply(request.id, &frame), Ok(reply));
        assert!(decode_application_open_reply(request.id, &frame).is_err());
    }

    #[test]
    fn application_open_cannot_be_decoded_as_a_legacy_or_database_open() {
        use wire::DecodeError::{InvalidLength, UnknownTag};

        let open = Open {
            id: RequestId([1; 16]),
            vault: VaultId([2; 16]),
            resource: ResourceId([3; 16]),
            mode: Mode::Edit,
        };
        for profile in [None, Some(ProfileId([5; 16])), Some(ProfileId([255; 16]))] {
            let request = ApplicationOpen {
                open,
                profile,
                resume_checkpoint: false,
            };
            let frame = encode_application_open(request);
            assert_eq!(
                decode_command(&frame),
                Ok(Command::ApplicationOpen(request))
            );
            assert_eq!(
                decode_command(&frame[..APPLICATION_OPEN_BYTES - 1]),
                Err(InvalidLength)
            );
            assert_eq!(decode_open(&frame), Err(InvalidLength));
            assert_eq!(decode_command(&encode_open(open)), Ok(Command::Open(open)));
        }
        let mut missing = open;
        missing.resource = ResourceId([0; 16]);
        let frame = encode_application_open(ApplicationOpen {
            open: missing,
            profile: None,
            resume_checkpoint: false,
        });
        assert_eq!(decode_command(&frame), Err(InvalidLength));

        let resume = ApplicationOpen {
            open,
            profile: Some(ProfileId([5; 16])),
            resume_checkpoint: true,
        };
        assert_eq!(
            decode_command(&encode_application_open(resume)),
            Ok(Command::ApplicationOpen(resume)),
        );
        for request in [
            ApplicationOpen {
                profile: None,
                ..resume
            },
            ApplicationOpen {
                open: Open {
                    mode: Mode::View,
                    ..open
                },
                ..resume
            },
        ] {
            assert_eq!(
                decode_command(&encode_application_open(request)),
                Err(InvalidLength),
            );
        }

        let reply = Reply {
            id: open.id,
            outcome: Ok(SessionId([4; 16])),
        };
        let frame = encode_application_open_reply(reply);
        assert_eq!(decode_application_open_reply(open.id, &frame), Ok(reply));
        assert_eq!(
            decode_application_open_reply(RequestId([5; 16]), &frame),
            Err(UnknownTag)
        );
        assert_eq!(decode_reply(open.id, &frame), Err(UnknownTag));
        assert_eq!(decode_database_open_reply(open.id, &frame), Err(UnknownTag));
    }

    #[test]
    fn database_launch_uses_its_own_operation_and_reply_tags() {
        let mut request = DatabaseOpen {
            id: RequestId([1; 16]),
            vault: VaultId([2; 16]),
            resource: ResourceId([3; 16]),
            access: Access::Read,
        };
        for access in Access::ALL {
            request.access = access;
            let mut frame = encode_database_open(request);
            assert_eq!(decode_command(&frame), Ok(Command::DatabaseOpen(request)));
            assert!(decode_open(&frame).is_err());
            assert!(decode_command(&frame[..frame.len() - 1]).is_err());
            *frame.last_mut().unwrap() = 9;
            assert!(decode_command(&frame).is_err());
        }
        let reply = Reply {
            id: request.id,
            outcome: Ok(SessionId([4; 16])),
        };
        let bytes = encode_database_open_reply(reply);
        assert_eq!(decode_database_open_reply(request.id, &bytes), Ok(reply));
        assert!(decode_reply(request.id, &bytes).is_err());
        assert!(decode_database_open_reply(RequestId([5; 16]), &bytes).is_err());
    }

    #[test]
    fn association_frames_have_exact_scope_and_correlated_publication_status() {
        let id = RequestId([2; 16]);
        let vault = VaultId([3; 16]);
        let instance = "主".repeat(MAX_DEVICE_INSTANCE_UNITS);
        let command = Association::Start {
            vault,
            instance: &instance,
        };
        let mut frame = encode_association(id, command).unwrap();
        let legacy_len = MAX_ASSOCIATION_REQUEST_BYTES - 16;
        assert_eq!(frame.len(), legacy_len);
        assert_eq!(
            decode_command(&frame),
            Ok(Command::Association { id, command })
        );
        assert!(decode_open(&frame).is_err());
        frame.push(b'X');
        assert!(decode_command(&frame).is_err());
        frame.pop();
        frame[legacy_len - 1] = 0;
        assert!(decode_command(&frame).is_err());
        let command = Association::StartAssisted {
            vault,
            instance: &instance,
        };
        assert_eq!(
            decode_command(&encode_association(id, command).unwrap()),
            Ok(Command::Association { id, command })
        );
        let command = Association::StartReplacement {
            vault,
            credential: [5; 16],
            instance: &instance,
        };
        let mut frame = encode_association(id, command).unwrap();
        assert_eq!(frame.len(), MAX_ASSOCIATION_REQUEST_BYTES);
        assert_eq!(
            decode_command(&frame),
            Ok(Command::Association { id, command })
        );
        frame[wire::HEADER + 16..wire::HEADER + 32].fill(0);
        assert!(decode_command(&frame).is_err());
        let ticket = RequestId([4; 16]);
        let command = Association::Status { ticket };
        let mut frame = encode_association(id, command).unwrap();
        assert_eq!(
            decode_command(&frame),
            Ok(Command::Association { id, command })
        );
        frame.push(0);
        assert!(decode_command(&frame).is_err());
        assert!(
            encode_association(
                id,
                Association::Status {
                    ticket: RequestId([0; 16])
                }
            )
            .is_err()
        );
        assert!(
            encode_association(
                id,
                Association::Start {
                    vault,
                    instance: "one\ntwo"
                }
            )
            .is_err()
        );

        for outcome in [
            Ok(AssociationState::Pending(ticket)),
            Ok(AssociationState::Published),
            Ok(AssociationState::Failed),
            Ok(AssociationState::Monitoring(false)),
            Ok(AssociationState::Monitoring(true)),
            Err(Refusal::Denied),
            Err(Refusal::Unavailable),
        ] {
            let reply = encode_association_reply(id, outcome);
            assert_eq!(decode_association_reply(id, &reply), Ok(outcome));
            assert!(decode_association_reply(ticket, &reply).is_err());
        }
        let command = Association::Presence { vault };
        assert_eq!(
            decode_command(&encode_association(id, command).unwrap()),
            Ok(Command::Association { id, command }),
        );
        let mut reply = encode_association_reply(id, Ok(AssociationState::Published));
        assert!(decode_reply(id, &reply).is_err());
        reply[RESPONSE_BYTES - 1] = 1;
        assert!(decode_association_reply(id, &reply).is_err());
    }

    #[test]
    fn broker_open_and_reply_have_strict_bounds_and_correlation() {
        let id = RequestId([2; 16]);
        let mut request = Open {
            id,
            vault: VaultId([3; 16]),
            resource: ResourceId([4; 16]),
            mode: Mode::View,
        };
        assert_eq!(decode_open(&encode_open(request)), Ok(request));
        request.mode = Mode::Edit;
        let mut bytes = encode_open(request);
        assert_eq!(decode_open(&bytes), Ok(request));
        assert!(decode_open(&bytes[..bytes.len() - 1]).is_err());
        bytes[REQUEST_BYTES - 1] = 3;
        assert!(decode_open(&bytes).is_err());
        let mut excess = encode_open(request).to_vec();
        excess.push(0);
        assert!(decode_open(&excess).is_err());

        for outcome in [
            Ok(SessionId([5; 16])),
            Err(Refusal::Denied),
            Err(Refusal::Unavailable),
        ] {
            let reply = Reply { id, outcome };
            let bytes = encode_reply(reply);
            assert_eq!(decode_reply(id, &bytes), Ok(reply));
            assert!(decode_reply(RequestId([6; 16]), &bytes).is_err());
        }
        let mut denial = encode_reply(Reply {
            id,
            outcome: Err(Refusal::Denied),
        });
        denial[RESPONSE_BYTES - 1] = 1;
        assert!(decode_reply(id, &denial).is_err());
    }
}
