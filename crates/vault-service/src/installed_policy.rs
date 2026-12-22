//! Bounded, versioned deployment policy for the installed Windows broker.

#[cfg(any(
    test,
    all(windows, feature = "winfsp-pilot", mexasafe_native_workspace)
))]
pub(crate) mod protected_sharing;

use std::{
    collections::{BTreeMap, BTreeSet},
    net::{Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    time::Duration,
};

use base64ct::{Base64, Encoding};
use p256::ecdsa::VerifyingKey;
use sha2::{Digest, Sha256};
use vault_core::{
    policy::{Grant, PrincipalId},
    storage::{
        envelope::{
            CollectionIdentity, RecipientIdentity, RecipientKind,
            backup_seal::{self, BackupSealKey},
        },
        manifest::Name,
        object::MAX_OBJECT_BYTES,
        sqlite::QuotaLimits,
    },
};
use vault_protocol::{Operation, ProfileId, ResourceId, VaultId, broker::Mode, prompt};
use zeroize::Zeroizing;

use crate::{
    application_image::CodePolicy,
    auth::{
        ledger::{
            AuditArchive, AuditCheckpoint,
            vault_backup::{Checkpoint, RestoreReview},
        },
        presence::DeviceAssociation,
        registration::{MAX_ROOT_BYTES, VaultRegistration},
    },
    coordinator::{ConfiguredShare, HandoffRoute, SetupScope},
    databases::{
        ConfiguredDatabase, ConnectorProfile,
        postgres::{
            self,
            config::{
                ConfiguredAuditReceiver, ConfiguredLogin, ConfiguredServer, LoginScope,
                MAX_CA_BYTES, valid_identifier,
            },
            provision::ConfiguredSetup as PostgresSetup,
        },
        sql_server,
        sqlite::provision::ConfiguredSetup,
    },
    documents::{migration::ConfiguredMigration, provision::ConfiguredImport},
    domain::{DirectoryReview, ManagedDocumentGrant, ManagedDomain},
    sharing::{HostTrust, SharedBrokerTrust, SharedHostRoute, SharedRecipientDirectory},
};

pub(crate) const MAX_BYTES: usize = 256 * 1024;
pub(crate) const RELEASE_DIGEST_BYTES: usize = 8 + 32 + 32;
pub(crate) const RELEASE_CLIENT_DIGEST_BYTES: usize = 8 + 32 + 32;
pub(crate) const BROKER_CONTROL_PROFILE: ProfileId = ProfileId([0xff; 16]);
pub(crate) const HOST_SNAPSHOT_PROFILE: ProfileId = ProfileId([0xfe; 16]);
pub(crate) use vault_protocol::sharing::protected_folder_evidence::PROTECTED_SHARE_PROFILE;
const MAX_WORKSPACE_VOLUMES: usize = 64;
const MAX_EXPORT_STAGE_DIRECTORIES: usize = 16;

pub(crate) type FolderDesktopScope = (VaultId, [u8; 16], [u8; 16], [u8; 16]);

pub(crate) struct Policy {
    pub reference_editor: Option<(Image, String)>,
    #[cfg_attr(not(windows), allow(dead_code))]
    pub(crate) release_desktop_digest: Option<[u8; 32]>,
    pub prompt: Image,
    pub application_digests: Option<ApplicationDigests>,
    pub application_publishers: Option<ApplicationPublishers>,
    // A proposed list. Mount authorization requires a hardware-approved snapshot.
    #[allow(dead_code)]
    pub protected_folder_programs: BTreeMap<String, ProtectedFolderProgram>,
    #[cfg_attr(
        not(all(windows, feature = "winfsp-pilot", mexasafe_native_workspace)),
        allow(dead_code)
    )]
    pub protected_folder_mounts: BTreeMap<(VaultId, [u8; 16]), PathBuf>,
    pub document_profiles: BTreeMap<ProfileId, DocumentProfile>,
    pub handoff_routes: BTreeMap<HandoffRoute, Mode>,
    pub database_connectors: BTreeMap<ProfileId, ConnectorProfile>,
    pub workspace: PathBuf,
    #[cfg_attr(not(windows), allow(dead_code))]
    pub export_stage_directories: BTreeSet<PathBuf>,
    #[cfg_attr(not(windows), allow(dead_code))]
    pub workspace_volumes: BTreeMap<String, WorkspaceBackend>,
    #[cfg_attr(not(windows), allow(dead_code))]
    pub normal_desktop_folders: BTreeSet<FolderDesktopScope>,
    pub monitor: Monitor,
    pub accounts: BTreeMap<String, PrincipalId>,
    pub users: BTreeMap<PrincipalId, String>,
    pub vaults: BTreeMap<VaultId, Vault>,
    pub enrollments: BTreeMap<(PrincipalId, VaultId), [u8; 16]>,
    pub enrollment_grants: BTreeSet<(PrincipalId, VaultId)>,
    pub recovery_grants: BTreeSet<(PrincipalId, VaultId, [u8; 16])>,
    pub grants: Vec<Grant>,
    #[cfg_attr(not(windows), allow(dead_code))]
    pub file_copy_access: BTreeMap<(PrincipalId, VaultId, ResourceId), Mode>,
    pub managed_document_grants: Vec<ManagedDocumentGrant>,
    pub(crate) managed_directory_reviews: BTreeMap<VaultId, DirectoryReview>,
    pub shared_recipients: SharedRecipientDirectory,
    pub shared_listener: Option<SocketAddr>,
    #[cfg_attr(not(windows), allow(dead_code))]
    pub shared_snapshot_sources: BTreeMap<(VaultId, ResourceId), (PrincipalId, bool)>,
    #[cfg_attr(not(windows), allow(dead_code))]
    pub shared_protected_sources: BTreeMap<(VaultId, ResourceId), ProtectedSnapshotRule>,
    pub shared_host_certificate: Option<SharedHostCertificate>,
    pub shared_hosts: BTreeMap<VaultId, SharedHostRoute>,
    #[cfg_attr(not(windows), allow(dead_code))]
    pub shared_client_enrollments: BTreeMap<(PrincipalId, VaultId), RecipientIdentity>,
    pub shared_documents: BTreeMap<(VaultId, ResourceId), Name>,
    #[cfg_attr(
        not(all(windows, feature = "winfsp-pilot", mexasafe_native_workspace)),
        allow(dead_code)
    )]
    pub shared_protected_mounts: BTreeMap<(VaultId, ResourceId), PathBuf>,
    pub shared_broker_signer: Option<SharedBrokerSigner>,
    pub shared_reader_service_image: Option<[u8; 32]>,
}

#[cfg(windows)]
pub(crate) fn protected_share_binding(
    collection: CollectionIdentity,
    resource: ResourceId,
    path: &str,
) -> [u8; 32] {
    let mut digest = Sha256::new();
    digest.update(b"Mexasafe hosted protected file v1\0");
    digest.update(collection.vault.0);
    digest.update(collection.collection);
    digest.update(collection.key_id);
    digest.update(resource.0);
    digest.update(path.as_bytes());
    digest.finalize().into()
}

fn valid_shared_relative_path(path: &str) -> bool {
    use vault_protocol::broker::export::valid_windows_file_name;
    !path.is_empty()
        && path.len() <= 2048
        && path.split('\\').count() <= crate::documents::MAX_DIRECTORY_DEPTH
        && path.split('\\').all(valid_windows_file_name)
}

#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) struct SharedHostCertificate {
    pub owner: String,
    pub leaf_sha256: [u8; 32],
}

#[derive(Clone)]
pub(crate) struct ProtectedSnapshotRule {
    pub(crate) owner: PrincipalId,
    pub(crate) collection: [u8; 16],
    #[cfg_attr(not(windows), allow(dead_code))]
    pub(crate) relative_path: String,
    pub(crate) edit: bool,
}

pub(crate) struct SharedBrokerSigner {
    pub owner: String,
    pub slot: [u8; 16],
    pub public_key: VerifyingKey,
}

pub(crate) struct Image {
    pub profile: ProfileId,
    pub path: PathBuf,
}

#[allow(dead_code)]
#[derive(Clone)]
pub(crate) struct ProtectedFolderProgram {
    pub path: PathBuf,
    pub signer_sha256: [u8; 32],
}

// ADR 0776: old profiles retain Strict isolation.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) enum AppIsolation {
    #[default]
    Strict,
    Contained,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) enum WorkspaceFileArgument {
    #[default]
    Append,
    Index(usize),
    Omit,
}

impl WorkspaceFileArgument {
    pub(crate) fn position(self, argument_count: usize) -> Option<usize> {
        match self {
            Self::Append => Some(argument_count),
            Self::Index(index) => Some(index),
            Self::Omit => None,
        }
    }
}

pub(crate) struct DocumentProfile {
    pub review_revision: [u8; 32],
    pub path: PathBuf,
    pub label: String,
    // The paired zero pins identify an unbound, packaged metadata client.
    pub sha256: [u8; 32],
    // Zero means an explicit hash-only profile or the release-pinned desktop.
    pub publisher: [u8; 32],
    pub signed_update: Option<SignedAppUpdate>,
    pub allow_view: bool,
    pub allow_edit: bool,
    pub handoff_helper: bool,
    pub workspace_name: Option<String>,
    pub workspace_provider: Option<WorkspaceBackend>,
    pub workspace_working_directory: bool,
    pub workspace_desktop_hooks: bool,
    pub workspace_app_helpers: BTreeMap<ProfileId, WorkspaceHelperStart>,
    pub resources: BTreeSet<(VaultId, ResourceId)>,
    pub collections: Vec<CollectionIdentity>,
    pub required_settings: Vec<RequiredAppSetting>,
    pub folder_wide_edit: bool,
    /// Lowercase extensions (".docx") this app lists for; empty lists for every file.
    pub file_types: BTreeSet<String>,
    network: Option<AppNetwork>,
    transfer_limit: Option<u32>,
    code_policy: Option<CodePolicy>,
    less_privileged_container: bool,
    isolation: Option<AppIsolation>,
    windows_system_environment: bool,
    workspace_temp: bool,
    companion_workspace: bool,
    launch_arguments: Vec<String>,
    pub file_argument: WorkspaceFileArgument,
    endpoint: Option<DocumentEndpoint>,
    dependencies: BTreeMap<String, DocumentDependency>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum AppNetwork {
    NoCapabilities,
    SignedInAccess,
}

pub(crate) struct SignedAppUpdate {
    pub product: String,
    pub minimum_version: [u16; 4],
    pub installation: PathBuf,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct RequiredAppSetting {
    pub key: String,
    pub value: String,
    pub expected: AppSettingValue,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum AppSettingValue {
    Dword(u32),
    ExpandableString(String),
}

enum DocumentEndpoint {
    BrokerIpcV1,
    ReadHandleV1,
    ReadHandleWriteBackV1,
    NamedWorkspaceV1,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum WorkspaceHelperStart {
    OnDemand,
    LocalComServer(String),
    LauncherSuccessor,
}

impl WorkspaceHelperStart {
    pub(crate) fn required(&self) -> bool {
        !matches!(self, Self::OnDemand)
    }
}

struct DocumentDependency {
    path: PathBuf,
    sha256: [u8; 32],
    publisher: Option<[u8; 32]>,
    readiness: ModuleReadiness,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ModuleReadiness {
    Pinned,
    AtOpen,
    ThroughSession,
    WorkspaceHelper,
}

impl DocumentProfile {
    #[cfg(windows)]
    pub(crate) fn permits_release_browser_launch(&self) -> bool {
        !self.allow_view
            && !self.allow_edit
            && self.publisher == [0; 32]
            && self.signed_update.is_none()
            && matches!(self.endpoint, None | Some(DocumentEndpoint::BrokerIpcV1))
            && self.isolation() == AppIsolation::Strict
            && !self.companion_workspace
            && !self.workspace_temp
            && !self.workspace_working_directory
            && self.launch_arguments.is_empty()
    }

    #[cfg(all(test, windows))]
    pub(crate) fn enable_mounted_writer_fixture(&mut self, fixture: &std::path::Path) -> bool {
        if self.path != fixture
            || self.sha256 == [0; 32]
            || self.publisher != [0; 32]
            || !self.allow_view
            || !self.allow_edit
            || !matches!(self.endpoint, Some(DocumentEndpoint::BrokerIpcV1))
        {
            return false;
        }
        self.endpoint = Some(DocumentEndpoint::NamedWorkspaceV1);
        self.isolation = Some(AppIsolation::Contained);
        self.file_argument = WorkspaceFileArgument::Append;
        self.launch_arguments.clear();
        true
    }

    #[cfg(windows)]
    pub(crate) fn review_integration(&self) -> vault_protocol::document::app_policy::Integration {
        use vault_protocol::document::app_policy::{Endpoint, Integration};

        let endpoint = match self.endpoint {
            None => Endpoint::Unspecified,
            Some(DocumentEndpoint::BrokerIpcV1) => Endpoint::Broker,
            Some(DocumentEndpoint::ReadHandleV1) => Endpoint::ReadHandle,
            Some(DocumentEndpoint::ReadHandleWriteBackV1) => Endpoint::ReadHandleWithWriteBack,
            Some(DocumentEndpoint::NamedWorkspaceV1) => Endpoint::NamedWorkspace,
        };
        Integration {
            endpoint,
            transfer_limit: self.transfer_limit(),
        }
    }

    pub(crate) fn uses_named_workspace(&self) -> bool {
        matches!(self.endpoint, Some(DocumentEndpoint::NamedWorkspaceV1))
    }

    fn has_explicit_endpoint(&self) -> bool {
        self.endpoint.is_some()
    }

    #[cfg(any(windows, test))]
    pub(crate) fn uses_read_handle(&self) -> bool {
        matches!(
            self.endpoint,
            Some(DocumentEndpoint::ReadHandleV1 | DocumentEndpoint::ReadHandleWriteBackV1)
        )
    }

    pub(crate) fn uses_shared_read_handle(&self) -> bool {
        self.publisher != [0; 32] && matches!(self.endpoint, Some(DocumentEndpoint::ReadHandleV1))
    }

    pub(crate) fn uses_shared_view(&self) -> bool {
        // ADR 0776: shared Contained sessions need host isolation-level enforcement.
        self.isolation() == AppIsolation::Strict
            && !self.workspace_working_directory
            && (self.uses_named_workspace() || self.uses_shared_read_handle())
    }

    #[cfg(any(windows, test))]
    pub(crate) fn transfer_limit(&self) -> u32 {
        self.transfer_limit
            .unwrap_or(vault_protocol::document::DEFAULT_LOCAL_TRANSFER_BYTES)
    }

    pub(crate) fn code_policy(&self) -> CodePolicy {
        self.code_policy.unwrap_or_default()
    }

    pub(crate) fn less_privileged_container(&self) -> bool {
        self.less_privileged_container
    }

    pub(crate) fn isolation(&self) -> AppIsolation {
        self.isolation.unwrap_or_default()
    }

    pub(crate) fn windows_system_environment(&self) -> bool {
        self.windows_system_environment
    }

    pub(crate) fn workspace_temp(&self) -> bool {
        self.workspace_temp || self.companion_workspace
    }

    #[cfg(windows)]
    pub(crate) fn companion_workspace(&self) -> bool {
        self.companion_workspace
    }

    pub(crate) fn launch_arguments(&self) -> &[String] {
        &self.launch_arguments
    }

    #[cfg(any(windows, test))]
    pub(crate) fn required_module(&self, path: &Path) -> Option<ModuleReadiness> {
        let path = path.to_str()?.to_ascii_lowercase();
        let readiness = self.dependencies.get(&path)?.readiness;
        matches!(
            readiness,
            ModuleReadiness::AtOpen | ModuleReadiness::ThroughSession
        )
        .then_some(readiness)
    }

    #[cfg(any(windows, test))]
    pub(crate) fn is_workspace_helper(&self, path: &Path) -> bool {
        path.to_str().is_some_and(|text| {
            self.dependencies
                .get(&text.to_ascii_lowercase())
                .is_some_and(|entry| entry.readiness == ModuleReadiness::WorkspaceHelper)
        })
    }

    pub(crate) fn verify_images<T>(
        &self,
        mut verify: impl FnMut(&Path, [u8; 32], Option<[u8; 32]>) -> Option<T>,
    ) -> Option<Vec<T>> {
        if !self.has_explicit_endpoint() || self.sha256 == [0; 32] {
            return None;
        }
        let mut pins = Vec::with_capacity(1 + self.dependencies.len());
        pins.push(verify(
            &self.path,
            self.sha256,
            (self.publisher != [0; 32]).then_some(self.publisher),
        )?);
        for dependency in self.dependencies.values() {
            pins.push(verify(
                &dependency.path,
                dependency.sha256,
                dependency.publisher,
            )?);
        }
        Some(pins)
    }
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) struct ApplicationDigests {
    pub editor: Option<[u8; 32]>,
    pub prompt: [u8; 32],
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) struct ApplicationPublishers {
    pub editor: Option<[u8; 32]>,
    pub prompt: [u8; 32],
}

pub(crate) fn decode_release_digests(bytes: &[u8]) -> Option<ApplicationDigests> {
    if bytes.len() != RELEASE_DIGEST_BYTES {
        return None;
    }
    let raw_editor = bytes[8..40].try_into().ok()?;
    let editor = match &bytes[..8] {
        b"MXAPP\x01\0\0" if raw_editor != [0; 32] => Some(raw_editor),
        b"MXAPP\x02\0\0" if raw_editor == [0; 32] => None,
        _ => return None,
    };
    let prompt = bytes[40..].try_into().ok()?;
    (prompt != [0; 32]).then_some(ApplicationDigests { editor, prompt })
}

impl Policy {
    #[cfg(windows)]
    pub(crate) fn permits_signed_in_workspace_scope(
        &self,
        profile: &DocumentProfile,
        scope: vault_protocol::windows::companion::SignedInWorkspaceScope,
    ) -> bool {
        (!scope.edit || profile.allow_edit)
            && self
                .vaults
                .get(&scope.vault)
                .is_some_and(|vault| vault.collections.contains_key(&scope.collection))
            && (profile.resources.contains(&(scope.vault, scope.resource))
                || profile.collections.contains(&CollectionIdentity {
                    vault: scope.vault,
                    collection: scope.collection,
                    key_id: scope.generation,
                }))
    }

    #[cfg(any(windows, test))]
    pub(crate) fn signed_in_workspace_profile(
        &self,
        id: ProfileId,
        revision: [u8; 32],
    ) -> Option<&DocumentProfile> {
        self.document_profiles.get(&id).filter(|profile| {
            profile.review_revision == revision
                && profile.uses_named_workspace()
                && profile.allow_view
                && profile.isolation() == AppIsolation::Contained
                && !profile.companion_workspace
        })
    }

    #[cfg(any(windows, test))]
    pub(crate) fn companion_workspace_isolation(
        &self,
        id: ProfileId,
        revision: [u8; 32],
    ) -> Option<AppIsolation> {
        self.document_profiles
            .get(&id)
            .filter(|profile| {
                profile.companion_workspace()
                    && profile.uses_named_workspace()
                    && profile.review_revision == revision
            })
            .map(DocumentProfile::isolation)
    }

    /// Retain document profiles with a supported endpoint and verified images,
    /// and routes whose two endpoints can still be launched.
    pub(crate) fn retain_verified_documents<T>(
        &mut self,
        mut verify: impl FnMut(ProfileId, &DocumentProfile) -> Option<T>,
        mut unavailable: impl FnMut(ProfileId),
    ) -> Vec<T> {
        let mut pins = BTreeMap::new();
        self.document_profiles.retain(|id, profile| {
            let pin = profile
                .has_explicit_endpoint()
                .then(|| verify(*id, profile))
                .flatten();
            let Some(pin) = pin else {
                unavailable(*id);
                return false;
            };
            pins.insert(*id, pin);
            true
        });
        loop {
            let unavailable_parents: Vec<_> = self
                .document_profiles
                .iter()
                .filter_map(|(&id, profile)| {
                    profile
                        .workspace_app_helpers
                        .iter()
                        .any(|(helper, start)| start.required() && !pins.contains_key(helper))
                        .then_some(id)
                })
                .collect();
            if unavailable_parents.is_empty() {
                break;
            }
            for id in unavailable_parents {
                self.document_profiles.remove(&id);
                pins.remove(&id);
                unavailable(id);
            }
        }
        let editor = self
            .reference_editor
            .as_ref()
            .map(|(image, _)| image.profile);
        self.handoff_routes.retain(|route, _| {
            [route.source_profile, route.recipient_profile]
                .into_iter()
                .all(|profile| {
                    editor == Some(profile) || self.document_profiles.contains_key(&profile)
                })
        });
        pins.into_values().collect()
    }

    pub(crate) fn bind_release_digests(
        &mut self,
        editor: &std::path::Path,
        prompt: &std::path::Path,
        bytes: &[u8],
    ) -> Option<()> {
        let signed = decode_release_digests(bytes)?;
        if self.reference_editor.is_some() != signed.editor.is_some() {
            return None;
        }
        for (configured, expected) in std::iter::once((&self.prompt.path, prompt)).chain(
            self.reference_editor
                .as_ref()
                .map(|(image, _)| (&image.path, editor)),
        ) {
            if !configured
                .to_str()?
                .eq_ignore_ascii_case(expected.to_str()?)
            {
                return None;
            }
        }
        if self
            .application_digests
            .as_ref()
            .is_some_and(|policy| *policy != signed)
        {
            return None;
        }
        self.application_digests = Some(signed);
        Some(())
    }

    pub(crate) fn bind_release_client_digests(
        &mut self,
        desktop: &Path,
        connector: &Path,
        bytes: &[u8],
    ) -> Option<()> {
        let (desktop_digest, connector_digest) = decode_release_client_digests(bytes)?;
        if self.reference_editor.is_some() {
            return None;
        }
        for profile in self
            .document_profiles
            .values_mut()
            .filter(|entry| entry.publisher == [0; 32] && entry.sha256 == [0; 32])
        {
            if !profile
                .path
                .to_str()?
                .eq_ignore_ascii_case(desktop.to_str()?)
            {
                return None;
            }
            profile.sha256 = desktop_digest;
        }
        for profile in self
            .database_connectors
            .values_mut()
            .filter(|entry| entry.sha256 == [0; 32])
        {
            if !profile
                .executable
                .to_str()?
                .eq_ignore_ascii_case(connector.to_str()?)
            {
                return None;
            }
            profile.sha256 = connector_digest;
        }
        self.release_desktop_digest = Some(desktop_digest);
        Some(())
    }
}

pub(crate) fn decode_release_client_digests(bytes: &[u8]) -> Option<([u8; 32], [u8; 32])> {
    let record = bytes.strip_prefix(b"MXCL\x01\0\0\0")?;
    let ([desktop, connector], []) = record.as_chunks::<32>() else {
        return None;
    };
    (![*desktop, *connector].contains(&[0; 32])).then_some((*desktop, *connector))
}

pub(crate) type HistoryGrants =
    BTreeMap<(PrincipalId, [u8; 16], [u8; 16]), vault_protocol::document::HistoryPermissions>;

pub(crate) struct Vault {
    pub ledger: PathBuf,
    pub collections: BTreeMap<[u8; 16], PathBuf>,
    pub collection_quotas: BTreeMap<[u8; 16], QuotaLimits>,
    pub history_grants: HistoryGrants,
    pub databases: BTreeMap<ResourceId, ConfiguredDatabase>,
    pub postgres: BTreeMap<ResourceId, ConfiguredServer>,
    pub sql_server: BTreeMap<ResourceId, sql_server::ConfiguredServer>,
    pub database_setups: BTreeMap<[u8; 16], ConfiguredSetup>,
    pub postgres_setups: BTreeMap<[u8; 16], PostgresSetup>,
    pub sql_server_setups: BTreeMap<[u8; 16], crate::databases::server_setup::ConfiguredSetup>,
    pub registration: Option<VaultRegistration>,
    pub device_association: Option<DeviceAssociation>,
    pub recovery_recipients: BTreeMap<[u8; 16], (PrincipalId, RecipientIdentity)>,
    pub first_imports: BTreeMap<[u8; 16], ConfiguredImport>,
    pub folder_migrations: BTreeMap<[u8; 16], ConfiguredMigration>,
    pub audit_export: Option<AuditExportPolicy>,
    pub audit_acknowledgment: Option<AuditAcknowledgmentPolicy>,
    pub audit_receiver: Option<ConfiguredAuditReceiver>,
    pub audit_tls_receiver: Option<AuditTlsReceiver>,
    pub audit_scheduled: bool,
    pub backup: Option<BackupPolicy>,
    pub restore: Option<RestorePolicy>,
    pub restored: Option<RestoredVault>,
    pub restore_review: Option<RestoreReview>,
    pub local_shares: BTreeMap<(PrincipalId, PrincipalId, ResourceId), ConfiguredShare>,
}

#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) struct AuditTlsReceiver {
    pub address: SocketAddr,
    pub name: String,
    pub leaf: [u8; 32],
    pub ca: Vec<u8>,
    pub credential_directory: PathBuf,
    pub import_source: Option<PathBuf>,
}

pub(crate) struct AuditExportPolicy {
    pub archive: PathBuf,
    pub receipt: PathBuf,
}

pub(crate) struct AuditAcknowledgmentPolicy {
    pub archive: PathBuf,
    pub receipt: AuditArchive,
    pub managed: bool,
}

pub(crate) struct BackupPolicy {
    /// With `rotating`, the service-owned root that receives a new
    /// `archive-<run>` directory and `archive-<run>.sha256` receipt each run.
    pub destination: PathBuf,
    pub rotating: bool,
    pub receipt: PathBuf,
    pub pull_reader: Option<String>,
    pub replicas: BTreeMap<[u8; 16], ReplicaPolicy>,
    pub custodian: RecoveryMaterial,
    pub collection_keys: BTreeMap<([u8; 16], [u8; 16]), RecoveryMaterial>,
    /// With a seal, backups read no recovery material (ADR 0817).
    pub seal: Option<BackupSealKey>,
}

pub(crate) struct ReplicaPolicy {
    pub queue: PathBuf,
    pub signer: VerifyingKey,
    pub wait: Duration,
}

pub(crate) struct RecoveryMaterial {
    pub recipient: RecipientIdentity,
    pub package: PathBuf,
    pub unlock_key: PathBuf,
}

pub(crate) struct RestorePolicy {
    pub source: PathBuf,
    pub staging: PathBuf,
    pub checkpoint: [u8; 32],
    pub custodian: RecoveryMaterial,
    pub collection_keys: BTreeMap<([u8; 16], [u8; 16]), RecoveryMaterial>,
    pub postgres_targets: BTreeSet<ResourceId>,
}

pub(crate) struct RestoredVault {
    pub root: PathBuf,
    pub checkpoint: [u8; 32],
    pub activity_principal: Option<PrincipalId>,
}

pub(crate) struct Monitor {
    pub capacity: usize,
    pub lease_ms: u64,
    pub interval: Duration,
}

pub(crate) fn decode(bytes: &[u8], watch_limit: usize) -> Option<Policy> {
    if bytes.len() > MAX_BYTES {
        return None;
    }
    let mut lines = std::str::from_utf8(bytes).ok()?.lines();
    if lines.next()? != "MexasafeBrokerPolicy\t1" {
        return None;
    }
    let mut editor = None;
    let mut prompt = None;
    let mut application_digests = None;
    let mut application_publishers = None;
    let mut protected_folder_programs = BTreeMap::new();
    let mut protected_folder_mounts = BTreeMap::new();
    let mut protected_mount_paths = BTreeSet::new();
    let mut document_profiles = BTreeMap::new();
    let mut handoff_routes = BTreeMap::new();
    let mut database_connectors = BTreeMap::new();
    let mut database_collections = BTreeSet::new();
    let mut workspace = None;
    let mut export_stage_directories = BTreeSet::new();
    let mut workspace_volumes = BTreeMap::new();
    let mut normal_desktop_folders = BTreeSet::new();
    let mut monitor = None;
    let mut accounts = BTreeMap::new();
    let mut users = BTreeMap::new();
    let mut vaults = BTreeMap::<_, Vault>::new();
    let mut enrollments = BTreeMap::new();
    let mut enrollment_grants = BTreeSet::new();
    let mut recovery_grants = BTreeSet::new();
    let mut grants = Vec::new();
    let mut file_copy_access = BTreeMap::new();
    let mut permissions = BTreeSet::new();
    let mut managed_document_grants = Vec::new();
    let mut managed_directory_reviews = BTreeMap::new();
    let mut managed_permissions = BTreeSet::new();
    let mut shared_recipients = Vec::new();
    let mut shared_initial_enrollments = Vec::new();
    let mut shared_listener = None;
    let mut shared_snapshot_sources = BTreeMap::new();
    let mut shared_protected_sources = BTreeMap::new();
    let mut shared_host_certificate = None;
    let mut shared_hosts = BTreeMap::new();
    let mut shared_client_generations = BTreeMap::new();
    let mut shared_documents = BTreeMap::new();
    let mut shared_protected_mounts = BTreeMap::new();
    let mut shared_broker_pins = Vec::new();
    let mut shared_broker_signer = None;
    let mut shared_reader_service_image = None;
    let mut shared_reader_pins = Vec::new();
    let mut shared_mount_pins = Vec::new();
    let mut setup_resources = BTreeSet::new();
    let mut profile_revisions = BTreeMap::<ProfileId, Sha256>::new();
    for line in lines {
        let fields: Vec<_> = line.split('\t').take(12).collect();
        if let [kind, profile, ..] = fields.as_slice()
            && (*kind == "document-profile" || kind.starts_with("document-profile-"))
        {
            let revision = profile_revisions
                .entry(ProfileId(id(profile)?))
                .or_default();
            revision.update(line.as_bytes());
            revision.update(b"\n");
        }
        match fields.as_slice() {
            ["editor", profile, label, path] if editor.is_none() => {
                editor = Some((image(profile, path)?, display_label(label)?));
            }
            ["prompt", profile, path] if prompt.is_none() => {
                prompt = Some(image(profile, path)?);
            }
            ["application-digests", editor, prompt] if application_digests.is_none() => {
                let editor = hex_bytes(editor)?;
                let prompt = hex_bytes(prompt)?;
                if editor == [0; 32] || prompt == [0; 32] {
                    return None;
                }
                application_digests = Some(ApplicationDigests {
                    editor: Some(editor),
                    prompt,
                });
            }
            ["application-publishers", editor, prompt] if application_publishers.is_none() => {
                let editor = hex_bytes(editor)?;
                let prompt = hex_bytes(prompt)?;
                if editor == [0; 32] || prompt == [0; 32] {
                    return None;
                }
                application_publishers = Some(ApplicationPublishers {
                    editor: Some(editor),
                    prompt,
                });
            }
            ["approval-digest", prompt] if application_digests.is_none() => {
                let prompt = hex_bytes(prompt)?;
                if prompt == [0; 32] {
                    return None;
                }
                application_digests = Some(ApplicationDigests {
                    editor: None,
                    prompt,
                });
            }
            ["approval-publisher", prompt] if application_publishers.is_none() => {
                let prompt = hex_bytes(prompt)?;
                if prompt == [0; 32] {
                    return None;
                }
                application_publishers = Some(ApplicationPublishers {
                    editor: None,
                    prompt,
                });
            }
            ["protected-folder-program", path, signer] => {
                let program = ProtectedFolderProgram {
                    path: executable_path(path)?,
                    signer_sha256: hex_bytes(signer)?,
                };
                if program.signer_sha256 == [0; 32]
                    || protected_folder_programs
                        .insert(path.to_ascii_lowercase(), program)
                        .is_some()
                {
                    return None;
                }
            }
            ["protected-folder-mount", vault, collection, path] => {
                let scope = (VaultId(id(vault)?), id(collection)?);
                let parsed = local_path(path)?;
                if !protected_mount_paths.insert(path.to_ascii_lowercase())
                    || protected_folder_mounts.insert(scope, parsed).is_some()
                {
                    return None;
                }
            }
            [
                "document-profile",
                profile,
                label,
                path,
                digest,
                publisher,
                mode,
                endpoint @ ..,
            ] => {
                let image = image(profile, path)?;
                let hash_only = *publisher == "hash-only";
                let (sha256, publisher) =
                    if (*digest, *publisher, *mode) == ("release", "release", "metadata") {
                        ([0; 32], [0; 32])
                    } else {
                        let sha256 = hex_bytes(digest)?;
                        let publisher = if hash_only {
                            [0; 32]
                        } else {
                            hex_bytes(publisher)?
                        };
                        if sha256 == [0; 32] || (!hash_only && publisher == [0; 32]) {
                            return None;
                        }
                        (sha256, publisher)
                    };
                let (allow_view, allow_edit) = match *mode {
                    "metadata" => (false, false),
                    "view" => (true, false),
                    "view-edit" => (true, true),
                    _ => return None,
                };
                let endpoint = match endpoint {
                    [] => None,
                    ["broker-ipc-v1"] => Some(DocumentEndpoint::BrokerIpcV1),
                    ["broker-named-workspace-v1"] if allow_view && sha256 != [0; 32] => {
                        Some(DocumentEndpoint::NamedWorkspaceV1)
                    }
                    ["broker-read-handle-v1"] if allow_view && !allow_edit && sha256 != [0; 32] => {
                        Some(DocumentEndpoint::ReadHandleV1)
                    }
                    ["broker-read-handle-write-back-v1"]
                        if allow_view && allow_edit && sha256 != [0; 32] =>
                    {
                        Some(DocumentEndpoint::ReadHandleWriteBackV1)
                    }
                    _ => return None,
                };
                if hash_only && matches!(endpoint, None | Some(DocumentEndpoint::NamedWorkspaceV1))
                {
                    return None;
                }
                if document_profiles
                    .insert(
                        image.profile,
                        DocumentProfile {
                            review_revision: [0; 32],
                            path: image.path,
                            label: display_label(label)?,
                            sha256,
                            publisher,
                            signed_update: None,
                            allow_view,
                            allow_edit,
                            handoff_helper: false,
                            workspace_name: None,
                            workspace_provider: None,
                            workspace_working_directory: false,
                            workspace_desktop_hooks: false,
                            workspace_app_helpers: BTreeMap::new(),
                            resources: BTreeSet::new(),
                            collections: Vec::new(),
                            required_settings: Vec::new(),
                            folder_wide_edit: false,
                            file_types: BTreeSet::new(),
                            network: None,
                            endpoint,
                            transfer_limit: None,
                            code_policy: None,
                            less_privileged_container: false,
                            isolation: None,
                            windows_system_environment: false,
                            workspace_temp: false,
                            companion_workspace: false,
                            launch_arguments: Vec::new(),
                            file_argument: WorkspaceFileArgument::Append,
                            dependencies: BTreeMap::new(),
                        },
                    )
                    .is_some()
                {
                    return None;
                }
            }
            ["document-profile-role", profile, "handoff-helper"] => {
                let profile = document_profiles.get_mut(&ProfileId(id(profile)?))?;
                if !profile.uses_named_workspace() || profile.handoff_helper {
                    return None;
                }
                profile.handoff_helper = true;
            }
            ["document-profile-workspace-name", profile, name] => {
                let profile = document_profiles.get_mut(&ProfileId(id(profile)?))?;
                if !profile.uses_named_workspace()
                    || profile.workspace_name.is_some()
                    || !vault_protocol::broker::export::valid_windows_file_name(name)
                {
                    return None;
                }
                profile.workspace_name = Some((*name).to_owned());
            }
            ["document-profile-workspace-provider", profile, provider] => {
                let profile = document_profiles.get_mut(&ProfileId(id(profile)?))?;
                let provider = WorkspaceBackend::named_provider(provider)?;
                if !profile.uses_named_workspace()
                    || profile.workspace_provider.replace(provider).is_some()
                {
                    return None;
                }
            }
            ["document-profile-working-directory", profile, "workspace"] => {
                let profile = document_profiles.get_mut(&ProfileId(id(profile)?))?;
                if !profile.uses_named_workspace() || profile.workspace_working_directory {
                    return None;
                }
                profile.workspace_working_directory = true;
            }
            ["document-profile-workspace-desktop-hooks", profile, "allow"] => {
                let profile = document_profiles.get_mut(&ProfileId(id(profile)?))?;
                if !profile.uses_named_workspace() || profile.workspace_desktop_hooks {
                    return None;
                }
                profile.workspace_desktop_hooks = true;
            }
            ["document-profile-workspace-app-helper", profile, helper]
            | [
                "document-profile-workspace-app-helper",
                profile,
                helper,
                "launcher-successor",
            ]
            | [
                "document-profile-workspace-app-helper",
                profile,
                helper,
                "local-com-server",
                _,
            ] => {
                let parent = ProfileId(id(profile)?);
                let helper = ProfileId(id(helper)?);
                let profile = document_profiles.get_mut(&parent)?;
                let start = match fields.as_slice() {
                    [_, _, _, "local-com-server", registration]
                        if valid_com_prog_id(registration) || valid_com_class_id(registration) =>
                    {
                        WorkspaceHelperStart::LocalComServer((*registration).to_owned())
                    }
                    [_, _, _, "launcher-successor"] => WorkspaceHelperStart::LauncherSuccessor,
                    [_, _, _] => WorkspaceHelperStart::OnDemand,
                    _ => return None,
                };
                if parent == helper
                    || !profile.uses_named_workspace()
                    || profile.workspace_app_helpers.len() >= 16
                    || (start == WorkspaceHelperStart::LauncherSuccessor
                        && profile
                            .workspace_app_helpers
                            .values()
                            .any(|existing| *existing == WorkspaceHelperStart::LauncherSuccessor))
                    || profile
                        .workspace_app_helpers
                        .insert(helper, start)
                        .is_some()
                {
                    return None;
                }
            }
            ["document-profile-code-policy", profile, rule] => {
                let profile = document_profiles.get_mut(&ProfileId(id(profile)?))?;
                let code = match *rule {
                    "no-dynamic-code" => CodePolicy::NoDynamicCode,
                    "microsoft-signed-modules" => CodePolicy::MicrosoftSignedModules,
                    "no-dynamic-code+microsoft-signed-modules" => {
                        CodePolicy::NoDynamicCodeAndMicrosoftSignedModules
                    }
                    _ => return None,
                };
                if profile.endpoint.is_none() || profile.code_policy.replace(code).is_some() {
                    return None;
                }
            }
            ["document-profile-isolation", profile, level] => {
                // ADR 0776: Contained admits protected files only through a named workspace.
                let profile = document_profiles.get_mut(&ProfileId(id(profile)?))?;
                let isolation = match *level {
                    "strict" => AppIsolation::Strict,
                    "contained" if profile.uses_named_workspace() => AppIsolation::Contained,
                    _ => return None,
                };
                if profile.isolation.replace(isolation).is_some() {
                    return None;
                }
            }
            ["document-profile-identity", profile, "companion"] => {
                let profile = document_profiles.get_mut(&ProfileId(id(profile)?))?;
                if !profile.uses_named_workspace() || profile.companion_workspace {
                    return None;
                }
                profile.companion_workspace = true;
            }
            [
                "document-profile-signed-update",
                id_text,
                product,
                version,
                installation,
            ] => {
                let profile = document_profiles.get_mut(&ProfileId(id(id_text)?))?;
                let installation = local_path(installation)?;
                let directory = installation.to_str()?.to_ascii_lowercase();
                let executable = profile.path.to_str()?.to_ascii_lowercase();
                if !profile.allow_view
                    || !profile.has_explicit_endpoint()
                    || profile.publisher == [0; 32]
                    || profile.signed_update.is_some()
                    || !executable
                        .strip_prefix(&directory)
                        .is_some_and(|relative| relative.starts_with('\\'))
                {
                    return None;
                }
                let (mut words, mut parsed) = (version.split('.'), [0; 4]);
                for word in &mut parsed {
                    let value = words.next()?;
                    if !value.bytes().all(|digit| digit.is_ascii_digit()) {
                        return None;
                    }
                    *word = value.parse().ok()?;
                }
                if words.next().is_some() || parsed == [0; 4] {
                    return None;
                }
                profile.signed_update = Some(SignedAppUpdate {
                    product: display_label(product)?,
                    minimum_version: parsed,
                    installation,
                });
            }
            ["document-profile-container", profile, "less-privileged"] => {
                let profile = document_profiles.get_mut(&ProfileId(id(profile)?))?;
                if !profile.allow_view
                    || profile.endpoint.is_none()
                    || profile.less_privileged_container
                {
                    return None;
                }
                profile.less_privileged_container = true;
            }
            ["document-profile-environment", profile, "windows-system"] => {
                let profile = document_profiles.get_mut(&ProfileId(id(profile)?))?;
                if !profile.allow_view
                    || profile.endpoint.is_none()
                    || profile.windows_system_environment
                {
                    return None;
                }
                profile.windows_system_environment = true;
            }
            ["document-profile-environment", profile, "workspace-temp"] => {
                let profile = document_profiles.get_mut(&ProfileId(id(profile)?))?;
                if !profile.uses_named_workspace() || !profile.allow_edit || profile.workspace_temp
                {
                    return None;
                }
                profile.workspace_temp = true;
            }
            ["document-profile-write-scope", profile, "folder"] => {
                let profile = document_profiles.get_mut(&ProfileId(id(profile)?))?;
                if !profile.uses_named_workspace()
                    || !profile.allow_edit
                    || profile.folder_wide_edit
                {
                    return None;
                }
                profile.folder_wide_edit = true;
            }
            ["document-profile-network", profile, network] => {
                let profile = document_profiles.get_mut(&ProfileId(id(profile)?))?;
                if !profile.uses_named_workspace() || profile.network.is_some() {
                    return None;
                }
                profile.network = Some(match *network {
                    "no-capabilities" => AppNetwork::NoCapabilities,
                    "signed-in-access" => AppNetwork::SignedInAccess,
                    _ => return None,
                });
            }
            [
                "document-profile-setting",
                profile,
                key,
                value,
                kind,
                expected,
            ] => {
                let profile = document_profiles.get_mut(&ProfileId(id(profile)?))?;
                let key = key.to_lowercase();
                let value = value.to_lowercase();
                if !profile.uses_named_workspace()
                    || profile.required_settings.len() >= 32
                    || key.encode_utf16().count() > 512
                    || !key.starts_with("software\\policies\\")
                    || key
                        .split('\\')
                        .any(|part| part.is_empty() || matches!(part, "." | ".."))
                    || key.chars().any(|c| c.is_control() || c == '/')
                    || value.is_empty()
                    || value.encode_utf16().count() > 128
                    || value.chars().any(char::is_control)
                    || profile.required_settings.iter().any(|existing| {
                        (existing.key.as_str(), existing.value.as_str()) == (&key, &value)
                    })
                {
                    return None;
                }
                let expected = match *kind {
                    "dword"
                        if !expected.is_empty() && expected.bytes().all(|b| b.is_ascii_digit()) =>
                    {
                        AppSettingValue::Dword(expected.parse().ok()?)
                    }
                    "expandable-string"
                        if !expected.is_empty()
                            && expected.encode_utf16().count() <= 256
                            && !expected.chars().any(char::is_control) =>
                    {
                        AppSettingValue::ExpandableString((*expected).to_owned())
                    }
                    _ => return None,
                };
                profile.required_settings.push(RequiredAppSetting {
                    key,
                    value,
                    expected,
                });
            }
            ["document-profile-arg", profile, argument] => {
                let profile = document_profiles.get_mut(&ProfileId(id(profile)?))?;
                if !profile.allow_view
                    || profile.endpoint.is_none()
                    || profile.launch_arguments.len() == 16
                    || argument.is_empty()
                    || argument.encode_utf16().count() > 256
                    || argument.chars().any(char::is_control)
                {
                    return None;
                }
                profile.launch_arguments.push((*argument).to_owned());
            }
            ["document-profile-file-type", profile, extension] => {
                let profile = document_profiles.get_mut(&ProfileId(id(profile)?))?;
                let suffix = extension.strip_prefix('.')?;
                if !(1..=15).contains(&suffix.len())
                    || !suffix.bytes().all(|byte| byte.is_ascii_alphanumeric())
                    || !profile.file_types.insert(extension.to_ascii_lowercase())
                {
                    return None;
                }
            }
            ["document-profile-file-argument", profile, placement] => {
                let profile = document_profiles.get_mut(&ProfileId(id(profile)?))?;
                if !profile.uses_named_workspace()
                    || profile.file_argument != WorkspaceFileArgument::Append
                {
                    return None;
                }
                profile.file_argument = match *placement {
                    "omit" => WorkspaceFileArgument::Omit,
                    index if index.bytes().all(|digit| digit.is_ascii_digit()) => {
                        WorkspaceFileArgument::Index(index.parse().ok()?)
                    }
                    _ => return None,
                };
            }
            ["document-profile-transfer-limit", id_text, bytes] => {
                use vault_protocol::document::{
                    MAX_SNAPSHOT_BYTES, reader::MAX_LOCAL_HANDLE_BYTES,
                };

                let profile = document_profiles.get_mut(&ProfileId(id(id_text)?))?;
                let limit: u32 = bytes.parse().ok()?;
                let maximum = if profile.uses_named_workspace() {
                    // Page-aligned 32-bit row; generic staging sizes larger streams.
                    u64::from(u32::MAX & !65535)
                } else if profile.uses_shared_read_handle() {
                    u64::from(MAX_LOCAL_HANDLE_BYTES)
                } else {
                    u64::from(MAX_SNAPSHOT_BYTES)
                };
                if !profile.allow_view
                    || profile.endpoint.is_none()
                    || !(1..=maximum).contains(&u64::from(limit))
                    || profile.transfer_limit.replace(limit).is_some()
                {
                    return None;
                }
            }
            [
                "document-profile-dependency",
                profile,
                path,
                digest,
                publisher,
            ]
            | [
                "document-profile-dependency",
                profile,
                path,
                digest,
                publisher,
                "required-at-open" | "required-through-session" | "workspace-helper",
            ] => {
                let profile = document_profiles.get_mut(&ProfileId(id(profile)?))?;
                let readiness = match fields.get(5) {
                    Some(&"required-at-open") => ModuleReadiness::AtOpen,
                    Some(&"required-through-session") => ModuleReadiness::ThroughSession,
                    Some(&"workspace-helper") => ModuleReadiness::WorkspaceHelper,
                    _ => ModuleReadiness::Pinned,
                };
                if readiness != ModuleReadiness::Pinned
                    && (!profile.allow_view
                        || profile.endpoint.is_none()
                        || profile
                            .dependencies
                            .values()
                            .filter(|dep| dep.readiness != ModuleReadiness::Pinned)
                            .count()
                            >= 16)
                {
                    return None;
                }
                let path = local_path(path)?;
                let path_text = path.to_str()?;
                let sha256 = hex_bytes(digest)?;
                let publisher = if *publisher == "hash-only" {
                    let (directory, _) = profile.path.to_str()?.rsplit_once('\\')?;
                    if readiness != ModuleReadiness::Pinned
                        || profile.publisher == [0; 32]
                        || directory.len() == 2
                        || !path_text.get(..directory.len()).is_some_and(|prefix| {
                            prefix.eq_ignore_ascii_case(directory)
                                && path_text.as_bytes().get(directory.len()) == Some(&b'\\')
                        })
                    {
                        return None;
                    }
                    None
                } else {
                    let publisher = hex_bytes(publisher)?;
                    if publisher == [0; 32] {
                        return None;
                    }
                    Some(publisher)
                };
                if sha256 == [0; 32]
                    || (readiness == ModuleReadiness::WorkspaceHelper
                        && !path
                            .extension()
                            .and_then(|extension| extension.to_str())
                            .is_some_and(|extension| extension.eq_ignore_ascii_case("exe")))
                    || path_text.eq_ignore_ascii_case(profile.path.to_str()?)
                    || profile
                        .dependencies
                        .insert(
                            path_text.to_ascii_lowercase(),
                            DocumentDependency {
                                path,
                                sha256,
                                publisher,
                                readiness,
                            },
                        )
                        .is_some()
                {
                    return None;
                }
            }
            ["document-profile-resource", profile, vault, resource] => {
                let profile = document_profiles.get_mut(&ProfileId(id(profile)?))?;
                if !profile
                    .resources
                    .insert((VaultId(id(vault)?), ResourceId(id(resource)?)))
                {
                    return None;
                }
            }
            [
                "document-profile-collection",
                profile,
                vault,
                collection,
                generation,
            ] => {
                let profile = document_profiles.get_mut(&ProfileId(id(profile)?))?;
                let scope = CollectionIdentity {
                    vault: VaultId(id(vault)?),
                    collection: id(collection)?,
                    key_id: id(generation)?,
                };
                let verified_content = profile.allow_view
                    && profile.has_explicit_endpoint()
                    && profile.sha256 != [0; 32]
                    && profile.publisher != [0; 32];
                let release_metadata = !profile.allow_view
                    && matches!(profile.endpoint, Some(DocumentEndpoint::BrokerIpcV1))
                    && profile.sha256 == [0; 32]
                    && profile.publisher == [0; 32];
                if !(verified_content || release_metadata) || profile.collections.contains(&scope) {
                    return None;
                }
                profile.collections.push(scope);
            }
            ["document-handoff", source, recipient, vault, resource, mode] => {
                let route = HandoffRoute {
                    vault: VaultId(id(vault)?),
                    resource: ResourceId(id(resource)?),
                    source_profile: ProfileId(id(source)?),
                    recipient_profile: ProfileId(id(recipient)?),
                };
                let mode = match *mode {
                    "view" => Mode::View,
                    "edit" => Mode::Edit,
                    _ => return None,
                };
                if route.source_profile == route.recipient_profile
                    || handoff_routes.insert(route, mode).is_some()
                {
                    return None;
                }
            }
            ["database-connector", profile, label, path, digest] => {
                let image = image(profile, path)?;
                let sha256 = if *digest == "release" {
                    [0; 32]
                } else {
                    let digest = hex_bytes(digest)?;
                    if digest == [0; 32] {
                        return None;
                    }
                    digest
                };
                if database_connectors
                    .insert(
                        image.profile,
                        ConnectorProfile {
                            profile: image.profile,
                            executable: image.path,
                            label: display_label(label)?,
                            sha256,
                        },
                    )
                    .is_some()
                {
                    return None;
                }
            }
            ["workspace", path] if workspace.is_none() => workspace = Some(local_path(path)?),
            ["export-stage", path] => {
                if export_stage_directories.len() >= MAX_EXPORT_STAGE_DIRECTORIES
                    || !export_stage_directories.insert(local_path(path)?)
                {
                    return None;
                }
            }
            ["workspace-volume", root] => {
                if workspace_volumes.len() >= MAX_WORKSPACE_VOLUMES
                    || workspace_volumes
                        .insert(workspace_volume_root(root)?, WorkspaceBackend::Minifilter)
                        .is_some()
                {
                    return None;
                }
            }
            #[cfg(all(
                feature = "winfsp-pilot",
                target_os = "windows",
                mexasafe_native_workspace
            ))]
            ["winfsp-workspace-volume", root] => {
                if workspace_volumes.len() >= MAX_WORKSPACE_VOLUMES
                    || workspace_volumes
                        .insert(winfsp_workspace_root(root)?, WorkspaceBackend::WinFsp)
                        .is_some()
                {
                    return None;
                }
            }
            #[cfg(all(
                feature = "winfsp-pilot",
                target_os = "windows",
                mexasafe_native_workspace
            ))]
            ["winfsp-local-workspace-volume", root] => {
                // ADR 0776: the local WinFsp directory is an explicit broker option.
                if workspace_volumes.len() >= MAX_WORKSPACE_VOLUMES
                    || workspace_volumes
                        .insert(winfsp_workspace_root(root)?, WorkspaceBackend::WinFspLocal)
                        .is_some()
                {
                    return None;
                }
            }
            #[cfg(all(
                feature = "dokany-pilot",
                target_os = "windows",
                mexasafe_native_workspace
            ))]
            ["dokany-workspace-volume", root] => {
                // Dokany 2.3.1 stores a mount point in a MAX_PATH buffer.
                if root.encode_utf16().count() >= 260
                    || workspace_volumes.len() >= MAX_WORKSPACE_VOLUMES
                    || workspace_volumes
                        .insert(winfsp_workspace_root(root)?, WorkspaceBackend::Dokany)
                        .is_some()
                {
                    return None;
                }
            }
            ["monitor", capacity, lease, interval] if monitor.is_none() => {
                let capacity: usize = capacity.parse().ok()?;
                let lease_ms: u64 = lease.parse::<u32>().ok()?.into();
                let interval_ms: u64 = interval.parse::<u32>().ok()?.into();
                if capacity == 0
                    || capacity > watch_limit
                    || interval_ms == 0
                    || interval_ms >= lease_ms
                {
                    return None;
                }
                monitor = Some(Monitor {
                    capacity,
                    lease_ms,
                    interval: Duration::from_millis(interval_ms),
                });
            }
            ["user", sid, principal, label] => {
                let principal = PrincipalId(id(principal)?);
                if accounts.insert(account_sid(sid)?, principal).is_some()
                    || users.insert(principal, display_label(label)?).is_some()
                {
                    return None;
                }
            }
            ["vault", vault, ledger] => {
                let paths = Vault {
                    ledger: local_path(ledger)?,
                    collections: BTreeMap::new(),
                    collection_quotas: BTreeMap::new(),
                    history_grants: BTreeMap::new(),
                    databases: BTreeMap::new(),
                    postgres: BTreeMap::new(),
                    sql_server: BTreeMap::new(),
                    database_setups: BTreeMap::new(),
                    postgres_setups: BTreeMap::new(),
                    sql_server_setups: BTreeMap::new(),
                    registration: None,
                    device_association: None,
                    recovery_recipients: BTreeMap::new(),
                    first_imports: BTreeMap::new(),
                    folder_migrations: BTreeMap::new(),
                    audit_export: None,
                    audit_acknowledgment: None,
                    audit_receiver: None,
                    audit_tls_receiver: None,
                    audit_scheduled: false,
                    backup: None,
                    restore: None,
                    restored: None,
                    restore_review: None,
                    local_shares: BTreeMap::new(),
                };
                if vaults.insert(VaultId(id(vault)?), paths).is_some() {
                    return None;
                }
            }
            ["collection", vault, collection, path] => {
                let vault = vaults.get_mut(&VaultId(id(vault)?))?;
                if vault
                    .collections
                    .insert(id(collection)?, local_path(path)?)
                    .is_some()
                {
                    return None;
                }
            }
            [
                "normal-desktop-folder",
                vault,
                collection,
                generation,
                directory,
            ] => {
                let vault = VaultId(id(vault)?);
                let collection = id(collection)?;
                vaults.get(&vault)?.collections.get(&collection)?;
                if !normal_desktop_folders.insert((
                    vault,
                    collection,
                    id(generation)?,
                    id(directory)?,
                )) {
                    return None;
                }
            }
            [
                "collection-quota",
                vault,
                collection,
                objects,
                manifests,
                commits,
            ] => {
                let vault = vaults.get_mut(&VaultId(id(vault)?))?;
                let collection = id(collection)?;
                let bytes = |text: &str| {
                    if !text.bytes().all(|byte| byte.is_ascii_digit()) {
                        return None;
                    }
                    text.parse::<i64>().ok().map(|value| value as u64)
                };
                let limits = QuotaLimits {
                    object_bytes: bytes(objects)?,
                    manifest_bytes: bytes(manifests)?,
                    commit_bytes: bytes(commits)?,
                };
                if !vault.collections.contains_key(&collection)
                    || vault.collection_quotas.insert(collection, limits).is_some()
                {
                    return None;
                }
            }
            [
                "sqlite-database",
                vault,
                resource,
                collection,
                generation,
                connector,
                label,
            ] => {
                let vault = VaultId(id(vault)?);
                let resource = ResourceId(id(resource)?);
                let collection = id(collection)?;
                let connector = ProfileId(id(connector)?);
                let paths = vaults.get_mut(&vault)?;
                paths.collections.get(&collection)?;
                database_connectors.get(&connector)?;
                let database = ConfiguredDatabase {
                    collection: CollectionIdentity {
                        vault,
                        collection,
                        key_id: id(generation)?,
                    },
                    connector,
                    label: display_label(label)?,
                };
                if !database_collections.insert((vault, collection))
                    || !setup_resources.insert((vault, resource))
                    || paths.databases.insert(resource, database).is_some()
                {
                    return None;
                }
            }
            [
                "sqlserver-database",
                vault,
                resource,
                collection,
                generation,
                connector,
                label,
                host,
                port,
                name,
            ] => {
                let vault = VaultId(id(vault)?);
                let resource = ResourceId(id(resource)?);
                let collection = id(collection)?;
                let connector = ProfileId(id(connector)?);
                let paths = vaults.get_mut(&vault)?;
                database_connectors.get(&connector)?;
                let port = port.parse::<u16>().ok().filter(|&port| port != 0)?;
                if !sql_server::valid_host(host) || !sql_server::valid_identifier(name) {
                    return None;
                }
                let server = sql_server::ConfiguredServer {
                    database: ConfiguredDatabase {
                        collection: CollectionIdentity {
                            vault,
                            collection,
                            key_id: id(generation)?,
                        },
                        connector,
                        label: display_label(label)?,
                    },
                    resource,
                    host: host.to_ascii_lowercase(),
                    port,
                    name: (*name).to_owned(),
                    control_database: None,
                    logins: BTreeMap::new(),
                };
                if !database_collections.insert((vault, collection))
                    || !setup_resources.insert((vault, resource))
                    || paths.sql_server.insert(resource, server).is_some()
                {
                    return None;
                }
            }
            ["sqlserver-recovery-control", vault, resource, database] => {
                let server = vaults
                    .get_mut(&VaultId(id(vault)?))?
                    .sql_server
                    .get_mut(&ResourceId(id(resource)?))?;
                if !sql_server::valid_identifier(database)
                    || server.name.eq_ignore_ascii_case(database)
                    || ["master", "msdb", "tempdb", "model"]
                        .iter()
                        .any(|name| name.eq_ignore_ascii_case(database))
                    || server
                        .control_database
                        .replace((*database).to_owned())
                        .is_some()
                {
                    return None;
                }
            }
            ["sqlserver-login", vault, resource, scope, user, directory] => {
                let server = vaults
                    .get_mut(&VaultId(id(vault)?))?
                    .sql_server
                    .get_mut(&ResourceId(id(resource)?))?;
                let scope = sql_server::LoginScope::parse(scope)?;
                if !sql_server::valid_identifier(user)
                    || server
                        .logins
                        .insert(
                            scope,
                            sql_server::ConfiguredLogin {
                                user: (*user).to_owned(),
                                directory: local_path(directory)?,
                                import_source: None,
                            },
                        )
                        .is_some()
                {
                    return None;
                }
            }
            ["sqlserver-secret-import", vault, resource, scope, source] => {
                let login = vaults
                    .get_mut(&VaultId(id(vault)?))?
                    .sql_server
                    .get_mut(&ResourceId(id(resource)?))?
                    .logins
                    .get_mut(&sql_server::LoginScope::parse(scope)?)?;
                if login.import_source.replace(local_path(source)?).is_some() {
                    return None;
                }
            }
            [
                "postgres-database",
                vault,
                resource,
                collection,
                generation,
                connector,
                label,
                host,
                port,
                name,
                ca,
            ] => {
                let vault = VaultId(id(vault)?);
                let resource = ResourceId(id(resource)?);
                let collection = id(collection)?;
                let connector = ProfileId(id(connector)?);
                let paths = vaults.get_mut(&vault)?;
                database_connectors.get(&connector)?;
                let port = port.parse::<u16>().ok().filter(|port| *port != 0)?;
                if !postgres::valid_host(host) || !valid_identifier(name) {
                    return None;
                }
                let server = ConfiguredServer {
                    database: ConfiguredDatabase {
                        collection: CollectionIdentity {
                            vault,
                            collection,
                            key_id: id(generation)?,
                        },
                        connector,
                        label: display_label(label)?,
                    },
                    resource,
                    host: host.to_ascii_lowercase(),
                    port,
                    name: (*name).into(),
                    trusted_ca_der: policy_trust_anchor(ca)?,
                    logins: Default::default(),
                };
                if !database_collections.insert((vault, collection))
                    || !setup_resources.insert((vault, resource))
                    || paths.postgres.insert(resource, server).is_some()
                {
                    return None;
                }
            }
            ["postgres-login", vault, resource, access, user, directory] => {
                let server = vaults
                    .get_mut(&VaultId(id(vault)?))?
                    .postgres
                    .get_mut(&ResourceId(id(resource)?))?;
                let login = &mut server.logins[LoginScope::parse(access)?.index()];
                if !valid_identifier(user) || login.is_some() {
                    return None;
                }
                *login = Some(ConfiguredLogin {
                    user: (*user).into(),
                    credential_directory: local_path(directory)?,
                    import_source: None,
                });
            }
            ["postgres-secret-import", vault, resource, access, source] => {
                let server = vaults
                    .get_mut(&VaultId(id(vault)?))?
                    .postgres
                    .get_mut(&ResourceId(id(resource)?))?;
                let login = server.logins[LoginScope::parse(access)?.index()].as_mut()?;
                if login.import_source.is_some() {
                    return None;
                }
                login.import_source = Some(local_path(source)?);
            }
            ["registration", vault, label, rp_id, aaguid, root] => {
                let vault = vaults.get_mut(&VaultId(id(vault)?))?;
                if vault.registration.is_some() {
                    return None;
                }
                vault.registration = Some(VaultRegistration::new(
                    label,
                    rp_id,
                    id(aaguid)?,
                    registration_der(root)?,
                )?);
            }
            ["registration-intermediate", vault, certificate] => {
                vaults
                    .get_mut(&VaultId(id(vault)?))?
                    .registration
                    .as_mut()?
                    .add_intermediate(registration_der(certificate)?)?;
            }
            ["enrollment", principal, vault, credential] => {
                let binding = (PrincipalId(id(principal)?), VaultId(id(vault)?));
                if !users.contains_key(&binding.0)
                    || !vaults.contains_key(&binding.1)
                    || enrollments.insert(binding, id(credential)?).is_some()
                {
                    return None;
                }
            }
            [
                "collection-history-grant",
                principal,
                vault,
                collection,
                key,
                operation,
            ] => {
                let principal = PrincipalId(id(principal)?);
                let vault = VaultId(id(vault)?);
                let collection = id(collection)?;
                let key = id(key)?;
                let paths = vaults.get_mut(&vault)?;
                if !enrollments.contains_key(&(principal, vault))
                    || !paths.collections.contains_key(&collection)
                {
                    return None;
                }
                let grant = paths
                    .history_grants
                    .entry((principal, collection, key))
                    .or_default();
                let permitted = match *operation {
                    "change-retention" => &mut grant.change_retention,
                    "purge-history" => &mut grant.purge_history,
                    "restore-collection" => &mut grant.restore_collection,
                    _ => return None,
                };
                if std::mem::replace(permitted, true) {
                    return None;
                }
            }
            ["shared-recipient", sid, vault] => {
                shared_recipients.push((account_sid(sid)?, VaultId(id(vault)?)));
            }
            ["shared-initial-enrollment", sid, vault, generation] => {
                shared_initial_enrollments.push((
                    account_sid(sid)?,
                    VaultId(id(vault)?),
                    id(generation)?,
                ));
            }
            ["shared-listen", address] if shared_listener.is_none() => {
                let address: SocketAddr = address.parse().ok()?;
                let ip = address.ip().to_canonical();
                if address.port() == 0
                    || ip.is_unspecified()
                    || ip.is_multicast()
                    || ip == Ipv4Addr::BROADCAST
                {
                    return None;
                }
                shared_listener = Some(address);
            }
            ["shared-snapshot-source", vault, resource, principal]
            | [
                "shared-snapshot-source",
                vault,
                resource,
                principal,
                "view-edit",
            ] => {
                let target = (VaultId(id(vault)?), ResourceId(id(resource)?));
                let principal = PrincipalId(id(principal)?);
                if shared_snapshot_sources
                    .insert(target, (principal, fields.len() == 5))
                    .is_some()
                {
                    return None;
                }
            }
            [
                "shared-protected-source",
                vault,
                resource,
                owner,
                collection,
                path,
                mode,
            ] => {
                if !valid_shared_relative_path(path) {
                    return None;
                }
                let rule = ProtectedSnapshotRule {
                    owner: PrincipalId(id(owner)?),
                    collection: id(collection)?,
                    relative_path: (*path).to_owned(),
                    edit: match *mode {
                        "view" => false,
                        "view-edit" => true,
                        _ => return None,
                    },
                };
                if shared_protected_sources
                    .insert((VaultId(id(vault)?), ResourceId(id(resource)?)), rule)
                    .is_some()
                {
                    return None;
                }
            }
            ["shared-host-certificate", sid, leaf] if shared_host_certificate.is_none() => {
                let owner = account_sid(sid)?;
                let leaf_sha256 = hex_bytes(leaf)?;
                if leaf_sha256 == [0; 32]
                    || matches!(
                        owner.as_str(),
                        "S-1-5-18" | "S-1-5-19" | "S-1-5-20" | "S-1-5-32-544"
                    )
                {
                    return None;
                }
                shared_host_certificate = Some(SharedHostCertificate { owner, leaf_sha256 });
            }
            ["shared-host", vault, address, dns, spn, leaf, ca] => {
                let vault = VaultId(id(vault)?);
                let route = SharedHostRoute::new(
                    vault,
                    address.parse().ok()?,
                    (*dns).to_owned(),
                    (*spn).to_owned(),
                    hex_bytes(leaf)?,
                    &policy_trust_anchor(ca)?,
                )
                .ok()?;
                if shared_hosts.insert(vault, route).is_some() {
                    return None;
                }
            }
            ["shared-enrollment-client", principal, vault, generation] => {
                let scope = (PrincipalId(id(principal)?), VaultId(id(vault)?));
                if shared_client_generations
                    .insert(scope, id(generation)?)
                    .is_some()
                {
                    return None;
                }
            }
            ["shared-protected-mount", vault, resource, path] => {
                vault_protocol::prompt::validate_label(path).ok()?;
                let scope = (VaultId(id(vault)?), ResourceId(id(resource)?));
                let parsed = local_path(path)?;
                if !protected_mount_paths.insert(path.to_ascii_lowercase())
                    || shared_protected_mounts.insert(scope, parsed).is_some()
                {
                    return None;
                }
            }
            ["shared-document", vault, resource, name] => {
                let scope = (VaultId(id(vault)?), ResourceId(id(resource)?));
                if shared_documents
                    .insert(scope, Name::new(name).ok()?)
                    .is_some()
                {
                    return None;
                }
            }
            [
                "shared-broker-pin",
                sid,
                vault,
                credential,
                generation,
                profile,
                public_key,
            ] => {
                shared_broker_pins.push((
                    account_sid(sid)?,
                    VaultId(id(vault)?),
                    id(credential)?,
                    id(generation)?,
                    ProfileId(id(profile)?),
                    broker_public_key(public_key)?,
                ));
            }
            ["shared-reader-broker-image", sid, vault, profile, digest] => {
                shared_reader_pins.push((
                    account_sid(sid)?,
                    VaultId(id(vault)?),
                    ProfileId(id(profile)?),
                    hex_bytes(digest)?,
                ));
            }
            [
                "shared-protected-resource-evidence",
                sid,
                vault,
                resource,
                broker_image,
                mount_policy,
            ] => {
                shared_mount_pins.push((
                    account_sid(sid)?,
                    VaultId(id(vault)?),
                    ResourceId(id(resource)?),
                    vault_protocol::sharing::protected_folder_evidence::MountPins {
                        broker_image: hex_bytes(broker_image)?,
                        mount_policy: hex_bytes(mount_policy)?,
                    },
                ));
            }
            ["shared-reader-service-image", digest] if shared_reader_service_image.is_none() => {
                let digest = hex_bytes(digest)?;
                if digest == [0; 32] {
                    return None;
                }
                shared_reader_service_image = Some(digest);
            }
            ["shared-broker-signer", sid, slot, public_key] if shared_broker_signer.is_none() => {
                let owner = account_sid(sid)?;
                if matches!(
                    owner.as_str(),
                    "S-1-5-18" | "S-1-5-19" | "S-1-5-20" | "S-1-5-32-544"
                ) {
                    return None;
                }
                shared_broker_signer = Some(SharedBrokerSigner {
                    owner,
                    slot: id(slot)?,
                    public_key: broker_public_key(public_key)?,
                });
            }
            ["initial-enrollment", principal, vault] => {
                let binding = (PrincipalId(id(principal)?), VaultId(id(vault)?));
                if !users.contains_key(&binding.0)
                    || !vaults.contains_key(&binding.1)
                    || !enrollment_grants.insert(binding)
                {
                    return None;
                }
            }
            [
                "recovery-recipient",
                vault,
                affected,
                custodian,
                record,
                key,
            ] => {
                let vault = VaultId(id(vault)?);
                let affected = PrincipalId(id(affected)?);
                let credential = *enrollments.get(&(affected, vault))?;
                let recipient = RecipientIdentity {
                    vault,
                    kind: RecipientKind::Recovery,
                    principal: PrincipalId(id(custodian)?),
                    record_id: id(record)?,
                    key_id: id(key)?,
                };
                if vaults
                    .get_mut(&vault)?
                    .recovery_recipients
                    .insert(credential, (affected, recipient))
                    .is_some()
                {
                    return None;
                }
            }
            ["recovery-grant", operator, vault, affected] => {
                let operator = PrincipalId(id(operator)?);
                let vault = VaultId(id(vault)?);
                let affected = PrincipalId(id(affected)?);
                let credential = *enrollments.get(&(affected, vault))?;
                if !users.contains_key(&operator)
                    || vaults.get(&vault)?.recovery_recipients.get(&credential)?.0 != affected
                    || !recovery_grants.insert((operator, vault, credential))
                {
                    return None;
                }
            }
            ["sqlite-setup", operator, vault, resource] => {
                let operator = PrincipalId(id(operator)?);
                let vault = VaultId(id(vault)?);
                let resource = ResourceId(id(resource)?);
                let credential = *enrollments.get(&(operator, vault))?;
                let paths = vaults.get_mut(&vault)?;
                let collection = paths.databases.get(&resource)?.collection;
                let &(affected, recovery) = paths.recovery_recipients.get(&credential)?;
                if affected != operator
                    || paths
                        .database_setups
                        .insert(
                            collection.collection,
                            ConfiguredSetup {
                                operator,
                                credential,
                                recovery,
                                collection,
                                resource,
                            },
                        )
                        .is_some()
                {
                    return None;
                }
            }
            ["postgres-setup", operator, vault, resource] => {
                let operator = PrincipalId(id(operator)?);
                let vault = VaultId(id(vault)?);
                let resource = ResourceId(id(resource)?);
                let credential = *enrollments.get(&(operator, vault))?;
                let paths = vaults.get_mut(&vault)?;
                let server = paths.postgres.get(&resource)?;
                let collection = server.database.collection;
                let &(affected, recovery) = paths.recovery_recipients.get(&credential)?;
                if affected != operator
                    || paths
                        .postgres_setups
                        .insert(
                            collection.collection,
                            PostgresSetup {
                                engine: crate::databases::server_setup::Engine::Postgres,
                                operator,
                                credential,
                                recovery,
                                collection,
                                resource,
                                destination: server.destination_binding(),
                            },
                        )
                        .is_some()
                {
                    return None;
                }
            }
            ["sqlserver-setup", operator, vault, resource] => {
                let operator = PrincipalId(id(operator)?);
                let vault = VaultId(id(vault)?);
                let resource = ResourceId(id(resource)?);
                let credential = *enrollments.get(&(operator, vault))?;
                let paths = vaults.get_mut(&vault)?;
                let server = paths.sql_server.get(&resource)?;
                let collection = server.database.collection;
                let &(affected, recovery) = paths.recovery_recipients.get(&credential)?;
                if affected != operator
                    || paths
                        .sql_server_setups
                        .insert(
                            collection.collection,
                            crate::databases::server_setup::ConfiguredSetup {
                                engine: crate::databases::server_setup::Engine::SqlServer,
                                operator,
                                credential,
                                recovery,
                                collection,
                                resource,
                                destination: server.destination_binding(),
                            },
                        )
                        .is_some()
                {
                    return None;
                }
            }
            [
                "first-import",
                operator,
                vault,
                collection,
                generation,
                resource,
                name,
                length,
                digest,
            ] => {
                let operator = PrincipalId(id(operator)?);
                let vault = VaultId(id(vault)?);
                let collection = id(collection)?;
                let credential = *enrollments.get(&(operator, vault))?;
                let paths = vaults.get_mut(&vault)?;
                paths.collections.get(&collection)?;
                let &(affected, recovery) = paths.recovery_recipients.get(&credential)?;
                if affected != operator {
                    return None;
                }
                let length = length
                    .parse::<u64>()
                    .ok()
                    .filter(|length| *length <= MAX_OBJECT_BYTES)?;
                prompt::validate_label(name).ok()?;
                let entry = ConfiguredImport {
                    operator,
                    collection: CollectionIdentity {
                        vault,
                        collection,
                        key_id: id(generation)?,
                    },
                    credential,
                    recovery,
                    resource: ResourceId(id(resource)?),
                    name: Name::new(name).ok()?,
                    length,
                    sha256: hex_bytes(digest)?,
                };
                if paths.folder_migrations.contains_key(&collection)
                    || !setup_resources.insert((vault, entry.resource))
                    || paths.first_imports.insert(collection, entry).is_some()
                {
                    return None;
                }
            }
            [
                "folder-migration",
                operator,
                vault,
                collection,
                generation,
                label,
                fingerprint,
                reserve,
            ] => {
                let operator = PrincipalId(id(operator)?);
                let vault = VaultId(id(vault)?);
                let collection = id(collection)?;
                let credential = *enrollments.get(&(operator, vault))?;
                let paths = vaults.get_mut(&vault)?;
                paths.collections.get(&collection)?;
                let &(affected, recovery) = paths.recovery_recipients.get(&credential)?;
                if affected != operator || paths.first_imports.contains_key(&collection) {
                    return None;
                }
                let configured = ConfiguredMigration {
                    operator,
                    scope: SetupScope {
                        collection: CollectionIdentity {
                            vault,
                            collection,
                            key_id: id(generation)?,
                        },
                        credential,
                        recovery,
                        inventory: hex_bytes(fingerprint)?,
                    },
                    folder_label: display_label(label)?,
                    reserve_bytes: reserve.parse::<u64>().ok()?,
                    resources: Default::default(),
                };
                if paths
                    .folder_migrations
                    .insert(collection, configured)
                    .is_some()
                {
                    return None;
                }
            }
            ["folder-resource", vault, collection, resource, path] => {
                let vault = VaultId(id(vault)?);
                let configured = vaults
                    .get_mut(&vault)?
                    .folder_migrations
                    .get_mut(&id(collection)?)?;
                let resource = ResourceId(id(resource)?);
                if !setup_resources.insert((vault, resource)) {
                    return None;
                }
                configured.resources.insert(path, resource)?;
            }
            ["audit-export", vault, archive, receipt] => {
                let paths = vaults.get_mut(&VaultId(id(vault)?))?;
                if paths.audit_export.is_some() || archive.eq_ignore_ascii_case(receipt) {
                    return None;
                }
                paths.audit_export = Some(AuditExportPolicy {
                    archive: local_path(archive)?,
                    receipt: local_path(receipt)?,
                });
            }
            [
                "audit-receiver",
                vault,
                host,
                port,
                name,
                ca,
                user,
                directory,
            ] => {
                let paths = vaults.get_mut(&VaultId(id(vault)?))?;
                let port = port.parse::<u16>().ok().filter(|port| *port != 0)?;
                if paths.audit_receiver.is_some()
                    || paths.audit_tls_receiver.is_some()
                    || !postgres::valid_host(host)
                    || !valid_identifier(name)
                    || !valid_identifier(user)
                {
                    return None;
                }
                paths.audit_receiver = Some(ConfiguredAuditReceiver {
                    host: host.to_ascii_lowercase(),
                    port,
                    name: (*name).into(),
                    trusted_ca_der: policy_trust_anchor(ca)?,
                    login: ConfiguredLogin {
                        user: (*user).into(),
                        credential_directory: local_path(directory)?,
                        import_source: None,
                    },
                });
            }
            [
                "audit-tls-receiver",
                vault,
                address,
                dns,
                leaf,
                ca,
                directory,
            ] => {
                let paths = vaults.get_mut(&VaultId(id(vault)?))?;
                let address: SocketAddr = address.parse().ok()?;
                let leaf = hex_bytes(leaf)?;
                let ca = policy_trust_anchor(ca)?;
                let name = dns.to_ascii_lowercase();
                if paths.audit_receiver.is_some()
                    || paths.audit_tls_receiver.is_some()
                    || address.port() == 0
                    || address.ip().is_unspecified()
                    || address.ip().is_multicast()
                    || address.ip() == Ipv4Addr::BROADCAST
                    || !crate::sharing::valid_tls_name(&name)
                {
                    return None;
                }
                HostTrust::new(name.clone(), &ca, leaf).ok()?;
                paths.audit_tls_receiver = Some(AuditTlsReceiver {
                    address,
                    name,
                    leaf,
                    ca,
                    credential_directory: local_path(directory)?,
                    import_source: None,
                });
            }
            ["audit-login-import", vault, source] => {
                let paths = vaults.get_mut(&VaultId(id(vault)?))?;
                let import = match paths.audit_tls_receiver.as_mut() {
                    Some(receiver) => &mut receiver.import_source,
                    None => &mut paths.audit_receiver.as_mut()?.login.import_source,
                };
                if import.is_some() {
                    return None;
                }
                *import = Some(local_path(source)?);
            }
            ["audit-schedule", vault] => {
                let paths = vaults.get_mut(&VaultId(id(vault)?))?;
                if paths.audit_scheduled
                    || (paths.audit_receiver.is_none() && paths.audit_tls_receiver.is_none())
                {
                    return None;
                }
                paths.audit_scheduled = true;
            }
            [
                mode @ ("audit-ack" | "audit-deliver"),
                vault,
                archive,
                previous,
                previous_digest,
                through,
                through_digest,
                sha256,
            ] => {
                let paths = vaults.get_mut(&VaultId(id(vault)?))?;
                let previous = audit_checkpoint(previous, previous_digest)?;
                let through = audit_checkpoint(through, through_digest)?;
                if paths.audit_acknowledgment.is_some() || through.sequence <= previous.sequence {
                    return None;
                }
                paths.audit_acknowledgment = Some(AuditAcknowledgmentPolicy {
                    archive: local_path(archive)?,
                    managed: *mode == "audit-deliver",
                    receipt: AuditArchive {
                        previous,
                        through,
                        sha256: hex_bytes(sha256)?,
                    },
                });
            }
            [
                "vault-backup",
                vault,
                destination,
                receipt,
                principal,
                record,
                generation,
                package,
                unlock,
            ] => {
                let vault = VaultId(id(vault)?);
                let paths = vaults.get_mut(&vault)?;
                if paths.backup.is_some() || destination.eq_ignore_ascii_case(receipt) {
                    return None;
                }
                paths.backup = Some(BackupPolicy {
                    destination: local_path(destination)?,
                    rotating: false,
                    receipt: local_path(receipt)?,
                    custodian: custodian_material(
                        vault, principal, record, generation, package, unlock,
                    )?,
                    collection_keys: BTreeMap::new(),
                    pull_reader: None,
                    replicas: BTreeMap::new(),
                    seal: None,
                });
            }
            [
                "vault-backup-root",
                vault,
                root,
                principal,
                record,
                generation,
                package,
                unlock,
            ] => {
                let vault = VaultId(id(vault)?);
                let paths = vaults.get_mut(&vault)?;
                let root = local_path(root)?;
                if paths.backup.is_some() || root.parent()?.parent().is_none() {
                    return None;
                }
                paths.backup = Some(BackupPolicy {
                    receipt: root.clone(),
                    destination: root,
                    rotating: true,
                    custodian: custodian_material(
                        vault, principal, record, generation, package, unlock,
                    )?,
                    collection_keys: BTreeMap::new(),
                    pull_reader: None,
                    replicas: BTreeMap::new(),
                    seal: None,
                });
            }
            ["vault-backup-seal", vault, public, authentication] => {
                let backup = vaults.get_mut(&VaultId(id(vault)?))?.backup.as_mut()?;
                if !backup.rotating || backup.seal.is_some() {
                    return None;
                }
                backup.seal = Some(
                    BackupSealKey::from_policy(
                        backup.custodian.recipient,
                        &hex_bytes::<{ backup_seal::PUBLIC_KEY_BYTES }>(public)?,
                        Zeroizing::new(hex_bytes::<32>(authentication)?),
                    )
                    .ok()?,
                );
            }
            ["vault-backup-pull-reader", vault, sid] => {
                let backup = vaults.get_mut(&VaultId(id(vault)?))?.backup.as_mut()?;
                let reader = account_sid(sid)?;
                if backup.pull_reader.is_some()
                    || !reader.starts_with("S-1-5-21-")
                    || reader.split('-').count() != 8
                {
                    return None;
                }
                backup.pull_reader = Some(reader);
            }
            [
                "vault-replicate-collection",
                vault,
                collection,
                queue,
                signer,
                wait_ms,
            ] => {
                let vault = vaults.get_mut(&VaultId(id(vault)?))?;
                let collection = id(collection)?;
                let database = vault.collections.get(&collection)?;
                let queue = local_path(queue)?;
                let wait_ms = wait_ms.parse().ok()?;
                if !(100..=60_000).contains(&wait_ms)
                    || queue.parent()?.parent().is_none()
                    || policy_path_key(database)? == policy_path_key(&queue)?
                {
                    return None;
                }
                let backup = vault.backup.as_mut()?;
                if backup.pull_reader.is_none()
                    || backup
                        .replicas
                        .insert(
                            collection,
                            ReplicaPolicy {
                                queue,
                                signer: broker_public_key(signer)?,
                                wait: Duration::from_millis(wait_ms),
                            },
                        )
                        .is_some()
                {
                    return None;
                }
            }
            ["backup-collection-key", vault, affected, package, unlock] => {
                let vault = VaultId(id(vault)?);
                let affected = PrincipalId(id(affected)?);
                let credential = enrollments.get(&(affected, vault))?;
                let paths = vaults.get_mut(&vault)?;
                let &(_, recipient) = paths.recovery_recipients.get(credential)?;
                let backup = paths.backup.as_mut()?;
                let material = recovery_material(recipient, package, unlock)?;
                if backup
                    .collection_keys
                    .insert((recipient.record_id, recipient.key_id), material)
                    .is_some()
                {
                    return None;
                }
            }
            [
                "vault-restore",
                vault,
                source,
                staging,
                checkpoint,
                principal,
                record,
                generation,
                package,
                unlock,
            ] => {
                let vault = VaultId(id(vault)?);
                let paths = vaults.get_mut(&vault)?;
                if paths.restore.is_some() || source.eq_ignore_ascii_case(staging) {
                    return None;
                }
                paths.restore = Some(RestorePolicy {
                    source: local_path(source)?,
                    staging: local_path(staging)?,
                    checkpoint: hex_bytes(checkpoint)?,
                    custodian: custodian_material(
                        vault, principal, record, generation, package, unlock,
                    )?,
                    collection_keys: BTreeMap::new(),
                    postgres_targets: BTreeSet::new(),
                });
            }
            [
                "restore-collection-key",
                vault,
                collection,
                generation,
                affected,
                package,
                unlock,
            ] => {
                let vault = VaultId(id(vault)?);
                let collection = id(collection)?;
                let generation = id(generation)?;
                let affected = PrincipalId(id(affected)?);
                let credential = enrollments.get(&(affected, vault))?;
                let paths = vaults.get_mut(&vault)?;
                if !paths.collections.contains_key(&collection)
                    && !paths.postgres.values().any(|server| {
                        server.database.collection.collection == collection
                            && server.database.collection.key_id == generation
                    })
                {
                    return None;
                }
                let &(_, recipient) = paths.recovery_recipients.get(credential)?;
                let restore = paths.restore.as_mut()?;
                let material = recovery_material(recipient, package, unlock)?;
                if restore
                    .collection_keys
                    .insert((collection, generation), material)
                    .is_some()
                {
                    return None;
                }
            }
            ["restore-postgres", vault, resource, destination] => {
                let paths = vaults.get_mut(&VaultId(id(vault)?))?;
                let resource = ResourceId(id(resource)?);
                let server = paths.postgres.get(&resource)?;
                if server.destination_binding() != hex_bytes(destination)?
                    || server.scoped_login(LoginScope::Restore).is_none()
                    || !paths.restore.as_mut()?.postgres_targets.insert(resource)
                {
                    return None;
                }
            }
            ["device-association", vault, mode] => {
                let paths = vaults.get_mut(&VaultId(id(vault)?))?;
                let mode = match *mode {
                    "built-in-verification" => DeviceAssociation::BuiltInVerification,
                    "touch" => DeviceAssociation::Touch,
                    _ => return None,
                };
                if paths.device_association.replace(mode).is_some() {
                    return None;
                }
            }
            ["file-copy-access", principal, vault, anchor, mode] => {
                let key = (
                    PrincipalId(id(principal)?),
                    VaultId(id(vault)?),
                    ResourceId(id(anchor)?),
                );
                let mode = match *mode {
                    "view" => Mode::View,
                    "view-edit" => Mode::Edit,
                    _ => return None,
                };
                if file_copy_access.insert(key, mode).is_some() {
                    return None;
                }
            }
            ["grant", principal, vault, resource, operation] => {
                let principal = PrincipalId(id(principal)?);
                let vault = VaultId(id(vault)?);
                let resource = ResourceId(id(resource)?);
                let operation = match *operation {
                    "view" => Operation::View,
                    "browse-metadata" => Operation::BrowseMetadata,
                    "edit" => Operation::Edit,
                    "create" => Operation::Create,
                    "export" => Operation::Export,
                    "restore" => Operation::Restore,
                    "delete" => Operation::Delete,
                    "manage-sharing" => Operation::ManageSharing,
                    "manage-policy" => Operation::ManagePolicy,
                    "database-read" => Operation::DatabaseRead,
                    "database-write" => Operation::DatabaseWrite,
                    "database-create" => Operation::DatabaseCreate,
                    "database-update" => Operation::DatabaseUpdate,
                    "database-delete" => Operation::DatabaseDelete,
                    "database-backup" => Operation::DatabaseBackup,
                    "database-restore" => Operation::DatabaseRestore,
                    _ => return None,
                };
                if !enrollments.contains_key(&(principal, vault))
                    || !permissions.insert((principal, vault, resource, operation as u8))
                {
                    return None;
                }
                grants.push(Grant {
                    principal,
                    vault,
                    resources: vec![resource],
                    operations: vec![operation],
                });
            }
            ["managed-directory-review", vault, host, domain_sid] => {
                let vault = VaultId(id(vault)?);
                if managed_directory_reviews
                    .insert(vault, DirectoryReview::new(host, domain_sid)?)
                    .is_some()
                {
                    return None;
                }
            }
            [
                "managed-document-grant",
                domain_sid,
                group_sid,
                vault,
                resource,
                operation,
            ] => {
                let group = ManagedDomain::parse(domain_sid)?.group(group_sid)?;
                let vault = VaultId(id(vault)?);
                let resource = ResourceId(id(resource)?);
                let operation = match *operation {
                    "browse-metadata" => Operation::BrowseMetadata,
                    "view" => Operation::View,
                    "edit" => Operation::Edit,
                    _ => return None,
                };
                if !managed_permissions.insert((*group_sid, vault, resource, operation as u8)) {
                    return None;
                }
                managed_document_grants.push(ManagedDocumentGrant::new(
                    group, vault, resource, operation,
                )?);
            }
            ["local-share", owner, recipient, vault, resource, mode] => {
                let owner = PrincipalId(id(owner)?);
                let recipient = PrincipalId(id(recipient)?);
                let vault = VaultId(id(vault)?);
                let resource = ResourceId(id(resource)?);
                let owner_credential = *enrollments.get(&(owner, vault))?;
                let recipient_credential = *enrollments.get(&(recipient, vault))?;
                if owner == recipient || owner_credential == recipient_credential {
                    return None;
                }
                let mode = match *mode {
                    "view" => Mode::View,
                    "edit" => Mode::Edit,
                    _ => return None,
                };
                let paths = vaults.get_mut(&vault)?;
                if paths
                    .local_shares
                    .insert(
                        (owner, recipient, resource),
                        ConfiguredShare {
                            owner_credential,
                            recipient_credential,
                            mode,
                        },
                    )
                    .is_some()
                {
                    return None;
                }
            }
            ["restore-review", vault, checkpoint] => {
                let paths = vaults.get_mut(&VaultId(id(vault)?))?;
                if paths.restore_review.is_some() {
                    return None;
                }
                paths.restore_review = Some(RestoreReview::new(Checkpoint(hex_bytes(checkpoint)?)));
            }
            ["restore-revoke-share", vault, recipient, resource] => {
                let review = vaults
                    .get_mut(&VaultId(id(vault)?))?
                    .restore_review
                    .as_mut()?;
                if !review.add_removed_share(PrincipalId(id(recipient)?), ResourceId(id(resource)?))
                {
                    return None;
                }
            }
            ["restore-revoke-hosted-share", vault, recipient, resource] => {
                let review = vaults
                    .get_mut(&VaultId(id(vault)?))?
                    .restore_review
                    .as_mut()?;
                if !review.add_removed_hosted_share(
                    PrincipalId(id(recipient)?),
                    ResourceId(id(resource)?),
                ) {
                    return None;
                }
            }
            ["restored-vault", vault, root, checkpoint, activity @ ..] => {
                let paths = vaults.get_mut(&VaultId(id(vault)?))?;
                if paths.restored.is_some() {
                    return None;
                }
                if paths.ledger.to_str()? != format!(r"{root}\ledger") {
                    return None;
                }
                paths.restored = Some(RestoredVault {
                    root: local_path(root)?,
                    checkpoint: hex_bytes(checkpoint)?,
                    activity_principal: match activity {
                        [] => None,
                        [principal] => Some(PrincipalId(id(principal)?)),
                        _ => return None,
                    },
                });
            }
            _ => return None,
        }
    }
    let editor_image = editor.as_ref().map(|(image, _)| image);
    let mut shared_recipients =
        SharedRecipientDirectory::from_policy(&accounts, &enrollments, shared_recipients)?;
    if (!shared_protected_sources.is_empty() || !shared_snapshot_sources.is_empty())
        && shared_listener.is_none()
    {
        return None;
    }
    if shared_protected_sources
        .iter()
        .any(|(&(vault, resource), rule)| {
            !protected_folder_mounts.contains_key(&(vault, rule.collection))
                || !enrollments.contains_key(&(rule.owner, vault))
                || shared_snapshot_sources.contains_key(&(vault, resource))
                || !grants.iter().any(|grant: &Grant| {
                    grant.principal == rule.owner
                        && grant.vault == vault
                        && grant.resources.contains(&resource)
                        && grant.operations.contains(&Operation::View)
                })
        })
        || shared_snapshot_sources
            .iter()
            .any(|((vault, _), (principal, _))| {
                !vaults.contains_key(vault) || !enrollments.contains_key(&(*principal, *vault))
            })
    {
        return None;
    }
    if shared_listener.is_some()
        && (shared_host_certificate.is_none() || shared_recipients.is_empty())
    {
        return None;
    }
    for (sid, vault, generation) in shared_initial_enrollments {
        shared_listener?;
        vaults.get(&vault)?.registration.as_ref()?;
        shared_recipients.authorize_initial_enrollment(&sid, vault, generation)?;
    }
    let protected_resources = shared_protected_sources
        .keys()
        .copied()
        .collect::<BTreeSet<_>>();
    for (sid, vault, record_id, key_id, profile, key) in shared_broker_pins {
        let (resources, edit) = if profile == PROTECTED_SHARE_PROFILE {
            (
                &protected_resources,
                shared_protected_sources.values().any(|rule| rule.edit),
            )
        } else {
            let app = document_profiles.get(&profile)?;
            if !app.allow_view || !app.resources.is_disjoint(&protected_resources) {
                return None;
            }
            (&app.resources, app.allow_edit && app.uses_named_workspace())
        };
        shared_recipients.pin_broker(
            &sid,
            SharedBrokerTrust {
                recipient: RecipientIdentity {
                    vault,
                    kind: RecipientKind::Credential,
                    principal: *accounts.get(&sid)?,
                    record_id,
                    key_id,
                },
                profile,
                key,
            },
            resources,
            edit,
        )?;
    }
    for (sid, vault, profile, broker_image) in shared_reader_pins {
        let app = document_profiles.get(&profile)?;
        if !app.uses_shared_view() || !app.allow_view {
            return None;
        }
        shared_recipients.pin_reader(
            &sid,
            vault,
            profile,
            vault_protocol::sharing::reader_evidence::ReaderPins {
                broker_image,
                reader_image: app.sha256,
                publisher: app.publisher,
            },
        )?;
    }
    for (sid, vault, resource, pins) in shared_mount_pins {
        shared_listener?;
        shared_recipients.pin_protected_mount(&sid, vault, resource, pins)?;
    }
    let mut shared_client_enrollments = BTreeMap::new();
    for ((principal, vault), key_id) in shared_client_generations {
        if !shared_hosts.contains_key(&vault) || !enrollment_grants.contains(&(principal, vault)) {
            return None;
        }
        vaults.get(&vault)?.registration.as_ref()?;
        let record_id = *enrollments.get(&(principal, vault))?;
        shared_client_enrollments.insert(
            (principal, vault),
            RecipientIdentity {
                vault,
                kind: RecipientKind::Credential,
                principal,
                record_id,
                key_id,
            },
        );
    }
    let prompt = prompt?;
    if (shared_reader_service_image.is_some() && shared_hosts.is_empty())
        || (!shared_hosts.is_empty() && shared_broker_signer.is_none())
        || shared_hosts.keys().any(|vault| !vaults.contains_key(vault))
        || (!shared_protected_mounts.is_empty()
            && (shared_reader_service_image.is_none() || protected_folder_programs.is_empty()))
        || shared_protected_mounts
            .keys()
            .any(|scope| !shared_documents.contains_key(scope))
        || shared_documents.keys().any(|scope| {
            let legacy = document_profiles.values().any(|profile| {
                profile.uses_shared_view()
                    && profile.allow_view
                    && profile.resources.contains(scope)
            });
            !shared_hosts.contains_key(&scope.0)
                || legacy == shared_protected_mounts.contains_key(scope)
        })
        || application_digests
            .as_ref()
            .is_some_and(|pins| pins.editor.is_some() != editor.is_some())
        || application_publishers
            .as_ref()
            .is_some_and(|pins| pins.editor.is_some() != editor.is_some())
        || !application_images_are_distinct(
            editor_image,
            &prompt,
            &document_profiles,
            &database_connectors,
        )?
        || document_profiles.iter().any(|(&id, profile)| {
            (profile.resources.is_empty() && profile.collections.is_empty())
                || profile
                    .file_argument
                    .position(profile.launch_arguments.len())
                    .is_some_and(|index| index > profile.launch_arguments.len())
                || (profile.file_argument == WorkspaceFileArgument::Omit
                    && !profile.workspace_working_directory)
                || (profile.folder_wide_edit && profile.collections.is_empty())
                || profile.network.is_some_and(|network| {
                    !matches!(
                        (profile.isolation(), profile.companion_workspace, network),
                        (AppIsolation::Strict, _, AppNetwork::NoCapabilities)
                            | (AppIsolation::Contained, false, AppNetwork::SignedInAccess)
                    )
                })
                || (profile.isolation() == AppIsolation::Contained
                    && profile.less_privileged_container())
                || (profile.workspace_desktop_hooks
                    && (profile.isolation() != AppIsolation::Contained
                        || profile.companion_workspace))
                || ((!profile.companion_workspace
                    || profile.collections.is_empty()
                    || !profile.resources.is_empty())
                    && profile
                        .dependencies
                        .values()
                        .any(|entry| entry.publisher.is_none()))
                || (profile.workspace_working_directory
                    && (!profile.companion_workspace
                        || profile.collections.is_empty()
                        || !profile.resources.is_empty()
                        || WorkspaceBackend::named_provider("dokany")
                            .is_none_or(|provider| profile.workspace_provider != Some(provider))))
                || ((profile.companion_workspace || profile.isolation() == AppIsolation::Contained)
                    && profile
                        .workspace_provider
                        .is_some_and(|provider| !provider.is_local_mount()))
                || (!profile.companion_workspace
                    && (!profile.workspace_app_helpers.is_empty()
                        || profile
                            .dependencies
                            .values()
                            .any(|entry| entry.readiness == ModuleReadiness::WorkspaceHelper)))
                || profile.workspace_app_helpers.iter().any(|(helper, start)| {
                    document_profiles.get(helper).is_none_or(|helper| {
                        !helper.companion_workspace
                            || !helper.allow_view
                            || helper.isolation() != profile.isolation()
                            || helper.handoff_helper
                            // An edit-capable helper inherits the parent's mounted write scope.
                            || (profile.folder_wide_edit
                                && helper.allow_edit
                                && !helper.folder_wide_edit)
                            // Shared admission does not run the helper's module checks.
                            || helper.dependencies.values().any(|dependency| {
                                matches!(
                                    dependency.readiness,
                                    ModuleReadiness::AtOpen | ModuleReadiness::ThroughSession
                                )
                            })
                            || (start.required()
                                && (helper.publisher == [0; 32]
                                    || (profile.allow_edit && !helper.allow_edit)))
                            || (*start == WorkspaceHelperStart::LauncherSuccessor
                                && (!profile.resources.is_empty()
                                    || profile.collections.iter().any(|scope| {
                                        !helper.collections.contains(scope)
                                    })
                                    || profile.workspace_provider.zip(helper.workspace_provider)
                                        .is_some_and(|(parent, helper)| parent != helper)))
                            || (matches!(start, WorkspaceHelperStart::LocalComServer(_))
                                && (profile.workspace_working_directory
                                    || helper.workspace_working_directory
                                    || profile.code_policy() != helper.code_policy()
                                    || profile.less_privileged_container()
                                        != helper.less_privileged_container()
                                    || profile.windows_system_environment()
                                        != helper.windows_system_environment()))
                            || !profile
                                .collections
                                .iter()
                                .any(|scope| helper.collections.contains(scope))
                    })
                })
                || (profile.handoff_helper
                    && (!profile.collections.is_empty()
                        || !handoff_routes
                            .keys()
                            .any(|route| route.recipient_profile == id)))
                || profile.resources.iter().any(|(vault, resource)| {
                    vaults.get(vault).is_none_or(|paths| {
                        paths.databases.contains_key(resource)
                            || paths.postgres.contains_key(resource)
                            || paths.sql_server.contains_key(resource)
                    })
                })
                || profile.collections.iter().any(|scope| {
                    vaults.get(&scope.vault).is_none_or(|paths| {
                        !paths.collections.contains_key(&scope.collection)
                            || paths.database_setups.contains_key(&scope.collection)
                            || paths.postgres_setups.contains_key(&scope.collection)
                            || paths.sql_server_setups.contains_key(&scope.collection)
                            || paths
                                .databases
                                .values()
                                .any(|database| database.collection.collection == scope.collection)
                            || paths.postgres.values().any(|server| {
                                server.database.collection.collection == scope.collection
                            })
                            || paths
                                .first_imports
                                .get(&scope.collection)
                                .is_some_and(|configured| configured.collection != *scope)
                            || paths
                                .folder_migrations
                                .get(&scope.collection)
                                .is_some_and(|configured| configured.scope.collection != *scope)
                    })
                })
        })
        || handoff_routes.iter().any(|(route, &mode)| {
            [route.source_profile, route.recipient_profile]
                .into_iter()
                .any(|profile| {
                    if editor_image.is_some_and(|image| profile == image.profile) {
                        return application_publishers.is_none();
                    }
                    document_profiles.get(&profile).is_none_or(|entry| {
                        !entry.allow_view
                            || (entry.handoff_helper && route.source_profile == profile)
                            || !entry.resources.contains(&(route.vault, route.resource))
                            || (mode == Mode::Edit && !entry.allow_edit)
                    })
                })
        })
        || file_copy_access.keys().any(|&(principal, vault, anchor)| {
            !permissions.contains(&(principal, vault, anchor, Operation::Create as u8))
                || vaults.get(&vault).is_none_or(|paths| {
                    paths.databases.contains_key(&anchor) || paths.postgres.contains_key(&anchor)
                })
        })
        || !database_policy_is_consistent(&vaults, &grants)?
        || managed_directory_reviews
            .keys()
            .any(|vault| !vaults.contains_key(vault))
        || managed_document_grants.iter().any(|grant| {
            let (vault, resource) = grant.target();
            vaults.get(&vault).is_none_or(|paths| {
                paths.databases.contains_key(&resource) || paths.postgres.contains_key(&resource)
            })
        })
        || vaults.iter().any(|(id, vault)| {
            let staging = vault
                .restore
                .as_ref()
                .map(|stage| Checkpoint(stage.checkpoint));
            let restored = vault
                .restored
                .as_ref()
                .map(|stage| Checkpoint(stage.checkpoint));
            let review = vault.restore_review.as_ref().map(RestoreReview::checkpoint);
            (vault.collections.is_empty()
                && vault.postgres.is_empty()
                && !shared_hosts.contains_key(id))
                || vault
                    .history_grants
                    .keys()
                    .any(|(_, collection, _)| database_collections.contains(&(*id, *collection)))
                || staging.or(restored) != review
                || vault.audit_acknowledgment.as_ref().is_some_and(|ack| {
                    vault.audit_tls_receiver.is_some()
                        || ack.managed != vault.audit_receiver.is_some()
                })
                || restored.is_some_and(|selected| Some(selected) != review)
                || vault
                    .restored
                    .as_ref()
                    .and_then(|restore| restore.activity_principal)
                    .is_some_and(|principal| !users.contains_key(&principal))
                || (!vault.recovery_recipients.is_empty() && vault.registration.is_none())
                || (!vault.local_shares.is_empty() && vault.registration.is_none())
                || ((!vault.databases.is_empty() || !vault.postgres.is_empty())
                    && vault.registration.is_none())
                || vault.recovery_recipients.values().any(|&(_, recipient)| {
                    vault
                        .backup
                        .as_ref()
                        .is_some_and(|backup| recipient == backup.custodian.recipient)
                        || vault
                            .restore
                            .as_ref()
                            .is_some_and(|restore| recipient == restore.custodian.recipient)
                })
        })
    {
        return None;
    }
    for (profile, revision) in profile_revisions {
        document_profiles.get_mut(&profile)?.review_revision = revision.finalize().into();
    }
    if protected_folder_mounts.keys().any(|(vault, collection)| {
        !vaults
            .get(vault)
            .is_some_and(|policy| policy.first_imports.contains_key(collection))
    }) || (!protected_folder_mounts.is_empty() && protected_folder_programs.is_empty())
    {
        return None;
    }
    Some(Policy {
        reference_editor: editor,
        release_desktop_digest: None,
        prompt,
        application_digests,
        application_publishers,
        protected_folder_programs,
        protected_folder_mounts,
        document_profiles,
        handoff_routes,
        database_connectors,
        workspace: workspace?,
        export_stage_directories,
        workspace_volumes,
        normal_desktop_folders,
        monitor: monitor?,
        accounts,
        users,
        vaults,
        enrollments,
        enrollment_grants,
        recovery_grants,
        grants,
        file_copy_access,
        managed_document_grants,
        managed_directory_reviews,
        shared_recipients,
        shared_listener,
        shared_snapshot_sources,
        shared_protected_sources,
        shared_host_certificate,
        shared_hosts,
        shared_client_enrollments,
        shared_documents,
        shared_protected_mounts,
        shared_broker_signer,
        shared_reader_service_image,
    })
}

fn application_images_are_distinct(
    editor: Option<&Image>,
    prompt: &Image,
    documents: &BTreeMap<ProfileId, DocumentProfile>,
    connectors: &BTreeMap<ProfileId, ConnectorProfile>,
) -> Option<bool> {
    let mut ids = BTreeSet::new();
    let mut paths = BTreeSet::new();
    let fixed = std::iter::once((prompt.profile, &prompt.path))
        .chain(editor.map(|image| (image.profile, &image.path)));
    let document_images = documents.iter().map(|(&id, entry)| (id, &entry.path));
    let connectors = connectors
        .iter()
        .map(|(&id, entry)| (id, &entry.executable));
    for (id, path) in fixed.chain(document_images).chain(connectors) {
        if matches!(
            id,
            BROKER_CONTROL_PROFILE | HOST_SNAPSHOT_PROFILE | PROTECTED_SHARE_PROFILE
        ) || !ids.insert(id)
            || !paths.insert(policy_path_key(path)?)
        {
            return Some(false);
        }
    }
    for helper in documents
        .values()
        .flat_map(|profile| profile.dependencies.values())
    {
        if helper.readiness == ModuleReadiness::WorkspaceHelper
            && paths.contains(&policy_path_key(&helper.path)?)
        {
            return Some(false);
        }
    }
    Some(true)
}

fn database_policy_is_consistent(
    vaults: &BTreeMap<VaultId, Vault>,
    grants: &[Grant],
) -> Option<bool> {
    use vault_protocol::database::Access;

    let mut paths = BTreeMap::<_, usize>::new();
    if vaults.values().any(|vault| !vault.databases.is_empty()) {
        for path in vaults.values().flat_map(|vault| vault.collections.values()) {
            *paths.entry(policy_path_key(path)?).or_default() += 1;
        }
    }
    let mut servers = BTreeSet::new();
    let mut sql_servers = BTreeSet::new();
    let mut sql_logins = BTreeSet::new();
    let mut receivers = BTreeSet::new();
    let mut logins = BTreeSet::new();
    let mut credential_directories = BTreeSet::new();
    let mut import_sources = BTreeSet::new();
    let mut replica_queues = BTreeSet::new();
    for vault in vaults.values() {
        if let Some(backup) = &vault.backup {
            for (collection, replica) in &backup.replicas {
                if vault
                    .databases
                    .values()
                    .any(|database| database.collection.collection == *collection)
                    || !replica_queues.insert(policy_path_key(&replica.queue)?)
                {
                    return Some(false);
                }
            }
        }
        if let Some(receiver) = &vault.audit_tls_receiver {
            if !credential_directories.insert(policy_path_key(&receiver.credential_directory)?) {
                return Some(false);
            }
            if let Some(source) = &receiver.import_source
                && !import_sources.insert(policy_path_key(source)?)
            {
                return Some(false);
            }
        }
        if let Some(receiver) = &vault.audit_receiver {
            receivers.insert((&receiver.host, receiver.port, &receiver.name));
            let login = &receiver.login;
            if !logins.insert((&receiver.host, receiver.port, &login.user))
                || !credential_directories.insert(policy_path_key(&login.credential_directory)?)
            {
                return Some(false);
            }
            if let Some(source) = &login.import_source
                && !import_sources.insert(policy_path_key(source)?)
            {
                return Some(false);
            }
        }
        for database in vault.databases.values() {
            let collection = database.collection.collection;
            let path = vault.collections.get(&collection)?;
            if paths.get(&policy_path_key(path)?) != Some(&1)
                || vault.first_imports.contains_key(&collection)
                || vault.folder_migrations.contains_key(&collection)
            {
                return Some(false);
            }
        }
        for server in vault.postgres.values() {
            if vault
                .collections
                .contains_key(&server.database.collection.collection)
                || !servers.insert((&server.host, server.port, &server.name))
            {
                return Some(false);
            }
            for login in server.logins.iter().flatten() {
                if !logins.insert((&server.host, server.port, &login.user))
                    || !credential_directories.insert(policy_path_key(&login.credential_directory)?)
                {
                    return Some(false);
                }
                if let Some(source) = &login.import_source
                    && !import_sources.insert(policy_path_key(source)?)
                {
                    return Some(false);
                }
            }
        }
        for server in vault.sql_server.values() {
            if vault
                .collections
                .contains_key(&server.database.collection.collection)
                || server.logins.is_empty()
                || !sql_servers.insert((
                    &server.host,
                    server.port,
                    server.name.to_ascii_lowercase(),
                ))
            {
                return Some(false);
            }
            for login in server.logins.values() {
                if !sql_logins.insert((&server.host, server.port, login.user.to_ascii_lowercase()))
                    || !credential_directories.insert(policy_path_key(&login.directory)?)
                {
                    return Some(false);
                }
                if let Some(source) = &login.import_source
                    && !import_sources.insert(policy_path_key(source)?)
                {
                    return Some(false);
                }
            }
        }
        if vault.local_shares.keys().any(|(_, _, resource)| {
            vault.databases.contains_key(resource)
                || vault.postgres.contains_key(resource)
                || vault.sql_server.contains_key(resource)
        }) {
            return Some(false);
        }
    }

    if !credential_directories.is_disjoint(&import_sources) || !servers.is_disjoint(&receivers) {
        return Some(false);
    }
    Some(grants.iter().all(|grant| {
        let vault = &vaults[&grant.vault];
        grant.resources.iter().all(|resource| {
            if let Some(server) = vault.sql_server.get(resource) {
                return grant.operations.iter().all(|operation| {
                    Access::from_operations(std::slice::from_ref(operation))
                        .is_some_and(|access| server.login(access).is_some())
                });
            }
            let database =
                vault.databases.contains_key(resource) || vault.postgres.contains_key(resource);
            grant.operations.iter().all(|operation| {
                match Access::from_operations(std::slice::from_ref(operation)) {
                    Some(Access::Read | Access::Write) => database,
                    Some(_) => false,
                    None => !database,
                }
            })
        })
    }))
}

fn policy_path_key(path: &std::path::Path) -> Option<String> {
    Some(path.to_str()?.to_uppercase())
}

fn custodian_material(
    vault: VaultId,
    principal: &str,
    record: &str,
    generation: &str,
    package: &str,
    unlock: &str,
) -> Option<RecoveryMaterial> {
    let recipient = RecipientIdentity {
        vault,
        kind: RecipientKind::Recovery,
        principal: PrincipalId(id(principal)?),
        record_id: id(record)?,
        key_id: id(generation)?,
    };
    recovery_material(recipient, package, unlock)
}

fn recovery_material(
    recipient: RecipientIdentity,
    package: &str,
    unlock: &str,
) -> Option<RecoveryMaterial> {
    if package.eq_ignore_ascii_case(unlock) {
        return None;
    }
    Some(RecoveryMaterial {
        recipient,
        package: local_path(package)?,
        unlock_key: local_path(unlock)?,
    })
}

pub(crate) fn id(text: &str) -> Option<[u8; 16]> {
    let result = hex_bytes(text)?;
    (result != [0; 16]).then_some(result)
}

fn audit_checkpoint(sequence: &str, digest: &str) -> Option<AuditCheckpoint> {
    let sequence = sequence.parse::<i64>().ok()?;
    let digest = hex_bytes(digest)?;
    (sequence >= 0 && (sequence != 0 || digest == [0; 32]))
        .then_some(AuditCheckpoint { sequence, digest })
}

fn policy_trust_anchor(ca: &str) -> Option<Vec<u8>> {
    if ca.is_empty() || ca.len() > MAX_CA_BYTES.div_ceil(3) * 4 {
        return None;
    }
    let mut der = vec![0; (ca.len() / 4 * 3).min(MAX_CA_BYTES)];
    let length = Base64::decode(ca, &mut der).ok()?.len();
    der.truncate(length);
    native_tls::Certificate::from_der(&der).ok()?;
    (!der.is_empty()).then_some(der)
}

fn registration_der(encoded: &str) -> Option<Vec<u8>> {
    if encoded.len() > MAX_ROOT_BYTES.div_ceil(3) * 4 {
        return None;
    }
    let mut der = vec![0; (encoded.len() / 4 * 3).min(MAX_ROOT_BYTES)];
    let length = Base64::decode(encoded, &mut der).ok()?.len();
    der.truncate(length);
    Some(der)
}

pub(crate) fn hex_bytes<const N: usize>(text: &str) -> Option<[u8; N]> {
    if text.len() != 2 * N {
        return None;
    }
    let mut result = [0; N];
    for (output, pair) in result.iter_mut().zip(text.as_bytes().chunks_exact(2)) {
        *output = (hex_digit(pair[0])? << 4) | hex_digit(pair[1])?;
    }
    Some(result)
}

fn broker_public_key(text: &str) -> Option<VerifyingKey> {
    let encoded = hex_bytes::<33>(text)?;
    if !matches!(encoded[0], 2 | 3) {
        return None;
    }
    VerifyingKey::from_sec1_bytes(&encoded).ok()
}

fn hex_digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) enum WorkspaceBackend {
    Minifilter,
    #[cfg(all(
        feature = "winfsp-pilot",
        target_os = "windows",
        mexasafe_native_workspace
    ))]
    WinFsp,
    #[cfg(all(
        feature = "winfsp-pilot",
        target_os = "windows",
        mexasafe_native_workspace
    ))]
    WinFspLocal,
    #[cfg(all(
        feature = "dokany-pilot",
        target_os = "windows",
        mexasafe_native_workspace
    ))]
    Dokany,
}

impl WorkspaceBackend {
    #[cfg(windows)]
    pub(crate) fn combine_requirements(
        current: Option<Self>,
        additional: Option<Self>,
    ) -> Result<Option<Self>, ()> {
        match (current, additional) {
            (Some(current), Some(additional)) if current != additional => Err(()),
            _ => Ok(current.or(additional)),
        }
    }

    fn named_provider(provider: &str) -> Option<Self> {
        match provider {
            #[cfg(all(
                feature = "winfsp-pilot",
                target_os = "windows",
                mexasafe_native_workspace
            ))]
            "winfsp" => Some(Self::WinFsp),
            #[cfg(all(
                feature = "winfsp-pilot",
                target_os = "windows",
                mexasafe_native_workspace
            ))]
            "winfsp-local" => Some(Self::WinFspLocal),
            #[cfg(all(
                feature = "dokany-pilot",
                target_os = "windows",
                mexasafe_native_workspace
            ))]
            "dokany" => Some(Self::Dokany),
            _ => None,
        }
    }

    pub(crate) fn is_local_mount(self) -> bool {
        match self {
            #[cfg(all(
                feature = "winfsp-pilot",
                target_os = "windows",
                mexasafe_native_workspace
            ))]
            Self::WinFspLocal => true,
            #[cfg(all(
                feature = "dokany-pilot",
                target_os = "windows",
                mexasafe_native_workspace
            ))]
            Self::Dokany => true,
            _ => false,
        }
    }
}

fn valid_com_prog_id(prog_id: &str) -> bool {
    prog_id.len() <= 128
        && prog_id
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
        && prog_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
}

pub(crate) fn valid_com_class_id(class: &str) -> bool {
    class
        .strip_prefix('{')
        .and_then(|id| id.strip_suffix('}'))
        .is_some_and(|id| {
            id.len() == 36
                && id.bytes().enumerate().all(|(index, byte)| {
                    if matches!(index, 8 | 13 | 18 | 23) {
                        byte == b'-'
                    } else {
                        byte.is_ascii_hexdigit()
                    }
                })
        })
}

pub(crate) fn workspace_volume_root(root: &str) -> Option<String> {
    const PREFIX: &str = r"\\?\Volume{";
    let id = root.strip_prefix(PREFIX)?.strip_suffix("}\\")?;
    if id.len() != 36
        || !id.bytes().enumerate().all(|(index, byte)| {
            if matches!(index, 8 | 13 | 18 | 23) {
                byte == b'-'
            } else {
                byte.is_ascii_hexdigit()
            }
        })
    {
        return None;
    }
    let id = id.to_ascii_lowercase();
    Some(format!("{PREFIX}{id}}}\\"))
}

#[cfg(all(
    feature = "winfsp-pilot",
    target_os = "windows",
    mexasafe_native_workspace
))]
pub(crate) fn winfsp_workspace_root(root: &str) -> Option<String> {
    let path = local_path(root)?;
    let name = path.file_name()?.to_str()?;
    vault_protocol::broker::export::valid_windows_file_name(name).then(|| root.to_ascii_lowercase())
}

pub(crate) fn local_path(text: &str) -> Option<PathBuf> {
    let [drive, b':', b'\\', rest @ ..] = text.as_bytes() else {
        return None;
    };
    if !drive.is_ascii_alphabetic()
        || text.encode_utf16().count() > 32767
        || rest
            .iter()
            .any(|byte| byte.is_ascii_control() || b"<>:\"/|?*".contains(byte))
        || text[3..]
            .split('\\')
            .any(|part| part.is_empty() || part.ends_with([' ', '.']))
    {
        return None;
    }
    Some(PathBuf::from(text))
}

fn executable_path(path: &str) -> Option<PathBuf> {
    if !path
        .as_bytes()
        .get(path.len().checked_sub(4)?..)?
        .eq_ignore_ascii_case(b".exe")
    {
        return None;
    }
    local_path(path)
}

fn image(profile: &str, path: &str) -> Option<Image> {
    Some(Image {
        profile: ProfileId(id(profile)?),
        path: executable_path(path)?,
    })
}

fn display_label(text: &str) -> Option<String> {
    prompt::validate_label(text).ok()?;
    Some(text.to_owned())
}

fn account_sid(text: &str) -> Option<String> {
    if text.len() > 184 || !text.starts_with("S-1-") {
        return None;
    }
    let mut parts = text[4..].split('-');
    let authority = parts.next()?;
    let canonical_decimal = |part: &str| {
        !part.is_empty()
            && part.bytes().all(|byte| byte.is_ascii_digit())
            && (part.len() == 1 || !part.starts_with('0'))
    };
    if !canonical_decimal(authority)
        || authority.parse::<u64>().ok()? >= 1 << 48
        || !canonical_decimal(parts.clone().next()?)
    {
        return None;
    }
    let mut count = 0;
    for part in parts {
        if !canonical_decimal(part) || part.parse::<u32>().is_err() {
            return None;
        }
        count += 1;
    }
    (count <= 15).then(|| text.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    const EDITOR: &str = "01010101010101010101010101010101";
    const PROMPT: &str = "02020202020202020202020202020202";
    const USER: &str = "03030303030303030303030303030303";
    const VAULT: &str = "04040404040404040404040404040404";
    const COLLECTION: &str = "05050505050505050505050505050505";
    const CREDENTIAL: &str = "06060606060606060606060606060606";
    const RESOURCE: &str = "07070707070707070707070707070707";
    const ACCOUNT: &str = "S-1-5-21-1-2-3-1001";
    const MANAGED_GRANT: &str = concat!(
        "managed-document-grant\tS-1-5-21-1-2-3\tS-1-5-21-1-2-3-1100\t",
        "04040404040404040404040404040404\t07070707070707070707070707070707\tview"
    );
    const POSTGRES_TEST_CA: &str = concat!(
        "MIIBmDCCAT+gAwIBAgIUD+SdVNRx9Z5oQW3Lhb+qeUcemK4wCgYIKoZIzj0EAwIwIjEgMB4GA1UEAwwXTWV4",
        "YXNhZmUgcG9saWN5IHRlc3QgQ0EwHhcNMjYxMTI1MTI1OTM4WhcNMzYxMTIyMTI1OTM4WjAiMSAwHgYDVQQD",
        "DBdNZXhhc2FmZSBwb2xpY3kgdGVzdCBDQTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABPJM97lvephpWW6c",
        "Vpfzwo0qDKF62sgI3YyN4kRsbFEVatqAJhNBMcj43BYv4YPGhvElVlUwDzFpKgMHhBYN8I6jUzBRMB0GA1Ud",
        "DgQWBBSzS2NnTkP4C5aKJQHLDN0n/WN2izAfBgNVHSMEGDAWgBSzS2NnTkP4C5aKJQHLDN0n/WN2izAPBgNV",
        "HRMBAf8EBTADAQH/MAoGCCqGSM49BAMCA0cAMEQCICP6FE3nU7XtzeAhQYVVQRpNZlnNPaQXFB33MIY3v0Jk",
        "AiAz7c+ku48QtXnIFYjmC6jVdTPSRvsfOSc2FDqgMWvEEQ==",
    );

    fn sample() -> String {
        [
            "MexasafeBrokerPolicy\t1".into(),
            format!("editor\t{EDITOR}\tBuilt-in editor\tC:\\Apps\\vault-editor.exe"),
            format!("prompt\t{PROMPT}\tC:\\Apps\\vault-approval.exe"),
            "workspace\tC:\\Vault\\Work".into(),
            "monitor\t2\t500\t100".into(),
            format!("user\t{ACCOUNT}\t{USER}\tVault owner"),
            format!("vault\t{VAULT}\tC:\\Vault\\Ledger"),
            format!("collection\t{VAULT}\t{COLLECTION}\tC:\\Vault\\Store.db"),
            format!("enrollment\t{USER}\t{VAULT}\t{CREDENTIAL}"),
            format!("initial-enrollment\t{USER}\t{VAULT}"),
            format!("grant\t{USER}\t{VAULT}\t{RESOURCE}\tview"),
        ]
        .join("\r\n")
    }

    fn protected_sharing_value_example() -> (String, String) {
        let baseline = sample();
        let recipient = "21".repeat(16);
        let credential = "22".repeat(16);
        let generation = "23".repeat(16);
        let resource = "24".repeat(16);
        let sid = "S-1-5-21-1-2-3-1002";
        let digest = "55".repeat(32);
        let desktop = "25".repeat(16);
        let local = format!(
            "{baseline}\nregistration\t{VAULT}\tVault\tvault.example.invalid\t{generation}\tMAMCAQA=\n\
             recovery-recipient\t{VAULT}\t{USER}\t{USER}\t{credential}\t{generation}\n\
             first-import\t{USER}\t{VAULT}\t{COLLECTION}\t{generation}\t{RESOURCE}\tfirst.txt\t4\t{digest}\n\
             document-profile\t{desktop}\tMexasafe\tC:\\Apps\\vault-desktop.exe\trelease\trelease\tmetadata\tbroker-ipc-v1\n\
             document-profile-collection\t{desktop}\t{VAULT}\t{COLLECTION}\t{generation}\n\
             protected-folder-program\tC:\\Windows\\explorer.exe\t{digest}\n\
             protected-folder-mount\t{VAULT}\t{COLLECTION}\tC:\\Documents\\Accounting\n\
             user\t{sid}\t{recipient}\tRecipient\n\
             enrollment\t{recipient}\t{VAULT}\t{credential}\n\
             shared-listen\t192.0.2.10:5670\n\
             shared-host-certificate\tS-1-5-21-1-2-3-2101\t{digest}\n\
             shared-recipient\t{sid}\t{VAULT}\n\
             shared-initial-enrollment\t{sid}\t{VAULT}\t{generation}"
        );
        let key = p256::ecdsa::SigningKey::from_slice(&[7; 32]).unwrap();
        let pin = key.verifying_key().to_sec1_point(true);
        let pin: String = pin
            .as_bytes()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let profile = "fd".repeat(16);
        let overlay = format!(
            "MexasafeProtectedSharing\t1\n\
             shared-protected-source\t{VAULT}\t{resource}\t{USER}\t{COLLECTION}\tReport.xlsx\tview-edit\n\
             grant\t{USER}\t{VAULT}\t{resource}\tview\n\
             grant\t{USER}\t{VAULT}\t{resource}\tedit\n\
             grant\t{USER}\t{VAULT}\t{resource}\tmanage-sharing\n\
             shared-broker-pin\t{sid}\t{VAULT}\t{credential}\t{generation}\t{profile}\t{pin}\n\
             shared-protected-resource-evidence\t{sid}\t{VAULT}\t{resource}\t{digest}\t{digest}"
        );
        (local, overlay)
    }

    #[test]
    fn protected_sharing_value_uses_only_the_preprovisioned_policy_and_effective_folder() {
        use protected_sharing::{Rejection, merge};

        let (local, overlay) = protected_sharing_value_example();
        let policy = decode(local.as_bytes(), 4).unwrap();
        let merged = merge(&local, &policy, overlay.as_bytes(), 4).unwrap();
        let rule = &merged.shared_protected_sources[&(VaultId([4; 16]), ResourceId([0x24; 16]))];
        assert_eq!(rule.owner, PrincipalId([3; 16]));
        assert!(rule.edit);
        assert_eq!(merged.grants.len(), policy.grants.len() + 3);
        assert!(policy.shared_protected_sources.is_empty());
        assert_eq!(merged.enrollments, policy.enrollments);
        assert_eq!(
            merged.protected_folder_mounts,
            policy.protected_folder_mounts
        );

        let removed = local
            .lines()
            .filter(|line| !line.starts_with("protected-folder-mount\t"))
            .collect::<Vec<_>>()
            .join("\n");
        let effective = decode(removed.as_bytes(), 4).unwrap();
        assert!(merge(&removed, &effective, overlay.as_bytes(), 4).is_err());
        assert!(effective.shared_protected_sources.is_empty());

        let wrong_owner = overlay.replace(USER, &"21".repeat(16));
        assert_eq!(
            merge(&local, &policy, wrong_owner.as_bytes(), 4).err(),
            Some(Rejection::Scope)
        );
        let collision = overlay.replace(&"24".repeat(16), RESOURCE);
        assert!(merge(&local, &policy, collision.as_bytes(), 4).is_err());

        let app = "26".repeat(16);
        let digest = "27".repeat(32);
        let resource = "24".repeat(16);
        let with_reader = format!(
            "{local}\ndocument-profile\t{app}\tReader\tC:\\Apps\\reader.exe\t{digest}\t{digest}\tview\tbroker-ipc-v1\n\
             document-profile-resource\t{app}\t{VAULT}\t{resource}"
        );
        let reader_policy = decode(with_reader.as_bytes(), 4).unwrap();
        assert_eq!(
            merge(&with_reader, &reader_policy, overlay.as_bytes(), 4).err(),
            Some(Rejection::Scope)
        );
    }

    #[test]
    fn protected_sharing_value_refuses_malformed_and_unrelated_rows_as_a_unit() {
        use protected_sharing::{MAX_BYTES, Rejection, merge};

        let (local, overlay) = protected_sharing_value_example();
        let policy = decode(local.as_bytes(), 4).unwrap();
        assert_eq!(
            merge(&local, &policy, &[0xff], 4).err(),
            Some(Rejection::Record)
        );
        assert_eq!(
            merge(&local, &policy, &vec![b' '; MAX_BYTES + 1], 4).err(),
            Some(Rejection::Record)
        );
        for invalid in [
            overlay.replace("\t1\n", "\t2\n"),
            overlay.replace("\tmanage-sharing", "\tmanage-policy"),
            overlay.replace(&"fd".repeat(16), &"fc".repeat(16)),
            overlay.replace("\tview-edit", "\tview"),
            overlay.replace("S-1-5-21-1-2-3-1002", ACCOUNT),
            format!("{overlay}\nshared-recipient\t{ACCOUNT}\t{VAULT}"),
            format!("{overlay}\n{}", overlay.lines().last().unwrap()),
        ] {
            assert!(merge(&local, &policy, invalid.as_bytes(), 4).is_err());
            assert!(policy.shared_protected_sources.is_empty());
        }
    }

    #[test]
    fn normal_desktop_policy_requires_an_exact_known_folder_scope() {
        let base = sample();
        let rule =
            format!("normal-desktop-folder\t{VAULT}\t{COLLECTION}\t{CREDENTIAL}\t{RESOURCE}");
        assert!(
            decode(base.as_bytes(), 4)
                .unwrap()
                .normal_desktop_folders
                .is_empty()
        );
        let policy = decode(format!("{base}\n{rule}").as_bytes(), 4).unwrap();
        assert_eq!(
            policy.normal_desktop_folders,
            BTreeSet::from([(
                VaultId(id(VAULT).unwrap()),
                id(COLLECTION).unwrap(),
                id(CREDENTIAL).unwrap(),
                id(RESOURCE).unwrap()
            )])
        );
        assert!(decode(format!("{base}\n{rule}\n{rule}").as_bytes(), 4).is_none());
        let unknown_collection =
            format!("normal-desktop-folder\t{VAULT}\t{USER}\t{CREDENTIAL}\t{RESOURCE}");
        assert!(decode(format!("{base}\n{unknown_collection}").as_bytes(), 4).is_none());
    }

    #[cfg(all(
        feature = "dokany-pilot",
        target_os = "windows",
        mexasafe_native_workspace
    ))]
    #[test]
    fn dokany_policy_keeps_backends_distinct_and_rejects_shared_slots() {
        let base = sample();
        let dokany = "dokany-workspace-volume\tC:\\Vault\\Mounts\\Dokan";
        let winfsp = "winfsp-workspace-volume\tC:\\Vault\\Mounts\\WinFsp";
        // ADR 0776: local WinFsp is a separate policy entry and shares collision checks.
        let winfsp_local = "winfsp-local-workspace-volume\tC:\\Vault\\Mounts\\WinFspLocal";
        let rules = format!("{base}\n{dokany}\n{winfsp}\n{winfsp_local}");
        let policy = decode(rules.as_bytes(), 4).unwrap();
        assert_eq!(
            policy.workspace_volumes.get(r"c:\vault\mounts\dokan"),
            Some(&WorkspaceBackend::Dokany)
        );
        assert_eq!(
            policy.workspace_volumes.get(r"c:\vault\mounts\winfsp"),
            Some(&WorkspaceBackend::WinFsp)
        );
        assert_eq!(
            policy.workspace_volumes.get(r"c:\vault\mounts\winfsplocal"),
            Some(&WorkspaceBackend::WinFspLocal)
        );
        let collision = "winfsp-workspace-volume\tC:\\VAULT\\MOUNTS\\DOKAN";
        assert!(decode(format!("{rules}\n{collision}").as_bytes(), 4).is_none());
        let remote = "dokany-workspace-volume\t\\\\server\\mount";
        assert!(decode(format!("{base}\n{remote}").as_bytes(), 4).is_none());
    }

    #[test]
    fn file_copy_access_requires_a_separate_create_grant_for_the_exact_anchor() {
        let base = sample();
        let access = format!("file-copy-access\t{USER}\t{VAULT}\t{RESOURCE}\tview-edit");
        assert!(decode(format!("{base}\n{access}").as_bytes(), 4).is_none());
        let create = format!("grant\t{USER}\t{VAULT}\t{RESOURCE}\tcreate");
        let complete = format!("{base}\n{access}\n{create}");
        let policy = decode(complete.as_bytes(), 4).unwrap();
        assert_eq!(
            policy.file_copy_access.get(&(
                PrincipalId([3; 16]),
                VaultId([4; 16]),
                ResourceId([7; 16])
            )),
            Some(&Mode::Edit)
        );
        assert!(decode(format!("{complete}\n{access}").as_bytes(), 4).is_none());
        assert!(decode(complete.replace("view-edit", "export").as_bytes(), 4).is_none());
    }

    #[test]
    fn shared_host_route_requires_a_protected_vault_and_broker_identity() {
        let signer = p256::ecdsa::SigningKey::from_slice(&[7; 32]).unwrap();
        let public: String = signer
            .verifying_key()
            .to_sec1_point(true)
            .as_bytes()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let baseline = sample();
        let signer = format!("shared-broker-signer\tS-1-5-21-1-2-3-2101\t{CREDENTIAL}\t{public}");
        let leaf = "ab".repeat(32);
        let host = format!(
            "shared-host\t{VAULT}\t192.0.2.10:5670\tmain-pc.example.invalid\tMexasafe/main-pc.example.invalid\t{leaf}\t{POSTGRES_TEST_CA}"
        );
        let configured = format!("{baseline}\n{signer}");
        let policy = decode(format!("{configured}\n{host}").as_bytes(), 4).unwrap();
        let vault = VaultId(id(VAULT).unwrap());
        let route = &policy.shared_hosts[&vault];
        assert_eq!(route.vault(), vault);
        assert_eq!(
            route.service_principal(),
            "Mexasafe/main-pc.example.invalid"
        );

        let model = format!(
            "registration\t{VAULT}\tVault\tvault.example.invalid\t{}\t{POSTGRES_TEST_CA}",
            "11".repeat(16),
        );
        let client = format!(
            "shared-enrollment-client\t{USER}\t{VAULT}\t{}",
            "12".repeat(16)
        );
        let enroll = format!("{configured}\n{model}\n{host}\n{client}");
        let principal = PrincipalId(id(USER).unwrap());
        let expected = decode(enroll.as_bytes(), 4)
            .unwrap()
            .shared_client_enrollments[&(principal, vault)];
        assert_eq!(expected.record_id, id(CREDENTIAL).unwrap());
        assert_eq!(expected.key_id, [0x12; 16]);
        for required in [
            "registration",
            "shared-host",
            "initial-enrollment",
            "enrollment",
        ] {
            let incomplete = enroll
                .lines()
                .filter(|line| {
                    line.split_once('\t')
                        .is_none_or(|(kind, _)| kind != required)
                })
                .collect::<Vec<_>>()
                .join("\n");
            assert!(
                decode(incomplete.as_bytes(), 4).is_none(),
                "missing {required}"
            );
        }
        assert!(decode(format!("{enroll}\n{client}").as_bytes(), 4).is_none());

        let ledger_only = configured
            .lines()
            .filter(|line| !line.starts_with("collection\t"))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(decode(ledger_only.as_bytes(), 4).is_none());
        assert!(decode(format!("{ledger_only}\n{host}").as_bytes(), 4).is_some());
        assert!(decode(format!("{baseline}\n{host}").as_bytes(), 4).is_none());
        let shared_document = format!("shared-document\t{VAULT}\t{RESOURCE}\tShared checklist");
        let app = "08080808080808080808080808080808";
        let reader = format!(
            "document-profile\t{app}\tReader\tC:\\Apps\\reader.exe\t{}\t{}\tview\tbroker-read-handle-v1\ndocument-profile-resource\t{app}\t{VAULT}\t{RESOURCE}",
            "a1".repeat(32),
            "b2".repeat(32),
        );
        let selected = format!("{ledger_only}\n{host}\n{reader}\n{shared_document}");
        let pinned_image = format!(
            "{selected}\nshared-reader-service-image\t{}",
            "a5".repeat(32)
        );
        assert_eq!(
            decode(pinned_image.as_bytes(), 4)
                .unwrap()
                .shared_reader_service_image,
            Some([0xa5; 32])
        );
        assert_eq!(
            decode(selected.as_bytes(), 4).unwrap().shared_documents
                [&(vault, ResourceId(id(RESOURCE).unwrap()))]
                .as_str(),
            "Shared checklist",
        );
        assert!(
            decode(
                format!("{ledger_only}\n{host}\n{shared_document}").as_bytes(),
                4
            )
            .is_none()
        );
        assert!(decode(format!("{selected}\n{shared_document}").as_bytes(), 4).is_none());

        let mounts = format!("shared-protected-mount\t{VAULT}\t{RESOURCE}\tC:\\Shared\\Checklist");
        let programs = format!(
            "protected-folder-program\tC:\\Windows\\explorer.exe\t{}",
            "a4".repeat(32),
        );
        let service = format!("shared-reader-service-image\t{}", "a5".repeat(32));
        let native = format!("{ledger_only}\n{host}\n{shared_document}\n{programs}\n{service}");
        assert_eq!(
            decode(format!("{native}\n{mounts}").as_bytes(), 4)
                .unwrap()
                .shared_protected_mounts[&(vault, ResourceId(id(RESOURCE).unwrap()))],
            PathBuf::from(r"C:\Shared\Checklist"),
        );
        for missing in [&programs, &service, &shared_document] {
            let incomplete = native.replace(missing, "");
            let incomplete = incomplete
                .lines()
                .filter(|line| !line.is_empty())
                .collect::<Vec<_>>()
                .join("\n");
            assert!(decode(format!("{incomplete}\n{mounts}").as_bytes(), 4).is_none());
        }
        assert!(decode(format!("{native}\n{mounts}\n{reader}").as_bytes(), 4).is_none());
        assert!(decode(format!("{native}\n{mounts}\n{mounts}").as_bytes(), 4).is_none());
        for invalid in [
            format!("{host}\n{host}"),
            host.replace(VAULT, USER),
            host.replace("192.0.2.10:5670", "192.0.2.10:0"),
            host.replace("192.0.2.10:5670", "0.0.0.0:5670"),
            host.replace("main-pc.example.invalid", "https://main-pc.example.invalid"),
            host.replace(&leaf, &"00".repeat(32)),
            host.replace(POSTGRES_TEST_CA, "dGVzdA=="),
            host.replace("Mexasafe/main-pc.example.invalid", ""),
        ] {
            assert!(decode(format!("{configured}\n{invalid}").as_bytes(), 4).is_none());
        }
    }

    #[test]
    fn shared_listener_requires_one_numeric_endpoint_certificate_and_recipient() {
        let baseline = sample();
        let recipient = format!("shared-recipient\t{ACCOUNT}\t{VAULT}");
        let service = format!(
            "shared-host-certificate\tS-1-5-21-1-2-3-2101\t{}",
            "a7".repeat(32)
        );
        let address = "192.0.2.10:5670";
        let listen = format!("shared-listen\t{address}");
        let configured = format!("{baseline}\n{recipient}\n{service}");
        assert_eq!(
            decode(format!("{configured}\n{listen}").as_bytes(), 4)
                .unwrap()
                .shared_listener,
            Some(address.parse().unwrap()),
        );
        assert!(decode(format!("{baseline}\n{service}\n{listen}").as_bytes(), 4).is_none());
        assert!(decode(format!("{baseline}\n{recipient}\n{listen}").as_bytes(), 4).is_none());
        for invalid in [
            format!("{listen}\n{listen}"),
            listen.replace(address, "0.0.0.0:5670"),
            listen.replace(address, "[::]:5670"),
            listen.replace(address, "[::ffff:0.0.0.0]:5670"),
            listen.replace(address, "192.0.2.10:0"),
            listen.replace(address, "server.example.invalid:5670"),
            listen.replace(address, "224.0.0.1:5670"),
            listen.replace(address, "255.255.255.255:5670"),
        ] {
            assert!(decode(format!("{configured}\n{invalid}").as_bytes(), 4).is_none());
        }
    }

    #[test]
    fn shared_initial_enrollment_requires_an_exact_protected_host_admission() {
        let baseline = sample();
        let recipient = format!("shared-recipient\t{ACCOUNT}\t{VAULT}");
        let service = format!(
            "shared-host-certificate\tS-1-5-21-1-2-3-2101\t{}",
            "a7".repeat(32)
        );
        let listen = "shared-listen\t192.0.2.10:5670";
        let model = format!(
            "registration\t{VAULT}\tVault\tvault.example.invalid\t{}\t{POSTGRES_TEST_CA}",
            "11".repeat(16)
        );
        let admission = format!(
            "shared-initial-enrollment\t{ACCOUNT}\t{VAULT}\t{}",
            "12".repeat(16)
        );
        let host = format!("{baseline}\n{recipient}\n{service}\n{listen}");
        let configured = format!("{host}\n{model}");
        assert!(decode(format!("{configured}\n{admission}").as_bytes(), 4).is_some());
        assert!(decode(format!("{host}\n{admission}").as_bytes(), 4).is_none());
        assert!(
            decode(
                format!("{baseline}\n{recipient}\n{service}\n{model}\n{admission}").as_bytes(),
                4
            )
            .is_none()
        );
        assert!(
            decode(
                format!("{configured}\n{admission}\n{admission}").as_bytes(),
                4
            )
            .is_none()
        );
        let unrelated = admission.replace(ACCOUNT, "S-1-5-21-1-2-3-1234");
        assert!(decode(format!("{configured}\n{unrelated}").as_bytes(), 4).is_none());
    }

    #[test]
    fn shared_host_certificate_requires_one_dedicated_owner_and_exact_leaf_pin() {
        let base = sample();
        let owner = "S-1-5-21-1-2-3-2101";
        let pin = "a7".repeat(32);
        let entry = format!("shared-host-certificate\t{owner}\t{pin}");
        let policy = decode(format!("{base}\n{entry}").as_bytes(), 4).unwrap();
        let identity = policy.shared_host_certificate.unwrap();
        assert_eq!(identity.owner, owner);
        assert_eq!(identity.leaf_sha256, [0xa7; 32]);
        assert!(
            decode(base.as_bytes(), 4)
                .unwrap()
                .shared_host_certificate
                .is_none()
        );

        for invalid in [
            format!("{entry}\n{entry}"),
            entry.replace(owner, "S-1-5-18"),
            entry.replace(owner, "service-name"),
            entry.replace(&pin, &"00".repeat(32)),
            entry.replace(&pin, &"a7".repeat(31)),
        ] {
            assert!(decode(format!("{base}\n{invalid}").as_bytes(), 4).is_none());
        }
    }

    #[test]
    fn shared_broker_pins_bind_protected_identity_and_document_profile() {
        let signer = p256::ecdsa::SigningKey::from_slice(&[7; 32]).unwrap();
        let public_key = signer.verifying_key();
        let pin: String = public_key
            .to_sec1_point(true)
            .as_bytes()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let app = "08080808080808080808080808080808";
        let generation = "09090909090909090909090909090909";
        let owner = "S-1-5-21-1-2-3-2101";
        let slot = "0a".repeat(16);
        let baseline = format!(
            "{}\nshared-recipient\t{ACCOUNT}\t{VAULT}\ndocument-profile\t{app}\tApproved app\tC:\\Apps\\approved.exe\t{}\t{}\tview\tbroker-ipc-v1\ndocument-profile-resource\t{app}\t{VAULT}\t{RESOURCE}",
            sample(),
            "a1".repeat(32),
            "b2".repeat(32),
        );
        let host = format!(
            "shared-broker-pin\t{ACCOUNT}\t{VAULT}\t{CREDENTIAL}\t{generation}\t{app}\t{pin}"
        );
        let local = format!("shared-broker-signer\t{owner}\t{slot}\t{pin}");
        let configured = format!("{baseline}\n{host}\n{local}");
        let policy = decode(configured.as_bytes(), 4).unwrap();
        let identity = RecipientIdentity {
            vault: VaultId(id(VAULT).unwrap()),
            kind: RecipientKind::Credential,
            principal: PrincipalId(id(USER).unwrap()),
            record_id: id(CREDENTIAL).unwrap(),
            key_id: id(generation).unwrap(),
        };
        let scope = vault_protocol::sharing::document::Open {
            vault: identity.vault,
            resource: ResourceId(id(RESOURCE).unwrap()),
            profile: ProfileId(id(app).unwrap()),
            mode: Mode::View,
        };
        let pinned = policy
            .shared_recipients
            .broker_trust(identity, scope)
            .unwrap();
        assert_eq!(pinned.key, *public_key);
        let changed_generation = RecipientIdentity {
            key_id: [33; 16],
            ..identity
        };
        assert!(
            policy
                .shared_recipients
                .broker_trust(changed_generation, scope)
                .is_none()
        );
        for denied in [
            vault_protocol::sharing::document::Open {
                profile: ProfileId([34; 16]),
                ..scope
            },
            vault_protocol::sharing::document::Open {
                resource: ResourceId([35; 16]),
                ..scope
            },
            vault_protocol::sharing::document::Open {
                mode: Mode::Edit,
                ..scope
            },
        ] {
            assert!(
                policy
                    .shared_recipients
                    .broker_trust(identity, denied)
                    .is_none()
            );
        }
        let configured_signer = policy.shared_broker_signer.unwrap();
        assert_eq!(configured_signer.owner, owner);
        assert_eq!(configured_signer.slot, [10; 16]);
        assert_eq!(configured_signer.public_key, *public_key);

        let without_allowlist = baseline
            .lines()
            .filter(|line| !line.starts_with("shared-recipient\t"))
            .collect::<Vec<_>>()
            .join("\n");
        for invalid in [
            format!("{configured}\n{host}"),
            format!("{configured}\n{local}"),
            format!("{without_allowlist}\n{host}"),
            format!("{baseline}\n{}", host.replace(CREDENTIAL, USER)),
            format!("{baseline}\n{}", host.replace(app, EDITOR)),
            format!(
                "{baseline}\n{}",
                host.replace(&pin, &format!("02{}", "ff".repeat(32)))
            ),
            format!("{baseline}\n{}", local.replace(owner, "S-1-5-18")),
            format!("{baseline}\n{}", local.replace(&slot, &"0".repeat(32))),
        ] {
            assert!(decode(invalid.as_bytes(), 4).is_none());
        }
    }

    #[test]
    fn shared_recipient_policy_requires_an_exact_registered_account_and_vault() {
        let baseline = sample();
        let row = format!("shared-recipient\t{ACCOUNT}\t{VAULT}");
        assert!(
            decode(baseline.as_bytes(), 4)
                .unwrap()
                .shared_recipients
                .is_empty()
        );
        let configured = format!("{baseline}\n{row}");
        assert!(
            !decode(configured.as_bytes(), 4)
                .unwrap()
                .shared_recipients
                .is_empty()
        );
        for invalid in [
            format!("{configured}\n{row}"),
            format!(
                "{baseline}\n{}",
                row.replace(ACCOUNT, "S-1-5-21-1-2-3-1002")
            ),
            format!("{baseline}\n{}", row.replace(VAULT, USER)),
            format!("{baseline}\n{}", row.replace(ACCOUNT, "Vault owner")),
            format!("{configured}\t{CREDENTIAL}"),
        ] {
            assert!(decode(invalid.as_bytes(), 4).is_none());
        }
        let unenrolled = baseline
            .lines()
            .filter(|line| !line.starts_with("enrollment\t") && !line.starts_with("grant\t"))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(decode(unenrolled.as_bytes(), 4).is_some());
        assert!(decode(format!("{unenrolled}\n{row}").as_bytes(), 4).is_none());

        let second = "08080808080808080808080808080808";
        let other_sid = "S-1-5-21-1-2-3-1002";
        let reused = format!(
            "{configured}\nuser\t{other_sid}\t{second}\tOther user\nenrollment\t{second}\t{VAULT}\t{CREDENTIAL}"
        );
        assert!(decode(reused.as_bytes(), 4).is_some());
        assert!(
            decode(
                format!("{reused}\nshared-recipient\t{other_sid}\t{VAULT}").as_bytes(),
                4
            )
            .is_none()
        );
    }

    #[test]
    fn managed_directory_review_requires_unique_vault_hostname_and_domain_sid() {
        let baseline = sample();
        let row = format!("managed-directory-review\t{VAULT}\tdc.example.invalid\tS-1-5-21-1-2-3");
        let policy = decode(format!("{baseline}\n{row}").as_bytes(), 4).unwrap();
        assert_eq!(
            policy.managed_directory_reviews[&VaultId(id(VAULT).unwrap())].host,
            "dc.example.invalid"
        );
        for invalid in [
            format!("{row}\n{row}"),
            row.replace(VAULT, USER),
            row.replace("dc.example.invalid", "192.0.2.1"),
            row.replace(
                "dc.example.invalid",
                "dc.example.invalid other.example.invalid",
            ),
            row.replace("1-2-3", "1-2-3-512"),
        ] {
            assert!(decode(format!("{baseline}\n{invalid}").as_bytes(), 4).is_none());
        }
    }

    #[test]
    fn managed_document_grant_binds_exact_group_vault_resource_and_operation() {
        let baseline = sample();
        let ordinary = decode(baseline.as_bytes(), 4).unwrap();
        assert!(ordinary.managed_document_grants.is_empty());

        let record = format!("{baseline}\n{MANAGED_GRANT}");
        let parsed = decode(record.as_bytes(), 4).unwrap();
        assert_eq!(parsed.grants.len(), ordinary.grants.len());
        assert_eq!(parsed.managed_document_grants.len(), 1);
        assert_eq!(
            parsed.managed_document_grants[0].target(),
            (VaultId([4; 16]), ResourceId([7; 16]))
        );
        let metadata = MANAGED_GRANT.replace("\tview", "\tbrowse-metadata");
        let policy = decode(format!("{record}\n{metadata}").as_bytes(), 4).unwrap();
        assert_eq!(
            policy.managed_document_grants[1]
                .grant_for(PrincipalId([1; 16]))
                .operations,
            [Operation::BrowseMetadata]
        );
        for row in [
            format!("{MANAGED_GRANT}\n{MANAGED_GRANT}"),
            MANAGED_GRANT.replace("S-1-5-21-1-2-3-1100", "S-1-5-21-4-2-3-1100"),
            MANAGED_GRANT.replace("S-1-5-21-1-2-3-1100", "S-1-5-21-1-2-3-01100"),
            MANAGED_GRANT.replace(VAULT, USER),
            MANAGED_GRANT.replace(RESOURCE, &"0".repeat(32)),
            MANAGED_GRANT.replace("\tview", "\tmanage-sharing"),
            MANAGED_GRANT.replace("\tview", "\trestore"),
            MANAGED_GRANT.replace("\tview", "\tdatabase-read"),
            format!("{MANAGED_GRANT}\textra"),
        ] {
            assert!(
                decode(format!("{baseline}\n{row}").as_bytes(), 4).is_none(),
                "{row}"
            );
        }
    }

    #[test]
    fn managed_audit_policy_binds_receiver_and_rejects_manual_acknowledgment() {
        let vault = VaultId([4; 16]);
        let prefix = sample();
        let receiver = format!(
            "audit-receiver\t{VAULT}\tAudit.Example.invalid\t5432\tjournal\t{POSTGRES_TEST_CA}\tvault_uploader\tD:\\Secrets\\Audit"
        );
        let import = format!("audit-login-import\t{VAULT}\tE:\\Intake\\audit.bin");
        let schedule = format!("audit-schedule\t{VAULT}");
        let zeros = "00".repeat(32);
        let digest = "bc".repeat(32);
        let delivery = format!(
            "audit-deliver\t{VAULT}\tD:\\Audit\\segment.mxda\t0\t{zeros}\t1\t{digest}\t{digest}"
        );
        let full = format!("{prefix}\n{receiver}\n{import}\n{delivery}\n{schedule}");
        let original = decode(full.as_bytes(), 4).unwrap();
        let paths = &original.vaults[&vault];
        let configuration = paths.audit_receiver.as_ref().unwrap();
        assert_eq!(configuration.host, "audit.example.invalid");
        assert_eq!(
            configuration.login.import_source.as_deref(),
            Some(std::path::Path::new(r"E:\Intake\audit.bin"))
        );
        assert!(paths.audit_acknowledgment.as_ref().unwrap().managed);
        assert!(paths.audit_scheduled);
        let context = configuration.credential_context(vault);
        assert_ne!(context, configuration.credential_context(VaultId([5; 16])));
        for modified in [
            full.replace("Audit.Example.invalid", "other.example.invalid"),
            full.replace("\t5432\t", "\t5433\t"),
            full.replace("\tjournal\t", "\tother_journal\t"),
            full.replace("vault_uploader", "other_uploader"),
        ] {
            let policy = decode(modified.as_bytes(), 4).unwrap();
            let altered = policy.vaults[&vault].audit_receiver.as_ref().unwrap();
            assert_ne!(context, altered.credential_context(vault));
        }
        for invalid in [
            full.replace("audit-deliver", "audit-ack"),
            full.replace("\t5432\t", "\t0\t"),
            full.replace(POSTGRES_TEST_CA, "c3ludGhldGlj"),
            full.replace("vault_uploader", "UPLOADER"),
            full.replace(r"E:\Intake\audit.bin", r"d:\secrets\AUDIT"),
            format!("{full}\n{import}"),
            format!("{full}\n{receiver}"),
            format!("{full}\n{schedule}"),
            format!("{prefix}\n{import}"),
            format!("{prefix}\n{delivery}"),
            format!("{prefix}\n{schedule}"),
        ] {
            assert!(decode(invalid.as_bytes(), 4).is_none());
        }
    }

    #[test]
    fn audit_maintenance_binds_protected_paths_and_an_explicit_receipt() {
        let prefix = sample();
        let export = format!("audit-export\t{VAULT}\tD:\\Audit\\segment\tE:\\Receipt\\segment.tsv");
        let genesis = "00".repeat(32);
        let through = "11".repeat(32);
        let checksum = "22".repeat(32);
        let acknowledgment = format!(
            "audit-ack\t{VAULT}\tD:\\Review\\segment\t0\t{genesis}\t23\t{through}\t{checksum}"
        );
        let export_only = decode(format!("{prefix}\n{export}").as_bytes(), 4).unwrap();
        let paths = &export_only.vaults[&VaultId([4; 16])];
        let target = paths.audit_export.as_ref().unwrap();
        assert_eq!(target.archive, std::path::Path::new(r"D:\Audit\segment"));
        assert_eq!(
            target.receipt,
            std::path::Path::new(r"E:\Receipt\segment.tsv")
        );
        assert!(paths.audit_acknowledgment.is_none());
        let ack_only = decode(format!("{prefix}\n{acknowledgment}").as_bytes(), 4).unwrap();
        let paths = &ack_only.vaults[&VaultId([4; 16])];
        assert!(paths.audit_export.is_none());
        let verified = paths.audit_acknowledgment.as_ref().unwrap();
        assert_eq!(verified.archive, std::path::Path::new(r"D:\Review\segment"));
        assert_eq!(verified.receipt.previous, AuditCheckpoint::default());
        assert_eq!(
            verified.receipt.through,
            AuditCheckpoint {
                sequence: 23,
                digest: [0x11; 32],
            }
        );
        assert_eq!(verified.receipt.sha256, [0x22; 32]);
        for invalid in [
            format!("{export}\n{export}"),
            format!("{acknowledgment}\n{acknowledgment}"),
            format!("{acknowledgment}\textra"),
            export.replace(r"E:\Receipt\segment.tsv", r"d:\audit\SEGMENT"),
            acknowledgment.replace(r"D:\Review\segment", r"D:\Review\..\segment"),
            acknowledgment.replace(&genesis, &through),
            acknowledgment.replace("\t0\t", "\t-1\t"),
            acknowledgment.replace("\t23\t", "\t0\t"),
            acknowledgment.replace(&checksum, "22"),
            acknowledgment.replace(VAULT, USER),
        ] {
            assert!(decode(format!("{prefix}\n{invalid}").as_bytes(), 4).is_none());
        }
    }

    #[test]
    fn sqlserver_policy_rejects_unscoped_grants_and_shared_operation_logins() {
        use vault_protocol::database::Access;

        let connector = "08080808080808080808080808080808";
        let generation = "09090909090909090909090909090909";
        let collection = "10101010101010101010101010101010";
        let base = sample().replace("\tview", "\tdatabase-read");
        let checksum = "ab".repeat(32);
        let binding = format!(
            "{base}\nregistration\t{VAULT}\tLocal vault\tvault.example.invalid\t{generation}\tMAMCAQA=\n\
             database-connector\t{connector}\tReport connector\tC:\\Apps\\report.exe\t{checksum}\n\
             sqlserver-database\t{VAULT}\t{RESOURCE}\t{collection}\t{generation}\t{connector}\tReport\tSQL.Example.invalid\t1433\ttenant_reports\n\
             sqlserver-login\t{VAULT}\t{RESOURCE}\tread\tVaultReader\tD:\\Secrets\\reader"
        );
        let create = format!(
            "sqlserver-login\t{VAULT}\t{RESOURCE}\tcreate\tVaultCreator\tD:\\Secrets\\creator"
        );
        let grant = format!("grant\t{USER}\t{VAULT}\t{RESOURCE}\tdatabase-create");
        let recovery =
            format!("recovery-recipient\t{VAULT}\t{USER}\t{USER}\t{connector}\t{generation}");
        let setup = format!("sqlserver-setup\t{USER}\t{VAULT}\t{RESOURCE}");
        let configured = format!("{binding}\n{create}\n{grant}\n{recovery}\n{setup}");
        let policy = decode(configured.as_bytes(), 4).unwrap();
        let paths = &policy.vaults[&VaultId([4; 16])];
        let server = &paths.sql_server[&ResourceId([7; 16])];
        assert_eq!(server.host, "sql.example.invalid");
        assert!(server.login(Access::Read).is_some());
        assert!(server.login(Access::Create).is_some());
        assert!(server.login(Access::Update).is_none());
        assert!(server.login(Access::Write).is_none());
        assert_eq!(
            paths.sql_server_setups[&[16; 16]].destination,
            server.destination_binding()
        );
        let backup = format!(
            "sqlserver-login\t{VAULT}\t{RESOURCE}\tbackup\tBackupLogin\tD:\\Secrets\\backup"
        );
        let backup_grant = format!("grant\t{USER}\t{VAULT}\t{RESOURCE}\tdatabase-backup");
        assert!(
            decode(
                format!("{configured}\n{backup}\n{backup_grant}").as_bytes(),
                4
            )
            .is_none()
        );
        let control = format!("sqlserver-recovery-control\t{VAULT}\t{RESOURCE}\tcontrol_db");
        assert!(
            decode(
                format!("{configured}\n{backup}\n{backup_grant}\n{control}").as_bytes(),
                4
            )
            .is_some()
        );
        for invalid in [
            format!("{binding}\n{grant}"),
            configured.replace("VaultCreator", "vaultreader"),
            configured.replace("database-create", "database-write"),
            configured.replace(
                "SQL.Example.invalid",
                "sql.example.invalid;Encrypt=Optional",
            ),
        ] {
            assert!(decode(invalid.as_bytes(), 4).is_none());
        }
    }

    #[test]
    fn postgres_policy_scopes_destination_login_and_secret_source() {
        use vault_protocol::database::Access;

        let connector = "08080808080808080808080808080808";
        let generation = "09090909090909090909090909090909";
        let collection = "10101010101010101010101010101010";
        let ca = POSTGRES_TEST_CA;
        let base = sample().replace("\tview", "\tdatabase-read");
        let checksum = "ab".repeat(32);
        let binding = format!(
            "{base}\nregistration\t{VAULT}\tLocal vault\tvault.example.invalid\t{generation}\tMAMCAQA=\n\
             database-connector\t{connector}\tReport connector\tC:\\Apps\\report.exe\t{checksum}\n\
             postgres-database\t{VAULT}\t{RESOURCE}\t{collection}\t{generation}\t{connector}\tReport\tPG.Example.invalid\t5432\ttenant_reports\t{ca}\n\
             postgres-login\t{VAULT}\t{RESOURCE}\tread\tvault_report_reader\tD:\\Secrets\\reader\n\
             postgres-secret-import\t{VAULT}\t{RESOURCE}\tread\tD:\\Intake\\reader.bin\n\
             postgres-login\t{VAULT}\t{RESOURCE}\tbackup\tvault_report_backup\tD:\\Secrets\\backup\n\
             postgres-secret-import\t{VAULT}\t{RESOURCE}\tbackup\tD:\\Intake\\backup.bin"
        );
        let recovery =
            format!("recovery-recipient\t{VAULT}\t{USER}\t{USER}\t{connector}\t{generation}");
        let setup = format!("postgres-setup\t{USER}\t{VAULT}\t{RESOURCE}");
        let full = format!("{binding}\n{recovery}\n{setup}");
        let configured = decode(full.as_bytes(), 4).unwrap();
        assert!(decode(format!("{full}\n{MANAGED_GRANT}").as_bytes(), 4).is_none());
        let vault = &configured.vaults[&VaultId([4; 16])];
        let setup_binding = &vault.postgres_setups[&[16; 16]];
        let server = &vault.postgres[&ResourceId([7; 16])];
        assert_eq!(setup_binding.scope().collection, server.database.collection);
        assert_eq!(setup_binding.scope().credential, [6; 16]);
        assert_eq!(setup_binding.scope().recovery.record_id, [8; 16]);
        assert_eq!(setup_binding.destination, server.destination_binding());
        let destination = server
            .destination_binding()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let checkpoint = "ab".repeat(32);
        let restore = format!(
            "vault-restore\t{VAULT}\tD:\\Backup\\vault\tD:\\Restore\\vault\t{checkpoint}\t{RESOURCE}\t{COLLECTION}\t{generation}\tE:\\Packages\\vault.mxrec\tF:\\Unlock\\vault.bin"
        );
        let review = format!("restore-review\t{VAULT}\t{checkpoint}");
        let restore_login = format!(
            "postgres-login\t{VAULT}\t{RESOURCE}\trestore\tvault_report_restore\tD:\\Secrets\\restore"
        );
        let target = format!("restore-postgres\t{VAULT}\t{RESOURCE}\t{destination}");
        let restore_key = format!(
            "restore-collection-key\t{VAULT}\t{collection}\t{generation}\t{USER}\tE:\\Packages\\server.mxrec\tF:\\Unlock\\server.bin"
        );
        let restore_policy =
            format!("{full}\n{restore}\n{review}\n{restore_login}\n{target}\n{restore_key}");
        let decoded = decode(restore_policy.as_bytes(), 4).unwrap();
        let vault = &decoded.vaults[&VaultId([4; 16])];
        let restore = vault.restore.as_ref().unwrap();
        assert_eq!(
            restore.postgres_targets,
            BTreeSet::from([ResourceId([7; 16])])
        );
        assert!(restore.collection_keys.contains_key(&([16; 16], [9; 16])));
        let config = &vault.postgres[&ResourceId([7; 16])];
        let login = config.scoped_login(LoginScope::Restore).unwrap();
        assert_ne!(
            config.credential_context(LoginScope::Restore, login),
            config.credential_context(LoginScope::Backup, login)
        );
        for invalid in [
            restore_policy.replace(&destination, &"ff".repeat(32)),
            restore_policy.replace("PG.Example.invalid", "other.example.invalid"),
            restore_policy.replace("\t5432\t", "\t5433\t"),
            restore_policy.replace(&restore_login, ""),
            restore_policy.replace("vault_report_restore", "vault_report_backup"),
            restore_policy.replace("\tdatabase-read", "\tdatabase-restore"),
            restore_policy.replace(&restore_key, &restore_key.replace(generation, connector)),
            format!("{restore_policy}\n{target}"),
        ] {
            assert!(decode(invalid.as_bytes(), 4).is_none());
        }
        assert!(decode(format!("{binding}\n{setup}").as_bytes(), 4).is_none());
        assert!(decode(format!("{full}\n{setup}").as_bytes(), 4).is_none());
        assert!(decode(full.replace("postgres-setup", "sqlite-setup").as_bytes(), 4).is_none());
        let changed = decode(full.replace("\t5432\t", "\t5433\t").as_bytes(), 4).unwrap();
        assert_ne!(
            changed.vaults[&VaultId([4; 16])].postgres_setups[&[16; 16]].scope(),
            setup_binding.scope(),
        );
        let mut parsed = decode(binding.as_bytes(), 4).unwrap();
        let server = parsed
            .vaults
            .get_mut(&VaultId([4; 16]))
            .unwrap()
            .postgres
            .get_mut(&ResourceId([7; 16]))
            .unwrap();
        let login = server.login(Access::Read).unwrap();
        let backup = server.scoped_login(LoginScope::Backup).unwrap();
        assert_eq!(backup.user, "vault_report_backup");
        assert_eq!(
            backup.import_source.as_deref(),
            Some(std::path::Path::new(r"D:\Intake\backup.bin"))
        );
        assert_eq!(server.host, "pg.example.invalid");
        assert_eq!(server.port, 5432);
        assert_eq!(server.database.collection.collection, [16; 16]);
        assert_eq!(server.name, "tenant_reports");
        assert_eq!(login.user, "vault_report_reader");
        assert_eq!(
            login.credential_directory,
            PathBuf::from(r"D:\Secrets\reader")
        );
        assert_eq!(
            login.import_source.as_deref(),
            Some(std::path::Path::new(r"D:\Intake\reader.bin"))
        );
        assert!(server.login(Access::Write).is_none());
        assert!(server.login(Access::ReadWrite).is_none());
        let read_scope = LoginScope::Connector(Access::Read);
        let context = server.credential_context(read_scope, login);
        assert_ne!(
            context,
            server.credential_context(LoginScope::Connector(Access::Write), login)
        );
        assert_ne!(
            context,
            server.credential_context(LoginScope::Backup, login)
        );
        assert_ne!(
            server.credential_context(LoginScope::Backup, backup),
            server.credential_context(read_scope, backup)
        );
        server.port = 5433;
        assert_ne!(
            context,
            server.credential_context(read_scope, server.login(Access::Read).unwrap())
        );
        server.port = 5432;
        server.trusted_ca_der[0] ^= 1;
        assert_ne!(
            context,
            server.credential_context(read_scope, server.login(Access::Read).unwrap())
        );
        for invalid in [
            binding.replace("PG.Example.invalid", "/tmp/pg.sock"),
            binding.replace("\t5432\t", "\t0\t"),
            binding.replace("tenant_reports", "tenant;reports"),
            binding.replace(ca, "MAMCAQA="),
            binding.replace(ca, &format!("{ca}\textra")),
            binding.replace("\tdatabase-read", "\tview"),
            binding.replace("\tdatabase-read", "\texport"),
            binding.replace("\tdatabase-read", "\tdatabase-backup"),
            binding.replace("vault_report_backup", "vault_report_reader"),
            binding.replace(r"D:\Secrets\backup", r"d:\secrets\READER"),
            binding.replace(r"D:\Intake\backup.bin", r"d:\intake\READER.BIN"),
            binding.replace(
                "\tread\tvault_report_reader",
                "\toperator\tvault_report_reader",
            ),
            format!("{binding}\ncollection\t{VAULT}\t{collection}\tC:\\Vault\\Alias.db"),
            format!(
                "{binding}\npostgres-login\t{VAULT}\t{RESOURCE}\twrite\tvault_report_reader\tD:\\Secrets\\writer"
            ),
            format!(
                "{binding}\npostgres-login\t{VAULT}\t{RESOURCE}\twrite\tvault_report_writer\td:\\secrets\\READER"
            ),
            format!(
                "{binding}\npostgres-secret-import\t{VAULT}\t{RESOURCE}\tread\tD:\\Intake\\reader2.bin"
            ),
        ] {
            assert!(decode(invalid.as_bytes(), 4).is_none());
        }
    }

    #[test]
    fn database_policy_separates_connector_collection_and_operation() {
        let connector = "08080808080808080808080808080808";
        let generation = "09090909090909090909090909090909";
        let other = "0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a";
        let image_bytes = b"synthetic connector image";
        let checksum = "6b6547fd394112d68f1eac66eaa07525c7cef9598bce945c438abe9b13dbd805";
        let configured = format!(
            "database-connector\t{connector}\tReport connector\tC:\\Apps\\report.exe\t{checksum}"
        );
        let database = format!(
            "sqlite-database\t{VAULT}\t{RESOURCE}\t{COLLECTION}\t{generation}\t{connector}\tQuarterly report"
        );
        let registration = format!(
            "registration\t{VAULT}\tLocal vault\tvault.example.invalid\t{generation}\tMAMCAQA="
        );
        let setup = sample().replace("\tview", "\tdatabase-read");
        let complete = format!("{setup}\n{registration}\n{configured}\n{database}");
        let parsed = decode(complete.as_bytes(), 4).unwrap();
        assert!(decode(format!("{complete}\n{MANAGED_GRANT}").as_bytes(), 4).is_none());
        let vault = VaultId([4; 16]);
        let route = &parsed.vaults[&vault].databases[&ResourceId([7; 16])];
        assert_eq!(
            route.collection,
            CollectionIdentity {
                vault,
                collection: [5; 16],
                key_id: [9; 16]
            }
        );
        assert_eq!(route.label, "Quarterly report");
        let bound = &parsed.database_connectors[&route.connector];
        assert_eq!(bound.profile, ProfileId([8; 16]));
        assert_eq!(bound.executable, PathBuf::from(r"C:\Apps\report.exe"));
        assert_eq!(bound.label, "Report connector");
        assert_eq!(bound.sha256, hex_bytes(checksum).unwrap());
        assert!(bound.matches_image(image_bytes.as_slice()).unwrap());
        assert!(
            !bound
                .matches_image(b"modified connector image".as_slice())
                .unwrap()
        );
        assert_eq!(parsed.grants[0].operations, [Operation::DatabaseRead]);
        let write = format!("{complete}\ngrant\t{USER}\t{VAULT}\t{RESOURCE}\tdatabase-write");
        assert!(decode(write.as_bytes(), 4).is_some());
        assert!(decode(setup.as_bytes(), 4).is_none());

        let recovery =
            format!("recovery-recipient\t{VAULT}\t{USER}\t{USER}\t{other}\t{generation}");
        let initializer = format!("sqlite-setup\t{USER}\t{VAULT}\t{RESOURCE}");
        let with_initializer = format!("{complete}\n{recovery}\n{initializer}");
        let parsed = decode(with_initializer.as_bytes(), 4).unwrap();
        let setup_binding = &parsed.vaults[&vault].database_setups[&[5; 16]];
        assert_eq!(setup_binding.operator, PrincipalId([3; 16]));
        assert_eq!(setup_binding.scope().collection, route.collection);
        assert_eq!(setup_binding.scope().credential, [6; 16]);
        assert_eq!(setup_binding.scope().recovery.record_id, [10; 16]);
        for invalid in [
            format!("{complete}\n{initializer}"),
            format!("{complete}\n{initializer}\n{recovery}"),
            format!("{with_initializer}\n{initializer}"),
            with_initializer.replace(&initializer, &initializer.replace(RESOURCE, other)),
        ] {
            assert!(decode(invalid.as_bytes(), 4).is_none());
        }
        let alias = format!("collection\t{VAULT}\t{other}\tc:\\vault\\store.DB");
        let recipient = format!(
            "user\tS-1-5-21-1-2-3-1002\t{other}\tRecipient\nenrollment\t{other}\t{VAULT}\t{generation}"
        );
        let share = format!("local-share\t{USER}\t{other}\t{VAULT}\t{RESOURCE}\tview");
        for invalid in [
            complete.replace("\tdatabase-read", "\tedit"),
            complete.replace("\tdatabase-read", "\tdatabase-admin"),
            complete.replace(checksum, &"00".repeat(32)),
            complete
                .replace(&configured, &configured.replace(connector, EDITOR))
                .replace(&database, &database.replace(connector, EDITOR)),
            complete.replace(r"C:\Apps\report.exe", r"c:\apps\VAULT-EDITOR.exe"),
            complete.replace(&database, &database.replace(connector, other)),
            complete.replace(&database, &database.replace(COLLECTION, other)),
            format!("{setup}\n{configured}\n{database}"),
            format!("{complete}\n{database}"),
            format!("{complete}\n{alias}"),
            format!("{complete}\n{recipient}\n{share}"),
            format!("{complete}\n{}", database.replace(RESOURCE, other)),
            format!("{complete}\ngrant\t{USER}\t{VAULT}\t{RESOURCE}\tview"),
        ] {
            assert!(decode(invalid.as_bytes(), 4).is_none(), "{invalid}");
        }
    }

    #[test]
    fn protected_registration_policy_binds_one_model_and_root_to_the_vault() {
        const MODEL: &str = "08080808080808080808080808080808";
        const RP: &str = "vault.example.invalid";
        // Only a DER envelope is needed to exercise the portable TSV parser.
        const DER: &str = "MAMCAQA=";
        let policy = sample();
        assert!(
            decode(policy.as_bytes(), 4).unwrap().vaults[&VaultId([4; 16])]
                .registration
                .is_none()
        );
        let row = format!("registration\t{VAULT}\tLocal vault\t{RP}\t{MODEL}\t{DER}");
        let configured = format!("{policy}\n{row}");
        let parsed = decode(configured.as_bytes(), 4).unwrap();
        let model = parsed.vaults[&VaultId([4; 16])]
            .registration
            .as_ref()
            .unwrap();
        assert_eq!(model.label(), "Local vault");
        assert_eq!(model.rp_id(), RP);
        assert_eq!(model.aaguid(), [8; 16]);
        assert_eq!(model.root_der(), &[0x30, 3, 2, 1, 0]);
        assert!(model.intermediates().is_empty());
        let intermediate = format!("registration-intermediate\t{VAULT}\tMAMCAQE=");
        let with_intermediate = format!("{configured}\n{intermediate}");
        let parsed = decode(with_intermediate.as_bytes(), 4).unwrap();
        let model = parsed.vaults[&VaultId([4; 16])]
            .registration
            .as_ref()
            .unwrap();
        assert_eq!(model.intermediates(), &[vec![0x30, 3, 2, 1, 1]]);
        for invalid in [
            format!("{policy}\n{intermediate}"),
            format!("{with_intermediate}\n{intermediate}"),
            format!("{configured}\n{}", intermediate.replace("MAMCAQE=", DER)),
            format!("{configured}\n{}", intermediate.replace("MAMCAQE=", "YWJj")),
        ] {
            assert!(decode(invalid.as_bytes(), 4).is_none());
        }

        for invalid in [
            row.replace(VAULT, "09090909090909090909090909090909"),
            row.replace(MODEL, "00000000000000000000000000000000"),
            row.replace(RP, "https://vault.example.invalid"),
            row.replace(DER, "YWJj"),
            row.replace(DER, "MAMCAQAA"), // Trailing byte after DER sequence.
            row.replace(DER, "MAMCAQA"),
            row.replace(DER, &"AAAA".repeat(MAX_ROOT_BYTES)),
            format!("{row}\textra"),
            format!("{row}\n{row}"),
        ] {
            assert!(decode(format!("{policy}\n{invalid}").as_bytes(), 4).is_none());
        }
    }

    #[test]
    fn installed_release_digest_record_has_exact_roles_and_version() {
        let mut record = [0u8; RELEASE_DIGEST_BYTES];
        record[..8].copy_from_slice(b"MXAPP\x01\0\0");
        record[8..40].fill(0x12);
        record[40..].fill(0x34);
        assert_eq!(
            decode_release_digests(&record),
            Some(ApplicationDigests {
                editor: Some([0x12; 32]),
                prompt: [0x34; 32]
            })
        );
        assert!(decode_release_digests(&record[..71]).is_none());
        assert!(decode_release_digests(&[record.as_slice(), &[0]].concat()).is_none());
        let mut unknown = record;
        unknown[5] += 1;
        assert!(decode_release_digests(&unknown).is_none());
        let mut policy = decode(sample().as_bytes(), 4).unwrap();
        let editor = policy.reference_editor.as_ref().unwrap().0.path.clone();
        let prompt = policy.prompt.path.clone();
        assert!(
            policy
                .bind_release_digests(&prompt, &editor, &record)
                .is_none()
        );
        policy
            .bind_release_digests(&editor, &prompt, &record)
            .unwrap();
        let mut changed = record;
        changed[8] += 1;
        assert!(
            policy
                .bind_release_digests(&editor, &prompt, &changed)
                .is_none()
        );
        record[40..].fill(0);
        assert!(decode_release_digests(&record).is_none());
    }

    #[test]
    fn document_profile_can_target_an_exact_local_collection_generation() {
        let external = "08080808080808080808080808080808";
        let generation = "09090909090909090909090909090909";
        let image = format!(
            "document-profile\t{external}\tReview tool\tD:\\Apps\\review.exe\t{}\t{}\tview\tbroker-read-handle-v1",
            "12".repeat(32),
            "ab".repeat(32)
        );
        let collection =
            format!("document-profile-collection\t{external}\t{VAULT}\t{COLLECTION}\t{generation}");
        let base = sample();
        let policy = decode(format!("{base}\n{image}\n{collection}").as_bytes(), 4).unwrap();
        let profile = &policy.document_profiles[&ProfileId([8; 16])];
        assert!(profile.resources.is_empty());
        assert_eq!(
            profile.collections,
            vec![CollectionIdentity {
                vault: VaultId(id(VAULT).unwrap()),
                collection: id(COLLECTION).unwrap(),
                key_id: [9; 16],
            }]
        );
        assert!(
            decode(
                format!("{base}\n{image}\n{collection}\n{collection}").as_bytes(),
                4
            )
            .is_none()
        );
        let unknown = collection.replace(COLLECTION, "19191919191919191919191919191919");
        assert!(decode(format!("{base}\n{image}\n{unknown}").as_bytes(), 4).is_none());
    }

    #[test]
    fn collection_metadata_requires_the_release_bound_desktop() {
        let base = sample()
            .lines()
            .filter(|line| !line.starts_with("editor\t"))
            .collect::<Vec<_>>()
            .join("\n");
        let profile = "08080808080808080808080808080808";
        let desktop = r"C:\Apps\vault-desktop.exe";
        let image = format!(
            "document-profile\t{profile}\tProtected desktop\t{desktop}\trelease\trelease\tmetadata\tbroker-ipc-v1"
        );
        let collection = format!(
            "document-profile-collection\t{profile}\t{VAULT}\t{COLLECTION}\t09090909090909090909090909090909"
        );
        let record = format!("{base}\n{image}\n{collection}");
        let mut policy = decode(record.as_bytes(), 4).unwrap();
        let mut digests = [42; RELEASE_CLIENT_DIGEST_BYTES];
        digests[..8].copy_from_slice(b"MXCL\x01\0\0\0");
        let connector = Path::new(r"C:\Apps\vault-sqlite-connector.exe");
        assert!(
            policy
                .bind_release_client_digests(
                    Path::new(r"D:\Other\vault-desktop.exe"),
                    connector,
                    &digests
                )
                .is_none()
        );
        assert_eq!(policy.release_desktop_digest, None);
        assert!(
            policy
                .bind_release_client_digests(Path::new(desktop), connector, &digests)
                .is_some()
        );
        assert_eq!(policy.release_desktop_digest, Some([42; 32]));
        #[cfg(windows)]
        {
            let profile = policy
                .document_profiles
                .get_mut(&ProfileId([8; 16]))
                .unwrap();
            assert!(profile.permits_release_browser_launch());
            profile.allow_view = true;
            assert!(!profile.permits_release_browser_launch());
            profile.allow_view = false;
            profile.launch_arguments.push("--unreviewed".to_owned());
            assert!(!profile.permits_release_browser_launch());
        }
        let pinned = record.replace(
            "release\trelease",
            &format!("{}\t{}", "ab".repeat(32), "cd".repeat(32)),
        );
        assert!(decode(pinned.as_bytes(), 4).is_none());
    }

    #[test]
    fn export_stage_policy_accepts_only_distinct_local_directory_paths() {
        let base = sample();
        let row = "export-stage\tD:\\MexasafeExport";
        let configured = format!("{base}\n{row}");
        let policy = decode(configured.as_bytes(), 4).unwrap();
        assert_eq!(
            policy.export_stage_directories,
            BTreeSet::from([PathBuf::from(r"D:\MexasafeExport")])
        );
        assert!(decode(format!("{configured}\n{row}").as_bytes(), 4).is_none());
        assert!(
            decode(
                format!("{base}\nexport-stage\t\\\\host\\share").as_bytes(),
                4
            )
            .is_none()
        );
    }

    #[test]
    fn protected_folder_program_rows_require_distinct_local_executables_and_signers() {
        let base = sample();
        assert!(
            decode(base.as_bytes(), 4)
                .unwrap()
                .protected_folder_programs
                .is_empty()
        );
        let path = r"C:\Windows\explorer.exe";
        let signer = "ab".repeat(32);
        let row = format!("protected-folder-program\t{path}\t{signer}");
        let configured = format!("{base}\n{row}");
        let policy = decode(configured.as_bytes(), 4).unwrap();
        let program = &policy.protected_folder_programs[&path.to_ascii_lowercase()];
        assert_eq!(program.path, PathBuf::from(path));
        assert_eq!(program.signer_sha256, [0xab; 32]);

        let duplicate = format!(
            "protected-folder-program\t{}\t{}",
            path.to_ascii_uppercase(),
            "cd".repeat(32)
        );
        assert!(decode(format!("{configured}\n{duplicate}").as_bytes(), 4).is_none());

        for invalid in [
            row.replace(path, r"\\server\share\explorer.exe"),
            row.replace(path, r"C:\Windows\..\explorer.exe"),
            row.replace(path, r"C:\Windows\explorer.dll"),
            row.replace(&signer, &"00".repeat(32)),
            row.replace(&signer, "Microsoft"),
            format!("{row}\textra"),
        ] {
            assert!(
                decode(format!("{base}\n{invalid}").as_bytes(), 4).is_none(),
                "{invalid}"
            );
        }
    }

    #[test]
    fn policy_without_reference_editor_binds_only_the_approval_image() {
        let base = sample()
            .lines()
            .filter(|line| !line.starts_with("editor\t"))
            .collect::<Vec<_>>()
            .join("\n");
        let external = "08080808080808080808080808080808";
        let image = format!(
            "document-profile\t{external}\tReview tool\tD:\\Apps\\review.exe\t{}\t{}\tview",
            "12".repeat(32),
            "ab".repeat(32),
        );
        let scope = format!("document-profile-resource\t{external}\t{VAULT}\t{RESOURCE}");
        let configured = format!("{base}\n{image}\n{scope}");
        let mut policy = decode(configured.as_bytes(), 4).unwrap();
        assert!(policy.reference_editor.is_none());
        assert!(policy.document_profiles.contains_key(&ProfileId([8; 16])));
        let prompt = policy.prompt.path.clone();
        let editor = PathBuf::from(r"C:\Apps\vault-editor.exe");
        let mut record = [0; RELEASE_DIGEST_BYTES];
        record[..8].copy_from_slice(b"MXAPP\x02\0\0");
        record[40..].fill(0xab);
        let mut wrong_layout = record;
        wrong_layout[8] = 1;
        assert!(decode_release_digests(&wrong_layout).is_none());
        assert!(
            policy
                .bind_release_digests(&editor, &editor, &record)
                .is_none()
        );
        assert!(
            decode(sample().as_bytes(), 4)
                .unwrap()
                .bind_release_digests(&editor, &prompt, &record)
                .is_none()
        );
        let manual = format!(
            "approval-digest\t{}\napproval-publisher\t{}",
            "ab".repeat(32),
            "cd".repeat(32)
        );
        let mut pinned = decode(format!("{configured}\n{manual}").as_bytes(), 4).unwrap();
        assert_eq!(
            pinned.application_publishers.as_ref().unwrap().prompt,
            [0xcd; 32]
        );
        let mut wrong_digest = record;
        wrong_digest[40] = 1;
        assert!(
            pinned
                .bind_release_digests(&editor, &prompt, &wrong_digest)
                .is_none()
        );
        policy
            .bind_release_digests(&editor, &prompt, &record)
            .unwrap();
        assert_eq!(
            policy.application_digests,
            Some(ApplicationDigests {
                editor: None,
                prompt: [0xab; 32]
            })
        );
        assert!(decode(format!("{}\n{manual}", sample()).as_bytes(), 4).is_none());
        assert!(decode(configured.replace(external, &"ff".repeat(16)).as_bytes(), 4).is_none());
    }

    #[test]
    fn application_digests_require_two_distinct_role_fields() {
        let base = sample();
        assert!(
            decode(base.as_bytes(), 4)
                .unwrap()
                .application_digests
                .is_none()
        );
        let editor = "12".repeat(32);
        let prompt = "ab".repeat(32);
        let row = format!("application-digests\t{editor}\t{prompt}");
        let policy = decode(format!("{base}\n{row}").as_bytes(), 4).unwrap();
        let pins = policy.application_digests.unwrap();
        assert_eq!(pins.editor, Some([0x12; 32]));
        assert_eq!(pins.prompt, [0xab; 32]);
        for invalid in [
            format!("application-digests\t{editor}"),
            row.replace(&editor, &"00".repeat(32)),
            row.replace(&prompt, "ab"),
            format!("{row}\n{row}"),
        ] {
            assert!(decode(format!("{base}\n{invalid}").as_bytes(), 4).is_none());
        }
    }

    #[test]
    fn release_client_digests_bind_only_opted_in_installed_roles() {
        let base = sample()
            .lines()
            .filter(|line| !line.starts_with("editor\t"))
            .collect::<Vec<_>>()
            .join("\n");
        let desktop = Path::new(r"C:\Apps\vault-desktop.exe");
        let connector = Path::new(r"C:\Apps\vault-sqlite-connector.exe");
        let metadata = "08".repeat(16);
        let database = "09".repeat(16);
        let external = "0a".repeat(16);
        let text = format!(
            "{base}\ndocument-profile\t{metadata}\tMetadata\t{}\trelease\trelease\tmetadata\tbroker-ipc-v1\n\
            document-profile-resource\t{metadata}\t{VAULT}\t{RESOURCE}\n\
            database-connector\t{database}\tDatabase\t{}\trelease\n\
            document-profile\t{external}\tReview tool\tD:\\Apps\\review.exe\t{}\t{}\tview\tbroker-ipc-v1\n\
            document-profile-resource\t{external}\t{VAULT}\t{RESOURCE}",
            desktop.display(),
            connector.display(),
            "ab".repeat(32),
            "cd".repeat(32)
        );
        let mut record = [0; RELEASE_CLIENT_DIGEST_BYTES];
        record[..8].copy_from_slice(b"MXCL\x01\0\0\0");
        record[8..40].fill(0x12);
        record[40..].fill(0x34);
        let mut policy = decode(text.as_bytes(), 4).unwrap();
        assert!(
            policy.document_profiles[&ProfileId([8; 16])]
                .verify_images::<()>(|_, _, _| panic!("unbound desktop must be unavailable"))
                .is_none()
        );
        assert_eq!(
            policy.database_connectors[&ProfileId([9; 16])].sha256,
            [0; 32]
        );
        policy
            .bind_release_client_digests(desktop, connector, &record)
            .unwrap();
        assert_eq!(
            policy.document_profiles[&ProfileId([8; 16])]
                .verify_images(|_, digest, publisher| { Some((digest, publisher)) }),
            Some(vec![([0x12; 32], None)])
        );
        assert_eq!(
            policy.database_connectors[&ProfileId([9; 16])].sha256,
            [0x34; 32]
        );
        assert_eq!(
            policy.document_profiles[&ProfileId([10; 16])].sha256,
            [0xab; 32]
        );
        assert_eq!(
            policy.document_profiles[&ProfileId([10; 16])].publisher,
            [0xcd; 32]
        );

        let changed = text.replace(
            "C:\\Apps\\vault-desktop.exe",
            "D:\\Other\\vault-desktop.exe",
        );
        assert!(
            decode(changed.as_bytes(), 4)
                .unwrap()
                .bind_release_client_digests(desktop, connector, &record)
                .is_none()
        );
        assert!(
            decode(
                text.replace("\tmetadata\tbroker-ipc-v1", "\tview\tbroker-ipc-v1")
                    .as_bytes(),
                4
            )
            .is_none()
        );
        assert!(
            decode(text.as_bytes(), 4)
                .unwrap()
                .bind_release_client_digests(desktop, connector, &record[..71])
                .is_none()
        );
        record[40..].fill(0);
        assert!(
            decode(text.as_bytes(), 4)
                .unwrap()
                .bind_release_client_digests(desktop, connector, &record)
                .is_none()
        );
    }

    #[test]
    fn read_handle_endpoint_requires_an_exact_view_only_application_profile() {
        let base = sample();
        let profile = "08080808080808080808080808080808";
        let digest = "12".repeat(32);
        let signer = "ab".repeat(32);
        let image = format!(
            "document-profile\t{profile}\tReview tool\tD:\\Apps\\review.exe\t{digest}\t{signer}"
        );
        let scope = format!("document-profile-resource\t{profile}\t{VAULT}\t{RESOURCE}");
        let policy = |mode| format!("{base}\n{image}\t{mode}\tbroker-read-handle-v1\n{scope}");
        let maximum = vault_protocol::document::reader::MAX_LOCAL_HANDLE_BYTES;
        let extended = |limit| {
            format!(
                "{}\ndocument-profile-transfer-limit\t{profile}\t{limit}",
                policy("view")
            )
        };
        let extended_policy = decode(extended(maximum).as_bytes(), 4).unwrap();
        assert_eq!(
            extended_policy.document_profiles[&ProfileId([8; 16])].transfer_limit(),
            maximum
        );
        assert!(decode(extended(maximum + 1).as_bytes(), 4).is_none());
        let mut configured = decode(policy("view").as_bytes(), 4).unwrap();
        let verified = configured.retain_verified_documents(
            |id, profile| {
                assert!(profile.uses_read_handle());
                Some(id)
            },
            |_| panic!("valid read handle profile removed"),
        );
        assert_eq!(verified, [ProfileId([8; 16])]);
        for mode in ["metadata", "view-edit"] {
            assert!(decode(policy(mode).as_bytes(), 4).is_none());
        }
    }

    #[test]
    fn companion_identity_requires_a_named_workspace_profile() {
        let base = sample();
        let id = "08080808080808080808080808080808";
        let policy = format!(
            "{base}\ndocument-profile\t{id}\tAdapter\tD:\\Apps\\adapter.exe\t{}\t{}\tview-edit\tbroker-named-workspace-v1\ndocument-profile-resource\t{id}\t{VAULT}\t{RESOURCE}",
            "12".repeat(32),
            "ab".repeat(32),
        );
        let profile = ProfileId([8; 16]);
        assert!(
            !decode(policy.as_bytes(), 4).unwrap().document_profiles[&profile].companion_workspace
        );
        let row = format!("document-profile-identity\t{id}\tcompanion");
        let configured = format!("{policy}\n{row}");
        let local = decode(configured.as_bytes(), 4).unwrap();
        assert!(local.document_profiles[&profile].companion_workspace);
        assert!(local.document_profiles[&profile].workspace_temp());
        let revision = local.document_profiles[&profile].review_revision;
        assert_eq!(
            local.companion_workspace_isolation(profile, revision),
            Some(AppIsolation::Strict)
        );
        assert_eq!(local.companion_workspace_isolation(profile, [0; 32]), None);
        assert_eq!(
            local.companion_workspace_isolation(ProfileId([9; 16]), revision),
            None
        );
        let helper = format!(
            "document-profile-dependency\t{id}\tD:\\Apps\\child.exe\t{}\t{}\tworkspace-helper",
            "21".repeat(32),
            "ba".repeat(32)
        );
        let parsed = decode(format!("{configured}\n{helper}").as_bytes(), 4).unwrap();
        let app = &parsed.document_profiles[&profile];
        let path = Path::new(r"D:\Apps\child.exe");
        assert!(app.is_workspace_helper(path));
        assert!(app.required_module(path).is_none());
        assert!(decode(format!("{policy}\n{helper}").as_bytes(), 4).is_none());
        assert!(
            decode(
                format!("{configured}\n{}", helper.replace("child.exe", "child.dll")).as_bytes(),
                4
            )
            .is_none()
        );
        let view = configured.replace(
            "\tview-edit\tbroker-named-workspace-v1",
            "\tview\tbroker-named-workspace-v1",
        );
        let view = decode(view.as_bytes(), 4).unwrap();
        assert!(view.document_profiles[&profile].workspace_temp());
        assert!(decode(format!("{configured}\n{row}").as_bytes(), 4).is_none());
        let contained = format!("document-profile-isolation\t{id}\tcontained");
        let contained_profile = decode(format!("{configured}\n{contained}").as_bytes(), 4).unwrap();
        assert_eq!(
            contained_profile.companion_workspace_isolation(profile, revision),
            None
        );
        assert!(contained_profile.document_profiles[&profile].companion_workspace);
        assert_eq!(
            contained_profile.document_profiles[&profile].isolation(),
            AppIsolation::Contained
        );
        assert!(decode(format!("{policy}\n{contained}\n{row}").as_bytes(), 4).is_some());
        let ipc = policy.replace("broker-named-workspace-v1", "broker-ipc-v1");
        assert!(decode(format!("{ipc}\n{row}").as_bytes(), 4).is_none());
        let network = format!("document-profile-network\t{id}\tno-capabilities");
        let signed_in = format!("document-profile-network\t{id}\tsigned-in-access");
        assert!(decode(format!("{configured}\n{network}").as_bytes(), 4).is_some());
        assert!(decode(format!("{policy}\n{contained}\n{network}").as_bytes(), 4).is_none());
        assert!(decode(format!("{policy}\n{contained}\n{signed_in}").as_bytes(), 4).is_some());
        assert!(
            decode(
                format!("{configured}\n{contained}\n{signed_in}").as_bytes(),
                4
            )
            .is_none()
        );
        assert!(decode(format!("{configured}\n{signed_in}").as_bytes(), 4).is_none());
        assert!(decode(format!("{configured}\n{network}\n{network}").as_bytes(), 4).is_none());
        let argument = format!("document-profile-arg\t{id}\t/n");
        let file = format!("document-profile-file-argument\t{id}\t1");
        let parsed = decode(format!("{policy}\n{argument}\n{file}").as_bytes(), 4).unwrap();
        assert_eq!(
            parsed.document_profiles[&profile].file_argument,
            WorkspaceFileArgument::Index(1)
        );
        assert!(decode(format!("{policy}\n{file}").as_bytes(), 4).is_none());
        assert!(decode(format!("{ipc}\n{argument}\n{file}").as_bytes(), 4).is_none());
    }

    #[test]
    fn signed_in_workspace_lease_accepts_only_its_reviewed_launch_mode() {
        let id = "08080808080808080808080808080808";
        let profile_id = ProfileId([8; 16]);
        let policy = format!(
            "{}\ndocument-profile\t{id}\tAdapter\tD:\\Apps\\adapter.exe\t{}\t{}\tview-edit\tbroker-named-workspace-v1\ndocument-profile-resource\t{id}\t{VAULT}\t{RESOURCE}",
            sample(),
            "12".repeat(32),
            "ab".repeat(32),
        );
        let isolation = format!("document-profile-isolation\t{id}\tcontained");
        let signed_in = format!("document-profile-network\t{id}\tsigned-in-access");
        let approved = decode(format!("{policy}\n{isolation}\n{signed_in}").as_bytes(), 4).unwrap();
        let revision = approved.document_profiles[&profile_id].review_revision;
        assert!(!approved.document_profiles[&profile_id].workspace_desktop_hooks);
        let hooks = format!("document-profile-workspace-desktop-hooks\t{id}\tallow");
        let reviewed = format!("{policy}\n{isolation}\n{signed_in}\n{hooks}");
        let reviewed = decode(reviewed.as_bytes(), 4).unwrap();
        let profile = &reviewed.document_profiles[&profile_id];
        assert!(profile.workspace_desktop_hooks);
        assert_ne!(profile.review_revision, revision);
        assert!(
            reviewed
                .signed_in_workspace_profile(profile_id, revision)
                .is_none()
        );
        assert!(
            reviewed
                .signed_in_workspace_profile(profile_id, profile.review_revision)
                .is_some()
        );
        for invalid in [
            format!("{policy}\n{hooks}"),
            format!("{policy}\n{isolation}\n{hooks}\n{hooks}"),
            format!("{policy}\n{isolation}\n{hooks}\ndocument-profile-identity\t{id}\tcompanion"),
            format!(
                "{}\n{isolation}\n{hooks}",
                policy.replace("broker-named-workspace-v1", "broker-ipc-v1")
            ),
        ] {
            assert!(decode(invalid.as_bytes(), 4).is_none());
        }
        assert!(
            approved
                .signed_in_workspace_profile(profile_id, revision)
                .is_some()
        );
        assert!(
            approved
                .signed_in_workspace_profile(profile_id, [0; 32])
                .is_none()
        );
        assert!(
            approved
                .signed_in_workspace_profile(ProfileId([9; 16]), revision)
                .is_none()
        );
        for other in [
            policy.clone(),
            format!("{policy}\n{isolation}\ndocument-profile-identity\t{id}\tcompanion"),
            policy.replace("broker-named-workspace-v1", "broker-ipc-v1"),
        ] {
            let other = decode(other.as_bytes(), 4).unwrap();
            let revision = other.document_profiles[&profile_id].review_revision;
            assert!(
                other
                    .signed_in_workspace_profile(profile_id, revision)
                    .is_none()
            );
        }
    }

    #[test]
    #[cfg(windows)]
    fn signed_in_workspace_scope_preserves_resource_and_collection_reviews() {
        use vault_protocol::windows::companion::SignedInWorkspaceScope;

        let profile_id = "08080808080808080808080808080808";
        let candidate = format!(
            "{}\ndocument-profile\t{profile_id}\tAdapter\tD:\\Apps\\adapter.exe\t{}\t{}\tview\tbroker-named-workspace-v1\ndocument-profile-isolation\t{profile_id}\tcontained",
            sample(),
            "12".repeat(32),
            "ab".repeat(32)
        );
        let target = SignedInWorkspaceScope {
            vault: VaultId(id(VAULT).unwrap()),
            resource: ResourceId(id(RESOURCE).unwrap()),
            collection: id(COLLECTION).unwrap(),
            generation: id(CREDENTIAL).unwrap(),
            directory: [56; 16],
            edit: false,
        };
        let by_resource = decode(
            format!("{candidate}\ndocument-profile-resource\t{profile_id}\t{VAULT}\t{RESOURCE}")
                .as_bytes(),
            4,
        )
        .unwrap();
        let profile = &by_resource.document_profiles[&ProfileId([8; 16])];
        assert!(by_resource.permits_signed_in_workspace_scope(profile, target));
        for rejected in [
            SignedInWorkspaceScope {
                resource: ResourceId([32; 16]),
                ..target
            },
            SignedInWorkspaceScope {
                collection: [32; 16],
                ..target
            },
            SignedInWorkspaceScope {
                edit: true,
                ..target
            },
        ] {
            assert!(!by_resource.permits_signed_in_workspace_scope(profile, rejected));
        }

        let by_collection = decode(
            format!("{}\ndocument-profile-collection\t{profile_id}\t{VAULT}\t{COLLECTION}\t{CREDENTIAL}",
                candidate.replace("\tview\tbroker-named-workspace-v1", "\tview-edit\tbroker-named-workspace-v1"),
            ).as_bytes(),
            4,
        ).unwrap();
        let profile = &by_collection.document_profiles[&ProfileId([8; 16])];
        let edit = SignedInWorkspaceScope {
            edit: true,
            resource: ResourceId([32; 16]),
            ..target
        };
        assert!(by_collection.permits_signed_in_workspace_scope(profile, edit));
        assert!(!by_collection.permits_signed_in_workspace_scope(
            profile,
            SignedInWorkspaceScope {
                generation: [32; 16],
                ..edit
            }
        ));
    }

    #[test]
    fn launcher_successor_requires_one_verified_companion_helper_for_the_parent_scope() {
        let parent = "08080808080808080808080808080808";
        let helper = "0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a";
        let other = "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b";
        let generation = "09090909090909090909090909090909";
        let app = |profile, name, digest: &str| {
            format!(
                "document-profile\t{profile}\t{name}\tD:\\Apps\\{name}.exe\t{}\t{}\tview-edit\tbroker-named-workspace-v1\n\
                 document-profile-identity\t{profile}\tcompanion\n\
                 document-profile-collection\t{profile}\t{VAULT}\t{COLLECTION}\t{generation}",
                digest.repeat(32),
                "ab".repeat(32),
            )
        };
        let base = format!(
            "{}\n{}\n{}",
            sample(),
            app(parent, "launcher", "12"),
            app(helper, "editor", "21")
        );
        let link = format!("document-profile-workspace-app-helper\t{parent}\t{helper}");
        let successor = format!("{base}\n{link}\tlauncher-successor");
        let parent_id = ProfileId([8; 16]);
        let helper_id = ProfileId([10; 16]);
        for registration in [
            "Fixture.Document.1",
            "{ABABABAB-1234-4321-ABCD-ABABABABABAB}",
        ] {
            let com = decode(
                format!("{base}\n{link}\tlocal-com-server\t{registration}").as_bytes(),
                4,
            )
            .unwrap();
            assert_eq!(
                com.document_profiles[&parent_id].workspace_app_helpers[&helper_id],
                WorkspaceHelperStart::LocalComServer(registration.to_owned()),
            );
        }
        let mut optional = decode(format!("{base}\n{link}").as_bytes(), 4).unwrap();
        let mut required = decode(successor.as_bytes(), 4).unwrap();
        assert_eq!(
            required.document_profiles[&parent_id].workspace_app_helpers[&helper_id],
            WorkspaceHelperStart::LauncherSuccessor
        );
        assert_ne!(
            optional.document_profiles[&parent_id].review_revision,
            required.document_profiles[&parent_id].review_revision
        );
        let verify = |id, _: &DocumentProfile| (id != helper_id).then_some(id);
        assert_eq!(
            optional.retain_verified_documents(verify, |_| {}),
            [parent_id]
        );
        assert!(
            required
                .retain_verified_documents(verify, |_| {})
                .is_empty()
        );

        for invalid in [
            format!("{base}\n{link}\tlocal-com-server\t{{ABABABAB-1234-4321-ABCD-ABABABABABAZ}}"),
            format!(
                "{successor}\n{}\ndocument-profile-workspace-app-helper\t{parent}\t{other}\tlauncher-successor",
                app(other, "other", "31")
            ),
            successor.replace(
                &format!("document-profile-identity\t{helper}\tcompanion\n"),
                "",
            ),
            successor.replace(
                &format!(
                    "document-profile-collection\t{helper}\t{VAULT}\t{COLLECTION}\t{generation}"
                ),
                &format!("document-profile-collection\t{helper}\t{VAULT}\t{COLLECTION}\t{helper}"),
            ),
            successor.replace(
                &app(helper, "editor", "21"),
                &app(helper, "editor", "21").replace("\tview-edit\t", "\tview\t"),
            ),
            format!("{successor}\ndocument-profile-resource\t{parent}\t{VAULT}\t{RESOURCE}"),
        ] {
            assert!(decode(invalid.as_bytes(), 4).is_none(), "{invalid}");
        }
    }

    #[test]
    #[cfg(all(windows, feature = "dokany-pilot", mexasafe_native_workspace))]
    fn omitted_file_argument_requires_a_reviewed_workspace_working_directory() {
        let base = sample();
        let id = "08080808080808080808080808080808";
        let profile = ProfileId([8; 16]);
        let collection = format!(
            "document-profile-collection\t{id}\t{VAULT}\t{COLLECTION}\t09090909090909090909090909090909"
        );
        let policy = format!(
            "{base}\ndocument-profile\t{id}\tAdapter\tD:\\Apps\\adapter.exe\t{}\t{}\tview-edit\tbroker-named-workspace-v1\n{collection}\ndocument-profile-identity\t{id}\tcompanion",
            "12".repeat(32),
            "ab".repeat(32),
        );
        let provider = format!("document-profile-workspace-provider\t{id}\tdokany");
        let directory = format!("document-profile-working-directory\t{id}\tworkspace");
        let omit = format!("document-profile-file-argument\t{id}\tomit");
        let numeric = format!("document-profile-file-argument\t{id}\t0");
        let eligible = format!("{policy}\n{provider}\n{directory}");
        let default = decode(eligible.as_bytes(), 4).unwrap();
        let configured = format!("{eligible}\n{omit}");
        let omitted = decode(configured.as_bytes(), 4).unwrap();
        assert_eq!(
            omitted.document_profiles[&profile].file_argument,
            WorkspaceFileArgument::Omit
        );
        assert_ne!(
            omitted.document_profiles[&profile].review_revision,
            default.document_profiles[&profile].review_revision
        );
        assert!(decode(format!("{policy}\n{provider}\n{omit}").as_bytes(), 4).is_none());
        assert!(decode(format!("{policy}\n{directory}\n{omit}").as_bytes(), 4).is_none());
        assert!(decode(format!("{configured}\n{numeric}").as_bytes(), 4).is_none());
        let identity = format!("\ndocument-profile-identity\t{id}\tcompanion");
        assert!(decode(configured.replace(&identity, "").as_bytes(), 4).is_none());
        let resource = format!("document-profile-resource\t{id}\t{VAULT}\t{RESOURCE}");
        assert!(decode(format!("{configured}\n{resource}").as_bytes(), 4).is_none());
    }

    #[test]
    fn file_type_rows_limit_which_files_an_app_lists_for() {
        let base = sample();
        let profile = "08080808080808080808080808080808";
        let policy = format!(
            "{base}\ndocument-profile\t{profile}\tEditor\tD:\\Apps\\editor.exe\t{}\t{}\tview-edit\tbroker-named-workspace-v1\ndocument-profile-resource\t{profile}\t{VAULT}\t{RESOURCE}",
            "12".repeat(32),
            "ab".repeat(32)
        );
        let any = decode(policy.as_bytes(), 4).unwrap();
        assert!(
            any.document_profiles[&ProfileId([8; 16])]
                .file_types
                .is_empty()
        );
        let typed = format!(
            "{policy}\ndocument-profile-file-type\t{profile}\t.DOCX\ndocument-profile-file-type\t{profile}\t.doc"
        );
        let parsed = decode(typed.as_bytes(), 4).unwrap();
        assert_eq!(
            parsed.document_profiles[&ProfileId([8; 16])].file_types,
            BTreeSet::from([".doc".to_owned(), ".docx".to_owned()])
        );
        for invalid in [
            format!("{typed}\ndocument-profile-file-type\t{profile}\t.docx"),
            format!("{policy}\ndocument-profile-file-type\t{profile}\tdocx"),
            format!("{policy}\ndocument-profile-file-type\t{profile}\t."),
            format!("{policy}\ndocument-profile-file-type\t{profile}\t.do cx"),
            format!(
                "{policy}\ndocument-profile-file-type\t09090909090909090909090909090909\t.docx"
            ),
        ] {
            assert!(decode(invalid.as_bytes(), 4).is_none(), "{invalid}");
        }
    }

    #[test]
    fn required_app_settings_are_typed_and_scoped_to_named_workspaces() {
        let base = sample();
        let profile = "08080808080808080808080808080808";
        let policy = format!(
            "{base}\ndocument-profile\t{profile}\tEditor\tD:\\Apps\\editor.exe\t{}\t{}\tview-edit\tbroker-named-workspace-v1\ndocument-profile-resource\t{profile}\t{VAULT}\t{RESOURCE}",
            "12".repeat(32),
            "ab".repeat(32)
        );
        let settings = format!(
            "document-profile-setting\t{profile}\tSoftware\\Policies\\Editor\\Security\tTrusted\tdword\t1\ndocument-profile-setting\t{profile}\tSoftware\\Policies\\Editor\\Options\trecovery\texpandable-string\t%TEMP%"
        );
        let configured = format!("{policy}\n{settings}");
        let parsed = decode(configured.as_bytes(), 4).unwrap();
        let required = &parsed.document_profiles[&ProfileId([8; 16])].required_settings;
        assert_eq!(required[0].expected, AppSettingValue::Dword(1));
        assert_eq!(
            required[1].expected,
            AppSettingValue::ExpandableString("%TEMP%".to_owned())
        );
        for invalid in [
            format!(
                "{configured}\n{}",
                settings.lines().next().unwrap().to_ascii_lowercase()
            ),
            configured.replace("broker-named-workspace-v1", "broker-ipc-v1"),
            configured.replace("Software\\Policies\\Editor", "Software\\Editor"),
            configured.replace("Trusted\tdword\t1", "Trusted\tdword\t4294967296"),
        ] {
            assert!(decode(invalid.as_bytes(), 4).is_none());
        }
    }

    #[test]
    fn signed_update_requires_an_exact_protected_installation_and_version_floor() {
        let base = sample();
        let profile = "08080808080808080808080808080808";
        let policy = format!(
            "{base}\ndocument-profile\t{profile}\tEditor\tD:\\Apps\\Example\\editor.exe\t{}\t{}\tview\tbroker-ipc-v1\ndocument-profile-resource\t{profile}\t{VAULT}\t{RESOURCE}",
            "12".repeat(32),
            "ab".repeat(32)
        );
        let row = format!(
            "document-profile-signed-update\t{profile}\tExample Editor\t2.14.31.8\td:\\apps\\example"
        );
        let configured = format!("{policy}\n{row}");
        let parsed = decode(configured.as_bytes(), 4).unwrap();
        let update = parsed.document_profiles[&ProfileId([8; 16])]
            .signed_update
            .as_ref()
            .unwrap();
        assert_eq!(update.product, "Example Editor");
        assert_eq!(update.minimum_version, [2, 14, 31, 8]);
        assert_eq!(update.installation, Path::new(r"d:\apps\example"));
        for invalid in [
            format!("{configured}\n{row}"),
            configured.replace(r"d:\apps\example", r"d:\apps\exam"),
            configured.replace("2.14.31.8", "2.14.31"),
            configured.replace("2.14.31.8", "2.14.31.65536"),
            configured.replace(&"ab".repeat(32), "hash-only"),
        ] {
            assert!(decode(invalid.as_bytes(), 4).is_none());
        }
    }

    #[test]
    fn named_workspace_profiles_accept_the_encrypted_stream_ceiling() {
        use vault_protocol::document::DEFAULT_LOCAL_TRANSFER_BYTES;

        let base = sample();
        let id = "08080808080808080808080808080808";
        let policy = format!(
            "{base}\ndocument-profile\t{id}\tAdapter\tD:\\Apps\\adapter.exe\t{}\t{}\tview-edit\tbroker-named-workspace-v1\ndocument-profile-resource\t{id}\t{VAULT}\t{RESOURCE}",
            "12".repeat(32),
            "ab".repeat(32),
        );
        let profile = ProfileId([8; 16]);
        assert_eq!(
            decode(policy.as_bytes(), 4).unwrap().document_profiles[&profile].transfer_limit(),
            DEFAULT_LOCAL_TRANSFER_BYTES
        );

        let with_limit =
            |limit: u64| format!("{policy}\ndocument-profile-transfer-limit\t{id}\t{limit}");
        // The policy row is a page-aligned 32-bit bound below the stream ceiling.
        let maximum = u32::MAX & !65535;
        let configured = decode(with_limit(u64::from(maximum)).as_bytes(), 4).unwrap();
        assert_eq!(
            configured.document_profiles[&profile].transfer_limit(),
            maximum
        );
        for rejected in [0, u64::from(maximum) + 1] {
            assert!(decode(with_limit(rejected).as_bytes(), 4).is_none());
        }

        let name_row = format!("document-profile-workspace-name\t{id}");
        for name in ["NoExtension", ".config", "檔案.opaque-type"] {
            let configured = decode(format!("{policy}\n{name_row}\t{name}").as_bytes(), 4).unwrap();
            assert_eq!(
                configured.document_profiles[&profile]
                    .workspace_name
                    .as_deref(),
                Some(name)
            );
        }
        for rejected in [r"folder\name", "NUL.any", "document:stream", "file."] {
            assert!(decode(format!("{policy}\n{name_row}\t{rejected}").as_bytes(), 4).is_none());
        }
        let repeated = format!("{policy}\n{name_row}\tFirst\n{name_row}\tSecond");
        assert!(decode(repeated.as_bytes(), 4).is_none());
        let wrong_endpoint = policy.replace("broker-named-workspace-v1", "broker-ipc-v1");
        assert!(
            decode(
                format!("{wrong_endpoint}\n{name_row}\tNoExtension").as_bytes(),
                4
            )
            .is_none()
        );
    }

    #[test]
    fn write_back_handle_profile_requires_explicit_local_edit_and_exact_pins() {
        let base = sample();
        let profile = "08080808080808080808080808080808";
        let policy = |mode| {
            format!(
                "{base}\ndocument-profile\t{profile}\tAdapter\tD:\\Apps\\adapter.exe\t{}\t{}\t{mode}\tbroker-read-handle-write-back-v1\ndocument-profile-resource\t{profile}\t{VAULT}\t{RESOURCE}",
                "12".repeat(32),
                "ab".repeat(32),
            )
        };
        use vault_protocol::document::{DEFAULT_LOCAL_TRANSFER_BYTES, MAX_SNAPSHOT_BYTES};

        let configured = policy("view-edit");
        let explicit =
            |limit| format!("{configured}\ndocument-profile-transfer-limit\t{profile}\t{limit}");
        for limit in [1, MAX_SNAPSHOT_BYTES] {
            let policy = decode(explicit(limit).as_bytes(), 4).unwrap();
            assert_eq!(
                policy.document_profiles[&ProfileId([8; 16])].transfer_limit(),
                limit
            );
        }
        for limit in [0, MAX_SNAPSHOT_BYTES + 1] {
            assert!(decode(explicit(limit).as_bytes(), 4).is_none());
        }
        let duplicate = format!(
            "{}\ndocument-profile-transfer-limit\t{profile}\t12",
            explicit(12)
        );
        assert!(decode(duplicate.as_bytes(), 4).is_none());
        let mut valid = decode(policy("view-edit").as_bytes(), 4).unwrap();
        let verified = valid.retain_verified_documents(
            |id, profile| {
                assert_eq!(profile.transfer_limit(), DEFAULT_LOCAL_TRANSFER_BYTES);
                assert!(profile.uses_read_handle());
                assert!(!profile.uses_shared_read_handle());
                Some(id)
            },
            |_| panic!("valid write-back profile removed"),
        );
        assert_eq!(verified, [ProfileId([8; 16])]);
        for mode in ["view", "metadata"] {
            assert!(decode(policy(mode).as_bytes(), 4).is_none());
        }
        let zero = policy("view-edit").replace(&"ab".repeat(32), &"00".repeat(32));
        assert!(decode(zero.as_bytes(), 4).is_none());

        let unsigned = policy("view-edit").replace(&"ab".repeat(32), "hash-only");
        let parsed = decode(unsigned.as_bytes(), 4).unwrap();
        let adapter = &parsed.document_profiles[&ProfileId([8; 16])];
        assert_eq!(
            adapter.verify_images(|_, digest, publisher| Some((digest, publisher))),
            Some(vec![([0x12; 32], None)])
        );
        assert!(adapter.verify_images::<()>(|_, _, _| None).is_none());
        let implicit = unsigned.replace("\tbroker-read-handle-write-back-v1", "");
        assert!(decode(implicit.as_bytes(), 4).is_none());
        let named = unsigned.replace(
            "broker-read-handle-write-back-v1",
            "broker-named-workspace-v1",
        );
        assert!(decode(named.as_bytes(), 4).is_none());
    }

    #[test]
    fn document_code_policy_requires_an_explicit_endpoint_and_known_rules() {
        let profile = "08080808080808080808080808080808";
        let legacy = format!(
            "{}\ndocument-profile\t{profile}\tAdapter\tD:\\Apps\\adapter.exe\t{}\t{}\tview",
            sample(),
            "12".repeat(32),
            "ab".repeat(32),
        );
        let scope = format!("\ndocument-profile-resource\t{profile}\t{VAULT}\t{RESOURCE}");
        let explicit = format!("{legacy}\tbroker-read-handle-v1{scope}");
        let row = |rule| format!("\ndocument-profile-code-policy\t{profile}\t{rule}");
        let id = ProfileId([8; 16]);
        let configured = decode(explicit.as_bytes(), 4).unwrap();
        assert_eq!(
            configured.document_profiles[&id].code_policy(),
            CodePolicy::Default
        );
        for (rule, expected) in [
            ("no-dynamic-code", CodePolicy::NoDynamicCode),
            (
                "microsoft-signed-modules",
                CodePolicy::MicrosoftSignedModules,
            ),
            (
                "no-dynamic-code+microsoft-signed-modules",
                CodePolicy::NoDynamicCodeAndMicrosoftSignedModules,
            ),
        ] {
            let row = row(rule);
            let policy = decode(format!("{explicit}{row}").as_bytes(), 4).unwrap();
            assert_eq!(policy.document_profiles[&id].code_policy(), expected);
            assert!(decode(format!("{explicit}{row}{row}").as_bytes(), 4).is_none());
            assert!(decode(format!("{legacy}{scope}{row}").as_bytes(), 4).is_none());
            assert!(decode(format!("{}{row}", sample()).as_bytes(), 4).is_none());
        }
        assert!(decode(format!("{explicit}{}", row("unknown")).as_bytes(), 4).is_none());
    }

    #[test]
    fn document_profile_isolation_is_explicit_and_local_only() {
        // ADR 0776: legacy profiles stay Strict and Contained needs a named workspace.
        let id = ProfileId([8; 16]);
        let profile = "08080808080808080808080808080808";
        let configured = format!(
            "{}\ndocument-profile\t{profile}\tOffice\tD:\\Apps\\word.exe\t{}\t{}\tview-edit\tbroker-named-workspace-v1\ndocument-profile-resource\t{profile}\t{VAULT}\t{RESOURCE}",
            sample(),
            "12".repeat(32),
            "ab".repeat(32),
        );
        let row = |level| format!("\ndocument-profile-isolation\t{profile}\t{level}");
        let default = decode(configured.as_bytes(), 4).unwrap();
        assert_eq!(
            default.document_profiles[&id].isolation(),
            AppIsolation::Strict
        );
        for (level, expected) in [
            ("strict", AppIsolation::Strict),
            ("contained", AppIsolation::Contained),
        ] {
            let policy = decode(format!("{configured}{}", row(level)).as_bytes(), 4).unwrap();
            let app = &policy.document_profiles[&id];
            assert_eq!(app.isolation(), expected);
            assert_eq!(app.uses_shared_view(), expected == AppIsolation::Strict);
        }
        let contained = format!("{configured}{}", row("contained"));
        assert!(decode(format!("{contained}{}", row("strict")).as_bytes(), 4).is_none());
        assert!(decode(format!("{configured}{}", row("unknown")).as_bytes(), 4).is_none());
        assert!(
            decode(
                contained
                    .replace("broker-named-workspace-v1", "broker-ipc-v1")
                    .as_bytes(),
                4
            )
            .is_none()
        );
        assert!(
            decode(
                format!("{contained}\ndocument-profile-container\t{profile}\tless-privileged")
                    .as_bytes(),
                4
            )
            .is_none()
        );
    }

    #[test]
    fn less_privileged_container_requires_an_explicit_file_profile() {
        let profile = "08080808080808080808080808080808";
        let image = format!(
            "{}\ndocument-profile\t{profile}\tAdapter\tD:\\Apps\\adapter.exe\t{}\t{}",
            sample(),
            "12".repeat(32),
            "ab".repeat(32),
        );
        let scope = format!("\ndocument-profile-resource\t{profile}\t{VAULT}\t{RESOURCE}");
        let configured = format!("{image}\tview\tbroker-read-handle-v1{scope}");
        let row = format!("\ndocument-profile-container\t{profile}\tless-privileged");
        let id = ProfileId([8; 16]);
        let baseline = decode(configured.as_bytes(), 4).unwrap();
        assert!(!baseline.document_profiles[&id].less_privileged_container());
        let restricted = decode(format!("{configured}{row}").as_bytes(), 4).unwrap();
        assert!(restricted.document_profiles[&id].less_privileged_container());
        assert!(decode(format!("{configured}{row}{row}").as_bytes(), 4).is_none());
        assert!(decode(format!("{image}\tview{scope}{row}").as_bytes(), 4).is_none());
        assert!(
            decode(
                format!("{image}\tmetadata\tbroker-ipc-v1{scope}{row}").as_bytes(),
                4
            )
            .is_none()
        );
        assert!(decode(format!("{}{row}", sample()).as_bytes(), 4).is_none());
        assert!(
            decode(
                format!("{configured}{}", row.replace("less-privileged", "unknown")).as_bytes(),
                4
            )
            .is_none()
        );
    }

    #[test]
    fn document_profile_policy_binds_identity_modes_and_opaque_resources() {
        let base = sample();
        let profile = "08080808080808080808080808080808";
        let digest = "12".repeat(32);
        let signer = "ab".repeat(32);
        let image = format!(
            "document-profile\t{profile}\tReview tool\tD:\\Apps\\review.exe\t{digest}\t{signer}\tview"
        );
        let scope = format!("document-profile-resource\t{profile}\t{VAULT}\t{RESOURCE}");
        let policy = decode(format!("{base}\n{image}\n{scope}").as_bytes(), 4).unwrap();
        let configured = &policy.document_profiles[&ProfileId([8; 16])];
        assert_eq!(configured.label, "Review tool");
        assert_eq!(configured.sha256, [0x12; 32]);
        assert_eq!(configured.publisher, [0xab; 32]);
        assert!(configured.allow_view);
        assert!(!configured.allow_edit);
        assert!(
            configured
                .resources
                .contains(&(VaultId([4; 16]), ResourceId([7; 16])))
        );
        assert!(decode(format!("{base}\n{image}").as_bytes(), 4).is_none());
        let metadata = image.replace("\tview", "\tmetadata");
        let policy = decode(format!("{base}\n{metadata}\n{scope}").as_bytes(), 4).unwrap();
        let configured = &policy.document_profiles[&ProfileId([8; 16])];
        assert!(!configured.allow_view && !configured.allow_edit);
        for invalid in [
            format!("{image}\n{scope}\n{scope}"),
            format!("{image}\tbroker-ipc-v2\n{scope}"),
            format!("{image}\tbroker-ipc-v1\tbroker-ipc-v1\n{scope}"),
            format!("{}\n{scope}", image.replace(&signer, &"00".repeat(32))),
            format!("{}\n{scope}", image.replace("\tview", "\t.xlsx")),
            format!(
                "{}\n{}",
                image.replace(profile, EDITOR),
                scope.replace(profile, EDITOR)
            ),
            format!(
                "{}\n{scope}",
                image.replace(r"D:\Apps\review.exe", r"c:\apps\VAULT-APPROVAL.EXE")
            ),
        ] {
            assert!(decode(format!("{base}\n{invalid}").as_bytes(), 4).is_none());
        }
    }

    #[test]
    fn document_dependencies_bind_each_file_and_are_required_for_profile_eligibility() {
        let base = sample();
        let profile = "08".repeat(16);
        let app_digest = "12".repeat(32);
        let app_publisher = "23".repeat(32);
        let library_digest = "34".repeat(32);
        let library_publisher = "45".repeat(32);
        let image = format!(
            "document-profile\t{profile}\tDocument app\tD:\\Apps\\document.exe\t{app_digest}\t{app_publisher}\tview\tbroker-ipc-v1"
        );
        let resource = format!("document-profile-resource\t{profile}\t{VAULT}\t{RESOURCE}");
        let dependency = format!(
            "document-profile-dependency\t{profile}\tD:\\Apps\\renderer.component\t{library_digest}\t{library_publisher}"
        );
        let policy_text = format!("{base}\n{image}\n{resource}\n{dependency}");
        let optional = decode(policy_text.as_bytes(), 4).unwrap();
        let exact_path = Path::new(r"D:\Apps\renderer.component");
        let id = ProfileId([8; 16]);
        assert_eq!(
            optional.document_profiles[&id].required_module(exact_path),
            None
        );
        let required = format!("{policy_text}\trequired-at-open");
        let required = decode(required.as_bytes(), 4).unwrap();
        assert_eq!(
            required.document_profiles[&id].required_module(exact_path),
            Some(ModuleReadiness::AtOpen),
        );
        assert_ne!(
            optional.document_profiles[&id].review_revision,
            required.document_profiles[&id].review_revision,
        );
        let monitored = format!("{policy_text}\trequired-through-session");
        let monitored = decode(monitored.as_bytes(), 4).unwrap();
        assert_eq!(
            monitored.document_profiles[&id].required_module(exact_path),
            Some(ModuleReadiness::ThroughSession),
        );
        let mut policy = optional;
        let installed = policy.retain_verified_documents(
            |_, app| {
                app.verify_images(|path, digest, publisher| {
                    Some((path.to_path_buf(), digest, publisher))
                })
            },
            |_| panic!("verified profile must remain available"),
        );
        assert_eq!(
            installed,
            [vec![
                (
                    PathBuf::from(r"D:\Apps\document.exe"),
                    [0x12; 32],
                    Some([0x23; 32])
                ),
                (
                    PathBuf::from(r"D:\Apps\renderer.component"),
                    [0x34; 32],
                    Some([0x45; 32])
                ),
            ]]
        );
        let mut changed = decode(policy_text.as_bytes(), 4).unwrap();
        let installed = changed.retain_verified_documents(
            |_, app| app.verify_images(|_, digest, _| (digest != [0x34; 32]).then_some(digest)),
            |id| assert_eq!(id, ProfileId([8; 16])),
        );
        assert!(installed.is_empty());
        assert!(changed.document_profiles.is_empty());
        for invalid in [
            dependency.replace(&library_digest, &"00".repeat(32)),
            dependency.replace(&library_publisher, &"00".repeat(32)),
            dependency.replace(r"D:\Apps\renderer.component", r"D:\Apps\document.exe"),
            dependency.replace(&profile, &"09".repeat(16)),
            format!(
                "{dependency}\n{}",
                dependency.replace("renderer.component", "RENDERER.COMPONENT")
            ),
        ] {
            assert!(
                decode(
                    format!("{base}\n{image}\n{resource}\n{invalid}").as_bytes(),
                    4
                )
                .is_none()
            );
        }
    }

    #[test]
    fn document_handoff_policy_checks_both_profiles_and_the_exact_route() {
        let base = sample();
        assert!(
            decode(base.as_bytes(), 4)
                .unwrap()
                .handoff_routes
                .is_empty()
        );
        let source = "08080808080808080808080808080808";
        let recipient = "09090909090909090909090909090909";
        let other_resource = "0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a";
        let image = |profile, path, mode| {
            let digest = "12".repeat(32);
            let signer = "ab".repeat(32);
            format!("document-profile\t{profile}\tApproved app\t{path}\t{digest}\t{signer}\t{mode}")
        };
        let source_image = image(source, r"C:\Apps\source.exe", "view-edit");
        let recipient_image = image(recipient, r"C:\Apps\recipient.exe", "view");
        let source_scope = format!("document-profile-resource\t{source}\t{VAULT}\t{RESOURCE}");
        let recipient_scope =
            format!("document-profile-resource\t{recipient}\t{VAULT}\t{RESOURCE}");
        let configured =
            format!("{base}\n{source_image}\n{source_scope}\n{recipient_image}\n{recipient_scope}");
        let handoff = format!("document-handoff\t{source}\t{recipient}\t{VAULT}\t{RESOURCE}\tview");
        let route = HandoffRoute {
            vault: VaultId([4; 16]),
            resource: ResourceId([7; 16]),
            source_profile: ProfileId([8; 16]),
            recipient_profile: ProfileId([9; 16]),
        };
        let parsed = decode(format!("{configured}\n{handoff}").as_bytes(), 4).unwrap();
        assert_eq!(parsed.handoff_routes, BTreeMap::from([(route, Mode::View)]));
        let metadata = configured.replace(
            &recipient_image,
            &recipient_image.replace("\tview", "\tmetadata"),
        );
        assert!(decode(format!("{metadata}\n{handoff}").as_bytes(), 4).is_none());
        for denied in [
            format!("{handoff}\n{handoff}"),
            handoff.replace(recipient, source),
            handoff.replace(recipient, PROMPT),
            handoff.replace(source, PROMPT),
            handoff.replace(RESOURCE, other_resource),
            handoff.replace("\tview", "\tedit"),
            handoff.replace("\tview", "\t.xlsx"),
            handoff.replace(source, EDITOR),
        ] {
            assert!(decode(format!("{configured}\n{denied}").as_bytes(), 4).is_none());
        }
        let changed_scope = configured.replace(
            &recipient_scope,
            &recipient_scope.replace(RESOURCE, other_resource),
        );
        assert!(decode(format!("{changed_scope}\n{handoff}").as_bytes(), 4).is_none());
        let edits = format!(
            "{}\n{}",
            configured.replace(
                &recipient_image,
                &recipient_image.replace("\tview", "\tview-edit")
            ),
            handoff.replace("\tview", "\tedit"),
        );
        assert_eq!(
            decode(edits.as_bytes(), 4).unwrap().handoff_routes[&route],
            Mode::Edit
        );

        let builtin = handoff.replace(source, EDITOR);
        let publishers = format!(
            "application-publishers\t{}\t{}",
            "dc".repeat(32),
            "ef".repeat(32)
        );
        assert_eq!(
            decode(
                format!("{configured}\n{publishers}\n{builtin}").as_bytes(),
                4
            )
            .unwrap()
            .handoff_routes[&HandoffRoute {
                source_profile: ProfileId([1; 16]),
                ..route
            }],
            Mode::View,
        );
    }

    #[test]
    fn helper_profiles_require_a_named_endpoint_and_a_recipient_route() {
        let source = "08".repeat(16);
        let helper = "09".repeat(16);
        let base = sample();
        let publisher = "ab".repeat(32);
        let profile = |id, path| {
            format!(
                "document-profile\t{id}\tApproved app\t{path}\t{}\t{publisher}\tview-edit\tbroker-named-workspace-v1\ndocument-profile-resource\t{id}\t{VAULT}\t{RESOURCE}",
                "12".repeat(32)
            )
        };
        let source_rows = profile(&source, r"D:\Apps\source.exe");
        let helper_rows = profile(&helper, r"D:\Apps\helper.exe");
        let role = format!("document-profile-role\t{helper}\thandoff-helper");
        let configured = format!("{base}\n{source_rows}\n{helper_rows}\n{role}");
        let inbound = format!("document-handoff\t{source}\t{helper}\t{VAULT}\t{RESOURCE}\tedit");
        let outbound = format!("document-handoff\t{helper}\t{source}\t{VAULT}\t{RESOURCE}\tedit");

        let policy = format!("{configured}\n{inbound}");
        let parsed = decode(policy.as_bytes(), 4).unwrap();
        assert!(parsed.document_profiles[&ProfileId([9; 16])].handoff_helper);
        assert!(!parsed.document_profiles[&ProfileId([8; 16])].handoff_helper);
        assert!(decode(configured.as_bytes(), 4).is_none());
        assert!(decode(format!("{policy}\n{outbound}").as_bytes(), 4).is_none());
        assert!(decode(format!("{policy}\n{role}").as_bytes(), 4).is_none());
        let wrong_endpoint = policy.replace(
            &helper_rows,
            &helper_rows.replace("broker-named-workspace-v1", "broker-ipc-v1"),
        );
        assert!(decode(wrong_endpoint.as_bytes(), 4).is_none());
    }

    #[test]
    fn unavailable_document_endpoints_only_remove_their_launches_and_handoffs() {
        let mut input = sample();
        let profiles = [
            "08".repeat(16),
            "09".repeat(16),
            "0a".repeat(16),
            "0b".repeat(16),
        ];
        let signer = "ab".repeat(32);
        for (index, profile) in profiles.iter().enumerate() {
            let digest = format!("{:02x}", index + 0x20).repeat(32);
            input.push_str(&format!("\ndocument-profile\t{profile}\tApproved app {index}\tC:\\Apps\\fixture{index}.exe\t{digest}\t{signer}\tview"));
            if index < 3 {
                input.push_str("\tbroker-ipc-v1");
            }
            input.push_str(&format!(
                "\ndocument-profile-resource\t{profile}\t{VAULT}\t{RESOURCE}"
            ));
        }
        for (source, target) in [(0, 1), (1, 2), (2, 0), (1, 3), (3, 2)] {
            input.push_str(&format!(
                "\ndocument-handoff\t{}\t{}\t{VAULT}\t{RESOURCE}\tview",
                profiles[source], profiles[target]
            ));
        }
        let mut policy = decode(input.as_bytes(), 4).unwrap();
        let original_grants = policy.grants.len();
        let mut unavailable = Vec::new();
        let pins = policy.retain_verified_documents(
            |id, profile| {
                assert_ne!(
                    id,
                    ProfileId([11; 16]),
                    "missing endpoint reached verification"
                );
                assert_eq!(profile.publisher, [0xab; 32]);
                (profile.sha256[0] != 0x20).then_some((id, profile.sha256[0]))
            },
            |id| unavailable.push(id),
        );
        assert_eq!(unavailable, [ProfileId([8; 16]), ProfileId([11; 16])]);
        assert_eq!(
            pins,
            [(ProfileId([9; 16]), 0x21), (ProfileId([10; 16]), 0x22)]
        );
        assert_eq!(
            policy.document_profiles.keys().copied().collect::<Vec<_>>(),
            [ProfileId([9; 16]), ProfileId([10; 16])]
        );
        let route = HandoffRoute {
            vault: VaultId([4; 16]),
            resource: ResourceId([7; 16]),
            source_profile: ProfileId([9; 16]),
            recipient_profile: ProfileId([10; 16]),
        };
        assert_eq!(policy.handoff_routes, BTreeMap::from([(route, Mode::View)]));
        assert_eq!(policy.grants.len(), original_grants);
        assert_eq!(policy.vaults.len(), 1);
    }

    #[test]
    fn application_publishers_bind_both_image_roles() {
        let base = sample();
        assert!(
            decode(base.as_bytes(), 4)
                .unwrap()
                .application_publishers
                .is_none()
        );
        let editor = "12".repeat(32);
        let prompt = "ab".repeat(32);
        let row = format!("application-publishers\t{editor}\t{prompt}");
        let pins = decode(format!("{base}\n{row}").as_bytes(), 4)
            .unwrap()
            .application_publishers
            .unwrap();
        assert_eq!(pins.editor, Some([0x12; 32]));
        assert_eq!(pins.prompt, [0xab; 32]);
        for invalid in [
            format!("application-publishers\t{editor}"),
            row.replace(&editor, &"00".repeat(32)),
            format!("{row}\n{row}"),
        ] {
            assert!(decode(format!("{base}\n{invalid}").as_bytes(), 4).is_none());
        }
    }

    #[test]
    fn history_permissions_are_separate_and_collection_scoped() {
        let key = "abababababababababababababababab";
        let prefix = format!("collection-history-grant\t{USER}\t{VAULT}\t{COLLECTION}\t{key}\t");
        let baseline = sample();
        let change = format!("{baseline}\n{prefix}change-retention");
        let policy = decode(change.as_bytes(), 4).unwrap();
        let scope = (PrincipalId([3; 16]), [5; 16], [0xab; 16]);
        let grants = &policy.vaults[&VaultId([4; 16])].history_grants;
        assert!(grants[&scope].change_retention);
        assert!(!grants[&scope].purge_history);
        let purge = format!("{baseline}\n{prefix}purge-history");
        let policy = decode(purge.as_bytes(), 4).unwrap();
        let grants = &policy.vaults[&VaultId([4; 16])].history_grants;
        assert!(!grants[&scope].change_retention);
        assert!(grants[&scope].purge_history);
        assert!(!grants[&scope].restore_collection);
        assert!(decode(format!("{purge}\n{prefix}purge-history").as_bytes(), 4).is_none());
        let restore = format!("{baseline}\n{prefix}restore-collection");
        let policy = decode(restore.as_bytes(), 4).unwrap();
        let grants = &policy.vaults[&VaultId([4; 16])].history_grants;
        assert!(grants[&scope].restore_collection);
        assert!(!grants[&scope].purge_history);
        assert!(!grants[&scope].change_retention);
        assert!(
            decode(
                format!("{restore}\n{prefix}restore-collection").as_bytes(),
                4
            )
            .is_none()
        );
        let foreign = prefix.replace(COLLECTION, RESOURCE);
        assert!(decode(format!("{baseline}\n{foreign}purge-history").as_bytes(), 4).is_none());
    }

    #[test]
    fn policy_maps_metadata_grants_separately_from_document_view() {
        let policy = decode(
            sample().replace("\tview", "\tbrowse-metadata").as_bytes(),
            4,
        )
        .unwrap();
        assert_eq!(policy.grants[0].operations, [Operation::BrowseMetadata]);
    }

    #[test]
    fn policy_maps_exact_identity_and_scope() {
        let policy = decode(sample().as_bytes(), 4).unwrap();
        let user = PrincipalId([3; 16]);
        let vault = VaultId([4; 16]);
        let (editor, label) = policy.reference_editor.unwrap();
        assert_eq!(editor.profile, ProfileId([1; 16]));
        assert_eq!(label, "Built-in editor");
        assert_eq!(editor.path, PathBuf::from(r"C:\Apps\vault-editor.exe"));
        assert_eq!(policy.prompt.profile, ProfileId([2; 16]));
        assert_eq!(
            policy.prompt.path,
            PathBuf::from(r"C:\Apps\vault-approval.exe")
        );
        assert_eq!(policy.workspace, PathBuf::from(r"C:\Vault\Work"));
        assert_eq!(policy.monitor.capacity, 2);
        assert_eq!(policy.monitor.lease_ms, 500);
        assert_eq!(policy.monitor.interval, Duration::from_millis(100));
        assert_eq!(policy.accounts[ACCOUNT], user);
        assert_eq!(policy.users[&user], "Vault owner");
        assert_eq!(
            policy.vaults[&vault].ledger,
            PathBuf::from(r"C:\Vault\Ledger")
        );
        assert_eq!(
            policy.vaults[&vault].collections[&[5; 16]],
            PathBuf::from(r"C:\Vault\Store.db")
        );
        assert_eq!(policy.enrollments[&(user, vault)], [6; 16]);
        assert_eq!(policy.enrollment_grants, BTreeSet::from([(user, vault)]));
        assert!(policy.recovery_grants.is_empty());
        assert!(policy.vaults[&vault].recovery_recipients.is_empty());
        assert!(policy.vaults[&vault].first_imports.is_empty());
        assert!(policy.vaults[&vault].folder_migrations.is_empty());
        let [grant] = policy.grants.as_slice() else {
            panic!("expected one grant");
        };
        assert_eq!(grant.principal, user);
        assert_eq!(grant.vault, vault);
        assert_eq!(grant.resources, [ResourceId([7; 16])]);
        assert_eq!(grant.operations, [Operation::View]);
    }

    #[test]
    fn export_and_delete_grants_are_explicit_per_document_and_enrollment() {
        let base = sample();
        for (name, operation) in [("export", Operation::Export), ("delete", Operation::Delete)] {
            let grant = format!("grant\t{USER}\t{VAULT}\t{RESOURCE}\t{name}");
            let policy = decode(format!("{base}\n{grant}").as_bytes(), 4).unwrap();
            assert_eq!(policy.grants.len(), 2);
            assert_eq!(policy.grants[0].operations, [Operation::View]);
            assert_eq!(policy.grants[1].operations, [operation]);
            assert_eq!(policy.grants[1].resources, [ResourceId([7; 16])]);
            assert!(decode(format!("{base}\n{grant}\n{grant}").as_bytes(), 4).is_none());
            let unknown = grant.replace(USER, "abababababababababababababababab");
            assert!(decode(format!("{base}\n{unknown}").as_bytes(), 4).is_none());
        }
    }

    #[test]
    fn protected_first_import_binds_the_generation_inventory_and_recovery_identity() {
        const GENERATION: &str = "08080808080808080808080808080808";
        const RECORD: &str = "09090909090909090909090909090909";
        const KEY: &str = "0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a";
        let digest = "0b".repeat(32);
        let base = sample();
        let registration = format!(
            "registration\t{VAULT}\tLocal vault\tvault.example.invalid\t{GENERATION}\tMAMCAQA="
        );
        let recipient = format!("recovery-recipient\t{VAULT}\t{USER}\t{USER}\t{RECORD}\t{KEY}");
        let first = format!(
            "first-import\t{USER}\t{VAULT}\t{COLLECTION}\t{GENERATION}\t{RESOURCE}\tfirst.txt\t4\t{digest}"
        );
        let setup = format!("{base}\n{registration}\n{recipient}");
        let parsed = decode(format!("{setup}\n{first}").as_bytes(), 4).unwrap();
        let configured = &parsed.vaults[&VaultId([4; 16])].first_imports[&[5; 16]];
        let scope = configured.scope();
        assert_eq!(configured.operator, PrincipalId([3; 16]));
        assert_eq!(scope.collection.key_id, [8; 16]);
        assert_eq!(scope.credential, [6; 16]);
        assert_eq!(scope.recovery.record_id, [9; 16]);
        assert_eq!(scope.recovery.key_id, [10; 16]);
        assert_eq!(configured.document().sha256, [11; 32]);
        assert_eq!(configured.document().name, "first.txt");
        let program = format!(
            "protected-folder-program\tC:\\Windows\\explorer.exe\t{}",
            "23".repeat(32)
        );
        let mount =
            format!("protected-folder-mount\t{VAULT}\t{COLLECTION}\tC:\\Documents\\Accounting");
        let mounted = format!("{setup}\n{first}\n{program}\n{mount}");
        let policy = decode(mounted.as_bytes(), 4).unwrap();
        assert_eq!(
            policy.protected_folder_mounts[&(VaultId([4; 16]), [5; 16])],
            PathBuf::from(r"C:\Documents\Accounting"),
        );
        assert!(decode(format!("{mounted}\n{mount}").as_bytes(), 4).is_none());
        assert!(decode(format!("{setup}\n{program}\n{mount}").as_bytes(), 4).is_none());
        assert!(decode(format!("{setup}\n{first}\n{mount}").as_bytes(), 4).is_none());

        for invalid in [
            first.replace(COLLECTION, GENERATION),
            first.replace(USER, GENERATION),
            first.replace("first.txt", r"C:\Documents\first.txt"),
            first.replace("\t4\t", &format!("\t{}\t", MAX_OBJECT_BYTES + 1)),
            first.replace(&digest, &digest[2..]),
            format!("{first}\textra"),
            format!("{first}\n{first}"),
        ] {
            assert!(decode(format!("{setup}\n{invalid}").as_bytes(), 4).is_none());
        }
        assert!(decode(format!("{base}\n{registration}\n{first}").as_bytes(), 4).is_none());
    }

    #[test]
    fn protected_hosting_routes_require_a_distinct_configured_mount() {
        let base = sample();
        let registration = format!(
            "registration\t{VAULT}\tLocal vault\tvault.example.invalid\t{}\tMAMCAQA=",
            "08".repeat(16),
        );
        let recipient = format!(
            "recovery-recipient\t{VAULT}\t{USER}\t{USER}\t{}\t{}",
            "09".repeat(16),
            "0a".repeat(16)
        );
        let first = format!(
            "first-import\t{USER}\t{VAULT}\t{COLLECTION}\t{}\t{RESOURCE}\tfirst.txt\t4\t{}",
            "08".repeat(16),
            "0b".repeat(32),
        );
        let program = format!(
            "protected-folder-program\tC:\\Windows\\explorer.exe\t{}",
            "23".repeat(32)
        );
        let mount =
            format!("protected-folder-mount\t{VAULT}\t{COLLECTION}\tC:\\Documents\\Accounting");
        let host = format!(
            "shared-host-certificate\tS-1-5-21-1-2-3-2101\t{}",
            "55".repeat(32)
        );
        let mounted = format!(
            "{base}\n{registration}\n{recipient}\n{first}\n{program}\n{mount}\n{host}\nshared-listen\t192.0.2.10:5670\nshared-recipient\t{ACCOUNT}\t{VAULT}"
        );
        let share = format!(
            "shared-protected-source\t{VAULT}\t{RESOURCE}\t{USER}\t{COLLECTION}\tQuarter 1\\Report.xlsx\tview"
        );
        let policy = decode(format!("{mounted}\n{share}").as_bytes(), 4).unwrap();
        let route = &policy.shared_protected_sources[&(VaultId([4; 16]), ResourceId([7; 16]))];
        assert_eq!(route.relative_path, r"Quarter 1\Report.xlsx");
        assert!(!route.edit);

        let profile = "fd".repeat(16);
        let key = p256::ecdsa::SigningKey::from_slice(&[7; 32]).unwrap();
        let public_pin: String = key
            .verifying_key()
            .to_sec1_point(true)
            .as_bytes()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let broker_pin = format!(
            "shared-broker-pin\t{ACCOUNT}\t{VAULT}\t{CREDENTIAL}\t{}\t{profile}\t{public_pin}",
            "08".repeat(16)
        );
        let evidence = format!(
            "shared-protected-resource-evidence\t{ACCOUNT}\t{VAULT}\t{RESOURCE}\t{}\t{}",
            "e1".repeat(32),
            "e2".repeat(32)
        );
        let pinned = format!("{mounted}\n{share}\n{broker_pin}");
        assert!(decode(format!("{pinned}\n{evidence}").as_bytes(), 4).is_some());
        let unknown_resource = evidence.replace(RESOURCE, COLLECTION);
        let old_evidence = evidence
            .replace(
                "shared-protected-resource-evidence",
                "shared-protected-folder-evidence",
            )
            .replace(RESOURCE, &profile);
        for invalid in [
            unknown_resource,
            old_evidence,
            format!("{evidence}\n{evidence}"),
        ] {
            assert!(decode(format!("{pinned}\n{invalid}").as_bytes(), 4).is_none());
        }
        let legacy = format!("shared-snapshot-source\t{VAULT}\t{RESOURCE}\t{USER}");
        assert!(decode(format!("{mounted}\n{share}\n{legacy}").as_bytes(), 4).is_none());
        for path in [
            r"..\Report.xlsx",
            r"C:\Report.xlsx",
            r"\Report.xlsx",
            r"Quarter 1\CON",
        ] {
            let invalid = share.replace(r"Quarter 1\Report.xlsx", path);
            assert!(decode(format!("{mounted}\n{invalid}").as_bytes(), 4).is_none());
        }
        let wrong_mount = share.replace(COLLECTION, &"19".repeat(16));
        assert!(decode(format!("{mounted}\n{wrong_mount}").as_bytes(), 4).is_none());
    }

    #[test]
    fn protected_folder_migration_binds_one_operator_and_one_inventory() {
        const GENERATION: &str = "08080808080808080808080808080808";
        const RECORD: &str = "09090909090909090909090909090909";
        const KEY: &str = "0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a";
        let digest = "0b".repeat(32);
        let base = sample();
        let registration = format!(
            "registration\t{VAULT}\tLocal vault\tvault.example.invalid\t{GENERATION}\tMAMCAQA="
        );
        let recipient = format!("recovery-recipient\t{VAULT}\t{USER}\t{USER}\t{RECORD}\t{KEY}");
        let first = format!(
            "first-import\t{USER}\t{VAULT}\t{COLLECTION}\t{GENERATION}\t{RESOURCE}\tfirst.txt\t4\t{digest}"
        );
        let migration = format!(
            "folder-migration\t{USER}\t{VAULT}\t{COLLECTION}\t{GENERATION}\tReviewed folder\t{digest}\t1048576"
        );
        let setup = format!("{base}\n{registration}\n{recipient}");
        let parsed = decode(format!("{setup}\n{migration}").as_bytes(), 4).unwrap();
        let collection = CollectionIdentity {
            vault: VaultId([4; 16]),
            collection: [5; 16],
            key_id: [8; 16],
        };
        let configured =
            &parsed.vaults[&collection.vault].folder_migrations[&collection.collection];
        assert_eq!(configured.operator, PrincipalId([3; 16]));
        assert_eq!(configured.scope.collection, collection);
        assert_eq!(configured.scope.credential, [6; 16]);
        assert_eq!(configured.scope.recovery.record_id, [9; 16]);
        assert_eq!(configured.scope.recovery.key_id, [10; 16]);
        assert_eq!(configured.scope.inventory, [11; 32]);
        assert_eq!(configured.folder_label, "Reviewed folder");
        assert_eq!(configured.reserve_bytes, 1_048_576);
        let profile_id = "18181818181818181818181818181818";
        let publisher = "ab".repeat(32);
        let profile = format!(
            "document-profile\t{profile_id}\tReview tool\tD:\\Apps\\review.exe\t{digest}\t{publisher}\tview\tbroker-read-handle-v1"
        );
        let grant = format!(
            "document-profile-collection\t{profile_id}\t{VAULT}\t{COLLECTION}\t{GENERATION}"
        );
        let approved = decode(
            format!("{setup}\n{migration}\n{profile}\n{grant}").as_bytes(),
            4,
        )
        .unwrap();
        assert_eq!(
            approved.document_profiles[&ProfileId([0x18; 16])].collections,
            [collection]
        );
        let wrong_generation = grant.replace(GENERATION, RECORD);
        let hash_only = profile.replace(&publisher, "hash-only");
        for candidate in [
            format!("{setup}\n{migration}\n{profile}\n{wrong_generation}"),
            format!("{setup}\n{migration}\n{hash_only}\n{grant}"),
        ] {
            assert!(decode(candidate.as_bytes(), 4).is_none());
        }
        let resource =
            format!("folder-resource\t{VAULT}\t{COLLECTION}\t{RESOURCE}\tfolder\\draft.txt",);
        let mapped = decode(format!("{setup}\n{migration}\n{resource}").as_bytes(), 4).unwrap();
        let mapped = &mapped.vaults[&collection.vault].folder_migrations[&collection.collection];
        assert_ne!(mapped.resources.checkpoint_binding([11; 32]), [11; 32]);
        for invalid in [
            format!("{resource}\n{resource}"),
            format!("{resource}\n{}", resource.replace("draft.txt", "other.txt")),
            format!("{resource}\n{}", resource.replace(RESOURCE, RECORD)),
            resource.replace(r"folder\draft.txt", r"..\draft.txt"),
            resource.replace(r"folder\draft.txt", r"C:\draft.txt"),
        ] {
            assert!(decode(format!("{setup}\n{migration}\n{invalid}").as_bytes(), 4).is_none());
        }
        assert!(decode(format!("{setup}\n{resource}\n{migration}").as_bytes(), 4).is_none());
        for invalid in [
            migration.replace(COLLECTION, GENERATION),
            migration.replace(USER, GENERATION),
            migration.replace(GENERATION, &"00".repeat(16)),
            migration.replace("Reviewed folder", ""),
            migration.replace(&digest, &digest[2..]),
            migration.replace("1048576", "18446744073709551616"),
            format!("{migration}\textra"),
            format!("{migration}\n{migration}"),
            format!("{migration}\n{first}"),
            format!("{first}\n{migration}"),
        ] {
            assert!(decode(format!("{setup}\n{invalid}").as_bytes(), 4).is_none());
        }
        assert!(decode(format!("{base}\n{registration}\n{migration}").as_bytes(), 4).is_none());
        assert!(decode(format!("{base}\n{recipient}\n{migration}").as_bytes(), 4).is_none());
    }

    #[test]
    fn maintenance_backup_policy_binds_separate_vault_and_collection_recovery_material() {
        const RECORD: &str = "09090909090909090909090909090909";
        const GENERATION: &str = "0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a";
        let base = sample();
        let registration = format!(
            "registration\t{VAULT}\tLocal vault\tvault.example.invalid\t{GENERATION}\tMAMCAQA="
        );
        let recipient =
            format!("recovery-recipient\t{VAULT}\t{USER}\t{USER}\t{RECORD}\t{GENERATION}");
        let backup = format!(
            "vault-backup\t{VAULT}\tD:\\Backup\\vault\tD:\\Receipt\\vault.sha256\t{RESOURCE}\t{COLLECTION}\t{GENERATION}\tE:\\Packages\\vault.mxrec\tF:\\Unlock\\vault.bin"
        );
        let key = format!(
            "backup-collection-key\t{VAULT}\t{USER}\tE:\\Packages\\collection.mxrec\tF:\\Unlock\\collection.bin"
        );
        let prefix = format!("{base}\n{registration}\n{recipient}");
        let parsed = decode(format!("{prefix}\n{backup}\n{key}").as_bytes(), 4).unwrap();
        let vault = &parsed.vaults[&VaultId([4; 16])];
        let policy = vault.backup.as_ref().unwrap();
        assert_eq!(policy.destination, PathBuf::from(r"D:\Backup\vault"));
        assert_eq!(policy.receipt, PathBuf::from(r"D:\Receipt\vault.sha256"));
        assert_eq!(policy.pull_reader, None);
        let rotating = format!(
            "vault-backup-root\t{VAULT}\tC:\\ProgramData\\Mexasafe\\Backups\t{RESOURCE}\t{COLLECTION}\t{GENERATION}\tE:\\Packages\\vault.mxrec\tF:\\Unlock\\vault.bin"
        );
        let parsed = decode(format!("{prefix}\n{rotating}\n{key}").as_bytes(), 4).unwrap();
        let root = parsed.vaults[&VaultId([4; 16])].backup.as_ref().unwrap();
        assert!(root.rotating);
        assert_eq!(
            root.destination,
            PathBuf::from(r"C:\ProgramData\Mexasafe\Backups")
        );
        assert_eq!(root.receipt, root.destination);
        assert_eq!(root.collection_keys.len(), 1);
        assert!(root.seal.is_none());
        let custodian = vault_core::storage::envelope::RecoverySecret::generate()
            .unwrap()
            .recipient_key(root.custodian.recipient)
            .unwrap()
            .backup_seal_key()
            .unwrap();
        let hex = |bytes: &[u8]| {
            bytes
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>()
        };
        let seal = format!(
            "vault-backup-seal\t{VAULT}\t{}\t{}",
            hex(&custodian.public_key()),
            hex(custodian.authentication_key())
        );
        let sealed = decode(format!("{prefix}\n{rotating}\n{seal}").as_bytes(), 4).unwrap();
        let sealed = sealed.vaults[&VaultId([4; 16])].backup.as_ref().unwrap();
        let held = sealed.seal.as_ref().unwrap();
        assert_eq!(held.public_key(), custodian.public_key());
        assert_eq!(held.identity(), root.custodian.recipient);
        for invalid in [
            format!("{prefix}\n{backup}\n{seal}"),
            format!("{prefix}\n{rotating}\n{seal}\n{seal}"),
            format!(
                "{prefix}\n{rotating}\n{}",
                seal.replace(
                    &hex(&custodian.public_key()),
                    &format!("05{}", &hex(&custodian.public_key())[2..])
                )
            ),
            format!("{prefix}\n{rotating}\n{seal}0"),
        ] {
            assert!(decode(invalid.as_bytes(), 4).is_none());
        }
        assert!(decode(format!("{prefix}\n{backup}\n{rotating}").as_bytes(), 4).is_none());
        let drive_root = rotating.replace(r"C:\ProgramData\Mexasafe\Backups", r"C:\");
        assert!(decode(format!("{prefix}\n{drive_root}").as_bytes(), 4).is_none());
        let pull = format!("vault-backup-pull-reader\t{VAULT}\tS-1-5-21-31-32-33-2001");
        let configured =
            decode(format!("{prefix}\n{backup}\n{key}\n{pull}").as_bytes(), 4).unwrap();
        assert_eq!(
            configured.vaults[&VaultId([4; 16])]
                .backup
                .as_ref()
                .unwrap()
                .pull_reader
                .as_deref(),
            Some("S-1-5-21-31-32-33-2001")
        );
        let public = p256::ecdsa::SigningKey::from_slice(&[3; 32])
            .unwrap()
            .verifying_key()
            .to_sec1_point(true);
        let public = public
            .as_bytes()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let replica = format!(
            "vault-replicate-collection\t{VAULT}\t{COLLECTION}\tD:\\Replicas\\documents\t{public}\t5000"
        );
        let parsed = decode(
            format!("{prefix}\n{backup}\n{pull}\n{replica}").as_bytes(),
            4,
        )
        .unwrap();
        let backup_policy = parsed.vaults[&VaultId([4; 16])].backup.as_ref().unwrap();
        let replicas = &backup_policy.replicas;
        assert_eq!(replicas.len(), 1);
        let replica_policy = replicas.values().next().unwrap();
        assert_eq!(
            replica_policy.queue,
            PathBuf::from(r"D:\Replicas\documents")
        );
        assert_eq!(replica_policy.wait, Duration::from_secs(5));
        assert!(decode(format!("{prefix}\n{backup}\n{replica}").as_bytes(), 4).is_none());
        assert!(
            decode(
                format!("{prefix}\n{backup}\n{pull}\n{replica}\n{replica}").as_bytes(),
                4
            )
            .is_none()
        );
        assert_eq!(policy.custodian.recipient.principal, PrincipalId([7; 16]));
        assert_eq!(
            policy.custodian.package,
            PathBuf::from(r"E:\Packages\vault.mxrec")
        );
        assert_eq!(
            policy.custodian.unlock_key,
            PathBuf::from(r"F:\Unlock\vault.bin")
        );
        assert_eq!(
            policy.collection_keys[&([9; 16], [10; 16])].recipient,
            vault.recovery_recipients[&[6; 16]].1
        );
        for invalid in [
            format!("{backup}\n{backup}"),
            format!("{backup}\n{key}\n{key}"),
            format!("{key}\n{backup}"),
            format!("{backup}\n{key}\n{pull}\n{pull}"),
            format!(
                "{backup}\n{key}\n{}",
                pull.replace("S-1-5-21-31-32-33-2001", "S-1-5-11")
            ),
            backup.replace(r"F:\Unlock\vault.bin", r"E:\Packages\vault.mxrec"),
            backup.replace(r"D:\Backup\vault", r"D:\Backup\..\vault"),
            backup.replace(RESOURCE, USER).replace(COLLECTION, RECORD),
        ] {
            assert!(decode(format!("{prefix}\n{invalid}").as_bytes(), 4).is_none());
        }
    }

    #[test]
    fn maintenance_restore_policy_pins_the_checkpoint_and_collection_generation() {
        const RECORD: &str = "09090909090909090909090909090909";
        const GENERATION: &str = "0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a";
        let registration = format!(
            "registration\t{VAULT}\tLocal vault\tvault.example.invalid\t{GENERATION}\tMAMCAQA="
        );
        let recipient =
            format!("recovery-recipient\t{VAULT}\t{USER}\t{USER}\t{RECORD}\t{GENERATION}");
        let checkpoint = "ab".repeat(32);
        let restore = format!(
            "vault-restore\t{VAULT}\tD:\\Backup\\vault\tD:\\Restore\\vault\t{checkpoint}\t{RESOURCE}\t{COLLECTION}\t{GENERATION}\tE:\\Packages\\vault.mxrec\tF:\\Unlock\\vault.bin"
        );
        let collection = format!(
            "restore-collection-key\t{VAULT}\t{COLLECTION}\t{GENERATION}\t{USER}\tE:\\Packages\\collection.mxrec\tF:\\Unlock\\collection.bin"
        );
        let prefix = format!("{}\n{registration}\n{recipient}", sample());
        let review = format!("restore-review\t{VAULT}\t{checkpoint}");
        let removed = format!("restore-revoke-share\t{VAULT}\t{USER}\t{RESOURCE}");
        let parsed = decode(
            format!("{prefix}\n{restore}\n{collection}\n{review}\n{removed}").as_bytes(),
            4,
        )
        .unwrap();
        let vault = &parsed.vaults[&VaultId([4; 16])];
        let policy = vault.restore.as_ref().unwrap();
        assert_eq!(policy.source, PathBuf::from(r"D:\Backup\vault"));
        assert_eq!(policy.staging, PathBuf::from(r"D:\Restore\vault"));
        assert_eq!(policy.checkpoint, [0xab; 32]);
        assert_eq!(policy.custodian.recipient.principal, PrincipalId([7; 16]));
        assert_eq!(
            policy.collection_keys[&([5; 16], [10; 16])].recipient,
            vault.recovery_recipients[&[6; 16]].1
        );
        assert!(decode(format!("{prefix}\n{restore}\n{collection}").as_bytes(), 4).is_none());
        for invalid in [
            format!("{restore}\tinvalid"),
            format!("{restore}\n{removed}\n{review}"),
            format!("{restore}\n{review}\n{removed}\n{removed}"),
            format!("{restore}\n{review}\n{review}"),
            format!(
                "{restore}\n{}",
                review.replace(&checkpoint, &"cd".repeat(32))
            ),
            format!("{restore}\n{collection}\n{collection}"),
            format!("{collection}\n{restore}"),
            format!("{restore}\n{}", collection.replace(COLLECTION, RECORD)),
            restore.replace(&checkpoint, &checkpoint[2..]),
            restore.replace(r"D:\Restore\vault", r"d:\backup\vault"),
            restore.replace(RESOURCE, USER).replace(COLLECTION, RECORD),
        ] {
            assert!(decode(format!("{prefix}\n{invalid}").as_bytes(), 4).is_none());
        }
    }

    #[test]
    fn restored_vault_policy_names_the_exact_staged_ledger_and_checkpoint() {
        const RECORD: &str = "09090909090909090909090909090909";
        let checkpoint = "67".repeat(32);
        let restored = format!("restored-vault\t{VAULT}\tD:\\Restored\\vault\t{checkpoint}");
        let setup = sample().replace(r"C:\Vault\Ledger", r"D:\Restored\vault\ledger");
        let review = format!("restore-review\t{VAULT}\t{checkpoint}");
        let parsed = decode(format!("{setup}\n{restored}\n{review}").as_bytes(), 4).unwrap();
        assert!(decode(format!("{setup}\n{restored}").as_bytes(), 4).is_none());
        assert!(decode(format!("{setup}\n{review}").as_bytes(), 4).is_none());
        let vault = &parsed.vaults[&VaultId([4; 16])];
        let policy = vault.restored.as_ref().unwrap();
        assert_eq!(policy.root, PathBuf::from(r"D:\Restored\vault"));
        assert_eq!(policy.checkpoint, [0x67; 32]);
        assert_eq!(policy.activity_principal, None);
        let configured = decode(
            format!("{setup}\n{restored}\t{USER}\n{review}").as_bytes(),
            4,
        )
        .unwrap();
        let record = configured.vaults[&VaultId([4; 16])]
            .restored
            .as_ref()
            .unwrap();
        assert_eq!(record.activity_principal, Some(PrincipalId([3; 16])));
        assert!(
            decode(
                format!("{setup}\n{restored}\t{RECORD}\n{review}").as_bytes(),
                4
            )
            .is_none()
        );
        assert!(decode(format!("{}\n{restored}\n{review}", sample()).as_bytes(), 4).is_none());
        assert!(
            decode(
                format!("{setup}\n{restored}\n{restored}\n{review}").as_bytes(),
                4
            )
            .is_none()
        );
        assert!(
            decode(
                format!(
                    "{setup}\n{}",
                    restored.replace(&checkpoint, &checkpoint[2..])
                )
                .as_bytes(),
                4
            )
            .is_none()
        );
    }

    #[test]
    fn protected_local_share_pins_the_pair_file_mode_and_explicit_manage_grant() {
        const RECIPIENT: &str = "08080808080808080808080808080808";
        const RECEIVING_KEY: &str = "09090909090909090909090909090909";
        let registration = format!(
            "registration\t{VAULT}\tLocal vault\tvault.example.invalid\t{RECEIVING_KEY}\tMAMCAQA="
        );
        let receiver = format!(
            "user\tS-1-5-21-1-2-3-1002\t{RECIPIENT}\tLocal recipient\nenrollment\t{RECIPIENT}\t{VAULT}\t{RECEIVING_KEY}"
        );
        let grant = format!("grant\t{USER}\t{VAULT}\t{RESOURCE}\tmanage-sharing");
        let receiver_grant = format!("grant\t{RECIPIENT}\t{VAULT}\t{RESOURCE}\tview");
        let share = format!("local-share\t{USER}\t{RECIPIENT}\t{VAULT}\t{RESOURCE}\tview");
        let base = format!("{}\n{receiver}\n{grant}\n{receiver_grant}", sample());
        let setup = format!("{base}\n{registration}");
        let parsed = decode(format!("{setup}\n{share}").as_bytes(), 4).unwrap();
        let owner = PrincipalId([3; 16]);
        let vault = VaultId([4; 16]);
        let recipient = PrincipalId([8; 16]);
        let file = ResourceId([7; 16]);
        let binding = &parsed.vaults[&vault].local_shares[&(owner, recipient, file)];
        assert_eq!(binding.owner_credential, [6; 16]);
        assert_eq!(binding.recipient_credential, [9; 16]);
        assert_eq!(binding.mode, Mode::View);
        assert!(parsed.grants.iter().any(|grant| grant.principal == owner
            && grant.vault == vault
            && grant.resources == [file]
            && grant.operations == [Operation::ManageSharing]));
        for invalid in [
            format!("{share}\n{share}"),
            format!("{share}\n{}", share.replace("\tview", "\tedit")),
            share.replace(RECIPIENT, USER),
            share.replace(RECIPIENT, RECEIVING_KEY),
            share.replace("\tview", "\texport"),
        ] {
            assert!(decode(format!("{setup}\n{invalid}").as_bytes(), 4).is_none());
        }
        let one_credential = receiver.replace(RECEIVING_KEY, CREDENTIAL);
        assert!(
            decode(
                format!("{}\n{one_credential}\n{registration}\n{share}", sample()).as_bytes(),
                4
            )
            .is_none()
        );
        assert!(decode(format!("{base}\n{share}").as_bytes(), 4).is_none());
    }

    #[test]
    fn recovery_policy_binds_a_separate_operator_and_recipient_to_one_enrollment() {
        const OPERATOR: &str = "08080808080808080808080808080808";
        const CUSTODIAN: &str = "09090909090909090909090909090909";
        const RECORD: &str = "0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a";
        const KEY: &str = "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b";
        let base = sample();
        let operator = format!("user\tS-1-5-21-1-2-3-1002\t{OPERATOR}\tRecovery operator");
        let registration =
            format!("registration\t{VAULT}\tLocal vault\tvault.example.invalid\t{KEY}\tMAMCAQA=");
        let recipient =
            format!("recovery-recipient\t{VAULT}\t{USER}\t{CUSTODIAN}\t{RECORD}\t{KEY}");
        let grant = format!("recovery-grant\t{OPERATOR}\t{VAULT}\t{USER}");
        let input = format!("{base}\n{operator}\n{registration}\n{recipient}\n{grant}");
        let policy = decode(input.as_bytes(), 4).unwrap();
        let vault = VaultId([4; 16]);
        assert_eq!(
            policy.recovery_grants,
            BTreeSet::from([(PrincipalId([8; 16]), vault, [6; 16])])
        );
        assert_eq!(
            policy.vaults[&vault].recovery_recipients[&[6; 16]],
            (
                PrincipalId([3; 16]),
                RecipientIdentity {
                    vault,
                    kind: RecipientKind::Recovery,
                    principal: PrincipalId([9; 16]),
                    record_id: [10; 16],
                    key_id: [11; 16],
                }
            )
        );

        for invalid in [
            input.replace(&operator, "").replace("\n\n", "\n"),
            format!("{base}\n{operator}\n{recipient}\n{grant}"),
            format!("{base}\n{operator}\n{registration}\n{grant}"),
            format!(
                "{base}\n{operator}\n{registration}\n{recipient}\n{}",
                grant.replace(USER, OPERATOR)
            ),
            format!("{input}\n{recipient}"),
            format!("{input}\n{grant}"),
            format!("{input}\textra"),
        ] {
            assert!(decode(invalid.as_bytes(), 4).is_none());
        }
    }

    #[test]
    fn malformed_policy_cannot_form_a_partial_configuration() {
        let sample = sample();
        assert!(decode(sample.as_bytes(), 1).is_none());
        assert!(decode(&vec![0; MAX_BYTES + 1], 4).is_none());
        for (original, replacement) in [
            ("Policy\t1", "Policy\t2"),
            ("\tview", "\tManagePolicy"),
            (":\\Vault\\Work", ":\\Vault\\..\\Work"),
            (":\\Vault\\Work", ":\\Vault\\Work:stream"),
            ("500\t100", "500\t500"),
            ("Built-in editor", "invisible\u{202e}label"),
            (ACCOUNT, "S-1-5-021-1-2-3-1001"),
            (PROMPT, EDITOR),
            ("grant", "unrecognized"),
        ] {
            assert!(
                decode(sample.replace(original, replacement).as_bytes(), 4).is_none(),
                "accepted {replacement:?}"
            );
        }
        let grant = sample.lines().last().unwrap();
        assert!(decode(format!("{sample}\n{grant}").as_bytes(), 4).is_none());
        let out_of_order = sample.replacen("enrollment", "grant", 1);
        assert!(decode(out_of_order.as_bytes(), 4).is_none());
    }

    /// `mexasafe-setup restore` writes this file's two policies (its test
    /// compares them): the staging one, then the one it promotes.
    #[cfg(all(windows, feature = "winfsp-pilot", mexasafe_native_workspace))]
    #[test]
    fn a_restore_of_three_folders_parses() {
        let text = include_str!("../fixtures/restored-folders.policy").replace("\r\n", "\n");
        let (staging, promoted) = text.split_once("=====\n").unwrap();
        let vault = VaultId([4; 16]);
        let staging = decode(staging.as_bytes(), 16).expect("staging policy");
        let paths = &staging.vaults[&vault];
        assert_eq!(paths.collections.len(), 3);
        assert_eq!(paths.restore.as_ref().unwrap().collection_keys.len(), 3);
        let promoted = decode(promoted.as_bytes(), 16).expect("promoted policy");
        let paths = &promoted.vaults[&vault];
        let restored = paths.restored.as_ref().unwrap();
        assert_eq!(promoted.protected_folder_mounts.len(), 2);
        for (collection, store) in &paths.collections {
            let scope = paths.first_imports[collection].collection;
            let directory =
                crate::auth::ledger::vault_backup::collection_path(&restored.root, scope);
            assert_eq!(*store, directory.join("vault.db"));
        }
    }
}
