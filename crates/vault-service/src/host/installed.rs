//! Load installed broker policy under the Windows service identity.

#[cfg(test)]
mod office_fixture;
#[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
pub(super) mod protected_policy;
mod vault_maintenance;
#[cfg(test)]
pub(super) use office_fixture::{
    desktop_trace_fixture_root, exchange_fixture_host_assertion, folder_first_fixture_root,
    load_office_fixture, media_renewal_fixture_enabled, media_save_fixture_enabled,
    milestone_3_attestation, milestone_3_authenticator, milestone_3_capture_hold,
    permits_media_fixture_approval, poll_office_fixture_control, replacement_fixture,
    report_office_fixture_failure, report_office_fixture_saves, setup_layout_fixture_enabled,
};
#[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
pub(super) use vault_maintenance::backup_vault_for_operator;
pub(super) use vault_maintenance::{
    backup_vault, complete_database_audit, discard_restore_material, export_database_audit,
    import_restore, restore_vault, retire_change_receipt, retire_export_receipt, revoke_credential,
    seal_audit_login, verify_vault_backup,
};

use std::{
    collections::{BTreeMap, BTreeSet},
    io,
    path::Path,
    ptr::{null, null_mut},
    sync::Arc,
};

use sha2::{Digest, Sha256};
use windows_sys::Win32::{
    Foundation::{
        ERROR_ACCESS_DENIED, ERROR_INVALID_DATA, ERROR_INVALID_IMAGE_HASH, ERROR_INVALID_PARAMETER,
        NO_ERROR,
    },
    System::Registry::{
        HKEY, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_64KEY, REG_BINARY, REG_OPTION_OPEN_LINK,
        RegCloseKey, RegOpenKeyExW, RegQueryValueExW,
    },
};

use vault_core::{
    policy::PrincipalId,
    storage::{
        envelope::CollectionIdentity,
        sqlite::{self, QuotaLimits, Store},
    },
};
use vault_protocol::{
    ProfileId, RequestId, ResourceId, VaultId,
    broker::{Mode, app_review::Kind},
    document::app_policy::VerificationIssue,
    windows::companion::{
        BrowserLaunch, SignedInWorkspaceOpen, SignedInWorkspaceScope, SignedInWorkspaceTarget,
        WorkspaceReview, WorkspaceTarget,
    },
};

use crate::{
    audit_health::Notice,
    auth::ledger::{
        Ledger,
        app_reviews::{AppReview, Decision},
        vault_backup, windows_key,
    },
    coordinator::{HandoffRoute, SetupScope},
    databases::postgres::{config::LoginScope, windows_credentials},
    documents::endpoint::workspace::{local_edit_workspace_budget, windows::pool::WorkspacePool},
    installed_policy::{
        self, AppIsolation, BROKER_CONTROL_PROFILE, DocumentProfile, Policy, WorkspaceBackend,
        WorkspaceHelperStart,
    },
    ipc::windows::{EncryptedAdapterStage, recover_private_document_stages, service_user_sid},
    isolation::windows::{RequiredModule, local_com},
    sessions::PresenceProfile,
    sharing::{HostEndpoint, WindowsBrokerSigningKey},
    windows_security::{
        ApplicationFileIdentity, Descriptor, PinnedApplication, PinnedServiceDirectory,
        create_service_directory, open_service_directory, pin_application_image,
        pin_fixed_ancestors, pin_service_directory,
    },
};

use super::{
    SESSION_CAPACITY,
    audit_events::publish_unavailable_document_profile,
    broker::{
        self, Enrollment,
        association::Manager,
        catalog::{Catalog, CollectionAppScope, VaultPaths},
        enrollment::manager,
        provider::{Provider, connection_observer},
    },
    devices, shared_host,
};

pub(super) struct Configuration {
    pub broker: broker::Configuration,
    pub devices: devices::Configuration,
    pub associations: Manager,
    pub enrollment_grants: BTreeSet<(PrincipalId, VaultId)>,
    pub recovery_grants: BTreeSet<(PrincipalId, VaultId, [u8; 16])>,
    pub setup_grants: BTreeSet<(PrincipalId, VaultId, [u8; 16])>,
    pub database_setup_grants: Vec<(PrincipalId, SetupScope)>,
    pub handoff_routes: BTreeMap<HandoffRoute, Mode>,
    pub file_copy_access: BTreeMap<(PrincipalId, VaultId, ResourceId), Mode>,
    pub enrollment: manager::Manager,
    pub audit_targets: Vec<super::audit_worker::Target>,
    pub application_images: Vec<PinnedApplication>,
    pub shared_host: Option<shared_host::Configuration>,
    pub shared_sources: super::shared_source::Policy,
    pub workspace_volumes: BTreeMap<String, installed_policy::WorkspaceBackend>,
}

const RESTORE_CANDIDATE: &str = "RestoreCandidate";
const APPLICATION_CANDIDATE: &str = "ApplicationPolicyCandidate";

pub(super) fn load() -> io::Result<Configuration> {
    let policy = startup_policy()?;
    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    protected_policy::recover_pending_releases(&policy)?;
    assemble(
        policy,
        #[cfg(test)]
        None,
    )
}

#[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
pub(super) fn reload() -> io::Result<Configuration> {
    assemble(
        startup_policy()?,
        #[cfg(test)]
        None,
    )
}

const APPROVAL_IMAGE: &str = "vault-approval.exe";

pub(super) fn check_uninstall_readiness() -> io::Result<()> {
    use windows_sys::Win32::Foundation::ERROR_BUSY;
    let policy = startup_policy()?;
    if policy.protected_folder_mounts.is_empty() {
        return Ok(());
    }
    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    match protected_policy::folder_assignments(&policy) {
        // Owner decision 2026-12-09: setup may finish before any key is enrolled;
        // its untouched folder assignments must not block uninstall.
        Ok(protected_policy::Assignments::Unenrolled) => return Ok(()),
        Ok(protected_policy::Assignments::Removable) => {
            return Err(io::Error::from_raw_os_error(
                windows_sys::Win32::Foundation::ERROR_NOT_READY as i32,
            ));
        }
        Ok(protected_policy::Assignments::InUse) | Err(_) => {}
    }
    Err(io::Error::from_raw_os_error(ERROR_BUSY as i32))
}

fn startup_policy() -> io::Result<Policy> {
    let key = verified_policy_key()?;
    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    {
        require_no_restore_candidate(&key)?;
        let bytes = key.read("Configuration", installed_policy::MAX_BYTES)?;
        let baseline = installed_policy::decode(&bytes, SESSION_CAPACITY).ok_or_else(untrusted)?;
        // Use one byte snapshot for both the baseline and its journal binding.
        let (edited, rows) = protected_policy::active(&bytes, baseline)?;
        let rows = rows
            .as_deref()
            .unwrap_or(std::str::from_utf8(&bytes).map_err(|_| untrusted())?);
        let edited = with_protected_sharing(&key, rows, edited);
        bind_release_policy(&key, edited)
    }
    #[cfg(not(all(feature = "winfsp-pilot", mexasafe_native_workspace)))]
    active_policy(&key)
}

#[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
fn with_protected_sharing(key: &RegistryKey, rows: &str, local: Policy) -> Policy {
    use super::audit_events::publish_protected_sharing_policy_failure;
    use installed_policy::protected_sharing::{self, Rejection};

    static SHARING: std::sync::OnceLock<Option<Vec<u8>>> = std::sync::OnceLock::new();
    let checked = |bytes: &[u8]| {
        protected_sharing::merge(rows, &local, bytes, SESSION_CAPACITY)
            .inspect_err(|error| {
                publish_protected_sharing_policy_failure(match error {
                    Rejection::Record => "invalid-record",
                    Rejection::Row => "disallowed-row",
                    Rejection::Scope => "invalid-protected-source-scope",
                    Rejection::Conflict => "conflicting-policy-rows",
                });
            })
            .ok()
    };
    let mut first = None;
    let record = SHARING.get_or_init(|| {
        match key.read("ProtectedSharingPolicy", protected_sharing::MAX_BYTES) {
            Ok(bytes) => {
                first = checked(&bytes);
                first.as_ref().map(|_| bytes)
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(_) => {
                publish_protected_sharing_policy_failure("unreadable-registry-value");
                None
            }
        }
    });
    first
        .or_else(|| record.as_deref().and_then(checked))
        .unwrap_or(local)
}

/// The configured archive destination, shown to the user before a backup.
#[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
pub(in crate::host) fn backup_destination(
    vault: VaultId,
) -> io::Result<Option<std::path::PathBuf>> {
    let mut policy = backup_policy(vault)?;
    Ok(policy
        .vaults
        .remove(&vault)
        .and_then(|paths| paths.backup)
        .map(|backup| backup.destination))
}

fn backup_policy(vault: VaultId) -> io::Result<Policy> {
    use vault_protocol::broker::protected_backup::{MAX_CONFIGURATION_BYTES, configuration_rows};

    let mut policy = startup_policy()?;
    let key = verified_policy_key()?;
    let record = match key.read("VaultBackupPolicy", MAX_CONFIGURATION_BYTES) {
        Ok(record) => record,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(policy),
        Err(error) => return Err(error),
    };
    let (configured, rows) = configuration_rows(&record).ok_or_else(untrusted)?;
    if configured != vault {
        return Ok(policy);
    }
    let active = key.read("Configuration", installed_policy::MAX_BYTES)?;
    let active = std::str::from_utf8(&active).map_err(|_| untrusted())?;
    let mut merged = String::with_capacity(active.len() + rows.len());
    for line in active.lines() {
        let mut fields = line.split('\t');
        let name = fields.next().unwrap_or_default();
        let configured_vault = fields.next().and_then(installed_policy::hex_bytes::<16>);
        if configured_vault == Some(vault.0)
            && matches!(
                name,
                "vault-backup"
                    | "vault-backup-root"
                    | "vault-backup-seal"
                    | "backup-collection-key"
                    | "vault-backup-pull-reader"
                    | "vault-replicate-collection"
            )
        {
            continue;
        }
        merged.push_str(line);
        merged.push('\n');
    }
    merged.push_str(rows);
    let mut supplemental =
        installed_policy::decode(merged.as_bytes(), SESSION_CAPACITY).ok_or_else(untrusted)?;
    let replacement = supplemental
        .vaults
        .get_mut(&vault)
        .and_then(|paths| paths.backup.take())
        .ok_or_else(untrusted)?;
    policy.vaults.get_mut(&vault).ok_or_else(untrusted)?.backup = Some(replacement);
    Ok(policy)
}

pub(crate) fn authorize_companion_lease(
    owner: &str,
    operator: &str,
    workspace: Option<WorkspaceReview>,
) -> io::Result<Option<AppIsolation>> {
    let key = protected_policy_key(owner)?;
    let policy = active_policy(&key)?;
    if !policy.accounts.contains_key(operator) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "companion operator is absent from the installed broker policy",
        ));
    }
    workspace
        .map(|review| {
            policy
                .companion_workspace_isolation(review.profile, review.revision)
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "companion workspace review does not match the installed broker policy",
                    )
                })
        })
        .transpose()
}

fn active_policy(key: &RegistryKey) -> io::Result<Policy> {
    require_no_restore_candidate(key)?;
    bind_release_policy(key, key.read_policy()?)
}

fn require_no_restore_candidate(key: &RegistryKey) -> io::Result<()> {
    match key.read(RESTORE_CANDIDATE, installed_policy::MAX_BYTES) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
        Ok(_) => Err(io::Error::other("a restore policy promotion is pending")),
    }
}

pub(crate) fn authorize_signed_in_workspace(
    owner: &str,
    request: SignedInWorkspaceOpen<'_>,
) -> io::Result<()> {
    let policy = active_policy(&protected_policy_key(owner)?)?;
    let profile = signed_in_workspace_policy(&policy, request)?;
    verify_profile_images(profile, false)
        .map_err(|issue| io::Error::other(ApplicationVerificationFailure::Profile(issue)))?;
    Ok(())
}

fn signed_in_workspace_policy<'a>(
    policy: &'a Policy,
    request: SignedInWorkspaceOpen<'_>,
) -> io::Result<&'a DocumentProfile> {
    if !policy.accounts.contains_key(request.operator_sid) {
        return Err(untrusted());
    }
    policy
        .signed_in_workspace_profile(request.review.profile, request.review.revision)
        .ok_or_else(untrusted)
}

pub(crate) fn companion_approval_program(
    owner: &str,
) -> io::Result<(std::path::PathBuf, PinnedApplication, std::path::PathBuf)> {
    let key = protected_policy_key(owner)?;
    let release = key.read(
        "ReleaseApplicationDigests",
        installed_policy::RELEASE_DIGEST_BYTES,
    )?;
    let release = installed_policy::decode_release_digests(&release).ok_or_else(untrusted)?;
    let policy = active_policy(&key)?;
    let executable = std::env::current_exe()?;
    let expected = executable
        .parent()
        .ok_or_else(untrusted)?
        .join(APPROVAL_IMAGE);
    if policy.application_digests.as_ref() != Some(&release)
        || !policy
            .prompt
            .path
            .to_str()
            .zip(expected.to_str())
            .is_some_and(|(actual, expected)| actual.eq_ignore_ascii_case(expected))
    {
        return Err(untrusted());
    }
    let image = pin_approval_image(&policy)?;
    Ok((policy.prompt.path, image, policy.workspace))
}

pub(crate) fn companion_profile_program(
    owner: &str,
) -> io::Result<(std::path::PathBuf, PinnedApplication)> {
    let key = protected_policy_key(owner)?;
    let digest = key
        .read("ReleaseProfileRuntimeDigest", 32)?
        .try_into()
        .map_err(|_| untrusted())?;
    let path = std::env::current_exe()?.with_file_name("vault-profile-runtime.exe");
    let mut image = pin_application_image(&path, None)?;
    if !image.matches_digest(digest)? {
        return Err(untrusted());
    }
    Ok((path, image))
}

pub(crate) fn browser_launch_program(
    owner: &str,
    request: BrowserLaunch<'_>,
) -> io::Result<crate::isolation::windows::BrowserProgram> {
    let key = protected_policy_key(owner)?;
    let policy = active_policy(&key)?;
    let desktop = policy.release_desktop_digest.ok_or_else(untrusted)?;
    let executable = std::env::current_exe()?;
    let directory = executable.parent().ok_or_else(untrusted)?;
    let expected = directory.join("vault-desktop.exe");
    let profile = policy
        .document_profiles
        .get(&request.review.profile)
        .ok_or_else(untrusted)?;
    if !policy.accounts.contains_key(request.operator_sid)
        || profile.review_revision != request.review.revision
        || !matches_release_browser(profile, desktop, &expected)
    {
        return Err(untrusted());
    }
    let image = pin_application_image(&expected, Some(desktop))?;
    image.require_protected_installation(directory)?;
    Ok(crate::isolation::windows::BrowserProgram {
        path: expected,
        image,
        parent: policy.workspace,
        code: profile.code_policy(),
        less_privileged_container: profile.less_privileged_container(),
        windows_system_environment: profile.windows_system_environment(),
        required_settings: profile.required_settings.clone(),
    })
}

fn matches_release_browser(profile: &DocumentProfile, digest: [u8; 32], expected: &Path) -> bool {
    profile.permits_release_browser_launch()
        && profile.sha256 == digest
        && profile
            .path
            .to_str()
            .zip(expected.to_str())
            .is_some_and(|(actual, expected)| actual.eq_ignore_ascii_case(expected))
}

pub(crate) struct PreparedWorkspaceTarget {
    root: String,
    leaf: String,
    _pin: PinnedServiceDirectory,
}

impl PreparedWorkspaceTarget {
    pub(crate) fn target(&self) -> WorkspaceTarget<'_> {
        WorkspaceTarget {
            slot: vault_protocol::windows::companion::workspace_slot_id(&self.root),
            leaf: &self.leaf,
        }
    }
}

pub(crate) fn pin_companion_workspace_target(
    owner: &str,
    review: WorkspaceReview,
    target: WorkspaceTarget<'_>,
) -> io::Result<PreparedWorkspaceTarget> {
    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    {
        let policy = active_policy(&protected_policy_key(owner)?)?;
        policy
            .companion_workspace_isolation(review.profile, review.revision)
            .ok_or_else(untrusted)?;
        let profile = policy
            .document_profiles
            .get(&review.profile)
            .ok_or_else(untrusted)?;
        pin_workspace_target(owner, &policy, profile, target)
    }
    #[cfg(not(all(feature = "winfsp-pilot", mexasafe_native_workspace)))]
    {
        let _ = (owner, review, target);
        Err(io::ErrorKind::Unsupported.into())
    }
}

pub(crate) fn pin_signed_in_workspace_target(
    owner: &str,
    request: SignedInWorkspaceOpen<'_>,
    target: SignedInWorkspaceTarget<'_>,
) -> io::Result<PreparedWorkspaceTarget> {
    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    {
        let policy = active_policy(&protected_policy_key(owner)?)?;
        let profile = signed_in_workspace_policy(&policy, request)?;
        if !policy.permits_signed_in_workspace_scope(profile, target.scope) {
            return Err(untrusted());
        }
        pin_workspace_target(owner, &policy, profile, target.target)
    }
    #[cfg(not(all(feature = "winfsp-pilot", mexasafe_native_workspace)))]
    {
        let _ = (owner, request, target);
        Err(io::ErrorKind::Unsupported.into())
    }
}

#[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
fn pin_workspace_target(
    owner: &str,
    policy: &Policy,
    profile: &DocumentProfile,
    target: WorkspaceTarget<'_>,
) -> io::Result<PreparedWorkspaceTarget> {
    let (root, backend) = select_workspace_target(
        &policy.workspace_volumes,
        profile.workspace_provider,
        profile.workspace_name.as_deref(),
        &target,
    )
    .ok_or_else(untrusted)?;
    Ok(PreparedWorkspaceTarget {
        root: root.to_owned(),
        leaf: target.leaf.to_owned(),
        _pin: crate::documents::endpoint::workspace::windows::pool::pin_local_workspace_slot(
            root, owner, backend,
        )?,
    })
}

#[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
fn select_workspace_target<'a>(
    volumes: &'a BTreeMap<String, WorkspaceBackend>,
    provider: Option<WorkspaceBackend>,
    workspace_name: Option<&str>,
    target: &WorkspaceTarget<'_>,
) -> Option<(&'a str, WorkspaceBackend)> {
    if workspace_name.is_some_and(|name| name != target.leaf) {
        return None;
    }
    volumes.iter().find_map(|(root, &backend)| {
        (backend.is_local_mount()
            && provider.is_none_or(|required| required == backend)
            && vault_protocol::windows::companion::workspace_slot_id(root) == target.slot)
            .then_some((root.as_str(), backend))
    })
}

pub(crate) fn signed_in_workspace_program(
    owner: &str,
    request: SignedInWorkspaceOpen<'_>,
    scope: SignedInWorkspaceScope,
    workspace: &PreparedWorkspaceTarget,
) -> io::Result<crate::isolation::windows::WorkspaceProgram> {
    let policy = active_policy(&protected_policy_key(owner)?)?;
    let profile = signed_in_workspace_policy(&policy, request)?;
    if !policy.permits_signed_in_workspace_scope(profile, scope) {
        return Err(untrusted());
    }
    reviewed_workspace_backend(&policy, profile, workspace)?;
    workspace_program(
        &policy.workspace,
        profile,
        workspace,
        AppIsolation::Contained,
        None,
        None,
    )
}

fn reviewed_workspace_backend(
    policy: &Policy,
    profile: &DocumentProfile,
    workspace: &PreparedWorkspaceTarget,
) -> io::Result<WorkspaceBackend> {
    let backend = *policy
        .workspace_volumes
        .get(&workspace.root)
        .ok_or_else(untrusted)?;
    if !backend.is_local_mount()
        || profile
            .workspace_provider
            .is_some_and(|required| required != backend)
        || profile
            .workspace_name
            .as_deref()
            .is_some_and(|name| name != workspace.leaf)
    {
        return Err(untrusted());
    }
    Ok(backend)
}

pub(crate) fn companion_workspace_program(
    owner: &str,
    review: WorkspaceReview,
    workspace: &PreparedWorkspaceTarget,
    scope: [u8; 64],
    protected_desktop: bool,
    helper: Option<WorkspaceReview>,
) -> io::Result<crate::isolation::windows::WorkspaceProgram> {
    let policy = active_policy(&protected_policy_key(owner)?)?;
    let isolation = policy
        .companion_workspace_isolation(review.profile, review.revision)
        .ok_or_else(untrusted)?;
    let profile = policy
        .document_profiles
        .get(&review.profile)
        .ok_or_else(untrusted)?;
    let backend = reviewed_workspace_backend(&policy, profile, workspace)?;
    let folder = (
        VaultId(scope[..16].try_into().map_err(|_| untrusted())?),
        scope[16..32].try_into().map_err(|_| untrusted())?,
        scope[32..48].try_into().map_err(|_| untrusted())?,
        scope[48..].try_into().map_err(|_| untrusted())?,
    );
    if !protected_desktop && !policy.normal_desktop_folders.contains(&folder) {
        return Err(untrusted());
    }
    let collection = CollectionIdentity {
        vault: folder.0,
        collection: folder.1,
        key_id: folder.2,
    };
    let successor = if helper.is_none() {
        profile
            .workspace_app_helpers
            .iter()
            .find_map(|(id, start)| {
                (*start == WorkspaceHelperStart::LauncherSuccessor).then_some(id)
            })
            .map(|id| {
                use crate::isolation::windows::{WorkspaceImage, companion::jobs::SuccessorPolicy};

                let successor = policy.document_profiles.get(id).ok_or_else(untrusted)?;
                if !profile.collections.contains(&collection)
                    || !successor.collections.contains(&collection)
                    || successor
                        .workspace_provider
                        .is_some_and(|required| required != backend)
                {
                    return Err(untrusted());
                }
                let mut verified = verify_profile_images(successor, false).map_err(|issue| {
                    io::Error::other(ApplicationVerificationFailure::Profile(issue))
                })?;
                Ok(SuccessorPolicy {
                    image: WorkspaceImage {
                        pin: Arc::new(verified.pins.remove(0)),
                        code: successor.code_policy(),
                        launcher_successor: true,
                    },
                    less_privileged_container: successor.less_privileged_container(),
                })
            })
            .transpose()?
    } else {
        None
    };
    let (profile, local_com) = if let Some(helper) = helper {
        let Some(WorkspaceHelperStart::LocalComServer(prog_id)) =
            profile.workspace_app_helpers.get(&helper.profile)
        else {
            return Err(untrusted());
        };
        let reviewed = policy
            .document_profiles
            .get(&helper.profile)
            .ok_or_else(untrusted)?;
        if !profile.collections.contains(&collection)
            || !reviewed.collections.contains(&collection)
            || reviewed.review_revision != helper.revision
            || reviewed
                .workspace_provider
                .is_some_and(|required| required != backend)
        {
            return Err(untrusted());
        }
        (reviewed, Some(prog_id.clone()))
    } else {
        (profile, None)
    };
    workspace_program(
        &policy.workspace,
        profile,
        workspace,
        isolation,
        local_com,
        successor,
    )
}

fn workspace_program(
    parent: &Path,
    profile: &DocumentProfile,
    workspace: &PreparedWorkspaceTarget,
    isolation: AppIsolation,
    local_com: Option<String>,
    successor: Option<crate::isolation::windows::companion::jobs::SuccessorPolicy>,
) -> io::Result<crate::isolation::windows::WorkspaceProgram> {
    let mut verified = verify_profile_images(profile, false)
        .map_err(|issue| io::Error::other(ApplicationVerificationFailure::Profile(issue)))?;
    let arguments = reviewed_workspace_arguments(
        profile.launch_arguments(),
        profile.file_argument,
        &workspace.root,
        &workspace.leaf,
        local_com.is_some(),
    )?;
    Ok(crate::isolation::windows::WorkspaceProgram {
        path: profile.path.clone(),
        parent: parent.to_path_buf(),
        image: verified.pins.remove(0),
        root: workspace.root.clone(),
        arguments,
        isolation,
        code: profile.code_policy(),
        less_privileged_container: profile.less_privileged_container(),
        workspace_working_directory: profile.workspace_working_directory,
        workspace_desktop_hooks: profile.workspace_desktop_hooks,
        workspace_temp: profile.workspace_temp(),
        required_settings: profile.required_settings.clone(),
        local_com,
        successor,
    })
}

fn reviewed_workspace_arguments(
    fixed_arguments: &[String],
    file_argument: installed_policy::WorkspaceFileArgument,
    root: &str,
    leaf: &str,
    local_com: bool,
) -> io::Result<Vec<String>> {
    let mut arguments = fixed_arguments.to_vec();
    if !local_com && let Some(index) = file_argument.position(arguments.len()) {
        let file = Path::new(root).join(leaf);
        let file = file.to_str().ok_or_else(untrusted)?;
        arguments.insert(index, file.to_owned());
    }
    Ok(arguments)
}
pub(super) fn audit_receiver_policy() -> io::Result<Option<super::audit_receiver::Policy>> {
    let key = verified_policy_key()?;
    let bytes = key.read("Configuration", installed_policy::MAX_BYTES)?;
    if !bytes.starts_with(super::audit_receiver::POLICY_PREFIX) {
        return Ok(None);
    }
    match key.read(RESTORE_CANDIDATE, installed_policy::MAX_BYTES) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
        Ok(_) => return Err(io::Error::other("a restore policy promotion is pending")),
    }
    super::audit_receiver::Policy::decode(&bytes)
        .map(Some)
        .ok_or_else(untrusted)
}

fn load_bound_policy() -> io::Result<Policy> {
    let key = verified_policy_key()?;
    bind_release_policy(&key, key.read_policy()?)
}

fn bind_release_policy(key: &RegistryKey, mut policy: Policy) -> io::Result<Policy> {
    match key.read(
        "ReleaseApplicationDigests",
        installed_policy::RELEASE_DIGEST_BYTES,
    ) {
        Ok(bytes) => {
            let current = std::env::current_exe()?;
            let directory = current.parent().ok_or_else(untrusted)?;
            policy
                .bind_release_digests(
                    &directory.join("vault-editor.exe"),
                    &directory.join(APPROVAL_IMAGE),
                    &bytes,
                )
                .ok_or_else(untrusted)?;
            match key.read(
                "ReleaseClientDigests",
                installed_policy::RELEASE_CLIENT_DIGEST_BYTES,
            ) {
                Ok(clients) => policy
                    .bind_release_client_digests(
                        &directory.join("vault-desktop.exe"),
                        &directory.join("vault-sqlite-connector.exe"),
                        &clients,
                    )
                    .ok_or_else(untrusted)?,
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    if !policy.shared_recipients.is_empty() && policy.shared_listener.is_none() {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "shared recipients require a configured listener",
        ));
    }
    Ok(policy)
}

pub(super) fn verify_restored_policy(vault: VaultId, expected_hash: [u8; 32]) -> io::Result<()> {
    let key = verified_policy_key()?;
    let record = key.read(RESTORE_CANDIDATE, installed_policy::MAX_BYTES)?;
    let actual: [u8; 32] = Sha256::digest(&record).into();
    if actual != expected_hash {
        return Err(untrusted());
    }
    let policy = installed_policy::decode(&record, SESSION_CAPACITY).ok_or_else(untrusted)?;
    let policy = bind_release_policy(&key, policy)?;
    if policy
        .vaults
        .get(&vault)
        .and_then(|paths| paths.restored.as_ref())
        .is_none()
    {
        return Err(untrusted());
    }
    let owner = service_user_sid().map_err(|_| untrusted())?;
    let _workspace = pin_service_directory(&policy.workspace, &owner)?;
    let _images = pin_required_apps(&policy)?;
    verify_restored_vault_paths(&policy, RestoreValidation::ReviewCandidate)?;
    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    protected_policy::prepare_restored_policy(&key.read_policy()?, &policy, vault, expected_hash)?;
    Ok(())
}

pub(super) fn verify_installation() -> io::Result<()> {
    let status = |code: u32| io::Error::from_raw_os_error(code as i32);
    let policy = load_bound_policy().map_err(|_| status(ERROR_INVALID_DATA))?;
    let owner = service_user_sid().map_err(|_| status(ERROR_ACCESS_DENIED))?;
    let _workspace_ancestors =
        pin_fixed_ancestors(&policy.workspace).map_err(|_| status(ERROR_ACCESS_DENIED))?;
    let _workspace = open_service_directory(&policy.workspace, &owner)
        .map_err(|_| status(ERROR_ACCESS_DENIED))?;
    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    for (root, backend) in &policy.workspace_volumes {
        if *backend == installed_policy::WorkspaceBackend::WinFspLocal {
            // ADR 0776: installation must reject an unsafe or occupied local slot.
            crate::documents::endpoint::workspace::windows::pool::pin_winfsp_slot(root)
                .map_err(|_| status(ERROR_ACCESS_DENIED))?;
        }
    }
    #[cfg(all(feature = "dokany-pilot", mexasafe_native_workspace))]
    {
        use crate::documents::endpoint::workspace::windows::{pool, winfsp::native::dokany};
        let mut roots = policy
            .workspace_volumes
            .iter()
            .filter_map(|(path, backend)| {
                (*backend == installed_policy::WorkspaceBackend::Dokany).then_some(path)
            })
            .peekable();
        if roots.peek().is_some() && !dokany::available() {
            return Err(status(windows_sys::Win32::Foundation::ERROR_NOT_READY));
        }
        for root in roots {
            pool::pin_dokany_slot(root).map_err(|_| status(ERROR_ACCESS_DENIED))?;
        }
    }
    let _images = pin_required_apps(&policy).map_err(|_| status(ERROR_INVALID_IMAGE_HASH))?;
    for profile in policy.document_profiles.values() {
        profile
            .verify_images(pin_document_image)
            .ok_or_else(|| status(ERROR_INVALID_IMAGE_HASH))?;
    }
    for connector in policy.database_connectors.values() {
        pin_document_image(&connector.executable, connector.sha256, None)
            .ok_or_else(|| status(ERROR_INVALID_IMAGE_HASH))?;
    }
    Ok(())
}

/// Check one configured file workflow under the installed service identity.
/// Image verification uses the same pins as normal startup.
pub(super) fn verify_application(profile: ProfileId) -> io::Result<()> {
    let policy = load_bound_policy()
        .map_err(|_| io::Error::other(ApplicationVerificationFailure::PolicyUnavailable))?;
    verify_application_in_policy(&policy, profile, false)
}

pub(super) fn verify_application_candidate(profile: ProfileId, sha256: [u8; 32]) -> io::Result<()> {
    verify_application_in_policy(&application_candidate_policy(sha256)?, profile, true)
}

fn application_candidate_policy(sha256: [u8; 32]) -> io::Result<Policy> {
    let unavailable = || io::Error::other(ApplicationVerificationFailure::PolicyUnavailable);
    let key = verified_policy_key().map_err(|_| unavailable())?;
    let record = key
        .read(APPLICATION_CANDIDATE, installed_policy::MAX_BYTES)
        .map_err(|_| unavailable())?;
    let actual: [u8; 32] = Sha256::digest(&record).into();
    if actual != sha256 {
        return Err(unavailable());
    }
    let policy = installed_policy::decode(&record, SESSION_CAPACITY).ok_or_else(unavailable)?;
    bind_release_policy(&key, policy).map_err(|_| unavailable())
}

#[derive(Debug, Eq, PartialEq)]
pub(super) struct ApplicationReviewTarget {
    pub vault: VaultId,
    pub ticket: RequestId,
    pub package_digest: Option<[u8; 32]>,
}

pub(super) fn verify_application_review(
    profile: ProfileId,
    policy_digest: [u8; 32],
    target: ApplicationReviewTarget,
) -> io::Result<()> {
    let active = load_bound_policy()?;
    let (_directory, ledger, review) = load_app_review(&active, target.vault, target.ticket)?;
    let candidate = application_candidate_policy(policy_digest)?;
    let scope = CollectionIdentity {
        vault: target.vault,
        collection: review.candidate.collection,
        key_id: review.generation,
    };
    let rejected = || io::Error::other(ApplicationVerificationFailure::ReviewMismatch);
    let paths = active.vaults.get(&target.vault).ok_or_else(rejected)?;
    let folder = broker::app_review::review_collection(
        &paths.folder_migrations,
        &paths.first_imports,
        scope.collection,
    )
    .filter(|folder| folder.scope.collection == scope && folder.operator == review.requester)
    .ok_or_else(rejected)?;
    if !active
        .enrollments
        .contains_key(&(review.requester, target.vault))
        || !folder.published(&ledger).map_err(|_| rejected())?
    {
        return Err(rejected());
    }
    let configured = candidate
        .document_profiles
        .get(&profile)
        .ok_or_else(rejected)?;
    if !matches_review_material(
        review.candidate.kind,
        review.candidate.digest,
        configured.sha256,
        target.package_digest,
    ) || configured.publisher == [0; 32]
        || !configured.allow_view
        || configured.allow_edit != (review.candidate.mode == Mode::Edit)
        || configured.handoff_helper
        || !configured.resources.is_empty()
        || configured.collections != [scope]
    {
        return Err(rejected());
    }
    let decision = Decision::Approved {
        profile,
        digest: configured.sha256,
        revision: configured.review_revision,
    };
    if review.decision != Decision::Pending && review.decision != decision {
        return Err(rejected());
    }
    verify_application_in_policy(&candidate, profile, true)?;
    ledger
        .decide_app_review(&review, decision)
        .map_err(|_| rejected())
}

fn matches_review_material(
    kind: Kind,
    requested: [u8; 32],
    executable: [u8; 32],
    package: Option<[u8; 32]>,
) -> bool {
    match kind {
        Kind::Executable => package.is_none() && executable == requested,
        Kind::Installer => package == Some(requested),
    }
}

pub(super) fn decline_application_review(vault: VaultId, ticket: RequestId) -> io::Result<()> {
    let policy = load_bound_policy()?;
    let (_directory, ledger, review) = load_app_review(&policy, vault, ticket)?;
    ledger
        .decide_app_review(&review, Decision::Declined)
        .map_err(|_| io::Error::other(ApplicationVerificationFailure::ReviewMismatch))
}

fn load_app_review(
    policy: &Policy,
    vault: VaultId,
    ticket: RequestId,
) -> io::Result<(PinnedServiceDirectory, Ledger, AppReview)> {
    let rejected = || io::Error::other(ApplicationVerificationFailure::ReviewMismatch);
    let path = &policy.vaults.get(&vault).ok_or_else(rejected)?.ledger;
    let owner = service_user_sid().map_err(|_| rejected())?;
    let directory = pin_service_directory(path, &owner).map_err(|_| rejected())?;
    let ledger = windows_key::open(path, vault).map_err(|_| rejected())?;
    let review = ledger
        .app_review_for_maintenance(ticket)
        .map_err(|_| rejected())?
        .ok_or_else(rejected)?;
    Ok((directory, ledger, review))
}

fn verify_application_in_policy(
    policy: &Policy,
    profile: ProfileId,
    require_reviewed_digest: bool,
) -> io::Result<()> {
    let configured = policy
        .document_profiles
        .get(&profile)
        .ok_or_else(|| io::Error::other(ApplicationVerificationFailure::ProfileMissing))?;
    let unavailable = |issue| {
        let failure = ApplicationVerificationFailure::Profile(issue);
        publish_unavailable_document_profile(profile, failure.audit_reason());
        io::Error::other(failure)
    };
    let owner =
        service_user_sid().map_err(|_| unavailable(VerificationIssue::WorkspaceUnavailable))?;
    let _workspace = pin_service_directory(&policy.workspace, &owner)
        .map_err(|_| unavailable(VerificationIssue::WorkspaceUnavailable))?;
    let mut encrypted_stage_available = None;
    let _images = verify_document_profile(
        configured,
        &policy.workspace,
        named_workspace_configured(
            policy,
            configured.companion_workspace() || configured.isolation() == AppIsolation::Contained,
            configured.workspace_provider,
        ),
        &mut encrypted_stage_available,
        require_reviewed_digest,
    )
    .map_err(unavailable)?;
    let mut helper_images = Vec::new();
    let mut providers_by_collection =
        vec![configured.workspace_provider; configured.collections.len()];
    for (&id, start) in &configured.workspace_app_helpers {
        if !start.required() {
            continue;
        }
        let helper = policy
            .document_profiles
            .get(&id)
            .ok_or_else(|| unavailable(VerificationIssue::DependencyUnverified))?;
        if let WorkspaceHelperStart::LocalComServer(prog_id) = start {
            local_com::verify(prog_id, &helper.path, helper.launch_arguments())
                .map_err(|_| unavailable(VerificationIssue::DependencyUnverified))?;
        }
        if let Some(provider) = helper.workspace_provider {
            for (scope, required) in configured
                .collections
                .iter()
                .zip(&mut providers_by_collection)
            {
                if helper.collections.contains(scope) {
                    *required =
                        WorkspaceBackend::combine_requirements(*required, Some(provider))
                            .map_err(|()| unavailable(VerificationIssue::WorkspaceUnavailable))?;
                }
            }
        }
        let verified = verify_document_profile(
            helper,
            &policy.workspace,
            named_workspace_configured(policy, true, helper.workspace_provider),
            &mut encrypted_stage_available,
            // This is an existing helper profile with its own signed-update policy.
            false,
        )
        .map_err(|issue| {
            unavailable(match issue {
                VerificationIssue::WorkspaceUnavailable => issue,
                _ => VerificationIssue::DependencyUnverified,
            })
        })?;
        helper_images.push(verified);
    }
    if configured.uses_named_workspace() {
        let pool = WorkspacePool::from_installed(
            policy
                .workspace_volumes
                .iter()
                .map(|(path, &backend)| (path.clone(), backend)),
        );
        let transfer_limit = configured.transfer_limit();
        let contained = configured.isolation() == AppIsolation::Contained;
        let budget = if configured.folder_wide_edit {
            vault_protocol::document::edit_workspace::EditWorkspace::collection_temporary_budget(
                u64::from(transfer_limit),
            )
        } else {
            local_edit_workspace_budget(
                transfer_limit,
                contained && configured.allow_edit,
                configured.workspace_temp(),
            )
        };
        let mut providers: BTreeSet<_> = providers_by_collection.into_iter().collect();
        if providers.is_empty() || !configured.resources.is_empty() {
            providers.insert(configured.workspace_provider);
        }
        for provider in providers {
            let _volume = pool
                .acquire(
                    &policy.workspace,
                    transfer_limit,
                    budget,
                    // ADR 0776: preflight must reserve the same mount kind as a live open.
                    configured.isolation(),
                    configured.companion_workspace(),
                    provider,
                )
                .map_err(|error| {
                    if error.kind() == io::ErrorKind::StorageFull {
                        let failure = ApplicationVerificationFailure::WorkspaceStorageFull;
                        publish_unavailable_document_profile(profile, failure.audit_reason());
                        io::Error::other(failure)
                    } else {
                        unavailable(VerificationIssue::WorkspaceUnavailable)
                    }
                })?;
        }
    }
    Ok(())
}

#[derive(Debug)]
pub(super) enum ApplicationVerificationFailure {
    Profile(VerificationIssue),
    ProfileMissing,
    PolicyUnavailable,
    WorkspaceStorageFull,
    ReviewMismatch,
}

impl ApplicationVerificationFailure {
    fn audit_reason(&self) -> &'static str {
        use VerificationIssue::*;
        match self {
            Self::Profile(ProfileIncomplete) => "profile-incomplete",
            Self::Profile(ImageMissing) => "image-missing",
            Self::Profile(ImageChanged) => "image-changed",
            Self::Profile(ImageUnverified) => "image-unverified",
            Self::Profile(PublisherUnverified) => "publisher-unverified",
            Self::Profile(DependencyUnverified) => "dependency-unverified",
            Self::Profile(WorkspaceUnavailable) => "workspace-unavailable",
            Self::ProfileMissing => "profile-missing",
            Self::PolicyUnavailable => "policy-unavailable",
            Self::WorkspaceStorageFull => "workspace-storage-full",
            Self::ReviewMismatch => "review-mismatch",
        }
    }

    pub(super) fn code(&self) -> u32 {
        match self {
            Self::Profile(issue) => *issue as u32,
            Self::ProfileMissing => 8,
            Self::PolicyUnavailable => 9,
            Self::WorkspaceStorageFull => 10,
            Self::ReviewMismatch => 11,
        }
    }
}

impl std::fmt::Display for ApplicationVerificationFailure {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            out,
            "Application profile verification failed (code {})",
            self.code()
        )
    }
}

impl std::error::Error for ApplicationVerificationFailure {}

pub(super) fn provision_workspace() -> io::Result<()> {
    let policy = load_policy()?;
    let _ancestors = pin_fixed_ancestors(&policy.workspace)?;
    let owner = service_user_sid().map_err(|_| untrusted())?;
    if policy.workspace.try_exists()? {
        open_service_directory(&policy.workspace, &owner)?;
    } else {
        create_service_directory(&policy.workspace, &owner)?;
    }
    Ok(())
}

pub(super) fn provision_ledger(vault: VaultId) -> io::Result<()> {
    let policy = load_policy()?;
    let paths = policy.vaults.get(&vault).ok_or_else(untrusted)?;
    if policy
        .enrollments
        .keys()
        .any(|(_, configured)| *configured == vault)
    {
        return Err(untrusted());
    }
    windows_key::provision_new_directory(&paths.ledger, vault).map_err(|error| match error {
        windows_key::Error::Io(error) => error,
        windows_key::Error::UntrustedFile => untrusted(),
        _ => io::Error::other("vault ledger provisioning failed"),
    })
}

pub(super) fn seal_postgres_login(
    vault: VaultId,
    resource: ResourceId,
    scope: LoginScope,
) -> io::Result<()> {
    let policy = load_policy()?;
    let server = policy
        .vaults
        .get(&vault)
        .and_then(|paths| paths.postgres.get(&resource))
        .ok_or_else(untrusted)?;
    windows_credentials::seal_login(server, scope)
        .map_err(|_| io::Error::other("PostgreSQL login could not be sealed"))
}

pub(super) fn seal_sqlserver_login(
    vault: VaultId,
    resource: ResourceId,
    scope: crate::databases::sql_server::LoginScope,
) -> io::Result<()> {
    let policy = load_policy()?;
    let server = policy
        .vaults
        .get(&vault)
        .and_then(|paths| paths.sql_server.get(&resource))
        .ok_or_else(untrusted)?;
    crate::databases::sql_server::credentials::import(server, scope)
        .map_err(|_| io::Error::other("SQL Server login could not be sealed"))
}

pub(super) fn provision_collection(scope: CollectionIdentity) -> io::Result<()> {
    let policy = load_policy()?;
    let (path, limits) = collection_policy(&policy, scope)?;
    let owner = service_user_sid().map_err(|_| untrusted())?;
    provision_new_store(path, &owner, scope, limits.unwrap_or_default())
}

pub(super) fn apply_collection_quotas(scope: CollectionIdentity) -> io::Result<()> {
    let policy = load_policy()?;
    let (path, limits) = collection_policy(&policy, scope)?;
    let limits = limits.ok_or_else(untrusted)?;
    let owner = service_user_sid().map_err(|_| untrusted())?;
    let _directory = pin_service_directory(path.parent().ok_or_else(untrusted)?, &owner)?;
    let mut store = Store::open(path, scope).map_err(store_error)?;
    store.set_quota_limits(limits).map_err(|error| match error {
        sqlite::Error::QuotaExceeded(_) => {
            io::Error::from_raw_os_error(ERROR_INVALID_PARAMETER as i32)
        }
        error => store_error(error),
    })
}

fn collection_policy(
    policy: &Policy,
    scope: CollectionIdentity,
) -> io::Result<(&Path, Option<QuotaLimits>)> {
    let vault = policy.vaults.get(&scope.vault).ok_or_else(untrusted)?;
    if vault
        .first_imports
        .get(&scope.collection)
        .is_some_and(|configured| configured.collection != scope)
        || vault
            .folder_migrations
            .get(&scope.collection)
            .is_some_and(|configured| configured.scope.collection != scope)
        || vault.databases.values().any(|configured| {
            configured.collection.collection == scope.collection && configured.collection != scope
        })
    {
        return Err(untrusted());
    }
    let path = vault
        .collections
        .get(&scope.collection)
        .ok_or_else(untrusted)?;
    Ok((
        path.as_path(),
        vault.collection_quotas.get(&scope.collection).copied(),
    ))
}

fn provision_new_store(
    path: &Path,
    owner: &str,
    scope: CollectionIdentity,
    limits: QuotaLimits,
) -> io::Result<()> {
    let parent = path.parent().ok_or_else(untrusted)?;
    let _directory = create_service_directory(parent, owner)?;
    let store = Store::create_with_limits(path, scope, limits).map_err(store_error)?;
    drop(store);
    drop(Store::open(path, scope).map_err(store_error)?);
    Ok(())
}

fn store_error(error: sqlite::Error) -> io::Error {
    match error {
        sqlite::Error::Io(error) => error,
        _ => io::Error::other("collection store provisioning could not be verified"),
    }
}

fn load_policy() -> io::Result<Policy> {
    verified_policy_key()?.read_policy()
}

pub(super) fn verify_shared_broker_key() -> io::Result<()> {
    let configured = load_policy()?.shared_broker_signer.ok_or_else(untrusted)?;
    WindowsBrokerSigningKey::open(&configured.owner, configured.slot, &configured.public_key)
        .map(drop)
}

pub(super) fn verify_shared_host_certificate() -> io::Result<()> {
    let certificate = load_policy()?
        .shared_host_certificate
        .ok_or_else(untrusted)?;
    HostEndpoint::from_service_certificate(&certificate.owner, certificate.leaf_sha256).map(drop)
}

fn verified_policy_key() -> io::Result<RegistryKey> {
    let sid = service_user_sid().map_err(|_| untrusted())?;
    protected_policy_key(&sid)
}

fn protected_policy_key(sid: &str) -> io::Result<RegistryKey> {
    // The service reads policy for a dedicated account and must never run
    // as either of the two management identities in this descriptor.
    if matches!(sid, "S-1-5-18" | "S-1-5-19" | "S-1-5-20" | "S-1-5-32-544") {
        return Err(untrusted());
    }
    let expected = Descriptor::parse(&format!("O:BAD:P(A;;KA;;;SY)(A;;KA;;;BA)(A;;KR;;;{sid})"))?;
    let key = RegistryKey::open()?;
    if !expected.matches_registry_key(key.0)? {
        return Err(untrusted());
    }
    Ok(key)
}

fn pin_required_apps(policy: &Policy) -> io::Result<Vec<PinnedApplication>> {
    let digests = policy.application_digests.as_ref();
    let publishers = policy.application_publishers.as_ref();
    if policy.reference_editor.is_none() && digests.is_none() {
        return Err(untrusted());
    }
    let mut application_images = vec![pin_approval_image(policy)?];
    if let Some(digest) = policy.shared_reader_service_image {
        application_images.push(pin_application_image(
            &std::env::current_exe()?,
            Some(digest),
        )?);
    }
    if let Some((configured, _)) = &policy.reference_editor {
        let image = pin_application_image(&configured.path, digests.and_then(|pins| pins.editor))
            .map_err(|_| {
            io::Error::new(io::ErrorKind::PermissionDenied, "untrusted editor image")
        })?;
        if let Some(publisher) = publishers.and_then(|pins| pins.editor)
            && !image.matches_publisher(publisher)?
        {
            return Err(untrusted());
        }
        application_images.push(image);
    }
    Ok(application_images)
}

fn pin_approval_image(policy: &Policy) -> io::Result<PinnedApplication> {
    let digests = policy.application_digests.as_ref();
    let prompt = pin_application_image(&policy.prompt.path, digests.map(|pins| pins.prompt))
        .map_err(|_| io::Error::new(io::ErrorKind::PermissionDenied, "untrusted approval image"))?;
    if let Some(publishers) = &policy.application_publishers
        && (digests.is_none() || !prompt.matches_publisher(publishers.prompt)?)
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "untrusted application publisher",
        ));
    }
    Ok(prompt)
}

fn assemble(
    mut policy: Policy,
    #[cfg(test)] software_authenticator: Option<
        Arc<std::sync::Mutex<crate::auth::software_authenticator::SoftwareAuthenticator>>,
    >,
) -> io::Result<Configuration> {
    let owner = service_user_sid().map_err(|_| untrusted())?;
    let _workspace_ancestors = pin_fixed_ancestors(&policy.workspace)?;
    let _workspace = open_service_directory(&policy.workspace, &owner)?;
    let mut application_images = pin_required_apps(&policy)?;
    let mut applications = BTreeMap::from([(BROKER_CONTROL_PROFILE, "Mexasafe".to_owned())]);
    let reference_editor = policy.reference_editor.as_ref().map(|(configured, label)| {
        applications.insert(configured.profile, label.clone());
        broker::ReferenceEditor {
            profile: configured.profile,
            executable: configured.path.clone(),
            label: label.clone(),
        }
    });
    let workspace = policy.workspace.clone();
    let mut profile_review: BTreeMap<_, _> = policy
        .document_profiles
        .iter()
        .filter(|(_, profile)| profile.allow_view && !profile.handoff_helper)
        .map(|(&id, profile)| {
            (
                id,
                broker::DocumentAppReview {
                    digest: profile.sha256,
                    revision: profile.review_revision,
                    label: profile.label.clone(),
                    editable: profile.allow_edit,
                    issue: Some(VerificationIssue::ProfileIncomplete),
                    integration: profile.review_integration(),
                    resources: profile.resources.clone(),
                    collections: profile.collections.clone(),
                },
            )
        })
        .collect();
    let mut encrypted_stage_available = None;
    // ADR 0776: publish profiles only when their required mount kind is configured.
    let workspace_options = |profile: &DocumentProfile| {
        (
            profile.companion_workspace() || profile.isolation() == AppIsolation::Contained,
            profile.workspace_provider,
        )
    };
    let mut workspace_available = BTreeMap::new();
    for configured in policy
        .document_profiles
        .values()
        .filter(|profile| profile.uses_named_workspace())
    {
        let (local, provider) = workspace_options(configured);
        workspace_available
            .entry((local, provider))
            .or_insert_with(|| named_workspace_configured(&policy, local, provider));
    }
    let invalid_com_registrations: BTreeSet<_> = policy
        .document_profiles
        .iter()
        .filter_map(|(&profile, configured)| {
            configured
                .workspace_app_helpers
                .iter()
                .any(|(id, start)| {
                    let WorkspaceHelperStart::LocalComServer(prog_id) = start else {
                        return false;
                    };
                    policy.document_profiles.get(id).is_none_or(|helper| {
                        local_com::verify(prog_id, &helper.path, helper.launch_arguments()).is_err()
                    })
                })
                .then_some(profile)
        })
        .collect();
    let mut launch_checks = BTreeMap::new();
    let mut verification_failures = BTreeMap::new();
    let mut unavailable_profiles = Vec::new();
    application_images.extend(
        policy
            .retain_verified_documents(
                |profile, configured| {
                    let checked = if invalid_com_registrations.contains(&profile) {
                        Err(VerificationIssue::DependencyUnverified)
                    } else {
                        verify_document_profile(
                            configured,
                            &workspace,
                            workspace_available
                                .get(&workspace_options(configured))
                                .copied()
                                .unwrap_or(false),
                            &mut encrypted_stage_available,
                            false,
                        )
                    };
                    let mut verified = match checked {
                        Ok(verified) => verified,
                        Err(issue) => {
                            verification_failures.insert(profile, issue);
                            return None;
                        }
                    };
                    if let Some(review) = profile_review.get_mut(&profile) {
                        review.issue = None;
                    }
                    let pins = std::mem::take(&mut verified.pins);
                    launch_checks.insert(profile, verified);
                    Some(pins)
                },
                |profile| unavailable_profiles.push(profile),
            )
            .into_iter()
            .flatten(),
    );
    for profile in unavailable_profiles {
        let issue = verification_failures.remove(&profile).unwrap_or_else(|| {
            if launch_checks.contains_key(&profile) {
                VerificationIssue::DependencyUnverified
            } else {
                VerificationIssue::ProfileIncomplete
            }
        });
        if let Some(review) = profile_review.get_mut(&profile) {
            review.issue = Some(issue);
        }
        publish_unavailable_document_profile(
            profile,
            ApplicationVerificationFailure::Profile(issue).audit_reason(),
        );
    }
    let mut document_profiles = BTreeMap::new();
    let release_browser = policy
        .release_desktop_digest
        .map(|digest| {
            let executable = std::env::current_exe()?;
            let directory = executable.parent().ok_or_else(untrusted)?;
            Ok::<_, io::Error>((digest, directory.join("vault-desktop.exe")))
        })
        .transpose()?;
    for (&profile, configured) in &policy.document_profiles {
        let verified = launch_checks.remove(&profile).ok_or_else(untrusted)?;
        applications.insert(profile, configured.label.clone());
        document_profiles.insert(
            profile,
            broker::DocumentLaunch {
                file_types: configured.file_types.clone(),
                executable: configured.path.clone(),
                label: configured.label.clone(),
                allow_view: configured.allow_view,
                allow_edit: configured.allow_edit,
                handoff_helper: configured.handoff_helper,
                read_handle: configured.uses_read_handle(),
                named_workspace: configured.uses_named_workspace(),
                workspace_provider: configured.workspace_provider,
                workspace_working_directory: configured.workspace_working_directory,
                workspace_app_helpers: configured.workspace_app_helpers.clone(),
                workspace_name: configured.workspace_name.clone(),
                workspace_temp: configured.workspace_temp(),
                transfer_limit: configured.transfer_limit(),
                launch_policy: crate::isolation::windows::LaunchPolicy {
                    // ADR 0776: isolation is chosen by protected service policy.
                    isolation: configured.isolation(),
                    code: configured.code_policy(),
                    less_privileged_container: configured.less_privileged_container(),
                    windows_system_environment: configured.windows_system_environment(),
                    use_interactive_launch_context: false,
                    companion_workspace: configured.companion_workspace(),
                    workspace_temp_root: None,
                    collection_temp: false,
                    workspace_working_directory: None,
                    workspace_desktop_hooks: configured.workspace_desktop_hooks,
                    arguments: configured.launch_arguments().to_vec(),
                    file_argument: configured.file_argument,
                    required_loaded_modules: verified.modules,
                    required_settings: configured.required_settings.clone(),
                    workspace_helpers: verified
                        .helpers
                        .into_iter()
                        .map(|pin| crate::isolation::windows::WorkspaceImage {
                            pin,
                            code: configured.code_policy(),
                            launcher_successor: false,
                        })
                        .collect(),
                    workspace_on_demand_helpers: Vec::new(),
                    workspace_helper_startups: Vec::new(),
                    folder_wide_edit: configured.folder_wide_edit,
                    verified_image: Some(verified.image),
                    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
                    verified_build: verified.build,
                    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
                    verified_profile_revision: Some(configured.review_revision),
                    browser_review: release_browser
                        .as_ref()
                        .filter(|(digest, path)| matches_release_browser(configured, *digest, path))
                        .map(|_| WorkspaceReview {
                            profile,
                            revision: configured.review_revision,
                        }),
                    workspace_review: (configured.companion_workspace()
                        || (configured.uses_named_workspace()
                            && configured.isolation() == AppIsolation::Contained))
                        .then_some(WorkspaceReview {
                            profile,
                            revision: configured.review_revision,
                        }),
                },
                resources: configured.resources.clone(),
                collections: configured.collections.clone(),
            },
        );
    }
    verify_restored_vault_paths(&policy, RestoreValidation::ActivePolicy)?;
    let mut export_stage_directories = BTreeMap::new();
    for directory in std::iter::once(&policy.workspace).chain(&policy.export_stage_directories) {
        let volume = recover_private_document_stages(directory, &owner).map_err(|error| {
            io::Error::new(error.kind(), "private document stage recovery failed")
        })?;
        if export_stage_directories
            .insert(volume, directory.clone())
            .is_some()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "duplicate export staging volume",
            ));
        }
    }
    let (devices, association_source) = devices::Configuration::new(
        policy.monitor.capacity,
        policy.monitor.lease_ms,
        policy.monitor.interval,
    )?;
    let first_import_grants = policy
        .vaults
        .values()
        .flat_map(|vault| vault.first_imports.values())
        .map(|import| {
            (
                import.operator,
                import.collection.vault,
                import.collection.collection,
            )
        });
    let folder_grants = policy
        .vaults
        .values()
        .flat_map(|vault| vault.folder_migrations.values())
        .map(|migration| {
            let collection = migration.scope.collection;
            (migration.operator, collection.vault, collection.collection)
        });
    let setup_grants = first_import_grants.chain(folder_grants).collect();
    let database_setup_grants = policy
        .vaults
        .values()
        .flat_map(|vault| vault.database_setups.values())
        .map(|configured| (configured.operator, configured.scope()))
        .chain(policy.vaults.values().flat_map(|vault| {
            vault
                .postgres_setups
                .values()
                .map(|configured| (configured.operator, configured.scope()))
        }))
        .chain(policy.vaults.values().flat_map(|vault| {
            vault
                .sql_server_setups
                .values()
                .map(|configured| (configured.operator, configured.scope()))
        }))
        .collect();
    let mut audit_targets = Vec::new();
    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    if !policy.shared_protected_mounts.is_empty() {
        applications.insert(
            installed_policy::PROTECTED_SHARE_PROFILE,
            "Protected shared folder".into(),
        );
    }
    if !policy.shared_snapshot_sources.is_empty() {
        applications.insert(
            installed_policy::HOST_SNAPSHOT_PROFILE,
            "Host shared file".into(),
        );
    }
    let shared_hosts: BTreeMap<_, _> = policy
        .shared_hosts
        .into_iter()
        .map(|(vault, route)| (vault, Arc::new(route)))
        .collect();
    let shared_enrollments = policy
        .shared_client_enrollments
        .into_iter()
        .map(|(scope, identity)| {
            let host = Arc::clone(shared_hosts.get(&scope.1).ok_or_else(untrusted)?);
            Ok((
                scope,
                broker::enrollment::RemoteEnrollment { identity, host },
            ))
        })
        .collect::<io::Result<_>>()?;
    let hosted_share_owners = policy
        .shared_snapshot_sources
        .iter()
        .map(|(&scope, &(owner, _))| (scope, owner))
        .chain(
            policy
                .shared_protected_sources
                .iter()
                .map(|(&scope, rule)| (scope, rule.owner)),
        )
        .map(|((vault, resource), owner)| {
            let enrollment = *policy
                .enrollments
                .get(&(owner, vault))
                .ok_or_else(untrusted)?;
            Ok(((vault, resource), (owner, enrollment)))
        })
        .collect::<io::Result<_>>()?;
    let hosted_share_recipients = policy
        .enrollments
        .iter()
        .filter(|&(&(principal, vault), &credential)| {
            policy
                .shared_recipients
                .allows_enrollment(vault, principal, credential)
        })
        .map(|(&scope, &credential)| (scope, credential))
        .collect();
    let protected_share_files = policy
        .shared_protected_sources
        .iter()
        .map(|(&(vault, resource), rule)| {
            let collection = policy
                .vaults
                .get(&vault)
                .and_then(|paths| paths.first_imports.get(&rule.collection))
                .map(|source| source.scope().collection)
                .ok_or_else(untrusted)?;
            let label = rule
                .relative_path
                .rsplit('\\')
                .next()
                .ok_or_else(untrusted)?;
            let name = vault_core::storage::manifest::Name::new(label).map_err(|_| untrusted())?;
            Ok((
                (vault, resource),
                broker::catalog::ProtectedShareFile {
                    name,
                    binding: installed_policy::protected_share_binding(
                        collection,
                        resource,
                        &rule.relative_path,
                    ),
                    edit: rule.edit,
                },
            ))
        })
        .collect::<io::Result<_>>()?;
    let catalog = Arc::new(Catalog {
        protected_share_files,
        vaults: policy
            .vaults
            .into_iter()
            .map(|(vault, paths)| {
                if paths.audit_scheduled
                    && let Some(receiver) = paths
                        .audit_tls_receiver
                        .map(super::audit_worker::Receiver::Tls)
                        .or_else(|| {
                            paths
                                .audit_receiver
                                .map(super::audit_worker::Receiver::Legacy)
                        })
                {
                    audit_targets.push(super::audit_worker::Target {
                        vault,
                        ledger: paths.ledger.clone(),
                        receiver,
                    });
                }
                (
                    vault,
                    VaultPaths {
                        device_association: paths.device_association.unwrap_or_default(),
                        ledger_directory: paths.ledger,
                        collections: paths.collections,
                        replicas: paths
                            .backup
                            .and_then(|backup| {
                                let reader = backup.pull_reader?;
                                Some(
                                    backup
                                        .replicas
                                        .into_iter()
                                        .map(|(collection, policy)| {
                                            use crate::auth::ledger::vault_backup::replica::EndpointReplica;

                                            (
                                                collection,
                                                Arc::new(EndpointReplica {
                                                    queue: policy.queue,
                                                    owner: owner.clone(),
                                                    reader: reader.clone(),
                                                    signer: policy.signer,
                                                    wait: policy.wait,
                                                }),
                                            )
                                        })
                                        .collect(),
                                )
                            })
                            .unwrap_or_default(),
                        history_grants: paths.history_grants,
                        databases: paths.databases,
                        postgres: paths
                            .postgres
                            .into_iter()
                            .map(|(resource, server)| (resource, Arc::new(server)))
                            .collect(),
                        sql_server: paths.sql_server.into_iter()
                            .map(|(resource, server)| (resource, Arc::new(server)))
                            .collect(),
                        database_setups: paths.database_setups,
                        postgres_setups: paths.postgres_setups,
                        sql_server_setups: paths.sql_server_setups,
                        registration: paths.registration,
                        recovery_recipients: paths.recovery_recipients,
                        first_imports: paths.first_imports,
                        folder_migrations: paths.folder_migrations,
                        local_shares: paths.local_shares,
                    },
                )
            })
            .collect(),
        users: policy.users,
        shared_enrollments,
        local_enrollment_roots: policy.enrollments.clone(),
        hosted_share_owners,
        hosted_share_recipients,
        applications,
        collection_app_scopes: document_profiles
            .iter()
            .filter(|(_, profile)| !profile.collections.is_empty())
            .map(|(&id, profile)| {
                (
                    id,
                    CollectionAppScope {
                        resources: profile.resources.clone(),
                        collections: profile.collections.clone(),
                        folder_wide_edit: profile.launch_policy.folder_wide_edit,
                    },
                )
            })
            .collect(),
        database_connectors: policy.database_connectors,
    });
    let observe_presence = connection_observer(devices.monitor());
    // ADR 0776: the installed lab fixture observes its own simulated authenticator.
    #[cfg(test)]
    let observe_presence: Arc<broker::provider::ObservePresence> = match software_authenticator
        .clone()
    {
        Some(authenticator) => Arc::new(move |authority, session, recipient, profile| {
            let mut authenticator = authenticator.lock().map_err(|_| broker::ApprovalDeclined)?;
            if profile != PresenceProfile::ConnectionMonitored
                || !authenticator.has_recipient(recipient)
            {
                return Err(broker::ApprovalDeclined);
            }
            authenticator
                .try_observe(authority, session)
                .map_err(|_| broker::ApprovalDeclined)
        }),
        None => observe_presence,
    };
    let provider = Arc::new(Provider {
        executable: policy.prompt.path,
        workspace_parent: policy.workspace.clone(),
        export_stage_directories,
        prompt_profile: policy.prompt.profile,
        catalog: Arc::clone(&catalog),
        observe_presence,
        #[cfg(test)]
        software_authenticator,
    });
    let enrollment = manager::Manager::new(
        Arc::clone(&catalog),
        provider.prompt_profile,
        provider.executable.clone(),
        provider.workspace_parent.clone(),
    );
    let database = Arc::new(broker::database::Provider {
        catalog: Arc::clone(&catalog),
        prompt_profile: provider.prompt_profile,
        prompt_executable: provider.executable.clone(),
        workspace_parent: provider.workspace_parent.clone(),
        observe_presence: Arc::clone(&provider.observe_presence),
    });
    let shared_host = policy
        .shared_listener
        .map(|address| {
            Ok::<_, io::Error>(shared_host::Configuration {
                workspace: policy.workspace.clone(),
                address,
                certificate: policy.shared_host_certificate.ok_or_else(untrusted)?,
                recipients: policy.shared_recipients,
                managed_grants: policy.managed_document_grants.clone(),
                catalog: Arc::clone(&catalog),
            })
        })
        .transpose()?;
    let broker = broker::Configuration {
        grants: policy.grants,
        managed_document_grants: policy.managed_document_grants,
        managed_audit_bindings: audit_targets
            .iter()
            .filter(|target| policy.managed_directory_reviews.contains_key(&target.vault))
            .map(|target| (target.vault, target.policy_binding()))
            .collect(),
        managed_directory_reviews: policy.managed_directory_reviews,
        accounts: policy.accounts,
        enrollments: reconcile_enrollments(&catalog.vaults, policy.enrollments),
        intake_profile: BROKER_CONTROL_PROFILE,
        reference_editor,
        document_profiles,
        normal_desktop_folders: Arc::new(policy.normal_desktop_folders),
        #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
        protected_programs: policy.protected_folder_programs,
        #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
        protected_mount_paths: policy.protected_folder_mounts,
        profile_review,
        host_provider: (!policy.shared_snapshot_sources.is_empty()).then(|| Arc::clone(&provider)),
        shared_hosts,
        shared_views: policy.shared_broker_signer.map(|signer| {
            Arc::new(broker::SharedViewConfiguration {
                provider: Arc::clone(&provider),
                signer,
                service_image: policy.shared_reader_service_image,
                documents: policy.shared_documents,
                #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
                mount_paths: policy.shared_protected_mounts,
                reader_pins: policy
                    .document_profiles
                    .iter()
                    .filter(|(_, app)| app.uses_shared_view())
                    .map(|(&id, app)| (id, (app.sha256, app.publisher)))
                    .collect(),
            })
        }),
        workspace_parent: policy.workspace,
        approve: Arc::clone(&provider).into_approver(),
        renewal: Some(Arc::clone(&provider)),
        database: Some(database),
        folder: Some(Arc::clone(&provider)),
        file_import: Some(Arc::clone(&provider)),
        history_provider: Some(Arc::clone(&provider)),
        catalog: Some(Arc::clone(&catalog)),
        export: Some(provider),
    };
    let associations = Manager::new(catalog, association_source, devices.monitor());
    Ok(Configuration {
        broker,
        devices,
        associations,
        enrollment_grants: policy.enrollment_grants,
        recovery_grants: policy.recovery_grants,
        setup_grants,
        database_setup_grants,
        handoff_routes: policy.handoff_routes,
        file_copy_access: policy.file_copy_access,
        enrollment,
        audit_targets,
        application_images,
        shared_host,
        shared_sources: super::shared_source::Policy {
            legacy: policy.shared_snapshot_sources,
            protected: policy.shared_protected_sources,
        },
        workspace_volumes: policy.workspace_volumes,
    })
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RestoreValidation {
    ReviewCandidate,
    ActivePolicy,
}

fn verify_restored_vault_paths(policy: &Policy, purpose: RestoreValidation) -> io::Result<()> {
    for (vault, paths) in &policy.vaults {
        let Some(restored) = &paths.restored else {
            // Older staging trees have a root receipt but no ledger stamp.
            // Newly staged ledgers carry the stamp even if moved or copied.
            let parent = paths.ledger.parent().ok_or_else(untrusted)?;
            if parent.join(vault_backup::RESTORE_RECEIPT).try_exists()?
                || parent.join(vault_backup::RESTORE_PENDING).try_exists()?
            {
                return Err(untrusted());
            }
            if let Ok(ledger) = windows_key::open(&paths.ledger, *vault)
                && ledger.has_restore_review().map_err(|_| untrusted())?
            {
                return Err(untrusted());
            }
            continue;
        };
        let review = paths.restore_review.as_ref().ok_or_else(untrusted)?;
        let owner = service_user_sid().map_err(|_| untrusted())?;
        let _root = pin_service_directory(&restored.root, &owner)?;
        let _ledger = pin_service_directory(&paths.ledger, &owner)?;
        let ledger = windows_key::open(&paths.ledger, *vault).map_err(|_| untrusted())?;
        let servers = paths
            .postgres
            .values()
            .map(|server| crate::databases::postgres::backup::Binding {
                collection: server.database.collection,
                resource: server.resource,
                destination: server.destination_binding(),
            })
            .collect::<Vec<_>>();
        let scopes = ledger
            .completed_restore_collections(&restored.root, review, &servers)
            .map_err(|_| untrusted())?;
        if purpose == RestoreValidation::ReviewCandidate && scopes.len() != paths.collections.len()
        {
            return Err(untrusted());
        }
        let mut seen = BTreeSet::new();
        for scope in scopes {
            let directory = vault_backup::collection_path(&restored.root, scope);
            let path = paths
                .collections
                .get(&scope.collection)
                .ok_or_else(untrusted)?;
            if *path != directory.join("vault.db") || !seen.insert(scope.collection) {
                return Err(untrusted());
            }
            let _collection = pin_service_directory(&directory, &owner)?;
            drop(Store::open(path, scope).map_err(store_error)?);
        }
        if seen.len() != paths.collections.len() {
            #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
            let additions = protected_policy::restored_collection_additions(&ledger)?;
            #[cfg(not(all(feature = "winfsp-pilot", mexasafe_native_workspace)))]
            let additions: Vec<[[u8; 16]; 3]> = Vec::new();
            for (collection, path) in paths
                .collections
                .iter()
                .filter(|(id, _)| !seen.contains(*id))
            {
                let folder = paths.first_imports.get(collection).ok_or_else(untrusted)?;
                if !additions.contains(&[*collection, folder.collection.key_id, folder.resource.0])
                {
                    return Err(untrusted());
                }
                let _directory =
                    pin_service_directory(path.parent().ok_or_else(untrusted)?, &owner)?;
                drop(Store::open(path, folder.collection).map_err(store_error)?);
            }
        }
        if purpose == RestoreValidation::ActivePolicy
            && let Some(principal) = restored.activity_principal
            && ledger
                .record_restored_vault_verification(principal, review)
                .is_err()
        {
            super::publish_audit_notice(*vault, Notice::RestoredVaultRecordMissing);
        }
    }
    Ok(())
}

fn reconcile_enrollments(
    vaults: &BTreeMap<VaultId, VaultPaths>,
    configured: BTreeMap<(PrincipalId, VaultId), [u8; 16]>,
) -> BTreeMap<(PrincipalId, VaultId), Enrollment> {
    let mut by_vault = BTreeMap::<_, Vec<_>>::new();
    for ((principal, vault), credential) in configured {
        by_vault
            .entry(vault)
            .or_default()
            .push((principal, credential));
    }
    let mut enrollments = BTreeMap::new();
    for (vault, bindings) in by_vault {
        let Some(paths) = vaults.get(&vault) else {
            continue;
        };
        let Ok(ledger) = windows_key::open(&paths.ledger_directory, vault) else {
            continue;
        };
        for (principal, configured) in bindings {
            if let Ok(Some(credential)) = ledger.reconcile_credential(principal, configured) {
                enrollments.insert(
                    (principal, vault),
                    Enrollment {
                        credential,
                        presence: PresenceProfile::ConnectionMonitored,
                    },
                );
            }
        }
    }
    enrollments
}

struct RegistryKey(HKEY);

impl RegistryKey {
    fn open() -> io::Result<Self> {
        let name = wide(r"SOFTWARE\Mexasafe\BrokerPolicy");
        let mut key = null_mut();
        // SAFETY: the key name is terminated, the output is writable and
        // the local native registry view is opened for reading.
        status(unsafe {
            RegOpenKeyExW(
                HKEY_LOCAL_MACHINE,
                name.as_ptr(),
                REG_OPTION_OPEN_LINK,
                KEY_READ | KEY_WOW64_64KEY,
                &mut key,
            )
        })?;
        if key.is_null() {
            return Err(untrusted());
        }
        Ok(Self(key))
    }

    fn read_policy(&self) -> io::Result<Policy> {
        installed_policy::decode(
            &self.read("Configuration", installed_policy::MAX_BYTES)?,
            SESSION_CAPACITY,
        )
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid installed broker policy",
            )
        })
    }

    fn read(&self, name: &str, maximum: usize) -> io::Result<Vec<u8>> {
        let name = wide(name);
        let mut record = vec![0; maximum];
        let mut size = record.len() as u32;
        let mut kind = 0;
        // SAFETY: the key is live, the value name is terminated and Windows
        // receives the size and type output plus a buffer of the stated size.
        status(unsafe {
            RegQueryValueExW(
                self.0,
                name.as_ptr(),
                null(),
                &mut kind,
                record.as_mut_ptr(),
                &mut size,
            )
        })?;
        if kind != REG_BINARY || size as usize > record.len() {
            return Err(untrusted());
        }
        record.truncate(size as usize);
        Ok(record)
    }
}

impl Drop for RegistryKey {
    fn drop(&mut self) {
        // SAFETY: the key came from a successful native open and is owned.
        unsafe { RegCloseKey(self.0) };
    }
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

fn status(code: u32) -> io::Result<()> {
    if code == NO_ERROR {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(code as i32))
    }
}

fn untrusted() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "untrusted installed broker policy",
    )
}

fn pin_document_image(
    path: &Path,
    sha256: [u8; 32],
    publisher: Option<[u8; 32]>,
) -> Option<PinnedApplication> {
    verify_document_image(path, sha256, publisher).ok()
}

fn named_workspace_configured(
    policy: &Policy,
    local_mount_required: bool,
    provider: Option<WorkspaceBackend>,
) -> bool {
    let matches_provider = |backend| provider.is_none_or(|required| backend == required);

    // The Windows startup task can attach configured volumes after the broker starts.
    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    if policy.workspace_volumes.iter().any(|(root, backend)| {
        // ADR 0776: local WinFsp satisfies both isolation levels. UNC is Strict-only.
        matches_provider(*backend)
            && (*backend == WorkspaceBackend::WinFspLocal
                || (!local_mount_required && *backend == WorkspaceBackend::WinFsp))
            && crate::documents::endpoint::workspace::windows::pool::pin_winfsp_slot(root).is_ok()
            && crate::documents::endpoint::workspace::windows::winfsp::native::available(
                *backend == WorkspaceBackend::WinFsp,
            )
    }) {
        return true;
    }
    #[cfg(all(feature = "dokany-pilot", mexasafe_native_workspace))]
    if policy.workspace_volumes.iter().any(|(root, backend)| {
        matches_provider(*backend)
            && *backend == WorkspaceBackend::Dokany
            && crate::documents::endpoint::workspace::windows::pool::pin_dokany_slot(root).is_ok()
    }) && crate::documents::endpoint::workspace::windows::winfsp::native::dokany::available()
    {
        return true;
    }
    !local_mount_required
        && matches_provider(WorkspaceBackend::Minifilter)
        && policy
            .workspace_volumes
            .values()
            .any(|backend| *backend == WorkspaceBackend::Minifilter)
        && crate::documents::endpoint::workspace::windows::filter_port::lifecycle_available()
}

struct VerifiedDocumentProfile {
    pins: Vec<PinnedApplication>,
    image: ApplicationFileIdentity,
    modules: Vec<RequiredModule>,
    helpers: Vec<Arc<PinnedApplication>>,
    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    build: Option<[u8; 32]>,
}

fn verify_document_profile(
    profile: &DocumentProfile,
    workspace: &Path,
    named_workspace_configured: bool,
    encrypted_stage_available: &mut Option<bool>,
    require_reviewed_digest: bool,
) -> Result<VerifiedDocumentProfile, VerificationIssue> {
    use VerificationIssue::*;

    // Contained profiles previously qualified with managed settings need an
    // explicit policy before they are eligible after upgrade.
    if profile.isolation() == AppIsolation::Contained
        && !profile.companion_workspace()
        && profile.workspace_temp()
        && profile.required_settings.is_empty()
    {
        return Err(ProfileIncomplete);
    }

    let requires_encrypted_stage = profile.uses_read_handle()
        || (profile.uses_named_workspace()
            && (profile.companion_workspace()
                || profile.transfer_limit()
                    > vault_protocol::document::DEFAULT_LOCAL_TRANSFER_BYTES));
    if (profile.uses_named_workspace() && !named_workspace_configured)
        || (requires_encrypted_stage
            && !*encrypted_stage_available
                .get_or_insert_with(|| EncryptedAdapterStage::create(workspace).is_ok()))
    {
        return Err(WorkspaceUnavailable);
    }
    verify_profile_images(profile, require_reviewed_digest)
}

fn verify_profile_images(
    profile: &DocumentProfile,
    require_reviewed_digest: bool,
) -> Result<VerifiedDocumentProfile, VerificationIssue> {
    use VerificationIssue::*;

    let mut modules = Vec::new();
    let mut helpers = Vec::new();
    let mut issue = ProfileIncomplete;
    // The profile verifies its executable before iterating dependencies.
    let mut primary = true;
    let pins = profile.verify_images(|path, digest, publisher| {
        let is_primary = std::mem::replace(&mut primary, false);
        let checked = match (is_primary, &profile.signed_update) {
            (true, Some(update)) => verify_signed_document_image(
                path,
                digest,
                publisher,
                update,
                require_reviewed_digest,
            ),
            (false, _) if publisher.is_none() => verify_document_image(path, digest, None)
                .and_then(|pin| {
                    pin.require_protected_installation(
                        profile.path.parent().ok_or(ImageUnverified)?,
                    )
                    .map_err(|_| ImageUnverified)?;
                    Ok(pin)
                }),
            _ => verify_document_image(path, digest, publisher),
        };
        let pin = checked
            .map_err(|failure| {
                issue = if is_primary {
                    failure
                } else {
                    DependencyUnverified
                };
            })
            .ok()?;
        if !is_primary && profile.is_workspace_helper(path) {
            helpers.push(Arc::new(pin));
            return Some(None);
        }
        if let Some(readiness) = profile.required_module(path) {
            let monitor = readiness == crate::installed_policy::ModuleReadiness::ThroughSession;
            modules.push(
                RequiredModule::from_verified_pin(path, &pin, monitor)
                    .map_err(|_| issue = DependencyUnverified)
                    .ok()?,
            );
        }
        Some(Some(pin))
    });
    let pins: Vec<_> = pins.ok_or(issue)?.into_iter().flatten().collect();
    let image = pins
        .first()
        .ok_or(ProfileIncomplete)?
        .file_identity()
        .map_err(|_| ImageUnverified)?;
    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    let (pins, build) = {
        let mut pins = pins;
        let build = if !profile.uses_named_workspace() {
            None
        } else if profile.signed_update.is_some() && !require_reviewed_digest {
            // A publisher-verified update may differ from the reviewed bytes.
            pins[0].sha256().ok()
        } else {
            Some(profile.sha256)
        };
        (pins, build)
    };
    Ok(VerifiedDocumentProfile {
        pins,
        image,
        modules,
        helpers,
        #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
        build,
    })
}

fn verify_signed_document_image(
    path: &Path,
    sha256: [u8; 32],
    publisher: Option<[u8; 32]>,
    update: &crate::installed_policy::SignedAppUpdate,
    require_reviewed_digest: bool,
) -> Result<PinnedApplication, VerificationIssue> {
    use VerificationIssue::*;

    let mut image = open_document_image(path)?;
    image
        .require_protected_installation(&update.installation)
        .map_err(|_| ImageUnverified)?;
    if !image
        .matches_publisher(publisher.ok_or(ProfileIncomplete)?)
        .map_err(|_| PublisherUnverified)?
    {
        return Err(PublisherUnverified);
    }
    if !image
        .matches_product_version(&update.product, update.minimum_version)
        .map_err(|_| ImageUnverified)?
        || (require_reviewed_digest
            && !image.matches_digest(sha256).map_err(|_| ImageUnverified)?)
    {
        return Err(ImageChanged);
    }
    Ok(image)
}

fn verify_document_image(
    path: &Path,
    sha256: [u8; 32],
    publisher: Option<[u8; 32]>,
) -> Result<PinnedApplication, VerificationIssue> {
    use VerificationIssue::*;

    let mut image = open_document_image(path)?;
    if !image.matches_digest(sha256).map_err(|_| ImageUnverified)? {
        return Err(ImageChanged);
    }
    if let Some(publisher) = publisher
        && !image
            .matches_publisher(publisher)
            .map_err(|_| PublisherUnverified)?
    {
        return Err(PublisherUnverified);
    }
    Ok(image)
}

fn open_document_image(path: &Path) -> Result<PinnedApplication, VerificationIssue> {
    pin_application_image(path, None).map_err(|error| {
        if error.kind() == io::ErrorKind::NotFound {
            VerificationIssue::ImageMissing
        } else {
            VerificationIssue::ImageUnverified
        }
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn app_review_verifies_executable_and_installer_as_distinct_material() {
        use super::{Kind, matches_review_material};
        assert!(matches_review_material(
            Kind::Executable,
            [1; 32],
            [1; 32],
            None
        ));
        assert!(!matches_review_material(
            Kind::Executable,
            [1; 32],
            [2; 32],
            None
        ));
        assert!(!matches_review_material(
            Kind::Executable,
            [1; 32],
            [1; 32],
            Some([1; 32])
        ));
        assert!(matches_review_material(
            Kind::Installer,
            [1; 32],
            [2; 32],
            Some([1; 32])
        ));
        assert!(!matches_review_material(
            Kind::Installer,
            [1; 32],
            [1; 32],
            None
        ));
        assert!(!matches_review_material(
            Kind::Installer,
            [1; 32],
            [2; 32],
            Some([3; 32])
        ));
    }

    use super::*;
    use sha2::{Digest, Sha256};
    use std::{fs, path::PathBuf};

    #[test]
    fn reviewed_workspace_arguments_bind_only_the_prepared_file() {
        use installed_policy::WorkspaceFileArgument::{Append, Index, Omit};
        let fixed = ["--read".to_owned(), "--reuse".to_owned()];
        let root = r"C:\Protected\Slot";
        let leaf = "Reviewed file.docx";
        let expected = r"C:\Protected\Slot\Reviewed file.docx";
        assert_eq!(
            reviewed_workspace_arguments(&fixed, Index(1), root, leaf, false).unwrap(),
            ["--read", expected, "--reuse"]
        );
        assert_eq!(
            reviewed_workspace_arguments(&fixed, Append, root, leaf, false).unwrap(),
            ["--read", "--reuse", expected]
        );
        for (argument, com_server) in [(Omit, false), (Append, true)] {
            assert_eq!(
                reviewed_workspace_arguments(&fixed, argument, root, leaf, com_server).unwrap(),
                fixed
            );
        }
    }

    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    #[test]
    fn workspace_preparation_requires_the_reviewed_local_slot_and_leaf() {
        use vault_protocol::windows::companion::workspace_slot_id;

        let local = r"C:\Protected\Local";
        let loopback = r"C:\Protected\Loopback";
        let volumes = BTreeMap::from([
            (local.to_owned(), WorkspaceBackend::WinFspLocal),
            (loopback.to_owned(), WorkspaceBackend::WinFsp),
        ]);
        let target = WorkspaceTarget {
            slot: workspace_slot_id(local),
            leaf: "Reviewed.docx",
        };
        assert_eq!(
            select_workspace_target(
                &volumes,
                Some(WorkspaceBackend::WinFspLocal),
                Some("Reviewed.docx"),
                &target
            ),
            Some((local, WorkspaceBackend::WinFspLocal))
        );
        assert!(
            select_workspace_target(&volumes, Some(WorkspaceBackend::WinFsp), None, &target)
                .is_none()
        );
        assert!(select_workspace_target(&volumes, None, Some("Other.docx"), &target).is_none());
        for invalid in [
            workspace_slot_id(loopback),
            workspace_slot_id(r"C:\Missing"),
        ] {
            let target = WorkspaceTarget {
                slot: invalid,
                ..target
            };
            assert!(select_workspace_target(&volumes, None, None, &target).is_none());
        }
    }

    struct Scratch(PathBuf);

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    #[ignore = "requires two different native executables with trusted embedded signatures from the same certificate"]
    fn document_profile_requires_the_exact_image_and_signer() {
        fn fixture_path(key: &str) -> PathBuf {
            PathBuf::from(std::env::var_os(key).unwrap_or_else(|| panic!("Set {key}")))
        }

        fn hash_image(path: &Path) -> [u8; 32] {
            Sha256::digest(fs::read(path).unwrap()).into()
        }

        let approved = fixture_path("MEXASAFE_TEST_APPROVED_IMAGE");
        let other = fixture_path("MEXASAFE_TEST_OTHER_IMAGE");
        let certificate = fixture_path("MEXASAFE_TEST_PUBLISHER_CERT");
        let signer: [u8; 32] = Sha256::digest(fs::read(certificate).unwrap()).into();
        let approved_digest = hash_image(&approved);
        let other_digest = hash_image(&other);
        assert_ne!(approved_digest, other_digest);

        // Establish that both files are actually trusted under the supplied pin.
        let _approved = pin_document_image(&approved, approved_digest, Some(signer))
            .expect("approved fixture should have the specified digest and trusted signer");
        let _other = pin_document_image(&other, other_digest, Some(signer))
            .expect("second fixture should have a different digest and the same trusted signer");
        assert!(pin_document_image(&other, approved_digest, Some(signer)).is_none());
        assert!(pin_document_image(&approved, other_digest, Some(signer)).is_none());

        let mut wrong_signer = signer;
        wrong_signer[0] ^= 1;
        assert!(pin_document_image(&approved, approved_digest, Some(wrong_signer)).is_none());
    }

    #[test]
    #[ignore = "requires a trusted signed PE in an administrator-protected directory"]
    fn signed_update_preserves_approval_and_requires_product_floor_and_publisher() {
        use crate::installed_policy::SignedAppUpdate;

        let image = PathBuf::from(std::env::var_os("MEXASAFE_TEST_UPDATE_IMAGE").unwrap());
        let signer = crate::installed_policy::hex_bytes::<32>(
            &std::env::var("MEXASAFE_TEST_UPDATE_SIGNER").unwrap(),
        )
        .unwrap();
        let mut update = SignedAppUpdate {
            product: std::env::var("MEXASAFE_TEST_UPDATE_PRODUCT").unwrap(),
            minimum_version: [0, 0, 0, 1],
            installation: image.parent().unwrap().to_path_buf(),
        };
        let digest = Sha256::digest(fs::read(&image).unwrap()).into();
        assert!(verify_signed_document_image(&image, digest, Some(signer), &update, true).is_ok());
        let different = [0x56; 32];
        assert!(
            verify_signed_document_image(&image, different, Some(signer), &update, false).is_ok()
        );
        assert_eq!(
            verify_signed_document_image(&image, different, Some(signer), &update, true).err(),
            Some(VerificationIssue::ImageChanged)
        );
        assert_eq!(
            verify_signed_document_image(&image, different, Some([0x56; 32]), &update, false).err(),
            Some(VerificationIssue::PublisherUnverified)
        );
        update.minimum_version = [u16::MAX; 4];
        assert_eq!(
            verify_signed_document_image(&image, different, Some(signer), &update, false).err(),
            Some(VerificationIssue::ImageChanged)
        );
        update.minimum_version = [0, 0, 0, 1];
        update.product.push_str(" fixture mismatch");
        assert_eq!(
            verify_signed_document_image(&image, different, Some(signer), &update, false).err(),
            Some(VerificationIssue::ImageChanged)
        );
        update.installation = image.with_extension("unsupported");
        assert_eq!(
            verify_signed_document_image(&image, different, Some(signer), &update, false).err(),
            Some(VerificationIssue::ImageUnverified)
        );
    }

    #[test]
    fn collection_bootstrap_creates_exclusively_and_preserves_the_generation() {
        let mut nonce = [0u8; 16];
        getrandom::fill(&mut nonce).unwrap();
        let path = std::env::temp_dir().join(format!(
            "mexasafe-collection-{:032x}",
            u128::from_le_bytes(nonce)
        ));
        fs::create_dir(&path).unwrap();
        let scratch = Scratch(path);
        let database = scratch.0.join("new-store").join("collection.db");
        let owner = service_user_sid().unwrap();
        let first = CollectionIdentity {
            vault: VaultId([1; 16]),
            collection: [2; 16],
            key_id: [3; 16],
        };
        let other = CollectionIdentity {
            key_id: [4; 16],
            ..first
        };
        let limits = QuotaLimits::default();
        provision_new_store(&database, &owner, first, limits).unwrap();
        assert!(provision_new_store(&database, &owner, other, limits).is_err());
        assert!(Store::open(&database, other).is_err());
        assert!(Store::open(&database, first).is_ok());

        let existing = scratch.0.join("existing");
        fs::create_dir(&existing).unwrap();
        let untouched = existing.join("collection.db");
        assert!(provision_new_store(&untouched, &owner, first, limits).is_err());
        assert!(!untouched.exists());
    }
}
