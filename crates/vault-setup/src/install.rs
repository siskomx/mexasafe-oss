//! Fresh installation, ported from Install-Mexasafe.ps1 for release format 7.
//! Phase 1 of ADR 0800: companion policies and retained-state reactivation
//! still use the PowerShell tools and are refused here.
use std::{path::Path, time::Duration};

use sha2::{Digest, Sha256};

use crate::{
    manifest::{self, Manifest},
    policy::{MAX_POLICY, Policy},
    records,
    win::{self, Result},
};

pub const SERVICE: &str = "Mexasafe";
pub const RUNTIME: &str = "MexasafeCompanion";
pub const DISCOVERY_KEY: &str = "SOFTWARE\\Mexasafe";
pub const POLICY_KEY: &str = "SOFTWARE\\Mexasafe\\BrokerPolicy";
pub const DISCOVERY_DACL: &str = "O:BAD:P(A;;KA;;;SY)(A;;KA;;;BA)(A;;KR;;;BU)(A;;KR;;;AC)";
pub const PRIVATE_DACL: &str = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
pub const PUBLISHED_DACL: &str =
    "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;AU)(A;OICI;0x1200a9;;;AC)";
pub const PUBLISHED_FILE_DACL: &str =
    "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;AU)(A;;0x1200a9;;;AC)";
pub const SERVICE_DACL: &str =
    "D:P(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;LCRC;;;AU)";
pub const EXPLORER_CLSID: &str = "{B3388149-0DA0-4680-BA45-FD97E6E14977}";
pub const WINFSP_TASK: &str = "MexasafeWinFspDriver";
const TASK_DACL: &str = "D:P(A;;FA;;;SY)(A;;FA;;;BA)";
const TRUSTED: [&str; 3] = [
    "S-1-5-18",
    "S-1-5-32-544",
    "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464",
];

pub fn policy_key_dacl(service_sid: &str) -> String {
    format!("O:BAD:P(A;;KA;;;SY)(A;;KA;;;BA)(A;;KR;;;{service_sid})")
}

/// Assert-ProtectedReleaseDirectory: the release path and its ancestors are
/// owned and writable only by trusted identities.
pub fn assert_protected(directory: &str) -> Result<()> {
    let root = directory
        .get(..3)
        .filter(|r| r.as_bytes()[1] == b':' && r.as_bytes()[2] == b'\\');
    if root.is_none_or(|root| !win::is_fixed_drive(root)) {
        return Err("The protected release directory must be on a fixed local drive.".into());
    }
    let mut mask = 0x500d_0156;
    let mut current = Some(Path::new(directory));
    while let Some(path) = current {
        let text = path.to_str().ok_or("Invalid path.")?;
        let (owner, entries, reparse) = win::path_owner_and_allows(text)?;
        if reparse {
            return Err("The protected release path contains a reparse point.".into());
        }
        if !TRUSTED.contains(&owner.as_str()) {
            return Err("The protected release path requires a trusted owner.".into());
        }
        if entries
            .iter()
            .any(|e| !e.inherit_only && e.mask & mask != 0 && !TRUSTED.contains(&e.sid.as_str()))
        {
            return Err(
                "The protected release path grants write access to an untrusted identity.".into(),
            );
        }
        // Ancestors may allow creating unrelated entries; reject ACL and replacement rights.
        mask = 0x500d_0140;
        current = path.parent();
    }
    Ok(())
}

/// Assert-ReleaseArchitecture for an embedded image.
pub fn assert_architecture(name: &str, bytes: &[u8], architecture: &str) -> Result<()> {
    let machine: u16 = if architecture == "x64" {
        0x8664
    } else {
        0xaa64
    };
    let u16_at = |offset: usize| {
        bytes
            .get(offset..offset + 2)
            .map(|b| u16::from_le_bytes([b[0], b[1]]))
    };
    let u32_at = |offset: usize| {
        bytes
            .get(offset..offset + 4)
            .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    };
    if bytes.len() < 64 || u16_at(0) != Some(0x5a4d) {
        return Err(format!("Invalid Windows executable: {name}"));
    }
    let pe = u32_at(60).unwrap_or(0) as usize;
    if pe < 64 || pe > bytes.len().saturating_sub(26) {
        return Err(format!("Invalid executable header offset: {name}"));
    }
    if u32_at(pe) != Some(0x4550) || u16_at(pe + 4) != Some(machine) {
        return Err(format!("Unexpected executable architecture: {name}"));
    }
    if name.ends_with(".dll") && u16_at(pe + 22).unwrap_or(0) & 0x2000 == 0 {
        return Err(format!("Expected a Windows DLL: {name}"));
    }
    if u16_at(pe + 24) != Some(0x020b) {
        return Err(format!("Expected a PE32+ executable: {name}"));
    }
    Ok(())
}

pub struct Options {
    pub account: String,
    pub password: String,
    pub record: Vec<u8>,
    pub signer_sha256: Option<[u8; 32]>,
    pub expected_version: Option<String>,
}

pub fn read_policy(path: &str, expected: [u8; 32]) -> Result<Vec<u8>> {
    let metadata = std::fs::symlink_metadata(path)
        .map_err(|e| format!("The broker policy could not be read: {e}"))?;
    if !metadata.is_file() {
        return Err("The broker policy must be a regular file.".into());
    }
    let record =
        std::fs::read(path).map_err(|e| format!("The broker policy could not be read: {e}"))?;
    if record.is_empty() || record.len() > MAX_POLICY {
        return Err("The broker policy must be at most 256 KiB.".into());
    }
    if <[u8; 32]>::from(Sha256::digest(&record)) != expected {
        return Err("The broker policy does not match its approved SHA-256.".into());
    }
    Ok(record)
}

/// Verify the staged payload: manifest signature and layout, the inventory,
/// each file's digest, signature and architecture (Test-ReleasePayload.ps1).
pub fn verify_stage(
    stage: &str,
    signer: [u8; 32],
    version: &str,
    architecture: &str,
) -> Result<Manifest> {
    let manifest_path = format!("{stage}\\{}", manifest::MANIFEST);
    let bytes = std::fs::read(&manifest_path)
        .map_err(|e| format!("The release manifest is missing: {e}"))?;
    if win::authenticode_signer(Path::new(&manifest_path))? != signer {
        return Err("Unexpected release signer: ReleaseManifest.psd1".into());
    }
    let manifest = manifest::parse(&bytes)?;
    if manifest.version != version || manifest.architecture != architecture {
        return Err("The signed release manifest does not match the expected release.".into());
    }
    let entries = std::fs::read_dir(stage).map_err(|e| e.to_string())?.count();
    if entries != manifest::PAYLOAD_NAMES.len() + 1 {
        return Err("Unexpected entries in the release payload.".into());
    }
    for (name, digest) in &manifest.files {
        let path = format!("{stage}\\{name}");
        let metadata = std::fs::symlink_metadata(&path)
            .map_err(|_| format!("Invalid release payload file: {name}"))?;
        if !metadata.is_file() || metadata.len() == 0 {
            return Err(format!("Invalid release payload file: {name}"));
        }
        let data = std::fs::read(&path).map_err(|e| e.to_string())?;
        if <[u8; 32]>::from(Sha256::digest(&data)) != *digest {
            return Err(format!("Release payload hash mismatch: {name}"));
        }
        if win::authenticode_signer(Path::new(&path))? != signer {
            return Err(format!("Unexpected release signer: {name}"));
        }
        assert_architecture(name, &data, architecture)?;
    }
    Ok(manifest)
}

/// Write the embedded payload to a private stage and verify it.
pub fn stage_payload(
    staged: &str,
    payload: &[(&str, &[u8])],
    signer: [u8; 32],
    version: &str,
    architecture: &str,
) -> Result<Manifest> {
    win::create_directory(staged, PRIVATE_DACL)?;
    for (name, bytes) in payload {
        if *name != manifest::MANIFEST && !manifest::PAYLOAD_NAMES.contains(name) {
            return Err(format!("Unexpected embedded payload file: {name}"));
        }
        win::write_new_file(&format!("{staged}\\{name}"), bytes, None)?;
    }
    verify_stage(staged, signer, version, architecture)
}

/// Copy the verified stage to an administrator-owned directory ready to move
/// into place.
pub fn prepare_publish(staged: &str, publish: &str) -> Result<()> {
    win::create_directory(publish, PUBLISHED_DACL)?;
    let mut names: Vec<&str> = manifest::PAYLOAD_NAMES.to_vec();
    names.push(manifest::MANIFEST);
    for name in &names {
        let bytes = std::fs::read(format!("{staged}\\{name}")).map_err(|e| e.to_string())?;
        win::write_new_file(
            &format!("{publish}\\{name}"),
            &bytes,
            Some(PUBLISHED_FILE_DACL),
        )?;
    }
    Ok(())
}

/// Re-check the published images against the signed manifest.
pub fn check_published(destination: &str, manifest: &Manifest) -> Result<()> {
    win::assert_path_sddl(destination, PUBLISHED_DACL)?;
    for (name, digest) in &manifest.files {
        let data = std::fs::read(format!("{destination}\\{name}")).map_err(|e| e.to_string())?;
        if <[u8; 32]>::from(Sha256::digest(&data)) != *digest {
            return Err(format!("Published payload hash mismatch: {name}"));
        }
    }
    Ok(())
}

/// Set-ReleaseApplicationDigests.
pub fn set_release_digests(
    policy: &win::Key,
    discovery: &win::Key,
    manifest: &Manifest,
) -> Result<()> {
    let digests = records::digests(manifest)?;
    policy.set_binary("ReleaseApplicationDigests", &digests.application)?;
    policy.set_binary("ReleaseClientDigests", &digests.clients)?;
    policy.set_binary("ReleaseServiceDigest", &digests.service)?;
    policy.set_binary("ReleaseProfileRuntimeDigest", &digests.profile_runtime)?;
    policy.flush();
    discovery.set_binary("ReleaseServiceDigest", &digests.service)?;
    discovery.flush();
    Ok(())
}

/// Register the companion runtime service used by the release browser.
pub fn create_runtime(service_image: &str, sid: &str) -> Result<()> {
    win::create_service(&win::NewService {
        name: RUNTIME,
        display: "Mexasafe Companion Runtime",
        binary: &format!("\"{service_image}\" companion-runtime"),
        start: windows_sys::Win32::System::Services::SERVICE_DEMAND_START,
        account: None,
    })?;
    win::set_service_dacl(RUNTIME, &format!("{SERVICE_DACL}(A;;RP;;;{sid})"))
}

/// Rollback steps recorded as installation proceeds, undone in reverse.
#[derive(Default)]
struct Undo {
    placed: Option<String>,
    registry: bool,
    service: bool,
    runtime: bool,
    winfsp_task: bool,
    explorer: Option<String>,
    start_menu: bool,
}

impl Undo {
    fn run(&self) {
        let warn = |result: Result<()>| {
            if let Err(error) = result {
                eprintln!("warning: rollback: {error}");
            }
        };
        if self.start_menu {
            warn(set_start_menu("", true));
        }
        if let Some(directory) = &self.explorer {
            warn(set_explorer(directory, true));
        }
        if self.service {
            warn(win::delete_service(SERVICE, Duration::from_secs(30)));
        }
        if self.runtime {
            warn(win::delete_service(RUNTIME, Duration::from_secs(30)));
        }
        if self.winfsp_task {
            warn(unregister_winfsp_task());
        }
        if self.registry {
            warn(win::delete_tree(DISCOVERY_KEY));
        }
        if let Some(directory) = &self.placed {
            warn(std::fs::remove_dir_all(directory).map_err(|e| e.to_string()));
        }
    }
}

/// Remove everything an unfinished setup or restore put in place, except the
/// vault data and the service account. The caller has established that this
/// installation never held a user's data.
pub(crate) fn remove_unfinished() -> Result<()> {
    let program_files = win::program_files()?;
    assert_protected(&program_files)?;
    let destination = format!("{program_files}\\Mexasafe");
    let _lock = win::Maintenance::acquire()?;
    win::stop_service(SERVICE, Duration::from_secs(60))?;
    Undo {
        placed: None,
        registry: true,
        service: true,
        runtime: true,
        winfsp_task: true,
        explorer: Some(destination.clone()),
        start_menu: true,
    }
    .run();
    unregister_backup_task()?;
    if Path::new(&destination).exists() {
        crate::uninstall::remove_program_files(&program_files)?;
    }
    // Only administrators can create folders here, so these are setup's own.
    for entry in std::fs::read_dir(&program_files).map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        if entry.file_name().to_str().is_some_and(is_stage) {
            win::remove_tree(&entry.path().to_string_lossy())?;
        }
    }
    Ok(())
}

/// A temporary folder that an interrupted setup or restore left behind.
fn is_stage(name: &str) -> bool {
    ["Mexasafe.install.", "Mexasafe.task.", "Mexasafe.restore."]
        .iter()
        .filter_map(|prefix| name.strip_prefix(prefix))
        .any(|id| id.len() == 32 && id.bytes().all(|byte| byte.is_ascii_hexdigit()))
}

#[test]
fn only_setups_own_temporary_folders_are_removed() {
    let id = "958d22d69d3a47c38244466685f73baa";
    assert!(is_stage(&format!("Mexasafe.install.{id}")));
    assert!(is_stage(&format!("Mexasafe.restore.{id}")));
    for other in ["Mexasafe", "Mexasafe.install.", "Mexasafe.install.mine", id] {
        assert!(!is_stage(other), "{other}");
    }
}

pub fn install(options: &Options, payload: &[(&str, &[u8])]) -> Result<()> {
    if payload.is_empty() {
        return Err("This mexasafe-setup build carries no release payload.".into());
    }
    if !win::is_elevated() {
        return Err("Run mexasafe-setup from an elevated (administrator) prompt.".into());
    }
    let architecture = win::native_architecture()?;
    let own = std::env::current_exe().map_err(|e| e.to_string())?;
    let signer = win::authenticode_signer(&own)?;
    if options.signer_sha256.is_some_and(|pin| pin != signer) {
        return Err("mexasafe-setup is not signed by the approved release signer.".into());
    }
    let embedded = payload
        .iter()
        .find(|(name, _)| *name == manifest::MANIFEST)
        .ok_or("The embedded release manifest is missing.")?;
    let version = manifest::parse(embedded.1)?.version;
    if options
        .expected_version
        .as_ref()
        .is_some_and(|expected| *expected != version)
    {
        return Err(format!(
            "This installer carries Mexasafe {version}, not the expected version."
        ));
    }

    let account = win::lookup_account(&options.account)?;
    let rid_ok = account
        .sid
        .strip_prefix("S-1-5-21-")
        .and_then(|rest| rest.rsplit('-').next())
        .and_then(|rid| rid.parse::<u32>().ok())
        .is_some_and(|rid| rid >= 1000);
    if !rid_ok || account.sid.matches('-').count() != 7 {
        return Err("Supply a provisioned dedicated Windows service account.".into());
    }

    let program_files = win::program_files()?;
    assert_protected(&program_files)?;
    let destination = format!("{program_files}\\Mexasafe");
    let service_image = format!("{destination}\\vault-service.exe");

    let _lock = win::Maintenance::acquire()?;
    if Path::new(&destination).exists()
        || Path::new(&format!("{program_files}\\Mexasafe.repair.previous")).exists()
        || Path::new(&format!("{program_files}\\Mexasafe.update.previous")).exists()
        || win::service_exists(SERVICE)?
    {
        return Err("Existing Mexasafe installation requires a maintenance workflow.".into());
    }
    if win::open_key(DISCOVERY_KEY, false)?.is_some() {
        return Err(
            "Existing Mexasafe machine registration requires a maintenance workflow.".into(),
        );
    }
    let record = &options.record;
    let policy = Policy::parse(record)?;
    policy.check_images(&destination)?;
    if policy.uses_companion() {
        return Err("Companion app policies are not supported by this installer yet (ADR 0800 phase 3). Use the PowerShell test kit.".into());
    }
    let requires_runtime =
        policy.uses_release_browser(&destination) || policy.uses_signed_in_workspace_desktop();

    let stage = format!("{program_files}\\Mexasafe.install.{}", win::new_guid()?);
    win::create_directory(&stage, PRIVATE_DACL)?;
    let result = (|| {
        let staged = format!("{stage}\\payload");
        let manifest = stage_payload(&staged, payload, signer, &version, architecture)?;
        let mut undo = Undo::default();
        let outcome = publish(
            &PublishInput {
                stage: &stage,
                staged: &staged,
                destination: &destination,
                service_image: &service_image,
                account: &account,
                options,
                record,
                manifest: &manifest,
                requires_runtime,
                uses_winfsp: policy.uses_winfsp(),
            },
            &mut undo,
        );
        if outcome.is_err() {
            undo.run();
        }
        outcome
    })();
    let cleanup = std::fs::remove_dir_all(&stage);
    result?;
    if cleanup.is_err() {
        // An antivirus scan can hold a staged file. The installation is complete.
        win::delete_at_reboot(Path::new(&stage))
            .unwrap_or_else(|error| eprintln!("warning: {error}"));
    }
    Ok(())
}

struct PublishInput<'a> {
    stage: &'a str,
    staged: &'a str,
    destination: &'a str,
    service_image: &'a str,
    account: &'a win::Account,
    options: &'a Options,
    record: &'a [u8],
    manifest: &'a Manifest,
    requires_runtime: bool,
    uses_winfsp: bool,
}

fn publish(input: &PublishInput, undo: &mut Undo) -> Result<()> {
    let sid = &input.account.sid;
    // Publish an administrator-owned copy, then move it into place.
    let publish = format!("{}\\publish", input.stage);
    prepare_publish(input.staged, &publish)?;
    win::move_directory(&publish, input.destination)?;
    undo.placed = Some(input.destination.to_owned());
    check_published(input.destination, input.manifest)?;

    // Discovery identity (Write-DiscoveryMetadata.ps1).
    undo.registry = true;
    let (discovery, created) = win::create_key(DISCOVERY_KEY, Some(DISCOVERY_DACL))?;
    if !created {
        return Err("The Mexasafe installation key already exists.".into());
    }
    discovery.assert_sddl(DISCOVERY_DACL, "Mexasafe installation")?;
    discovery.set_binary(
        "BrokerIdentity",
        &records::broker_identity(input.service_image, sid),
    )?;
    discovery.set_binary("WorkspaceBrokerSid", &input.account.sid_bytes)?;
    discovery.flush();

    // Broker policy (Write-BrokerPolicy.ps1) and release digests.
    let policy_dacl = policy_key_dacl(sid);
    let (policy_key, _) = win::create_key(POLICY_KEY, Some(&policy_dacl))?;
    policy_key.assert_sddl(&policy_dacl, "broker policy")?;
    policy_key.set_binary("Configuration", input.record)?;
    set_release_digests(&policy_key, &discovery, input.manifest)?;

    register_event_sources()?;

    if input.requires_runtime {
        win::create_service(&win::NewService {
            name: RUNTIME,
            display: "Mexasafe Companion Runtime",
            binary: &format!("\"{}\" companion-runtime", input.service_image),
            start: windows_sys::Win32::System::Services::SERVICE_DEMAND_START,
            account: None,
        })?;
        undo.runtime = true;
        win::set_service_dacl(RUNTIME, &format!("{SERVICE_DACL}(A;;RP;;;{sid})"))?;
    }

    win::create_service(&win::NewService {
        name: SERVICE,
        display: "Mexasafe",
        binary: &format!("\"{}\"", input.service_image),
        start: windows_sys::Win32::System::Services::SERVICE_DISABLED,
        account: Some((&input.options.account, &input.options.password)),
    })?;
    undo.service = true;
    win::set_service_dacl(SERVICE, SERVICE_DACL)?;

    if input.uses_winfsp {
        // ADR 0799: load the WinFsp driver now and at every boot.
        let driver = winfsp_driver_service()?;
        win::start_service(&driver, Duration::from_secs(30))?;
        register_winfsp_task(&driver, input.stage)?;
        undo.winfsp_task = true;
    }

    set_explorer(input.destination, false)?;
    undo.explorer = Some(input.destination.to_owned());
    undo.start_menu = true;
    set_start_menu(input.destination, false)?;
    win::set_start_type(
        SERVICE,
        windows_sys::Win32::System::Services::SERVICE_DEMAND_START,
    )?;
    Ok(())
}

/// Register-AuditEventSource.ps1: both sources in the Application log.
pub fn register_event_sources() -> Result<()> {
    const LOGS: &str = "SYSTEM\\CurrentControlSet\\Services\\EventLog";
    let root = win::system_windows_directory()?;
    let messages = format!("{root}\\Microsoft.NET\\Framework64\\v4.0.30319\\EventLogMessages.dll");
    let logs = win::open_key(LOGS, false)?
        .ok_or("The event log registry is missing.")?
        .subkeys()?;
    for source in ["MexasafeAudit", "MexasafeApplications"] {
        for log in &logs {
            if !log.eq_ignore_ascii_case("Application")
                && win::open_key(&format!("{LOGS}\\{log}\\{source}"), false)?.is_some()
            {
                return Err(format!(
                    "The event source {source} is registered to a different log."
                ));
            }
        }
        let path = format!("{LOGS}\\Application\\{source}");
        if win::open_key(&path, false)?.is_none() {
            let (key, _) = win::create_key(&path, None)?;
            if Path::new(&messages).exists() {
                key.set_expand_string("EventMessageFile", &messages)?;
            }
            key.flush();
        }
    }
    Ok(())
}

/// The all-users Start menu entry for the desktop app.
pub fn set_start_menu(directory: &str, remove: bool) -> Result<()> {
    let link = format!("{}\\Mexasafe.lnk", win::common_programs()?);
    if remove {
        return match std::fs::remove_file(&link) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
                Err(format!("Could not remove the Start menu shortcut: {error}"))
            }
            _ => Ok(()),
        };
    }
    win::create_shortcut(
        &link,
        &format!("{directory}\\vault-desktop.exe"),
        "Unlock, lock and manage protected folders",
    )
}

/// Set-MexasafeExplorerRegistration.
pub fn set_explorer(directory: &str, remove: bool) -> Result<()> {
    let image = format!("{directory}\\MexasafeExplorer.dll");
    let class = format!("SOFTWARE\\Classes\\CLSID\\{EXPLORER_CLSID}");
    let namespace = format!(
        "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\MyComputer\\NameSpace\\{EXPLORER_CLSID}"
    );
    for path in [&class, &namespace] {
        if let Some(key) = win::open_key(path, false)?
            && !key
                .get_string("MexasafeModule")?
                .is_some_and(|module| module.eq_ignore_ascii_case(&image))
        {
            return Err(
                "The Explorer class ID already belongs to a different registration.".into(),
            );
        }
    }
    if remove {
        win::delete_tree(&namespace)?;
        return win::delete_tree(&class);
    }
    for path in [&class, &namespace] {
        let (key, _) = win::create_key(path, None)?;
        key.set_string("MexasafeModule", &image)?;
        key.set_string("", "Mexasafe")?;
        key.flush();
    }
    let (server, _) = win::create_key(&format!("{class}\\InProcServer32"), None)?;
    server.set_string("", &image)?;
    server.set_string("ThreadingModel", "Apartment")?;
    let (folder, _) = win::create_key(&format!("{class}\\ShellFolder"), None)?;
    folder.set_dword("Attributes", 0xa800_0000)?;
    Ok(())
}

fn is_winfsp_service_name(name: &str) -> bool {
    match name.strip_prefix("WinFsp") {
        Some("") => true,
        Some(rest) => rest
            .strip_prefix('+')
            .is_some_and(|t| !t.is_empty() && t.bytes().all(|b| b.is_ascii_alphanumeric())),
        None => false,
    }
}

/// Get-WinFspDriverService: the single signed WinFsp driver under its install directory.
pub fn winfsp_driver_service() -> Result<String> {
    let product =
        win::open_key("SOFTWARE\\WOW6432Node\\WinFsp", false)?.ok_or("WinFsp is not installed.")?;
    let install = product
        .get_string("InstallDir")?
        .filter(|d| !d.is_empty())
        .ok_or("WinFsp is not installed.")?;
    let install = format!("{}\\", install.trim_end_matches('\\')).to_ascii_lowercase();
    let services = win::open_key("SYSTEM\\CurrentControlSet\\Services", false)?
        .ok_or("Services key missing.")?;
    let mut found = Vec::new();
    for name in services.subkeys()? {
        if !is_winfsp_service_name(&name) {
            continue;
        }
        let Some(key) = win::open_key(
            &format!("SYSTEM\\CurrentControlSet\\Services\\{name}"),
            false,
        )?
        else {
            continue;
        };
        if key.get_dword("Type")? != Some(2) {
            continue;
        }
        let image = key.get_string("ImagePath")?.unwrap_or_default();
        let image = image.strip_prefix("\\??\\").unwrap_or(&image).to_owned();
        if !image.to_ascii_lowercase().starts_with(&install) || image.contains("\\..\\") {
            continue;
        }
        win::authenticode_valid(Path::new(&image))
            .map_err(|_| format!("The WinFsp driver image is not validly signed: {image}"))?;
        found.push(name);
    }
    if found.len() != 1 {
        return Err(format!(
            "Expected one installed WinFsp driver service; found {}.",
            found.len()
        ));
    }
    Ok(found.remove(0))
}

const BACKUP_TASK: &str = "Mexasafe backup";

pub fn unregister_backup_task() -> Result<()> {
    if task_exists(BACKUP_TASK)?
        && win::system_tool(
            "schtasks.exe",
            &["/Delete", "/TN", &format!("\\{BACKUP_TASK}"), "/F"],
        )? != 0
    {
        return Err("Could not remove the daily backup task.".into());
    }
    Ok(())
}

/// The owner's daily backup (ADR 0817). It runs as that user, only while
/// they are signed in, catches up after the PC was off, and has only the
/// user's own rights, so its DACL is the Task Scheduler default.
pub fn register_backup_task(owner_sid: &str, installed: &str, vault: &str) -> Result<()> {
    if !owner_sid.starts_with("S-1-5-21-")
        || !owner_sid[2..]
            .bytes()
            .all(|byte| byte.is_ascii_digit() || byte == b'-')
        || vault.len() != 32
        || !vault.bytes().all(|byte| byte.is_ascii_hexdigit())
        || installed.contains(['<', '>', '&', '"'])
    {
        return Err("The daily backup task values are not valid.".into());
    }
    unregister_backup_task()?;
    let xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-16\"?>\r\n<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\r\n\
<RegistrationInfo><Description>Back up the Mexasafe vault once a day.</Description></RegistrationInfo>\r\n\
<Triggers><CalendarTrigger><StartBoundary>2026-01-01T12:00:00</StartBoundary><Enabled>true</Enabled>\
<ScheduleByDay><DaysInterval>1</DaysInterval></ScheduleByDay></CalendarTrigger></Triggers>\r\n\
<Principals><Principal id=\"Author\"><UserId>{owner_sid}</UserId><LogonType>InteractiveToken</LogonType><RunLevel>LeastPrivilege</RunLevel></Principal></Principals>\r\n\
<Settings><MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy><DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>\
<StopIfGoingOnBatteries>false</StopIfGoingOnBatteries><StartWhenAvailable>true</StartWhenAvailable><ExecutionTimeLimit>PT3H</ExecutionTimeLimit><Enabled>true</Enabled></Settings>\r\n\
<Actions Context=\"Author\"><Exec><Command>{installed}\\vault-desktop.exe</Command><Arguments>--scheduled-backup {vault}</Arguments></Exec></Actions>\r\n</Task>\r\n"
    );
    let mut bytes = vec![0xff, 0xfe];
    bytes.extend(xml.encode_utf16().flat_map(u16::to_le_bytes));
    // Only administrators may change the file before schtasks reads it. In the
    // user's own temporary folder, any of their programs could.
    let stage = format!(
        "{}\\Mexasafe.task.{}",
        win::program_files()?,
        win::new_guid()?
    );
    win::create_directory(&stage, PRIVATE_DACL)?;
    let file = format!("{stage}\\task.xml");
    let created = win::write_new_file(&file, &bytes, None).and_then(|()| {
        win::system_tool(
            "schtasks.exe",
            &["/Create", "/TN", &format!("\\{BACKUP_TASK}"), "/XML", &file],
        )
    });
    let _ = std::fs::remove_dir_all(&stage);
    if created? != 0 {
        return Err("Could not register the daily backup task.".into());
    }
    Ok(())
}

fn task_exists(name: &str) -> Result<bool> {
    Ok(win::system_tool("schtasks.exe", &["/Query", "/TN", &format!("\\{name}")])? == 0)
}

pub fn unregister_winfsp_task() -> Result<()> {
    if task_exists(WINFSP_TASK)?
        && win::system_tool(
            "schtasks.exe",
            &["/Delete", "/TN", &format!("\\{WINFSP_TASK}"), "/F"],
        )? != 0
    {
        return Err("Could not remove the WinFsp driver task.".into());
    }
    Ok(())
}

/// Register-WinFspDriverTask: at startup, as SYSTEM, `sc.exe start` the driver;
/// only SYSTEM and Administrators may read or change the task.
pub fn register_winfsp_task(driver: &str, stage: &str) -> Result<()> {
    if !is_winfsp_service_name(driver) {
        return Err("Invalid WinFsp driver service name.".into());
    }
    if task_exists(WINFSP_TASK)? {
        return Err("A WinFsp driver task already exists.".into());
    }
    let root = win::system_windows_directory()?;
    let xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-16\"?>\r\n<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\r\n\
<RegistrationInfo><SecurityDescriptor>{TASK_DACL}</SecurityDescriptor></RegistrationInfo>\r\n\
<Triggers><BootTrigger><Enabled>true</Enabled></BootTrigger></Triggers>\r\n\
<Principals><Principal id=\"Author\"><UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel></Principal></Principals>\r\n\
<Settings><MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy><DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>\
<StopIfGoingOnBatteries>false</StopIfGoingOnBatteries><ExecutionTimeLimit>PT5M</ExecutionTimeLimit><Enabled>true</Enabled></Settings>\r\n\
<Actions Context=\"Author\"><Exec><Command>{root}\\System32\\sc.exe</Command><Arguments>start \"{driver}\"</Arguments></Exec></Actions>\r\n</Task>\r\n"
    );
    let mut bytes = vec![0xff, 0xfe];
    bytes.extend(xml.encode_utf16().flat_map(u16::to_le_bytes));
    let file = format!("{stage}\\winfsp-task.xml");
    win::write_new_file(&file, &bytes, None)?;
    if win::system_tool(
        "schtasks.exe",
        &["/Create", "/TN", &format!("\\{WINFSP_TASK}"), "/XML", &file],
    )? != 0
    {
        return Err("Could not register the WinFsp driver task.".into());
    }
    let check = (|| {
        // The XML descriptor is stored unprotected with a principal entry added.
        win::set_task_dacl(WINFSP_TASK, TASK_DACL)?;
        let tree = format!(
            "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Schedule\\TaskCache\\Tree\\{WINFSP_TASK}"
        );
        let key = win::open_key(&tree, false)?.ok_or("The WinFsp driver task is missing.")?;
        let (_, mut sd) = key
            .get("SD")?
            .ok_or("The WinFsp driver task has no DACL.")?;
        // Task Scheduler stores the DACL auto-inherited (D:PAI); compare protection and entries.
        let dacl = win::descriptor_dacl_sddl(&mut sd)?;
        let entries = |text: &str| {
            text.split_once('(')
                .map(|(_, rest)| rest.to_owned())
                .unwrap_or_default()
        };
        let flags = dacl
            .split_once('(')
            .map(|(flags, _)| flags.to_owned())
            .unwrap_or_default();
        if !flags.starts_with("D:P") || entries(&dacl) != entries(TASK_DACL) {
            return Err(format!(
                "The WinFsp driver task has an unexpected DACL ({dacl})."
            ));
        }
        Ok(())
    })();
    if check.is_err() {
        let _ = unregister_winfsp_task();
    }
    check
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checks_pe_headers() {
        let mut image = vec![0u8; 512];
        image[..2].copy_from_slice(b"MZ");
        image[60..64].copy_from_slice(&128u32.to_le_bytes());
        image[128..132].copy_from_slice(b"PE\0\0");
        image[132..134].copy_from_slice(&0x8664u16.to_le_bytes());
        image[152..154].copy_from_slice(&0x020bu16.to_le_bytes());
        assert!(assert_architecture("a.exe", &image, "x64").is_ok());
        assert!(assert_architecture("a.exe", &image, "ARM64").is_err());
        assert!(assert_architecture("a.dll", &image, "x64").is_err());
        image[150..152].copy_from_slice(&0x2000u16.to_le_bytes());
        assert!(assert_architecture("a.dll", &image, "x64").is_ok());
        image[152] = 0x0b;
        image[153] = 0x01;
        assert!(assert_architecture("a.exe", &image, "x64").is_err());
    }

    #[test]
    fn winfsp_names_are_exact() {
        assert!(
            is_winfsp_service_name("WinFsp") && is_winfsp_service_name("WinFsp+20261206T034642Z")
        );
        assert!(
            !is_winfsp_service_name("WinFsp+")
                && !is_winfsp_service_name("WinFsp.Launcher")
                && !is_winfsp_service_name("winfsp")
        );
    }
}
