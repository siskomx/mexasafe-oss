//! Update a format 7 installation to a strictly newer signed release, ported
//! from Update-Mexasafe.ps1 (ADR 0800 phase 2). The new release is this
//! program's embedded payload. Progress is kept in `ReleaseUpdateState` (the
//! format 6 layout), so an interrupted update resumes when run again, and a
//! prepared update can be cancelled back to the original release.
use std::{path::Path, time::Duration};

use sha2::{Digest, Sha256};
use windows_sys::Win32::System::Services::{SERVICE_RUNNING, SERVICE_STOPPED};

use crate::{
    install::{
        self, DISCOVERY_DACL, DISCOVERY_KEY, POLICY_KEY, PRIVATE_DACL, PUBLISHED_DACL, RUNTIME,
        SERVICE,
    },
    manifest::{self, Manifest},
    policy::Policy,
    uninstall,
    win::{self, Result},
};

const SERVICE_KEY: &str = "SYSTEM\\CurrentControlSet\\Services\\Mexasafe";

pub struct Options {
    pub signer_sha256: Option<[u8; 32]>,
    /// The installed release's signer when it differs from this release's.
    pub installed_signer_sha256: Option<[u8; 32]>,
    pub cancel: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Prepared,
    Cancelling,
    Cancelled,
    Committed,
    Installed,
}

impl Phase {
    fn name(self) -> &'static str {
        match self {
            Self::Prepared => "prepared",
            Self::Cancelling => "cancelling",
            Self::Cancelled => "cancelled",
            Self::Committed => "committed",
            Self::Installed => "installed",
        }
    }
}

/// Read-UpdateState / Write-UpdateState.
#[derive(Clone, Debug, PartialEq, Eq)]
struct State {
    phase: Phase,
    original_version: String,
    version: String,
    original_hash: String,
    hash: String,
    startup: String,
}

impl State {
    fn parse(value: &str) -> Result<Self> {
        let invalid = || "The protected release update state is invalid.".to_owned();
        let fields: Vec<_> = value.split('\t').collect();
        if value.len() > 512 || fields.len() != 7 || fields[0] != "1" {
            return Err(invalid());
        }
        let phase = match fields[1] {
            "prepared" => Phase::Prepared,
            "cancelling" => Phase::Cancelling,
            "cancelled" => Phase::Cancelled,
            "committed" => Phase::Committed,
            "installed" => Phase::Installed,
            _ => return Err(invalid()),
        };
        let hash = |text: &str| {
            text.len() == 64
                && text
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'A'..=b'F').contains(&b))
        };
        if !newer(fields[3], fields[2])
            || !hash(fields[4])
            || !hash(fields[5])
            || fields[4] == fields[5]
            || !matches!(fields[6], "auto" | "delayed-auto" | "demand" | "disabled")
        {
            return Err(invalid());
        }
        Ok(Self {
            phase,
            original_version: fields[2].to_owned(),
            version: fields[3].to_owned(),
            original_hash: fields[4].to_owned(),
            hash: fields[5].to_owned(),
            startup: fields[6].to_owned(),
        })
    }

    fn format(&self) -> String {
        [
            "1",
            self.phase.name(),
            &self.original_version,
            &self.version,
            &self.original_hash,
            &self.hash,
            &self.startup,
        ]
        .join("\t")
    }

    fn write(&mut self, key: &win::Key, phase: Phase) -> Result<()> {
        self.phase = phase;
        key.set_string("ReleaseUpdateState", &self.format())?;
        key.flush();
        Ok(())
    }
}

fn version_parts(text: &str) -> Option<(u64, u64, u64)> {
    if !manifest::is_version(text) {
        return None;
    }
    let mut parts = text.split('.').map(|part| part.parse().ok());
    Some((parts.next()??, parts.next()??, parts.next()??))
}

/// Whether `candidate` is a strictly higher x.y.z version than `installed`.
fn newer(candidate: &str, installed: &str) -> bool {
    matches!((version_parts(candidate), version_parts(installed)), (Some(c), Some(i)) if c > i)
}

fn manifest_hash(directory: &str) -> Result<String> {
    let bytes = std::fs::read(format!("{directory}\\{}", manifest::MANIFEST))
        .map_err(|e| format!("The release manifest in {directory} could not be read: {e}"))?;
    if bytes.len() > manifest::MAX_MANIFEST {
        return Err("The release manifest is too large.".into());
    }
    Ok(manifest::hex(&Sha256::digest(&bytes)))
}

/// Verify a published program directory as a complete signed release and
/// return its manifest.
fn verify_published(
    directory: &str,
    version: Option<&str>,
    signer: Option<[u8; 32]>,
    architecture: &str,
) -> Result<(Manifest, [u8; 32])> {
    win::assert_path_sddl(directory, PUBLISHED_DACL)?;
    let manifest_path = format!("{directory}\\{}", manifest::MANIFEST);
    let bytes = std::fs::read(&manifest_path).map_err(|e| e.to_string())?;
    let version = match version {
        Some(version) => version.to_owned(),
        None => manifest::parse(&bytes)?.version,
    };
    let actual = win::authenticode_signer(Path::new(&manifest_path))?;
    if signer.is_some_and(|signer| signer != actual) {
        return Err("The installed release is signed by a different signer. Pass --installed-signer-sha256 to accept it.".into());
    }
    Ok((
        install::verify_stage(directory, actual, &version, architecture)?,
        actual,
    ))
}

/// Get-MexasafeServiceStartupMode.
fn startup_mode() -> Result<String> {
    let key = win::open_key(SERVICE_KEY, false)?
        .ok_or("The Mexasafe service registration is missing.")?;
    Ok(match key.get_dword("Start")? {
        Some(2) if key.get_dword("DelayedAutostart")? == Some(1) => "delayed-auto",
        Some(2) => "auto",
        Some(3) => "demand",
        Some(4) => "disabled",
        _ => return Err("The Mexasafe service has an unsupported startup configuration.".into()),
    }
    .to_owned())
}

/// Set-MexasafeServiceStartupMode.
fn set_startup_mode(mode: &str) -> Result<()> {
    if startup_mode()? != mode
        && (win::system_tool("sc.exe", &["config", SERVICE, "start=", mode])? != 0
            || startup_mode()? != mode)
    {
        return Err("Could not set the Mexasafe service startup mode.".into());
    }
    Ok(())
}

fn service_stopped() -> Result<bool> {
    Ok(win::service_state(SERVICE)?.is_none_or(|(state, _, _)| state == SERVICE_STOPPED))
}

fn stop_services() -> Result<()> {
    set_startup_mode("disabled")?;
    win::stop_service(SERVICE, Duration::from_secs(30))?;
    if win::service_config(RUNTIME)?.is_some() {
        win::stop_service(RUNTIME, Duration::from_secs(30))?;
    }
    Ok(())
}

/// Assert-InstalledReleaseInventory with a required manifest.
fn assert_inventory(directory: &str, expected: &str) -> Result<()> {
    win::assert_path_sddl(directory, PUBLISHED_DACL)?;
    for entry in std::fs::read_dir(directory).map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        let name = entry.file_name().into_string().unwrap_or_default();
        if !entry.file_type().map_err(|e| e.to_string())?.is_file()
            || (name != manifest::MANIFEST && !manifest::PAYLOAD_NAMES.contains(&name.as_str()))
        {
            return Err("A release directory contains an unexpected entry.".into());
        }
    }
    if manifest_hash(directory)? != expected {
        return Err("A release directory does not match the update record.".into());
    }
    Ok(())
}

struct Machine {
    architecture: &'static str,
    destination: String,
    previous: String,
    image: String,
    sid: String,
    discovery: win::Key,
    policy_key: win::Key,
}

pub fn update(options: &Options, payload: &[(&str, &[u8])]) -> Result<Outcome> {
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
    let program_files = win::program_files()?;
    install::assert_protected(&program_files)?;
    let destination = format!("{program_files}\\Mexasafe");
    let image = format!("{destination}\\vault-service.exe");

    let _lock = win::Maintenance::acquire()?;
    if Path::new(&format!("{program_files}\\Mexasafe.repair.previous")).exists() {
        return Err("Finish the interrupted Mexasafe repair before updating.".into());
    }
    let registration = win::service_config(SERVICE)?
        .ok_or("The Mexasafe service registration is missing. Install Mexasafe instead.")?;
    if !registration
        .binary
        .eq_ignore_ascii_case(&format!("\"{image}\""))
    {
        return Err("The service registration does not identify the installed release.".into());
    }
    let discovery = win::open_key(DISCOVERY_KEY, true)?
        .ok_or("The Mexasafe machine registration is missing.")?;
    discovery.assert_sddl(DISCOVERY_DACL, "Mexasafe installation")?;
    if discovery.get("WorkspaceRepairState")?.is_some() {
        return Err("Complete the pending workspace repair with the PowerShell test kit.".into());
    }
    if win::open_key(&format!("{DISCOVERY_KEY}\\CompanionAccounts"), false)?.is_some()
        || discovery.get("CompanionComLaunchPolicy")?.is_some()
    {
        return Err(
            "Companion state is updated with the PowerShell tools until ADR 0800 phase 3.".into(),
        );
    }
    let identity = discovery
        .get("BrokerIdentity")?
        .ok_or("The protected broker identity is missing.")?
        .1;
    let sid = uninstall::identity_sid(&identity, &image)?;
    let policy_key =
        win::open_key(POLICY_KEY, true)?.ok_or("The installed broker policy key is missing.")?;
    policy_key.assert_sddl(&install::policy_key_dacl(&sid), "broker policy")?;
    if policy_key.get("RestoreCandidate")?.is_some() {
        return Err(
            "Complete the pending restore policy promotion before performing maintenance.".into(),
        );
    }
    let state = discovery
        .get_string("ReleaseUpdateState")?
        .filter(|value| !value.is_empty())
        .map(|value| State::parse(&value))
        .transpose()?;
    let machine = Machine {
        architecture,
        previous: format!("{program_files}\\Mexasafe.update.previous"),
        destination,
        image,
        sid,
        discovery,
        policy_key,
    };
    let stage = format!("{program_files}\\Mexasafe.update.{}", win::new_guid()?);
    win::create_directory(&stage, PRIVATE_DACL)?;
    let result = if options.cancel {
        cancel(&machine, state, options.installed_signer_sha256, &stage)
    } else {
        install_update(
            &machine,
            state,
            options.installed_signer_sha256.or(Some(signer)),
            signer,
            payload,
            &stage,
        )
    };
    let removed = std::fs::remove_dir_all(&stage);
    let outcome = result.map_err(|error| {
        format!("{error}\nRun mexasafe-setup update again to resume, or update --cancel to return to the original release if the update was not committed.")
    })?;
    if removed.is_err() {
        // A process such as Explorer can still hold a retired file.
        win::delete_at_reboot(Path::new(&stage))?;
    }
    Ok(outcome)
}

#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    Installed { version: String, restarted: bool },
    AlreadyInstalled(String),
    Cancelled(String),
}

fn install_update(
    machine: &Machine,
    state: Option<State>,
    installed_signer: Option<[u8; 32]>,
    signer: [u8; 32],
    payload: &[(&str, &[u8])],
    stage: &str,
) -> Result<Outcome> {
    let Machine {
        destination,
        previous,
        ..
    } = machine;
    if state
        .as_ref()
        .is_some_and(|state| state.phase == Phase::Cancelling)
    {
        return Err("Resume the pending update cancellation with update --cancel first.".into());
    }
    let embedded = payload
        .iter()
        .find(|(name, _)| *name == manifest::MANIFEST)
        .ok_or("The embedded release manifest is missing.")?
        .1;
    let version = manifest::parse(embedded)?.version;
    let staged = format!("{stage}\\payload");
    let manifest =
        install::stage_payload(&staged, payload, signer, &version, machine.architecture)?;
    let new_hash = manifest_hash(&staged)?;

    let mut state = match state {
        Some(state) if matches!(state.phase, Phase::Prepared | Phase::Committed) => {
            if state.version != version || state.hash != new_hash {
                return Err("Retry the pending update with its original approved release.".into());
            }
            state
        }
        state => {
            if Path::new(previous).exists() {
                return Err("An earlier update directory requires recovery.".into());
            }
            if let Some(state) = &state
                && state.phase == Phase::Installed
                && state.hash == new_hash
            {
                verify_published(
                    destination,
                    Some(&version),
                    Some(signer),
                    machine.architecture,
                )?;
                register(machine, &manifest, stage)?;
                return Ok(Outcome::AlreadyInstalled(version));
            }
            let (_, _) =
                verify_published(destination, None, installed_signer, machine.architecture)?;
            let installed_version = manifest::parse(
                &std::fs::read(format!("{destination}\\{}", manifest::MANIFEST))
                    .map_err(|e| e.to_string())?,
            )?
            .version;
            if !newer(&version, &installed_version) {
                return Err(format!(
                    "This mexasafe-setup carries Mexasafe {version}; the update must be newer than the installed {installed_version}. Use repair for the same release."
                ));
            }
            let old_hash = manifest_hash(destination)?;
            if let Some(state) = &state {
                let (active_version, active_hash) = if state.phase == Phase::Cancelled {
                    (&state.original_version, &state.original_hash)
                } else {
                    (&state.version, &state.hash)
                };
                if *active_version != installed_version || *active_hash != old_hash {
                    return Err(
                        "The installed release does not match the protected version record.".into(),
                    );
                }
            }
            let mut state = State {
                phase: Phase::Prepared,
                original_version: installed_version,
                version: version.clone(),
                original_hash: old_hash,
                hash: new_hash.clone(),
                startup: startup_mode()?,
            };
            state.write(&machine.discovery, Phase::Prepared)?;
            state
        }
    };
    machine.discovery.delete_value("ReviewedReleaseUpdate")?;
    machine.discovery.flush();
    if Path::new(previous).exists() {
        assert_inventory(previous, &state.original_hash)?;
    }

    let mut was_running = false;
    if state.phase == Phase::Prepared {
        was_running =
            win::service_state(SERVICE)?.is_some_and(|(state, _, _)| state == SERVICE_RUNNING);
        if Path::new(previous).exists() && was_running {
            return Err(
                "An interrupted update has a running service. Its active image requires review."
                    .into(),
            );
        }
        stop_services()?;
        if Path::new(destination).exists() {
            let current = manifest_hash(destination)?;
            if current != state.original_hash && current != state.hash {
                return Err(
                    "The program directory does not match the prepared release update.".into(),
                );
            }
            assert_inventory(destination, &current)?;
        }
        let publish = format!("{stage}\\publish");
        install::prepare_publish(&staged, &publish)?;
        publish_directories(machine, &publish, stage, &state)?;
        install::check_published(destination, &manifest)?;
        state.write(&machine.discovery, Phase::Committed)?;
    } else if !Path::new(destination).exists() {
        if !service_stopped()? {
            return Err(
                "The committed update has a running service without its program directory.".into(),
            );
        }
        set_startup_mode("disabled")?;
        let publish = format!("{stage}\\publish");
        install::prepare_publish(&staged, &publish)?;
        win::move_directory(&publish, destination)?;
    }
    install::check_published(destination, &manifest)?;
    register(machine, &manifest, stage)?;
    if Path::new(previous).exists() {
        win::move_directory(previous, &format!("{stage}\\retired"))?;
    }
    // A stale uninstall marker can survive a completed reactivation.
    machine.discovery.delete_value("RetiredManifestSha256")?;
    machine.discovery.delete_value("RetainedBrokerIdentity")?;
    set_startup_mode(&state.startup)?;
    state.write(&machine.discovery, Phase::Installed)?;
    let restarted = was_running && state.startup != "disabled";
    if restarted {
        win::start_service(SERVICE, Duration::from_secs(30))?;
    }
    Ok(Outcome::Installed { version, restarted })
}

/// Publish-UpdateDirectories.
fn publish_directories(
    machine: &Machine,
    prepared: &str,
    stage: &str,
    state: &State,
) -> Result<()> {
    let Machine {
        destination,
        previous,
        ..
    } = machine;
    if Path::new(destination).exists() {
        let hash = manifest_hash(destination)?;
        if hash == state.hash && Path::new(previous).exists() {
            // Rebuild the exact candidate after an interrupted publication.
            win::move_directory(destination, &format!("{stage}\\interrupted"))?;
        } else if hash == state.original_hash && !Path::new(previous).exists() {
            win::move_directory(destination, previous)?;
        } else {
            return Err("The program directories do not match the prepared release update.".into());
        }
    } else if !Path::new(previous).exists() {
        return Err("The previous program directory is missing.".into());
    }
    win::move_directory(prepared, destination)
}

/// Re-register machine state that names the installed release.
fn register(machine: &Machine, manifest: &Manifest, stage: &str) -> Result<()> {
    install::register_event_sources()?;
    install::set_release_digests(&machine.policy_key, &machine.discovery, manifest)?;
    let record = machine
        .policy_key
        .get("Configuration")?
        .ok_or("The installed broker policy is missing.")?
        .1;
    let policy = Policy::parse(&record)?;
    if (policy.uses_release_browser(&machine.destination)
        || policy.uses_signed_in_workspace_desktop())
        && win::service_config(RUNTIME)?.is_none()
    {
        install::create_runtime(&machine.image, &machine.sid)?;
    }
    install::set_explorer(&machine.destination, false)?;
    install::set_start_menu(&machine.destination, false)?;
    if policy.uses_winfsp() {
        // ADR 0799: the boot task must name the installed WinFsp driver.
        let driver = install::winfsp_driver_service()?;
        install::unregister_winfsp_task()?;
        install::register_winfsp_task(&driver, stage)?;
    }
    Ok(())
}

/// Return to the original release after a prepared, uncommitted update.
fn cancel(
    machine: &Machine,
    state: Option<State>,
    installed_signer: Option<[u8; 32]>,
    stage: &str,
) -> Result<Outcome> {
    let Machine {
        destination,
        previous,
        ..
    } = machine;
    let mut state = state
        .filter(|state| {
            matches!(
                state.phase,
                Phase::Prepared | Phase::Cancelling | Phase::Cancelled
            )
        })
        .ok_or(
            "There is no prepared update to cancel. A committed update can only be completed.",
        )?;
    let baseline = if Path::new(previous).exists() {
        if state.phase == Phase::Cancelled
            || (Path::new(destination).exists() && manifest_hash(destination)? != state.hash)
        {
            return Err("The program directories do not match the cancellation state.".into());
        }
        previous
    } else {
        destination
    };
    if !Path::new(baseline).exists() || manifest_hash(baseline)? != state.original_hash {
        return Err("The original approved release is unavailable for cancellation.".into());
    }
    let (manifest, _) = verify_published(
        baseline,
        Some(&state.original_version),
        installed_signer,
        machine.architecture,
    )?;
    if state.phase == Phase::Cancelled {
        machine.discovery.delete_value("ReviewedReleaseUpdate")?;
        machine.discovery.flush();
        return Ok(Outcome::Cancelled(state.original_version));
    }
    if baseline == previous && (!service_stopped()? || startup_mode()? != "disabled") {
        return Err(
            "The service must have remained stopped and disabled after update publication.".into(),
        );
    }
    stop_services()?;
    state.write(&machine.discovery, Phase::Cancelling)?;
    if baseline == previous {
        if Path::new(destination).exists() {
            assert_inventory(destination, &state.hash)?;
            win::move_directory(destination, &format!("{stage}\\cancelled-image"))?;
        }
        win::move_directory(previous, destination)?;
        win::assert_path_sddl(destination, PUBLISHED_DACL)?;
    }
    install::set_release_digests(&machine.policy_key, &machine.discovery, &manifest)?;
    set_startup_mode(&state.startup)?;
    state.write(&machine.discovery, Phase::Cancelled)?;
    machine.discovery.delete_value("ReviewedReleaseUpdate")?;
    machine.discovery.flush();
    Ok(Outcome::Cancelled(state.original_version))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(phase: &str) -> String {
        format!(
            "1\t{phase}\t1.0.0\t1.1.0\t{}\t{}\tdemand",
            "A".repeat(64),
            "B".repeat(64)
        )
    }

    #[test]
    fn update_state_round_trips_the_format_6_layout() {
        for phase in [
            "prepared",
            "cancelling",
            "cancelled",
            "committed",
            "installed",
        ] {
            let value = record(phase);
            assert_eq!(State::parse(&value).unwrap().format(), value);
        }
    }

    #[test]
    fn invalid_update_states_are_refused() {
        let a = "A".repeat(64);
        let b = "B".repeat(64);
        for value in [
            format!("1\tunknown\t1.0.0\t1.1.0\t{a}\t{b}\tdemand"),
            format!("1\tprepared\t1.1.0\t1.0.0\t{a}\t{b}\tdemand"),
            format!("1\tprepared\t1.0.0\t1.1.0\t{a}\t{a}\tdemand"),
            format!("1\tprepared\t1.0.0\t1.1.0\t{}\t{b}\tdemand", "a".repeat(64)),
            format!("1\tprepared\t1.0.0\t1.1.0\t{a}\t{b}\tmanual"),
            format!("2\tprepared\t1.0.0\t1.1.0\t{a}\t{b}\tdemand"),
        ] {
            assert!(State::parse(&value).is_err(), "{value}");
        }
    }

    #[test]
    fn versions_compare_numerically() {
        assert!(newer("1.10.0", "1.9.9"));
        assert!(newer("2.0.0", "1.99.99"));
        assert!(!newer("1.0.0", "1.0.0"));
        assert!(!newer("1.0.0", "1.0.1"));
        assert!(!newer("1.0", "0.9.0"));
        assert!(!newer("01.0.0", "0.9.0"));
    }
}
