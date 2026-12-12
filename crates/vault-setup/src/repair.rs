//! Repair a format 7 installation from the same signed release, ported from
//! Repair-Mexasafe.ps1 (ADR 0800 phase 2). The embedded payload replaces the
//! program directory; the previous copy is kept until the new one is in place.
use std::{path::Path, time::Duration};

use sha2::{Digest, Sha256};
use windows_sys::Win32::System::Services::{SERVICE_RUNNING, SERVICE_STOPPED};

use crate::{
    install::{
        self, DISCOVERY_DACL, DISCOVERY_KEY, POLICY_KEY, PRIVATE_DACL, PUBLISHED_DACL, RUNTIME,
        SERVICE,
    },
    manifest,
    policy::Policy,
    uninstall,
    win::{self, Result},
};

pub struct Options {
    pub signer_sha256: Option<[u8; 32]>,
}

pub fn repair(options: &Options, payload: &[(&str, &[u8])]) -> Result<()> {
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
        .ok_or("The embedded release manifest is missing.")?
        .1;
    let approved: [u8; 32] = Sha256::digest(embedded).into();
    let approved_hex = manifest::hex(&approved);
    let version = manifest::parse(embedded)?.version;

    let program_files = win::program_files()?;
    install::assert_protected(&program_files)?;
    let destination = format!("{program_files}\\Mexasafe");
    let previous = format!("{program_files}\\Mexasafe.repair.previous");
    let image = format!("{destination}\\vault-service.exe");

    let _lock = win::Maintenance::acquire()?;
    if Path::new(&format!("{program_files}\\Mexasafe.update.previous")).exists() {
        return Err("Complete the pending Mexasafe update before performing maintenance.".into());
    }
    let discovery = win::open_key(DISCOVERY_KEY, true)?
        .ok_or("The Mexasafe machine registration is missing. Install Mexasafe instead.")?;
    discovery.assert_sddl(DISCOVERY_DACL, "Mexasafe installation")?;
    if discovery.get("WorkspaceRepairState")?.is_some() {
        return Err("Complete the pending workspace repair with the PowerShell test kit.".into());
    }
    uninstall::assert_update_state(discovery.get_string("ReleaseUpdateState")?, &approved_hex)?;
    if win::open_key(&format!("{DISCOVERY_KEY}\\CompanionAccounts"), false)?.is_some()
        || discovery.get("CompanionComLaunchPolicy")?.is_some()
    {
        return Err(
            "Companion state is repaired with the PowerShell tools until ADR 0800 phase 3.".into(),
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
    let record = policy_key
        .get("Configuration")?
        .ok_or("The installed broker policy is missing.")?
        .1;
    let policy = Policy::parse(&record)?;
    let requires_runtime =
        policy.uses_release_browser(&destination) || policy.uses_signed_in_workspace_desktop();

    let registration = win::service_config(SERVICE)?
        .ok_or("The Mexasafe service registration is missing. Reinstall Mexasafe.")?;
    if !registration
        .binary
        .eq_ignore_ascii_case(&format!("\"{image}\""))
    {
        return Err("The service registration does not identify the installed release.".into());
    }
    let state = win::service_state(SERVICE)?.map(|(state, _, _)| state);
    if !matches!(state, Some(SERVICE_RUNNING | SERVICE_STOPPED)) {
        return Err("Wait until the Mexasafe service finishes changing state.".into());
    }
    let was_running = state == Some(SERVICE_RUNNING);
    let installed = Path::new(&destination).exists();
    if !installed && !Path::new(&previous).exists() {
        return Err("The installed release and its repair backup are both missing.".into());
    }
    for path in [&destination, &previous] {
        if Path::new(path).exists() {
            assert_installed_release(path, approved)?;
        }
    }

    let stage = format!("{program_files}\\Mexasafe.repair.{}", win::new_guid()?);
    win::create_directory(&stage, PRIVATE_DACL)?;
    let result = (|| {
        let staged = format!("{stage}\\payload");
        let manifest = install::stage_payload(&staged, payload, signer, &version, architecture)?;
        let publish = format!("{stage}\\publish");
        install::prepare_publish(&staged, &publish)?;
        install::register_event_sources()?;
        win::stop_service(SERVICE, Duration::from_secs(30))?;
        if win::service_config(RUNTIME)?.is_some() {
            win::stop_service(RUNTIME, Duration::from_secs(30))?;
        }
        let mut swap = Swap {
            destination: &destination,
            previous: &previous,
            stage: &stage,
            published: false,
        };
        let outcome: Result<()> = (|| {
            swap.publish(&publish)?;
            install::check_published(&destination, &manifest)?;
            install::set_release_digests(&policy_key, &discovery, &manifest)?;
            if requires_runtime && win::service_config(RUNTIME)?.is_none() {
                install::create_runtime(&image, &sid)?;
            }
            install::set_explorer(&destination, false)?;
            install::set_start_menu(&destination, false)?;
            if policy.uses_winfsp() {
                // ADR 0799: re-register in case a WinFsp upgrade renamed its driver.
                let driver = install::winfsp_driver_service()?;
                install::unregister_winfsp_task()?;
                install::register_winfsp_task(&driver, &stage)?;
            }
            if was_running {
                win::start_service(SERVICE, Duration::from_secs(30))?;
            }
            Ok(())
        })();
        if outcome.is_err() {
            let _ = win::stop_service(SERVICE, Duration::from_secs(30));
            if let Err(error) = swap.restore() {
                eprintln!("warning: rollback: {error}");
            } else if was_running {
                let _ = win::start_service(SERVICE, Duration::from_secs(30));
            }
            return outcome;
        }
        if Path::new(&previous).exists() {
            win::move_directory(&previous, &format!("{stage}\\retired"))?;
        }
        Ok(())
    })();
    let removed = std::fs::remove_dir_all(&stage);
    result?;
    if removed.is_err() {
        // A process such as Explorer can still hold a replaced file.
        win::delete_at_reboot(Path::new(&stage))?;
    }
    Ok(())
}

/// Assert-InstalledReleaseInventory: the published directory holds only
/// release files and, when its manifest survives, it is the approved one.
fn assert_installed_release(directory: &str, approved: [u8; 32]) -> Result<()> {
    win::assert_path_sddl(directory, PUBLISHED_DACL)?;
    for entry in std::fs::read_dir(directory).map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        let name = entry.file_name().into_string().unwrap_or_default();
        let kind = entry.file_type().map_err(|e| e.to_string())?;
        if !kind.is_file() || !is_release_file(&name) {
            return Err("The installed release directory contains an unexpected entry.".into());
        }
    }
    match std::fs::read(format!("{directory}\\{}", manifest::MANIFEST)) {
        Ok(bytes) if <[u8; 32]>::from(Sha256::digest(&bytes)) == approved => Ok(()),
        Ok(_) => Err("This mexasafe-setup carries a different release than the one installed. Use update instead.".into()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.to_string()),
    }
}

fn is_release_file(name: &str) -> bool {
    name == manifest::MANIFEST || manifest::PAYLOAD_NAMES.contains(&name)
}

/// The program directory exchange and its rollback (Publish- and Restore-RepairImage).
struct Swap<'a> {
    destination: &'a str,
    previous: &'a str,
    stage: &'a str,
    published: bool,
}

impl Swap<'_> {
    fn publish(&mut self, prepared: &str) -> Result<()> {
        if Path::new(self.destination).exists() {
            let save_to = if Path::new(self.previous).exists() {
                format!("{}\\displaced", self.stage)
            } else {
                self.previous.to_owned()
            };
            win::move_directory(self.destination, &save_to)?;
        }
        win::move_directory(prepared, self.destination)?;
        self.published = true;
        Ok(())
    }

    fn restore(&self) -> Result<()> {
        if self.published {
            win::move_directory(self.destination, &format!("{}\\failed", self.stage))?;
        }
        if !Path::new(self.destination).exists() && Path::new(self.previous).exists() {
            win::move_directory(self.previous, self.destination)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_release_files_belong_in_the_program_directory() {
        assert!(is_release_file(manifest::MANIFEST));
        assert!(
            manifest::PAYLOAD_NAMES
                .iter()
                .all(|name| is_release_file(name))
        );
        assert!(!is_release_file("evil.dll"));
        assert!(!is_release_file(""));
    }
}
