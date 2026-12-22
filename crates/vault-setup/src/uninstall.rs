//! Uninstall a format 7 release, ported from Uninstall-Mexasafe.ps1. Retains
//! the broker identity, policy, service account and vault data for recovery.
use std::{path::Path, time::Duration};

use sha2::{Digest, Sha256};

use crate::{
    install::{
        self, DISCOVERY_DACL, DISCOVERY_KEY, PRIVATE_DACL, PUBLISHED_DACL, RUNTIME, SERVICE,
    },
    manifest,
    win::{self, Result},
};

/// Read-BrokerIdentityRecord: the record must name the installed image.
pub fn identity_sid(identity: &[u8], image: &str) -> Result<String> {
    let invalid = || "The protected broker identity is invalid.".to_owned();
    if identity.len() < 14 || identity.len() > 131_264 || &identity[..8] != b"MXINST\0\x01" {
        return Err(invalid());
    }
    let length = u32::from_le_bytes(identity[8..12].try_into().unwrap()) as usize;
    if length == 0 || length >= identity.len() - 12 {
        return Err(invalid());
    }
    let path = std::str::from_utf8(&identity[12..12 + length]).map_err(|_| invalid())?;
    let sid = std::str::from_utf8(&identity[12 + length..]).map_err(|_| invalid())?;
    if path != image || !sid.starts_with("S-1-5-21-") {
        return Err(
            "The protected broker identity does not identify the installed release.".into(),
        );
    }
    Ok(sid.to_owned())
}

/// Assert-ReleaseStateAllowsMaintenance.
pub fn assert_update_state(value: Option<String>, approved: &str) -> Result<()> {
    let Some(value) = value.filter(|v| !v.is_empty()) else {
        return Ok(());
    };
    let fields: Vec<_> = value.split('\t').collect();
    if value.len() > 512 || fields.len() != 7 || fields[0] != "1" {
        return Err("The protected release update state is invalid.".into());
    }
    let installed = match fields[1] {
        "installed" => fields[5],
        "cancelled" => fields[4],
        "prepared" | "cancelling" | "committed" => {
            return Err(
                "Complete the pending Mexasafe update before performing maintenance.".into(),
            );
        }
        _ => return Err("The protected release update state is invalid.".into()),
    };
    if installed != approved {
        return Err("The approved manifest does not match the protected installed release.".into());
    }
    Ok(())
}

pub fn uninstall(approved: [u8; 32]) -> Result<Cleanup> {
    if !win::is_elevated() {
        return Err("Run mexasafe-setup from an elevated (administrator) prompt.".into());
    }
    win::native_architecture()?;
    let approved_hex = manifest::hex(&approved);
    let program_files = win::program_files()?;
    install::assert_protected(&program_files)?;
    let destination = format!("{program_files}\\Mexasafe");
    let image = format!("{destination}\\vault-service.exe");

    let _lock = win::Maintenance::acquire()?;
    if Path::new(&format!("{program_files}\\Mexasafe.repair.previous")).exists() {
        return Err("Finish the interrupted Mexasafe repair before uninstalling.".into());
    }
    if Path::new(&format!("{program_files}\\Mexasafe.update.previous")).exists() {
        return Err("Complete the pending Mexasafe update before performing maintenance.".into());
    }
    let key = win::open_key(DISCOVERY_KEY, true)?
        .ok_or("The Mexasafe machine registration is missing.")?;
    key.assert_sddl(DISCOVERY_DACL, "Mexasafe installation")?;
    if key.get("WorkspaceRepairState")?.is_some() {
        return Err("Complete the pending workspace repair before performing maintenance.".into());
    }
    if let Some(policy) = win::open_key(install::POLICY_KEY, false)?
        && policy.get("RestoreCandidate")?.is_some()
    {
        return Err(
            "Complete the pending restore policy promotion before performing maintenance.".into(),
        );
    }
    assert_update_state(key.get_string("ReleaseUpdateState")?, &approved_hex)?;
    if win::open_key(&format!("{DISCOVERY_KEY}\\CompanionAccounts"), false)?.is_some()
        || key.get("CompanionComLaunchPolicy")?.is_some()
    {
        return Err(
            "Companion state is uninstalled with the PowerShell tools until ADR 0800 phase 3."
                .into(),
        );
    }
    let active = key.get("BrokerIdentity")?.map(|(_, data)| data);
    let retained = key.get("RetainedBrokerIdentity")?.map(|(_, data)| data);
    let retired = key.get_string("RetiredManifestSha256")?;
    if retired.as_ref().is_some_and(|hash| *hash != approved_hex) {
        return Err("Existing uninstall state belongs to a different approved release.".into());
    }
    if let (Some(a), Some(r)) = (&active, &retained)
        && a != r
    {
        return Err("Active and retained broker identities differ.".into());
    }
    identity_sid(
        active
            .as_ref()
            .or(retained.as_ref())
            .ok_or("The protected broker identity is missing.")?,
        &image,
    )?;

    let registration = win::service_config(SERVICE)?;
    if registration
        .as_ref()
        .is_some_and(|c| !c.binary.eq_ignore_ascii_case(&format!("\"{image}\"")))
    {
        return Err("The service registration does not identify the installed release.".into());
    }
    if !Path::new(&destination).exists() {
        if registration.is_none()
            && active.is_none()
            && retired.as_deref() == Some(approved_hex.as_str())
        {
            return Ok(Cleanup::Done);
        }
        return Err("The verified program directory is missing.".into());
    }
    win::assert_path_sddl(&destination, PUBLISHED_DACL)?;
    // Assert-InstalledReleaseInventory.
    let manifest_bytes = std::fs::read(format!("{destination}\\{}", manifest::MANIFEST))
        .map_err(|e| e.to_string())?;
    if manifest_bytes.len() > manifest::MAX_MANIFEST
        || <[u8; 32]>::from(Sha256::digest(&manifest_bytes)) != approved
    {
        return Err("The installed release manifest does not match its approved SHA-256.".into());
    }
    manifest::parse(&manifest_bytes)?;
    for entry in std::fs::read_dir(&destination).map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        let name = entry.file_name().into_string().unwrap_or_default();
        let kind = entry.file_type().map_err(|e| e.to_string())?;
        if !kind.is_file()
            || (name != manifest::MANIFEST && !manifest::PAYLOAD_NAMES.contains(&name.as_str()))
        {
            return Err("The installed release directory contains an unexpected entry.".into());
        }
    }

    if registration.is_some() {
        use windows_sys::Win32::System::Services::SERVICE_RUNNING;
        let was_running =
            win::service_state(SERVICE)?.is_some_and(|(state, _, _)| state == SERVICE_RUNNING);
        win::stop_service(SERVICE, Duration::from_secs(30))?;
        if let Err(error) = crate::maintenance::run_locked(
            &["check-uninstall-readiness".to_owned()],
            Duration::from_secs(30),
        ) {
            if was_running
                && let Err(restart) = win::start_service(SERVICE, Duration::from_secs(30))
            {
                return Err(format!(
                    "{error} The service could not be restarted. {restart}"
                ));
            }
            return Err(error);
        }
        key.set_string("RetiredManifestSha256", &approved_hex)?;
        key.flush();
        win::delete_service(SERVICE, Duration::from_secs(30))?;
    } else if retired.as_deref() != Some(approved_hex.as_str()) {
        return Err("The Mexasafe service is missing. Repair the installation to check protected folders before uninstalling.".into());
    }
    if let Some(runtime) = win::service_config(RUNTIME)? {
        if !runtime
            .binary
            .eq_ignore_ascii_case(&format!("\"{image}\" companion-runtime"))
            || !runtime.account.eq_ignore_ascii_case("LocalSystem")
        {
            return Err("The companion runtime registration does not identify the installed release and LocalSystem account.".into());
        }
        win::stop_service(RUNTIME, Duration::from_secs(30))?;
        // SCM reports ERROR_SERVICE_NEVER_STARTED for a runtime that has not
        // run since boot; it left nothing to clean up.
        if let Some((_, exit, _)) = win::service_state(RUNTIME)?
            && exit != 0
            && exit != windows_sys::Win32::Foundation::ERROR_SERVICE_NEVER_STARTED
        {
            return Err(format!(
                "The companion runtime stopped with a cleanup error (Windows exit {exit})."
            ));
        }
        win::delete_service(RUNTIME, Duration::from_secs(30))?;
    }
    install::set_explorer(&destination, true)?;
    install::set_start_menu(&destination, true)?;
    install::unregister_winfsp_task()?;
    install::unregister_backup_task()?;

    // Save-MexasafeRetirement.
    if let Some(identity) = &active {
        key.set_binary("RetainedBrokerIdentity", identity)?;
    }
    key.set_string("RetiredManifestSha256", &approved_hex)?;
    key.flush();
    for value in [
        "BrokerIdentity",
        "ReleaseServiceDigest",
        "ReviewedReleaseUpdate",
    ] {
        key.delete_value(value)?;
    }
    key.flush();

    remove_program_files(&program_files)
}

/// Move the installed release out of place, then delete it now or at restart.
pub(crate) fn remove_program_files(program_files: &str) -> Result<Cleanup> {
    let destination = format!("{program_files}\\Mexasafe");
    let stage = format!("{program_files}\\Mexasafe.uninstall.{}", win::new_guid()?);
    win::create_directory(&stage, PRIVATE_DACL)?;
    let moved = win::move_directory(&destination, &format!("{stage}\\retired"));
    let removed = std::fs::remove_dir_all(&stage);
    moved?;
    if removed.is_ok() {
        return Ok(Cleanup::Done);
    }
    // A process such as Explorer can still hold a released file (the shell
    // extension); the release is already out of place, so finish at restart.
    win::delete_at_reboot(Path::new(&stage))?;
    Ok(Cleanup::AtRestart)
}

#[derive(Debug, PartialEq)]
pub enum Cleanup {
    Done,
    AtRestart,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_must_name_the_image() {
        let record = crate::records::broker_identity("C:\\P\\s.exe", "S-1-5-21-1-2-3-1001");
        assert_eq!(
            identity_sid(&record, "C:\\P\\s.exe").unwrap(),
            "S-1-5-21-1-2-3-1001"
        );
        assert!(identity_sid(&record, "C:\\Q\\s.exe").is_err());
        assert!(identity_sid(&record[..13], "C:\\P\\s.exe").is_err());
    }

    #[test]
    fn update_state_blocks_pending_and_foreign_releases() {
        let a = "A".repeat(64);
        let b = "B".repeat(64);
        assert!(assert_update_state(None, &a).is_ok());
        assert!(
            assert_update_state(
                Some(format!("1\tinstalled\t1.0.0\t1.1.0\t{b}\t{a}\tdemand")),
                &a
            )
            .is_ok()
        );
        assert!(
            assert_update_state(
                Some(format!("1\tcancelled\t1.0.0\t1.1.0\t{a}\t{b}\tdemand")),
                &a
            )
            .is_ok()
        );
        assert!(
            assert_update_state(
                Some(format!("1\tprepared\t1.0.0\t1.1.0\t{b}\t{a}\tdemand")),
                &a
            )
            .is_err()
        );
        assert!(
            assert_update_state(
                Some(format!("1\tinstalled\t1.0.0\t1.1.0\t{a}\t{b}\tdemand")),
                &a
            )
            .is_err()
        );
    }
}
