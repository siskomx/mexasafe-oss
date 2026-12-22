//! Scoped service maintenance, ported from Invoke-MexasafeScopedMaintenance
//! for the storage provisioning and installation check commands.
use std::{fs::OpenOptions, io::Read, os::windows::fs::OpenOptionsExt, time::Duration};

use sha2::{Digest, Sha256};

use crate::{
    install::{self, DISCOVERY_KEY, POLICY_KEY, PUBLISHED_DACL, SERVICE},
    manifest,
    uninstall::identity_sid,
    win::{self, Result},
};

const FILE_SHARE_READ: u32 = 1;

/// Work on vault contents takes as long as the vault is large. Giving up
/// early would only leave the service still working.
pub const NO_LIMIT: Duration = Duration::from_secs(7 * 24 * 60 * 60);

fn scope_id(text: &str) -> Result<String> {
    let valid = text.len() == 32
        && text.bytes().all(|b| b.is_ascii_hexdigit())
        && text.bytes().any(|b| b != b'0');
    valid
        .then(|| text.to_owned())
        .ok_or_else(|| "IDs are 32 hexadecimal digits and not all zero.".into())
}

/// The command and its arguments as the service expects them.
pub fn command_line(args: &[String]) -> Result<Vec<String>> {
    let (command, rest) = args.split_first().ok_or("Name a maintenance command.")?;
    let mut line = vec![command.clone()];
    if command == "verify-restored-policy" {
        let [vault, digest] = rest else {
            return Err("Supply a vault ID and the reviewed policy SHA-256.".into());
        };
        let digest = manifest::parse_hex32(digest)
            .filter(|hash| *hash != [0; 32])
            .ok_or("Supply the reviewed policy SHA-256.")?;
        return Ok(vec![
            command.clone(),
            scope_id(vault)?,
            manifest::hex(&digest),
        ]);
    }
    let count = match command.as_str() {
        "provision-workspace" | "verify-installation" | "check-uninstall-readiness" => 0,
        "provision-ledger"
        | "verify-application"
        | "backup-vault"
        | "verify-vault-backup"
        | "restore-vault"
        | "import-restore"
        | "discard-restore-material" => 1,
        "provision-collection" => 3,
        _ => return Err(format!("Unsupported maintenance command: {command}")),
    };
    if rest.len() != count {
        return Err(format!("{command} takes {count} ID argument(s)."));
    }
    for id in rest {
        line.push(scope_id(id)?);
    }
    Ok(line)
}

pub fn run(args: &[String], timeout: Duration) -> Result<()> {
    if !win::is_elevated() {
        return Err("Run mexasafe-setup from an elevated (administrator) prompt.".into());
    }
    let _lock = win::Maintenance::acquire()?;
    if let [command, path, digest] = args
        && command == "configure-vault-backup"
    {
        let digest = reviewed_digest(digest)?;
        let record = install::read_policy(path, digest)?;
        if vault_protocol::broker::protected_backup::configuration_rows(&record).is_none() {
            return Err("Supply a version 1, 2 or 3 backup policy for one vault.".into());
        }
        let key = stopped_policy_key()?;
        if key.get("RestoreCandidate")?.is_some() {
            return Err("Finish the pending restore policy promotion first.".into());
        }
        key.set_binary("VaultBackupPolicy", &record)?;
        key.flush();
        return Ok(());
    }
    if let [command, vault, path, digest] = args
        && command == "promote-restored-vault"
    {
        return promote_restored_vault(vault, path, digest, timeout);
    }
    run_locked(args, timeout)
}

fn promote_restored_vault(vault: &str, path: &str, digest: &str, timeout: Duration) -> Result<()> {
    let vault = scope_id(vault)?;
    let digest = reviewed_digest(digest)?;
    let record = install::read_policy(path, digest)?;
    let policy = stopped_policy_key()?;
    let candidate = || {
        policy
            .get("RestoreCandidate")
            .map(|value| value.map(|(_, bytes)| bytes))
    };
    if candidate()?.is_some_and(|bytes| bytes != record) {
        return Err("A different restore policy promotion is pending.".into());
    }
    policy.set_binary("RestoreCandidate", &record)?;
    policy.flush();
    if let Err(error) = run_locked(
        &[
            "verify-restored-policy".into(),
            vault,
            manifest::hex(&digest),
        ],
        timeout,
    ) {
        // A rejected candidate would otherwise block every later maintenance
        // command, uninstall included. Remove it only while it is still ours.
        if candidate()?.as_deref() == Some(record.as_slice()) {
            policy.delete_value("RestoreCandidate")?;
            policy.flush();
        }
        return Err(error);
    }
    if candidate()?.as_deref() != Some(record.as_slice()) {
        return Err("The pending restore policy changed during review.".into());
    }
    policy.set_binary("Configuration", &record)?;
    policy.flush();
    policy.delete_value("RestoreCandidate")?;
    policy.flush();
    if candidate()?.is_some()
        || policy.get("Configuration")?.map(|(_, bytes)| bytes) != Some(record)
    {
        return Err("Could not confirm the promoted restore policy.".into());
    }
    Ok(())
}

fn reviewed_digest(digest: &str) -> Result<[u8; 32]> {
    manifest::parse_hex32(digest)
        .filter(|hash| *hash != [0; 32])
        .ok_or_else(|| "Supply the reviewed policy SHA-256.".into())
}

fn stopped_policy_key() -> Result<win::Key> {
    let program_files = win::program_files()?;
    install::assert_protected(&program_files)?;
    let image = format!("{program_files}\\Mexasafe\\vault-service.exe");
    let discovery =
        win::open_key(DISCOVERY_KEY, false)?.ok_or("The Mexasafe installation is missing.")?;
    discovery.assert_sddl(install::DISCOVERY_DACL, "Mexasafe installation")?;
    let identity = discovery
        .get("BrokerIdentity")?
        .ok_or("The protected broker identity is missing.")?
        .1;
    let owner = identity_sid(&identity, &image)?;
    let policy =
        win::open_key(POLICY_KEY, true)?.ok_or("The installed broker policy key is missing.")?;
    policy.assert_sddl(&install::policy_key_dacl(&owner), "broker policy")?;
    if win::service_state(SERVICE)?
        .is_none_or(|(state, _, _)| state != windows_sys::Win32::System::Services::SERVICE_STOPPED)
    {
        return Err("Stop Mexasafe before updating maintenance policy.".into());
    }
    Ok(policy)
}

pub(crate) fn run_locked(args: &[String], timeout: Duration) -> Result<()> {
    let line = command_line(args)?;
    let program_files = win::program_files()?;
    install::assert_protected(&program_files)?;
    let destination = format!("{program_files}\\Mexasafe");
    let image = format!("{destination}\\vault-service.exe");

    let discovery = win::open_key(DISCOVERY_KEY, false)?
        .ok_or("The Mexasafe machine registration is missing.")?;
    let identity = discovery
        .get("BrokerIdentity")?
        .ok_or("The protected broker identity is missing.")?
        .1;
    let owner = identity_sid(&identity, &image)?;

    let config = win::service_config(SERVICE)?.ok_or("The Mexasafe service is not installed.")?;
    let state = win::service_state(SERVICE)?.ok_or("The Mexasafe service is not installed.")?;
    if !config.binary.eq_ignore_ascii_case(&format!("\"{image}\""))
        || state.0 != windows_sys::Win32::System::Services::SERVICE_STOPPED
        || state.2 != 0
    {
        return Err(
            "This maintenance command requires the installed Mexasafe service to be stopped."
                .into(),
        );
    }
    let account = match config.account.strip_prefix(".\\") {
        Some(name) => format!(
            "{}\\{name}",
            std::env::var("COMPUTERNAME").unwrap_or_default()
        ),
        None => config.account.clone(),
    };
    if win::lookup_account(&account)?.sid != owner {
        return Err("The service registration does not use the protected Mexasafe account.".into());
    }

    // Open-VerifiedMaintenanceImage: pin the service image against its protected digest.
    let policy =
        win::open_key(POLICY_KEY, false)?.ok_or("The installed broker policy key is missing.")?;
    policy.assert_sddl(&install::policy_key_dacl(&owner), "broker policy")?;
    let digest = policy
        .get("ReleaseServiceDigest")?
        .map(|(_, data)| data)
        .filter(|data| data.len() == 32 && data.iter().any(|b| *b != 0))
        .ok_or("The protected service image digest is missing or invalid. Verify and repair the signed release.")?;
    win::assert_path_sddl(&destination, PUBLISHED_DACL)?;
    let mut pinned = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .open(&image)
        .map_err(|e| format!("Could not open the service image: {e}"))?;
    let mut bytes = Vec::new();
    pinned.read_to_end(&mut bytes).map_err(|e| e.to_string())?;
    if Sha256::digest(&bytes)[..] != digest[..] {
        return Err("The service executable does not match its installed release digest.".into());
    }

    let arguments: Vec<&str> = line.iter().map(String::as_str).collect();
    let exit = win::run_service_once(SERVICE, &arguments, timeout)?;
    drop(pinned);
    if line[0] == "check-uninstall-readiness" && exit == windows_sys::Win32::Foundation::ERROR_BUSY
    {
        return Err("Stop protecting your folders in Mexasafe before uninstalling.".into());
    }
    if line[0] == "check-uninstall-readiness"
        && exit == windows_sys::Win32::Foundation::ERROR_NOT_READY
    {
        // Removing an assignment needs key approval, so a new installation enrolls first.
        return Err("Before uninstalling, open Mexasafe and choose Manage folders → Remove an unused folder assignment for each registered folder. If Manage folders is unavailable, enroll your security key first under Manage vault → Security keys.".into());
    }
    if exit != 0 {
        return Err(format!(
            "Mexasafe could not complete {} (Windows exit {exit}).",
            line[0]
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn commands_take_exact_ids() {
        let id = "ab".repeat(16);
        assert_eq!(
            command_line(&args(&["verify-installation"])).unwrap(),
            args(&["verify-installation"])
        );
        assert!(command_line(&args(&["provision-ledger", &id])).is_ok());
        assert!(command_line(&args(&["provision-ledger"])).is_err());
        assert!(command_line(&args(&["provision-collection", &id, &id, &"0".repeat(32)])).is_err());
        assert!(command_line(&args(&["backup-vault", &id])).is_ok());
    }
}
