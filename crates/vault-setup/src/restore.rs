//! One-step restore on a new installation (ADR 0818): install around the old
//! vault's identifiers from the backup check file, rebuild the configured
//! policy, stage the backup copy with the service and promote it.
use std::{path::Path, time::Duration};

use sha2::{Digest, Sha256};

use crate::{
    configure::{self, Reserved},
    install::{self, SERVICE},
    maintenance, manifest, setup,
    win::{self, Result},
};

pub const CHECK_FILE: &str = "Mexasafe-backup-check.txt";
const TIMEOUT: Duration = Duration::from_secs(300);

pub struct Options {
    pub backup: String,
    pub check: Option<String>,
    pub protected_folder: Option<String>,
    pub setup: setup::Options,
}

/// Identifiers and files of one recovery identity, as setup wrote them.
#[derive(Debug, PartialEq)]
struct Material {
    principal: [u8; 16],
    record: [u8; 16],
    generation: [u8; 16],
    package: String,
    unlock: String,
}

#[derive(Debug, PartialEq)]
struct Check {
    vault: [u8; 16],
    custodian: Material,
    recovery: Material,
    principal: [u8; 16],
    collection: [u8; 16],
    generation: [u8; 16],
    credential: [u8; 16],
    folder: [u8; 16],
    desktop: [u8; 16],
    aaguid: String,
}

fn id(text: &str) -> Result<[u8; 16]> {
    let bytes = text.as_bytes();
    let mut id = [0u8; 16];
    if bytes.len() != 32 {
        return Err(UNREADABLE.into());
    }
    for (index, pair) in bytes.chunks(2).enumerate() {
        let pair = std::str::from_utf8(pair).map_err(|_| UNREADABLE)?;
        id[index] = u8::from_str_radix(pair, 16).map_err(|_| UNREADABLE)?;
    }
    if id == [0; 16] {
        return Err(UNREADABLE.into());
    }
    Ok(id)
}

const UNREADABLE: &str = "The backup check file is not a version 2 Mexasafe check file. Restore needs the check file written by this release's setup.";

fn parse_check(text: &str) -> Result<Check> {
    let lines: Vec<Vec<&str>> = text
        .lines()
        .map(|line| line.split('\t').collect())
        .collect();
    let [header, vault, custodian, recovery, scope, ids] = lines.as_slice() else {
        return Err(UNREADABLE.into());
    };
    let material = |line: &[&str], label: &str| match line {
        [name, principal, record, generation, package, unlock] if *name == label => Ok(Material {
            principal: id(principal)?,
            record: id(record)?,
            generation: id(generation)?,
            package: (*package).to_owned(),
            unlock: (*unlock).to_owned(),
        }),
        _ => Err(UNREADABLE.to_owned()),
    };
    match (
        header.as_slice(),
        vault.as_slice(),
        scope.as_slice(),
        ids.as_slice(),
    ) {
        (
            ["MexasafeBackupCheck", "2"],
            ["vault", vault],
            ["scope", principal, collection, generation],
            ["ids", credential, folder, desktop, aaguid],
        ) if aaguid.len() == 32 && aaguid.bytes().all(|b| b.is_ascii_hexdigit()) => Ok(Check {
            vault: id(vault)?,
            custodian: material(custodian, "custodian")?,
            recovery: material(recovery, "recovery")?,
            principal: id(principal)?,
            collection: id(collection)?,
            generation: id(generation)?,
            credential: id(credential)?,
            folder: id(folder)?,
            desktop: id(desktop)?,
            aaguid: aaguid.to_ascii_lowercase(),
        }),
        _ => Err(UNREADABLE.into()),
    }
}

/// The copy's checkpoint receipt: 64 hex digits and a line end.
fn checkpoint(backup: &str) -> Result<String> {
    let bytes =
        std::fs::read(format!("{}.sha256", backup.trim_end_matches('\\'))).map_err(|e| {
            format!("The backup's .sha256 receipt beside the copy could not be read: {e}")
        })?;
    match bytes.split_at_checked(64) {
        Some((digits, b"\n")) if digits.iter().all(u8::is_ascii_hexdigit) => {
            Ok(String::from_utf8_lossy(digits).to_ascii_lowercase())
        }
        _ => Err("The backup's .sha256 receipt is not valid.".into()),
    }
}

/// The check file on the one attached drive that has it; with several, the
/// user names the right one.
fn find_check() -> Result<String> {
    let found: Vec<String> = (b'D'..=b'Z')
        .map(|drive| format!("{}:\\{CHECK_FILE}", drive as char))
        .filter(|path| Path::new(path).is_file())
        .collect();
    match found.as_slice() {
        [path] => Ok(path.clone()),
        [] => Err(format!(
            "Plug in your recovery drive, or pass --check with the path of {CHECK_FILE}."
        )),
        _ => Err(format!(
            "More than one drive has {CHECK_FILE}. Pass --check with the one for this backup."
        )),
    }
}

/// Copy regular files and folders; setup refuses links in the backup copy.
fn copy_tree(source: &Path, destination: &Path) -> Result<()> {
    let metadata =
        std::fs::symlink_metadata(source).map_err(|e| format!("{}: {e}", source.display()))?;
    if metadata.file_type().is_symlink() {
        return Err(format!("{} is a link.", source.display()));
    }
    if metadata.is_dir() {
        std::fs::create_dir(destination).map_err(|e| format!("{}: {e}", destination.display()))?;
        for entry in std::fs::read_dir(source).map_err(|e| e.to_string())? {
            let entry = entry.map_err(|e| e.to_string())?;
            copy_tree(&entry.path(), &destination.join(entry.file_name()))?;
        }
        return Ok(());
    }
    std::fs::copy(source, destination)
        .map(drop)
        .map_err(|e| format!("Could not copy {}: {e}", source.display()))
}

/// The policy whose ledger and collection are the staged restore, with the
/// review and `restored-vault` rows that `promote-restored-vault` requires.
fn candidate(record: &str, data: &str, check: &Check, checkpoint: &str) -> Result<String> {
    let hex = |bytes: &[u8]| manifest::hex(bytes);
    let (vault, collection, generation) = (
        hex(&check.vault),
        hex(&check.collection),
        hex(&check.generation),
    );
    let stage = format!("{data}\\Restore\\vault");
    let replace = |text: String, from: String, to: String| {
        if text.matches(&from).count() == 1 {
            Ok(text.replace(&from, &to))
        } else {
            Err("The rebuilt policy does not have the expected vault rows.".to_owned())
        }
    };
    let text = replace(
        record.to_owned(),
        format!("\nvault\t{vault}\t{data}\\Ledger\n"),
        format!("\nvault\t{vault}\t{stage}\\ledger\n"),
    )?;
    let text = replace(
        text,
        format!("\ncollection\t{vault}\t{collection}\t{data}\\Collection\\vault.mexa\n"),
        // The service names collection folders in lowercase (`collection_path`).
        format!(
            "\ncollection\t{vault}\t{collection}\t{stage}\\collection-{}-{}\\vault.db\n",
            collection.to_ascii_lowercase(),
            generation.to_ascii_lowercase()
        ),
    )?;
    Ok(format!(
        "{text}restore-review\t{vault}\t{checkpoint}\nrestored-vault\t{vault}\t{stage}\t{checkpoint}\t{}\n",
        hex(&check.principal)
    ))
}

/// The rows that let `restore-vault` stage the copy from service storage.
fn restore_rows(data: &str, name: &str, check: &Check, checkpoint: &str) -> String {
    let hex = |bytes: &[u8]| manifest::hex(bytes);
    let (vault, root) = (hex(&check.vault), format!("{data}\\Restore"));
    let c = &check.custodian;
    format!(
        "vault-restore\t{vault}\t{root}\\source\\{name}\t{root}\\vault\t{checkpoint}\t{}\t{}\t{}\t{root}\\material\\custodian.mxrec\t{root}\\material\\custodian.key\n\
         restore-collection-key\t{vault}\t{}\t{}\t{}\t{root}\\material\\recovery.mxrec\t{root}\\material\\recovery.key\n\
         restore-review\t{vault}\t{checkpoint}\n",
        hex(&c.principal),
        hex(&c.record),
        hex(&c.generation),
        hex(&check.collection),
        hex(&check.generation),
        hex(&check.principal),
    )
}

fn step(args: &[&str]) -> Result<()> {
    println!("{} ...", args[0]);
    let args: Vec<String> = args.iter().map(|arg| (*arg).to_owned()).collect();
    maintenance::run(&args, TIMEOUT)
}

pub fn run(options: &Options, payload: &[(&str, &[u8])]) -> Result<()> {
    let check_path = match &options.check {
        Some(path) => path.clone(),
        None => find_check()?,
    };
    println!("Using {check_path}");
    let check = parse_check(
        &std::fs::read_to_string(&check_path)
            .map_err(|e| format!("Could not read {check_path}: {e}"))?,
    )?;
    let backup = options.backup.trim_end_matches('\\');
    let name = Path::new(backup)
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or("--backup must name a backup copy folder.")?
        .to_owned();
    if !Path::new(backup).join("vault.manifest").is_file() {
        return Err(format!("{backup} is not a Mexasafe backup copy."));
    }
    let checkpoint = checkpoint(backup)?;
    for file in [
        &check.custodian.package,
        &check.custodian.unlock,
        &check.recovery.package,
        &check.recovery.unlock,
    ] {
        if !Path::new(file).is_file() {
            return Err(format!(
                "{file} is missing. Plug in your recovery drive and the drive with the recovery packages."
            ));
        }
    }

    setup::run_with(
        &options.setup,
        payload,
        Some(setup::Ids {
            prompt: configure::random_id()?,
            principal: check.principal,
            vault: check.vault,
            collection: check.collection,
            generation: check.generation,
        }),
    )?;
    let (key, original, installed) = configure::installed_policy()?;
    let generation = key
        .get("SetupGeneration")?
        .map(|(_, data)| data)
        .unwrap_or_default();
    let scope = configure::scope(&original, &generation)?;
    let data = configure::data_directory(&original)?;
    let configure = configure::Options {
        recovery_key: check.recovery.unlock.clone(),
        recovery_package: check.recovery.package.clone(),
        aaguid: Some(check.aaguid.clone()),
        protected_folder: options.protected_folder.clone(),
    };
    let folder = configure::protected_folder(&configure, &scope, &installed, &original)?;
    if std::fs::read_dir(&folder).is_ok_and(|mut entries| entries.next().is_some()) {
        return Err(format!(
            "{folder} is not empty. Move its files elsewhere first; the restored files appear there when you unlock."
        ));
    }
    let (c, r) = (&check.custodian, &check.recovery);
    let seal = configure::recovery_tool_output(
        &installed,
        &[
            "backup-seal-material",
            &scope.vault,
            &manifest::hex(&c.principal),
            &manifest::hex(&c.record),
            &manifest::hex(&c.generation),
            &c.package,
            &c.unlock,
        ],
    )?;
    let seal = seal
        .trim_end()
        .split_once('\t')
        .ok_or("The backup seal material could not be read.")?;
    let reserved = Reserved {
        credential: check.credential,
        custodian: r.principal,
        recovery_record: r.record,
        recovery_key: r.generation,
        folder: check.folder,
        desktop: check.desktop,
        backup_custodian: c.principal,
        backup_record: c.record,
        backup_key: c.generation,
    };
    let (record, backup_policy) = configure::configured_records(
        &configure,
        &scope,
        &reserved,
        &check.aaguid,
        (&installed, &original, &folder),
        seal,
    )?;
    let record = String::from_utf8(record).map_err(|_| "The rebuilt policy is not UTF-8.")?;
    let candidate = candidate(&record, &data, &check, &checkpoint)?;

    if win::service_state(SERVICE)?.is_some_and(|state| state.0 != 1) {
        win::stop_service(SERVICE, Duration::from_secs(60))?;
    }
    let computer = std::env::var("COMPUTERNAME").map_err(|_| "COMPUTERNAME is not set.")?;
    let service = win::lookup_account(&format!("{computer}\\{}", setup::ACCOUNT))?;
    let import = format!("{data}\\RestoreImport");
    if Path::new(&import).exists() {
        std::fs::remove_dir_all(&import).map_err(|e| format!("{import}: {e}"))?;
    }
    win::create_directory(&import, &setup::data_dacl(&service.sid))?;
    let staged = (|| {
        std::fs::create_dir(Path::new(&import).join("source")).map_err(|e| e.to_string())?;
        copy_tree(
            Path::new(backup),
            &Path::new(&import).join("source").join(&name),
        )?;
        let material = Path::new(&import).join("material");
        std::fs::create_dir(&material).map_err(|e| e.to_string())?;
        for (file, copy) in [
            (&c.package, "custodian.mxrec"),
            (&c.unlock, "custodian.key"),
            (&r.package, "recovery.mxrec"),
            (&r.unlock, "recovery.key"),
        ] {
            copy_tree(Path::new(file), &material.join(copy))?;
        }
        {
            let _lock = win::Maintenance::acquire()?;
            let restoring = format!(
                "{record}{}",
                restore_rows(&data, &name, &check, &checkpoint)
            );
            key.set_binary("VaultBackupPolicy", &backup_policy)?;
            key.set_binary("Configuration", restoring.as_bytes())?;
            key.flush();
        }
        let vault = scope.vault.as_str();
        step(&["discard-restore-material", vault])?;
        step(&["import-restore", vault])?;
        Ok::<_, String>(())
    })();
    // The import folder holds the unlock keys; it goes whatever happened.
    let removed = std::fs::remove_dir_all(&import);
    let vault = scope.vault.as_str();
    let restored = staged
        .and_then(|()| removed.map_err(|e| format!("Could not remove {import}: {e}")))
        .and_then(|()| step(&["restore-vault", vault]))
        .and_then(|()| {
            let path = format!("{data}\\restore-candidate.txt");
            let _ = std::fs::remove_file(&path);
            win::write_new_file(&path, candidate.as_bytes(), None)?;
            let digest = manifest::hex(&Sha256::digest(candidate.as_bytes()));
            let promoted = step(&["promote-restored-vault", vault, &path, &digest]);
            let _ = std::fs::remove_file(&path);
            promoted
        });
    let discarded = step(&["discard-restore-material", vault]);
    restored?;
    discarded?;
    step(&["verify-installation"])?;
    win::set_start_type(
        SERVICE,
        windows_sys::Win32::System::Services::SERVICE_AUTO_START,
    )?;
    win::start_service(SERVICE, Duration::from_secs(60))?;
    if let Err(error) = install::register_backup_task(&scope.owner_sid, &installed, vault) {
        println!("Warning: {error} Use Back up vault… in Mexasafe instead.");
    }
    println!("Vault {vault} was restored from {backup}.");
    println!("Protected folder {folder}");
    println!(
        "The restore locked the old security key. As the folder owner, run:\n  vault-cli recover {vault} {} \"{}\" --confirm-revoke < \"{}\"\nthen vault-cli unlock-folder {vault} {}",
        manifest::hex(&check.credential),
        r.package,
        r.unlock,
        scope.collection,
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> String {
        let id = |byte: &str| byte.repeat(16);
        format!(
            "MexasafeBackupCheck\t2\nvault\t{}\ncustodian\t{}\t{}\t{}\tC:\\R\\b.mxrec\tR:\\b.key\nrecovery\t{}\t{}\t{}\tC:\\R\\p.mxrec\tR:\\u.key\nscope\t{}\t{}\t{}\nids\t{}\t{}\t{}\t{}\n",
            id("04"),
            id("1a"),
            id("1b"),
            id("1c"),
            id("0a"),
            id("0b"),
            id("0c"),
            id("03"),
            id("05"),
            id("09"),
            id("06"),
            id("0d"),
            id("0e"),
            "AB".repeat(16),
        )
    }

    #[test]
    fn check_file_names_every_restore_identifier() {
        let check = parse_check(&sample()).unwrap();
        assert_eq!(check.vault, [4; 16]);
        assert_eq!(check.custodian.principal, [0x1a; 16]);
        assert_eq!(check.recovery.unlock, "R:\\u.key");
        assert_eq!(
            (check.principal, check.collection, check.generation),
            ([3; 16], [5; 16], [9; 16])
        );
        assert_eq!(
            (check.credential, check.folder, check.desktop),
            ([6; 16], [0xd; 16], [0xe; 16])
        );
        assert_eq!(check.aaguid, "ab".repeat(16));
        // Version 1 has no restore identifiers; extra or missing lines are refused.
        assert!(parse_check(&sample().replace("Check\t2", "Check\t1")).is_err());
        assert!(parse_check(&format!("{}x\n", sample())).is_err());
        assert!(parse_check(&sample().replace(&"05".repeat(16), &"00".repeat(16))).is_err());
    }

    #[test]
    fn candidate_moves_the_vault_into_the_stage_and_adds_the_review() {
        let check = parse_check(&sample()).unwrap();
        let (vault, collection) = ("04".repeat(16), "05".repeat(16));
        let record = format!(
            "MexasafeBrokerPolicy\t1\nvault\t{vault}\tC:\\D\\Ledger\ncollection\t{vault}\t{collection}\tC:\\D\\Collection\\vault.mexa\nenrollment\tx\n"
        );
        let checkpoint = "cd".repeat(32);
        let text = candidate(&record, "C:\\D", &check, &checkpoint).unwrap();
        assert!(text.contains(&format!(
            "\nvault\t{vault}\tC:\\D\\Restore\\vault\\ledger\n"
        )));
        assert!(text.contains(&format!(
            "\tC:\\D\\Restore\\vault\\collection-{collection}-{}\\vault.db\n",
            "09".repeat(16)
        )));
        assert!(text.ends_with(&format!(
            "restored-vault\t{vault}\tC:\\D\\Restore\\vault\t{checkpoint}\t{}\n",
            "03".repeat(16)
        )));
        assert!(
            candidate(
                &record.replace("Ledger", "Other"),
                "C:\\D",
                &check,
                &checkpoint
            )
            .is_err()
        );
        let rows = restore_rows("C:\\D", "Mexasafe backup 1", &check, &checkpoint);
        assert!(rows.starts_with(&format!(
            "vault-restore\t{vault}\tC:\\D\\Restore\\source\\Mexasafe backup 1\tC:\\D\\Restore\\vault\t{checkpoint}\t{}",
            "1A".repeat(16)
        )));
        assert!(rows.contains(&format!(
            "restore-collection-key\t{vault}\t{collection}\t{}\t{}\t",
            "09".repeat(16),
            "03".repeat(16)
        )));
    }
}
