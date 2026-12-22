//! One-step restore on a new installation (ADR 0818): install around the old
//! vault's identifiers from the backup check file, rebuild the configured
//! policy, stage the backup copy with the service and promote it.
use std::{path::Path, time::Duration};

use sha2::{Digest, Sha256};

use vault_protocol::broker::recovery::{PACKAGE_BYTES, UNLOCK_BYTES, locate_file};

use crate::{
    configure::{self, Reserved},
    install::{self, SERVICE},
    maintenance, manifest, setup,
    win::{self, Result},
};

pub const CHECK_FILE: &str = "Mexasafe-backup-check.txt";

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

/// A protected folder in the backup, from its authenticated ledger (ADR 0823).
#[derive(Clone, Debug, PartialEq)]
struct Folder {
    collection: [u8; 16],
    generation: [u8; 16],
    anchor: [u8; 16],
    mounted: bool,
    path: String,
}

/// The folder to restore first, and the others. The first is the one setup
/// made, unless it was never used or the user stopped protecting it.
fn parse_folders(text: &str, check: &Check) -> Result<(Folder, Vec<Folder>)> {
    const INVALID: &str = "The list of folders in the backup is not valid.";
    let mut folders = Vec::new();
    for line in text.lines() {
        let [collection, generation, anchor, state, path] =
            line.splitn(5, '\t').collect::<Vec<_>>()[..]
        else {
            return Err(INVALID.into());
        };
        let collection = id(collection).map_err(|_| INVALID)?;
        folders.push(Folder {
            collection,
            generation: id(generation).map_err(|_| INVALID)?,
            anchor: match id(anchor) {
                Ok(anchor) => anchor,
                // Only the check file names the first folder's anchor.
                Err(_) if collection == check.collection => check.folder,
                Err(_) => return Err("The backup holds a folder that it does not describe.".into()),
            },
            mounted: state == "mounted",
            path: path.to_owned(),
        });
    }
    let primary = |folder: &Folder| folder.collection == check.collection;
    let first = folders
        .iter()
        .position(|folder| folder.mounted && primary(folder))
        .or_else(|| folders.iter().position(|folder| folder.mounted))
        .or_else(|| folders.iter().position(primary))
        .ok_or("The backup holds no protected folder.")?;
    let first = folders.remove(first);
    Ok((first, folders))
}

/// Where another folder goes on this PC: its old place, or beside the first
/// folder under its old name.
fn place(old: &str, first: &str, usable: impl Fn(&str) -> bool) -> Result<String> {
    if !old.is_empty() && usable(old) {
        return Ok(old.to_owned());
    }
    let parent = first.rsplit_once('\\').map_or(first, |(parent, _)| parent);
    let name = match old.rsplit_once('\\') {
        Some((_, name)) if !name.is_empty() => name,
        _ => "Mexasafe",
    };
    std::iter::once(format!("{parent}\\{name}"))
        .chain((2..100).map(|number| format!("{parent}\\{name} {number}")))
        .find(|path| usable(path))
        .ok_or_else(|| format!("No free place was found for the folder {name}."))
}

fn overlaps(left: &str, right: &str) -> bool {
    let (left, right) = (left.to_lowercase(), right.to_lowercase());
    Path::new(&left).starts_with(&right) || Path::new(&right).starts_with(&left)
}

fn empty_or_missing(path: &str) -> bool {
    match std::fs::read_dir(path) {
        Ok(mut entries) => entries.next().is_none(),
        Err(error) => error.kind() == std::io::ErrorKind::NotFound,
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

/// Make sure the owner can read one recovery file of exactly `length` bytes.
/// Setup on the old PC limited the unlock keys to that PC's user, who has no
/// account here, so an unreadable file is given to this PC's owner.
fn open_recovery_file(path: &str, length: u64, owner: &str, installer: &str) -> Result<()> {
    let check = || -> std::io::Result<bool> {
        let metadata = std::fs::File::open(path)?.metadata()?;
        Ok(metadata.is_file() && metadata.len() == length)
    };
    // An administrator can read files that the owner's own programs cannot.
    let needs_access = match check() {
        Ok(true) => !win::account_can_read(path, owner)?,
        Err(error) => error.kind() == std::io::ErrorKind::PermissionDenied,
        Ok(false) => false,
    };
    let readable = match needs_access {
        true => {
            // Recovery files live outside the Windows drive on a new PC. The
            // check file could name anything, so never reset files there.
            let windows = win::system_windows_directory()?;
            if path.as_bytes()[..1].eq_ignore_ascii_case(&windows.as_bytes()[..1]) {
                return Err(format!(
                    "The folder owner cannot read {path}. Move it to a separate drive and try again."
                ));
            }
            let second = if installer == owner {
                String::new()
            } else {
                format!("(A;;FA;;;{installer})")
            };
            win::take_over_file(
                path,
                &format!("O:{owner}D:P(A;;FA;;;{owner}){second}(A;;FA;;;SY)"),
                length,
            )?;
            println!("Gave this PC's owner access to {path}");
            check()
        }
        false => check(),
    };
    match readable {
        Ok(true) => Ok(()),
        Ok(false) => Err(format!("{path} is not a Mexasafe recovery file.")),
        Err(error) => Err(format!("Could not read {path}: {error}")),
    }
}

/// Resolve and open every recovery file before anything is installed.
fn prepare_material(check: &mut Check, check_path: &str, options: &setup::Options) -> Result<()> {
    let find = |recorded: &str, beside: Option<&str>| {
        locate_file(recorded, beside, |path| Path::new(path).is_file())
            .map_err(|error| format!("{recorded}: {error}"))
    };
    let owner = setup::owner(options)?.sid;
    let installer = win::current_user()?.sid;
    for material in [&mut check.custodian, &mut check.recovery] {
        material.package = find(&material.package, None)?;
        material.unlock = find(&material.unlock, Some(check_path))?;
        if material.package.as_bytes()[..1].eq_ignore_ascii_case(&material.unlock.as_bytes()[..1]) {
            return Err(format!(
                "{} and {} are on the same drive. Put the recovery package on a different drive from the unlock key.",
                material.package, material.unlock
            ));
        }
        for (path, length) in [
            (&material.package, PACKAGE_BYTES),
            (&material.unlock, UNLOCK_BYTES),
        ] {
            open_recovery_file(path, length as u64, &owner, &installer)?;
        }
    }
    Ok(())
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
fn candidate(
    record: &str,
    data: &str,
    check: &Check,
    others: &[Folder],
    checkpoint: &str,
) -> Result<String> {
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
    // The service names collection folders in lowercase (`collection_path`).
    let staged = |collection: &str, generation: &str| {
        format!("\\collection-{collection}-{generation}\\vault.db\n").to_ascii_lowercase()
    };
    let mut text = replace(
        text,
        format!("\ncollection\t{vault}\t{collection}\t{data}\\Collection\\vault.mexa\n"),
        format!(
            "\ncollection\t{vault}\t{collection}\t{stage}{}",
            staged(&collection, &generation)
        ),
    )?;
    for folder in others {
        let collection = hex(&folder.collection).to_ascii_lowercase();
        text = replace(
            text,
            format!("\t{}\n", configure::added_store(data, &collection)),
            format!("\t{stage}{}", staged(&collection, &hex(&folder.generation))),
        )?;
    }
    Ok(format!(
        "{text}restore-review\t{vault}\t{checkpoint}\nrestored-vault\t{vault}\t{stage}\t{checkpoint}\t{}\n",
        hex(&check.principal)
    ))
}

/// The rows that let `restore-vault` stage the copy from service storage.
fn restore_rows(
    data: &str,
    name: &str,
    check: &Check,
    others: &[Folder],
    checkpoint: &str,
) -> String {
    let hex = |bytes: &[u8]| manifest::hex(bytes);
    let (vault, root) = (hex(&check.vault), format!("{data}\\Restore"));
    let c = &check.custodian;
    let principal = hex(&check.principal);
    // One recovery package opens every folder of the vault.
    let keys: String = std::iter::once((&check.collection, &check.generation))
        .chain(others.iter().map(|other| (&other.collection, &other.generation)))
        .map(|(collection, generation)| {
            format!(
                "restore-collection-key\t{vault}\t{}\t{}\t{principal}\t{root}\\material\\recovery.mxrec\t{root}\\material\\recovery.key\n",
                hex(collection),
                hex(generation)
            )
        })
        .collect();
    format!(
        "vault-restore\t{vault}\t{root}\\source\\{name}\t{root}\\vault\t{checkpoint}\t{}\t{}\t{}\t{root}\\material\\custodian.mxrec\t{root}\\material\\custodian.key\n\
         {keys}restore-review\t{vault}\t{checkpoint}\n",
        hex(&c.principal),
        hex(&c.record),
        hex(&c.generation),
    )
}

fn step(args: &[&str]) -> Result<()> {
    println!("{} ...", args[0]);
    let args: Vec<String> = args.iter().map(|arg| (*arg).to_owned()).collect();
    maintenance::run(&args, maintenance::NO_LIMIT)
}

pub fn run(options: &Options, payload: &[(&str, &[u8])]) -> Result<()> {
    if !win::is_elevated() {
        return Err("Run mexasafe-setup from an elevated (administrator) prompt.".into());
    }
    let check_path = match &options.check {
        Some(path) => path.clone(),
        None => find_check()?,
    };
    println!("Using {check_path}");
    let mut check = parse_check(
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
    prepare_material(&mut check, &check_path, &options.setup)?;
    if options.protected_folder.is_none()
        && setup::owner(&options.setup)?.sid != win::current_user()?.sid
    {
        return Err(
            "Supply --protected-folder when restoring another Windows owner's vault.".into(),
        );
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
    restore_into(options, check, &check_path, (backup, &name), &checkpoint).map_err(|error| {
        if setup::is_unfinished() {
            format!("{error}\nThe restore did not finish. Your backup and recovery files are still complete. Run restore again: it removes this unfinished installation and starts over.")
        } else {
            error
        }
    })
}

fn restore_into(
    options: &Options,
    mut check: Check,
    check_path: &str,
    (backup, name): (&str, &str),
    checkpoint: &str,
) -> Result<()> {
    let (key, original, installed) = configure::installed_policy()?;
    let generation = key
        .get("SetupGeneration")?
        .map(|(_, data)| data)
        .unwrap_or_default();
    let mut scope = configure::scope(&original, &generation)?;
    // The tool opens the backup's ledger here, out of reach of the user's programs.
    let scratch = format!(
        "{}\\Mexasafe.restore.{}",
        win::program_files()?,
        win::new_guid()?
    );
    win::create_directory(&scratch, install::PRIVATE_DACL)?;
    let ledger = format!("{scratch}\\ledger");
    let listed = configure::recovery_tool_output(
        &installed,
        &[
            "list-backup-folders",
            check_path,
            backup,
            checkpoint,
            &ledger,
        ],
    );
    let _ = std::fs::remove_dir_all(&scratch);
    let listed = listed?;
    let (first, others) = parse_folders(&listed, &check)?;
    // Setup installed around the folder in the check file. When that one has
    // no files, another takes its place. The random identifiers occur nowhere else.
    let original = String::from_utf8(original)
        .map_err(|_| "The installed policy is not UTF-8.")?
        .replace(
            &manifest::hex(&check.collection),
            &manifest::hex(&first.collection),
        )
        .into_bytes();
    scope.collection = manifest::hex(&first.collection).to_ascii_lowercase();
    scope.generation = manifest::hex(&first.generation);
    check.collection = first.collection;
    check.generation = first.generation;
    check.folder = first.anchor;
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
    // Choose every place before staging, so a problem costs little.
    let mut places = vec![folder.clone()];
    let mut added = String::new();
    for other in &others {
        let ids = [&other.collection, &other.generation, &other.anchor];
        if !other.mounted {
            added += &configure::added_folder_rows(&scope, &data, ids, None);
            continue;
        }
        let path = place(&other.path, &folder, |path| {
            let candidate = configure::Options {
                recovery_key: configure.recovery_key.clone(),
                recovery_package: configure.recovery_package.clone(),
                aaguid: None,
                protected_folder: Some(path.to_owned()),
            };
            let parent = Path::new(path).parent().and_then(Path::to_str);
            configure::protected_folder(&candidate, &scope, &installed, &original).is_ok()
                && empty_or_missing(path)
                && !places.iter().any(|taken| overlaps(taken, path))
                && parent.is_some_and(|parent| {
                    win::account_can_read(parent, &scope.owner_sid).unwrap_or(false)
                })
        })?;
        added += &configure::added_folder_rows(&scope, &data, ids, Some(&path));
        places.push(path);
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
    let record =
        String::from_utf8(record).map_err(|_| "The rebuilt policy is not UTF-8.")? + &added;
    let candidate = candidate(&record, &data, &check, &others, checkpoint)?;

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
            &Path::new(&import).join("source").join(name),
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
                restore_rows(&data, name, &check, &others, checkpoint)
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
    setup::finished()?;
    win::set_start_type(
        SERVICE,
        windows_sys::Win32::System::Services::SERVICE_AUTO_START,
    )?;
    win::start_service(SERVICE, Duration::from_secs(60))?;
    if let Err(error) = install::register_backup_task(&scope.owner_sid, &installed, vault) {
        crate::wizard::task_warning(&error.to_string());
        println!("Warning: {error} Use Back up vault… in Mexasafe instead.");
    }
    println!("Vault {vault} was restored from {backup}.");
    for (path, old) in places
        .iter()
        .zip(std::iter::once(&first).chain(others.iter().filter(|other| other.mounted)))
    {
        println!("Protected folder {path}");
        if !old.path.is_empty() && !old.path.eq_ignore_ascii_case(path) {
            println!("  It was at {} on the old PC.", old.path);
        }
    }
    let stopped = others.iter().filter(|other| !other.mounted).count();
    if stopped > 0 {
        println!(
            "{stopped} folder(s) you had stopped protecting stay in the vault but are not mounted."
        );
    }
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
    fn a_readable_file_must_have_the_exact_recovery_length() {
        let path = std::env::temp_dir().join(format!("mexasafe-length-{}", std::process::id()));
        std::fs::write(&path, [7; 32]).unwrap();
        let text = path.to_str().unwrap();
        let owner = win::current_user().unwrap().sid;
        assert!(open_recovery_file(text, 32, &owner, &owner).is_ok());
        assert!(open_recovery_file(text, 80, &owner, &owner).is_err());
        // Readable here but not by the owner: setup would change permissions,
        // which it must never do on the Windows drive.
        let windows = win::system_windows_directory().unwrap();
        if text[..1].eq_ignore_ascii_case(&windows[..1]) {
            let other = "S-1-5-21-1111111111-2222222222-3333333333-1001";
            let error = open_recovery_file(text, 32, other, &owner).unwrap_err();
            assert!(error.contains("separate drive"), "{error}");
        }
        std::fs::remove_file(&path).unwrap();
        assert!(open_recovery_file(text, 32, &owner, &owner).is_err());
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
        let text = candidate(&record, "C:\\D", &check, &[], &checkpoint).unwrap();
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
                &[],
                &checkpoint
            )
            .is_err()
        );
        let rows = restore_rows("C:\\D", "Mexasafe backup 1", &check, &[], &checkpoint);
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

    #[test]
    fn every_folder_in_the_backup_is_rebuilt() {
        let mut check = parse_check(&sample()).unwrap();
        let hex = |byte: &str| byte.repeat(16);
        let zero = "0".repeat(32);
        let line = |collection: &str, anchor: &str, state: &str, path: &str| {
            format!(
                "{}\t{}\t{anchor}\t{state}\t{path}\n",
                hex(collection),
                hex("a9")
            )
        };
        let text = [
            line("05", &zero, "mounted", ""),
            line("a5", &hex("ad"), "mounted", r"D:\Work"),
            line("b5", &hex("bd"), "stopped", r"D:\Old"),
        ];
        let (first, others) = parse_folders(&text.concat(), &check).unwrap();
        assert_eq!(
            (first.collection, first.anchor),
            (check.collection, check.folder)
        );
        assert_eq!(others.len(), 2);
        assert!(others[0].mounted && !others[1].mounted);
        // A stopped or unused first folder gives its place to a mounted one.
        let stopped = text.concat().replacen("mounted", "stopped", 1);
        assert_eq!(
            parse_folders(&stopped, &check).unwrap().0.collection,
            [0xa5; 16]
        );
        assert_eq!(
            parse_folders(&text[1], &check).unwrap().0.anchor,
            [0xad; 16]
        );
        assert!(parse_folders(&line("a5", &zero, "mounted", ""), &check).is_err());
        assert!(parse_folders("", &check).is_err());

        let scope = configure::Scope {
            owner_sid: "S-1-5-21-1-2-3-1001".into(),
            principal: hex("03"),
            vault: hex("04"),
            collection: hex("05"),
            generation: hex("09"),
        };
        let mut record = format!(
            "MexasafeBrokerPolicy\t1\nvault\t{0}\tC:\\D\\Ledger\ncollection\t{0}\t{1}\tC:\\D\\Collection\\vault.mexa\n",
            hex("04"),
            hex("05")
        );
        for other in &others {
            let ids = [&other.collection, &other.generation, &other.anchor];
            let path = other.mounted.then_some(other.path.as_str());
            record += &configure::added_folder_rows(&scope, "C:\\D", ids, path);
        }
        assert!(record.contains(&format!(
            "protected-folder-mount\t{}\t{}\tD:\\Work\n",
            hex("04"),
            hex("a5")
        )));
        assert!(!record.contains("D:\\Old"));
        check.generation = [0xa9; 16];
        let checkpoint = "cd".repeat(32);
        let text = candidate(&record, "C:\\D", &check, &others, &checkpoint).unwrap();
        for collection in ["05", "a5", "b5"] {
            assert!(text.contains(&format!(
                "\t{}\tC:\\D\\Restore\\vault\\collection-{0}-{1}\\vault.db\n",
                hex(collection),
                hex("a9")
            )));
        }
        assert!(!text.contains("vault.mexa"));
        let rows = restore_rows("C:\\D", "Copy", &check, &others, &checkpoint);
        assert_eq!(rows.matches("restore-collection-key\t").count(), 3);
        assert!(rows.ends_with(&format!("restore-review\t{}\t{checkpoint}\n", hex("04"))));
    }

    /// The service parses the same file (`a_restore_of_three_folders_parses`),
    /// so the two crates cannot drift apart. Set MEXASAFE_UPDATE_FIXTURE to
    /// write it again after an intended change.
    #[test]
    fn the_rebuilt_policy_matches_the_one_the_service_accepts() {
        let check = parse_check(&sample()).unwrap();
        let hex = |byte: &str| byte.repeat(16);
        let scope = configure::Scope {
            owner_sid: "S-1-5-21-1-2-3-1001".into(),
            principal: hex("03"),
            vault: hex("04"),
            collection: hex("05"),
            generation: hex("09"),
        };
        let reserved = Reserved {
            credential: check.credential,
            custodian: check.recovery.principal,
            recovery_record: check.recovery.record,
            recovery_key: check.recovery.generation,
            folder: check.folder,
            desktop: check.desktop,
            backup_custodian: check.custodian.principal,
            backup_record: check.custodian.record,
            backup_key: check.custodian.generation,
        };
        let installed = r"C:\Program Files\Mexasafe";
        let ids = setup::Ids {
            prompt: [2; 16],
            principal: check.principal,
            vault: check.vault,
            collection: check.collection,
            generation: check.generation,
        };
        let data = r"C:\ProgramData\Mexasafe";
        let layout = setup::Layout { data: data.into() };
        let explorer = r"C:\Windows\explorer.exe";
        let mut record = setup::phase_one_policy(
            &ids,
            installed,
            &layout,
            &scope.owner_sid,
            explorer,
            [6; 32],
        );
        record +=
            &configure::phase_two_rows(&scope, &reserved, &check.aaguid, installed, &[]).join("\n");
        record += &format!(
            "\nprotected-folder-mount\t{}\t{}\tD:\\First\n",
            hex("04"),
            hex("05")
        );
        let folder = |byte: u8, mounted| Folder {
            collection: [byte; 16],
            generation: [byte + 1; 16],
            anchor: [byte + 2; 16],
            mounted,
            path: format!("D:\\Folder {byte:02x}"),
        };
        let others = [folder(0xa0, true), folder(0xb0, false)];
        for other in &others {
            let ids = [&other.collection, &other.generation, &other.anchor];
            let path = other.mounted.then_some(other.path.as_str());
            record += &configure::added_folder_rows(&scope, data, ids, path);
        }
        let checkpoint = "cd".repeat(32);
        let text = format!(
            "{record}{}=====\n{}",
            restore_rows(data, "Copy", &check, &others, &checkpoint),
            candidate(&record, data, &check, &others, &checkpoint).unwrap()
        );
        let fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../vault-service/fixtures/restored-folders.policy");
        if std::env::var_os("MEXASAFE_UPDATE_FIXTURE").is_some() {
            std::fs::write(&fixture, &text).unwrap();
        }
        let expected = std::fs::read_to_string(fixture)
            .unwrap()
            .replace("\r\n", "\n");
        assert!(text == expected, "restored-folders.policy is out of date");
    }

    #[test]
    fn a_folder_returns_to_its_old_place_or_beside_the_first() {
        let first = r"C:\Users\New\Documents\Mexasafe";
        assert_eq!(place(r"D:\Work", first, |_| true).unwrap(), r"D:\Work");
        let beside = |path: &str| path.starts_with(r"C:\Users\New");
        let old = r"C:\Users\Old\Documents\Work";
        assert_eq!(
            place(old, first, beside).unwrap(),
            r"C:\Users\New\Documents\Work"
        );
        assert_eq!(
            place("", first, |path| !overlaps(path, first)).unwrap(),
            r"C:\Users\New\Documents\Mexasafe 2"
        );
        assert!(overlaps(r"C:\A", r"c:\a\B") && !overlaps(r"C:\A", r"C:\AB"));
    }
}
