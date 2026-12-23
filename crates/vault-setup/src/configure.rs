//! Second setup phase: key registration, reserved enrollment, recovery,
//! the protected folder and its proposed program list. Runs on a phase-one installation
//! whose ledger and collection are provisioned (`provision-ledger` refuses a
//! vault that already has enrollment rows, so these rows come afterwards).
use std::{path::Path, process::Command, time::Duration};

use sha2::{Digest, Sha256};

use crate::{
    install::{self, DISCOVERY_KEY, POLICY_KEY, SERVICE},
    maintenance, manifest,
    policy::{MAX_POLICY, Policy},
    uninstall::identity_sid,
    win::{self, Result},
    yubico,
};

pub const RP_ID: &str = "mexasafe.local";
const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
const WORD: &str = include_str!("../../../packaging/windows/profiles/word-contained.tsv");
const EXCEL: &str = include_str!("../../../packaging/windows/profiles/excel-contained.tsv");

/// A detected app, pinned to its signer so signed Office updates keep working.
pub struct App {
    pub id: [u8; 16],
    pub label: &'static str,
    pub executable: String,
    pub sha256: String,
    pub signer: String,
    pub product: String,
    pub version: String,
    pub directory: String,
    pub template: &'static str,
}

/// Values the second-phase rows need.
pub struct Scope {
    pub owner_sid: String,
    pub principal: String,
    pub vault: String,
    pub collection: String,
    pub generation: String,
}

pub struct Reserved {
    pub credential: [u8; 16],
    pub custodian: [u8; 16],
    pub recovery_record: [u8; 16],
    pub recovery_key: [u8; 16],
    pub folder: [u8; 16],
    pub desktop: [u8; 16],
    /// The separate backup custodian identity (ADR 0816).
    pub backup_custodian: [u8; 16],
    pub backup_record: [u8; 16],
    pub backup_key: [u8; 16],
}

/// The backup custodian's unlock key and package sit beside the user's
/// recovery files, so each pair stays on its own drive (ADR 0816).
/// The backup unlock key, the backup package, and the check file that lets
/// the user test a backup copy with the recovery drive (ADR 0817).
fn backup_files(options: &Options) -> Result<(String, String, String)> {
    let sibling = |path: &str, name: &str| {
        Path::new(path)
            .with_file_name(name)
            .to_str()
            .map(str::to_owned)
            .ok_or_else(|| "A recovery path is not valid Unicode.".to_owned())
    };
    Ok((
        sibling(&options.recovery_key, "Mexasafe-backup-unlock.key")?,
        sibling(&options.recovery_package, "Mexasafe-backup.mxrec")?,
        sibling(&options.recovery_key, "Mexasafe-backup-check.txt")?,
    ))
}

/// The version 3 backup policy: a rotating root in the vault data directory,
/// the custodian and user recovery material for restore, the seal that lets
/// backups run without that material (ADR 0817), and the owner as the reader
/// who copies each archive to their own drives.
fn backup_policy(
    scope: &Scope,
    reserved: &Reserved,
    root: &str,
    files: (&str, &str),
    recovery: (&str, &str),
    (public, authentication): (&str, &str),
) -> String {
    let hex = |bytes: &[u8]| manifest::hex(bytes);
    let vault = &scope.vault;
    let (backup_key, backup_package) = files;
    let (recovery_key, recovery_package) = recovery;
    format!(
        "MexasafeBackupPolicy\t3\n\
         vault-backup-root\t{vault}\t{root}\t{}\t{}\t{}\t{backup_package}\t{backup_key}\n\
         vault-backup-seal\t{vault}\t{public}\t{authentication}\n\
         backup-collection-key\t{vault}\t{}\t{recovery_package}\t{recovery_key}\n\
         vault-backup-pull-reader\t{vault}\t{}\n",
        hex(&reserved.backup_custodian),
        hex(&reserved.backup_record),
        hex(&reserved.backup_key),
        scope.principal,
        scope.owner_sid,
    )
}

fn template_rows(template: &str, profile: &str) -> impl Iterator<Item = String> {
    template
        .lines()
        .map(str::trim_end)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(move |line| line.replace("@profile@", profile))
}

pub(crate) struct ProtectedProgram {
    executable: String,
    signer: String,
}

/// The second-phase rows, in the order the service parser requires.
pub(crate) fn phase_two_rows(
    scope: &Scope,
    reserved: &Reserved,
    aaguid: &str,
    installed: &str,
    programs: &[ProtectedProgram],
) -> Vec<String> {
    let hex = |bytes: &[u8]| manifest::hex(bytes);
    let (principal, vault) = (&scope.principal, &scope.vault);
    let folder = hex(&reserved.folder);
    let collection_row = |profile: &str| {
        format!(
            "document-profile-collection\t{profile}\t{vault}\t{}\t{}",
            scope.collection, scope.generation
        )
    };
    let mut rows = vec![format!(
        "registration\t{vault}\tSecurity key\t{RP_ID}\t{aaguid}\t{}",
        yubico::ROOT
    )];
    rows.extend(
        yubico::INTERMEDIATES
            .iter()
            .map(|der| format!("registration-intermediate\t{vault}\t{der}")),
    );
    rows.extend([
        format!("device-association\t{vault}\ttouch"),
        format!("initial-enrollment\t{principal}\t{vault}"),
        format!(
            "enrollment\t{principal}\t{vault}\t{}",
            hex(&reserved.credential)
        ),
        format!(
            "recovery-recipient\t{vault}\t{principal}\t{}\t{}\t{}",
            hex(&reserved.custodian),
            hex(&reserved.recovery_record),
            hex(&reserved.recovery_key)
        ),
        // The single-PC owner may replace only their own reserved credential.
        // The broker still verifies separate recovery material and fresh proof.
        format!("recovery-grant\t{principal}\t{vault}\t{principal}"),
        format!(
            "first-import\t{principal}\t{vault}\t{}\t{}\t{folder}\tMexasafe folder\t0\t{EMPTY_SHA256}",
            scope.collection, scope.generation
        ),
        format!("grant\t{principal}\t{vault}\t{folder}\tcreate"),
        // Explorer unlock browses the empty root before any file exists.
        format!("grant\t{principal}\t{vault}\t{folder}\tbrowse-metadata"),
        format!("collection-history-grant\t{principal}\t{vault}\t{}\t{}\trestore-collection",
            scope.collection, scope.generation),
        // Version history offers Restore only with this grant; each restore
        // still needs a fresh approval.
        format!("grant\t{principal}\t{vault}\t{folder}\trestore"),
        format!("file-copy-access\t{principal}\t{vault}\t{folder}\tview-edit"),
    ]);
    let desktop = hex(&reserved.desktop);
    rows.push(format!(
        "document-profile\t{desktop}\tMexasafe\t{installed}\\vault-desktop.exe\trelease\trelease\tmetadata\tbroker-ipc-v1"
    ));
    rows.push(collection_row(&desktop));
    rows.extend(programs.iter().map(|program| {
        format!(
            "protected-folder-program\t{}\t{}",
            program.executable, program.signer
        )
    }));
    rows
}

#[allow(dead_code)] // Retained for the parked Contained runtime.
fn contained_profile_rows(scope: &Scope, app: &App) -> Vec<String> {
    let id = manifest::hex(&app.id);
    let mut rows = vec![
        format!(
            "document-profile\t{id}\t{}\t{}\t{}\t{}\tview-edit\tbroker-named-workspace-v1",
            app.label, app.executable, app.sha256, app.signer
        ),
        format!(
            "document-profile-signed-update\t{id}\t{}\t{}\t{}",
            app.product, app.version, app.directory
        ),
        format!("document-profile-workspace-provider\t{id}\twinfsp-local"),
        format!("document-profile-network\t{id}\tsigned-in-access"),
    ];
    rows.extend(template_rows(app.template, &id));
    rows.push(format!(
        "document-profile-collection\t{id}\t{}\t{}\t{}",
        scope.vault, scope.collection, scope.generation
    ));
    rows
}

/// The `document-profile-setting` rows as (key, name, value) for the owner's hive.
fn required_settings(template: &str) -> Vec<(String, String, String, String)> {
    template_rows(template, "p")
        .filter_map(|row| {
            let fields: Vec<&str> = row.split('\t').collect();
            match fields.as_slice() {
                ["document-profile-setting", _, key, name, kind, value] => Some((
                    (*key).to_owned(),
                    (*name).to_owned(),
                    (*kind).to_owned(),
                    (*value).to_owned(),
                )),
                _ => None,
            }
        })
        .collect()
}

pub(crate) fn random_id() -> Result<[u8; 16]> {
    let mut bytes = [0u8; 16];
    win::random_bytes(&mut bytes)?;
    bytes[0] |= 1;
    Ok(bytes)
}

#[allow(dead_code)] // Retained for the parked Contained runtime.
fn detect_apps(owner_sid: &str) -> Result<Vec<App>> {
    let office = format!(
        "{}\\Microsoft Office\\root\\Office16",
        win::program_files()?
    );
    let mut apps = Vec::new();
    for (label, image, template) in [
        ("Microsoft Word", "WINWORD.EXE", WORD),
        ("Microsoft Excel", "EXCEL.EXE", EXCEL),
    ] {
        let executable = format!("{office}\\{image}");
        if !Path::new(&executable).is_file() {
            println!("{label} is not installed; skipped.");
            continue;
        }
        let bytes = std::fs::read(&executable).map_err(|e| format!("{executable}: {e}"))?;
        let signer = win::authenticode_signer(Path::new(&executable))?;
        let (product, version) = win::file_version(Path::new(&executable))?;
        for (key, name, kind, value) in required_settings(template) {
            let key = win::create_user_key(owner_sid, &key)?;
            match kind.as_str() {
                "dword" => key.set_dword(&name, value.parse().map_err(|_| "Invalid template.")?)?,
                "expandable-string" => key.set_expand_string(&name, &value)?,
                _ => return Err(format!("Unsupported template setting type {kind}.")),
            }
            key.flush();
        }
        apps.push(App {
            id: random_id()?,
            label,
            executable,
            sha256: manifest::hex(&Sha256::digest(&bytes)),
            signer: manifest::hex(&signer),
            product,
            version,
            directory: office.clone(),
            template,
        });
    }
    Ok(apps)
}

fn detect_protected_programs() -> Result<Vec<ProtectedProgram>> {
    let office = format!(
        "{}\\Microsoft Office\\root\\Office16",
        win::program_files()?
    );
    let mut programs = Vec::new();
    for image in ["WINWORD.EXE", "EXCEL.EXE"] {
        let executable = format!("{office}\\{image}");
        if !Path::new(&executable).is_file() {
            println!("{image} is not installed; skipped.");
            continue;
        }
        let signer = manifest::hex(&win::authenticode_signer(Path::new(&executable))?);
        programs.push(ProtectedProgram { executable, signer });
    }
    Ok(programs)
}

/// Run an offline recovery command of the installed service image.
fn recovery_tool(installed: &str, args: &[&str]) -> Result<()> {
    recovery_tool_output(installed, args).map(drop)
}

pub(crate) fn recovery_tool_output(installed: &str, args: &[&str]) -> Result<String> {
    let output = Command::new(format!("{installed}\\vault-service.exe"))
        .args(args)
        .output()
        .map_err(|e| format!("Could not run the recovery tool: {e}"))?;
    if !output.status.success() {
        return Err(format!(
            "{} failed: {}",
            args[0],
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    String::from_utf8(output.stdout).map_err(|_| format!("{} printed invalid text.", args[0]))
}

/// Write the recovery files and return the configured policy and backup
/// policy records.
fn prepare_policy(
    options: &Options,
    scope: &Scope,
    reserved: &Reserved,
    aaguid: &str,
    installed: &str,
    original: &[u8],
    original_folder: &str,
) -> Result<(Vec<u8>, Vec<u8>)> {
    let (backup_key, backup_package, check) = backup_files(options)?;
    let identities = [
        (
            [
                &reserved.custodian,
                &reserved.recovery_record,
                &reserved.recovery_key,
            ],
            &options.recovery_package,
            &options.recovery_key,
        ),
        (
            [
                &reserved.backup_custodian,
                &reserved.backup_record,
                &reserved.backup_key,
            ],
            &backup_package,
            &backup_key,
        ),
    ];
    let mut seal = String::new();
    for (ids, package, key) in identities {
        let backup_custodian = ids[0] == &reserved.backup_custodian;
        let [custodian, record, generation] = ids.map(|id| manifest::hex(id));
        recovery_tool(installed, &["generate-recovery-unlock-key", key])?;
        for command in [
            "prepare-recovery-package",
            "verify-recovery-package",
            "backup-seal-material",
        ] {
            let output = recovery_tool_output(
                installed,
                &[
                    command,
                    &scope.vault,
                    &custodian,
                    &record,
                    &generation,
                    package,
                    key,
                ],
            )?;
            // Only the backup custodian's seal goes into the policy (ADR 0817).
            if command == "backup-seal-material" && backup_custodian {
                seal = output;
            }
        }
    }
    let seal = seal
        .trim_end()
        .split_once('\t')
        .ok_or("The backup seal material could not be read.")?;
    let line = |label: &str, ids: [&[u8; 16]; 3], package: &str, key: &str| {
        let [principal, record, generation] = ids.map(|id| manifest::hex(id));
        format!("{label}\t{principal}\t{record}\t{generation}\t{package}\t{key}\n")
    };
    // Version 2 adds the identifiers a restore rebuilds the policy from (ADR 0818).
    let text = format!(
        "MexasafeBackupCheck\t2\nvault\t{}\n{}{}scope\t{}\t{}\t{}\nids\t{}\t{}\t{}\t{aaguid}\n",
        scope.vault,
        line(
            "custodian",
            [
                &reserved.backup_custodian,
                &reserved.backup_record,
                &reserved.backup_key
            ],
            &backup_package,
            &backup_key,
        ),
        line(
            "recovery",
            [
                &reserved.custodian,
                &reserved.recovery_record,
                &reserved.recovery_key
            ],
            &options.recovery_package,
            &options.recovery_key,
        ),
        scope.principal,
        scope.collection,
        scope.generation,
        manifest::hex(&reserved.credential),
        manifest::hex(&reserved.folder),
        manifest::hex(&reserved.desktop),
    );
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&check)
        .and_then(|mut file| std::io::Write::write_all(&mut file, text.as_bytes()))
        .map_err(|e| format!("Could not write the backup check file: {e}"))?;
    configured_records(
        options,
        scope,
        reserved,
        aaguid,
        (installed, original, original_folder),
        seal,
    )
}

/// The configured policy and the version 3 backup policy. A restore rebuilds
/// them from the identifiers in the check file (ADR 0818).
pub(crate) fn configured_records(
    options: &Options,
    scope: &Scope,
    reserved: &Reserved,
    aaguid: &str,
    (installed, original, original_folder): (&str, &[u8], &str),
    seal: (&str, &str),
) -> Result<(Vec<u8>, Vec<u8>)> {
    let (backup_key, backup_package, _) = backup_files(options)?;
    let programs = detect_protected_programs()?;
    let text = std::str::from_utf8(original).map_err(|_| "The installed policy is not UTF-8.")?;
    let mut rows = phase_two_rows(scope, reserved, aaguid, installed, &programs);
    rows.push(format!(
        "protected-folder-mount\t{}\t{}\t{original_folder}",
        scope.vault, scope.collection
    ));
    let record = format!("{}\n{}\n", text.trim_end(), rows.join("\n")).into_bytes();
    if record.len() > MAX_POLICY {
        return Err("The configured policy exceeds 256 KiB.".into());
    }
    let root = format!("{}\\Backups", data_directory(original)?);
    let backup = backup_policy(
        scope,
        reserved,
        &root,
        (&backup_key, &backup_package),
        (&options.recovery_key, &options.recovery_package),
        seal,
    );
    if vault_protocol::broker::protected_backup::configuration_rows(backup.as_bytes()).is_none() {
        return Err("The backup policy could not be built.".into());
    }
    Ok((record, backup.into_bytes()))
}

/// The policy rows of a folder added after setup, as the service writes them
/// (`protected_policy::apply`). Without a path the folder is not mounted.
pub(crate) fn added_folder_rows(
    scope: &Scope,
    data: &str,
    [collection, generation, anchor]: [&[u8; 16]; 3],
    path: Option<&str>,
) -> String {
    let [collection, generation, anchor] =
        [collection, generation, anchor].map(|id| manifest::hex(id).to_ascii_lowercase());
    let (principal, vault) = (&scope.principal, &scope.vault);
    let mut rows = format!(
        "collection\t{vault}\t{collection}\t{}\n\
         first-import\t{principal}\t{vault}\t{collection}\t{generation}\t{anchor}\tMexasafe folder\t0\t{EMPTY_SHA256}\n",
        added_store(data, &collection)
    );
    for operation in ["create", "browse-metadata", "restore"] {
        rows += &format!("grant\t{principal}\t{vault}\t{anchor}\t{operation}\n");
    }
    rows += &format!(
        "collection-history-grant\t{principal}\t{vault}\t{collection}\t{generation}\trestore-collection\n"
    );
    if let Some(path) = path {
        rows += &format!("protected-folder-mount\t{vault}\t{collection}\t{path}\n");
    }
    rows
}

pub(crate) fn added_store(data: &str, collection: &str) -> String {
    format!("{data}\\ProtectedFolders\\{collection}\\vault.mexa")
}

/// The vault data directory: the parent of the policy's workspace path.
pub(crate) fn data_directory(policy: &[u8]) -> Result<String> {
    let data = Policy::parse(policy)?;
    data.rows("workspace")
        .next()
        .and_then(|row| row.first().copied())
        .and_then(|path| Path::new(path).parent())
        .and_then(Path::to_str)
        .map(str::to_owned)
        .ok_or_else(|| "The installed policy has no vault data directory.".to_owned())
}

/// Remove recovery files whose identities were never published. They cannot
/// recover anything, and leaving them blocks the next setup attempt.
fn discard_recovery_files(paths: &[&str]) {
    for path in paths {
        let _ = std::fs::remove_file(path);
    }
}

pub(crate) fn installed_policy() -> Result<(win::Key, Vec<u8>, String)> {
    let installed = format!("{}\\Mexasafe", win::program_files()?);
    let identity = win::open_key(DISCOVERY_KEY, false)?
        .ok_or("Mexasafe is not installed.")?
        .get("BrokerIdentity")?
        .ok_or("The protected broker identity is missing.")?
        .1;
    let service_sid = identity_sid(&identity, &format!("{installed}\\vault-service.exe"))?;
    let key = win::open_key(POLICY_KEY, true)?.ok_or("The broker policy key is missing.")?;
    key.assert_sddl(&install::policy_key_dacl(&service_sid), "broker policy")?;
    let record = key
        .get("Configuration")?
        .ok_or("The installed broker policy is missing.")?
        .1;
    Ok((key, record, installed))
}

pub(crate) fn scope(record: &[u8], generation: &[u8]) -> Result<Scope> {
    let policy = Policy::parse(record)?;
    let single = |name: &str, fields: usize| {
        let rows: Vec<_> = policy.rows(name).collect();
        match rows.as_slice() {
            [row] if row.len() == fields => {
                Ok(row.iter().map(|f| (*f).to_owned()).collect::<Vec<_>>())
            }
            _ => Err(format!(
                "The installed policy is not a one-step setup policy ({name})."
            )),
        }
    };
    if policy.rows("enrollment").next().is_some() || policy.rows("first-import").next().is_some() {
        return Err("This installation is already configured.".into());
    }
    let user = single("user", 3)?;
    let vault = single("vault", 2)?;
    let collection = single("collection", 3)?;
    if generation.len() != 16 {
        return Err("The setup generation record is missing.".into());
    }
    Ok(Scope {
        owner_sid: user[0].clone(),
        principal: user[1].to_ascii_lowercase(),
        vault: vault[0].to_ascii_lowercase(),
        collection: collection[1].to_ascii_lowercase(),
        generation: manifest::hex(generation),
    })
}

pub struct Options {
    pub recovery_key: String,
    pub recovery_package: String,
    pub aaguid: Option<String>,
    pub protected_folder: Option<String>,
}

pub(crate) fn protected_folder(
    options: &Options,
    scope: &Scope,
    installed: &str,
    policy: &[u8],
) -> Result<String> {
    use vault_protocol::broker::import::valid_source_path;

    let path = match &options.protected_folder {
        Some(path) => path.clone(),
        None if win::current_user()?.sid == scope.owner_sid => {
            format!("{}\\Mexasafe", win::documents_directory()?)
        }
        None => {
            return Err(
                "Supply --protected-folder when configuring another Windows owner's vault.".into(),
            );
        }
    };
    for candidate in [&path, &options.recovery_key, &options.recovery_package] {
        if !valid_source_path(candidate) {
            return Err(
                "The protected folder and recovery paths must be local absolute Windows paths."
                    .into(),
            );
        }
    }
    let workspace = &data_directory(policy)?;
    let system = win::system_windows_directory()?;
    let protected = normalized_candidate(&path)?;
    let within = |path: &str, root: &str| {
        path == root
            || path
                .strip_prefix(root)
                .is_some_and(|tail| tail.starts_with('\\'))
    };
    for forbidden in [installed, workspace, &system] {
        let forbidden = normalized_candidate(forbidden)?;
        if within(&protected, &forbidden) || within(&forbidden, &protected) {
            return Err("The protected folder must be separate from Windows and the Mexasafe installation and vault data.".into());
        }
    }
    for recovery_file in [&options.recovery_key, &options.recovery_package] {
        if within(&normalized_candidate(recovery_file)?, &protected) {
            return Err("Keep both recovery files outside the protected folder.".into());
        }
    }
    Ok(path)
}

fn normalized_candidate(path: &str) -> Result<String> {
    let path = Path::new(path);
    let normalized = match std::fs::canonicalize(path) {
        Ok(path) => path,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let parent = path
                .parent()
                .ok_or("A selected path has no parent directory.")?;
            let name = path.file_name().ok_or("A selected path has no name.")?;
            std::fs::canonicalize(parent)
                .map_err(|error| format!("Could not resolve a selected parent directory: {error}"))?
                .join(name)
        }
        Err(error) => return Err(format!("Could not resolve a selected path: {error}")),
    };
    let text = normalized
        .to_str()
        .ok_or("A selected path is not valid Unicode.")?;
    Ok(text.strip_prefix(r"\\?\").unwrap_or(text).to_uppercase())
}

/// Why an unlock key cannot go on this drive, if it cannot.
pub(crate) fn unlock_drive_problem(path: &str) -> Result<Option<UnlockDrive>> {
    let windows = win::system_windows_directory()?;
    let drive = |path: &str| path.get(..2).map(str::to_ascii_uppercase);
    Ok(if drive(path) == drive(&windows) {
        Some(UnlockDrive::Windows)
    } else if !win::drive_keeps_permissions(path)? {
        Some(UnlockDrive::NoPermissions)
    } else {
        None
    })
}

#[derive(Debug, PartialEq)]
pub(crate) enum UnlockDrive {
    Windows,
    NoPermissions,
}

/// Refuse unusable recovery locations. Setup calls this before it installs
/// anything, so a wrong drive costs the user nothing.
pub(crate) fn check_locations(options: &Options) -> Result<()> {
    use vault_protocol::broker::import::valid_source_path;

    let (backup_key, backup_package, check) = backup_files(options)?;
    let (key, package) = (&options.recovery_key, &options.recovery_package);
    if !valid_source_path(key) || !valid_source_path(package) {
        return Err("The recovery paths must be local absolute Windows paths.".into());
    }
    let drive = |path: &str| path.get(..2).map(str::to_ascii_uppercase);
    if drive(key) == drive(package) {
        return Err(
            "Put the recovery unlock key and the recovery package on two different drives.".into(),
        );
    }
    match unlock_drive_problem(key)? {
        Some(UnlockDrive::Windows) => {
            return Err(
                "Put the recovery unlock key on a separate drive, not the Windows drive. It must survive the loss of this PC.".into(),
            );
        }
        Some(UnlockDrive::NoPermissions) => {
            return Err(
                "The unlock key's drive cannot protect files because it uses FAT32 or exFAT. Use a drive formatted as NTFS. Formatting erases a drive, so copy its files elsewhere first.".into(),
            );
        }
        None => {}
    }
    for path in [key, package] {
        if !Path::new(path).parent().is_some_and(Path::is_dir) {
            return Err(format!("The folder for {path} does not exist."));
        }
    }
    if [key, package, &backup_key, &backup_package, &check]
        .iter()
        .any(|path| Path::new(path).exists())
    {
        return Err(
            "A recovery file already exists at the chosen path. Choose empty folders.".into(),
        );
    }
    Ok(())
}

pub fn run(options: &Options) -> Result<()> {
    if !win::is_elevated() {
        return Err("Run mexasafe-setup from an elevated (administrator) prompt.".into());
    }
    let aaguid = options
        .aaguid
        .clone()
        .unwrap_or_else(|| yubico::SECURITY_KEY_NFC_AAGUID.to_owned())
        .replace('-', "")
        .to_ascii_lowercase();
    if aaguid.len() != 32 || !aaguid.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("--key-aaguid must be the key model's 32-digit AAGUID.".into());
    }
    // Nothing here has a vault yet, so its recovery files would open nothing.
    if crate::setup::is_unfinished() {
        return Err("The earlier setup or restore did not finish. Run setup or restore again: it removes what is left and starts over.".into());
    }
    check_locations(options)?;
    // Setup only removes recovery files that it created itself.
    let (backup_key, backup_package, check) = backup_files(options)?;
    let recovery_files = [
        options.recovery_key.as_str(),
        &options.recovery_package,
        &backup_key,
        &backup_package,
        &check,
    ];
    let (key, original, installed) = installed_policy()?;
    let generation = key
        .get("SetupGeneration")?
        .map(|(_, data)| data)
        .unwrap_or_default();
    let scope = scope(&original, &generation)?;
    let original_folder = protected_folder(options, &scope, &installed, &original)?;
    if win::service_state(SERVICE)?.is_some_and(|state| state.0 != 1) {
        win::stop_service(SERVICE, Duration::from_secs(60))?;
    }
    let reserved = Reserved {
        credential: random_id()?,
        custodian: random_id()?,
        recovery_record: random_id()?,
        recovery_key: random_id()?,
        folder: random_id()?,
        desktop: random_id()?,
        backup_custodian: random_id()?,
        backup_record: random_id()?,
        backup_key: random_id()?,
    };

    println!("Preparing the recovery package ...");
    // Until the new policy is accepted, the files carry identities nothing
    // references, so any failure removes them and the user can retry.
    let discard = |error: String| {
        discard_recovery_files(&recovery_files);
        format!(
            "{error}\nThe previous policy is still in effect. The new recovery files were removed."
        )
    };
    let (record, backup) = prepare_policy(
        options,
        &scope,
        &reserved,
        &aaguid,
        &installed,
        &original,
        &original_folder,
    )
    .map_err(discard)?;
    {
        let _lock = win::Maintenance::acquire().map_err(discard)?;
        // The backup policy goes first: without the new configuration the
        // service cannot use it, so a failed configuration write leaves the
        // previous policy fully in effect.
        key.set_binary("VaultBackupPolicy", &backup)
            .map_err(discard)?;
        if let Err(error) = key.set_binary("Configuration", &record) {
            let _ = key.delete_value("VaultBackupPolicy");
            return Err(discard(error));
        }
        key.flush();
    }
    println!("verify-installation ...");
    if let Err(error) = maintenance::run(
        &["verify-installation".to_owned()],
        Duration::from_secs(300),
    ) {
        // If the restore fails the new policy may be live, so its files stay.
        let _lock = win::Maintenance::acquire()?;
        key.set_binary("Configuration", &original)?;
        key.delete_value("VaultBackupPolicy")?;
        key.flush();
        return Err(discard(error));
    }
    win::set_start_type(
        SERVICE,
        windows_sys::Win32::System::Services::SERVICE_AUTO_START,
    )?;
    win::start_service(SERVICE, Duration::from_secs(60))?;
    // The policy is live; a missing task only means no automatic backups.
    if let Err(error) = install::register_backup_task(&scope.owner_sid, &installed, &scope.vault) {
        crate::wizard::task_warning(&error.to_string());
        println!("Warning: {error} Use Back up vault… in Mexasafe instead.");
    }
    println!("Vault {}", scope.vault);
    println!("Collection {}", scope.collection);
    println!("Protected folder {original_folder}");
    println!(
        "Enroll your security key and initialize the collection with the recovery package and unlock key. Then run vault-cli unlock-folder {} {} as the folder owner.",
        scope.vault, scope.collection
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discarded_recovery_files_allow_a_retry() {
        let dir = std::env::temp_dir().join(format!("mexasafe-discard-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let key = dir.join("unlock.key");
        let package = dir.join("package.bin");
        std::fs::write(&key, [1; 32]).unwrap();
        let (key, package) = (key.to_str().unwrap(), package.to_str().unwrap());
        // Packaging can fail after the key was written, so the package may be missing.
        discard_recovery_files(&[key, package]);
        assert!(!Path::new(key).exists() && !Path::new(package).exists());
        std::fs::remove_dir(&dir).unwrap();
    }

    #[test]
    fn recovery_locations_are_refused_before_installing() {
        let windows = win::system_windows_directory().unwrap();
        assert!(win::drive_keeps_permissions(&windows).unwrap());
        assert_eq!(
            unlock_drive_problem(&windows).unwrap(),
            Some(UnlockDrive::Windows)
        );
        let refused = |key: &str, package: &str| {
            check_locations(&Options {
                recovery_key: key.into(),
                recovery_package: package.into(),
                aaguid: None,
                protected_folder: None,
            })
            .unwrap_err()
        };
        let on_windows = format!("{}\\u.key", &windows[..2]);
        assert!(refused(&on_windows, "Q:\\p.bin").contains("not the Windows drive"));
        assert!(refused("Q:\\u.key", "q:\\p.bin").contains("two different drives"));
        assert!(refused("u.key", "Q:\\p.bin").contains("absolute"));
    }

    #[test]
    fn rows_follow_the_parser_order_and_pin_apps_to_their_signer() {
        let scope = Scope {
            owner_sid: "S-1-5-21-1-2-3-1001".into(),
            principal: "03".repeat(16),
            vault: "04".repeat(16),
            collection: "05".repeat(16),
            generation: "09".repeat(16),
        };
        let reserved = Reserved {
            credential: [6; 16],
            custodian: [0x0a; 16],
            recovery_record: [0x0b; 16],
            recovery_key: [0x0c; 16],
            folder: [0x0d; 16],
            desktop: [0x0e; 16],
            backup_custodian: [0x1a; 16],
            backup_record: [0x1b; 16],
            backup_key: [0x1c; 16],
        };
        let backup = backup_policy(
            &scope,
            &reserved,
            r"C:\ProgramData\Mexasafe\Backups",
            (
                r"R:\Mexasafe-backup-unlock.key",
                r"S:\Mexasafe-backup.mxrec",
            ),
            (r"R:\Mexasafe-recovery-unlock.key", r"S:\Mexasafe.mxrec"),
            ("AB", "CD"),
        );
        let (vault, rows) =
            vault_protocol::broker::protected_backup::configuration_rows(backup.as_bytes())
                .unwrap();
        assert_eq!(vault.0, [4; 16]);
        assert!(rows.contains(&format!(
            "vault-backup-root\t{}\tC:\\ProgramData\\Mexasafe\\Backups\t{}\t{}\t{}\tS:\\Mexasafe-backup.mxrec\tR:\\Mexasafe-backup-unlock.key\n",
            "04".repeat(16),
            "1A".repeat(16),
            "1B".repeat(16),
            "1C".repeat(16)
        )));
        assert!(rows.contains(&format!("vault-backup-seal\t{}\tAB\tCD\n", "04".repeat(16))));
        assert!(rows.contains("vault-backup-pull-reader\t"));
        assert!(rows.ends_with("\tS-1-5-21-1-2-3-1001\n"));
        let app = App {
            id: [0x31; 16],
            label: "Microsoft Word",
            executable: "C:\\Office16\\WINWORD.EXE".into(),
            sha256: "aa".repeat(32),
            signer: "bb".repeat(32),
            product: "Microsoft Office".into(),
            version: "16.0.1.2".into(),
            directory: "C:\\Office16".into(),
            template: WORD,
        };
        let rows = phase_two_rows(
            &scope,
            &reserved,
            yubico::SECURITY_KEY_NFC_AAGUID,
            "C:\\Program Files\\Mexasafe",
            &[ProtectedProgram {
                executable: app.executable.clone(),
                signer: app.signer.clone(),
            }],
        );
        let position = |prefix: &str| {
            rows.iter()
                .position(|row| row.starts_with(prefix))
                .unwrap_or_else(|| panic!("{prefix}"))
        };
        let order = [
            "registration\t",
            "registration-intermediate\t",
            "device-association\t",
            "initial-enrollment\t",
            "enrollment\t",
            "recovery-recipient\t",
            "recovery-grant\t",
            "first-import\t",
            "grant\t",
            "file-copy-access\t",
            "document-profile\t",
        ];
        for pair in order.windows(2) {
            assert!(position(pair[0]) < position(pair[1]), "{pair:?}");
        }
        let grants: Vec<_> = rows
            .iter()
            .filter(|row| row.starts_with("recovery-grant\t"))
            .collect();
        assert_eq!(grants.len(), 1);
        assert_eq!(
            grants[0],
            &format!(
                "recovery-grant\t{0}\t{1}\t{0}",
                scope.principal, scope.vault
            )
        );
        assert_eq!(
            rows.iter()
                .filter(|row| row.starts_with("registration-intermediate\t"))
                .count(),
            5
        );
        // Explorer's Unlock Mexasafe asks to browse the empty folder root
        // before any file exists; `create` alone does not cover it.
        let folder = "0D".repeat(16);
        let grant = |operation: &str| {
            format!(
                "grant\t{}\t{}\t{folder}\t{operation}",
                "03".repeat(16),
                "04".repeat(16)
            )
        };
        assert!(rows.contains(&grant("create")));
        assert!(rows.contains(&grant("browse-metadata")));
        assert!(rows.contains(&grant("restore")));
        assert!(rows.contains(&format!(
            "protected-folder-program\tC:\\Office16\\WINWORD.EXE\t{}",
            "bb".repeat(32),
        )));
        let parked = contained_profile_rows(&scope, &app);
        let word = "31".repeat(16);
        assert!(parked.contains(&format!("document-profile-isolation\t{word}\tcontained")));
        assert!(parked.contains(&format!(
            "document-profile-collection\t{word}\t{}\t{}\t{}",
            "04".repeat(16),
            "05".repeat(16),
            "09".repeat(16)
        )));
        assert!(
            rows.iter()
                .all(|row| !row.contains("@profile@") && !row.starts_with('#'))
        );
        assert_eq!(
            rows.iter()
                .filter(|row| row.starts_with("document-profile-isolation\t"))
                .count(),
            0
        );
    }

    #[test]
    fn templates_carry_the_owner_settings() {
        let word = required_settings(WORD);
        assert_eq!(word.len(), 5);
        assert!(
            word.iter()
                .any(|(_, name, kind, value)| name == "vbawarnings"
                    && kind == "dword"
                    && value == "4")
        );
        assert_eq!(required_settings(EXCEL).len(), 6);
    }

    #[test]
    fn embedded_trust_is_base64_der() {
        // Base64 of a DER SEQUENCE with a two-byte length starts "MII"; the
        // service parses the certificates themselves.
        for der in std::iter::once(yubico::ROOT).chain(yubico::INTERMEDIATES) {
            assert!(der.starts_with("MII") && der.len() > 1000);
            assert!(
                der.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/' || b == b'=')
            );
        }
        assert_eq!(yubico::SECURITY_KEY_NFC_AAGUID.len(), 32);
    }
}
