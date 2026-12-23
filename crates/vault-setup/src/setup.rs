//! One-step first-release setup (ADR 0801): create the dedicated service
//! account, the data folders and the first-phase broker policy, install the
//! release and provision its storage. Enrollment, recovery and app rows are a
//! second policy phase: `provision-ledger` refuses a vault that already has
//! enrollment rows.
use std::{path::Path, time::Duration};

use crate::{
    install, maintenance, manifest,
    win::{self, Result},
};

pub const ACCOUNT: &str = "MexasafeService";
const RIGHTS: [&str; 3] = [
    "SeServiceLogonRight",
    "SeIncreaseQuotaPrivilege",
    "SeAssignPrimaryTokenPrivilege",
];
const DENIED: [&str; 3] = [
    "SeDenyInteractiveLogonRight",
    "SeDenyRemoteInteractiveLogonRight",
    "SeDenyNetworkLogonRight",
];

/// Random scope IDs written into the first-phase policy.
pub struct Ids {
    pub prompt: [u8; 16],
    pub principal: [u8; 16],
    pub vault: [u8; 16],
    pub collection: [u8; 16],
    pub generation: [u8; 16],
}

impl Ids {
    pub(crate) fn random() -> Result<Self> {
        let id = || {
            let mut bytes = [0u8; 16];
            win::random_bytes(&mut bytes)?;
            // An all-zero ID is invalid; 2^-128 odds, but keep it impossible.
            bytes[0] |= 1;
            Ok::<_, String>(bytes)
        };
        Ok(Self {
            prompt: id()?,
            principal: id()?,
            vault: id()?,
            collection: id()?,
            generation: id()?,
        })
    }
}

pub struct Layout {
    pub data: String,
}

impl Layout {
    fn workspace(&self) -> String {
        format!("{}\\Workspace", self.data)
    }
    fn ledger(&self) -> String {
        format!("{}\\Ledger", self.data)
    }
    fn collection(&self) -> String {
        format!("{}\\Collection\\vault.mexa", self.data)
    }
    fn mounts(&self) -> String {
        format!("{}\\Mounts", self.data)
    }
    fn slot(&self) -> String {
        format!("{}\\Slot", self.mounts())
    }
}

/// The first-phase broker policy includes Explorer as the default proposed program.
pub(crate) fn phase_one_policy(
    ids: &Ids,
    installed: &str,
    layout: &Layout,
    owner_sid: &str,
    explorer: &str,
    explorer_signer: [u8; 32],
) -> String {
    let hex = |bytes: &[u8]| manifest::hex(bytes);
    let vault = hex(&ids.vault);
    [
        "MexasafeBrokerPolicy\t1".to_owned(),
        format!(
            "prompt\t{}\t{installed}\\vault-approval.exe",
            hex(&ids.prompt)
        ),
        format!("workspace\t{}", layout.workspace()),
        "monitor\t2\t500\t100".to_owned(),
        format!("user\t{owner_sid}\t{}\tPC owner", hex(&ids.principal)),
        format!("vault\t{vault}\t{}", layout.ledger()),
        format!(
            "collection\t{vault}\t{}\t{}",
            hex(&ids.collection),
            layout.collection()
        ),
        format!("winfsp-local-workspace-volume\t{}", layout.slot()),
        format!(
            "protected-folder-program\t{explorer}\t{}",
            hex(&explorer_signer)
        ),
    ]
    .join("\n")
        + "\n"
}

pub(crate) fn data_dacl(service_sid: &str) -> String {
    format!("O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;{service_sid})")
}

/// The mount parent the service accepts from an administrator (see
/// `pin_workspace_mount_directory`): apps may probe its attributes only.
fn mount_dacl(service_sid: &str) -> String {
    format!(
        "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;{service_sid})\
         (A;;0x001000a0;;;BU)(A;;0x001000a0;;;S-1-15-2-1)(A;;0x001000a0;;;S-1-15-2-2)"
    )
}

pub struct Options {
    /// The Windows account whose files are protected; defaults to the caller.
    pub owner: Option<String>,
    pub signer_sha256: Option<[u8; 32]>,
    pub expected_version: Option<String>,
}

/// The Windows account whose files this installation protects.
pub(crate) fn owner(options: &Options) -> Result<win::Account> {
    let owner = match &options.owner {
        Some(name) => win::lookup_account(name)?,
        None => win::current_user()?,
    };
    if !owner.sid.starts_with("S-1-5-21-") {
        return Err(
            "Run setup as the Windows user who owns the files, or pass --owner COMPUTER\\name."
                .into(),
        );
    }
    Ok(owner)
}

/// Present from before the first change until the installation is usable, so
/// the next run can tell an interrupted one from a vault in use. Only
/// administrators can write it.
const UNFINISHED_KEY: &str = "SOFTWARE\\MexasafeSetup";
pub(crate) const UNFINISHED_DACL: &str = "O:BAD:P(A;;KA;;;SY)(A;;KA;;;BA)";

/// Call before the service can hold anything that exists nowhere else.
pub(crate) fn finished() -> Result<()> {
    win::delete_tree(UNFINISHED_KEY)
}

pub(crate) fn is_unfinished() -> bool {
    matches!(win::open_key(UNFINISHED_KEY, false), Ok(Some(_)))
}

/// Remove what an interrupted setup or restore left behind.
fn discard_unfinished(data: &str) -> Result<()> {
    use windows_sys::Win32::System::Services::SERVICE_STOPPED;

    let Some(marker) = win::open_key(UNFINISHED_KEY, false)? else {
        return Ok(());
    };
    marker.assert_sddl(UNFINISHED_DACL, "unfinished setup record")?;
    drop(marker);
    if win::service_state(install::SERVICE)?.is_some_and(|(state, _, _)| state != SERVICE_STOPPED) {
        return Err("The earlier setup is still working. Wait for it to finish, or restart the computer, then run setup again.".into());
    }
    println!("Removing the unfinished installation ...");
    install::remove_unfinished()?;
    win::remove_tree(data)?;
    win::delete_local_user(ACCOUNT)?;
    finished()
}

pub fn run(options: &Options, payload: &[(&str, &[u8])]) -> Result<()> {
    run_with(options, payload, None)
}

/// With `restore`, install around those identifiers and provision only the
/// workspace: the ledger and collection come from the backup (ADR 0818).
pub(crate) fn run_with(
    options: &Options,
    payload: &[(&str, &[u8])],
    restore: Option<Ids>,
) -> Result<()> {
    let restoring = restore.is_some();
    if !win::is_elevated() {
        return Err("Run mexasafe-setup from an elevated (administrator) prompt.".into());
    }
    // Check prerequisites before changing anything.
    crate::prereq::ensure_winfsp()?;
    let owner = owner(options)?;
    let installed = format!("{}\\Mexasafe", win::program_files()?);
    let layout = Layout {
        data: format!("{}\\Mexasafe", win::program_data()?),
    };
    discard_unfinished(&layout.data)?;
    if Path::new(&layout.data).exists() {
        return Err(format!(
            "{} already exists. Mexasafe keeps vault data after uninstall; reactivating it is not supported by this installer yet.",
            layout.data
        ));
    }
    let (explorer, explorer_signer) = default_protected_program()?;

    let password = win::new_password()?;
    let computer = std::env::var("COMPUTERNAME").map_err(|_| "COMPUTERNAME is not set.")?;
    let account_name = format!("{computer}\\{ACCOUNT}");
    // The record lets a later run delete all of this, so write it only when
    // nothing from an earlier installation exists.
    if win::service_exists(install::SERVICE)?
        || win::open_key(install::DISCOVERY_KEY, false)?.is_some()
    {
        return Err("Existing Mexasafe installation requires a maintenance workflow.".into());
    }
    if win::lookup_account(&account_name).is_err() {
        win::create_key(UNFINISHED_KEY, Some(UNFINISHED_DACL))?
            .0
            .flush();
    }
    if !win::create_local_user(
        ACCOUNT,
        &password,
        "Runs the Mexasafe service. Do not sign in with it.",
    )? {
        return Err(format!(
            "The account {account_name} already exists from an earlier installation. Its password is not known to setup and resetting it would lose its protected keys. Remove it with `net user {ACCOUNT} /delete` if no vault data is kept, then run setup again."
        ));
    }
    let outcome = (|| {
        let mut account = win::lookup_account(&account_name)?;
        win::grant_rights(&mut account.sid_bytes, &RIGHTS)?;
        win::grant_rights(&mut account.sid_bytes, &DENIED)?;

        win::create_directory(&layout.data, &data_dacl(&account.sid))?;
        let created = (|| {
            win::create_directory(&layout.mounts(), &mount_dacl(&account.sid))?;
            let ids = match restore {
                Some(ids) => ids,
                None => Ids::random()?,
            };
            let policy = phase_one_policy(
                &ids,
                &installed,
                &layout,
                &owner.sid,
                &explorer,
                explorer_signer,
            );
            install::install(
                &install::Options {
                    account: account_name.clone(),
                    password: password.clone(),
                    record: policy.into_bytes(),
                    signer_sha256: options.signer_sha256,
                    expected_version: options.expected_version.clone(),
                },
                payload,
            )?;
            Ok::<_, String>(ids)
        })();
        if created.is_err() {
            let _ = std::fs::remove_dir_all(&layout.data);
        }
        created
    })();
    let ids = match outcome {
        Ok(ids) => ids,
        Err(error) => {
            match win::delete_local_user(ACCOUNT) {
                Err(cleanup) => eprintln!("warning: rollback: {cleanup}"),
                Ok(()) if !Path::new(&layout.data).exists() => finished()?,
                Ok(()) => {}
            }
            return Err(error);
        }
    };

    // Storage provisioning runs once under the service account (service stopped).
    let vault = manifest::hex(&ids.vault);
    let mut steps: Vec<Vec<String>> = vec![
        vec!["provision-workspace".into()],
        vec!["provision-ledger".into(), vault.clone()],
        vec![
            "provision-collection".into(),
            vault,
            manifest::hex(&ids.collection),
            manifest::hex(&ids.generation),
        ],
        vec!["verify-installation".into()],
    ];
    if restoring {
        steps.drain(1..3);
    }
    for step in &steps {
        println!("{} ...", step[0]);
        maintenance::run(step, Duration::from_secs(300)).map_err(|e| {
            format!("{e}\nMexasafe is not ready. Run setup again: it removes this unfinished installation and starts over.")
        })?;
    }
    let (key, _) = win::create_key(install::POLICY_KEY, None)?;
    key.set_binary("SetupGeneration", &ids.generation)?;
    key.flush();
    // A restore is unfinished until the vault is back.
    if !restoring {
        finished()?;
    }
    Ok(())
}

fn default_protected_program() -> Result<(String, [u8; 32])> {
    let explorer = Path::new(&win::system_windows_directory()?).join("explorer.exe");
    let signer = win::authenticode_signer(&explorer)?;
    let path = explorer
        .into_os_string()
        .into_string()
        .map_err(|_| "The Explorer executable path is not valid Unicode.")?;
    Ok((path, signer))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn phase_one_policy_passes_the_installer_checks() {
        let ids = Ids {
            prompt: [2; 16],
            principal: [3; 16],
            vault: [4; 16],
            collection: [5; 16],
            generation: [9; 16],
        };
        let installed = "C:\\Program Files\\Mexasafe";
        let layout = Layout {
            data: "C:\\ProgramData\\Mexasafe".into(),
        };
        let explorer = r"C:\Windows\explorer.exe";
        let text = phase_one_policy(
            &ids,
            installed,
            &layout,
            "S-1-5-21-1-2-3-1001",
            explorer,
            [6; 32],
        );
        let policy = crate::policy::Policy::parse(text.as_bytes()).unwrap();
        assert!(policy.check_images(installed).is_ok());
        assert!(policy.uses_winfsp() && !policy.uses_companion());
        assert!(text.contains(&format!("vault\t{}\t", "04".repeat(16))));
        assert_eq!(
            policy.rows("protected-folder-program").collect::<Vec<_>>(),
            [vec![explorer, &"06".repeat(32)]],
        );
        assert!(!text.contains("enrollment"));
    }

    #[test]
    #[ignore = "requires the signed Windows Explorer executable"]
    fn default_program_uses_the_system_explorer_and_a_trusted_signer() {
        let (path, signer) = default_protected_program().unwrap();
        assert!(Path::new(&path).is_absolute());
        assert_eq!(Path::new(&path).file_name().unwrap(), "explorer.exe");
        assert_ne!(signer, [0; 32]);
    }

    #[test]
    fn passwords_mix_every_class() {
        let password = win::new_password().unwrap();
        assert_eq!(password.len(), 40);
        for class in [
            char::is_ascii_uppercase,
            char::is_ascii_lowercase,
            char::is_ascii_digit,
            char::is_ascii_punctuation,
        ] {
            assert!(password.chars().any(|c| class(&c)));
        }
    }
}
