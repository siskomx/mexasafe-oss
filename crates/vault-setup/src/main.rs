//! `mexasafe-setup`: the single signed Mexasafe installer (ADR 0800).
mod manifest;
mod policy;
mod records;
#[cfg(windows)]
mod yubico;

#[cfg(windows)]
#[allow(unsafe_code)]
mod win;
#[cfg(windows)]
#[allow(unsafe_code)]
mod wizard;

#[cfg(windows)]
mod configure;
#[cfg(windows)]
mod install;
#[cfg(windows)]
mod maintenance;
#[cfg(windows)]
mod prereq;
#[cfg(windows)]
mod repair;
#[cfg(windows)]
mod restore;
#[cfg(windows)]
mod setup;
#[cfg(windows)]
mod uninstall;
#[cfg(windows)]
mod update;

mod payload {
    include!(concat!(env!("OUT_DIR"), "/payload.rs"));
}

const USAGE: &str = "\
mexasafe-setup wizard
mexasafe-setup info
mexasafe-setup setup [--owner <COMPUTER\\name>] [--signer-sha256 <hex>] [--expected-version <x.y.z>]
                     [--recovery-key <X:\\path> --recovery-package <Y:\\path> [--key-aaguid <hex>]]
mexasafe-setup restore --backup <copy folder> [--check <X:\\Mexasafe-backup-check.txt>] [--protected-folder <folder>]
                       [--owner <COMPUTER\\name>] [--signer-sha256 <hex>] [--expected-version <x.y.z>]
mexasafe-setup configure --recovery-key <X:\\path> --recovery-package <Y:\\path> [--protected-folder <folder>] [--key-aaguid <hex>]
mexasafe-setup install --service-account <COMPUTER\\name> --policy <file> --policy-sha256 <hex>
                       [--signer-sha256 <hex>] [--expected-version <x.y.z>] [--password-stdin]
mexasafe-setup maintain provision-workspace | verify-installation
mexasafe-setup maintain provision-ledger <vault-id>
mexasafe-setup maintain provision-collection <vault-id> <collection-id> <key-generation-id>
mexasafe-setup maintain configure-vault-backup <policy-file> <policy-sha256>
mexasafe-setup maintain backup-vault <vault-id>
mexasafe-setup maintain verify-vault-backup <vault-id>
mexasafe-setup maintain restore-vault <vault-id>
mexasafe-setup maintain promote-restored-vault <vault-id> <policy-file> <policy-sha256>
mexasafe-setup repair [--signer-sha256 <hex>]
mexasafe-setup update [--signer-sha256 <hex>] [--installed-signer-sha256 <hex>]
mexasafe-setup update --cancel [--signer-sha256 <hex>] [--installed-signer-sha256 <hex>]
mexasafe-setup uninstall [--manifest-sha256 <hex>]

Run setup, install, repair and uninstall from an elevated prompt. repair
replaces damaged or missing program files with this release's signed copy;
the service restarts, so open protected folders lock. update installs this
newer release over the installed one; run it again to resume an interrupted
update, or with --cancel to return to the original release before it commits. setup creates the
MexasafeService account, the data folders and the policy, then installs and
provisions; with recovery paths it also runs configure. configure adds the
security key, recovery package, the Mexasafe folder and Word and Excel, then
starts the service. setup installs the included WinFsp when it is missing.
A test-signed build first trusts its own certificate on this PC, only when
--signer-sha256 names it, and uninstall removes that trust. The install service account password is
read from the console (or the first line of standard input with --password-stdin).";

fn embedded_manifest() -> Option<&'static [u8]> {
    payload::PAYLOAD
        .iter()
        .find(|(name, _)| *name == manifest::MANIFEST)
        .map(|(_, bytes)| *bytes)
}

fn options(args: &[String]) -> Result<std::collections::HashMap<String, String>, String> {
    let mut map = std::collections::HashMap::new();
    let mut iter = args.iter();
    while let Some(flag) = iter.next() {
        let Some(name) = flag.strip_prefix("--") else {
            return Err(format!("Unexpected argument: {flag}"));
        };
        if name == "password-stdin" || name == "cancel" {
            map.insert(name.to_owned(), String::new());
            continue;
        }
        let value = iter
            .next()
            .ok_or_else(|| format!("--{name} needs a value."))?;
        if map.insert(name.to_owned(), value.clone()).is_some() {
            return Err(format!("--{name} was given twice."));
        }
    }
    Ok(map)
}

/// Windows PowerShell pipes text to a native program with a UTF-8 byte order
/// mark and a CRLF; neither is part of the password.
fn stdin_password(line: &str) -> String {
    line.strip_prefix('\u{feff}')
        .unwrap_or(line)
        .trim_end_matches(['\r', '\n'])
        .to_owned()
}

#[cfg(test)]
#[test]
fn stdin_password_drops_the_bom_and_line_end() {
    assert_eq!(stdin_password("\u{feff}Aa1!x\r\n"), "Aa1!x");
    assert_eq!(stdin_password("p w\n"), "p w");
}

fn hex_option(
    map: &std::collections::HashMap<String, String>,
    name: &str,
) -> Result<Option<[u8; 32]>, String> {
    map.get(name)
        .map(|value| {
            manifest::parse_hex32(value)
                .ok_or_else(|| format!("--{name} must be 64 hexadecimal digits."))
        })
        .transpose()
}

#[cfg(windows)]
fn run(args: &[String]) -> Result<(), String> {
    use sha2::{Digest, Sha256};

    let (command, rest) = args.split_first().ok_or(USAGE)?;
    if command == "maintain" {
        maintenance::run(rest, maintenance::NO_LIMIT)?;
        println!("Done.");
        return Ok(());
    }
    let map = options(rest)?;
    let allowed: &[&str] = match command.as_str() {
        "info" => &[],
        "install" => &[
            "service-account",
            "policy",
            "policy-sha256",
            "signer-sha256",
            "expected-version",
            "password-stdin",
        ],
        "setup" => &[
            "owner",
            "signer-sha256",
            "expected-version",
            "recovery-key",
            "recovery-package",
            "key-aaguid",
            "protected-folder",
        ],
        "restore" => &[
            "backup",
            "check",
            "protected-folder",
            "owner",
            "signer-sha256",
            "expected-version",
        ],
        "configure" => &[
            "recovery-key",
            "recovery-package",
            "key-aaguid",
            "protected-folder",
        ],
        "repair" => &["signer-sha256"],
        "update" => &["signer-sha256", "installed-signer-sha256", "cancel"],
        "uninstall" => &["manifest-sha256"],
        _ => return Err(USAGE.into()),
    };
    if let Some(unknown) = map.keys().find(|key| !allowed.contains(&key.as_str())) {
        return Err(format!("Unknown option --{unknown}.\n\n{USAGE}"));
    }
    let manifest_hash = embedded_manifest().map(|bytes| <[u8; 32]>::from(Sha256::digest(bytes)));
    // A test build trusts its own signer first, so Windows accepts this
    // release's signatures, but only under the operator's pin (ADR 0819).
    let trusted = matches!(
        command.as_str(),
        "install" | "setup" | "restore" | "repair" | "update"
    ) && prereq::trust_test_signer(hex_option(&map, "signer-sha256")?)?;
    let outcome = execute(command, &map, manifest_hash);
    // Without an installation, no later uninstall would end that trust.
    if outcome.is_err()
        && (trusted || command == "uninstall")
        && !win::service_exists(install::SERVICE).unwrap_or(true)
        && let Err(error) = prereq::forget_test_signers(false)
    {
        eprintln!("warning: {error}");
    }
    outcome
}

#[cfg(windows)]
fn execute(
    command: &str,
    map: &std::collections::HashMap<String, String>,
    manifest_hash: Option<[u8; 32]>,
) -> Result<(), String> {
    match command {
        "info" => {
            let bytes = embedded_manifest().ok_or("This build carries no release payload.")?;
            let parsed = manifest::parse(bytes)?;
            println!("Version: {}", parsed.version);
            println!("Architecture: {}", parsed.architecture);
            println!(
                "ManifestSha256: {}",
                manifest::hex(&manifest_hash.unwrap_or_default())
            );
            let own = std::env::current_exe().map_err(|e| e.to_string())?;
            match win::authenticode_signer(&own) {
                Ok(signer) => println!("SignerSha256: {}", manifest::hex(&signer)),
                Err(error) => println!("Signature: {error}"),
            }
            if let Some(signer) = prereq::test_signer() {
                println!("TestSignerSha256: {}", manifest::hex(&signer));
            }
            println!(
                "WinFsp installer: {}",
                if payload::WINFSP_MSI.is_some() {
                    "included"
                } else {
                    "not included"
                }
            );
            Ok(())
        }
        "install" => {
            let required = |name: &str| {
                map.get(name)
                    .cloned()
                    .ok_or_else(|| format!("--{name} is required.\n\n{USAGE}"))
            };
            let account = required("service-account")?;
            let policy_path = required("policy")?;
            let policy_sha256 = hex_option(map, "policy-sha256")?
                .ok_or_else(|| format!("--policy-sha256 is required.\n\n{USAGE}"))?;
            let expected_version = map.get("expected-version").cloned();
            if expected_version
                .as_ref()
                .is_some_and(|v| !manifest::is_version(v))
            {
                return Err("--expected-version must look like 1.2.3.".into());
            }
            let password = if map.contains_key("password-stdin") {
                let mut line = String::new();
                std::io::stdin()
                    .read_line(&mut line)
                    .map_err(|e| e.to_string())?;
                stdin_password(&line)
            } else {
                win::read_secret(&format!("Password for {account}: "))?
            };
            install::install(
                &install::Options {
                    account,
                    password,
                    record: install::read_policy(&policy_path, policy_sha256)?,
                    signer_sha256: hex_option(map, "signer-sha256")?,
                    expected_version,
                },
                payload::PAYLOAD,
            )?;
            println!(
                "Mexasafe is installed. The service is stopped and set to manual start; provision storage before starting it."
            );
            Ok(())
        }
        "setup" => {
            let configure = configure_options(map)?;
            let expected_version = map.get("expected-version").cloned();
            if expected_version
                .as_ref()
                .is_some_and(|v| !manifest::is_version(v))
            {
                return Err("--expected-version must look like 1.2.3.".into());
            }
            if let Some(options) = &configure {
                configure::check_locations(options)?;
            }
            setup::run(
                &setup::Options {
                    owner: map.get("owner").cloned(),
                    signer_sha256: hex_option(map, "signer-sha256")?,
                    expected_version,
                },
                payload::PAYLOAD,
            )?;
            println!("Mexasafe is installed and its storage is provisioned.");
            match configure {
                Some(options) => configure::run(&options).map_err(|error| {
                    format!("{error}\nMexasafe is installed but not configured. Correct the problem and run `mexasafe-setup configure` with the same options, or run the guided setup again.")
                }),
                None => {
                    println!("Run configure with recovery paths to add the key, folder and apps.");
                    Ok(())
                }
            }
        }
        "restore" => restore::run(
            &restore::Options {
                backup: map
                    .get("backup")
                    .cloned()
                    .ok_or_else(|| format!("--backup is required.\n\n{USAGE}"))?,
                check: map.get("check").cloned(),
                protected_folder: map.get("protected-folder").cloned(),
                setup: setup::Options {
                    owner: map.get("owner").cloned(),
                    signer_sha256: hex_option(map, "signer-sha256")?,
                    expected_version: match map.get("expected-version") {
                        Some(v) if !manifest::is_version(v) => {
                            return Err("--expected-version must look like 1.2.3.".into());
                        }
                        v => v.cloned(),
                    },
                },
            },
            payload::PAYLOAD,
        ),
        "configure" => configure::run(
            &configure_options(map)?
                .ok_or("--recovery-key and --recovery-package are required.")?,
        ),
        "repair" => {
            repair::repair(
                &repair::Options {
                    signer_sha256: hex_option(map, "signer-sha256")?,
                },
                payload::PAYLOAD,
            )?;
            println!("Mexasafe was repaired from the signed release.");
            Ok(())
        }
        "update" => {
            let outcome = update::update(
                &update::Options {
                    signer_sha256: hex_option(map, "signer-sha256")?,
                    installed_signer_sha256: hex_option(map, "installed-signer-sha256")?,
                    cancel: map.contains_key("cancel"),
                },
                payload::PAYLOAD,
            )?;
            match outcome {
                update::Outcome::Installed { version, restarted } => {
                    println!(
                        "Mexasafe {version} is installed.{}",
                        if restarted {
                            " The service was restarted."
                        } else {
                            " Start the Mexasafe service when you are ready."
                        }
                    );
                    // The release that needed an earlier signer is gone.
                    prereq::forget_test_signers(true)?;
                }
                update::Outcome::AlreadyInstalled(version) => {
                    println!(
                        "Mexasafe {version} was already installed; its registrations were checked."
                    )
                }
                update::Outcome::Cancelled(version) => {
                    println!("The update was cancelled. Mexasafe {version} is installed again.")
                }
            }
            Ok(())
        }
        "uninstall" => {
            let approved = hex_option(map, "manifest-sha256")?
                .or(manifest_hash)
                .ok_or("Supply --manifest-sha256 for the installed release.")?;
            let cleanup = uninstall::uninstall(approved)?;
            println!(
                "Mexasafe was uninstalled. Vault data, the broker policy and the service account were kept."
            );
            prereq::forget_test_signers(false)?;
            if cleanup == uninstall::Cleanup::AtRestart {
                println!(
                    "Some files were still in use. Windows removes them when you restart the computer."
                );
            }
            Ok(())
        }
        _ => unreachable!(),
    }
}

#[cfg(windows)]
fn configure_options(
    map: &std::collections::HashMap<String, String>,
) -> Result<Option<configure::Options>, String> {
    match (map.get("recovery-key"), map.get("recovery-package")) {
        (Some(key), Some(package)) => Ok(Some(configure::Options {
            recovery_key: key.clone(),
            recovery_package: package.clone(),
            aaguid: map.get("key-aaguid").cloned(),
            protected_folder: map.get("protected-folder").cloned(),
        })),
        (None, None)
            if !map.contains_key("key-aaguid") && !map.contains_key("protected-folder") =>
        {
            Ok(None)
        }
        _ => Err("Give both --recovery-key and --recovery-package.".into()),
    }
}

#[cfg(not(windows))]
fn run(_: &[String]) -> Result<(), String> {
    Err("mexasafe-setup runs on Windows.".into())
}

fn main() {
    // Setup runs elevated, often from Downloads, where any program can plant
    // a DLL. The linker flag covers only setup's own imports; this covers what
    // Windows components load later.
    #[cfg(windows)]
    if let Err(error) = win::use_system_libraries_only() {
        eprintln!("{error}");
        std::process::exit(1);
    }
    let args: Vec<String> = std::env::args().skip(1).collect();
    #[cfg(windows)]
    if args.is_empty() || args[0] == "wizard" {
        if let Err(error) = wizard::start(&args) {
            wizard::failure(&error);
            std::process::exit(1);
        }
        return;
    }
    if let Err(error) = run(&args) {
        eprintln!("{error}");
        std::process::exit(1);
    }
}
