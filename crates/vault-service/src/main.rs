use std::process::ExitCode;

#[cfg(windows)]
#[allow(unsafe_code)]
mod offline_recovery_ui;

#[cfg(windows)]
fn main() -> ExitCode {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if let [command] = args.as_slice()
        && command == "companion-runtime"
    {
        return match vault_service::host::companion::run() {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("Mexasafe companion runtime failed: {error}");
                ExitCode::FAILURE
            }
        };
    }
    if let [command, ticket] = args.as_slice()
        && command == "usb-presence-helper"
    {
        let Some(ticket) = parse_id(ticket) else {
            return ExitCode::FAILURE;
        };
        return match vault_service::ipc::windows::endpoint::presence::run_helper(
            vault_protocol::RequestId(ticket),
        ) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("Mexasafe USB helper failed: {error}");
                ExitCode::FAILURE
            }
        };
    }
    if let [
        command,
        ticket,
        session,
        parent,
        companion_sid,
        access_marker,
        logon_sid,
    ] = args.as_slice()
        && command == "protected-desktop-helper"
    {
        let (
            Some(ticket),
            Some(session),
            Some(parent),
            Some(companion_sid),
            Some(access_marker),
            Some(logon_sid),
        ) = (
            parse_id(ticket),
            session.to_str().and_then(|value| value.parse().ok()),
            parent.to_str().and_then(|value| value.parse().ok()),
            companion_sid.to_str(),
            access_marker.to_str(),
            logon_sid.to_str(),
        )
        else {
            return ExitCode::FAILURE;
        };
        return match vault_service::host::desktop::run_helper(
            ticket,
            session,
            parent,
            companion_sid,
            access_marker,
            logon_sid,
        ) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("Mexasafe desktop helper failed: {error}");
                ExitCode::FAILURE
            }
        };
    }
    if let [command, ticket, session, parent, logon] = args.as_slice()
        && command == "protected-desktop-recovery"
    {
        let (Some(ticket), Some(session), Some(parent), Some(logon)) = (
            parse_id(ticket),
            session.to_str().and_then(|value| value.parse().ok()),
            parent.to_str().and_then(|value| value.parse().ok()),
            logon.to_str(),
        ) else {
            return ExitCode::FAILURE;
        };
        return match vault_service::host::desktop::run_recovery(ticket, session, parent, logon) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("Mexasafe desktop recovery failed: {error}");
                ExitCode::FAILURE
            }
        };
    }
    if let [command] = args.as_slice()
        && command == "offline-recovery-ui"
    {
        return offline_recovery_ui::run();
    }
    if !args.is_empty() {
        return offline_recovery(&args);
    }
    match vault_service::host::run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("Mexasafe service failed: {error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(windows)]
fn offline_recovery(args: &[std::ffi::OsString]) -> ExitCode {
    use vault_core::{
        policy::PrincipalId,
        storage::envelope::{RecipientIdentity, RecipientKind},
    };
    use vault_protocol::VaultId;
    use vault_service::auth::recovery_media;

    if let [command, slot] = args
        && command == "provision-replica-signer"
    {
        let Some(slot) = parse_id(slot) else {
            eprintln!("Specify a fresh nonzero replica signer slot.");
            return ExitCode::FAILURE;
        };
        return match vault_service::auth::ledger::vault_backup::replica::provision_replica_signer(
            slot,
        ) {
            Ok(public) => {
                let point = public.to_sec1_point(true);
                for byte in point.as_bytes() {
                    print!("{byte:02x}");
                }
                println!();
                ExitCode::SUCCESS
            }
            Err(error) => {
                eprintln!("Mexasafe replica signer provisioning failed: {error}");
                ExitCode::FAILURE
            }
        };
    }
    if let [command, check, copy, checkpoint, expected @ ..] = args
        && expected.len() <= 1
        && command == "check-backup-copy"
    {
        let checked = check_backup_copy(
            check.as_ref(),
            copy.as_ref(),
            checkpoint,
            expected.first(),
            None,
        );
        return match checked {
            Ok(()) => {
                println!("The backup copy restores completely.");
                ExitCode::SUCCESS
            }
            Err(message) => {
                eprintln!("{message}");
                ExitCode::FAILURE
            }
        };
    }
    // Setup reads this list to rebuild every folder (ADR 0823).
    if let [command, check, copy, checkpoint, scratch] = args
        && command == "list-backup-folders"
    {
        let scratch = Some(scratch.as_ref());
        let listed = check_backup_copy(check.as_ref(), copy.as_ref(), checkpoint, None, scratch);
        return match listed {
            Ok(()) => ExitCode::SUCCESS,
            Err(message) => {
                eprintln!("{message}");
                ExitCode::FAILURE
            }
        };
    }
    if let [command, slot, public, source, destination, options @ ..] = args
        && command == "pull-collection-replica"
    {
        let return_receipt = match options {
            [] => false,
            [flag] if flag == "--return-receipt" => true,
            _ => return ExitCode::FAILURE,
        };
        let Some(slot) = parse_id(slot) else {
            return ExitCode::FAILURE;
        };
        let Some(public) = parse_hex_bytes::<33>(public)
            .and_then(|key| p256::ecdsa::VerifyingKey::from_sec1_bytes(&key).ok())
        else {
            eprintln!("Specify the provisioned backup host's compressed P-256 public key.");
            return ExitCode::FAILURE;
        };
        return match vault_service::auth::ledger::vault_backup::replica::fetch_signed_replica(
            source.as_ref(),
            destination.as_ref(),
            slot,
            &public,
            return_receipt,
        ) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("Mexasafe replica pull failed: {error:?}");
                ExitCode::FAILURE
            }
        };
    }

    if let [command, vault, checkpoint, source, destination] = args
        && command == "pull-vault-backup"
    {
        use vault_service::auth::ledger::vault_backup::{Checkpoint, fetch_archive};

        let (Some(vault), Some(checkpoint)) = (parse_id(vault), parse_hex_bytes::<32>(checkpoint))
        else {
            eprintln!(
                "Specify an exact vault ID and independently retained backup manifest SHA-256."
            );
            return ExitCode::FAILURE;
        };
        return match fetch_archive(
            source.as_ref(),
            destination.as_ref(),
            VaultId(vault),
            Checkpoint(checkpoint),
        ) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("Mexasafe backup pull failed: {error:?}");
                ExitCode::FAILURE
            }
        };
    }

    if let [command, public, checkpoint, source, destination] = args
        && command == "stage-collection-replica"
    {
        let Some(public) = parse_hex_bytes::<33>(public)
            .and_then(|key| p256::ecdsa::VerifyingKey::from_sec1_bytes(&key).ok())
        else {
            eprintln!("Specify the independently provisioned signer public key.");
            return ExitCode::FAILURE;
        };
        let Some(checkpoint) = parse_hex_bytes::<32>(checkpoint) else {
            eprintln!("Specify the independently confirmed replica binding SHA-256.");
            return ExitCode::FAILURE;
        };
        return match vault_service::auth::ledger::vault_backup::replica::stage_replica_for_recovery(
            source.as_ref(),
            destination.as_ref(),
            &public,
            checkpoint,
        ) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("Mexasafe replica recovery staging failed: {error:?}");
                ExitCode::FAILURE
            }
        };
    }

    let usage = || {
        eprintln!(
            "Usage: vault-service <prepare-recovery-package|verify-recovery-package|backup-seal-material> <vault-id> <custodian-id> <recovery-record-id> <key-generation-id> <package-path> <unlock-key-path>"
        );
        eprintln!("       vault-service generate-recovery-unlock-key <unlock-key-path>");
        eprintln!("       vault-service offline-recovery-ui");
        eprintln!("       vault-service provision-replica-signer <key-slot>");
        eprintln!(
            "       vault-service pull-collection-replica <key-slot> <public-key> <source> <destination> [--return-receipt]"
        );
        eprintln!(
            "       vault-service stage-collection-replica <public-key> <confirmed-binding-sha256> <source> <destination>"
        );
        eprintln!(
            "       vault-service pull-vault-backup <vault-id> <manifest-sha256> <source> <destination>"
        );
        eprintln!(
            "       vault-service check-backup-copy <check-file> <copy> <manifest-sha256> [vault-id]"
        );
        eprintln!(
            "       vault-service list-backup-folders <check-file> <copy> <manifest-sha256> <new-directory>"
        );
        ExitCode::FAILURE
    };
    if let [command, path] = args
        && command == "generate-recovery-unlock-key"
    {
        let Some(path) = path.to_str() else {
            return usage();
        };
        return recovery_result(
            recovery_media::generate_offline_unlock_key(path),
            "The binary unlock key was written and verified. Keep it in separate offline custody.",
        );
    }
    let [
        command,
        vault,
        custodian,
        record,
        generation,
        package,
        unlock,
    ] = args
    else {
        return usage();
    };
    let (Some(vault), Some(custodian), Some(record_id), Some(key_id), Some(package), Some(unlock)) = (
        parse_id(vault),
        parse_id(custodian),
        parse_id(record),
        parse_id(generation),
        package.to_str(),
        unlock.to_str(),
    ) else {
        return usage();
    };
    let recipient = RecipientIdentity {
        vault: VaultId(vault),
        kind: RecipientKind::Recovery,
        principal: PrincipalId(custodian),
        record_id,
        key_id,
    };
    let result = match command.to_str() {
        Some("prepare-recovery-package") => {
            recovery_media::prepare_offline_package(package, unlock, recipient)
        }
        Some("verify-recovery-package") => {
            recovery_media::verify_offline_package(package, unlock, recipient)
        }
        // Setup records this output in protected service policy (ADR 0817).
        Some("backup-seal-material") => {
            match recovery_media::backup_seal_material(package, unlock, recipient) {
                Ok(seal) => {
                    let hex = |bytes: &[u8]| {
                        bytes
                            .iter()
                            .map(|byte| format!("{byte:02X}"))
                            .collect::<String>()
                    };
                    println!(
                        "{}\t{}",
                        hex(&seal.public_key()),
                        hex(seal.authentication_key())
                    );
                    return ExitCode::SUCCESS;
                }
                Err(error) => Err(error),
            }
        }
        _ => return usage(),
    };
    recovery_result(
        result,
        "Offline recovery package verified for the supplied identity.",
    )
}

#[cfg(windows)]
fn recovery_result(
    result: Result<(), vault_service::auth::recovery_media::Error>,
    success: &str,
) -> ExitCode {
    match result {
        Ok(()) => {
            println!("{success}");
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("{}", recovery_error(&error));
            ExitCode::FAILURE
        }
    }
}

#[cfg(windows)]
fn recovery_error(error: &vault_service::auth::recovery_media::Error) -> &'static str {
    use vault_service::auth::recovery_media::Error;
    match error {
        Error::InvalidPath => {
            "Use regular local files on mounted custody volumes. Use separate volumes for the package and unlock key."
        }
        Error::InvalidLength => "The package or separate binary unlock key has an invalid length.",
        Error::UntrustedFile => {
            "The selected media file could not meet the required file or access checks."
        }
        Error::Io(_) => {
            "Could not read or publish recovery material. Check the media and whether the destination already exists."
        }
        Error::Envelope(_) | Error::ReadbackMismatch => {
            "The offline recovery material could not be verified."
        }
    }
}

#[cfg(windows)]
/// Restore a user's backup copy into a temporary folder with the recovery
/// drive, then delete it (ADR 0817). Runs as the signed-in user, who owns the
/// copy and the recovery files; nothing is installed or activated.
///
/// With `list_in`, only list the folders. Setup runs that as an administrator,
/// so it names a new path that the user's other programs cannot change.
fn check_backup_copy(
    check: &std::path::Path,
    copy: &std::path::Path,
    checkpoint: &std::ffi::OsStr,
    expected: Option<&std::ffi::OsString>,
    list_in: Option<&std::path::Path>,
) -> Result<(), &'static str> {
    use vault_core::{
        policy::PrincipalId,
        storage::envelope::{RecipientIdentity, RecipientKind},
    };
    use vault_protocol::{VaultId, broker::recovery::locate_file};
    use vault_service::auth::{
        ledger::vault_backup::{Checkpoint, RestoreReview, backup_folders, stage_restore},
        recovery_media,
    };

    const UNREADABLE: &str = "The backup check file on the recovery drive could not be read.";
    let checkpoint = parse_hex_bytes::<32>(checkpoint).ok_or("The checkpoint is not valid.")?;
    let text = std::fs::read_to_string(check).map_err(|_| UNREADABLE)?;
    let mut lines = text.lines();
    // Version 2 adds restore identifiers after these lines (ADR 0818).
    if !matches!(
        lines.next(),
        Some("MexasafeBackupCheck\t1" | "MexasafeBackupCheck\t2")
    ) {
        return Err(UNREADABLE);
    }
    let vault = lines
        .next()
        .and_then(|line| line.strip_prefix("vault\t"))
        .and_then(|id| parse_id(id.as_ref()))
        .map(VaultId)
        .ok_or(UNREADABLE)?;
    if expected.is_some_and(|id| parse_id(id) != Some(vault.0)) {
        return Err("The recovery drive does not match the selected vault.");
    }
    let mut open = |name: &str| {
        let line = lines.next().ok_or(UNREADABLE)?;
        let [label, principal, record, generation, package, unlock] =
            line.split('\t').collect::<Vec<_>>()[..]
        else {
            return Err(UNREADABLE);
        };
        let id = |value: &str| parse_id(value.as_ref()).ok_or(UNREADABLE);
        if label != name {
            return Err(UNREADABLE);
        }
        let recipient = RecipientIdentity {
            vault,
            kind: RecipientKind::Recovery,
            principal: PrincipalId(id(principal)?),
            record_id: id(record)?,
            key_id: id(generation)?,
        };
        let exists = |path: &str| std::path::Path::new(path).is_file();
        let package = locate_file(package, None, exists)?;
        let unlock = locate_file(unlock, check.to_str(), exists)?;
        recovery_media::open_offline_package(&package, &unlock, recipient)
            .map_err(|_| "Plug in your recovery drive. Its keys could not be opened.")
    };
    let custodian = open("custodian")?;
    let recovery = open("recovery")?;
    if let Some(staging) = list_in {
        let folders = backup_folders(
            copy,
            staging,
            vault,
            custodian.recipient_key(),
            Checkpoint(checkpoint),
        );
        let hex = |id: &[u8; 16]| {
            id.iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>()
        };
        for folder in folders.map_err(|_| "The folders in the backup copy could not be read.")? {
            println!(
                "{}\t{}\t{}\t{}\t{}",
                hex(&folder.collection),
                hex(&folder.key_id),
                hex(&folder.anchor),
                if folder.mounted { "mounted" } else { "stopped" },
                folder.path,
            );
        }
        return Ok(());
    }
    let staging =
        std::env::temp_dir().join(format!("mexasafe-backup-check-{}", std::process::id()));
    let result = stage_restore(
        copy,
        &staging,
        vault,
        custodian.recipient_key(),
        &RestoreReview::new(Checkpoint(checkpoint)),
        |_| Some(recovery.recipient_key()),
    );
    let _ = std::fs::remove_dir_all(&staging);
    result.map_err(|_| "The backup copy did not restore. Make a new backup and check it again.")
}

#[cfg(windows)]
fn parse_id(argument: &std::ffi::OsStr) -> Option<[u8; 16]> {
    parse_hex_bytes(argument)
}

#[cfg(windows)]
fn parse_hex_bytes<const N: usize>(argument: &std::ffi::OsStr) -> Option<[u8; N]> {
    let text = argument.to_str()?.as_bytes();
    if text.len() != N * 2 {
        return None;
    }
    let mut id = [0; N];
    for (part, byte) in text.chunks_exact(2).zip(&mut id) {
        let high = char::from(part[0]).to_digit(16)? as u8;
        let low = char::from(part[1]).to_digit(16)? as u8;
        *byte = (high << 4) | low;
    }
    (id != [0; N]).then_some(id)
}

#[cfg(not(windows))]
fn main() -> ExitCode {
    eprintln!("The Mexasafe service runs under the Windows Service Control Manager.");
    ExitCode::FAILURE
}
