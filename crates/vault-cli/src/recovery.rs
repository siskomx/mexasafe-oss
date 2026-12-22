use std::path::Path;

use vault_protocol::VaultId;

#[cfg(windows)]
use vault_cli::recovery_requests::{self, Scope};
#[cfg(windows)]
use vault_protocol::broker::recovery::State;

#[cfg(windows)]
pub(super) fn run(vault: VaultId, lost: [u8; 16], path: &Path) -> Result<(), &'static str> {
    let outcome = recovery_requests::replace(Scope { vault, lost }, read_material(path)?, || {
        println!("Complete the security-key prompts to replace the lost key.");
    })?;
    replacement_result(outcome)
}

#[cfg(windows)]
fn replacement_result(outcome: State) -> Result<(), &'static str> {
    match outcome {
        State::Replaced | State::ReplacementRecord(_) => Ok(()),
        State::Declined => Err("Replacement was declined. The lost credential remains locked."),
        State::Failed => Err(
            "Recovery failed. The lost credential may already be locked. If it was replaced before, recover-status prints the ID of the current key to recover.",
        ),
        State::MaterialRejected => Err(
            "The service could not verify the recovery package with the supplied unlock key for this credential.",
        ),
        State::UnsupportedKeyApi => Err(
            "Windows security-key support is unavailable. This recovery attempt stopped before revocation.",
        ),
        State::ReplacementInterrupted => Err(
            "Replacement was interrupted after the lost key was locked. Run recover-status before retrying.",
        ),
        _ => {
            Err("The service could not confirm whether recovery was committed. Run recover-status.")
        }
    }
}

#[cfg(all(windows, test))]
#[test]
fn replacement_result_accepts_the_committed_record_only_on_success() {
    assert!(replacement_result(State::ReplacementRecord([1; 16])).is_ok());
    assert!(replacement_result(State::Replaced).is_ok());
    assert!(replacement_result(State::Locked).is_err());
    assert!(replacement_result(State::Unconfirmed).is_err());
}

#[cfg(windows)]
pub(super) fn inspect(vault: VaultId, lost: [u8; 16]) -> Result<String, &'static str> {
    match recovery_requests::inspect(Scope { vault, lost })? {
        State::Unrevoked => Ok("The credential has not been revoked.".into()),
        State::Locked => Ok("The credential is locked and has no committed replacement.".into()),
        State::ReplacementRecord(record) => Ok(format!(
            "Replacement committed. Credential record {:032x}.",
            u128::from_be_bytes(record)
        )),
        _ => Err("The service could not confirm the credential state."),
    }
}

#[cfg(windows)]
pub(super) use vault_cli::offline_material::OfflineMaterial;

#[cfg(windows)]
pub(super) fn read_material(path: &Path) -> Result<OfflineMaterial, &'static str> {
    use std::{
        fs::File,
        io::{self, IsTerminal},
        os::windows::io::AsHandle,
    };
    use vault_cli::offline_material::{read_package, read_redirected_unlock};

    let stdin = io::stdin();
    if stdin.is_terminal() {
        return Err("Redirect the separately held binary unlock key into standard input.");
    }
    let package = read_package(path)?;
    let handle = stdin
        .as_handle()
        .try_clone_to_owned()
        .map_err(|_| "Could not open the redirected unlock key.")?;
    let unlock_key = read_redirected_unlock(File::from(handle))?;
    Ok(OfflineMaterial {
        package,
        unlock_key,
    })
}

#[cfg(not(windows))]
pub(super) fn run(_vault: VaultId, _lost: [u8; 16], _path: &Path) -> Result<(), &'static str> {
    Err("Hardware-key recovery requires the installed Mexasafe Windows service.")
}

#[cfg(not(windows))]
pub(super) fn inspect(_vault: VaultId, _lost: [u8; 16]) -> Result<String, &'static str> {
    Err("Recovery status requires the installed Mexasafe Windows service.")
}
