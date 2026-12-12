use std::process::ExitCode;
use vault_protocol::broker::delete;
use vault_protocol::broker::restore::Request;

#[cfg(windows)]
pub(super) fn run(request: Request) -> ExitCode {
    report(
        vault_cli::restore_requests::exchange(request),
        "Restore",
        "restore-file-status",
    )
}

#[cfg(windows)]
pub(super) fn run_delete(request: delete::Request) -> ExitCode {
    report(
        vault_cli::restore_requests::exchange_delete(request),
        "Deletion",
        "delete-file-status",
    )
}

#[cfg(windows)]
fn report(
    receipt: Result<vault_cli::restore_requests::Receipt, &'static str>,
    operation: &str,
    status_command: &str,
) -> ExitCode {
    use vault_cli::restore_requests::Receipt;
    use vault_protocol::broker::restore::State;
    let Receipt { ticket, state } = match receipt {
        Ok(receipt) => receipt,
        Err(error) => {
            eprintln!("{error}");
            return ExitCode::FAILURE;
        }
    };
    let ticket_code = u128::from_be_bytes(ticket.0);
    match state {
        State::Pending(_) => {
            println!(
                "{operation} pending. Review the hardware prompt and check with vault-cli {status_command} {ticket_code:032x}."
            );
            ExitCode::from(3)
        }
        State::Committed(version) => {
            println!(
                "{operation} committed for version {:032x}.",
                u128::from_be_bytes(version.0)
            );
            ExitCode::SUCCESS
        }
        State::Declined => {
            eprintln!("{operation} approval ended before publication.");
            ExitCode::FAILURE
        }
        State::Failed => {
            eprintln!("{operation} failed.");
            ExitCode::FAILURE
        }
        State::Unconfirmed => {
            eprintln!(
                "{operation} outcome unconfirmed. Check vault-cli {status_command} {ticket_code:032x} before retrying."
            );
            ExitCode::from(4)
        }
    }
}

#[cfg(not(windows))]
pub(super) fn run(_request: Request) -> ExitCode {
    eprintln!("File restore requires the installed Mexasafe Windows service.");
    ExitCode::FAILURE
}

#[cfg(not(windows))]
pub(super) fn run_delete(_request: delete::Request) -> ExitCode {
    eprintln!("File deletion requires the installed Mexasafe Windows service.");
    ExitCode::FAILURE
}
