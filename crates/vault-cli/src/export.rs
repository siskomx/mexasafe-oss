//! Submit or observe a one-use export through the installed machine broker.

use std::process::ExitCode;

use vault_protocol::broker::export::Request;

#[cfg(windows)]
pub(super) fn run(request: Request<'_>) -> ExitCode {
    use vault_protocol::broker::export::State;

    let receipt = match vault_cli::request_export(request) {
        Ok(receipt) => receipt,
        Err(reason) => {
            eprintln!("{reason}");
            return ExitCode::FAILURE;
        }
    };
    let ticket_label = format!("{:032x}", u128::from_be_bytes(receipt.ticket.0));
    let vault = match request {
        Request::Start(start) => Some(start.vault),
        Request::VaultStatus { vault, .. } => Some(vault),
        Request::Status(_) => None,
    };
    let status_command = match vault {
        Some(vault) => format!(
            "vault-cli export-status {ticket_label} --vault {:032x}",
            u128::from_be_bytes(vault.0)
        ),
        None => format!("vault-cli export-status {ticket_label}"),
    };
    match receipt.state {
        State::Pending => {
            println!("Export pending. Review the separate hardware approval prompt.");
            println!("Run {status_command}");
            ExitCode::from(3)
        }
        State::Exported => {
            println!("The service confirmed export. The copy is outside vault protection.");
            ExitCode::SUCCESS
        }
        State::Declined => {
            eprintln!("The export did not receive approval.");
            ExitCode::FAILURE
        }
        State::Failed => {
            eprintln!("The service could not complete the export.");
            ExitCode::FAILURE
        }
        State::Unconfirmed => {
            eprintln!("Export outcome unconfirmed for ticket {ticket_label}.");
            if matches!(request, Request::Start(_)) {
                eprintln!("Run {status_command} to check the original request.");
            }
            ExitCode::from(4)
        }
    }
}

#[cfg(not(windows))]
pub(super) fn run(_: Request<'_>) -> ExitCode {
    eprintln!("Protected export requires the installed Windows service.");
    ExitCode::FAILURE
}
