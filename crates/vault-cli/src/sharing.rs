//! Submit sharing management requests to the installed broker.

use vault_protocol::broker::share::Request;

#[cfg(windows)]
pub(super) fn run(request: Request) -> Result<(), &'static str> {
    use vault_cli::sharing_requests::{Receipt, exchange};
    use vault_protocol::broker::share::State;

    let Receipt { ticket, state } = exchange(request)?;
    let text = format!("{:032x}", u128::from_be_bytes(ticket.0));
    match state {
        State::Invited(_) => {
            println!(
                "Waiting for the configured recipient. Ticket {text} expires 60 seconds after creation."
            );
            Ok(())
        }
        State::Pending(_) => {
            println!("Waiting for approval. Check progress with vault-cli share-status {text}.");
            Ok(())
        }
        State::Shared => {
            println!("Shared. The recipient can request a separate protected open.");
            Ok(())
        }
        State::Offered => {
            println!(
                "Protected access offered. The recipient can accept it with their security key set up in Mexasafe."
            );
            Ok(())
        }
        State::Reinstated => {
            println!(
                "Hosted eligibility restored. The recipient can request a new view under their current grants."
            );
            Ok(())
        }
        State::Removed => {
            println!("The recipient’s access to this file was removed.");
            Ok(())
        }
        State::Declined => Err("A participant declined sharing."),
        State::Failed => Err("The sharing invitation expired or the ceremony failed."),
        State::Unconfirmed => {
            eprintln!("Check the request with vault-cli share-status {text} before trying again.");
            Err("The Mexasafe service could not confirm the sharing result.")
        }
    }
}

#[cfg(not(windows))]
pub(super) fn run(_request: Request) -> Result<(), &'static str> {
    Err("Sharing management requires the installed Mexasafe Windows service.")
}
