use std::{ffi::OsStr, process::ExitCode};

use vault_protocol::{
    RequestId, SessionId,
    broker::{OpenReceipt, protected_history as wire},
};

#[derive(Debug, Eq, PartialEq)]
pub(super) struct Request {
    mount: OpenReceipt,
    action: Action,
}

#[derive(Debug, Eq, PartialEq)]
enum Action {
    History(String, Option<u64>),
    Restore(String, u64, u64),
    Status(RequestId),
}

impl Request {
    fn wire(&self) -> wire::Request<'_> {
        let action = match &self.action {
            Action::History(path, before) => wire::Action::List {
                path,
                before: *before,
            },
            Action::Restore(path, current, retained) => wire::Action::Restore {
                path,
                current: *current,
                retained: *retained,
            },
            Action::Status(ticket) => wire::Action::Status(*ticket),
        };
        wire::Request {
            mount: self.mount,
            action,
        }
    }
}

pub(super) fn parse(command: &OsStr, args: &[impl AsRef<OsStr>]) -> Result<Request, &'static str> {
    let [request, session, rest @ ..] = args else {
        return Err("Supply both IDs from unlock-folder.");
    };
    let id = |value: &OsStr| {
        vault_cli::identifier(value)
            .filter(|id| *id != [0; 16])
            .ok_or("Invalid request, session or ticket ID.")
    };
    let revision = |value: &OsStr| {
        value
            .to_str()
            .and_then(|text| text.parse::<u64>().ok())
            .filter(|&value| value > 0)
            .ok_or("Invalid revision number.")
    };
    let path = |value: &OsStr| {
        value
            .to_str()
            .map(str::to_owned)
            .ok_or("The relative path must be valid Unicode.")
    };
    let mount = OpenReceipt {
        request: RequestId(id(request.as_ref())?),
        session: SessionId(id(session.as_ref())?),
    };
    let action = match (command.to_str(), rest) {
        (Some("protected-file-history"), [file]) => Action::History(path(file.as_ref())?, None),
        (Some("protected-file-history"), [file, before]) => {
            Action::History(path(file.as_ref())?, Some(revision(before.as_ref())?))
        }
        (Some("restore-protected-file"), [file, current, retained]) => Action::Restore(
            path(file.as_ref())?,
            revision(current.as_ref())?,
            revision(retained.as_ref())?,
        ),
        (Some("restore-protected-file-status"), [ticket]) => {
            Action::Status(RequestId(id(ticket.as_ref())?))
        }
        _ => return Err("Invalid protected file history arguments."),
    };
    let request = Request { mount, action };
    wire::encode_request(RequestId([1; 16]), request.wire())
        .map_err(|_| "Invalid relative path or revision range.")?;
    Ok(request)
}

#[cfg(windows)]
pub(super) fn run(request: Request) -> ExitCode {
    use std::time::{Duration, Instant};
    use vault_protocol::{
        broker::{Refusal, restore::State},
        windows::{BrokerOpenError, request_machine_protected_history},
    };
    let mut id = [0; 16];
    if getrandom::fill(&mut id).is_err() || id == [0; 16] {
        eprintln!("Could not create a broker request ID.");
        return ExitCode::FAILURE;
    }
    let mount = request.mount;
    match request_machine_protected_history(
        RequestId(id),
        request.wire(),
        Instant::now() + Duration::from_secs(5),
    ) {
        Ok(Ok(wire::Reply::History(page))) => {
            println!("Current folder revision {}", page.current);
            for (revision, saved) in page.revisions.iter().zip(&page.saved_at) {
                match saved {
                    Some(saved) => {
                        println!("Retained file revision {revision}, saved at Unix time {saved}")
                    }
                    None => println!("Retained file revision {revision}"),
                }
            }
            if let Some(before) = page.next_before {
                println!("Pass {before} as before-revision to continue.");
            }
            ExitCode::SUCCESS
        }
        Ok(Ok(wire::Reply::Restore(State::Pending(ticket)))) => {
            println!(
                "Restore approval is pending.\nCheck with vault-cli restore-protected-file-status {:032x} {:032x} {:032x}.",
                u128::from_be_bytes(mount.request.0),
                u128::from_be_bytes(mount.session.0),
                u128::from_be_bytes(ticket.0)
            );
            ExitCode::SUCCESS
        }
        Ok(Ok(wire::Reply::Restore(State::Committed(version)))) => {
            println!(
                "Restore committed as version {:032x}.",
                u128::from_be_bytes(version.0)
            );
            ExitCode::SUCCESS
        }
        other => {
            let message = match other {
                Ok(Ok(wire::Reply::Restore(State::Declined))) => "Restore approval ended.",
                Ok(Ok(wire::Reply::Restore(State::Failed))) => {
                    "Restore failed. Close the file and check the current revision before retrying."
                }
                Ok(Ok(wire::Reply::Restore(State::Unconfirmed))) => {
                    "Restore outcome unconfirmed. Check the file and its history."
                }
                Ok(Err(Refusal::Denied)) => {
                    "The service refused the protected file history request."
                }
                Ok(Err(Refusal::Unavailable)) => {
                    "Protected file history is temporarily unavailable."
                }
                Err(BrokerOpenError::Unconfirmed(_)) => {
                    "The service did not confirm the request. Check for a pending approval before retrying."
                }
                _ => "Could not reach the installed Mexasafe service.",
            };
            eprintln!("{message}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(not(windows))]
pub(super) fn run(_: Request) -> ExitCode {
    eprintln!("Protected folder history requires the installed Windows service.");
    ExitCode::FAILURE
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protected_restore_takes_a_mount_receipt_and_ordered_revisions() {
        let request = "11".repeat(16);
        let session = "22".repeat(16);
        let (request, session) = (request.as_str(), session.as_str());
        let command = OsStr::new("restore-protected-file");
        let file = r"Invoices\March.xlsx";
        let args = [request, session, file, "12", "9"];
        assert_eq!(
            parse(command, &args).unwrap().action,
            Action::Restore(file.into(), 12, 9)
        );
        assert!(parse(command, &[request, session, file, "9", "12"]).is_err());
        assert!(parse(command, &[request, session, r"..\March.xlsx", "12", "9"]).is_err());
        assert!(parse(command, &[request, &"00".repeat(16), file, "12", "9"]).is_err());
    }
}
