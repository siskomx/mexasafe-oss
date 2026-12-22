use std::{ffi::OsStr, process::ExitCode};

use vault_protocol::{
    RequestId, SessionId,
    broker::{OpenReceipt, protected_hosting::SourceRequest},
};

#[derive(Debug, Eq, PartialEq)]
pub(super) struct Lookup {
    mount: OpenReceipt,
    path: String,
}

impl Lookup {
    fn request(&self) -> SourceRequest<'_> {
        SourceRequest {
            mount: self.mount,
            path: &self.path,
        }
    }
}

pub(super) fn parse(args: &[impl AsRef<OsStr>]) -> Result<Lookup, &'static str> {
    let [request, session, path] = args else {
        return Err("Supply both IDs from unlock-folder and one relative file path.");
    };
    let id = |value: &OsStr| {
        vault_cli::identifier(value)
            .filter(|id| *id != [0; 16])
            .ok_or("Invalid mount request or session ID.")
    };
    let lookup = Lookup {
        mount: OpenReceipt {
            request: RequestId(id(request.as_ref())?),
            session: SessionId(id(session.as_ref())?),
        },
        path: path
            .as_ref()
            .to_str()
            .ok_or("The relative path must be valid Unicode.")?
            .to_owned(),
    };
    lookup
        .request()
        .encode(RequestId([1; 16]))
        .map_err(|_| "Invalid relative file path.")?;
    Ok(lookup)
}

#[cfg(windows)]
pub(super) fn run(lookup: Lookup) -> ExitCode {
    use std::time::{Duration, Instant};
    use vault_protocol::{
        broker::Refusal,
        windows::{BrokerOpenError, request_machine_protected_share_source},
    };

    let mut id = [0; 16];
    if getrandom::fill(&mut id).is_err() || id == [0; 16] {
        eprintln!("Could not create a broker request ID.");
        return ExitCode::FAILURE;
    }
    let message = match request_machine_protected_share_source(
        RequestId(id),
        lookup.request(),
        Instant::now() + Duration::from_secs(5),
    ) {
        Ok(Ok(resource)) => {
            println!(
                "Protected sharing source {:032x}",
                u128::from_be_bytes(resource.0)
            );
            return ExitCode::SUCCESS;
        }
        Ok(Err(Refusal::Denied)) => "The service refused this protected sharing source.",
        Ok(Err(Refusal::Unavailable)) => {
            "Protected sharing source lookup is temporarily unavailable."
        }
        Err(BrokerOpenError::Unconfirmed(_)) => "The service did not confirm the sharing source.",
        Err(BrokerOpenError::BeforeSubmission(_)) => {
            "Could not reach the installed Mexasafe service."
        }
    };
    eprintln!("{message}");
    ExitCode::FAILURE
}

#[cfg(not(windows))]
pub(super) fn run(_: Lookup) -> ExitCode {
    eprintln!("Protected sharing source lookup requires the installed Windows service.");
    ExitCode::FAILURE
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn source_lookup_requires_a_mount_receipt_and_relative_file() {
        let request = "01010101010101010101010101010101";
        let session = "02020202020202020202020202020202";
        let path = r"Accounts\June.xlsx";
        let lookup = parse(&[request, session, path]).unwrap();
        assert_eq!(lookup.request().path, path);
        assert_eq!(lookup.mount.session, SessionId([2; 16]));
        assert!(parse(&[request, path]).is_err());
        assert!(parse(&[request, session, r"C:\June.xlsx"]).is_err());
        assert!(parse(&[request, session, r"..\June.xlsx"]).is_err());
    }
}
