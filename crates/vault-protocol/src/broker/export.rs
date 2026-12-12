//! Request a separately approved export of one exact document version.

use std::fmt;

use crate::{PROTOCOL_VERSION, RequestId, ResourceId, VaultId, VersionId, prompt, wire};

use super::{
    DENIED, RESPONSE_BYTES, Refusal, UNAVAILABLE,
    import::{valid_source_component, valid_source_path},
};

pub(super) const START: u8 = 90;
pub(super) const STATUS: u8 = 91;
const PENDING: u8 = 92;
const EXPORTED: u8 = 93;
const DECLINED: u8 = 94;
const FAILED: u8 = 95;
const UNCONFIRMED: u8 = 96;
pub(super) const VAULT_STATUS: u8 = 97;
pub const MAX_REQUEST_BYTES: usize = wire::HEADER + 48 + prompt::export::MAX_DESTINATION_BYTES;
pub const MAX_NAME_UNITS: usize = 255;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Start<'a> {
    pub vault: VaultId,
    pub resource: ResourceId,
    pub version: VersionId,
    pub destination: &'a str,
}

impl fmt::Debug for Start<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Start")
            .field("vault", &self.vault)
            .field("resource", &self.resource)
            .field("version", &self.version)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Request<'a> {
    Start(Start<'a>),
    Status(RequestId),
    VaultStatus { vault: VaultId, ticket: RequestId },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum State {
    Pending,
    Exported,
    Declined,
    Failed,
    Unconfirmed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Receipt {
    pub ticket: RequestId,
    pub state: State,
}

pub fn encode_request(id: RequestId, request: Request<'_>) -> Result<Vec<u8>, wire::DecodeError> {
    use wire::DecodeError::InvalidLength;
    let mut bytes = Vec::new();
    if id.0 == [0; 16] {
        return Err(InvalidLength);
    }
    match request {
        Request::Start(start) if valid_start(start) => {
            bytes.reserve(wire::HEADER + 48 + start.destination.len());
            bytes.extend(wire::header(PROTOCOL_VERSION, id, START));
            bytes.extend(start.vault.0);
            bytes.extend(start.resource.0);
            bytes.extend(start.version.0);
            bytes.extend(start.destination.as_bytes());
        }
        Request::Status(ticket) if ticket.0 != [0; 16] => {
            bytes.extend(wire::header(PROTOCOL_VERSION, id, STATUS));
            bytes.extend(ticket.0);
        }
        Request::VaultStatus { vault, ticket } if ![vault.0, ticket.0].contains(&[0; 16]) => {
            bytes.extend(wire::header(PROTOCOL_VERSION, id, VAULT_STATUS));
            bytes.extend(vault.0);
            bytes.extend(ticket.0);
        }
        _ => return Err(InvalidLength),
    }
    Ok(bytes)
}

pub(super) fn decode_request(
    id: RequestId,
    tag: u8,
    payload: &[u8],
) -> Result<Request<'_>, wire::DecodeError> {
    use wire::DecodeError::{InvalidLength, UnknownTag};
    if id.0 == [0; 16] || payload.len() + wire::HEADER > MAX_REQUEST_BYTES {
        return Err(InvalidLength);
    }
    match tag {
        START => {
            let (vault, rest) = payload.split_first_chunk().ok_or(InvalidLength)?;
            let (resource, rest) = rest.split_first_chunk().ok_or(InvalidLength)?;
            let (version, destination) = rest.split_first_chunk().ok_or(InvalidLength)?;
            let start = Start {
                vault: VaultId(*vault),
                resource: ResourceId(*resource),
                version: VersionId(*version),
                destination: std::str::from_utf8(destination).map_err(|_| InvalidLength)?,
            };
            valid_start(start)
                .then_some(Request::Start(start))
                .ok_or(InvalidLength)
        }
        STATUS => {
            let ticket = RequestId(payload.try_into().map_err(|_| InvalidLength)?);
            (ticket.0 != [0; 16])
                .then_some(Request::Status(ticket))
                .ok_or(InvalidLength)
        }
        VAULT_STATUS => {
            let (vault, ticket) = payload.split_first_chunk::<16>().ok_or(InvalidLength)?;
            let ticket = RequestId(ticket.try_into().map_err(|_| InvalidLength)?);
            (![*vault, ticket.0].contains(&[0; 16]))
                .then_some(Request::VaultStatus {
                    vault: VaultId(*vault),
                    ticket,
                })
                .ok_or(InvalidLength)
        }
        _ => Err(UnknownTag),
    }
}

fn valid_start(start: Start<'_>) -> bool {
    ![start.vault.0, start.resource.0, start.version.0].contains(&[0; 16])
        && destination_name(start.destination).is_some()
}

pub fn encode_reply(id: RequestId, result: Result<Receipt, Refusal>) -> [u8; RESPONSE_BYTES] {
    let (tag, ticket) = match result {
        Ok(receipt) => (
            match receipt.state {
                State::Pending => PENDING,
                State::Exported => EXPORTED,
                State::Declined => DECLINED,
                State::Failed => FAILED,
                State::Unconfirmed => UNCONFIRMED,
            },
            receipt.ticket.0,
        ),
        Err(Refusal::Denied) => (DENIED, [0; 16]),
        Err(Refusal::Unavailable) => (UNAVAILABLE, [0; 16]),
    };
    let mut bytes = [0; RESPONSE_BYTES];
    bytes[..wire::HEADER].copy_from_slice(&wire::header(PROTOCOL_VERSION, id, tag));
    bytes[wire::HEADER..].copy_from_slice(&ticket);
    bytes
}

pub fn decode_reply(
    expected: RequestId,
    request: Request<'_>,
    bytes: &[u8],
) -> Result<Result<Receipt, Refusal>, wire::DecodeError> {
    let (ticket, starting) = match request {
        Request::Start(_) => (None, true),
        Request::Status(ticket) | Request::VaultStatus { ticket, .. } => (Some(ticket), false),
    };
    decode_receipt(expected, ticket, starting, bytes)
}

pub(crate) fn decode_receipt(
    expected: RequestId,
    expected_ticket: Option<RequestId>,
    starting: bool,
    bytes: &[u8],
) -> Result<Result<Receipt, Refusal>, wire::DecodeError> {
    use wire::DecodeError::{InvalidLength, UnknownTag};
    let (id, tag, payload) = wire::split_header(bytes)?;
    let ticket = RequestId(payload.try_into().map_err(|_| InvalidLength)?);
    if id != expected || id.0 == [0; 16] {
        return Err(UnknownTag);
    }
    let state = match tag {
        PENDING => State::Pending,
        EXPORTED => State::Exported,
        DECLINED => State::Declined,
        FAILED => State::Failed,
        UNCONFIRMED => State::Unconfirmed,
        DENIED if ticket.0 == [0; 16] => return Ok(Err(Refusal::Denied)),
        UNAVAILABLE if ticket.0 == [0; 16] => return Ok(Err(Refusal::Unavailable)),
        _ => return Err(UnknownTag),
    };
    if ticket.0 == [0; 16]
        || expected_ticket.is_some_and(|expected| ticket != expected)
        || (starting && state != State::Pending)
    {
        return Err(UnknownTag);
    }
    Ok(Ok(Receipt { ticket, state }))
}

/// Validate the destination spelling and return its final filename.
pub fn destination_name(path: &str) -> Option<&str> {
    if !valid_source_path(path) || prompt::export::validate_destination_label(path).is_err() {
        return None;
    }
    if path[3..]
        .split('\\')
        .any(|part| !within_file_name_limits(part))
    {
        return None;
    }
    path.rsplit('\\').next()
}

/// Check an exact, standalone Win32 filename for native materialization.
/// A valid filename conveys no application or access authority.
pub fn valid_windows_file_name(name: &str) -> bool {
    valid_source_component(name)
        && within_file_name_limits(name)
        && prompt::export::validate_destination_label(name).is_ok()
}

fn within_file_name_limits(name: &str) -> bool {
    name.encode_utf16().count() <= MAX_NAME_UNITS && !reserved_device(name)
}

fn reserved_device(component: &str) -> bool {
    let stem = component
        .split('.')
        .next()
        .unwrap_or_default()
        .trim_end_matches(' ');
    let stem = stem.to_ascii_uppercase();
    matches!(
        stem.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) || stem
        .strip_prefix("COM")
        .or_else(|| stem.strip_prefix("LPT"))
        .is_some_and(|suffix| {
            matches!(
                suffix,
                "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"
            )
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: RequestId = RequestId([1; 16]);
    const TICKET: RequestId = RequestId([2; 16]);
    const VAULT_STATUS_REQUEST: Request<'_> = Request::VaultStatus {
        vault: VaultId([3; 16]),
        ticket: TICKET,
    };
    const START_REQUEST: Request<'_> = Request::Start(Start {
        vault: VaultId([3; 16]),
        resource: ResourceId([4; 16]),
        version: VersionId([5; 16]),
        destination: r"D:\Synthetic Workspace\extensionless",
    });

    #[test]
    fn export_commands_round_trip_and_reject_invalid_wire_scope() {
        for command in [START_REQUEST, Request::Status(TICKET), VAULT_STATUS_REQUEST] {
            let bytes = encode_request(ID, command).unwrap();
            assert_eq!(
                super::super::decode_command(&bytes),
                Ok(super::super::Command::Export { id: ID, command }),
            );
        }
        let mut bytes = encode_request(ID, START_REQUEST).unwrap();
        bytes[wire::HEADER + 32..wire::HEADER + 48].fill(0);
        assert!(super::super::decode_command(&bytes).is_err());

        let mut status = encode_request(ID, Request::Status(TICKET)).unwrap();
        status.push(0);
        assert!(super::super::decode_command(&status).is_err());
        assert!(encode_request(ID, Request::Status(RequestId([0; 16]))).is_err());
        let mut scoped = encode_request(ID, VAULT_STATUS_REQUEST).unwrap();
        scoped[wire::HEADER..wire::HEADER + 16].fill(0);
        assert!(super::super::decode_command(&scoped).is_err());
    }

    #[test]
    fn export_replies_require_the_matching_request_and_ticket() {
        for state in [
            State::Pending,
            State::Exported,
            State::Declined,
            State::Failed,
            State::Unconfirmed,
        ] {
            let receipt = Receipt {
                ticket: TICKET,
                state,
            };
            let reply = encode_reply(ID, Ok(receipt));
            assert_eq!(
                decode_reply(ID, Request::Status(TICKET), &reply),
                Ok(Ok(receipt)),
            );
            assert_eq!(
                decode_reply(ID, VAULT_STATUS_REQUEST, &reply),
                Ok(Ok(receipt))
            );
            assert_eq!(
                decode_reply(ID, START_REQUEST, &reply).is_ok(),
                state == State::Pending
            );
            assert!(decode_reply(ID, Request::Status(ID), &reply).is_err());
            assert!(decode_reply(TICKET, Request::Status(TICKET), &reply).is_err());
            assert!(decode_reply(ID, START_REQUEST, &reply[..reply.len() - 1]).is_err());
        }
        let denied = encode_reply(ID, Err(Refusal::Denied));
        assert_eq!(
            decode_reply(ID, START_REQUEST, &denied),
            Ok(Err(Refusal::Denied))
        );
    }

    #[test]
    fn export_destination_accepts_an_opaque_filename_and_rejects_path_aliases() {
        for path in [r"C:\Synthetic Workspace\name.opaque", r"D:\name"] {
            assert_eq!(destination_name(path), path.rsplit('\\').next());
        }
        for path in [
            r"C:\folder\name.txt:stream",
            r"C:\folder\..\name",
            r"C:\folder\name.",
            r"C:\folder\NUL.opaque",
            r"C:\folder\COM¹.opaque",
            r"C:\folder\AUX \name",
            r"\\server\share\name",
            r"\\?\C:\folder\name",
            "C:\\folder\\one\u{202e}name",
        ] {
            assert!(destination_name(path).is_none(), "accepted {path}");
        }
        let maximum = format!(r"D:\{}z", "🟢".repeat(127));
        let overlong = format!("{maximum}z");
        assert!(destination_name(&maximum).is_some());
        assert!(destination_name(&overlong).is_none());
    }

    #[test]
    fn native_file_names_accept_opaque_suffixes_and_exclude_windows_aliases() {
        for name in [
            "extensionless",
            "Résumé 2026.unfamiliar",
            "COM10",
            "NUL-edited",
            ".settings",
        ] {
            assert!(valid_windows_file_name(name), "rejected {name:?}");
        }
        for name in [
            "",
            ".",
            "..",
            r"..\file",
            r"C:\file",
            "dir/file",
            "file:stream",
            "file.",
            "file ",
            "nul.data",
            "AUX .bin",
            "com¹.unfamiliar",
            "LPT²",
            "CONOUT$",
            "file\u{202e}.ext",
            "file\0",
        ] {
            assert!(!valid_windows_file_name(name), "accepted {name:?}");
        }
        let maximum = format!("{}z", "🟢".repeat(127));
        assert!(valid_windows_file_name(&maximum));
        assert!(!valid_windows_file_name(&format!("{maximum}z")));
    }
}
