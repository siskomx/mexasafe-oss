//! Bound offline recovery intake and status for the authenticated local broker.

use std::fmt;

use crate::{PROTOCOL_VERSION, RequestId, VaultId, wire};

use super::{DENIED, RESPONSE_BYTES, Refusal, UNAVAILABLE};

pub(super) const START: u8 = 14;
pub(super) const STATUS: u8 = 15;
pub(super) const INSPECT: u8 = 16;
pub(super) const DETAILED_STATUS: u8 = 136;
const PENDING: u8 = 17;
const REPLACED: u8 = 18;
const DECLINED: u8 = 19;
const FAILED: u8 = 20;
const UNCONFIRMED: u8 = 21;
const UNREVOKED: u8 = 22;
const LOCKED: u8 = 23;
const REPLACEMENT_RECORD: u8 = 24;
const MATERIAL_REJECTED: u8 = 137;
const REPLACEMENT_INTERRUPTED: u8 = 138;
const UNSUPPORTED_KEY_API: u8 = 222;
const CONFIRMED_REVOCATION: u8 = 1;

/// Find a recovery file that setup recorded, perhaps on another PC. Drive
/// letters change, so look for the same path on the drive of `beside` (a file
/// kept with it), then as recorded, then on exactly one other drive.
pub fn locate_file(
    recorded: &str,
    beside: Option<&str>,
    exists: impl Fn(&str) -> bool,
) -> Result<String, &'static str> {
    let drive = |path: &str| {
        let bytes = path.as_bytes();
        (bytes.len() > 3 && bytes[0].is_ascii_alphabetic() && &bytes[1..3] == b":\\")
            .then(|| char::from(bytes[0]))
    };
    drive(recorded).ok_or("The recorded path is not on a local drive.")?;
    let on = |drive: char| format!("{drive}{}", &recorded[1..]);
    if let Some(path) = beside.and_then(drive).map(on).filter(|path| exists(path)) {
        return Ok(path);
    }
    if exists(recorded) {
        return Ok(recorded.to_owned());
    }
    let mut found = ('C'..='Z').map(on).filter(|path| exists(path));
    match (found.next(), found.next()) {
        (Some(path), None) => Ok(path),
        (None, _) => Err(
            "This recovery file is not on any drive. Plug in your recovery drive and the drive with the recovery packages.",
        ),
        _ => Err(
            "More than one drive has this recovery file. Leave only the drives for this backup plugged in.",
        ),
    }
}

pub const PACKAGE_BYTES: usize = 80;
pub const UNLOCK_BYTES: usize = 32;
pub const MAX_REQUEST_BYTES: usize = wire::HEADER + 16 + 16 + 1 + PACKAGE_BYTES + UNLOCK_BYTES;
const _: () = assert!(MAX_REQUEST_BYTES <= super::MAX_REQUEST_BYTES);

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct ConfirmedStart<'a> {
    pub vault: VaultId,
    pub lost: [u8; 16],
    pub package: &'a [u8; PACKAGE_BYTES],
    pub unlock_key: &'a [u8; UNLOCK_BYTES],
}

impl fmt::Debug for ConfirmedStart<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ConfirmedStart")
            .field("vault", &self.vault)
            .field("lost", &self.lost)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Request<'a> {
    ConfirmedStart(ConfirmedStart<'a>),
    Status(RequestId),
    DetailedStatus(RequestId),
    Inspect { vault: VaultId, lost: [u8; 16] },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum State {
    Pending(RequestId),
    Replaced,
    Declined,
    Failed,
    MaterialRejected,
    ReplacementInterrupted,
    UnsupportedKeyApi,
    Unconfirmed,
    Unrevoked,
    Locked,
    ReplacementRecord([u8; 16]),
}

impl State {
    pub fn legacy_status(self) -> Self {
        match self {
            Self::MaterialRejected | Self::ReplacementInterrupted | Self::UnsupportedKeyApi => {
                Self::Failed
            }
            state => state,
        }
    }
}

/// Supply a zeroizing buffer when encoding recovery material.
pub fn encode_request(
    id: RequestId,
    request: Request<'_>,
    frame: &mut [u8; MAX_REQUEST_BYTES],
) -> Result<usize, wire::DecodeError> {
    use wire::DecodeError::InvalidLength;
    if id.0 == [0; 16] {
        return Err(InvalidLength);
    }
    let (header, payload) = frame.split_at_mut(wire::HEADER);
    match request {
        Request::ConfirmedStart(start) if start.vault.0 != [0; 16] && start.lost != [0; 16] => {
            header.copy_from_slice(&wire::header(PROTOCOL_VERSION, id, START));
            let (binding, material) = payload.split_at_mut(33);
            binding[..16].copy_from_slice(&start.vault.0);
            binding[16..32].copy_from_slice(&start.lost);
            binding[32] = CONFIRMED_REVOCATION;
            let (package, key) = material.split_at_mut(PACKAGE_BYTES);
            package.copy_from_slice(start.package);
            key.copy_from_slice(start.unlock_key);
            Ok(MAX_REQUEST_BYTES)
        }
        Request::Status(ticket) | Request::DetailedStatus(ticket) if ticket.0 != [0; 16] => {
            let tag = if matches!(request, Request::DetailedStatus(_)) {
                DETAILED_STATUS
            } else {
                STATUS
            };
            header.copy_from_slice(&wire::header(PROTOCOL_VERSION, id, tag));
            payload[..16].copy_from_slice(&ticket.0);
            Ok(wire::HEADER + 16)
        }
        Request::Inspect { vault, lost } if vault.0 != [0; 16] && lost != [0; 16] => {
            header.copy_from_slice(&wire::header(PROTOCOL_VERSION, id, INSPECT));
            payload[..16].copy_from_slice(&vault.0);
            payload[16..32].copy_from_slice(&lost);
            Ok(wire::HEADER + 32)
        }
        _ => Err(InvalidLength),
    }
}

pub(super) fn decode_request(
    id: RequestId,
    tag: u8,
    payload: &[u8],
) -> Result<Request<'_>, wire::DecodeError> {
    use wire::DecodeError::{InvalidLength, UnknownTag};
    if id.0 == [0; 16] {
        return Err(InvalidLength);
    }
    let (first, rest) = payload.split_first_chunk::<16>().ok_or(InvalidLength)?;
    if *first == [0; 16] {
        return Err(InvalidLength);
    }
    match tag {
        START => {
            let (lost, rest) = rest.split_first_chunk::<16>().ok_or(InvalidLength)?;
            let Some((&CONFIRMED_REVOCATION, material)) = rest.split_first() else {
                return Err(InvalidLength);
            };
            let (package, key) = material.split_first_chunk().ok_or(InvalidLength)?;
            if *lost == [0; 16] {
                return Err(InvalidLength);
            }
            Ok(Request::ConfirmedStart(ConfirmedStart {
                vault: VaultId(*first),
                lost: *lost,
                package,
                unlock_key: key.try_into().map_err(|_| InvalidLength)?,
            }))
        }
        STATUS if rest.is_empty() => Ok(Request::Status(RequestId(*first))),
        DETAILED_STATUS if rest.is_empty() => Ok(Request::DetailedStatus(RequestId(*first))),
        STATUS | DETAILED_STATUS => Err(InvalidLength),
        INSPECT => {
            let lost: [u8; 16] = rest.try_into().map_err(|_| InvalidLength)?;
            if lost == [0; 16] {
                return Err(InvalidLength);
            }
            Ok(Request::Inspect {
                vault: VaultId(*first),
                lost,
            })
        }
        _ => Err(UnknownTag),
    }
}

pub fn encode_reply(id: RequestId, result: Result<State, Refusal>) -> [u8; RESPONSE_BYTES] {
    let (tag, payload) = match result {
        Ok(State::Pending(ticket)) => (PENDING, ticket.0),
        Ok(State::Replaced) => (REPLACED, [0; 16]),
        Ok(State::Declined) => (DECLINED, [0; 16]),
        Ok(State::Failed) => (FAILED, [0; 16]),
        Ok(State::MaterialRejected) => (MATERIAL_REJECTED, [0; 16]),
        Ok(State::ReplacementInterrupted) => (REPLACEMENT_INTERRUPTED, [0; 16]),
        Ok(State::UnsupportedKeyApi) => (UNSUPPORTED_KEY_API, [0; 16]),
        Ok(State::Unconfirmed) => (UNCONFIRMED, [0; 16]),
        Ok(State::Unrevoked) => (UNREVOKED, [0; 16]),
        Ok(State::Locked) => (LOCKED, [0; 16]),
        Ok(State::ReplacementRecord(record)) => (REPLACEMENT_RECORD, record),
        Err(Refusal::Denied) => (DENIED, [0; 16]),
        Err(Refusal::Unavailable) => (UNAVAILABLE, [0; 16]),
    };
    let mut frame = [0; RESPONSE_BYTES];
    frame[..wire::HEADER].copy_from_slice(&wire::header(PROTOCOL_VERSION, id, tag));
    frame[wire::HEADER..].copy_from_slice(&payload);
    frame
}

pub fn decode_reply(
    expected: RequestId,
    bytes: &[u8],
) -> Result<Result<State, Refusal>, wire::DecodeError> {
    use wire::DecodeError::{InvalidLength, UnknownTag};
    let (id, tag, payload) = wire::split_header(bytes)?;
    let payload: [u8; 16] = payload.try_into().map_err(|_| InvalidLength)?;
    if id != expected || id.0 == [0; 16] {
        return Err(UnknownTag);
    }
    match tag {
        PENDING if payload != [0; 16] => Ok(Ok(State::Pending(RequestId(payload)))),
        REPLACED if payload == [0; 16] => Ok(Ok(State::Replaced)),
        DECLINED if payload == [0; 16] => Ok(Ok(State::Declined)),
        FAILED if payload == [0; 16] => Ok(Ok(State::Failed)),
        MATERIAL_REJECTED if payload == [0; 16] => Ok(Ok(State::MaterialRejected)),
        REPLACEMENT_INTERRUPTED if payload == [0; 16] => Ok(Ok(State::ReplacementInterrupted)),
        UNSUPPORTED_KEY_API if payload == [0; 16] => Ok(Ok(State::UnsupportedKeyApi)),
        UNCONFIRMED if payload == [0; 16] => Ok(Ok(State::Unconfirmed)),
        UNREVOKED if payload == [0; 16] => Ok(Ok(State::Unrevoked)),
        LOCKED if payload == [0; 16] => Ok(Ok(State::Locked)),
        REPLACEMENT_RECORD if payload != [0; 16] => Ok(Ok(State::ReplacementRecord(payload))),
        DENIED if payload == [0; 16] => Ok(Err(Refusal::Denied)),
        UNAVAILABLE if payload == [0; 16] => Ok(Err(Refusal::Unavailable)),
        _ => Err(UnknownTag),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovery_files_are_found_under_a_new_drive_letter() {
        let on = |present: &'static [&'static str]| move |path: &str| present.contains(&path);
        let key = "E:\\u.key";
        let check = Some("F:\\check.txt");
        assert_eq!(
            locate_file(key, None, on(&["E:\\u.key"])).unwrap(),
            "E:\\u.key"
        );
        assert_eq!(
            locate_file(key, None, on(&["F:\\u.key"])).unwrap(),
            "F:\\u.key"
        );
        // Another drive now has the old letter: the check file's drive wins.
        let both = on(&["E:\\u.key", "F:\\u.key"]);
        assert_eq!(locate_file(key, check, both).unwrap(), "F:\\u.key");
        assert!(locate_file(key, None, on(&["F:\\u.key", "G:\\u.key"])).is_err());
        assert!(locate_file(key, check, on(&[])).is_err());
        for invalid in [
            "",
            "u.key",
            "E:u.key",
            "\\\\host\\share\\u.key",
            "\u{e9}:\\u.key",
        ] {
            assert!(locate_file(invalid, None, |_| true).is_err(), "{invalid}");
        }
    }
    use crate::broker::{Command, decode_command};

    #[test]
    fn recovery_start_requires_exact_material_and_confirmation() {
        let id = RequestId([1; 16]);
        let command = Request::ConfirmedStart(ConfirmedStart {
            vault: VaultId([2; 16]),
            lost: [3; 16],
            package: &[177; PACKAGE_BYTES],
            unlock_key: &[199; UNLOCK_BYTES],
        });
        let mut frame = [0; MAX_REQUEST_BYTES];
        let used = encode_request(id, command, &mut frame).unwrap();
        let parsed = decode_command(&frame[..used]).unwrap();
        assert_eq!(parsed, Command::Recovery { id, command });
        let debug = format!("{parsed:?}");
        assert!(!debug.contains("177") && !debug.contains("199"));
        assert!(decode_command(&frame[..used - 1]).is_err());
        assert!(decode_command(&[frame.as_slice(), &[0]].concat()).is_err());
        frame[wire::HEADER + 32] = 0;
        assert!(decode_command(&frame).is_err());
        for request in [Request::Status(id), Request::DetailedStatus(id)] {
            let used = encode_request(id, request, &mut frame).unwrap();
            assert_eq!(
                decode_command(&frame[..used]),
                Ok(Command::Recovery {
                    id,
                    command: request
                })
            );
            assert!(decode_command(&frame[..used + 1]).is_err());
        }
        let inspect = Request::Inspect {
            vault: VaultId([2; 16]),
            lost: [3; 16],
        };
        let used = encode_request(id, inspect, &mut frame).unwrap();
        assert_eq!(used, wire::HEADER + 32);
        assert_eq!(
            decode_command(&frame[..used]),
            Ok(Command::Recovery {
                id,
                command: inspect
            })
        );
        assert!(decode_command(&frame[..used + 1]).is_err());
        frame[wire::HEADER + 16..used].fill(0);
        assert!(decode_command(&frame[..used]).is_err());
    }

    #[test]
    fn recovery_replies_are_correlated_and_distinguish_uncertain_results() {
        let id = RequestId([1; 16]);
        let ticket = RequestId([2; 16]);
        for state in [
            Ok(State::Pending(ticket)),
            Ok(State::Replaced),
            Ok(State::Declined),
            Ok(State::Failed),
            Ok(State::MaterialRejected),
            Ok(State::ReplacementInterrupted),
            Ok(State::UnsupportedKeyApi),
            Ok(State::Unconfirmed),
            Ok(State::Unrevoked),
            Ok(State::Locked),
            Ok(State::ReplacementRecord([3; 16])),
            Err(Refusal::Denied),
            Err(Refusal::Unavailable),
        ] {
            let reply = encode_reply(id, state);
            assert_eq!(decode_reply(id, &reply), Ok(state));
            assert!(decode_reply(ticket, &reply).is_err());
        }
        for state in [
            State::MaterialRejected,
            State::ReplacementInterrupted,
            State::UnsupportedKeyApi,
        ] {
            assert_eq!(state.legacy_status(), State::Failed);
            let mut frame = encode_reply(id, Ok(state));
            frame[wire::HEADER] = 1;
            assert!(decode_reply(id, &frame).is_err());
        }
        assert!(
            decode_reply(id, &encode_reply(id, Ok(State::ReplacementRecord([0; 16])))).is_err()
        );
        assert!(
            super::super::enrollment::decode_reply(id, &encode_reply(id, Ok(State::Replaced)))
                .is_err()
        );
    }
}
