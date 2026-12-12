//! Installed copy import into an initialized vault.

use crate::{PROTOCOL_VERSION, RequestId, ResourceId, SessionId, VaultId, wire};

use super::{RESPONSE_BYTES, Refusal, decode_open_control_reply, encode_open_control_reply};

pub(super) const START: u8 = 196;
pub(super) const STATUS: u8 = 197;
pub(super) const CREATE: u8 = 202;
pub(super) const START_FOLDER: u8 = 205;
pub(super) const START_IN_FOLDER: u8 = 215;
const STATE: u8 = 198;
const COMMITTED: u8 = 200;
const FOLDER_COMMITTED: u8 = 201;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Request<'a> {
    Start {
        vault: VaultId,
        anchor: ResourceId,
        source: &'a str,
    },
    Create {
        vault: VaultId,
        anchor: ResourceId,
        name: &'a str,
    },
    StartFolder {
        vault: VaultId,
        anchor: ResourceId,
        source: &'a str,
    },
    StartInFolder {
        vault: VaultId,
        folder: SessionId,
        source: Source<'a>,
    },
    Status {
        vault: VaultId,
        ticket: RequestId,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Source<'a> {
    File(&'a str),
    Folder(&'a str),
    Empty(&'a str),
}

impl<'a> Source<'a> {
    fn split(self) -> (u8, &'a str) {
        match self {
            Self::File(path) => (START, path),
            Self::Folder(path) => (START_FOLDER, path),
            Self::Empty(name) => (CREATE, name),
        }
    }

    fn decode(tag: u8, text: &'a str) -> Result<Self, wire::DecodeError> {
        Ok(match tag {
            START if super::import::valid_source_path(text) => Self::File(text),
            START_FOLDER if super::import::valid_source_path(text) => Self::Folder(text),
            CREATE if super::export::valid_windows_file_name(text) => Self::Empty(text),
            _ => return Err(wire::DecodeError::InvalidLength),
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum State {
    Pending,
    Committed(ResourceId),
    FolderCommitted(u32),
    Declined,
    Failed,
    Unconfirmed,
    NameOccupied,
    FolderFull,
    QuotaExceeded,
    StorageFull,
    SourceChanged,
    SourceUnavailable,
    DestinationChanged,
}

pub fn encode_request(id: RequestId, request: Request<'_>) -> Result<Vec<u8>, wire::DecodeError> {
    use wire::DecodeError::InvalidLength;
    if let Request::StartInFolder {
        vault,
        folder,
        source,
    } = request
    {
        if [id.0, vault.0, folder.0].contains(&[0; 16]) {
            return Err(InvalidLength);
        }
        let (kind, text) = source.split();
        Source::decode(kind, text)?;
        let mut frame = Vec::with_capacity(wire::HEADER + 33 + text.len());
        frame.extend(wire::header(PROTOCOL_VERSION, id, START_IN_FOLDER));
        frame.extend(vault.0);
        frame.extend(folder.0);
        frame.push(kind);
        frame.extend_from_slice(text.as_bytes());
        return Ok(frame);
    }
    let (tag, vault, scope, source) = match request {
        Request::Start {
            vault,
            anchor,
            source,
        } => (START, vault, anchor.0, source),
        Request::StartFolder {
            vault,
            anchor,
            source,
        } => (START_FOLDER, vault, anchor.0, source),
        Request::StartInFolder { .. } => unreachable!(),
        Request::Create {
            vault,
            anchor,
            name,
        } => (CREATE, vault, anchor.0, name),
        Request::Status { vault, ticket } => (STATUS, vault, ticket.0, ""),
    };
    if [id.0, vault.0, scope].contains(&[0; 16])
        || (matches!(tag, START | START_FOLDER) && !super::import::valid_source_path(source))
        || (tag == CREATE && !super::export::valid_windows_file_name(source))
    {
        return Err(InvalidLength);
    }
    let mut frame = Vec::with_capacity(wire::HEADER + 32 + source.len());
    frame.extend(wire::header(PROTOCOL_VERSION, id, tag));
    frame.extend(vault.0);
    frame.extend(scope);
    frame.extend_from_slice(source.as_bytes());
    Ok(frame)
}

pub(super) fn decode_request(
    id: RequestId,
    tag: u8,
    payload: &[u8],
) -> Result<Request<'_>, wire::DecodeError> {
    use wire::DecodeError::{InvalidLength, UnknownTag};
    let (vault, rest) = payload.split_first_chunk::<16>().ok_or(InvalidLength)?;
    let (scope, source) = rest.split_first_chunk::<16>().ok_or(InvalidLength)?;
    if [id.0, *vault, *scope].contains(&[0; 16]) {
        return Err(InvalidLength);
    }
    let vault = VaultId(*vault);
    match tag {
        START_IN_FOLDER => {
            let (&kind, text) = source.split_first().ok_or(InvalidLength)?;
            let text = std::str::from_utf8(text).map_err(|_| InvalidLength)?;
            Ok(Request::StartInFolder {
                vault,
                folder: SessionId(*scope),
                source: Source::decode(kind, text)?,
            })
        }
        START | START_FOLDER => {
            let source = std::str::from_utf8(source).map_err(|_| InvalidLength)?;
            if !super::import::valid_source_path(source) {
                return Err(InvalidLength);
            }
            let anchor = ResourceId(*scope);
            Ok(if tag == START {
                Request::Start {
                    vault,
                    anchor,
                    source,
                }
            } else {
                Request::StartFolder {
                    vault,
                    anchor,
                    source,
                }
            })
        }
        CREATE => {
            let name = std::str::from_utf8(source).map_err(|_| InvalidLength)?;
            if !super::export::valid_windows_file_name(name) {
                return Err(InvalidLength);
            }
            Ok(Request::Create {
                vault,
                anchor: ResourceId(*scope),
                name,
            })
        }
        STATUS if source.is_empty() => Ok(Request::Status {
            vault,
            ticket: RequestId(*scope),
        }),
        STATUS => Err(InvalidLength),
        _ => Err(UnknownTag),
    }
}

pub fn encode_reply(id: RequestId, state: Result<State, Refusal>) -> [u8; RESPONSE_BYTES] {
    if let Ok(State::FolderCommitted(count)) = state {
        let mut frame = [0; RESPONSE_BYTES];
        frame[..wire::HEADER].copy_from_slice(&wire::header(
            PROTOCOL_VERSION,
            id,
            FOLDER_COMMITTED,
        ));
        frame[wire::HEADER..wire::HEADER + 4].copy_from_slice(&count.to_le_bytes());
        return frame;
    }
    if let Ok(State::Committed(resource)) = state {
        let mut frame = [0; RESPONSE_BYTES];
        frame[..wire::HEADER].copy_from_slice(&wire::header(PROTOCOL_VERSION, id, COMMITTED));
        frame[wire::HEADER..].copy_from_slice(&resource.0);
        return frame;
    }
    let value = state.and_then(|value| match value {
        State::Pending => Ok(1),
        State::Declined => Ok(2),
        State::Failed => Ok(3),
        State::Unconfirmed => Ok(4),
        State::NameOccupied => Ok(5),
        State::FolderFull => Ok(6),
        State::QuotaExceeded => Ok(7),
        State::StorageFull => Ok(8),
        State::SourceChanged => Ok(9),
        State::SourceUnavailable => Ok(10),
        State::DestinationChanged => Ok(11),
        State::Committed(_) | State::FolderCommitted(_) => Err(Refusal::Unavailable),
    });
    encode_open_control_reply(id, STATE, value)
}

pub fn decode_reply(
    expected: RequestId,
    frame: &[u8],
) -> Result<Result<State, Refusal>, wire::DecodeError> {
    use wire::DecodeError::{InvalidLength, UnknownTag};
    let (id, tag, payload) = wire::split_header(frame)?;
    if id != expected || id.0 == [0; 16] {
        return Err(UnknownTag);
    }
    if tag == COMMITTED {
        let resource = ResourceId(payload.try_into().map_err(|_| InvalidLength)?);
        if resource.0 == [0; 16] {
            return Err(InvalidLength);
        }
        return Ok(Ok(State::Committed(resource)));
    }
    if tag == FOLDER_COMMITTED {
        let (count, reserved) = payload.split_first_chunk::<4>().ok_or(InvalidLength)?;
        let count = u32::from_le_bytes(*count);
        if reserved != [0; 12] || count > 65_536 {
            return Err(InvalidLength);
        }
        return Ok(Ok(State::FolderCommitted(count)));
    }
    decode_open_control_reply(expected, frame, STATE, |value| match value {
        1 => Some(State::Pending),
        2 => Some(State::Declined),
        3 => Some(State::Failed),
        4 => Some(State::Unconfirmed),
        5 => Some(State::NameOccupied),
        6 => Some(State::FolderFull),
        7 => Some(State::QuotaExceeded),
        8 => Some(State::StorageFull),
        9 => Some(State::SourceChanged),
        10 => Some(State::SourceUnavailable),
        11 => Some(State::DestinationChanged),
        _ => None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn folder_copy_is_distinct_from_single_file_copy() {
        let id = RequestId([1; 16]);
        let request = Request::StartFolder {
            vault: VaultId([2; 16]),
            anchor: ResourceId([3; 16]),
            source: r"C:\source",
        };
        let bytes = encode_request(id, request).unwrap();
        let (received, tag, payload) = wire::split_header(&bytes).unwrap();
        assert_eq!(received, id);
        assert_eq!(tag, START_FOLDER);
        assert_eq!(decode_request(id, tag, payload), Ok(request));
        let mut reply = encode_reply(id, Ok(State::FolderCommitted(0)));
        assert_eq!(decode_reply(id, &reply), Ok(Ok(State::FolderCommitted(0))));
        reply[wire::HEADER + 4] = 1;
        assert!(decode_reply(id, &reply).is_err());
    }

    #[test]
    fn scoped_copy_uses_a_folder_session_and_validates_the_source_kind() {
        let id = RequestId([1; 16]);
        let vault = VaultId([2; 16]);
        let folder = SessionId([3; 16]);
        for source in [
            Source::File(r"C:\file"),
            Source::Folder(r"C:\folder"),
            Source::Empty("note"),
        ] {
            let request = Request::StartInFolder {
                vault,
                folder,
                source,
            };
            let mut frame = encode_request(id, request).unwrap();
            let (observed, tag, payload) = wire::split_header(&frame).unwrap();
            assert_eq!(observed, id);
            assert_eq!(tag, START_IN_FOLDER);
            assert_eq!(decode_request(id, tag, payload), Ok(request));
            frame[wire::HEADER + 32] = STATUS;
            let (_, _, payload) = wire::split_header(&frame).unwrap();
            assert!(decode_request(id, tag, payload).is_err());
        }
        assert!(
            encode_request(
                id,
                Request::StartInFolder {
                    vault,
                    folder: SessionId([0; 16]),
                    source: Source::Empty("note"),
                }
            )
            .is_err()
        );
    }
}
