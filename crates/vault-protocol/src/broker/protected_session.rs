//! Sign-in-bound state for an installed protected vault.

use crate::{PROTOCOL_VERSION, RequestId, VaultId, wire};

use super::{DENIED, RESPONSE_BYTES, Refusal, Reply, UNAVAILABLE};

pub(super) const STATE: u8 = 68;
const STILL_LOCKING: u8 = 68;
pub const REPLY_BYTES: usize = wire::HEADER + 49;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum State {
    Locked,
    Unlocking,
    /// The receipt is a capability held only by the process that unlocked;
    /// this sign-in-wide state never carries it.
    Unlocked {
        collection: [u8; 16],
    },
    BulkChange {
        collection: [u8; 16],
    },
    LowCapacity {
        collection: [u8; 16],
    },
    /// An app closed a file whose changes the vault could not seal yet.
    Unsaved {
        collection: [u8; 16],
    },
    Locking,
}

pub fn encode_request(id: RequestId, vault: VaultId) -> [u8; wire::HEADER + 16] {
    let mut frame = [0; wire::HEADER + 16];
    frame[..wire::HEADER].copy_from_slice(&wire::header(PROTOCOL_VERSION, id, STATE));
    frame[wire::HEADER..].copy_from_slice(&vault.0);
    frame
}

pub(super) fn decode_request(id: RequestId, payload: &[u8]) -> Result<VaultId, wire::DecodeError> {
    let vault = payload
        .try_into()
        .map_err(|_| wire::DecodeError::InvalidLength)?;
    if id.0 == [0; 16] || vault == [0; 16] {
        return Err(wire::DecodeError::InvalidLength);
    }
    Ok(VaultId(vault))
}

pub fn encode_reply(id: RequestId, state: Result<State, Refusal>) -> [u8; REPLY_BYTES] {
    let mut frame = [0; REPLY_BYTES];
    let body = &mut frame[wire::HEADER..];
    let tag = match state {
        Ok(state) => {
            body[0] = match state {
                State::Locked => 1,
                State::Unlocking => 2,
                State::Unlocked { collection } => {
                    body[33..49].copy_from_slice(&collection);
                    3
                }
                State::Locking => 4,
                State::LowCapacity { collection } => {
                    body[33..49].copy_from_slice(&collection);
                    6
                }
                State::Unsaved { collection } => {
                    body[33..49].copy_from_slice(&collection);
                    7
                }
                State::BulkChange { collection } => {
                    body[33..49].copy_from_slice(&collection);
                    5
                }
            };
            STATE
        }
        Err(Refusal::Denied) => DENIED,
        Err(Refusal::Unavailable) => UNAVAILABLE,
    };
    frame[..wire::HEADER].copy_from_slice(&wire::header(PROTOCOL_VERSION, id, tag));
    frame
}

pub fn decode_reply(
    id: RequestId,
    frame: &[u8],
) -> Result<Result<State, Refusal>, wire::DecodeError> {
    use wire::DecodeError::{InvalidLength, UnknownTag};
    let (actual, tag, body) = wire::split_header(frame)?;
    let body: &[u8; 49] = body.try_into().map_err(|_| InvalidLength)?;
    if actual != id || id.0 == [0; 16] {
        return Err(UnknownTag);
    }
    match (tag, body[0]) {
        (STATE, 1) if body[1..] == [0; 48] => Ok(Ok(State::Locked)),
        (STATE, 2) if body[1..] == [0; 48] => Ok(Ok(State::Unlocking)),
        (STATE, 4) if body[1..] == [0; 48] => Ok(Ok(State::Locking)),
        (STATE, 3 | 5 | 6 | 7) if body[1..33] == [0; 32] => {
            let collection = body[33..49].try_into().map_err(|_| InvalidLength)?;
            if collection == [0; 16] {
                return Err(InvalidLength);
            }
            Ok(Ok(if body[0] == 7 {
                State::Unsaved { collection }
            } else if body[0] == 6 {
                State::LowCapacity { collection }
            } else if body[0] == 5 {
                State::BulkChange { collection }
            } else {
                State::Unlocked { collection }
            }))
        }
        (DENIED, 0) if body[1..] == [0; 48] => Ok(Err(Refusal::Denied)),
        (UNAVAILABLE, 0) if body[1..] == [0; 48] => Ok(Err(Refusal::Unavailable)),
        _ => Err(UnknownTag),
    }
}

pub fn encode_still_locking(id: RequestId) -> [u8; RESPONSE_BYTES] {
    let mut frame = [0; RESPONSE_BYTES];
    frame[..wire::HEADER].copy_from_slice(&wire::header(PROTOCOL_VERSION, id, STILL_LOCKING));
    frame
}

pub fn decode_unlock_reply(
    id: RequestId,
    frame: &[u8],
) -> Result<Option<Reply>, wire::DecodeError> {
    if frame == encode_still_locking(id) && id.0 != [0; 16] {
        return Ok(None);
    }
    super::decode_migrated_folder_open_reply(id, frame).map(Some)
}

/// Names for what an unlock finds in the way of a protected folder. The service
/// renames it to the first free one, and the desktop tells the owner about it.
pub fn found_while_locked(path: &str) -> impl Iterator<Item = String> + '_ {
    (1..100).map(move |number| match number {
        1 => format!("{path} (found while locked)"),
        _ => format!("{path} (found while locked {number})"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: RequestId = RequestId([7; 16]);

    #[test]
    fn states_round_trip_without_a_receipt() {
        for state in [
            State::Locked,
            State::Unlocking,
            State::Unlocked {
                collection: [9; 16],
            },
            State::Unsaved {
                collection: [9; 16],
            },
            State::Locking,
        ] {
            let frame = encode_reply(ID, Ok(state));
            assert_eq!(decode_reply(ID, &frame), Ok(Ok(state)));
        }
    }

    #[test]
    fn unlocked_reply_carrying_receipt_bytes_is_rejected() {
        let mut frame = encode_reply(
            ID,
            Ok(State::Unlocked {
                collection: [9; 16],
            }),
        );
        frame[wire::HEADER + 1] = 1;
        assert!(decode_reply(ID, &frame).is_err());
    }

    #[test]
    fn still_locking_is_distinct_from_an_unlock_reply() {
        assert_eq!(decode_unlock_reply(ID, &encode_still_locking(ID)), Ok(None));
    }
}
