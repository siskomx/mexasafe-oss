//! Installed broker intake for a one-use removal and its sign-in-bound receipt.

use crate::{PROTOCOL_VERSION, RequestId, ResourceId, VaultId, VersionId, wire};

use super::{Refusal, restore};

pub use restore::{State, encode_reply};
pub(super) const START: u8 = 151;
pub(super) const STATUS: u8 = 152;
pub(super) const VAULT_STATUS: u8 = 185;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Start {
    pub vault: VaultId,
    pub resource: ResourceId,
    pub current: VersionId,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Request {
    Start(Start),
    Status(RequestId),
    VaultStatus { vault: VaultId, ticket: RequestId },
}

pub fn encode_request(id: RequestId, request: Request) -> Result<Vec<u8>, wire::DecodeError> {
    let mut frame = Vec::with_capacity(wire::HEADER + 48);
    match request {
        Request::Start(start) => {
            frame.extend(wire::header(PROTOCOL_VERSION, id, START));
            frame.extend(start.vault.0);
            frame.extend(start.resource.0);
            frame.extend(start.current.0);
        }
        Request::Status(ticket) => {
            frame.extend(wire::header(PROTOCOL_VERSION, id, STATUS));
            frame.extend(ticket.0);
        }
        Request::VaultStatus { vault, ticket } => {
            frame.extend(wire::header(PROTOCOL_VERSION, id, VAULT_STATUS));
            frame.extend(vault.0);
            frame.extend(ticket.0);
        }
    }
    let (_, tag, payload) = wire::split_header(&frame)?;
    decode_request(id, tag, payload)?;
    Ok(frame)
}

pub(super) fn decode_request(
    id: RequestId,
    tag: u8,
    payload: &[u8],
) -> Result<Request, wire::DecodeError> {
    use wire::DecodeError::{InvalidLength, UnknownTag};
    if id.0 == [0; 16] {
        return Err(InvalidLength);
    }
    match tag {
        START => {
            let (fields, remainder) = payload.as_chunks::<16>();
            let &[vault, resource, current] = fields else {
                return Err(InvalidLength);
            };
            if !remainder.is_empty() || fields.contains(&[0; 16]) {
                return Err(InvalidLength);
            }
            Ok(Request::Start(Start {
                vault: VaultId(vault),
                resource: ResourceId(resource),
                current: VersionId(current),
            }))
        }
        STATUS => {
            let ticket = payload.try_into().map_err(|_| InvalidLength)?;
            if ticket == [0; 16] {
                return Err(InvalidLength);
            }
            Ok(Request::Status(RequestId(ticket)))
        }
        VAULT_STATUS => {
            let (vault, ticket) = restore::decode_vault_status(payload)?;
            Ok(Request::VaultStatus { vault, ticket })
        }
        _ => Err(UnknownTag),
    }
}

/// A committed receipt carries the version removed from the current vault.
pub fn decode_reply(
    id: RequestId,
    request: Request,
    frame: &[u8],
) -> Result<Result<State, Refusal>, wire::DecodeError> {
    let ticket = match request {
        Request::Start(_) => id,
        Request::Status(ticket) | Request::VaultStatus { ticket, .. } => ticket,
    };
    let outcome = restore::decode_receipt(id, ticket, frame)?;
    if let (Request::Start(start), Ok(State::Committed(removed))) = (request, outcome)
        && removed != start.current
    {
        return Err(wire::DecodeError::UnknownTag);
    }
    Ok(outcome)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delete_start_binds_current_version_and_status_binds_receipt() {
        let id = RequestId([1; 16]);
        let ticket = RequestId([2; 16]);
        let current = VersionId([5; 16]);
        let start = Request::Start(Start {
            vault: VaultId([3; 16]),
            resource: ResourceId([4; 16]),
            current,
        });
        for request in [start, Request::Status(ticket)] {
            let frame = encode_request(id, request).unwrap();
            assert_eq!(
                super::super::decode_command(&frame),
                Ok(super::super::Command::Delete {
                    id,
                    command: request
                })
            );
            assert!(super::super::decode_command(&frame[..frame.len() - 1]).is_err());
        }
        let result = Ok(State::Committed(current));
        assert_eq!(
            decode_reply(id, start, &encode_reply(id, result)),
            Ok(result)
        );
        assert!(
            decode_reply(
                id,
                start,
                &encode_reply(id, Ok(State::Committed(VersionId([6; 16]))))
            )
            .is_err()
        );
        assert!(
            decode_reply(
                id,
                Request::Status(ticket),
                &encode_reply(id, Ok(State::Pending(id)))
            )
            .is_err()
        );
    }
}
