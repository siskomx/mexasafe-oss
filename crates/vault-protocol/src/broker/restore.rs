//! Broker intake for one version restore and its logon-bound receipt.

use super::{DENIED, RESPONSE_BYTES, Refusal, UNAVAILABLE};
use crate::{PROTOCOL_VERSION, RequestId, ResourceId, VaultId, VersionId, wire};

pub(super) const START: u8 = 141;
pub(super) const STATUS: u8 = 142;
pub(super) const START_DELETED: u8 = 153;
pub(super) const VAULT_STATUS: u8 = 184;
const PENDING: u8 = 143;
const COMMITTED: u8 = 144;
const DECLINED: u8 = 145;
const FAILED: u8 = 146;
const UNCONFIRMED: u8 = 147;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Start {
    pub vault: VaultId,
    pub resource: ResourceId,
    pub retained: VersionId,
    pub current: VersionId,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DeletedStart {
    pub vault: VaultId,
    pub resource: ResourceId,
    pub retained: VersionId,
    pub removed: VersionId,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Request {
    Start(Start),
    StartDeleted(DeletedStart),
    Status(RequestId),
    VaultStatus { vault: VaultId, ticket: RequestId },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum State {
    Pending(RequestId),
    Committed(VersionId),
    Declined,
    Failed,
    Unconfirmed,
}

pub fn encode_request(id: RequestId, request: Request) -> Result<Vec<u8>, wire::DecodeError> {
    let mut frame = Vec::with_capacity(wire::HEADER + 64);
    match request {
        Request::Start(start) => {
            frame.extend(wire::header(PROTOCOL_VERSION, id, START));
            frame.extend(start.vault.0);
            frame.extend(start.resource.0);
            frame.extend(start.retained.0);
            frame.extend(start.current.0);
        }
        Request::StartDeleted(start) => {
            frame.extend(wire::header(PROTOCOL_VERSION, id, START_DELETED));
            frame.extend(start.vault.0);
            frame.extend(start.resource.0);
            frame.extend(start.retained.0);
            frame.extend(start.removed.0);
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
        START | START_DELETED => {
            let fields: &[[u8; 16]; 4] = payload
                .as_chunks::<16>()
                .0
                .try_into()
                .map_err(|_| InvalidLength)?;
            let &[vault, resource, retained, current] = fields;
            if payload.len() != 64
                || fields.contains(&[0; 16])
                || (tag == START && retained == current)
            {
                return Err(InvalidLength);
            }
            Ok(if tag == START {
                Request::Start(Start {
                    vault: VaultId(vault),
                    resource: ResourceId(resource),
                    retained: VersionId(retained),
                    current: VersionId(current),
                })
            } else {
                Request::StartDeleted(DeletedStart {
                    vault: VaultId(vault),
                    resource: ResourceId(resource),
                    retained: VersionId(retained),
                    removed: VersionId(current),
                })
            })
        }
        STATUS => {
            let ticket = payload.try_into().map_err(|_| InvalidLength)?;
            if ticket == [0; 16] {
                return Err(InvalidLength);
            }
            Ok(Request::Status(RequestId(ticket)))
        }
        VAULT_STATUS => {
            let (vault, ticket) = decode_vault_status(payload)?;
            Ok(Request::VaultStatus { vault, ticket })
        }
        _ => Err(UnknownTag),
    }
}

pub(super) fn decode_vault_status(
    payload: &[u8],
) -> Result<(VaultId, RequestId), wire::DecodeError> {
    let (fields, remainder) = payload.as_chunks::<16>();
    let &[vault, ticket] = fields else {
        return Err(wire::DecodeError::InvalidLength);
    };
    if !remainder.is_empty() || [vault, ticket].contains(&[0; 16]) {
        return Err(wire::DecodeError::InvalidLength);
    }
    Ok((VaultId(vault), RequestId(ticket)))
}

pub fn encode_reply(id: RequestId, outcome: Result<State, Refusal>) -> [u8; RESPONSE_BYTES] {
    let (tag, body) = match outcome {
        Ok(State::Pending(ticket)) => (PENDING, ticket.0),
        Ok(State::Committed(version)) => (COMMITTED, version.0),
        Ok(State::Declined) => (DECLINED, [0; 16]),
        Ok(State::Failed) => (FAILED, [0; 16]),
        Ok(State::Unconfirmed) => (UNCONFIRMED, [0; 16]),
        Err(Refusal::Denied) => (DENIED, [0; 16]),
        Err(Refusal::Unavailable) => (UNAVAILABLE, [0; 16]),
    };
    let mut frame = [0; RESPONSE_BYTES];
    frame[..wire::HEADER].copy_from_slice(&wire::header(PROTOCOL_VERSION, id, tag));
    frame[wire::HEADER..].copy_from_slice(&body);
    frame
}

pub fn decode_reply(
    id: RequestId,
    request: Request,
    frame: &[u8],
) -> Result<Result<State, Refusal>, wire::DecodeError> {
    let ticket = match request {
        Request::Start(_) | Request::StartDeleted(_) => id,
        Request::Status(ticket) | Request::VaultStatus { ticket, .. } => ticket,
    };
    decode_receipt(id, ticket, frame)
}

pub(crate) fn decode_receipt(
    id: RequestId,
    ticket: RequestId,
    frame: &[u8],
) -> Result<Result<State, Refusal>, wire::DecodeError> {
    use wire::DecodeError::{InvalidLength, UnknownTag};
    let (actual, tag, payload) = wire::split_header(frame)?;
    let value: [u8; 16] = payload.try_into().map_err(|_| InvalidLength)?;
    if actual != id || id.0 == [0; 16] {
        return Err(UnknownTag);
    }
    match tag {
        PENDING if value == ticket.0 && value != [0; 16] => Ok(Ok(State::Pending(ticket))),
        COMMITTED if value != [0; 16] => Ok(Ok(State::Committed(VersionId(value)))),
        DECLINED if value == [0; 16] => Ok(Ok(State::Declined)),
        FAILED if value == [0; 16] => Ok(Ok(State::Failed)),
        UNCONFIRMED if value == [0; 16] => Ok(Ok(State::Unconfirmed)),
        DENIED if value == [0; 16] => Ok(Err(Refusal::Denied)),
        UNAVAILABLE if value == [0; 16] => Ok(Err(Refusal::Unavailable)),
        _ => Err(UnknownTag),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restore_intake_binds_both_versions_and_the_receipt_ticket() {
        let id = RequestId([1; 16]);
        let ticket = RequestId([2; 16]);
        let start = Start {
            vault: VaultId([3; 16]),
            resource: ResourceId([4; 16]),
            retained: VersionId([5; 16]),
            current: VersionId([6; 16]),
        };
        let deleted = Request::StartDeleted(DeletedStart {
            vault: start.vault,
            resource: start.resource,
            removed: start.current,
            retained: start.current,
        });
        for request in [Request::Start(start), deleted, Request::Status(ticket)] {
            let frame = encode_request(id, request).unwrap();
            assert_eq!(
                super::super::decode_command(&frame),
                Ok(super::super::Command::Restore {
                    id,
                    command: request
                })
            );
            assert!(super::super::decode_command(&frame[..frame.len() - 1]).is_err());
        }
        let status = Request::Status(ticket);
        for state in [
            State::Pending(ticket),
            State::Committed(VersionId([7; 16])),
            State::Declined,
            State::Failed,
            State::Unconfirmed,
        ] {
            let reply = encode_reply(id, Ok(state));
            assert_eq!(decode_reply(id, status, &reply), Ok(Ok(state)));
            assert!(decode_reply(ticket, status, &reply).is_err());
        }
        assert!(decode_reply(id, status, &encode_reply(id, Ok(State::Pending(id)))).is_err());
        assert!(
            encode_request(
                id,
                Request::Start(Start {
                    retained: start.current,
                    ..start
                })
            )
            .is_err()
        );
    }
}
