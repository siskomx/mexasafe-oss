//! Initial hardware enrollment requests to the installed local broker.

use crate::{PROTOCOL_VERSION, RequestId, VaultId, wire};

use super::{DENIED, RESPONSE_BYTES, Refusal, UNAVAILABLE};

/// Initial enrollment includes both credential creation and confirmation.
pub const INITIAL_ENROLLMENT_MS: u64 = 120_000;

pub(super) const START: u8 = 12;
pub(super) const STATUS: u8 = 13;
pub(super) const START_SHARED: u8 = 242;
const PENDING: u8 = 13;
const COMMITTED: u8 = 14;
const FAILED: u8 = 15;
const UNCONFIRMED: u8 = 16;
const READY_TO_ASSOCIATE: u8 = 17;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Request {
    Start(VaultId),
    StartShared(VaultId),
    Status(RequestId),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum State {
    Pending(RequestId),
    Committed([u8; 16]),
    ReadyToAssociate([u8; 16]),
    Failed,
    Unconfirmed,
}

pub fn encode_request(
    id: RequestId,
    request: Request,
) -> Result<[u8; RESPONSE_BYTES], wire::DecodeError> {
    let (tag, payload) = match request {
        Request::Start(vault) => (START, vault.0),
        Request::StartShared(vault) => (START_SHARED, vault.0),
        Request::Status(ticket) => (STATUS, ticket.0),
    };
    if id.0 == [0; 16] || payload == [0; 16] {
        return Err(wire::DecodeError::InvalidLength);
    }
    Ok(encode(id, tag, payload))
}

pub(super) fn decode_request(
    id: RequestId,
    tag: u8,
    payload: &[u8],
) -> Result<Request, wire::DecodeError> {
    let payload = payload
        .try_into()
        .map_err(|_| wire::DecodeError::InvalidLength)?;
    if id.0 == [0; 16] || payload == [0; 16] {
        return Err(wire::DecodeError::InvalidLength);
    }
    match tag {
        START => Ok(Request::Start(VaultId(payload))),
        START_SHARED => Ok(Request::StartShared(VaultId(payload))),
        STATUS => Ok(Request::Status(RequestId(payload))),
        _ => Err(wire::DecodeError::UnknownTag),
    }
}

pub fn encode_reply(id: RequestId, state: Result<State, Refusal>) -> [u8; RESPONSE_BYTES] {
    let (tag, payload) = match state {
        Ok(State::Pending(ticket)) => (PENDING, ticket.0),
        Ok(State::Committed(record)) => (COMMITTED, record),
        Ok(State::ReadyToAssociate(record)) => (READY_TO_ASSOCIATE, record),
        Ok(State::Failed) => (FAILED, [0; 16]),
        Ok(State::Unconfirmed) => (UNCONFIRMED, [0; 16]),
        Err(Refusal::Denied) => (DENIED, [0; 16]),
        Err(Refusal::Unavailable) => (UNAVAILABLE, [0; 16]),
    };
    encode(id, tag, payload)
}

pub fn decode_reply(
    expected: RequestId,
    bytes: &[u8],
) -> Result<Result<State, Refusal>, wire::DecodeError> {
    let (id, tag, payload) = wire::split_header(bytes)?;
    let payload: [u8; 16] = payload
        .try_into()
        .map_err(|_| wire::DecodeError::InvalidLength)?;
    if id != expected || id.0 == [0; 16] {
        return Err(wire::DecodeError::UnknownTag);
    }
    match tag {
        PENDING if payload != [0; 16] => Ok(Ok(State::Pending(RequestId(payload)))),
        COMMITTED if payload != [0; 16] => Ok(Ok(State::Committed(payload))),
        READY_TO_ASSOCIATE if payload != [0; 16] => Ok(Ok(State::ReadyToAssociate(payload))),
        FAILED if payload == [0; 16] => Ok(Ok(State::Failed)),
        UNCONFIRMED if payload == [0; 16] => Ok(Ok(State::Unconfirmed)),
        DENIED if payload == [0; 16] => Ok(Err(Refusal::Denied)),
        UNAVAILABLE if payload == [0; 16] => Ok(Err(Refusal::Unavailable)),
        _ => Err(wire::DecodeError::UnknownTag),
    }
}

fn encode(id: RequestId, tag: u8, payload: [u8; 16]) -> [u8; RESPONSE_BYTES] {
    let mut frame = [0; RESPONSE_BYTES];
    frame[..wire::HEADER].copy_from_slice(&wire::header(PROTOCOL_VERSION, id, tag));
    frame[wire::HEADER..].copy_from_slice(&payload);
    frame
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::broker::{self, Command};

    #[test]
    fn enrollment_start_and_status_are_correlated_and_bounded() {
        let id = RequestId([1; 16]);
        let ticket = RequestId([2; 16]);
        for command in [
            Request::Start(VaultId([3; 16])),
            Request::StartShared(VaultId([3; 16])),
            Request::Status(ticket),
        ] {
            let frame = encode_request(id, command).unwrap();
            assert_eq!(
                broker::decode_command(&frame),
                Ok(Command::Enrollment { id, command })
            );
            assert!(broker::decode_command(&frame[..frame.len() - 1]).is_err());
            let mut extra = frame.to_vec();
            extra.push(0);
            assert!(broker::decode_command(&extra).is_err());
        }
        assert!(encode_request(id, Request::Start(VaultId([0; 16]))).is_err());
        assert!(encode_request(id, Request::Status(RequestId([0; 16]))).is_err());
        for state in [
            Ok(State::Pending(ticket)),
            Ok(State::Committed([4; 16])),
            Ok(State::ReadyToAssociate([4; 16])),
            Ok(State::Failed),
            Ok(State::Unconfirmed),
            Err(Refusal::Denied),
            Err(Refusal::Unavailable),
        ] {
            let reply = encode_reply(id, state);
            assert_eq!(decode_reply(id, &reply), Ok(state));
            assert!(decode_reply(ticket, &reply).is_err());
        }
        let reply = encode_reply(id, Ok(State::Committed([4; 16])));
        assert!(broker::decode_association_reply(id, &reply).is_err());
        let empty = encode_reply(id, Ok(State::Committed([0; 16])));
        assert!(decode_reply(id, &empty).is_err());
    }
}
