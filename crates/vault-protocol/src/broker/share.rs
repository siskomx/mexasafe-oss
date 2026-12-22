//! Local sharing invitations carried over the authenticated broker pipe.

use crate::{PROTOCOL_VERSION, RequestId, ResourceId, VaultId, wire};

use super::{DENIED, Mode, RESPONSE_BYTES, Refusal, UNAVAILABLE};

pub(super) const START: u8 = 27;
pub(super) const JOIN: u8 = 28;
pub(super) const STATUS: u8 = 29;
pub(super) const REMOVE: u8 = 30;
pub(super) const REMOVE_HOSTED: u8 = 181;
pub(super) const REINSTATE_HOSTED: u8 = 182;
const REINSTATED: u8 = 183;
pub(super) const OFFER_PROTECTED: u8 = 111;
pub(super) const REVOKE_PROTECTED: u8 = 112;
const OFFERED: u8 = 113;
const INVITED: u8 = 43;
const PENDING: u8 = 44;
const SHARED: u8 = 45;
const DECLINED: u8 = 46;
const FAILED: u8 = 47;
const UNCONFIRMED: u8 = 48;
const REMOVED: u8 = 49;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Invitation {
    pub vault: VaultId,
    pub resource: ResourceId,
    pub recipient: [u8; 16],
    pub mode: Mode,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Request {
    Start(Invitation),
    Remove(Invitation),
    RemoveHosted(Invitation),
    ReinstateHosted(Invitation),
    OfferProtected(Invitation),
    RevokeProtected(Invitation),
    Join(RequestId),
    Status(RequestId),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum State {
    Invited(RequestId),
    Pending(RequestId),
    Shared,
    Removed,
    Reinstated,
    Offered,
    Declined,
    Failed,
    Unconfirmed,
}

pub fn encode_request(id: RequestId, request: Request) -> Result<Vec<u8>, wire::DecodeError> {
    let mut frame = Vec::with_capacity(wire::HEADER + 49);
    match request {
        Request::Start(invite)
        | Request::Remove(invite)
        | Request::RemoveHosted(invite)
        | Request::ReinstateHosted(invite)
        | Request::OfferProtected(invite)
        | Request::RevokeProtected(invite) => {
            let tag = match request {
                Request::Start(_) => START,
                Request::Remove(_) => REMOVE,
                Request::RemoveHosted(_) => REMOVE_HOSTED,
                Request::ReinstateHosted(_) => REINSTATE_HOSTED,
                Request::OfferProtected(_) => OFFER_PROTECTED,
                Request::RevokeProtected(_) => REVOKE_PROTECTED,
                _ => return Err(wire::DecodeError::UnknownTag),
            };
            frame.extend(wire::header(PROTOCOL_VERSION, id, tag));
            frame.extend(invite.vault.0);
            frame.extend(invite.resource.0);
            frame.extend(invite.recipient);
            frame.push(match invite.mode {
                Mode::View => 1,
                Mode::Edit => 2,
            });
        }
        Request::Join(ticket) | Request::Status(ticket) => {
            let tag = if matches!(request, Request::Join(_)) {
                JOIN
            } else {
                STATUS
            };
            frame.extend(wire::header(PROTOCOL_VERSION, id, tag));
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
    let (first, rest) = payload.split_first_chunk::<16>().ok_or(InvalidLength)?;
    if id.0 == [0; 16] || *first == [0; 16] {
        return Err(InvalidLength);
    }
    match tag {
        START | REMOVE | REMOVE_HOSTED | REINSTATE_HOSTED | OFFER_PROTECTED | REVOKE_PROTECTED => {
            let (resource, rest) = rest.split_first_chunk::<16>().ok_or(InvalidLength)?;
            let (recipient, mode) = rest.split_first_chunk::<16>().ok_or(InvalidLength)?;
            if *resource == [0; 16] || *recipient == [0; 16] {
                return Err(InvalidLength);
            }
            let mode = match mode {
                [1] => Mode::View,
                [2] => Mode::Edit,
                [_] => return Err(UnknownTag),
                _ => return Err(InvalidLength),
            };
            let scope = Invitation {
                vault: VaultId(*first),
                resource: ResourceId(*resource),
                recipient: *recipient,
                mode,
            };
            match tag {
                START => Ok(Request::Start(scope)),
                REMOVE => Ok(Request::Remove(scope)),
                REMOVE_HOSTED if mode == Mode::View => Ok(Request::RemoveHosted(scope)),
                REINSTATE_HOSTED if mode == Mode::View => Ok(Request::ReinstateHosted(scope)),
                OFFER_PROTECTED => Ok(Request::OfferProtected(scope)),
                REVOKE_PROTECTED => Ok(Request::RevokeProtected(scope)),
                _ => Err(UnknownTag),
            }
        }
        JOIN if rest.is_empty() => Ok(Request::Join(RequestId(*first))),
        STATUS if rest.is_empty() => Ok(Request::Status(RequestId(*first))),
        JOIN | STATUS => Err(InvalidLength),
        _ => Err(UnknownTag),
    }
}

pub fn encode_reply(id: RequestId, result: Result<State, Refusal>) -> [u8; RESPONSE_BYTES] {
    let (tag, payload) = match result {
        Ok(State::Invited(ticket)) => (INVITED, ticket.0),
        Ok(State::Pending(ticket)) => (PENDING, ticket.0),
        Ok(State::Shared) => (SHARED, [0; 16]),
        Ok(State::Removed) => (REMOVED, [0; 16]),
        Ok(State::Reinstated) => (REINSTATED, [0; 16]),
        Ok(State::Offered) => (OFFERED, [0; 16]),
        Ok(State::Declined) => (DECLINED, [0; 16]),
        Ok(State::Failed) => (FAILED, [0; 16]),
        Ok(State::Unconfirmed) => (UNCONFIRMED, [0; 16]),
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
        INVITED if payload != [0; 16] => Ok(Ok(State::Invited(RequestId(payload)))),
        PENDING if payload != [0; 16] => Ok(Ok(State::Pending(RequestId(payload)))),
        SHARED if payload == [0; 16] => Ok(Ok(State::Shared)),
        REMOVED if payload == [0; 16] => Ok(Ok(State::Removed)),
        REINSTATED if payload == [0; 16] => Ok(Ok(State::Reinstated)),
        OFFERED if payload == [0; 16] => Ok(Ok(State::Offered)),
        DECLINED if payload == [0; 16] => Ok(Ok(State::Declined)),
        FAILED if payload == [0; 16] => Ok(Ok(State::Failed)),
        UNCONFIRMED if payload == [0; 16] => Ok(Ok(State::Unconfirmed)),
        DENIED if payload == [0; 16] => Ok(Err(Refusal::Denied)),
        UNAVAILABLE if payload == [0; 16] => Ok(Err(Refusal::Unavailable)),
        _ => Err(UnknownTag),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::broker::{Command, decode_command};

    #[test]
    fn protected_share_edits_use_distinct_offer_and_revoke_requests() {
        let id = RequestId([1; 16]);
        let invitation = Invitation {
            vault: VaultId([2; 16]),
            resource: ResourceId([3; 16]),
            recipient: [4; 16],
            mode: Mode::Edit,
        };
        for request in [
            Request::OfferProtected(invitation),
            Request::RevokeProtected(invitation),
        ] {
            let frame = encode_request(id, request).unwrap();
            assert_eq!(
                decode_command(&frame),
                Ok(Command::Share {
                    id,
                    command: request
                })
            );
        }
        assert!(encode_request(id, Request::ReinstateHosted(invitation)).is_err());
        let reply = encode_reply(id, Ok(State::Offered));
        assert_eq!(decode_reply(id, &reply), Ok(Ok(State::Offered)));
    }

    #[test]
    fn invitation_commands_require_exact_frames_and_bound_scope() {
        let id = RequestId([1; 16]);
        let ticket = RequestId([2; 16]);
        let invite = Invitation {
            vault: VaultId([3; 16]),
            resource: ResourceId([4; 16]),
            recipient: [5; 16],
            mode: Mode::Edit,
        };
        for command in [
            Request::Start(invite),
            Request::Remove(invite),
            Request::RemoveHosted(Invitation {
                mode: Mode::View,
                ..invite
            }),
            Request::ReinstateHosted(Invitation {
                mode: Mode::View,
                ..invite
            }),
            Request::Join(ticket),
            Request::Status(ticket),
        ] {
            let mut frame = encode_request(id, command).unwrap();
            assert_eq!(decode_command(&frame), Ok(Command::Share { id, command }));
            assert!(decode_command(&frame[..frame.len() - 1]).is_err());
            frame.push(0);
            assert!(decode_command(&frame).is_err());
        }
        let mut frame = encode_request(id, Request::Start(invite)).unwrap();
        *frame.last_mut().unwrap() = 0;
        assert!(decode_command(&frame).is_err());
        assert!(
            encode_request(
                id,
                Request::Start(Invitation {
                    recipient: [0; 16],
                    ..invite
                })
            )
            .is_err()
        );
        assert!(encode_request(id, Request::Join(RequestId([0; 16]))).is_err());
    }

    #[test]
    fn share_replies_are_correlated() {
        let id = RequestId([1; 16]);
        let ticket = RequestId([2; 16]);
        for state in [
            Ok(State::Invited(ticket)),
            Ok(State::Pending(ticket)),
            Ok(State::Shared),
            Ok(State::Reinstated),
            Ok(State::Removed),
            Ok(State::Declined),
            Ok(State::Failed),
            Ok(State::Unconfirmed),
            Err(Refusal::Denied),
            Err(Refusal::Unavailable),
        ] {
            let reply = encode_reply(id, state);
            assert_eq!(decode_reply(id, &reply), Ok(state));
            assert!(decode_reply(ticket, &reply).is_err());
        }
    }
}
