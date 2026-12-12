//! Start or observe history maintenance from a bound metadata client.

use std::num::NonZeroU64;

use crate::{RequestId, SessionId, broker::Refusal, wire};

use super::{Error, assemble, take};

const RETENTION: u8 = 255;
const REQUEST_BYTES: usize = wire::HEADER + 33;
const PURGE_REQUEST_BYTES: usize = wire::HEADER + 49;
pub const REPLY_BYTES: usize = wire::HEADER + 1;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Request {
    pub id: RequestId,
    pub session: SessionId,
    pub action: Action,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Action {
    Start {
        expected_revision: u64,
        minimum: Option<NonZeroU64>,
    },
    StartPurge {
        expected_revision: u64,
        oldest: u64,
        current: u64,
        retain_from: u64,
    },
    StartRestore {
        current: u64,
        retained: u64,
    },
    Status(RequestId),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum State {
    Pending,
    Committed,
    Declined,
    StaleReview,
    Unconfirmed,
    Failed,
    Busy,
}

impl Request {
    pub fn encode(self) -> Result<Vec<u8>, Error> {
        let bytes = match self.action {
            Action::StartPurge { .. } => PURGE_REQUEST_BYTES,
            Action::Start { .. } | Action::StartRestore { .. } | Action::Status(_) => REQUEST_BYTES,
        };
        let mut frame = vec![0; bytes];
        match self.action {
            Action::Start {
                expected_revision,
                minimum,
            } => assemble(
                self.id,
                RETENTION,
                &[
                    &self.session.0,
                    &[1],
                    &expected_revision.to_le_bytes(),
                    &minimum.map_or(0, NonZeroU64::get).to_le_bytes(),
                ],
                &mut frame,
            )?,
            Action::StartPurge {
                expected_revision,
                oldest,
                current,
                retain_from,
            } => assemble(
                self.id,
                RETENTION,
                &[
                    &self.session.0,
                    &[3],
                    &expected_revision.to_le_bytes(),
                    &oldest.to_le_bytes(),
                    &current.to_le_bytes(),
                    &retain_from.to_le_bytes(),
                ],
                &mut frame,
            )?,
            Action::StartRestore { current, retained } => assemble(
                self.id,
                RETENTION,
                &[
                    &self.session.0,
                    &[4],
                    &current.to_le_bytes(),
                    &retained.to_le_bytes(),
                ],
                &mut frame,
            )?,
            Action::Status(ticket) => assemble(
                self.id,
                RETENTION,
                &[&self.session.0, &[2], &ticket.0],
                &mut frame,
            )?,
        };
        decode_request(&frame)?;
        Ok(frame)
    }
}

pub fn is_request(frame: &[u8]) -> bool {
    frame.get(wire::HEADER - 1) == Some(&RETENTION)
}

pub fn decode_request(frame: &[u8]) -> Result<Request, Error> {
    let (id, tag, mut payload) = wire::split_header(frame).map_err(Error::Wire)?;
    if !matches!(frame.len(), REQUEST_BYTES | PURGE_REQUEST_BYTES)
        || tag != RETENTION
        || id.0 == [0; 16]
    {
        return Err(Error::InvalidLength);
    }
    let session = SessionId(take(&mut payload)?);
    if session.0 == [0; 16] {
        return Err(Error::InvalidLength);
    }
    let action = match take::<1>(&mut payload)?[0] {
        1 => {
            let expected_revision = u64::from_le_bytes(take(&mut payload)?);
            let minimum = u64::from_le_bytes(take(&mut payload)?);
            if minimum > i64::MAX as u64 {
                return Err(Error::InvalidLength);
            }
            Action::Start {
                expected_revision,
                minimum: NonZeroU64::new(minimum),
            }
        }
        2 => {
            let ticket = RequestId(take(&mut payload)?);
            if ticket.0 == [0; 16] {
                return Err(Error::InvalidLength);
            }
            Action::Status(ticket)
        }
        3 => {
            let expected_revision = u64::from_le_bytes(take(&mut payload)?);
            let oldest = u64::from_le_bytes(take(&mut payload)?);
            let current = u64::from_le_bytes(take(&mut payload)?);
            let retain_from = u64::from_le_bytes(take(&mut payload)?);
            if expected_revision == 0
                || oldest == 0
                || oldest >= retain_from
                || retain_from > current
                || current > i64::MAX as u64
            {
                return Err(Error::InvalidLength);
            }
            Action::StartPurge {
                expected_revision,
                oldest,
                current,
                retain_from,
            }
        }
        4 => {
            let current = u64::from_le_bytes(take(&mut payload)?);
            let retained = u64::from_le_bytes(take(&mut payload)?);
            if retained == 0 || retained >= current || current >= i64::MAX as u64 {
                return Err(Error::InvalidLength);
            }
            Action::StartRestore { current, retained }
        }
        _ => return Err(Error::InvalidLength),
    };
    if !payload.is_empty() {
        return Err(Error::InvalidLength);
    }
    Ok(Request {
        id,
        session,
        action,
    })
}

pub fn encode_reply(id: RequestId, result: Result<State, Refusal>) -> [u8; REPLY_BYTES] {
    let mut frame = [0; REPLY_BYTES];
    frame[..wire::HEADER].copy_from_slice(&wire::header(crate::PROTOCOL_VERSION, id, RETENTION));
    frame[wire::HEADER] = match result {
        Ok(State::Pending) => 1,
        Ok(State::Committed) => 2,
        Ok(State::Declined) => 3,
        Ok(State::StaleReview) => 4,
        Ok(State::Unconfirmed) => 5,
        Ok(State::Failed) => 6,
        Err(Refusal::Denied) => 7,
        Err(Refusal::Unavailable) => 8,
        Ok(State::Busy) => 9,
    };
    frame
}

pub fn decode_reply(request: Request, frame: &[u8]) -> Result<Result<State, Refusal>, Error> {
    let (id, tag, payload) = wire::split_header(frame).map_err(Error::Wire)?;
    if id != request.id || tag != RETENTION {
        return Err(Error::WrongResponse);
    }
    match payload {
        [1] => Ok(Ok(State::Pending)),
        [2] => Ok(Ok(State::Committed)),
        [3] => Ok(Ok(State::Declined)),
        [4] => Ok(Ok(State::StaleReview)),
        [5] => Ok(Ok(State::Unconfirmed)),
        [6] => Ok(Ok(State::Failed)),
        [7] => Ok(Err(Refusal::Denied)),
        [8] => Ok(Err(Refusal::Unavailable)),
        [9] => Ok(Ok(State::Busy)),
        _ => Err(Error::InvalidLength),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn start_and_status_requests_have_distinct_scope_and_correlated_replies() {
        let request = Request {
            id: RequestId([1; 16]),
            session: SessionId([2; 16]),
            action: Action::Start {
                expected_revision: 0,
                minimum: NonZeroU64::new(12),
            },
        };
        let encoded = request.encode().unwrap();
        assert_eq!(decode_request(&encoded), Ok(request));
        assert!(decode_request(&encoded[..encoded.len() - 1]).is_err());
        let purge = Request {
            action: Action::StartPurge {
                expected_revision: 3,
                oldest: 1,
                current: 10,
                retain_from: 6,
            },
            ..request
        };
        let encoded_purge = purge.encode().unwrap();
        assert_eq!(decode_request(&encoded_purge), Ok(purge));
        assert!(decode_request(&encoded_purge[..encoded_purge.len() - 1]).is_err());
        let restore = Request {
            action: Action::StartRestore {
                current: 12,
                retained: 8,
            },
            ..request
        };
        assert_eq!(decode_request(&restore.encode().unwrap()), Ok(restore));
        assert!(
            Request {
                action: Action::StartRestore {
                    current: 12,
                    retained: 12
                },
                ..restore
            }
            .encode()
            .is_err()
        );
        let status = Request {
            id: RequestId([3; 16]),
            action: Action::Status(request.id),
            ..request
        };
        assert_eq!(decode_request(&status.encode().unwrap()), Ok(status));
        let reply = encode_reply(status.id, Ok(State::Committed));
        assert_eq!(decode_reply(status, &reply), Ok(Ok(State::Committed)));
        assert!(decode_reply(request, &reply).is_err());
        assert!(decode_request(&reply).is_err());
    }
}
