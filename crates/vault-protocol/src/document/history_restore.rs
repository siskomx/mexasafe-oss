//! Request a file change from the live metadata worker that displayed the version.

use crate::{
    RequestId, SessionId, VersionId,
    broker::{Refusal, restore},
    wire,
};

use super::{Error, assemble, take};

const START: u8 = 148;
const STATUS: u8 = 149;
const START_DELETED: u8 = 157;
const DELETE: u8 = 160;
pub const REQUEST_BYTES: usize = wire::HEADER + 48;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Request {
    pub id: RequestId,
    pub session: SessionId,
    pub action: Action,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Action {
    Start {
        retained: VersionId,
        current: VersionId,
    },
    StartDeleted {
        retained: VersionId,
        removed: VersionId,
    },
    Delete {
        current: VersionId,
    },
    Status(RequestId),
}

pub fn is_request(frame: &[u8]) -> bool {
    matches!(
        frame.get(wire::HEADER - 1),
        Some(&START | &START_DELETED | &STATUS | &DELETE)
    )
}

impl Request {
    pub fn encode(self, output: &mut [u8]) -> Result<usize, Error> {
        self.validate()?;
        match self.action {
            Action::Start { retained, current } => assemble(
                self.id,
                START,
                &[&self.session.0, &retained.0, &current.0],
                output,
            ),
            Action::StartDeleted { retained, removed } => assemble(
                self.id,
                START_DELETED,
                &[&self.session.0, &retained.0, &removed.0],
                output,
            ),
            Action::Delete { current } => {
                assemble(self.id, DELETE, &[&self.session.0, &current.0], output)
            }
            Action::Status(ticket) => {
                assemble(self.id, STATUS, &[&self.session.0, &ticket.0], output)
            }
        }
    }

    fn validate(self) -> Result<(), Error> {
        if self.id.0 == [0; 16] || self.session.0 == [0; 16] {
            return Err(Error::InvalidLength);
        }
        let valid = match self.action {
            Action::Start { retained, current } => {
                retained != current && retained.0 != [0; 16] && current.0 != [0; 16]
            }
            Action::StartDeleted { retained, removed } => {
                retained.0 != [0; 16] && removed.0 != [0; 16]
            }
            Action::Delete { current } => current.0 != [0; 16],
            Action::Status(ticket) => ticket.0 != [0; 16],
        };
        if !valid {
            return Err(Error::InvalidLength);
        }
        Ok(())
    }
}

pub fn decode_request(frame: &[u8]) -> Result<Request, Error> {
    let (id, tag, mut payload) = wire::split_header(frame).map_err(Error::Wire)?;
    let session = SessionId(take(&mut payload)?);
    let action = match tag {
        START => Action::Start {
            retained: VersionId(take(&mut payload)?),
            current: VersionId(take(&mut payload)?),
        },
        START_DELETED => Action::StartDeleted {
            retained: VersionId(take(&mut payload)?),
            removed: VersionId(take(&mut payload)?),
        },
        DELETE => Action::Delete {
            current: VersionId(take(&mut payload)?),
        },
        STATUS => Action::Status(RequestId(take(&mut payload)?)),
        _ => return Err(Error::Wire(wire::DecodeError::UnknownTag)),
    };
    if !payload.is_empty() {
        return Err(Error::InvalidLength);
    }
    let request = Request {
        id,
        session,
        action,
    };
    request.validate()?;
    Ok(request)
}

pub fn decode_reply(
    request: Request,
    frame: &[u8],
) -> Result<Result<restore::State, Refusal>, Error> {
    let ticket = match request.action {
        Action::Start { .. } | Action::StartDeleted { .. } | Action::Delete { .. } => request.id,
        Action::Status(ticket) => ticket,
    };
    let outcome = restore::decode_receipt(request.id, ticket, frame).map_err(Error::Wire)?;
    if let (Action::Delete { current }, Ok(restore::State::Committed(removed))) =
        (request.action, outcome)
        && current != removed
    {
        return Err(Error::WrongResponse);
    }
    Ok(outcome)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_restore_binds_session_versions_and_receipt() {
        let id = RequestId([1; 16]);
        let ticket = RequestId([2; 16]);
        let mut frame = [0; REQUEST_BYTES + 1];
        let start = Action::Start {
            retained: VersionId([4; 16]),
            current: VersionId([5; 16]),
        };
        let deleted = Action::StartDeleted {
            retained: VersionId([5; 16]),
            removed: VersionId([5; 16]),
        };
        for action in [
            start,
            deleted,
            Action::Delete {
                current: VersionId([5; 16]),
            },
            Action::Status(ticket),
        ] {
            let request = Request {
                id,
                session: SessionId([3; 16]),
                action,
            };
            let used = request.encode(&mut frame).unwrap();
            assert!(is_request(&frame[..used]));
            assert_eq!(decode_request(&frame[..used]), Ok(request));
            assert!(decode_request(&frame[..used - 1]).is_err());
            assert!(decode_request(&frame[..used + 1]).is_err());
            assert!(crate::broker::decode_command(&frame[..used]).is_err());
            let expected = if matches!(action, Action::Status(_)) {
                ticket
            } else {
                id
            };
            let pending = Ok(restore::State::Pending(expected));
            assert_eq!(
                decode_reply(request, &restore::encode_reply(id, pending)),
                Ok(pending)
            );
            assert!(
                decode_reply(
                    request,
                    &restore::encode_reply(id, Ok(restore::State::Pending(RequestId([6; 16]))))
                )
                .is_err()
            );
        }
        let request = Request {
            id,
            session: SessionId([0; 16]),
            action: start,
        };
        assert!(request.encode(&mut frame).is_err());
    }
}
