//! Approve an export from the protected file-details window.

use std::fmt;

use crate::{
    RequestId, SessionId, VersionId,
    broker::{Refusal, export},
    prompt::export::MAX_DESTINATION_BYTES,
    wire,
};

use super::{Error, assemble, take};

const START: u8 = 206;
const STATUS: u8 = 207;
pub const REQUEST_BYTES: usize = wire::HEADER + 32 + MAX_DESTINATION_BYTES;
pub const REPLY_BYTES: usize = crate::broker::RESPONSE_BYTES;

#[derive(Clone, Copy)]
pub enum Action<'a> {
    Start {
        version: VersionId,
        destination: &'a str,
    },
    Status(RequestId),
}

#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub id: RequestId,
    pub session: SessionId,
    pub action: Action<'a>,
}

impl fmt::Debug for Request<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ExportRequest")
            .field("id", &self.id)
            .field("session", &self.session)
            .finish_non_exhaustive()
    }
}

impl Request<'_> {
    pub fn encode(self, output: &mut [u8]) -> Result<usize, Error> {
        if [self.id.0, self.session.0].contains(&[0; 16]) {
            return Err(Error::InvalidLength);
        }
        match self.action {
            Action::Start {
                version,
                destination,
            } if version.0 != [0; 16] && export::destination_name(destination).is_some() => {
                assemble(
                    self.id,
                    START,
                    &[&self.session.0, &version.0, destination.as_bytes()],
                    output,
                )
            }
            Action::Status(ticket) if ticket.0 != [0; 16] => {
                assemble(self.id, STATUS, &[&self.session.0, &ticket.0], output)
            }
            _ => Err(Error::InvalidLength),
        }
    }
}

pub fn is_request(frame: &[u8]) -> bool {
    matches!(frame.get(wire::HEADER - 1), Some(&START | &STATUS))
}

pub fn decode_request(frame: &[u8]) -> Result<Request<'_>, Error> {
    if frame.len() > REQUEST_BYTES {
        return Err(Error::InvalidLength);
    }
    let (id, tag, mut payload) = wire::split_header(frame).map_err(Error::Wire)?;
    let session = SessionId(take(&mut payload)?);
    let subject = take(&mut payload)?;
    if [id.0, session.0, subject].contains(&[0; 16]) {
        return Err(Error::InvalidLength);
    }
    let action = match tag {
        START => {
            let destination = std::str::from_utf8(payload).map_err(|_| Error::InvalidName)?;
            if export::destination_name(destination).is_none() {
                return Err(Error::InvalidName);
            }
            Action::Start {
                version: VersionId(subject),
                destination,
            }
        }
        STATUS if payload.is_empty() => Action::Status(RequestId(subject)),
        _ => return Err(Error::WrongResponse),
    };
    Ok(Request {
        id,
        session,
        action,
    })
}

pub fn decode_reply(
    request: Request<'_>,
    frame: &[u8],
) -> Result<Result<export::Receipt, Refusal>, Error> {
    let (ticket, starting) = match request.action {
        Action::Start { .. } => (request.id, true),
        Action::Status(ticket) => (ticket, false),
    };
    export::decode_receipt(request.id, Some(ticket), starting, frame).map_err(Error::Wire)
}
