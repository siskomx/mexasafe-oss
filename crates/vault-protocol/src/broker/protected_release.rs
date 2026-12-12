//! Stop-protecting requests use the exact native mount receipt and a status ticket.

use crate::{PROTOCOL_VERSION, RequestId, VaultId, wire};

use super::{DENIED, OpenReceipt, RESPONSE_BYTES, Refusal, UNAVAILABLE};

pub(super) const START: u8 = 186;
pub(super) const STATUS: u8 = 187;
const PENDING: u8 = 188;
const RESTORED: u8 = 189;
const DECLINED: u8 = 190;
const FAILED: u8 = 192;
const PUBLISHED: u8 = 193;
const DISK_FULL: u8 = 194;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Request {
    pub target: Target,
    pub status: Option<RequestId>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Target {
    Mounted(OpenReceipt),
    Published {
        vault: VaultId,
        collection: [u8; 16],
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum State {
    Pending(RequestId),
    Returned,
    Declined,
    Failed,
    Published,
    InsufficientSpace { required: u64, free: u64 },
}

impl Request {
    pub fn encode(self, id: RequestId) -> Result<Vec<u8>, wire::DecodeError> {
        let mut frame = Vec::with_capacity(wire::HEADER + 49);
        let tag = if self.status.is_some() { STATUS } else { START };
        frame.extend(wire::header(PROTOCOL_VERSION, id, tag));
        match self.target {
            Target::Mounted(mount) => {
                frame.push(1);
                frame.extend(mount.request.0);
                frame.extend(mount.session.0);
            }
            Target::Published { vault, collection } => {
                frame.push(2);
                frame.extend(vault.0);
                frame.extend(collection);
            }
        }
        if let Some(ticket) = self.status {
            frame.extend(ticket.0);
        }
        decode_request(&frame)?;
        Ok(frame)
    }
}

pub(super) fn decode_request(frame: &[u8]) -> Result<(RequestId, Request), wire::DecodeError> {
    use wire::DecodeError::{InvalidLength, UnknownTag};
    let (id, tag, payload) = wire::split_header(frame)?;
    let (&kind, payload) = payload.split_first().ok_or(InvalidLength)?;
    let (receipt, fields) = payload.split_first_chunk::<32>().ok_or(InvalidLength)?;
    let target = match kind {
        1 => Target::Mounted(super::decode_open_receipt(id, receipt)?),
        2 => {
            let [vault, collection] = receipt.as_chunks::<16>().0 else {
                return Err(InvalidLength);
            };
            if id.0 == [0; 16] || *vault == [0; 16] || *collection == [0; 16] {
                return Err(InvalidLength);
            }
            Target::Published {
                vault: VaultId(*vault),
                collection: *collection,
            }
        }
        _ => return Err(UnknownTag),
    };
    let status = match tag {
        START if fields.is_empty() => None,
        STATUS => {
            let ticket = fields.try_into().map_err(|_| InvalidLength)?;
            if ticket == [0; 16] {
                return Err(InvalidLength);
            }
            Some(RequestId(ticket))
        }
        _ => return Err(UnknownTag),
    };
    Ok((id, Request { target, status }))
}

pub fn encode_reply(id: RequestId, result: Result<State, Refusal>) -> [u8; RESPONSE_BYTES] {
    let mut body = [0; 16];
    let tag = match result {
        Ok(State::Pending(ticket)) => {
            body = ticket.0;
            PENDING
        }
        Ok(State::Returned) => RESTORED,
        Ok(State::Declined) => DECLINED,
        Ok(State::Failed) => FAILED,
        Ok(State::Published) => PUBLISHED,
        Ok(State::InsufficientSpace { required, free }) => {
            body[..8].copy_from_slice(&required.to_le_bytes());
            body[8..].copy_from_slice(&free.to_le_bytes());
            DISK_FULL
        }
        Err(Refusal::Denied) => DENIED,
        Err(Refusal::Unavailable) => UNAVAILABLE,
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
    use wire::DecodeError::{InvalidLength, UnknownTag};
    let (actual, tag, payload) = wire::split_header(frame)?;
    let body: [u8; 16] = payload.try_into().map_err(|_| InvalidLength)?;
    if actual != id || id.0 == [0; 16] {
        return Err(UnknownTag);
    }
    match tag {
        PENDING if body == request.status.unwrap_or(id).0 => {
            Ok(Ok(State::Pending(RequestId(body))))
        }
        RESTORED if body == [0; 16] => Ok(Ok(State::Returned)),
        DECLINED if body == [0; 16] => Ok(Ok(State::Declined)),
        FAILED if body == [0; 16] => Ok(Ok(State::Failed)),
        PUBLISHED if body == [0; 16] => Ok(Ok(State::Published)),
        DISK_FULL => {
            let [required, free] = body.as_chunks::<8>().0 else {
                return Err(InvalidLength);
            };
            let (required, free) = (u64::from_le_bytes(*required), u64::from_le_bytes(*free));
            if free >= required {
                return Err(InvalidLength);
            }
            Ok(Ok(State::InsufficientSpace { required, free }))
        }
        DENIED if body == [0; 16] => Ok(Err(Refusal::Denied)),
        UNAVAILABLE if body == [0; 16] => Ok(Err(Refusal::Unavailable)),
        _ => Err(UnknownTag),
    }
}
