//! Start or read one logon-bound shared-vault browse receipt.

use crate::{PROTOCOL_VERSION, RequestId, ResourceId, prompt, wire};

use super::{DENIED, Refusal, UNAVAILABLE, resources};

pub(super) const COMMAND: u8 = 178;
const PENDING: u8 = 179;
const PAGE: u8 = 180;
pub const REQUEST_BYTES: usize = wire::HEADER + 48;
const DISCONNECTED: u8 = 181;
pub const PAGE_LIMIT: usize = 8;
const ENTRY_BYTES: usize = 16 + 1 + 255;
pub const REPLY_BYTES: usize = wire::HEADER + 2 + PAGE_LIMIT * ENTRY_BYTES;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Request {
    pub page: resources::Request,
    pub ticket: Option<RequestId>,
    pub disconnect: bool,
}

#[derive(Debug, Eq, PartialEq)]
pub enum Reply {
    Pending,
    Disconnected,
    Page(Page),
}

#[derive(Debug, Eq, PartialEq)]
pub struct Page {
    pub entries: Vec<Entry>,
    pub more: bool,
}

#[derive(Debug, Eq, PartialEq)]
pub struct Entry {
    pub resource: ResourceId,
    pub label: String,
}

impl Request {
    pub fn encode(self, id: RequestId) -> Vec<u8> {
        let mut bytes = vec![0; REQUEST_BYTES];
        bytes[..resources::SHARED_REQUEST_BYTES].copy_from_slice(&self.page.encode_shared(id));
        bytes[wire::HEADER - 1] = COMMAND;
        bytes[resources::SHARED_REQUEST_BYTES..]
            .copy_from_slice(&self.ticket.map_or([0; 16], |ticket| ticket.0));
        if self.disconnect {
            bytes.push(1);
        }
        bytes
    }

    pub(super) fn decode(id: RequestId, payload: &[u8]) -> Result<Self, wire::DecodeError> {
        use wire::DecodeError::InvalidLength;
        let (page, ticket) = payload.split_first_chunk::<32>().ok_or(InvalidLength)?;
        let (ticket, extension) = ticket.split_first_chunk::<16>().ok_or(InvalidLength)?;
        let disconnect = match extension {
            [] => false,
            [1] => true,
            _ => return Err(InvalidLength),
        };
        let page = resources::Request::decode(id, page)?;
        if (*ticket == [0; 16] && page.after.is_some())
            || (disconnect && (*ticket == [0; 16] || page.after.is_some()))
        {
            return Err(InvalidLength);
        }
        Ok(Self {
            page,
            ticket: (*ticket != [0; 16]).then_some(RequestId(*ticket)),
            disconnect,
        })
    }
}

pub fn encode_reply(id: RequestId, outcome: Result<Reply, Refusal>) -> [u8; REPLY_BYTES] {
    let mut frame = [0; REPLY_BYTES];
    let (header, payload) = frame.split_at_mut(wire::HEADER);
    let tag = match outcome {
        Ok(Reply::Pending) => PENDING,
        Ok(Reply::Disconnected) => DISCONNECTED,
        Ok(Reply::Page(page))
            if page.entries.len() <= PAGE_LIMIT
                && (!page.more || page.entries.len() == PAGE_LIMIT)
                && page
                    .entries
                    .iter()
                    .all(|entry| prompt::validate_label(&entry.label).is_ok()) =>
        {
            payload[0] = page.entries.len() as u8;
            payload[1] = u8::from(page.more);
            for (entry, row) in page
                .entries
                .iter()
                .zip(payload[2..].chunks_exact_mut(ENTRY_BYTES))
            {
                row[..16].copy_from_slice(&entry.resource.0);
                row[16] = entry.label.len() as u8;
                row[17..17 + entry.label.len()].copy_from_slice(entry.label.as_bytes());
            }
            PAGE
        }
        Err(Refusal::Denied) => DENIED,
        _ => UNAVAILABLE,
    };
    header.copy_from_slice(&wire::header(PROTOCOL_VERSION, id, tag));
    frame
}

pub fn decode_reply(
    id: RequestId,
    request: Request,
    frame: &[u8],
) -> Result<Result<Reply, Refusal>, wire::DecodeError> {
    use wire::DecodeError::{InvalidLength, UnknownTag};
    if frame.len() != REPLY_BYTES {
        return Err(InvalidLength);
    }
    let (actual, tag, payload) = wire::split_header(frame)?;
    if actual != id || id.0 == [0; 16] {
        return Err(UnknownTag);
    }
    match tag {
        PENDING if !request.disconnect && payload.iter().all(|&byte| byte == 0) => {
            return Ok(Ok(Reply::Pending));
        }
        DISCONNECTED
            if request.disconnect
                && request.ticket.is_some()
                && request.page.after.is_none()
                && payload.iter().all(|&byte| byte == 0) =>
        {
            return Ok(Ok(Reply::Disconnected));
        }
        DENIED | UNAVAILABLE if payload.iter().all(|&byte| byte == 0) => {
            return Ok(Err(if tag == DENIED {
                Refusal::Denied
            } else {
                Refusal::Unavailable
            }));
        }
        PAGE if !request.disconnect && request.ticket.is_some() => {}
        _ => return Err(UnknownTag),
    }
    let count = usize::from(payload[0]);
    let more = match payload[1] {
        0 => false,
        1 if count == PAGE_LIMIT => true,
        _ => return Err(InvalidLength),
    };
    if count > PAGE_LIMIT
        || payload[2 + count * ENTRY_BYTES..]
            .iter()
            .any(|&byte| byte != 0)
    {
        return Err(InvalidLength);
    }
    let mut previous = request.page.after.unwrap_or(ResourceId([0; 16]));
    let mut entries = Vec::with_capacity(count);
    for row in payload[2..].chunks_exact(ENTRY_BYTES).take(count) {
        let resource = ResourceId(row[..16].try_into().map_err(|_| InvalidLength)?);
        let end = 17 + usize::from(row[16]);
        let label = std::str::from_utf8(&row[17..end]).map_err(|_| InvalidLength)?;
        if resource <= previous
            || prompt::validate_label(label).is_err()
            || row[end..].iter().any(|&byte| byte != 0)
        {
            return Err(InvalidLength);
        }
        previous = resource;
        entries.push(Entry {
            resource,
            label: label.to_owned(),
        });
    }
    Ok(Ok(Reply::Page(Page { entries, more })))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::VaultId;

    #[test]
    fn disconnect_binds_ticket_and_accepts_only_its_own_acknowledgment() {
        let id = RequestId([1; 16]);
        let request = Request {
            page: resources::Request {
                vault: VaultId([2; 16]),
                after: None,
            },
            ticket: Some(RequestId([3; 16])),
            disconnect: true,
        };
        let frame = request.encode(id);
        let (_, _, payload) = wire::split_header(&frame).unwrap();
        assert_eq!(Request::decode(id, payload), Ok(request));
        let reply = encode_reply(id, Ok(Reply::Disconnected));
        assert_eq!(
            decode_reply(id, request, &reply),
            Ok(Ok(Reply::Disconnected))
        );
        let legacy = Request {
            disconnect: false,
            ..request
        };
        assert_eq!(legacy.encode(id).len(), REQUEST_BYTES);
        assert!(decode_reply(id, legacy, &reply).is_err());
        assert!(decode_reply(RequestId([4; 16]), request, &reply).is_err());
        assert!(decode_reply(id, request, &encode_reply(id, Ok(Reply::Pending))).is_err());
        for invalid in [
            Request {
                ticket: None,
                ..request
            },
            Request {
                page: resources::Request {
                    after: Some(ResourceId([5; 16])),
                    ..request.page
                },
                ..request
            },
        ] {
            let frame = invalid.encode(id);
            let (_, _, payload) = wire::split_header(&frame).unwrap();
            assert!(Request::decode(id, payload).is_err());
        }
    }
}
