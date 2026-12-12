//! Grant-scoped discovery of opaque local resource identifiers.

use crate::{PROTOCOL_VERSION, RequestId, ResourceId, VaultId, database::Access, wire};

use super::{DENIED, Refusal, UNAVAILABLE};

pub(super) const LIST: u8 = 81;
const PAGE: u8 = 82;
pub(super) const LIST_METADATA: u8 = 106;
const METADATA_PAGE: u8 = 107;
pub(super) const LIST_DATABASE: u8 = 164;
const DATABASE_PAGE: u8 = 165;
const SHARED_LIST: u8 = 168;
const SHARED_PAGE: u8 = 169;
pub const PAGE_LIMIT: usize = 16;
const ENTRY_BYTES: usize = 17;
pub const REPLY_BYTES: usize = wire::HEADER + 2 + ENTRY_BYTES * PAGE_LIMIT;
pub const SHARED_REQUEST_BYTES: usize = wire::HEADER + 32;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Request {
    pub vault: VaultId,
    pub after: Option<ResourceId>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Entry {
    pub resource: ResourceId,
    /// Edit eligibility for ordinary or shared document discovery.
    pub edit_granted: bool,
}

#[derive(Debug, Eq, PartialEq)]
pub struct Page {
    pub entries: Vec<Entry>,
    pub more: bool,
}

impl Request {
    pub fn encode(self, id: RequestId) -> [u8; wire::HEADER + 32] {
        self.encode_for(id, LIST)
    }

    pub fn encode_metadata(self, id: RequestId) -> [u8; wire::HEADER + 32] {
        self.encode_for(id, LIST_METADATA)
    }

    pub fn encode_shared(self, id: RequestId) -> [u8; SHARED_REQUEST_BYTES] {
        self.encode_for(id, SHARED_LIST)
    }

    pub fn encode_database(self, id: RequestId, access: Access) -> [u8; wire::HEADER + 33] {
        let mut frame = [0; wire::HEADER + 33];
        frame[..wire::HEADER + 32].copy_from_slice(&self.encode_for(id, LIST_DATABASE));
        frame[wire::HEADER + 32] = super::database_access_tag(access);
        frame
    }

    fn encode_for(self, id: RequestId, tag: u8) -> [u8; wire::HEADER + 32] {
        let mut frame = [0; wire::HEADER + 32];
        frame[..wire::HEADER].copy_from_slice(&wire::header(PROTOCOL_VERSION, id, tag));
        frame[wire::HEADER..wire::HEADER + 16].copy_from_slice(&self.vault.0);
        frame[wire::HEADER + 16..].copy_from_slice(&self.after.map_or([0; 16], |value| value.0));
        frame
    }

    pub(super) fn decode(id: RequestId, payload: &[u8]) -> Result<Self, wire::DecodeError> {
        use wire::DecodeError::InvalidLength;
        let (vault, after) = payload.split_first_chunk::<16>().ok_or(InvalidLength)?;
        let after: [u8; 16] = after.try_into().map_err(|_| InvalidLength)?;
        if id.0 == [0; 16] || *vault == [0; 16] {
            return Err(InvalidLength);
        }
        Ok(Self {
            vault: VaultId(*vault),
            after: (after != [0; 16]).then_some(ResourceId(after)),
        })
    }
}

pub fn decode_shared_request(frame: &[u8]) -> Result<(RequestId, Request), wire::DecodeError> {
    let (id, tag, payload) = wire::split_header(frame)?;
    if tag != SHARED_LIST {
        return Err(wire::DecodeError::UnknownTag);
    }
    Ok((id, Request::decode(id, payload)?))
}

pub(crate) fn is_shared_request_header(header: &[u8; wire::HEADER]) -> bool {
    matches!(wire::split_header(header), Ok((id, SHARED_LIST, [])) if id.0 != [0; 16])
}

pub fn encode_reply(id: RequestId, outcome: Result<Page, Refusal>) -> [u8; REPLY_BYTES] {
    encode_page(id, outcome, PAGE)
}

pub fn encode_metadata_reply(id: RequestId, outcome: Result<Page, Refusal>) -> [u8; REPLY_BYTES] {
    encode_page(id, outcome, METADATA_PAGE)
}

pub fn encode_database_reply(id: RequestId, outcome: Result<Page, Refusal>) -> [u8; REPLY_BYTES] {
    encode_page(id, outcome, DATABASE_PAGE)
}

pub fn encode_shared_reply(id: RequestId, outcome: Result<Page, Refusal>) -> [u8; REPLY_BYTES] {
    encode_page(id, outcome, SHARED_PAGE)
}

fn encode_page(id: RequestId, outcome: Result<Page, Refusal>, page_tag: u8) -> [u8; REPLY_BYTES] {
    let mut frame = [0; REPLY_BYTES];
    let payload = &mut frame[wire::HEADER..];
    let tag = match outcome {
        Ok(page)
            if page.entries.len() <= PAGE_LIMIT
                && (!page.more || page.entries.len() == PAGE_LIMIT)
                && (matches!(page_tag, PAGE | SHARED_PAGE)
                    || page.entries.iter().all(|entry| !entry.edit_granted)) =>
        {
            payload[0] = page.entries.len() as u8;
            payload[1] = u8::from(page.more);
            for (entry, encoded) in page
                .entries
                .iter()
                .zip(payload[2..].chunks_exact_mut(ENTRY_BYTES))
            {
                encoded[..16].copy_from_slice(&entry.resource.0);
                encoded[16] = u8::from(entry.edit_granted);
            }
            page_tag
        }
        Err(Refusal::Denied) => DENIED,
        _ => UNAVAILABLE,
    };
    frame[..wire::HEADER].copy_from_slice(&wire::header(PROTOCOL_VERSION, id, tag));
    frame
}

pub fn decode_reply(
    expected: RequestId,
    request: Request,
    frame: &[u8],
) -> Result<Result<Page, Refusal>, wire::DecodeError> {
    decode_page(expected, request, frame, PAGE)
}

pub fn decode_metadata_reply(
    expected: RequestId,
    request: Request,
    frame: &[u8],
) -> Result<Result<Page, Refusal>, wire::DecodeError> {
    decode_page(expected, request, frame, METADATA_PAGE)
}

pub fn decode_database_reply(
    expected: RequestId,
    request: Request,
    frame: &[u8],
) -> Result<Result<Page, Refusal>, wire::DecodeError> {
    decode_page(expected, request, frame, DATABASE_PAGE)
}

pub fn decode_shared_reply(
    id: RequestId,
    request: Request,
    frame: &[u8],
) -> Result<Result<Page, Refusal>, wire::DecodeError> {
    decode_page(id, request, frame, SHARED_PAGE)
}

fn decode_page(
    expected: RequestId,
    request: Request,
    frame: &[u8],
    page_tag: u8,
) -> Result<Result<Page, Refusal>, wire::DecodeError> {
    use wire::DecodeError::{InvalidLength, UnknownTag};
    if frame.len() != REPLY_BYTES {
        return Err(InvalidLength);
    }
    let (id, tag, payload) = wire::split_header(frame)?;
    if id != expected || id.0 == [0; 16] {
        return Err(UnknownTag);
    }
    match tag {
        DENIED | UNAVAILABLE if payload.iter().all(|&byte| byte == 0) => {
            return Ok(Err(if tag == DENIED {
                Refusal::Denied
            } else {
                Refusal::Unavailable
            }));
        }
        tag if tag == page_tag => {}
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
    let mut previous = request.after.unwrap_or(ResourceId([0; 16]));
    let mut entries = Vec::with_capacity(count);
    for row in payload[2..].chunks_exact(ENTRY_BYTES).take(count) {
        let resource = ResourceId(row[..16].try_into().map_err(|_| InvalidLength)?);
        let edit_granted = match row[16] {
            0 => false,
            1 if matches!(page_tag, PAGE | SHARED_PAGE) => true,
            _ => return Err(InvalidLength),
        };
        if resource <= previous {
            return Err(InvalidLength);
        }
        previous = resource;
        entries.push(Entry {
            resource,
            edit_granted,
        });
    }
    Ok(Ok(Page { entries, more }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::broker::{self, Command};

    #[test]
    fn shared_resource_frames_are_separate_from_local_discovery() {
        let id = RequestId([1; 16]);
        let request = Request {
            vault: VaultId([2; 16]),
            after: None,
        };
        let frame = request.encode_shared(id);
        assert_eq!(decode_shared_request(&frame), Ok((id, request)));
        assert!(broker::decode_command(&frame).is_err());
        assert!(decode_shared_request(&request.encode(id)).is_err());
        let page = Page {
            entries: vec![Entry {
                resource: ResourceId([3; 16]),
                edit_granted: false,
            }],
            more: false,
        };
        let mut frame = encode_shared_reply(id, Ok(page));
        assert_eq!(
            decode_shared_reply(id, request, &frame)
                .unwrap()
                .unwrap()
                .entries[0]
                .resource,
            ResourceId([3; 16])
        );
        assert!(decode_reply(id, request, &frame).is_err());
        frame[wire::HEADER + 18] = 1;
        assert!(
            decode_shared_reply(id, request, &frame)
                .unwrap()
                .unwrap()
                .entries[0]
                .edit_granted
        );
        frame[wire::HEADER + 18] = 2;
        assert!(decode_shared_reply(id, request, &frame).is_err());
    }

    #[test]
    fn database_discovery_binds_access_and_keeps_its_opaque_page_separate() {
        let id = RequestId([1; 16]);
        let request = Request {
            vault: VaultId([2; 16]),
            after: Some(ResourceId([3; 16])),
        };
        for access in [Access::Read, Access::Write, Access::ReadWrite] {
            let frame = request.encode_database(id, access);
            assert_eq!(
                broker::decode_command(&frame),
                Ok(Command::DatabaseResources {
                    id,
                    request,
                    access
                })
            );
        }
        let mut request_frame = request.encode_database(id, Access::Read);
        *request_frame.last_mut().unwrap() = 9;
        assert!(broker::decode_command(&request_frame).is_err());
        let mut reply = encode_database_reply(
            id,
            Ok(Page {
                entries: vec![Entry {
                    resource: ResourceId([4; 16]),
                    edit_granted: false,
                }],
                more: false,
            }),
        );
        assert_eq!(
            decode_database_reply(id, request, &reply)
                .unwrap()
                .unwrap()
                .entries[0]
                .resource,
            ResourceId([4; 16])
        );
        assert!(decode_metadata_reply(id, request, &reply).is_err());
        reply[wire::HEADER + 18] = 1;
        assert!(decode_database_reply(id, request, &reply).is_err());
    }

    #[test]
    fn metadata_page_uses_dedicated_framing_and_cannot_advertise_edit_access() {
        let id = RequestId([1; 16]);
        let request = Request {
            vault: VaultId([2; 16]),
            after: None,
        };
        assert_eq!(
            broker::decode_command(&request.encode_metadata(id)),
            Ok(Command::MetadataResources { id, request })
        );
        let mut frame = encode_metadata_reply(
            id,
            Ok(Page {
                entries: vec![Entry {
                    resource: ResourceId([3; 16]),
                    edit_granted: false,
                }],
                more: false,
            }),
        );
        assert_eq!(
            decode_metadata_reply(id, request, &frame)
                .unwrap()
                .unwrap()
                .entries
                .len(),
            1
        );
        assert!(decode_reply(id, request, &frame).is_err());
        frame[wire::HEADER + 18] = 1;
        assert!(decode_metadata_reply(id, request, &frame).is_err());
    }

    #[test]
    fn resource_page_rejects_other_requests_and_noncanonical_entries() {
        let id = RequestId([1; 16]);
        let request = Request {
            vault: VaultId([2; 16]),
            after: Some(ResourceId([3; 16])),
        };
        assert_eq!(
            broker::decode_command(&request.encode(id)),
            Ok(Command::Resources { id, request })
        );
        let page = Page {
            entries: vec![Entry {
                resource: ResourceId([4; 16]),
                edit_granted: true,
            }],
            more: false,
        };
        let mut frame = encode_reply(id, Ok(page));
        assert_eq!(
            decode_reply(id, request, &frame)
                .unwrap()
                .unwrap()
                .entries
                .len(),
            1
        );
        let different = RequestId([5; 16]);
        assert!(decode_reply(different, request, &frame).is_err());
        assert!(
            decode_reply(
                id,
                Request {
                    after: Some(ResourceId([4; 16])),
                    ..request
                },
                &frame
            )
            .is_err()
        );
        frame[wire::HEADER + 1] = 1;
        assert!(decode_reply(id, request, &frame).is_err());
        frame[wire::HEADER + 1] = 0;
        frame[REPLY_BYTES - 1] = 1;
        assert!(decode_reply(id, request, &frame).is_err());
    }
}
