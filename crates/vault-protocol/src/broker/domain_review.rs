//! Bounded read-only projection of protected managed vault policy.

use crate::{PROTOCOL_VERSION, RequestId, VaultId, prompt, wire};

use super::{DENIED, Refusal, UNAVAILABLE};

pub(super) const SELECTOR: u8 = 3;
pub(super) const REVISION_SELECTOR: u8 = 4;
const ROLES_PAGE: u8 = 228;
const GRANTS_PAGE: u8 = 229;
const REVISION: u8 = 230;
pub const PAGE_LIMIT: usize = 8;
const LABEL_BYTES: usize = 255;
const ENTRY_BYTES: usize = 18 + LABEL_BYTES;
pub const REPLY_BYTES: usize = wire::HEADER + 2 + PAGE_LIMIT * ENTRY_BYTES;
pub const REVISION_REPLY_BYTES: usize = wire::HEADER + 16 + 32 + 8;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Revision {
    pub digest: [u8; 32],
    pub principals: u32,
    pub group_rules: u32,
}

pub fn encode_revision_request(id: RequestId, vault: VaultId) -> [u8; wire::HEADER + 17] {
    let mut frame = [0; wire::HEADER + 17];
    frame[..wire::HEADER].copy_from_slice(&wire::header(
        PROTOCOL_VERSION,
        id,
        super::activity::REQUEST,
    ));
    frame[wire::HEADER..wire::HEADER + 16].copy_from_slice(&vault.0);
    frame[wire::HEADER + 16] = REVISION_SELECTOR;
    frame
}

pub(super) fn decode_revision_request(
    id: RequestId,
    payload: &[u8],
) -> Result<VaultId, wire::DecodeError> {
    use wire::DecodeError::InvalidLength;
    let (vault, rest) = payload.split_first_chunk::<16>().ok_or(InvalidLength)?;
    if id.0 == [0; 16] || *vault == [0; 16] || rest != [REVISION_SELECTOR] {
        return Err(InvalidLength);
    }
    Ok(VaultId(*vault))
}

pub fn encode_revision_reply(
    id: RequestId,
    vault: VaultId,
    result: Result<Revision, Refusal>,
) -> [u8; REVISION_REPLY_BYTES] {
    let mut frame = [0; REVISION_REPLY_BYTES];
    let payload = &mut frame[wire::HEADER..];
    let tag = match result {
        Ok(revision) if revision.digest != [0; 32] => {
            payload[..16].copy_from_slice(&vault.0);
            payload[16..48].copy_from_slice(&revision.digest);
            payload[48..52].copy_from_slice(&revision.principals.to_le_bytes());
            payload[52..].copy_from_slice(&revision.group_rules.to_le_bytes());
            REVISION
        }
        Err(Refusal::Denied) => DENIED,
        _ => UNAVAILABLE,
    };
    frame[..wire::HEADER].copy_from_slice(&wire::header(PROTOCOL_VERSION, id, tag));
    frame
}

pub fn decode_revision_reply(
    id: RequestId,
    vault: VaultId,
    frame: &[u8],
) -> Result<Result<Revision, Refusal>, wire::DecodeError> {
    use wire::DecodeError::{InvalidLength, UnknownTag};
    if frame.len() != REVISION_REPLY_BYTES || id.0 == [0; 16] || vault.0 == [0; 16] {
        return Err(InvalidLength);
    }
    let (reply, tag, payload) = wire::split_header(frame)?;
    if reply != id {
        return Err(InvalidLength);
    }
    let zero = payload.iter().all(|&byte| byte == 0);
    match tag {
        DENIED if zero => Ok(Err(Refusal::Denied)),
        UNAVAILABLE if zero => Ok(Err(Refusal::Unavailable)),
        REVISION if payload[..16] == vault.0 && payload[16..48] != [0; 32] => Ok(Ok(Revision {
            digest: payload[16..48].try_into().map_err(|_| InvalidLength)?,
            principals: u32::from_le_bytes(payload[48..52].try_into().map_err(|_| InvalidLength)?),
            group_rules: u32::from_le_bytes(payload[52..].try_into().map_err(|_| InvalidLength)?),
        })),
        _ => Err(UnknownTag),
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Kind {
    Roles,
    GroupGrants,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Request {
    pub vault: VaultId,
    pub kind: Kind,
    pub offset: u16,
}

#[derive(Debug, Eq, PartialEq)]
pub struct Entry {
    pub subject: [u8; 16],
    pub label: String,
    pub permissions: u8,
}

pub const MANAGE_POLICY: u8 = 1;
pub const RECOVER: u8 = 2;
pub const BROWSE: u8 = 1;
pub const VIEW: u8 = 2;
pub const EDIT: u8 = 4;

#[derive(Debug, Eq, PartialEq)]
pub struct Page {
    pub entries: Vec<Entry>,
    pub more: bool,
}

impl Request {
    fn reply_tag(self) -> u8 {
        match self.kind {
            Kind::Roles => ROLES_PAGE,
            Kind::GroupGrants => GRANTS_PAGE,
        }
    }
    pub fn encode(self, id: RequestId) -> [u8; wire::HEADER + 20] {
        let mut frame = [0; wire::HEADER + 20];
        frame[..wire::HEADER].copy_from_slice(&wire::header(
            PROTOCOL_VERSION,
            id,
            super::activity::REQUEST,
        ));
        frame[wire::HEADER..wire::HEADER + 16].copy_from_slice(&self.vault.0);
        frame[wire::HEADER + 16] = SELECTOR;
        frame[wire::HEADER + 17] = match self.kind {
            Kind::Roles => 1,
            Kind::GroupGrants => 2,
        };
        frame[wire::HEADER + 18..].copy_from_slice(&self.offset.to_le_bytes());
        frame
    }

    pub(super) fn decode(id: RequestId, payload: &[u8]) -> Result<Self, wire::DecodeError> {
        use wire::DecodeError::{InvalidLength, UnknownTag};
        let (vault, fields) = payload.split_first_chunk::<16>().ok_or(InvalidLength)?;
        let &[SELECTOR, kind, lo, hi] = fields else {
            return Err(InvalidLength);
        };
        if id.0 == [0; 16] || *vault == [0; 16] {
            return Err(InvalidLength);
        }
        let kind = match kind {
            1 => Kind::Roles,
            2 => Kind::GroupGrants,
            _ => return Err(UnknownTag),
        };
        Ok(Self {
            vault: VaultId(*vault),
            kind,
            offset: u16::from_le_bytes([lo, hi]),
        })
    }

    fn allows_entry(self, entry: &Entry) -> bool {
        let mask = match self.kind {
            Kind::Roles => MANAGE_POLICY | RECOVER,
            Kind::GroupGrants => BROWSE | VIEW | EDIT,
        };
        entry.subject != [0; 16]
            && entry.permissions != 0
            && entry.permissions & !mask == 0
            && prompt::validate_label(&entry.label).is_ok()
    }

    fn allows_page(self, count: usize, more: bool) -> bool {
        count <= PAGE_LIMIT
            && (!more
                || (count == PAGE_LIMIT && self.offset.checked_add(PAGE_LIMIT as u16).is_some()))
    }

    pub fn encode_reply(self, id: RequestId, result: Result<Page, Refusal>) -> [u8; REPLY_BYTES] {
        let mut frame = [0; REPLY_BYTES];
        let payload = &mut frame[wire::HEADER..];
        let tag = match result {
            Ok(page)
                if self.allows_page(page.entries.len(), page.more)
                    && page.entries.iter().all(|entry| self.allows_entry(entry)) =>
            {
                payload[0] = page.entries.len() as u8;
                payload[1] = u8::from(page.more);
                for (entry, bytes) in page
                    .entries
                    .into_iter()
                    .zip(payload[2..].chunks_exact_mut(ENTRY_BYTES))
                {
                    bytes[..16].copy_from_slice(&entry.subject);
                    bytes[16] = entry.permissions;
                    bytes[17] = entry.label.len() as u8;
                    bytes[18..18 + entry.label.len()].copy_from_slice(entry.label.as_bytes());
                }
                self.reply_tag()
            }
            Err(Refusal::Denied) => DENIED,
            _ => UNAVAILABLE,
        };
        frame[..wire::HEADER].copy_from_slice(&wire::header(PROTOCOL_VERSION, id, tag));
        frame
    }

    pub fn decode_reply(
        self,
        expected: RequestId,
        frame: &[u8],
    ) -> Result<Result<Page, Refusal>, wire::DecodeError> {
        use wire::DecodeError::{InvalidLength, UnknownTag};
        if frame.len() != REPLY_BYTES {
            return Err(InvalidLength);
        }
        let (id, tag, payload) = wire::split_header(frame)?;
        if id != expected || id.0 == [0; 16] {
            return Err(InvalidLength);
        }
        let zero = |bytes: &[u8]| bytes.iter().all(|&byte| byte == 0);
        if tag != self.reply_tag() {
            return match tag {
                DENIED if zero(payload) => Ok(Err(Refusal::Denied)),
                UNAVAILABLE if zero(payload) => Ok(Err(Refusal::Unavailable)),
                _ => Err(UnknownTag),
            };
        }
        let count = usize::from(payload[0]);
        let more = payload[1] == 1;
        if payload[1] > 1
            || !self.allows_page(count, more)
            || !zero(&payload[2 + count * ENTRY_BYTES..])
        {
            return Err(InvalidLength);
        }
        let entries = payload[2..]
            .chunks_exact(ENTRY_BYTES)
            .take(count)
            .map(|bytes| {
                let end = 18 + usize::from(bytes[17]);
                let label = std::str::from_utf8(&bytes[18..end]).map_err(|_| InvalidLength)?;
                let entry = Entry {
                    subject: bytes[..16].try_into().map_err(|_| InvalidLength)?,
                    label: label.into(),
                    permissions: bytes[16],
                };
                if !zero(&bytes[end..]) || !self.allows_entry(&entry) {
                    return Err(InvalidLength);
                }
                Ok(entry)
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Ok(Page { entries, more }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::broker::{Command, decode_command};

    #[test]
    fn revision_reply_requires_the_exact_vault_and_correlation() {
        let vault = VaultId([1; 16]);
        let id = RequestId([2; 16]);
        let revision = Revision {
            digest: [3; 32],
            principals: 2,
            group_rules: 3,
        };
        let request = encode_revision_request(id, vault);
        assert_eq!(
            decode_command(&request),
            Ok(Command::PolicyRevision { id, vault })
        );
        assert!(decode_command(&request[..request.len() - 2]).is_err());
        let frame = encode_revision_reply(id, vault, Ok(revision));
        assert_eq!(decode_revision_reply(id, vault, &frame), Ok(Ok(revision)));
        assert!(decode_revision_reply(id, VaultId([4; 16]), &frame).is_err());
        assert!(decode_revision_reply(RequestId([5; 16]), vault, &frame).is_err());
        let denied = encode_revision_reply(id, vault, Err(Refusal::Denied));
        assert_eq!(
            decode_revision_reply(id, vault, &denied),
            Ok(Err(Refusal::Denied))
        );
    }

    #[test]
    fn domain_review_binds_scope_and_kind_and_rejects_malformed_pages() {
        let id = RequestId([1; 16]);
        let roles = Request {
            vault: VaultId([2; 16]),
            kind: Kind::Roles,
            offset: 0,
        };
        let grants = Request {
            kind: Kind::GroupGrants,
            ..roles
        };
        let mut request = roles.encode(id);
        assert_eq!(
            decode_command(&request),
            Ok(Command::DomainReview { id, request: roles })
        );
        let kind = wire::HEADER + 17;
        request[kind] = 0;
        assert!(decode_command(&request).is_err());
        let page = Page {
            entries: vec![Entry {
                subject: [3; 16],
                label: "Operations".into(),
                permissions: MANAGE_POLICY | RECOVER,
            }],
            more: false,
        };
        let mut reply = roles.encode_reply(id, Ok(page));
        assert_eq!(
            roles
                .decode_reply(id, &reply)
                .unwrap()
                .unwrap()
                .entries
                .len(),
            1
        );
        assert!(grants.decode_reply(id, &reply).is_err());
        assert!(roles.decode_reply(RequestId([4; 16]), &reply).is_err());
        reply[wire::HEADER + 1] = 1;
        assert!(roles.decode_reply(id, &reply).is_err());
    }
}
