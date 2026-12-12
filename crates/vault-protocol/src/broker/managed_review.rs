//! Scoped projection of directory administrators and observed policy revisions.

use super::{DENIED, Refusal, UNAVAILABLE, domain_review::Revision};
use crate::{PROTOCOL_VERSION, RequestId, VaultId, prompt, wire};

pub(super) const SELECTOR: u8 = 5;
const ADMINISTRATORS: u8 = 228;
const HISTORY: u8 = 230;
const PENDING: u8 = 231;
pub const PAGE_LIMIT: usize = 8;
const ROW_BYTES: usize = 272;
const PAGE_HEADER: usize = 20;
pub const REQUEST_BYTES: usize = wire::HEADER + PAGE_HEADER;
pub const REPLY_BYTES: usize = REQUEST_BYTES + PAGE_LIMIT * ROW_BYTES;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Kind {
    Administrators,
    AdministratorPage,
    History,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Request {
    pub vault: VaultId,
    pub kind: Kind,
    pub offset: u16,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Row {
    Administrator {
        object_id: [u8; 16],
        account: String,
    },
    Observation {
        ordinal: u64,
        unix_seconds: u64,
        revision: Revision,
    },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Page {
    pub rows: Vec<Row>,
    pub more: bool,
}

impl Request {
    pub fn encode(self, id: RequestId) -> [u8; REQUEST_BYTES] {
        let mut frame = [0; REQUEST_BYTES];
        let (header, bytes) = frame.split_at_mut(wire::HEADER);
        header.copy_from_slice(&wire::header(
            PROTOCOL_VERSION,
            id,
            super::activity::REQUEST,
        ));
        bytes[..16].copy_from_slice(&self.vault.0);
        bytes[16] = SELECTOR;
        bytes[17] = match self.kind {
            Kind::History => 2,
            Kind::Administrators => 3,
            Kind::AdministratorPage => 4,
        };
        bytes[18..].copy_from_slice(&self.offset.to_le_bytes());
        frame
    }

    pub(super) fn decode(id: RequestId, bytes: &[u8]) -> Result<Self, wire::DecodeError> {
        use wire::DecodeError::{InvalidLength, UnknownTag};
        let (vault, rest) = bytes.split_first_chunk::<16>().ok_or(InvalidLength)?;
        let &[SELECTOR, mode, lo, hi] = rest else {
            return Err(InvalidLength);
        };
        if *vault == [0; 16] || id.0 == [0; 16] {
            return Err(InvalidLength);
        }
        let offset = u16::from_le_bytes([lo, hi]);
        let kind = match mode {
            2 => Kind::History,
            3 if offset == 0 => Kind::Administrators,
            3 => return Err(InvalidLength),
            4 => Kind::AdministratorPage,
            _ => return Err(UnknownTag),
        };
        Ok(Self {
            vault: VaultId(*vault),
            kind,
            offset,
        })
    }

    fn reply_tag(self) -> u8 {
        match self.kind {
            Kind::Administrators | Kind::AdministratorPage => ADMINISTRATORS,
            Kind::History => HISTORY,
        }
    }

    fn allows_page(self, count: usize, more: bool) -> bool {
        count <= PAGE_LIMIT
            && (!more
                || (count == PAGE_LIMIT && self.offset.checked_add(PAGE_LIMIT as u16).is_some()))
    }

    pub fn encode_reply(
        self,
        id: RequestId,
        result: Result<Option<Page>, Refusal>,
    ) -> Box<[u8; REPLY_BYTES]> {
        let mut frame = Box::new([0; REPLY_BYTES]);
        let (header, bytes) = frame.split_at_mut(wire::HEADER);
        let tag = match result {
            Ok(Some(page))
                if self.allows_page(page.rows.len(), page.more)
                    && page.rows.iter().all(|row| row.valid(self.kind)) =>
            {
                bytes[..16].copy_from_slice(&self.vault.0);
                bytes[16..18].copy_from_slice(&self.offset.to_le_bytes());
                bytes[18] = page.rows.len() as u8;
                bytes[19] = u8::from(page.more);
                for (row, out) in page
                    .rows
                    .into_iter()
                    .zip(bytes[PAGE_HEADER..].chunks_exact_mut(ROW_BYTES))
                {
                    row.write(out);
                }
                self.reply_tag()
            }
            Ok(None) if self.kind == Kind::Administrators => {
                bytes[..16].copy_from_slice(&self.vault.0);
                bytes[16..18].copy_from_slice(&self.offset.to_le_bytes());
                PENDING
            }
            Err(Refusal::Denied) => DENIED,
            _ => UNAVAILABLE,
        };
        header.copy_from_slice(&wire::header(PROTOCOL_VERSION, id, tag));
        frame
    }

    pub fn decode_reply(
        self,
        id: RequestId,
        frame: &[u8],
    ) -> Result<Result<Option<Page>, Refusal>, wire::DecodeError> {
        use wire::DecodeError::{InvalidLength, UnknownTag};
        if frame.len() != REPLY_BYTES || id.0 == [0; 16] || self.vault.0 == [0; 16] {
            return Err(InvalidLength);
        }
        let (reply, tag, bytes) = wire::split_header(frame)?;
        if reply != id {
            return Err(InvalidLength);
        }
        if tag != self.reply_tag() {
            return match tag {
                PENDING
                    if self.kind == Kind::Administrators
                        && bytes[..16] == self.vault.0
                        && bytes[16..18] == self.offset.to_le_bytes()
                        && zero(&bytes[18..]) =>
                {
                    Ok(Ok(None))
                }
                DENIED if zero(bytes) => Ok(Err(Refusal::Denied)),
                UNAVAILABLE if zero(bytes) => Ok(Err(Refusal::Unavailable)),
                _ => Err(UnknownTag),
            };
        }
        let count = usize::from(bytes[18]);
        let more = bytes[19] == 1;
        if bytes[..16] != self.vault.0
            || bytes[16..18] != self.offset.to_le_bytes()
            || bytes[19] > 1
            || !self.allows_page(count, more)
            || !zero(&bytes[PAGE_HEADER + count * ROW_BYTES..])
        {
            return Err(InvalidLength);
        }
        let rows = bytes[PAGE_HEADER..]
            .chunks_exact(ROW_BYTES)
            .take(count)
            .map(|bytes| Row::decode(self.kind, bytes))
            .collect::<Result<_, _>>()?;
        Ok(Ok(Some(Page { rows, more })))
    }
}

impl Row {
    fn valid(&self, kind: Kind) -> bool {
        match (kind, self) {
            (
                Kind::Administrators | Kind::AdministratorPage,
                Self::Administrator { object_id, account },
            ) => *object_id != [0; 16] && prompt::validate_label(account).is_ok(),
            (
                Kind::History,
                Self::Observation {
                    ordinal,
                    unix_seconds,
                    revision,
                },
            ) => *ordinal > 0 && *unix_seconds > 0 && revision.digest != [0; 32],
            _ => false,
        }
    }

    fn write(self, bytes: &mut [u8]) {
        match self {
            Self::Administrator { object_id, account } => {
                bytes[..16].copy_from_slice(&object_id);
                bytes[16] = account.len() as u8;
                bytes[17..17 + account.len()].copy_from_slice(account.as_bytes());
            }
            Self::Observation {
                ordinal,
                unix_seconds,
                revision,
            } => {
                bytes[..8].copy_from_slice(&ordinal.to_le_bytes());
                bytes[8..16].copy_from_slice(&unix_seconds.to_le_bytes());
                bytes[16..48].copy_from_slice(&revision.digest);
                bytes[48..52].copy_from_slice(&revision.principals.to_le_bytes());
                bytes[52..56].copy_from_slice(&revision.group_rules.to_le_bytes());
            }
        }
    }

    fn decode(kind: Kind, bytes: &[u8]) -> Result<Self, wire::DecodeError> {
        use wire::DecodeError::InvalidLength;
        let (row, end) = match kind {
            Kind::Administrators | Kind::AdministratorPage => {
                let end = 17 + usize::from(bytes[16]);
                (
                    Self::Administrator {
                        object_id: bytes[..16].try_into().map_err(|_| InvalidLength)?,
                        account: std::str::from_utf8(&bytes[17..end])
                            .map_err(|_| InvalidLength)?
                            .to_owned(),
                    },
                    end,
                )
            }
            Kind::History => (
                Self::Observation {
                    ordinal: u64::from_le_bytes(bytes[..8].try_into().map_err(|_| InvalidLength)?),
                    unix_seconds: u64::from_le_bytes(
                        bytes[8..16].try_into().map_err(|_| InvalidLength)?,
                    ),
                    revision: Revision {
                        digest: bytes[16..48].try_into().map_err(|_| InvalidLength)?,
                        principals: u32::from_le_bytes(
                            bytes[48..52].try_into().map_err(|_| InvalidLength)?,
                        ),
                        group_rules: u32::from_le_bytes(
                            bytes[52..56].try_into().map_err(|_| InvalidLength)?,
                        ),
                    },
                },
                56,
            ),
        };
        if !row.valid(kind) || !zero(&bytes[end..]) {
            return Err(InvalidLength);
        }
        Ok(row)
    }
}

fn zero(bytes: &[u8]) -> bool {
    bytes.iter().all(|&byte| byte == 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::broker::{Command, decode_command};

    #[test]
    fn administrator_review_distinguishes_start_poll_and_page() {
        let id = RequestId([2; 16]);
        let start = Request {
            vault: VaultId([1; 16]),
            kind: Kind::Administrators,
            offset: 0,
        };
        let page = Request {
            kind: Kind::AdministratorPage,
            ..start
        };
        for request in [start, page] {
            assert_eq!(
                decode_command(&request.encode(id)),
                Ok(Command::ManagedReview { id, request })
            );
        }
        let mut old_mode = start.encode(id);
        old_mode[wire::HEADER + 17] = 1;
        assert!(decode_command(&old_mode).is_err());
        assert!(decode_command(&Request { offset: 8, ..start }.encode(id)).is_err());
        let pending = start.encode_reply(id, Ok(None));
        assert_eq!(start.decode_reply(id, pending.as_slice()), Ok(Ok(None)));
        assert!(page.decode_reply(id, pending.as_slice()).is_err());
    }

    #[test]
    fn managed_review_frames_reject_wrong_scope_kind_offset_and_padding() {
        let request = Request {
            vault: VaultId([1; 16]),
            kind: Kind::History,
            offset: 2,
        };
        let id = RequestId([2; 16]);
        let page = Page {
            rows: vec![Row::Observation {
                ordinal: 3,
                unix_seconds: 10,
                revision: Revision {
                    digest: [4; 32],
                    principals: 2,
                    group_rules: 1,
                },
            }],
            more: false,
        };
        assert_eq!(
            decode_command(&request.encode(id)),
            Ok(Command::ManagedReview { id, request })
        );
        let mut frame = request.encode_reply(id, Ok(Some(page.clone())));
        assert_eq!(
            request.decode_reply(id, frame.as_slice()),
            Ok(Ok(Some(page)))
        );
        for other in [
            Request {
                vault: VaultId([5; 16]),
                ..request
            },
            Request {
                kind: Kind::Administrators,
                ..request
            },
            Request {
                offset: 3,
                ..request
            },
        ] {
            assert!(other.decode_reply(id, frame.as_slice()).is_err());
        }
        frame[wire::HEADER + PAGE_HEADER + 56] = 1;
        assert!(request.decode_reply(id, frame.as_slice()).is_err());
    }
}
