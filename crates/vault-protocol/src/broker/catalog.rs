//! Bounded discovery of assigned vaults and collection setups.

use crate::{PROTOCOL_VERSION, RequestId, VaultId, prompt, wire};

use super::{DENIED, Refusal, UNAVAILABLE};

pub(super) const LIST: u8 = 253;
const PAGE: u8 = 254;
pub(super) const LIST_FIRST_IMPORTS: u8 = 255;
const FIRST_IMPORTS_PAGE: u8 = 248;
pub(super) const LIST_FOLDER_MIGRATIONS: u8 = 237;
const FOLDER_MIGRATIONS_PAGE: u8 = 245;
pub(super) const LIST_IMPORTED_FOLDERS: u8 = 54;
const IMPORTED_FOLDERS_PAGE: u8 = 55;
pub(super) const LIST_READY_DEDICATED_FOLDERS: u8 = 56;
const READY_DEDICATED_FOLDERS_PAGE: u8 = 57;
pub(super) const LIST_PENDING_FOLDER_MIGRATIONS: u8 = 58;
const PENDING_FOLDER_MIGRATIONS_PAGE: u8 = 59;
pub const PAGE_LIMIT: usize = 6;
const LABEL_BYTES: usize = 255;
const ENTRY_BYTES: usize = 17 + LABEL_BYTES;
pub const REPLY_BYTES: usize = wire::HEADER + 2 + PAGE_LIMIT * ENTRY_BYTES;

#[derive(Debug, Eq, PartialEq)]
pub struct Entry {
    pub id: [u8; 16],
    pub label: String,
}

#[derive(Debug, Eq, PartialEq)]
pub struct Page {
    pub entries: Vec<Entry>,
    pub more: bool,
}

pub fn encode_request(id: RequestId, after: Option<VaultId>) -> [u8; wire::HEADER + 16] {
    let mut frame = [0; wire::HEADER + 16];
    frame[..wire::HEADER].copy_from_slice(&wire::header(PROTOCOL_VERSION, id, LIST));
    frame[wire::HEADER..].copy_from_slice(&after.map_or([0; 16], |vault| vault.0));
    frame
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SetupKind {
    FirstFile,
    FolderMigration,
    ImportedFolders,
    ReadyDedicatedFolders,
    PendingFolderMigrations,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SetupRequest {
    pub vault: VaultId,
    pub after: Option<[u8; 16]>,
    pub kind: SetupKind,
}

impl SetupRequest {
    pub fn encode(self, id: RequestId) -> [u8; wire::HEADER + 32] {
        let tag = match self.kind {
            SetupKind::FirstFile => LIST_FIRST_IMPORTS,
            SetupKind::FolderMigration => LIST_FOLDER_MIGRATIONS,
            SetupKind::ImportedFolders => LIST_IMPORTED_FOLDERS,
            SetupKind::ReadyDedicatedFolders => LIST_READY_DEDICATED_FOLDERS,
            SetupKind::PendingFolderMigrations => LIST_PENDING_FOLDER_MIGRATIONS,
        };
        let mut frame = [0; wire::HEADER + 32];
        frame[..wire::HEADER].copy_from_slice(&wire::header(PROTOCOL_VERSION, id, tag));
        frame[wire::HEADER..wire::HEADER + 16].copy_from_slice(&self.vault.0);
        frame[wire::HEADER + 16..].copy_from_slice(&self.after.unwrap_or([0; 16]));
        frame
    }

    pub(super) fn decode(
        id: RequestId,
        tag: u8,
        payload: &[u8],
    ) -> Result<Self, wire::DecodeError> {
        use wire::DecodeError::{InvalidLength, UnknownTag};
        let kind = match tag {
            LIST_FIRST_IMPORTS => SetupKind::FirstFile,
            LIST_FOLDER_MIGRATIONS => SetupKind::FolderMigration,
            LIST_IMPORTED_FOLDERS => SetupKind::ImportedFolders,
            LIST_READY_DEDICATED_FOLDERS => SetupKind::ReadyDedicatedFolders,
            LIST_PENDING_FOLDER_MIGRATIONS => SetupKind::PendingFolderMigrations,
            _ => return Err(UnknownTag),
        };
        let (vault, cursor) = payload.split_first_chunk::<16>().ok_or(InvalidLength)?;
        if *vault == [0; 16] {
            return Err(InvalidLength);
        }
        Ok(Self {
            vault: VaultId(*vault),
            after: decode_cursor(id, cursor)?,
            kind,
        })
    }

    pub fn decode_reply(
        self,
        expected: RequestId,
        frame: &[u8],
    ) -> Result<Result<Page, Refusal>, wire::DecodeError> {
        decode_page(expected, self.after, frame, self.kind.reply_tag())
    }
}

impl SetupKind {
    fn reply_tag(self) -> u8 {
        match self {
            Self::FirstFile => FIRST_IMPORTS_PAGE,
            Self::FolderMigration => FOLDER_MIGRATIONS_PAGE,
            Self::ImportedFolders => IMPORTED_FOLDERS_PAGE,
            Self::ReadyDedicatedFolders => READY_DEDICATED_FOLDERS_PAGE,
            Self::PendingFolderMigrations => PENDING_FOLDER_MIGRATIONS_PAGE,
        }
    }

    pub fn encode_reply(self, id: RequestId, outcome: Result<Page, Refusal>) -> [u8; REPLY_BYTES] {
        encode_page(id, outcome, self.reply_tag())
    }
}

pub(super) fn decode_after(
    id: RequestId,
    payload: &[u8],
) -> Result<Option<VaultId>, wire::DecodeError> {
    Ok(decode_cursor(id, payload)?.map(VaultId))
}

fn decode_cursor(id: RequestId, payload: &[u8]) -> Result<Option<[u8; 16]>, wire::DecodeError> {
    let after: [u8; 16] = payload
        .try_into()
        .map_err(|_| wire::DecodeError::InvalidLength)?;
    if id.0 == [0; 16] {
        return Err(wire::DecodeError::InvalidLength);
    }
    Ok((after != [0; 16]).then_some(after))
}

pub fn encode_reply(id: RequestId, outcome: Result<Page, Refusal>) -> [u8; REPLY_BYTES] {
    encode_page(id, outcome, PAGE)
}

pub(super) fn encode_page(
    id: RequestId,
    outcome: Result<Page, Refusal>,
    page_tag: u8,
) -> [u8; REPLY_BYTES] {
    let mut frame = [0; REPLY_BYTES];
    let tag = match outcome {
        Ok(page)
            if page.entries.len() <= PAGE_LIMIT
                && (!page.more || page.entries.len() == PAGE_LIMIT)
                && page.entries.windows(2).all(|pair| pair[0].id < pair[1].id)
                && page.entries.iter().all(|entry| {
                    entry.id != [0; 16] && prompt::validate_label(&entry.label).is_ok()
                }) =>
        {
            frame[wire::HEADER] = page.entries.len() as u8;
            frame[wire::HEADER + 1] = u8::from(page.more);
            for (entry, bytes) in page
                .entries
                .iter()
                .zip(frame[wire::HEADER + 2..].chunks_exact_mut(ENTRY_BYTES))
            {
                bytes[..16].copy_from_slice(&entry.id);
                bytes[16] = entry.label.len() as u8;
                bytes[17..17 + entry.label.len()].copy_from_slice(entry.label.as_bytes());
            }
            page_tag
        }
        Err(Refusal::Denied) => DENIED,
        Ok(_) | Err(Refusal::Unavailable) => UNAVAILABLE,
    };
    frame[..wire::HEADER].copy_from_slice(&wire::header(PROTOCOL_VERSION, id, tag));
    frame
}

pub fn decode_reply(
    expected: RequestId,
    after: Option<VaultId>,
    frame: &[u8],
) -> Result<Result<Page, Refusal>, wire::DecodeError> {
    decode_page(expected, after.map(|vault| vault.0), frame, PAGE)
}

pub(super) fn decode_page(
    expected: RequestId,
    after: Option<[u8; 16]>,
    frame: &[u8],
    page_tag: u8,
) -> Result<Result<Page, Refusal>, wire::DecodeError> {
    use wire::DecodeError::{InvalidLength, UnknownTag};
    let (id, tag, payload) = wire::split_header(frame)?;
    if id != expected || id.0 == [0; 16] || frame.len() != REPLY_BYTES {
        return Err(InvalidLength);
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
        0 if count <= PAGE_LIMIT => false,
        1 if count == PAGE_LIMIT => true,
        _ => return Err(InvalidLength),
    };
    let (occupied, unused) = payload[2..].split_at(count * ENTRY_BYTES);
    if !unused.iter().all(|&byte| byte == 0) {
        return Err(InvalidLength);
    }
    let mut entries = Vec::with_capacity(count);
    let mut previous = after.unwrap_or([0; 16]);
    for bytes in occupied.chunks_exact(ENTRY_BYTES) {
        let id: [u8; 16] = bytes[..16].try_into().map_err(|_| InvalidLength)?;
        let (label, padding) = bytes[17..].split_at(usize::from(bytes[16]));
        let label = std::str::from_utf8(label).map_err(|_| InvalidLength)?;
        if id <= previous
            || !padding.iter().all(|&byte| byte == 0)
            || prompt::validate_label(label).is_err()
        {
            return Err(InvalidLength);
        }
        entries.push(Entry {
            id,
            label: label.to_owned(),
        });
        previous = id;
    }
    Ok(Ok(Page { entries, more }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pages_must_advance_the_vault_cursor() {
        let id = RequestId([1; 16]);
        let vault = VaultId([2; 16]);
        let page = Page {
            entries: vec![Entry {
                id: vault.0,
                label: "Local vault".into(),
            }],
            more: false,
        };
        let frame = encode_reply(id, Ok(page));
        assert!(matches!(decode_reply(id, None, &frame), Ok(Ok(_))));
        assert!(decode_reply(id, Some(vault), &frame).is_err());
        assert!(decode_reply(id, None, &frame[..frame.len() - 1]).is_err());
        for kind in [
            SetupKind::FirstFile,
            SetupKind::FolderMigration,
            SetupKind::ImportedFolders,
            SetupKind::ReadyDedicatedFolders,
            SetupKind::PendingFolderMigrations,
        ] {
            let request = SetupRequest {
                vault,
                after: Some([3; 16]),
                kind,
            };
            assert!(request.decode_reply(id, &frame).is_err());
            assert_eq!(
                crate::broker::decode_command(&request.encode(id)),
                Ok(crate::broker::Command::SetupCollections { id, request }),
            );
            let other = match kind {
                SetupKind::FirstFile => SetupKind::FolderMigration,
                SetupKind::FolderMigration => SetupKind::FirstFile,
                SetupKind::ImportedFolders => SetupKind::FolderMigration,
                SetupKind::ReadyDedicatedFolders => SetupKind::FirstFile,
                SetupKind::PendingFolderMigrations => SetupKind::FolderMigration,
            };
            let reply = other.encode_reply(
                id,
                Ok(Page {
                    entries: Vec::new(),
                    more: false,
                }),
            );
            assert!(request.decode_reply(id, &reply).is_err());
        }
    }
}
