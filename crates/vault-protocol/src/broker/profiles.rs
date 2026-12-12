//! Discover configured application profiles for one opaque document resource.

use crate::{PROTOCOL_VERSION, ProfileId, RequestId, ResourceId, VaultId, VersionId, prompt, wire};

use super::{DENIED, Refusal, UNAVAILABLE, WorkspaceHandoffProfiles};

pub(super) const LIST: u8 = 98;
const PAGE: u8 = 99;
pub(super) const LIST_METADATA: u8 = 108;
const METADATA_PAGE: u8 = 109;
const FOLDER_PAGE: u8 = 120;
pub(super) const LIST_SHARED: u8 = 176;
const SHARED_PAGE: u8 = 177;
const HISTORY_PREVIEW_PAGE: u8 = 191;
const WORKSPACE_HANDOFF_PAGE: u8 = 234;
pub const PAGE_LIMIT: usize = 8;
const LABEL_BYTES: usize = 255;
const EDIT_GRANTED: u8 = 1;
const CHECKPOINT_RESUME: u8 = 2;
const ENTRY_BYTES: usize = 18 + LABEL_BYTES;
pub const REPLY_BYTES: usize = wire::HEADER + 2 + PAGE_LIMIT * ENTRY_BYTES;
pub const HANDOFF_REPLY_BYTES: usize = REPLY_BYTES + 16;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Request {
    pub vault: VaultId,
    pub resource: ResourceId,
    pub after: Option<ProfileId>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Entry {
    pub profile: ProfileId,
    pub label: String,
    pub edit_granted: bool,
    /// The approved local app can request checkpoint resume after verification.
    pub checkpoint_resume: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Page {
    pub entries: Vec<Entry>,
    pub more: bool,
}

#[derive(Debug, Eq, PartialEq)]
pub struct WorkspaceHandoffPage {
    pub version: VersionId,
    pub apps: Page,
}

impl Request {
    pub fn encode(self, id: RequestId) -> [u8; wire::HEADER + 48] {
        self.encode_for(id, LIST)
    }

    pub fn encode_metadata(self, id: RequestId) -> [u8; wire::HEADER + 48] {
        self.encode_for(id, LIST_METADATA)
    }

    pub fn encode_shared(self, id: RequestId) -> [u8; wire::HEADER + 48] {
        self.encode_for(id, LIST_SHARED)
    }

    fn encode_for(self, id: RequestId, tag: u8) -> [u8; wire::HEADER + 48] {
        let mut frame = [0; wire::HEADER + 48];
        let (header, payload) = frame.split_at_mut(wire::HEADER);
        header.copy_from_slice(&wire::header(PROTOCOL_VERSION, id, tag));
        payload[..16].copy_from_slice(&self.vault.0);
        payload[16..32].copy_from_slice(&self.resource.0);
        payload[32..].copy_from_slice(&self.after.map_or([0; 16], |profile| profile.0));
        frame
    }

    pub(super) fn decode(id: RequestId, payload: &[u8]) -> Result<Self, wire::DecodeError> {
        use wire::DecodeError::InvalidLength;
        let (vault, rest) = payload.split_first_chunk::<16>().ok_or(InvalidLength)?;
        let (resource, after) = rest.split_first_chunk::<16>().ok_or(InvalidLength)?;
        let after: [u8; 16] = after.try_into().map_err(|_| InvalidLength)?;
        if [id.0, *vault, *resource].contains(&[0; 16]) {
            return Err(InvalidLength);
        }
        Ok(Self {
            vault: VaultId(*vault),
            resource: ResourceId(*resource),
            after: (after != [0; 16]).then_some(ProfileId(after)),
        })
    }
}

pub fn encode_reply(id: RequestId, outcome: Result<Page, Refusal>) -> [u8; REPLY_BYTES] {
    encode_page(id, outcome, PAGE)
}

pub fn encode_metadata_reply(id: RequestId, outcome: Result<Page, Refusal>) -> [u8; REPLY_BYTES] {
    encode_page(id, outcome, METADATA_PAGE)
}

pub fn encode_shared_reply(id: RequestId, outcome: Result<Page, Refusal>) -> [u8; REPLY_BYTES] {
    encode_page(id, outcome, SHARED_PAGE)
}

pub(crate) fn encode_folder_reply(
    id: RequestId,
    outcome: Result<Page, Refusal>,
) -> [u8; REPLY_BYTES] {
    encode_page(id, outcome, FOLDER_PAGE)
}

pub fn encode_workspace_handoff_reply(
    id: RequestId,
    outcome: Result<WorkspaceHandoffPage, Refusal>,
) -> [u8; HANDOFF_REPLY_BYTES] {
    let (page, version) = match outcome {
        Ok(page) if page.version.0 != [0; 16] => (Ok(page.apps), page.version.0),
        Ok(_) => (Err(Refusal::Unavailable), [0; 16]),
        Err(reason) => (Err(reason), [0; 16]),
    };
    let mut reply = [0; HANDOFF_REPLY_BYTES];
    let (body, appended) = reply.split_at_mut(REPLY_BYTES);
    body.copy_from_slice(&encode_page(id, page, WORKSPACE_HANDOFF_PAGE));
    if body[wire::HEADER - 1] == WORKSPACE_HANDOFF_PAGE {
        appended.copy_from_slice(&version);
    }
    reply
}

pub(crate) fn encode_history_preview_reply(
    id: RequestId,
    outcome: Result<Page, Refusal>,
) -> [u8; REPLY_BYTES] {
    encode_page(id, outcome, HISTORY_PREVIEW_PAGE)
}

fn encode_page(id: RequestId, outcome: Result<Page, Refusal>, page_tag: u8) -> [u8; REPLY_BYTES] {
    let mut frame = [0; REPLY_BYTES];
    let (header, payload) = frame.split_at_mut(wire::HEADER);
    let tag = match outcome {
        Ok(page)
            if page.entries.len() <= PAGE_LIMIT
                && (!page.more || page.entries.len() == PAGE_LIMIT)
                && page.entries.iter().all(|entry| {
                    prompt::validate_label(&entry.label).is_ok()
                        && valid_access(page_tag, entry.edit_granted, entry.checkpoint_resume)
                }) =>
        {
            payload[0] = page.entries.len() as u8;
            payload[1] = u8::from(page.more);
            for (entry, row) in page
                .entries
                .iter()
                .zip(payload[2..].chunks_exact_mut(ENTRY_BYTES))
            {
                let label = entry.label.as_bytes();
                row[..16].copy_from_slice(&entry.profile.0);
                row[16] = (u8::from(entry.edit_granted) * EDIT_GRANTED)
                    | (u8::from(entry.checkpoint_resume) * CHECKPOINT_RESUME);
                row[17] = label.len() as u8;
                row[18..18 + label.len()].copy_from_slice(label);
            }
            page_tag
        }
        Err(Refusal::Denied) => DENIED,
        _ => UNAVAILABLE,
    };
    header.copy_from_slice(&wire::header(PROTOCOL_VERSION, id, tag));
    frame
}

pub fn decode_reply(
    expected: RequestId,
    request: Request,
    frame: &[u8],
) -> Result<Result<Page, Refusal>, wire::DecodeError> {
    decode_page(expected, request.after, frame, PAGE)
}

pub fn decode_metadata_reply(
    expected: RequestId,
    request: Request,
    frame: &[u8],
) -> Result<Result<Page, Refusal>, wire::DecodeError> {
    decode_page(expected, request.after, frame, METADATA_PAGE)
}

pub fn decode_shared_reply(
    expected: RequestId,
    request: Request,
    frame: &[u8],
) -> Result<Result<Page, Refusal>, wire::DecodeError> {
    decode_page(expected, request.after, frame, SHARED_PAGE)
}

pub(crate) fn decode_folder_reply(
    expected: RequestId,
    after: Option<ProfileId>,
    frame: &[u8],
) -> Result<Result<Page, Refusal>, wire::DecodeError> {
    decode_page(expected, after, frame, FOLDER_PAGE)
}

pub fn decode_workspace_handoff_reply(
    request: WorkspaceHandoffProfiles,
    frame: &[u8],
) -> Result<Result<WorkspaceHandoffPage, Refusal>, wire::DecodeError> {
    use wire::DecodeError::InvalidLength;
    let (page, version) = frame.split_at_checked(REPLY_BYTES).ok_or(InvalidLength)?;
    let version = VersionId(version.try_into().map_err(|_| InvalidLength)?);
    match decode_page(request.id, request.after, page, WORKSPACE_HANDOFF_PAGE)? {
        Ok(apps)
            if version.0 != [0; 16]
                && request.version.is_none_or(|expected| expected == version) =>
        {
            Ok(Ok(WorkspaceHandoffPage { version, apps }))
        }
        Err(reason) if version.0 == [0; 16] => Ok(Err(reason)),
        _ => Err(InvalidLength),
    }
}

pub(crate) fn decode_history_preview_reply(
    expected: RequestId,
    after: Option<ProfileId>,
    frame: &[u8],
) -> Result<Result<Page, Refusal>, wire::DecodeError> {
    decode_page(expected, after, frame, HISTORY_PREVIEW_PAGE)
}

fn decode_page(
    expected: RequestId,
    after: Option<ProfileId>,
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
    let mut previous = after.unwrap_or(ProfileId([0; 16]));
    let mut entries = Vec::with_capacity(count);
    for row in payload[2..].chunks_exact(ENTRY_BYTES).take(count) {
        let profile = ProfileId(row[..16].try_into().map_err(|_| InvalidLength)?);
        let flags = row[16];
        let edit_granted = flags & EDIT_GRANTED != 0;
        let checkpoint_resume = flags & CHECKPOINT_RESUME != 0;
        if flags & !(EDIT_GRANTED | CHECKPOINT_RESUME) != 0
            || !valid_access(page_tag, edit_granted, checkpoint_resume)
        {
            return Err(InvalidLength);
        }
        let label_end = 18 + usize::from(row[17]);
        let label = std::str::from_utf8(&row[18..label_end]).map_err(|_| InvalidLength)?;
        if profile <= previous
            || prompt::validate_label(label).is_err()
            || row[label_end..].iter().any(|&byte| byte != 0)
        {
            return Err(InvalidLength);
        }
        previous = profile;
        entries.push(Entry {
            profile,
            label: label.to_owned(),
            edit_granted,
            checkpoint_resume,
        });
    }
    Ok(Ok(Page { entries, more }))
}

fn valid_access(page_tag: u8, edit: bool, checkpoint: bool) -> bool {
    (!edit || !matches!(page_tag, METADATA_PAGE | HISTORY_PREVIEW_PAGE))
        && (!checkpoint || (edit && matches!(page_tag, PAGE | FOLDER_PAGE)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metadata_profile_page_is_distinct_and_rejects_edit_flags() {
        let id = RequestId([1; 16]);
        let request = Request {
            vault: VaultId([2; 16]),
            resource: ResourceId([3; 16]),
            after: None,
        };
        assert_eq!(
            super::super::decode_command(&request.encode_metadata(id)),
            Ok(super::super::Command::MetadataProfiles { id, request })
        );
        let mut frame = encode_metadata_reply(
            id,
            Ok(Page {
                entries: vec![Entry {
                    profile: ProfileId([4; 16]),
                    label: "Location browser".into(),
                    edit_granted: false,
                    checkpoint_resume: false,
                }],
                more: false,
            }),
        );
        assert_eq!(
            decode_metadata_reply(id, request, &frame)
                .unwrap()
                .unwrap()
                .entries[0]
                .label,
            "Location browser"
        );
        assert!(decode_reply(id, request, &frame).is_err());
        frame[wire::HEADER + 18] = 1;
        assert!(decode_metadata_reply(id, request, &frame).is_err());
    }

    #[test]
    fn profile_pages_require_matching_request_order_and_safe_labels() {
        let id = RequestId([1; 16]);
        let request = Request {
            vault: VaultId([2; 16]),
            resource: ResourceId([3; 16]),
            after: Some(ProfileId([4; 16])),
        };
        assert_eq!(
            super::super::decode_command(&request.encode(id)),
            Ok(super::super::Command::Profiles { id, request })
        );
        let entry = Entry {
            profile: ProfileId([5; 16]),
            label: "Review tool".into(),
            edit_granted: true,
            checkpoint_resume: true,
        };
        let frame = encode_reply(
            id,
            Ok(Page {
                entries: vec![entry.clone()],
                more: false,
            }),
        );
        assert_eq!(
            decode_reply(id, request, &frame).unwrap().unwrap().entries,
            [entry]
        );
        assert!(decode_reply(RequestId([9; 16]), request, &frame).is_err());
        let mut corrupted = frame;
        corrupted[wire::HEADER + 18] = CHECKPOINT_RESUME;
        assert!(decode_reply(id, request, &corrupted).is_err());
        corrupted[wire::HEADER + 18] = EDIT_GRANTED | CHECKPOINT_RESUME;
        corrupted[wire::HEADER - 1] = FOLDER_PAGE;
        assert!(
            decode_folder_reply(id, request.after, &corrupted)
                .unwrap()
                .unwrap()
                .entries[0]
                .checkpoint_resume
        );
        corrupted[wire::HEADER - 1] = SHARED_PAGE;
        assert!(decode_shared_reply(id, request, &corrupted).is_err());
        assert!(
            decode_reply(
                id,
                Request {
                    after: Some(ProfileId([5; 16])),
                    ..request
                },
                &frame
            )
            .is_err()
        );
        let mut corrupted = frame;
        corrupted[wire::HEADER + 2 + 18] = b'\n';
        assert!(decode_reply(id, request, &corrupted).is_err());
        let mut corrupted = frame;
        corrupted[REPLY_BYTES - 1] = 1;
        assert!(decode_reply(id, request, &corrupted).is_err());
    }
}
