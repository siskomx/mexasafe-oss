//! History requests tied to an active native protected-folder open receipt.

use std::num::NonZeroU64;

use crate::{PROTOCOL_VERSION, RequestId, wire};

use super::{DENIED, OpenReceipt, Refusal, UNAVAILABLE, restore};

pub(super) const LIST: u8 = 131;
pub(super) const RESTORE: u8 = 132;
pub(super) const STATUS: u8 = 133;
const PAGE: u8 = 134;
/// Reserved scope outside the set of legal Windows relative file names.
/// Older brokers reject this value before opening a restore review.
pub const COPY_FOLDER: &str = ":folder-copy:";
pub const WHOLE_FOLDER: &str = ":folder:";
pub const PAGE_LIMIT: usize = 16;
pub const MAX_HISTORY_PATH: usize = super::import::MAX_SOURCE_BYTES;
/// Current and cursor, then the revisions, then one save time per revision.
pub const MAX_REPLY_BYTES: usize = wire::HEADER + (2 + 2 * PAGE_LIMIT) * 8;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Action<'a> {
    Browse {
        directory: &'a str,
        retained: u64,
        offset: u32,
    },
    List {
        path: &'a str,
        before: Option<u64>,
    },
    Restore {
        path: &'a str,
        current: u64,
        retained: u64,
    },
    Status(RequestId),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Request<'a> {
    pub mount: OpenReceipt,
    pub action: Action<'a>,
}

#[derive(Debug, Eq, PartialEq)]
pub struct Page {
    pub current: u64,
    pub next_before: Option<u64>,
    pub revisions: Vec<u64>,
    /// Vault clock (Unix seconds) when each revision was saved, in the same
    /// order as `revisions`. Versions from before dates were recorded have none.
    pub saved_at: Vec<Option<NonZeroU64>>,
}

#[derive(Debug, Eq, PartialEq)]
pub enum Reply {
    History(Page),
    Contents(Contents),
    Restore(restore::State),
}

pub fn encode_request(id: RequestId, request: Request<'_>) -> Result<Vec<u8>, wire::DecodeError> {
    let (tag, revisions, path) = match request.action {
        // Nonzero second field is reserved for directory paging. Legacy
        // brokers reject this frame instead of treating it as a file query.
        Action::Browse {
            directory,
            retained,
            offset,
        } => (LIST, [retained, u64::from(offset) + 1], directory),
        Action::List { path, before } => (LIST, [before.unwrap_or_default(), 0], path),
        Action::Restore {
            path,
            current,
            retained,
        } => (RESTORE, [current, retained], path),
        Action::Status(_) => (STATUS, [0, 0], ""),
    };
    let mut frame = Vec::with_capacity(wire::HEADER + 48 + path.len());
    frame.extend(wire::header(PROTOCOL_VERSION, id, tag));
    frame.extend(request.mount.request.0);
    frame.extend(request.mount.session.0);
    if let Action::Status(ticket) = request.action {
        frame.extend(ticket.0);
    } else {
        for value in revisions {
            frame.extend(value.to_le_bytes());
        }
        frame.extend(path.as_bytes());
    }
    decode_request(&frame)?;
    Ok(frame)
}

pub fn decode_request(frame: &[u8]) -> Result<(RequestId, Request<'_>), wire::DecodeError> {
    use wire::DecodeError::{InvalidLength, UnknownTag};
    let (id, tag, payload) = wire::split_header(frame)?;
    let (receipt, fields) = payload.split_first_chunk::<32>().ok_or(InvalidLength)?;
    let mount = super::decode_open_receipt(id, receipt)?;
    let action = match tag {
        STATUS => {
            let ticket = fields.try_into().map_err(|_| InvalidLength)?;
            if ticket == [0; 16] {
                return Err(InvalidLength);
            }
            Action::Status(RequestId(ticket))
        }
        LIST | RESTORE => {
            let (first, fields) = fields.split_first_chunk::<8>().ok_or(InvalidLength)?;
            let (second, raw_path) = fields.split_first_chunk::<8>().ok_or(InvalidLength)?;
            let (first, second) = (u64::from_le_bytes(*first), u64::from_le_bytes(*second));
            let path = std::str::from_utf8(raw_path).map_err(|_| InvalidLength)?;
            if tag == LIST && second > 0 {
                if first == 0
                    || first >= i64::MAX as u64
                    || path.len() > super::import::MAX_SOURCE_BYTES
                    || !path.is_empty()
                        && !path.split('\\').all(super::export::valid_windows_file_name)
                {
                    return Err(InvalidLength);
                }
                return Ok((
                    id,
                    Request {
                        mount,
                        action: Action::Browse {
                            directory: path,
                            retained: first,
                            offset: (second - 1).try_into().map_err(|_| InvalidLength)?,
                        },
                    },
                ));
            }
            if path.len() > super::import::MAX_SOURCE_BYTES
                || !matches!(path, WHOLE_FOLDER | COPY_FOLDER)
                    && !path
                        .split('\\')
                        .all(crate::broker::export::valid_windows_file_name)
            {
                return Err(InvalidLength);
            }
            match tag {
                LIST if second == 0 => Action::List {
                    path,
                    before: std::num::NonZeroU64::new(first).map(std::num::NonZeroU64::get),
                },
                RESTORE if second > 0 && second < first && first < i64::MAX as u64 => {
                    Action::Restore {
                        path,
                        current: first,
                        retained: second,
                    }
                }
                _ => return Err(InvalidLength),
            }
        }
        _ => return Err(UnknownTag),
    };
    Ok((id, Request { mount, action }))
}

pub const CONTENT_BYTES: usize = wire::HEADER + 16_384;

#[derive(Debug, Eq, PartialEq)]
pub struct Contents {
    pub current: u64,
    pub more: bool,
    pub entries: Vec<HistoricalEntry>,
}

#[derive(Debug, Eq, PartialEq)]
pub struct HistoricalEntry {
    pub name: String,
    pub directory: bool,
    pub missing: bool,
    pub changed: bool,
    pub saved_at: Option<NonZeroU64>,
}

pub fn encode_contents(
    id: RequestId,
    result: Result<Contents, Refusal>,
) -> Box<[u8; CONTENT_BYTES]> {
    let mut frame = Box::new([0; CONTENT_BYTES]);
    let tag = match &result {
        Ok(_) => PAGE,
        Err(Refusal::Denied) => DENIED,
        Err(Refusal::Unavailable) => UNAVAILABLE,
    };
    frame[..wire::HEADER].copy_from_slice(&wire::header(PROTOCOL_VERSION, id, tag));
    if let Ok(page) = result {
        let mut body = Vec::new();
        body.extend(page.current.to_le_bytes());
        body.push(u8::from(page.more));
        body.push(page.entries.len() as u8);
        for item in page.entries {
            body.push(
                u8::from(item.directory)
                    | (u8::from(item.missing) << 1)
                    | (u8::from(item.changed) << 2),
            );
            body.extend(item.saved_at.map_or(0, NonZeroU64::get).to_le_bytes());
            body.extend((item.name.len() as u16).to_le_bytes());
            body.extend(item.name.as_bytes());
        }
        if body.len() > CONTENT_BYTES - wire::HEADER {
            return encode_contents(id, Err(Refusal::Unavailable));
        }
        frame[wire::HEADER..][..body.len()].copy_from_slice(&body);
    }
    frame
}

pub fn decode_contents(
    id: RequestId,
    frame: &[u8],
) -> Result<Result<Contents, Refusal>, wire::DecodeError> {
    use wire::DecodeError::InvalidLength;
    let (actual, tag, body) = wire::split_header(frame)?;
    if actual != id || id.0 == [0; 16] || frame.len() != CONTENT_BYTES {
        return Err(InvalidLength);
    }
    match tag {
        DENIED if body.iter().all(|&b| b == 0) => return Ok(Err(Refusal::Denied)),
        UNAVAILABLE if body.iter().all(|&b| b == 0) => return Ok(Err(Refusal::Unavailable)),
        PAGE => (),
        _ => return Err(InvalidLength),
    }
    let (current, rest) = body.split_first_chunk::<8>().ok_or(InvalidLength)?;
    let current = u64::from_le_bytes(*current);
    let ([more, count], mut rest) = rest.split_first_chunk::<2>().ok_or(InvalidLength)?;
    if current == 0 || *more > 1 || *count as usize > PAGE_LIMIT || *more == 1 && *count == 0 {
        return Err(InvalidLength);
    }
    let mut entries = Vec::new();
    for _ in 0..*count {
        let (&flags, tail) = rest.split_first().ok_or(InvalidLength)?;
        let (time, tail) = tail.split_first_chunk::<8>().ok_or(InvalidLength)?;
        let (len, tail) = tail.split_first_chunk::<2>().ok_or(InvalidLength)?;
        let (name, tail) = tail
            .split_at_checked(u16::from_le_bytes(*len) as usize)
            .ok_or(InvalidLength)?;
        let name = std::str::from_utf8(name).map_err(|_| InvalidLength)?;
        if flags > 5 || !super::export::valid_windows_file_name(name) {
            return Err(InvalidLength);
        }
        entries.push(HistoricalEntry {
            name: name.to_owned(),
            directory: flags & 1 != 0,
            missing: flags & 2 != 0,
            changed: flags & 4 != 0,
            saved_at: NonZeroU64::new(u64::from_le_bytes(*time)),
        });
        rest = tail;
    }
    if rest.iter().any(|&byte| byte != 0) {
        return Err(InvalidLength);
    }
    Ok(Ok(Contents {
        current,
        more: *more != 0,
        entries,
    }))
}

pub fn encode_page(id: RequestId, result: Result<Page, Refusal>) -> [u8; MAX_REPLY_BYTES] {
    let mut frame = [0; MAX_REPLY_BYTES];
    let page = match result {
        Ok(page)
            if page.revisions.len() <= PAGE_LIMIT
                && page.saved_at.len() == page.revisions.len() =>
        {
            page
        }
        refused => {
            let tag = if refused == Err(Refusal::Denied) {
                DENIED
            } else {
                UNAVAILABLE
            };
            frame[..wire::HEADER].copy_from_slice(&wire::header(PROTOCOL_VERSION, id, tag));
            return frame;
        }
    };
    frame[..wire::HEADER].copy_from_slice(&wire::header(PROTOCOL_VERSION, id, PAGE));
    let (revisions, saved) = frame[wire::HEADER..].split_at_mut((2 + PAGE_LIMIT) * 8);
    for (bytes, value) in revisions.chunks_exact_mut(8).zip(
        [page.current, page.next_before.unwrap_or_default()]
            .into_iter()
            .chain(page.revisions),
    ) {
        bytes.copy_from_slice(&value.to_le_bytes());
    }
    for (bytes, value) in saved.chunks_exact_mut(8).zip(page.saved_at) {
        bytes.copy_from_slice(&value.map_or(0, NonZeroU64::get).to_le_bytes());
    }
    frame
}

pub fn decode_page(
    id: RequestId,
    frame: &[u8],
) -> Result<Result<Page, Refusal>, wire::DecodeError> {
    use wire::DecodeError::{InvalidLength, UnknownTag};
    if frame.len() != MAX_REPLY_BYTES {
        return Err(InvalidLength);
    }
    let (actual, tag, payload) = wire::split_header(frame)?;
    if actual != id || id.0 == [0; 16] {
        return Err(UnknownTag);
    }
    match tag {
        DENIED if payload.iter().all(|&byte| byte == 0) => return Ok(Err(Refusal::Denied)),
        UNAVAILABLE if payload.iter().all(|&byte| byte == 0) => {
            return Ok(Err(Refusal::Unavailable));
        }
        PAGE => (),
        _ => return Err(UnknownTag),
    }
    let (chunks, rest) = payload.as_chunks::<8>();
    let [current, cursor, fields @ ..] = chunks else {
        return Err(InvalidLength);
    };
    if !rest.is_empty() || fields.len() != 2 * PAGE_LIMIT {
        return Err(InvalidLength);
    }
    let (revisions, saved) = fields.split_at(PAGE_LIMIT);
    let current = u64::from_le_bytes(*current);
    let cursor = u64::from_le_bytes(*cursor);
    let count = revisions
        .iter()
        .position(|bytes| *bytes == [0; 8])
        .unwrap_or(revisions.len());
    if revisions[count..]
        .iter()
        .chain(&saved[count..])
        .any(|bytes| *bytes != [0; 8])
    {
        return Err(InvalidLength);
    }
    let saved_at = saved[..count]
        .iter()
        .map(|bytes| NonZeroU64::new(u64::from_le_bytes(*bytes)))
        .collect();
    let revisions = revisions[..count]
        .iter()
        .copied()
        .map(u64::from_le_bytes)
        .collect::<Vec<_>>();
    if current == 0
        || cursor > current
        || revisions
            .iter()
            .any(|&seq| seq == 0 || seq >= current || seq < cursor)
        || revisions.windows(2).any(|pair| pair[0] <= pair[1])
    {
        return Err(InvalidLength);
    }
    Ok(Ok(Page {
        current,
        next_before: NonZeroU64::new(cursor).map(NonZeroU64::get),
        revisions,
        saved_at,
    }))
}

pub fn decode_restore_reply(
    id: RequestId,
    action: Action<'_>,
    frame: &[u8],
) -> Result<Result<restore::State, Refusal>, wire::DecodeError> {
    let ticket = match action {
        Action::Restore { .. } => id,
        Action::Status(ticket) => ticket,
        Action::Browse { .. } | Action::List { .. } => return Err(wire::DecodeError::UnknownTag),
    };
    restore::decode_receipt(id, ticket, frame)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SessionId;

    #[test]
    fn protected_history_directory_pages_bind_request_and_reject_bad_names() {
        let id = RequestId([8; 16]);
        let page = Contents {
            current: 9,
            more: false,
            entries: vec![HistoricalEntry {
                name: "March.xlsx".into(),
                directory: false,
                missing: true,
                changed: false,
                saved_at: None,
            }],
        };
        let mut bytes = encode_contents(id, Ok(page));
        assert!(decode_contents(id, &bytes[..]).unwrap().unwrap().entries[0].missing);
        assert!(decode_contents(RequestId([9; 16]), &bytes[..]).is_err());
        bytes[wire::HEADER + 21] = b'\\';
        assert!(decode_contents(id, &bytes[..]).is_err());
    }

    #[test]
    fn requests_bind_mount_path_and_sealed_revision() {
        let id = RequestId([1; 16]);
        let mount = OpenReceipt {
            request: RequestId([2; 16]),
            session: SessionId([3; 16]),
        };
        let path = r"Accounts\Report.xlsx";
        for action in [
            Action::List {
                path,
                before: Some(12),
            },
            Action::Restore {
                path,
                current: 20,
                retained: 15,
            },
            Action::Status(RequestId([4; 16])),
        ] {
            let request = Request { mount, action };
            let frame = encode_request(id, request).unwrap();
            assert_eq!(decode_request(&frame), Ok((id, request)));
            assert_eq!(
                super::super::decode_command(&frame),
                Ok(super::super::Command::ProtectedHistory { id, request })
            );
        }
        for path in [
            "",
            r"..\Report.xlsx",
            r"C:\Report.xlsx",
            r"\Report.xlsx",
            "file.txt:stream",
        ] {
            assert!(
                encode_request(
                    id,
                    Request {
                        mount,
                        action: Action::List { path, before: None }
                    }
                )
                .is_err()
            );
        }
        let page = Page {
            current: 20,
            next_before: Some(14),
            revisions: vec![19, 18, 15],
            saved_at: vec![
                NonZeroU64::new(1_800_000_000),
                None,
                NonZeroU64::new(1_700_000_000),
            ],
        };
        let frame = encode_page(
            id,
            Ok(Page {
                current: page.current,
                next_before: page.next_before,
                revisions: page.revisions.clone(),
                saved_at: page.saved_at.clone(),
            }),
        );
        assert_eq!(decode_page(id, &frame).unwrap(), Ok(page));
        assert!(decode_page(RequestId([2; 16]), &frame).is_err());
        // A save time without its revision is malformed.
        let mut stray = frame;
        stray[wire::HEADER + (2 + PAGE_LIMIT + 3) * 8] = 1;
        assert!(decode_page(id, &stray).is_err());
        // Mismatched lengths are refused rather than encoded.
        let refused = encode_page(
            id,
            Ok(Page {
                current: 20,
                next_before: None,
                revisions: vec![19],
                saved_at: Vec::new(),
            }),
        );
        assert_eq!(
            decode_page(id, &refused).unwrap(),
            Err(Refusal::Unavailable)
        );
    }
}
