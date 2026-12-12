//! Read-only selected folder summary on the local broker.

use std::fmt;

use crate::{PROTOCOL_VERSION, RequestId, wire};

use super::{DENIED, Refusal, UNAVAILABLE, import::valid_source_path};

pub(super) const START: u8 = 23;
pub(super) const STATUS: u8 = 24;
pub(super) const START_REVIEW: u8 = 25;
pub(super) const REPORT: u8 = 26;
pub(super) const START_WITH_BLOCKERS: u8 = 50;
pub(super) const REVIEW_WITH_BLOCKERS: u8 = 51;
const BLOCKER_COUNTS: u8 = 52;
const PENDING: u8 = 39;
const READY: u8 = 40;
const FAILED: u8 = 41;
const REPORT_CHUNK: u8 = 42;
const BLOCKED: u8 = 208;
pub const REPLY_BYTES: usize = wire::HEADER + 44;
pub const MAX_REPORT_BYTES: usize = 2 * 1024 * 1024;
pub const REPORT_CHUNK_BYTES: usize = 4096;
pub const REPORT_REPLY_BYTES: usize = wire::HEADER + 8 + REPORT_CHUNK_BYTES;

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Request<'a> {
    Start(&'a str),
    StartReview(&'a str),
    StartWithBlockers { path: &'a str, permissions: bool },
    Status(RequestId),
}

impl fmt::Debug for Request<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Start(_) => formatter.debug_tuple("Start").finish_non_exhaustive(),
            Self::StartReview(_) => formatter.debug_tuple("StartReview").finish_non_exhaustive(),
            Self::StartWithBlockers { permissions, .. } => formatter
                .debug_struct("StartWithBlockers")
                .field("permissions", permissions)
                .finish_non_exhaustive(),
            Self::Status(id) => formatter.debug_tuple("Status").field(id).finish(),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Summary {
    pub fingerprint: [u8; 32],
    pub entries: u32,
    pub bytes: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum State {
    Pending(RequestId),
    Ready(Summary),
    Failed,
    Blocked(Blocker),
    BlockedWithCounts(BlockerCounts),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Blocker {
    InUse = 1,
    AccessDenied = 2,
    Link = 3,
    Offline = 4,
    Sparse = 5,
    AlternateStreams = 6,
    CaseSensitive = 7,
    Changed = 8,
    Unsupported = 9,
    InventoryLimit = 10,
    ReportLimit = 11,
}

impl Blocker {
    fn decode(code: u8) -> Option<Self> {
        Some(match code {
            1 => Self::InUse,
            2 => Self::AccessDenied,
            3 => Self::Link,
            4 => Self::Offline,
            5 => Self::Sparse,
            6 => Self::AlternateStreams,
            7 => Self::CaseSensitive,
            8 => Self::Changed,
            9 => Self::Unsupported,
            10 => Self::InventoryLimit,
            11 => Self::ReportLimit,
            _ => return None,
        })
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct BlockerCounts([u32; 11]);

impl BlockerCounts {
    pub fn record(&mut self, blocker: Blocker) {
        let count = &mut self.0[blocker as usize - 1];
        *count = count.saturating_add(1);
    }

    pub fn iter(self) -> impl Iterator<Item = (Blocker, u32)> {
        self.0
            .into_iter()
            .enumerate()
            .filter(|&(_, count)| count != 0)
            .map(|(index, count)| (Blocker::decode(index as u8 + 1).unwrap(), count))
    }
}

pub fn encode_request(id: RequestId, request: Request<'_>) -> Result<Vec<u8>, wire::DecodeError> {
    let (tag, payload) = match &request {
        Request::Start(path) => (START, path.as_bytes()),
        Request::StartReview(path) => (START_REVIEW, path.as_bytes()),
        Request::StartWithBlockers { path, permissions } => (
            if *permissions {
                REVIEW_WITH_BLOCKERS
            } else {
                START_WITH_BLOCKERS
            },
            path.as_bytes(),
        ),
        Request::Status(ticket) => (STATUS, ticket.0.as_slice()),
    };
    decode_request(id, tag, payload)?;
    let mut frame = Vec::with_capacity(wire::HEADER + payload.len());
    frame.extend(wire::header(PROTOCOL_VERSION, id, tag));
    frame.extend(payload);
    Ok(frame)
}

pub(super) fn decode_request(
    id: RequestId,
    tag: u8,
    payload: &[u8],
) -> Result<Request<'_>, wire::DecodeError> {
    use wire::DecodeError::{InvalidLength, UnknownTag};
    if id.0 == [0; 16] {
        return Err(InvalidLength);
    }
    match tag {
        START | START_REVIEW | START_WITH_BLOCKERS | REVIEW_WITH_BLOCKERS => {
            let path = std::str::from_utf8(payload).map_err(|_| InvalidLength)?;
            if !valid_source_path(path) {
                return Err(InvalidLength);
            }
            Ok(match tag {
                START => Request::Start(path),
                START_REVIEW => Request::StartReview(path),
                _ => Request::StartWithBlockers {
                    path,
                    permissions: tag == REVIEW_WITH_BLOCKERS,
                },
            })
        }
        STATUS => {
            let ticket: [u8; 16] = payload.try_into().map_err(|_| InvalidLength)?;
            if ticket == [0; 16] {
                return Err(InvalidLength);
            }
            Ok(Request::Status(RequestId(ticket)))
        }
        _ => Err(UnknownTag),
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReportRequest {
    pub ticket: RequestId,
    pub offset: u32,
}

impl ReportRequest {
    pub fn encode(self, id: RequestId) -> [u8; wire::HEADER + 20] {
        let mut frame = [0; wire::HEADER + 20];
        frame[..wire::HEADER].copy_from_slice(&wire::header(PROTOCOL_VERSION, id, REPORT));
        frame[wire::HEADER..wire::HEADER + 16].copy_from_slice(&self.ticket.0);
        frame[wire::HEADER + 16..].copy_from_slice(&self.offset.to_le_bytes());
        frame
    }

    pub(super) fn decode(id: RequestId, payload: &[u8]) -> Result<Self, wire::DecodeError> {
        let split = payload
            .split_first_chunk::<16>()
            .ok_or(wire::DecodeError::InvalidLength)?;
        let offset = u32::from_le_bytes(
            split
                .1
                .try_into()
                .map_err(|_| wire::DecodeError::InvalidLength)?,
        );
        if id.0 == [0; 16] || *split.0 == [0; 16] || offset as usize >= MAX_REPORT_BYTES {
            return Err(wire::DecodeError::InvalidLength);
        }
        Ok(Self {
            ticket: RequestId(*split.0),
            offset,
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReportChunk<'a> {
    pub total: usize,
    pub bytes: &'a [u8],
}

pub fn encode_report_reply(
    id: RequestId,
    request: ReportRequest,
    report: Result<&str, Refusal>,
) -> [u8; REPORT_REPLY_BYTES] {
    let mut frame = [0; REPORT_REPLY_BYTES];
    let (header, payload) = frame.split_at_mut(wire::HEADER);
    let offset = request.offset as usize;
    let tag = match report {
        Ok(report) if offset < report.len() && report.len() <= MAX_REPORT_BYTES => {
            let size = (report.len() - offset).min(REPORT_CHUNK_BYTES);
            payload[..4].copy_from_slice(&request.offset.to_le_bytes());
            payload[4..8].copy_from_slice(&(report.len() as u32).to_le_bytes());
            payload[8..8 + size].copy_from_slice(&report.as_bytes()[offset..offset + size]);
            REPORT_CHUNK
        }
        Err(Refusal::Unavailable) => UNAVAILABLE,
        _ => DENIED,
    };
    header.copy_from_slice(&wire::header(PROTOCOL_VERSION, id, tag));
    frame
}

pub fn decode_report_reply(
    expected: RequestId,
    request: ReportRequest,
    frame: &[u8],
) -> Result<Result<ReportChunk<'_>, Refusal>, wire::DecodeError> {
    use wire::DecodeError::{InvalidLength, UnknownTag};
    let (id, tag, payload) = wire::split_header(frame)?;
    if id != expected || id.0 == [0; 16] || frame.len() != REPORT_REPLY_BYTES {
        return Err(InvalidLength);
    }
    match tag {
        DENIED if payload.iter().all(|&byte| byte == 0) => Ok(Err(Refusal::Denied)),
        UNAVAILABLE if payload.iter().all(|&byte| byte == 0) => Ok(Err(Refusal::Unavailable)),
        REPORT_CHUNK => {
            let offset = u32::from_le_bytes(payload[..4].try_into().unwrap());
            let total = u32::from_le_bytes(payload[4..8].try_into().unwrap()) as usize;
            if offset != request.offset || offset as usize >= total || total > MAX_REPORT_BYTES {
                return Err(InvalidLength);
            }
            let size = (total - offset as usize).min(REPORT_CHUNK_BYTES);
            if payload[8 + size..].iter().any(|&byte| byte != 0) {
                return Err(InvalidLength);
            }
            Ok(Ok(ReportChunk {
                total,
                bytes: &payload[8..8 + size],
            }))
        }
        _ => Err(UnknownTag),
    }
}

pub fn encode_reply(id: RequestId, result: Result<State, Refusal>) -> [u8; REPLY_BYTES] {
    let mut frame = [0; REPLY_BYTES];
    let (header, payload) = frame.split_at_mut(wire::HEADER);
    let tag = match result {
        Ok(State::Pending(ticket)) => {
            payload[..16].copy_from_slice(&ticket.0);
            PENDING
        }
        Ok(State::Ready(summary)) => {
            payload[..32].copy_from_slice(&summary.fingerprint);
            payload[32..36].copy_from_slice(&summary.entries.to_le_bytes());
            payload[36..44].copy_from_slice(&summary.bytes.to_le_bytes());
            READY
        }
        Ok(State::Failed) => FAILED,
        Ok(State::Blocked(blocker)) => {
            payload[0] = blocker as u8;
            BLOCKED
        }
        Ok(State::BlockedWithCounts(counts)) => {
            for (slot, count) in payload.chunks_exact_mut(4).zip(counts.0) {
                slot.copy_from_slice(&count.to_le_bytes());
            }
            BLOCKER_COUNTS
        }
        Err(Refusal::Denied) => DENIED,
        Err(Refusal::Unavailable) => UNAVAILABLE,
    };
    header.copy_from_slice(&wire::header(PROTOCOL_VERSION, id, tag));
    frame
}

pub fn decode_reply(
    expected: RequestId,
    frame: &[u8],
) -> Result<Result<State, Refusal>, wire::DecodeError> {
    use wire::DecodeError::{InvalidLength, UnknownTag};
    let (id, tag, payload) = wire::split_header(frame)?;
    let payload: &[u8; 44] = payload.try_into().map_err(|_| InvalidLength)?;
    if id != expected || id.0 == [0; 16] {
        return Err(UnknownTag);
    }
    let result = match tag {
        PENDING if payload[..16] != [0; 16] && payload[16..] == [0; 28] => {
            Ok(State::Pending(RequestId(payload[..16].try_into().unwrap())))
        }
        READY => Ok(State::Ready(Summary {
            fingerprint: payload[..32].try_into().unwrap(),
            entries: u32::from_le_bytes(payload[32..36].try_into().unwrap()),
            bytes: u64::from_le_bytes(payload[36..44].try_into().unwrap()),
        })),
        FAILED if *payload == [0; 44] => Ok(State::Failed),
        BLOCKED if payload[1..] == [0; 43] => Ok(State::Blocked(
            Blocker::decode(payload[0]).ok_or(UnknownTag)?,
        )),
        BLOCKER_COUNTS if *payload != [0; 44] => Ok(State::BlockedWithCounts(BlockerCounts(
            std::array::from_fn(|index| {
                u32::from_le_bytes(payload[index * 4..(index + 1) * 4].try_into().unwrap())
            }),
        ))),
        DENIED if *payload == [0; 44] => Err(Refusal::Denied),
        UNAVAILABLE if *payload == [0; 44] => Err(Refusal::Unavailable),
        _ => return Err(UnknownTag),
    };
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::broker::{Command, decode_command};

    #[test]
    fn inventory_frames_carry_a_complete_summary_and_reject_other_tickets() {
        let id = RequestId([1; 16]);
        for request in [
            Request::Start(r"D:\Selected Folder"),
            Request::StartReview(r"D:\Selected Folder"),
            Request::StartWithBlockers {
                path: r"D:\Selected Folder",
                permissions: false,
            },
            Request::StartWithBlockers {
                path: r"D:\Selected Folder",
                permissions: true,
            },
            Request::Status(id),
        ] {
            let encoded = encode_request(id, request).unwrap();
            assert_eq!(
                decode_command(&encoded),
                Ok(Command::Inventory {
                    id,
                    command: request
                })
            );
        }
        assert!(encode_request(id, Request::Start(r"\\host\share")).is_err());
        assert!(encode_request(id, Request::Status(RequestId([0; 16]))).is_err());
        let outcome = Ok(State::Ready(Summary {
            fingerprint: [3; 32],
            entries: 5,
            bytes: u64::from(u32::MAX) + 1,
        }));
        let frame = encode_reply(id, outcome);
        assert_eq!(decode_reply(id, &frame), Ok(outcome));
        assert!(decode_reply(RequestId([2; 16]), &frame).is_err());
        assert!(decode_reply(id, &frame[..frame.len() - 1]).is_err());
        let mut pending = encode_reply(id, Ok(State::Pending(id)));
        pending[REPLY_BYTES - 1] = 1;
        assert!(decode_reply(id, &pending).is_err());

        let blocked = Ok(State::Blocked(Blocker::InUse));
        let mut frame = encode_reply(id, blocked);
        assert_eq!(decode_reply(id, &frame), Ok(blocked));
        frame[wire::HEADER] = 0;
        assert!(decode_reply(id, &frame).is_err());

        let mut counts = BlockerCounts::default();
        counts.record(Blocker::InUse);
        counts.record(Blocker::Link);
        counts.record(Blocker::Link);
        let summarized = Ok(State::BlockedWithCounts(counts));
        let mut frame = encode_reply(id, summarized);
        assert_eq!(decode_reply(id, &frame), Ok(summarized));
        assert_eq!(
            counts.iter().collect::<Vec<_>>(),
            [(Blocker::InUse, 1), (Blocker::Link, 2)]
        );
        frame[wire::HEADER..].fill(0);
        assert!(decode_reply(id, &frame).is_err());
    }

    #[test]
    fn permission_report_chunks_require_the_exact_request_offset_and_size() {
        let id = RequestId([1; 16]);
        let mut request = ReportRequest {
            ticket: RequestId([2; 16]),
            offset: 0,
        };
        assert_eq!(
            decode_command(&request.encode(id)),
            Ok(Command::InventoryReport {
                id,
                command: request
            })
        );
        let report = format!("{}é", "x".repeat(REPORT_CHUNK_BYTES - 1));
        let first = encode_report_reply(id, request, Ok(&report));
        let start = decode_report_reply(id, request, &first).unwrap().unwrap();
        assert_eq!(start.total, report.len());
        assert_eq!(start.bytes.len(), REPORT_CHUNK_BYTES);
        request.offset = REPORT_CHUNK_BYTES as u32;
        assert!(decode_report_reply(id, request, &first).is_err());
        let mut tail = encode_report_reply(id, request, Ok(&report));
        let end = decode_report_reply(id, request, &tail).unwrap().unwrap();
        assert_eq!([start.bytes, end.bytes].concat(), report.as_bytes());
        tail[REPORT_REPLY_BYTES - 1] = 1;
        assert!(decode_report_reply(id, request, &tail).is_err());
        request.offset = MAX_REPORT_BYTES as u32;
        assert!(decode_command(&request.encode(id)).is_err());
    }
}
