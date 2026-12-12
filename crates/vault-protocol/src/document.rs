//! Bounded document opens, saves, and session-scoped save transfers.

use std::num::NonZeroU64;

use crate::{PROTOCOL_VERSION, ProfileId, RequestId, SessionId, VersionId, broker::Mode, wire};

pub const MAX_CONTENT_BYTES: usize = 64 * 1024;
pub const MAX_TRANSFER_BYTES: u32 = 2 * 1024 * 1024;
pub const MAX_OPEN_BYTES: u32 = 1024 * 1024;
pub const DEFAULT_LOCAL_TRANSFER_BYTES: u32 = 32 * 1024 * 1024;
pub const MAX_SNAPSHOT_BYTES: u32 = 256 * 1024 * 1024;
pub const MAX_SAVE_UPLOAD_BYTES: u32 = MAX_SNAPSHOT_BYTES;
/// Largest local workspace stream; equals the vault object limit.
pub const MAX_NAMED_WORKSPACE_STREAM_BYTES: u64 = 1 << 40;
pub const MAX_LOCATION_COMPONENTS: usize = 33;
pub(crate) const MAX_NAME_BYTES: usize = 255;
pub const MAX_REQUEST_BYTES: usize = wire::HEADER + 36 + MAX_CONTENT_BYTES;
pub const MAX_RESPONSE_BYTES: usize = wire::HEADER + 18 + MAX_NAME_BYTES + MAX_CONTENT_BYTES;

const OPEN: u8 = 5;
const SAVE: u8 = 6;
// The earlier development reply used tag 6 without the editability flag.
const OPENED: u8 = 8;
const SAVED: u8 = 7;
const BEGIN_SAVE: u8 = 69;
const SAVE_CHUNK: u8 = 70;
const COMMIT_SAVE: u8 = 71;
const CANCEL_SAVE: u8 = 72;
const SAVE_PROGRESS: u8 = 73;
const SAVE_DISCARDED: u8 = 74;
const BEGIN_OPEN: u8 = 75;
const READ_OPEN: u8 = 76;
const OPEN_SNAPSHOT: u8 = 77;
const OPEN_CHUNK: u8 = 78;
const HANDOFF: u8 = 100;
const HANDOFF_SUBMITTED: u8 = 101;
const LOCATION: u8 = 102;
const LOCATED: u8 = 103;
const DETAILS: u8 = 110;
const DESCRIBED: u8 = 111;
const HISTORY: u8 = 139;
const HISTORY_PAGE: u8 = 140;
pub const HISTORY_PAGE_VERSIONS: usize = 16;
const HISTORY_ACTIONS: u8 = 150;
const REMOVED_HISTORY: u8 = 155;
const REMOVED_HISTORY_PAGE: u8 = 156;
const REMOVED_HISTORY_ACTIONS: u8 = 158;
const DETAILS_ACTIONS: u8 = 159;
const SAVE_QUOTA_EXHAUSTED: u8 = 160;
const STORAGE_USAGE: u8 = 161;
const STORAGE_REPORT: u8 = 162;
const SAVE_DISK_FULL: u8 = 186;
const SAVE_BLOCKED_BY_PROTECTION: u8 = 223;
const SAVE_BUSY: u8 = 245;
const HISTORY_MAINTENANCE: u8 = 253;
const HISTORY_MAINTENANCE_REPORT: u8 = 254;
const HISTORY_MAINTENANCE_BYTES: usize = 33;
pub mod app_policy;
pub mod edit_buffer;
pub mod edit_workspace;
pub mod export_request;
pub mod history_preview;
pub mod history_restore;
pub mod reader;
pub mod retention;
pub mod transfer;

pub struct Request<'a> {
    pub id: RequestId,
    pub session: SessionId,
    pub command: Command<'a>,
}

pub enum Command<'a> {
    StorageUsage,
    HistoryMaintenance,
    Location,
    Details,
    DetailsActions,
    History {
        after: Option<[u8; 16]>,
        include_restore: bool,
        include_dates: bool,
    },
    RemovedHistory {
        after: Option<[u8; 16]>,
        include_restore: bool,
        include_dates: bool,
    },
    Open {
        limit: u32,
    },
    BeginOpen {
        limit: u32,
    },
    ReadOpen {
        version: VersionId,
        offset: u32,
        length: u32,
    },
    Save {
        expected: VersionId,
        bytes: &'a [u8],
    },
    BeginSave {
        expected: VersionId,
        length: u32,
    },
    SaveChunk {
        transfer: RequestId,
        offset: u32,
        bytes: &'a [u8],
    },
    CommitSave {
        transfer: RequestId,
    },
    CancelSave {
        transfer: RequestId,
    },
    Handoff(Handoff),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Handoff {
    pub version: VersionId,
    pub recipient: ProfileId,
    pub mode: Mode,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HistoryVersion {
    pub version: VersionId,
    pub length: u64,
}

/// Optional Unix creation times in the same order as the returned version rows.
#[derive(Debug, Eq, PartialEq)]
pub struct HistoryDates {
    pub base: Option<NonZeroU64>,
    pub rows: Vec<Option<NonZeroU64>>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StorageBudget {
    pub used: u64,
    pub limit: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StorageUsage {
    pub objects: StorageBudget,
    pub manifests: StorageBudget,
    pub commits: StorageBudget,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct HistoryPermissions {
    pub change_retention: bool,
    pub purge_history: bool,
    pub restore_collection: bool,
}

impl HistoryPermissions {
    pub fn any(self) -> bool {
        self.change_retention || self.purge_history || self.restore_collection
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HistoryMaintenance {
    pub oldest: u64,
    pub current: u64,
    pub rule_revision: u64,
    pub minimum_revisions: Option<std::num::NonZeroU64>,
    pub permissions: HistoryPermissions,
}

impl HistoryMaintenance {
    fn validate(self) -> Result<(), Error> {
        if self.oldest == 0
            || self.oldest > self.current
            || self.current > i64::MAX as u64
            || !self.permissions.any()
            || self
                .minimum_revisions
                .is_some_and(|minimum| self.rule_revision == 0 || minimum.get() > i64::MAX as u64)
        {
            return Err(Error::InvalidLength);
        }
        Ok(())
    }
}

pub struct Response<'a> {
    pub id: RequestId,
    pub outcome: Result<Success<'a>, Failure>,
}

pub enum Success<'a> {
    StorageUsage(StorageUsage),
    HistoryMaintenance(HistoryMaintenance),
    Located {
        version: VersionId,
        components: Vec<&'a str>,
    },
    Described {
        version: VersionId,
        length: u64,
        components: Vec<&'a str>,
        can_delete: bool,
    },
    HistoryPage {
        current: VersionId,
        next: Option<[u8; 16]>,
        versions: Vec<HistoryVersion>,
        can_restore: bool,
        dates: Option<HistoryDates>,
    },
    RemovedHistoryPage {
        removed: Option<VersionId>,
        next: Option<[u8; 16]>,
        versions: Vec<HistoryVersion>,
        can_restore: bool,
        dates: Option<HistoryDates>,
    },
    Opened {
        version: VersionId,
        editable: bool,
        name: &'a str,
        bytes: &'a [u8],
    },
    OpenSnapshot {
        version: VersionId,
        editable: bool,
        name: &'a str,
        length: u32,
    },
    OpenChunk {
        version: VersionId,
        offset: u32,
        bytes: &'a [u8],
    },
    Saved {
        version: VersionId,
    },
    SaveProgress {
        transfer: RequestId,
        received: u32,
    },
    SaveDiscarded,
    HandoffSubmitted,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Failure {
    AccessDenied,
    Unavailable,
    StaleVersion,
    TooLarge,
    SaveOutcomeUnknown,
    InvalidTransfer,
    SaveQuotaExhausted,
    SaveDiskFull,
    SaveBlockedByProtection,
    SaveBusy,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Wire(wire::DecodeError),
    InvalidLength,
    InvalidName,
    TooLarge,
    WrongResponse,
}

pub fn is_document_request(frame: &[u8]) -> bool {
    frame.get(wire::HEADER - 1).is_some_and(|tag| {
        matches!(
            *tag,
            LOCATION
                | DETAILS
                | DETAILS_ACTIONS
                | STORAGE_USAGE
                | HISTORY_MAINTENANCE
                | HISTORY
                | HISTORY_ACTIONS
                | REMOVED_HISTORY
                | REMOVED_HISTORY_ACTIONS
                | OPEN
                | BEGIN_OPEN
                | READ_OPEN
                | SAVE
                | BEGIN_SAVE
                | SAVE_CHUNK
                | COMMIT_SAVE
                | CANCEL_SAVE
                | HANDOFF
        )
    })
}

/// A well-formed snapshot request that can require large-file staging.
pub fn requests_large_snapshot(frame: &[u8]) -> bool {
    frame.get(wire::HEADER - 1) == Some(&BEGIN_OPEN)
        && matches!(
            decode_request(frame),
            Ok(Request { command: Command::BeginOpen { limit }, .. }) if limit > MAX_OPEN_BYTES
        )
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InitialRequest {
    Ready,
    Lock(RequestId),
}

/// A launched document client can wait for activation or request its first
/// snapshot or metadata. The service separately authenticates the sender.
pub fn initial_request(session: SessionId, frame: &[u8]) -> Option<InitialRequest> {
    if is_document_request(frame) {
        let request = decode_request(frame).ok()?;
        return (request.session == session
            && matches!(
                request.command,
                Command::Open { .. }
                    | Command::BeginOpen { .. }
                    | Command::Location
                    | Command::Details
                    | Command::DetailsActions
                    | Command::History { .. }
                    | Command::RemovedHistory { .. }
            ))
        .then_some(InitialRequest::Ready);
    }
    let request = wire::decode_request(frame).ok()?;
    match request.command {
        crate::Command::SessionStatus { session: bound }
        | crate::Command::CheckAccess { session: bound, .. }
            if bound == session =>
        {
            Some(InitialRequest::Ready)
        }
        crate::Command::Lock { session: bound } if bound == session => {
            Some(InitialRequest::Lock(request.id))
        }
        _ => None,
    }
}

pub fn encode_request(request: &Request<'_>, output: &mut [u8]) -> Result<usize, Error> {
    match request.command {
        Command::Location => assemble(request.id, LOCATION, &[&request.session.0], output),
        Command::Details => assemble(request.id, DETAILS, &[&request.session.0], output),
        Command::DetailsActions => {
            assemble(request.id, DETAILS_ACTIONS, &[&request.session.0], output)
        }
        Command::StorageUsage if request.id.0 != [0; 16] && request.session.0 != [0; 16] => {
            assemble(request.id, STORAGE_USAGE, &[&request.session.0], output)
        }
        Command::StorageUsage => Err(Error::InvalidLength),
        Command::HistoryMaintenance if request.id.0 != [0; 16] && request.session.0 != [0; 16] => {
            assemble(
                request.id,
                HISTORY_MAINTENANCE,
                &[&request.session.0],
                output,
            )
        }
        Command::HistoryMaintenance => Err(Error::InvalidLength),
        Command::History {
            after,
            include_dates,
            ..
        }
        | Command::RemovedHistory {
            after,
            include_dates,
            ..
        } => {
            if after == Some([0; 16]) || request.id.0 == [0; 16] || request.session.0 == [0; 16] {
                return Err(Error::InvalidLength);
            }
            assemble(
                request.id,
                match request.command {
                    Command::History {
                        include_restore: true,
                        ..
                    } => HISTORY_ACTIONS,
                    Command::RemovedHistory {
                        include_restore: true,
                        ..
                    } => REMOVED_HISTORY_ACTIONS,
                    Command::RemovedHistory { .. } => REMOVED_HISTORY,
                    _ => HISTORY,
                },
                &[
                    &request.session.0,
                    &after.unwrap_or([0; 16]),
                    if include_dates { &[1] } else { &[] },
                ],
                output,
            )
        }
        Command::Open { limit } => {
            require_bound(limit as usize)?;
            assemble(
                request.id,
                OPEN,
                &[&request.session.0, &limit.to_le_bytes()],
                output,
            )
        }
        Command::BeginOpen { limit } => {
            require_snapshot_bound(limit)?;
            assemble(
                request.id,
                BEGIN_OPEN,
                &[&request.session.0, &limit.to_le_bytes()],
                output,
            )
        }
        Command::ReadOpen {
            version,
            offset,
            length,
        } => {
            require_open_chunk(offset, length)?;
            assemble(
                request.id,
                READ_OPEN,
                &[
                    &request.session.0,
                    &version.0,
                    &offset.to_le_bytes(),
                    &length.to_le_bytes(),
                ],
                output,
            )
        }
        Command::Save { expected, bytes } => {
            require_bound(bytes.len())?;
            assemble(
                request.id,
                SAVE,
                &[&request.session.0, &expected.0, bytes],
                output,
            )
        }
        Command::BeginSave { expected, length } => {
            require_transfer_bound(length)?;
            assemble(
                request.id,
                BEGIN_SAVE,
                &[&request.session.0, &expected.0, &length.to_le_bytes()],
                output,
            )
        }
        Command::SaveChunk {
            transfer,
            offset,
            bytes,
        } => {
            require_chunk(offset, bytes.len())?;
            assemble(
                request.id,
                SAVE_CHUNK,
                &[
                    &request.session.0,
                    &transfer.0,
                    &offset.to_le_bytes(),
                    bytes,
                ],
                output,
            )
        }
        Command::CommitSave { transfer } => assemble(
            request.id,
            COMMIT_SAVE,
            &[&request.session.0, &transfer.0],
            output,
        ),
        Command::CancelSave { transfer } => assemble(
            request.id,
            CANCEL_SAVE,
            &[&request.session.0, &transfer.0],
            output,
        ),
        Command::Handoff(handoff) => {
            require_handoff(handoff)?;
            let mode = match handoff.mode {
                Mode::View => 1,
                Mode::Edit => 2,
            };
            assemble(
                request.id,
                HANDOFF,
                &[
                    &request.session.0,
                    &handoff.version.0,
                    &handoff.recipient.0,
                    &[mode],
                ],
                output,
            )
        }
    }
}

pub fn decode_request(frame: &[u8]) -> Result<Request<'_>, Error> {
    if frame.len() > MAX_REQUEST_BYTES {
        return Err(Error::TooLarge);
    }
    let (id, tag, mut payload) = wire::split_header(frame).map_err(Error::Wire)?;
    let session = SessionId(take(&mut payload)?);
    let command = match tag {
        LOCATION if payload.is_empty() => Command::Location,
        DETAILS if payload.is_empty() => Command::Details,
        DETAILS_ACTIONS if payload.is_empty() => Command::DetailsActions,
        STORAGE_USAGE if payload.is_empty() && id.0 != [0; 16] && session.0 != [0; 16] => {
            Command::StorageUsage
        }
        STORAGE_USAGE => return Err(Error::InvalidLength),
        HISTORY_MAINTENANCE if payload.is_empty() && id.0 != [0; 16] && session.0 != [0; 16] => {
            Command::HistoryMaintenance
        }
        HISTORY_MAINTENANCE => return Err(Error::InvalidLength),
        HISTORY | HISTORY_ACTIONS | REMOVED_HISTORY | REMOVED_HISTORY_ACTIONS => {
            let token = take(&mut payload)?;
            if id.0 == [0; 16] || session.0 == [0; 16] {
                return Err(Error::InvalidLength);
            }
            let include_dates = match payload {
                [] => false,
                [1] => true,
                _ => return Err(Error::InvalidLength),
            };
            let after = (token != [0; 16]).then_some(token);
            if matches!(tag, REMOVED_HISTORY | REMOVED_HISTORY_ACTIONS) {
                Command::RemovedHistory {
                    after,
                    include_restore: tag == REMOVED_HISTORY_ACTIONS,
                    include_dates,
                }
            } else {
                Command::History {
                    after,
                    include_restore: tag == HISTORY_ACTIONS,
                    include_dates,
                }
            }
        }
        LOCATION | DETAILS | DETAILS_ACTIONS => return Err(Error::InvalidLength),
        OPEN | BEGIN_OPEN => {
            let limit = u32::from_le_bytes(take(&mut payload)?);
            if !payload.is_empty() {
                return Err(Error::InvalidLength);
            }
            if tag == OPEN {
                require_bound(limit as usize)?;
                Command::Open { limit }
            } else {
                require_snapshot_bound(limit)?;
                Command::BeginOpen { limit }
            }
        }
        READ_OPEN => {
            let version = VersionId(take(&mut payload)?);
            let offset = u32::from_le_bytes(take(&mut payload)?);
            let length = u32::from_le_bytes(take(&mut payload)?);
            if !payload.is_empty() {
                return Err(Error::InvalidLength);
            }
            require_open_chunk(offset, length)?;
            Command::ReadOpen {
                version,
                offset,
                length,
            }
        }
        SAVE => {
            let expected = VersionId(take(&mut payload)?);
            require_bound(payload.len())?;
            Command::Save {
                expected,
                bytes: payload,
            }
        }
        BEGIN_SAVE => {
            let expected = VersionId(take(&mut payload)?);
            let length = u32::from_le_bytes(take(&mut payload)?);
            if !payload.is_empty() {
                return Err(Error::InvalidLength);
            }
            require_transfer_bound(length)?;
            Command::BeginSave { expected, length }
        }
        SAVE_CHUNK => {
            let transfer = RequestId(take(&mut payload)?);
            let offset = u32::from_le_bytes(take(&mut payload)?);
            require_chunk(offset, payload.len())?;
            Command::SaveChunk {
                transfer,
                offset,
                bytes: payload,
            }
        }
        COMMIT_SAVE | CANCEL_SAVE => {
            let transfer = RequestId(take(&mut payload)?);
            if !payload.is_empty() {
                return Err(Error::InvalidLength);
            }
            if tag == COMMIT_SAVE {
                Command::CommitSave { transfer }
            } else {
                Command::CancelSave { transfer }
            }
        }
        HANDOFF => {
            let version = VersionId(take(&mut payload)?);
            let recipient = ProfileId(take(&mut payload)?);
            let mode = match take::<1>(&mut payload)?[0] {
                1 => Mode::View,
                2 => Mode::Edit,
                _ => return Err(Error::InvalidLength),
            };
            if !payload.is_empty() {
                return Err(Error::InvalidLength);
            }
            let handoff = Handoff {
                version,
                recipient,
                mode,
            };
            require_handoff(handoff)?;
            Command::Handoff(handoff)
        }
        _ => return Err(Error::Wire(wire::DecodeError::UnknownTag)),
    };
    Ok(Request {
        id,
        session,
        command,
    })
}

/// Size hint for an output buffer. Encoding still validates all bounds.
pub fn response_capacity(outcome: &Result<Success<'_>, Failure>) -> usize {
    match outcome {
        Ok(Success::StorageUsage(_)) => wire::HEADER + 48,
        Ok(Success::HistoryMaintenance(_)) => wire::HEADER + HISTORY_MAINTENANCE_BYTES,
        Ok(
            Success::HistoryPage {
                versions,
                can_restore,
                dates,
                ..
            }
            | Success::RemovedHistoryPage {
                versions,
                can_restore,
                dates,
                ..
            },
        ) => {
            let rows = versions.len().min(HISTORY_PAGE_VERSIONS);
            wire::HEADER
                + 33
                + rows * 24
                + if dates.is_some() { (rows + 1) * 8 } else { 0 }
                + usize::from(*can_restore)
        }
        Ok(Success::Located { components, .. } | Success::Described { components, .. }) => {
            wire::HEADER
                + 17
                + 8 * usize::from(matches!(outcome, Ok(Success::Described { .. })))
                + usize::from(matches!(
                    outcome,
                    Ok(Success::Described {
                        can_delete: true,
                        ..
                    })
                ))
                + components
                    .iter()
                    .take(MAX_LOCATION_COMPONENTS)
                    .map(|name| 1 + name.len().min(MAX_NAME_BYTES))
                    .sum::<usize>()
        }
        Ok(Success::Opened { name, bytes, .. }) => (wire::HEADER + 18)
            .saturating_add(name.len())
            .saturating_add(bytes.len())
            .min(MAX_RESPONSE_BYTES),
        Ok(Success::OpenSnapshot { name, .. }) => {
            wire::HEADER + 22 + name.len().min(MAX_NAME_BYTES)
        }
        Ok(Success::OpenChunk { bytes, .. }) => {
            wire::HEADER + 20 + bytes.len().min(MAX_CONTENT_BYTES)
        }
        Ok(Success::Saved { .. }) => wire::HEADER + 16,
        Ok(Success::SaveProgress { .. }) => wire::HEADER + 20,
        Ok(Success::SaveDiscarded | Success::HandoffSubmitted) => wire::HEADER,
        Err(_) => wire::HEADER,
    }
}

pub fn encode_response(response: &Response<'_>, output: &mut [u8]) -> Result<usize, Error> {
    match response.outcome {
        Ok(Success::HistoryPage {
            current,
            next,
            ref versions,
            can_restore,
            ref dates,
        }) => {
            require_history(current, next, versions)?;
            if can_restore && versions.is_empty() {
                return Err(Error::InvalidLength);
            }
            encode_history_page(
                response.id,
                HistoryPageBase::Current(current),
                next,
                versions,
                dates.as_ref(),
                can_restore,
                output,
            )
        }
        Ok(Success::RemovedHistoryPage {
            removed,
            next,
            ref versions,
            can_restore,
            ref dates,
        }) => {
            require_removed_history(removed, next, versions)?;
            if can_restore && versions.is_empty() {
                return Err(Error::InvalidLength);
            }
            encode_history_page(
                response.id,
                HistoryPageBase::Removed(removed),
                next,
                versions,
                dates.as_ref(),
                can_restore,
                output,
            )
        }
        Ok(
            Success::Located {
                version,
                ref components,
            }
            | Success::Described {
                version,
                ref components,
                ..
            },
        ) => {
            require_location(components.len())?;
            for component in components {
                require_component(component)?;
            }
            let length = response_capacity(&response.outcome);
            let output = output.get_mut(..length).ok_or(Error::InvalidLength)?;
            let count = [components.len() as u8];
            let mut cursor = match response.outcome {
                Ok(Success::Described { length, .. }) => assemble(
                    response.id,
                    DESCRIBED,
                    &[&version.0, &length.to_le_bytes(), &count],
                    output,
                )?,
                _ => assemble(response.id, LOCATED, &[&version.0, &count], output)?,
            };
            for component in components {
                output[cursor] = component.len() as u8;
                cursor += 1;
                output[cursor..cursor + component.len()].copy_from_slice(component.as_bytes());
                cursor += component.len();
            }
            if matches!(
                response.outcome,
                Ok(Success::Described {
                    can_delete: true,
                    ..
                })
            ) {
                output[cursor] = 1;
            }
            Ok(length)
        }
        Ok(Success::Opened {
            version,
            editable,
            name,
            bytes,
        }) => {
            require_bound(bytes.len())?;
            if name.is_empty() || name.len() > MAX_NAME_BYTES {
                return Err(Error::InvalidName);
            }
            assemble(
                response.id,
                OPENED,
                &[
                    &version.0,
                    &[u8::from(editable)],
                    &[name.len() as u8],
                    name.as_bytes(),
                    bytes,
                ],
                output,
            )
        }
        Ok(Success::OpenSnapshot {
            version,
            editable,
            name,
            length,
        }) => {
            require_snapshot_bound(length)?;
            if name.is_empty() || name.len() > MAX_NAME_BYTES {
                return Err(Error::InvalidName);
            }
            assemble(
                response.id,
                OPEN_SNAPSHOT,
                &[
                    &version.0,
                    &[u8::from(editable)],
                    &[name.len() as u8],
                    name.as_bytes(),
                    &length.to_le_bytes(),
                ],
                output,
            )
        }
        Ok(Success::OpenChunk {
            version,
            offset,
            bytes,
        }) => {
            require_bound(bytes.len())?;
            require_open_chunk(offset, bytes.len() as u32)?;
            assemble(
                response.id,
                OPEN_CHUNK,
                &[&version.0, &offset.to_le_bytes(), bytes],
                output,
            )
        }
        Ok(Success::Saved { version }) => assemble(response.id, SAVED, &[&version.0], output),
        Ok(Success::SaveProgress { transfer, received }) => {
            require_transfer_bound(received)?;
            assemble(
                response.id,
                SAVE_PROGRESS,
                &[&transfer.0, &received.to_le_bytes()],
                output,
            )
        }
        Ok(Success::HistoryMaintenance(history)) => {
            history.validate()?;
            if response.id.0 == [0; 16] {
                return Err(Error::InvalidLength);
            }
            let flags = u8::from(history.permissions.change_retention)
                | (u8::from(history.permissions.purge_history) << 1)
                | (u8::from(history.permissions.restore_collection) << 2);
            assemble(
                response.id,
                HISTORY_MAINTENANCE_REPORT,
                &[
                    &history.oldest.to_le_bytes(),
                    &history.current.to_le_bytes(),
                    &history.rule_revision.to_le_bytes(),
                    &history
                        .minimum_revisions
                        .map_or(0, std::num::NonZeroU64::get)
                        .to_le_bytes(),
                    &[flags],
                ],
                output,
            )
        }
        Ok(Success::StorageUsage(usage)) => {
            let budgets = [usage.objects, usage.manifests, usage.commits];
            if response.id.0 == [0; 16] || budgets.iter().any(|budget| budget.used > budget.limit) {
                return Err(Error::InvalidLength);
            }
            let mut data = [0; 48];
            for (budget, item) in budgets.into_iter().zip(data.chunks_exact_mut(16)) {
                item[..8].copy_from_slice(&budget.used.to_le_bytes());
                item[8..].copy_from_slice(&budget.limit.to_le_bytes());
            }
            assemble(response.id, STORAGE_REPORT, &[&data], output)
        }
        Ok(Success::SaveDiscarded) => assemble(response.id, SAVE_DISCARDED, &[], output),
        Ok(Success::HandoffSubmitted) => assemble(response.id, HANDOFF_SUBMITTED, &[], output),
        Err(failure) => {
            let tag = match failure {
                Failure::AccessDenied => 129,
                Failure::Unavailable => 130,
                Failure::StaleVersion => 131,
                Failure::TooLarge => 132,
                Failure::SaveOutcomeUnknown => 133,
                Failure::InvalidTransfer => 134,
                Failure::SaveQuotaExhausted => SAVE_QUOTA_EXHAUSTED,
                Failure::SaveDiskFull => SAVE_DISK_FULL,
                Failure::SaveBlockedByProtection => SAVE_BLOCKED_BY_PROTECTION,
                Failure::SaveBusy => SAVE_BUSY,
            };
            assemble(response.id, tag, &[], output)
        }
    }
}

pub fn decode_response<'a>(request: &Request<'_>, frame: &'a [u8]) -> Result<Response<'a>, Error> {
    if frame.len() > MAX_RESPONSE_BYTES {
        return Err(Error::TooLarge);
    }
    let (id, tag, mut payload) = wire::split_header(frame).map_err(Error::Wire)?;
    if id != request.id {
        return Err(Error::WrongResponse);
    }
    let outcome = match tag {
        STORAGE_REPORT
            if matches!(request.command, Command::StorageUsage)
                && id.0 != [0; 16]
                && payload.len() == 48 =>
        {
            Ok(Success::StorageUsage(StorageUsage {
                objects: read_storage_budget(&mut payload)?,
                manifests: read_storage_budget(&mut payload)?,
                commits: read_storage_budget(&mut payload)?,
            }))
        }
        STORAGE_REPORT => return Err(Error::WrongResponse),
        HISTORY_MAINTENANCE_REPORT
            if matches!(request.command, Command::HistoryMaintenance)
                && id.0 != [0; 16]
                && payload.len() == HISTORY_MAINTENANCE_BYTES =>
        {
            let oldest = u64::from_le_bytes(take(&mut payload)?);
            let current = u64::from_le_bytes(take(&mut payload)?);
            let rule_revision = u64::from_le_bytes(take(&mut payload)?);
            let minimum_revisions =
                std::num::NonZeroU64::new(u64::from_le_bytes(take(&mut payload)?));
            let flags = take::<1>(&mut payload)?[0];
            if flags & !0b111 != 0 {
                return Err(Error::InvalidLength);
            }
            let history = HistoryMaintenance {
                oldest,
                current,
                rule_revision,
                minimum_revisions,
                permissions: HistoryPermissions {
                    change_retention: flags & 1 != 0,
                    purge_history: flags & 2 != 0,
                    restore_collection: flags & 4 != 0,
                },
            };
            history.validate()?;
            Ok(Success::HistoryMaintenance(history))
        }
        HISTORY_MAINTENANCE_REPORT => return Err(Error::WrongResponse),
        HISTORY_PAGE | REMOVED_HISTORY_PAGE => {
            let (after, include_restore, include_dates) = match (tag, &request.command) {
                (
                    HISTORY_PAGE,
                    Command::History {
                        after,
                        include_restore,
                        include_dates,
                    },
                ) => (*after, *include_restore, *include_dates),
                (
                    REMOVED_HISTORY_PAGE,
                    Command::RemovedHistory {
                        after,
                        include_restore,
                        include_dates,
                    },
                ) => (*after, *include_restore, *include_dates),
                _ => return Err(Error::WrongResponse),
            };
            let current = VersionId(take(&mut payload)?);
            let token = take(&mut payload)?;
            let next = (token != [0; 16]).then_some(token);
            let count = usize::from(take::<1>(&mut payload)?[0]);
            if count > HISTORY_PAGE_VERSIONS
                || payload.len() < count * 24
                || (next.is_some() && next == after)
            {
                return Err(Error::InvalidLength);
            }
            let mut versions = Vec::with_capacity(count);
            for _ in 0..count {
                versions.push(HistoryVersion {
                    version: VersionId(take(&mut payload)?),
                    length: u64::from_le_bytes(take(&mut payload)?),
                });
            }
            let dates = if include_dates {
                let base = NonZeroU64::new(u64::from_le_bytes(take(&mut payload)?));
                if current.0 == [0; 16] && base.is_some() {
                    return Err(Error::InvalidLength);
                }
                let rows = (0..count)
                    .map(|_| take(&mut payload).map(|raw| NonZeroU64::new(u64::from_le_bytes(raw))))
                    .collect::<Result<Vec<_>, _>>()?;
                Some(HistoryDates { base, rows })
            } else {
                None
            };
            let can_restore = match payload {
                [] => false,
                [1] if include_restore && !versions.is_empty() => true,
                _ => return Err(Error::InvalidLength),
            };
            if tag == REMOVED_HISTORY_PAGE {
                let removed = (current.0 != [0; 16]).then_some(current);
                require_removed_history(removed, next, &versions)?;
                Ok(Success::RemovedHistoryPage {
                    removed,
                    next,
                    versions,
                    can_restore,
                    dates,
                })
            } else {
                require_history(current, next, &versions)?;
                Ok(Success::HistoryPage {
                    current,
                    next,
                    versions,
                    can_restore,
                    dates,
                })
            }
        }
        LOCATED | DESCRIBED => {
            if !matches!(
                (tag, &request.command),
                (LOCATED, Command::Location)
                    | (DESCRIBED, Command::Details | Command::DetailsActions)
            ) {
                return Err(Error::WrongResponse);
            }
            let version = VersionId(take(&mut payload)?);
            let length = (tag == DESCRIBED)
                .then(|| take(&mut payload).map(u64::from_le_bytes))
                .transpose()?;
            let count = usize::from(take::<1>(&mut payload)?[0]);
            require_location(count)?;
            let mut components = Vec::with_capacity(count);
            for _ in 0..count {
                let length = usize::from(take::<1>(&mut payload)?[0]);
                let (bytes, rest) = payload
                    .split_at_checked(length)
                    .ok_or(Error::InvalidLength)?;
                let component = std::str::from_utf8(bytes).map_err(|_| Error::InvalidName)?;
                require_component(component)?;
                components.push(component);
                payload = rest;
            }
            let can_delete = match payload {
                [] => false,
                [1] if matches!(request.command, Command::DetailsActions) => true,
                _ => return Err(Error::InvalidLength),
            };
            Ok(match length {
                Some(length) => Success::Described {
                    version,
                    length,
                    components,
                    can_delete,
                },
                None => Success::Located {
                    version,
                    components,
                },
            })
        }
        OPENED | OPEN_SNAPSHOT => {
            let limit = match (tag, &request.command) {
                (OPENED, Command::Open { limit })
                | (OPEN_SNAPSHOT, Command::BeginOpen { limit }) => *limit,
                _ => return Err(Error::WrongResponse),
            };
            let version = VersionId(take(&mut payload)?);
            let editable = match take::<1>(&mut payload)?[0] {
                0 => false,
                1 => true,
                _ => return Err(Error::InvalidLength),
            };
            let length = usize::from(take::<1>(&mut payload)?[0]);
            let (label, mut rest) = payload
                .split_at_checked(length)
                .ok_or(Error::InvalidLength)?;
            let name = std::str::from_utf8(label).map_err(|_| Error::InvalidName)?;
            if name.is_empty() {
                return Err(Error::InvalidName);
            }
            if tag == OPENED {
                require_bound(rest.len())?;
                if rest.len() > limit as usize {
                    return Err(Error::TooLarge);
                }
                Ok(Success::Opened {
                    version,
                    editable,
                    name,
                    bytes: rest,
                })
            } else {
                let length = u32::from_le_bytes(take(&mut rest)?);
                if !rest.is_empty() {
                    return Err(Error::InvalidLength);
                }
                require_snapshot_bound(length)?;
                if length > limit {
                    return Err(Error::TooLarge);
                }
                Ok(Success::OpenSnapshot {
                    version,
                    editable,
                    name,
                    length,
                })
            }
        }
        OPEN_CHUNK => {
            let Command::ReadOpen {
                version,
                offset,
                length,
            } = request.command
            else {
                return Err(Error::WrongResponse);
            };
            let received_version = VersionId(take(&mut payload)?);
            let received_offset = u32::from_le_bytes(take(&mut payload)?);
            if received_version != version
                || received_offset != offset
                || payload.len() != length as usize
            {
                return Err(Error::WrongResponse);
            }
            require_open_chunk(offset, length)?;
            Ok(Success::OpenChunk {
                version,
                offset,
                bytes: payload,
            })
        }
        SAVED => {
            if !matches!(
                request.command,
                Command::Save { .. } | Command::CommitSave { .. }
            ) {
                return Err(Error::WrongResponse);
            }
            let version = VersionId(take(&mut payload)?);
            if !payload.is_empty() {
                return Err(Error::InvalidLength);
            }
            Ok(Success::Saved { version })
        }
        SAVE_PROGRESS => {
            let transfer = RequestId(take(&mut payload)?);
            let received = u32::from_le_bytes(take(&mut payload)?);
            if !payload.is_empty() {
                return Err(Error::InvalidLength);
            }
            require_transfer_bound(received)?;
            if transfer.0 == [0; 16] {
                return Err(Error::WrongResponse);
            }
            match request.command {
                Command::BeginSave { length, .. } if received <= length => (),
                Command::SaveChunk {
                    transfer: expected,
                    offset,
                    bytes,
                } if transfer == expected
                    && offset
                        .checked_add(bytes.len() as u32)
                        .is_some_and(|end| received >= end) => {}
                _ => return Err(Error::WrongResponse),
            }
            Ok(Success::SaveProgress { transfer, received })
        }
        SAVE_DISCARDED
            if matches!(request.command, Command::CancelSave { .. }) && payload.is_empty() =>
        {
            Ok(Success::SaveDiscarded)
        }
        SAVE_DISCARDED => return Err(Error::WrongResponse),
        HANDOFF_SUBMITTED
            if matches!(request.command, Command::Handoff(_)) && payload.is_empty() =>
        {
            Ok(Success::HandoffSubmitted)
        }
        HANDOFF_SUBMITTED => return Err(Error::WrongResponse),
        SAVE_QUOTA_EXHAUSTED | SAVE_BUSY
            if payload.is_empty()
                && matches!(
                    request.command,
                    Command::Save { .. } | Command::CommitSave { .. }
                ) =>
        {
            Err(if tag == SAVE_BUSY {
                Failure::SaveBusy
            } else {
                Failure::SaveQuotaExhausted
            })
        }
        SAVE_QUOTA_EXHAUSTED | SAVE_BUSY => return Err(Error::WrongResponse),
        SAVE_DISK_FULL | SAVE_BLOCKED_BY_PROTECTION
            if payload.is_empty()
                && matches!(
                    request.command,
                    Command::Save { .. }
                        | Command::BeginSave { .. }
                        | Command::SaveChunk { .. }
                        | Command::CommitSave { .. }
                ) =>
        {
            Err(if tag == SAVE_DISK_FULL {
                Failure::SaveDiskFull
            } else {
                Failure::SaveBlockedByProtection
            })
        }
        SAVE_DISK_FULL | SAVE_BLOCKED_BY_PROTECTION => return Err(Error::WrongResponse),
        129..=134 if payload.is_empty() => Err(match tag {
            129 => Failure::AccessDenied,
            130 => Failure::Unavailable,
            131 => Failure::StaleVersion,
            132 => Failure::TooLarge,
            133 => Failure::SaveOutcomeUnknown,
            _ => Failure::InvalidTransfer,
        }),
        129..=134 => return Err(Error::InvalidLength),
        _ => return Err(Error::Wire(wire::DecodeError::UnknownTag)),
    };
    Ok(Response { id, outcome })
}

fn read_storage_budget(payload: &mut &[u8]) -> Result<StorageBudget, Error> {
    let used = u64::from_le_bytes(take(payload)?);
    let limit = u64::from_le_bytes(take(payload)?);
    if used > limit {
        return Err(Error::InvalidLength);
    }
    Ok(StorageBudget { used, limit })
}

fn require_location(count: usize) -> Result<(), Error> {
    if !(1..=MAX_LOCATION_COMPONENTS).contains(&count) {
        return Err(Error::InvalidLength);
    }
    Ok(())
}

fn require_history(
    current: VersionId,
    next: Option<[u8; 16]>,
    versions: &[HistoryVersion],
) -> Result<(), Error> {
    if current.0 == [0; 16] || versions.iter().any(|entry| entry.version == current) {
        return Err(Error::InvalidLength);
    }
    require_history_rows(next, versions)
}

fn require_removed_history(
    removed: Option<VersionId>,
    next: Option<[u8; 16]>,
    versions: &[HistoryVersion],
) -> Result<(), Error> {
    if removed == Some(VersionId([0; 16]))
        || (removed.is_none() && (next.is_none() || !versions.is_empty()))
    {
        return Err(Error::InvalidLength);
    }
    require_history_rows(next, versions)
}

fn require_history_rows(next: Option<[u8; 16]>, versions: &[HistoryVersion]) -> Result<(), Error> {
    if next == Some([0; 16])
        || versions.len() > HISTORY_PAGE_VERSIONS
        || versions.iter().any(|entry| entry.version.0 == [0; 16])
        || versions
            .windows(2)
            .any(|entries| entries[0].version == entries[1].version)
    {
        return Err(Error::InvalidLength);
    }
    Ok(())
}

enum HistoryPageBase {
    Current(VersionId),
    Removed(Option<VersionId>),
}

fn encode_history_page(
    id: RequestId,
    base: HistoryPageBase,
    next: Option<[u8; 16]>,
    versions: &[HistoryVersion],
    dates: Option<&HistoryDates>,
    can_restore: bool,
    output: &mut [u8],
) -> Result<usize, Error> {
    let (tag, base) = match base {
        HistoryPageBase::Current(version) => (HISTORY_PAGE, version.0),
        HistoryPageBase::Removed(version) => (
            REMOVED_HISTORY_PAGE,
            version.map_or([0; 16], |version| version.0),
        ),
    };
    let used = assemble(
        id,
        tag,
        &[&base, &next.unwrap_or([0; 16]), &[versions.len() as u8]],
        output,
    )?;
    let mut end = used + 24 * versions.len();
    let rows = output.get_mut(used..end).ok_or(Error::InvalidLength)?;
    for (row, entry) in rows.chunks_exact_mut(24).zip(versions) {
        row[..16].copy_from_slice(&entry.version.0);
        row[16..].copy_from_slice(&entry.length.to_le_bytes());
    }
    if let Some(dates) = dates {
        if dates.rows.len() != versions.len() || (base == [0; 16] && dates.base.is_some()) {
            return Err(Error::InvalidLength);
        }
        for date in std::iter::once(dates.base).chain(dates.rows.iter().copied()) {
            let value = date.map_or(0, NonZeroU64::get).to_le_bytes();
            output
                .get_mut(end..end + 8)
                .ok_or(Error::InvalidLength)?
                .copy_from_slice(&value);
            end += 8;
        }
    }
    if can_restore {
        *output.get_mut(end).ok_or(Error::InvalidLength)? = 1;
    }
    Ok(end + usize::from(can_restore))
}

pub(super) fn require_component(component: &str) -> Result<(), Error> {
    if component.is_empty()
        || component.len() > MAX_NAME_BYTES
        || component.ends_with(['.', ' '])
        || component.chars().any(|character| {
            character.is_control()
                || matches!(
                    character,
                    '/' | '\\' | ':' | '<' | '>' | '"' | '|' | '?' | '*'
                )
        })
    {
        return Err(Error::InvalidName);
    }
    Ok(())
}

fn require_handoff(handoff: Handoff) -> Result<(), Error> {
    if handoff.version.0 == [0; 16] || handoff.recipient.0 == [0; 16] {
        return Err(Error::InvalidLength);
    }
    Ok(())
}

fn require_bound(size: usize) -> Result<(), Error> {
    if size <= MAX_CONTENT_BYTES {
        Ok(())
    } else {
        Err(Error::TooLarge)
    }
}

fn require_transfer_bound(size: u32) -> Result<(), Error> {
    if size > MAX_SAVE_UPLOAD_BYTES {
        return Err(Error::TooLarge);
    }
    Ok(())
}

fn require_snapshot_bound(size: u32) -> Result<(), Error> {
    if size > MAX_SNAPSHOT_BYTES {
        return Err(Error::TooLarge);
    }
    Ok(())
}

fn require_open_chunk(offset: u32, length: u32) -> Result<(), Error> {
    require_bound(length as usize)?;
    if length == 0 {
        return Err(Error::InvalidLength);
    }
    require_snapshot_bound(offset.checked_add(length).ok_or(Error::TooLarge)?)
}

fn require_chunk(offset: u32, length: usize) -> Result<(), Error> {
    require_bound(length)?;
    if length == 0 {
        return Err(Error::InvalidLength);
    }
    require_transfer_bound(offset.checked_add(length as u32).ok_or(Error::TooLarge)?)
}

pub(super) fn take<const N: usize>(input: &mut &[u8]) -> Result<[u8; N], Error> {
    let (value, rest) = input.split_first_chunk().ok_or(Error::InvalidLength)?;
    *input = rest;
    Ok(*value)
}

pub(super) fn assemble(
    id: RequestId,
    tag: u8,
    pieces: &[&[u8]],
    output: &mut [u8],
) -> Result<usize, Error> {
    let length = wire::HEADER + pieces.iter().map(|piece| piece.len()).sum::<usize>();
    let output = output.get_mut(..length).ok_or(Error::InvalidLength)?;
    output[..wire::HEADER].copy_from_slice(&wire::header(PROTOCOL_VERSION, id, tag));
    let mut cursor = wire::HEADER;
    for piece in pieces {
        output[cursor..cursor + piece.len()].copy_from_slice(piece);
        cursor += piece.len();
    }
    Ok(length)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maintenance_report_preserves_the_specific_grant_and_rejects_other_commands() {
        let request = Request {
            id: RequestId([1; 16]),
            session: SessionId([2; 16]),
            command: Command::HistoryMaintenance,
        };
        let mut buffer = [0; wire::HEADER + HISTORY_MAINTENANCE_BYTES];
        let used = encode_request(&request, &mut buffer).unwrap();
        assert!(is_document_request(&buffer[..used]));
        assert!(matches!(
            decode_request(&buffer[..used]).unwrap().command,
            Command::HistoryMaintenance
        ));
        let history = HistoryMaintenance {
            oldest: 2,
            current: 6,
            rule_revision: 3,
            minimum_revisions: std::num::NonZeroU64::new(4),
            permissions: HistoryPermissions {
                change_retention: true,
                purge_history: false,
                restore_collection: true,
            },
        };
        let response = Response {
            id: request.id,
            outcome: Ok(Success::HistoryMaintenance(history)),
        };
        let used = encode_response(&response, &mut buffer).unwrap();
        assert!(matches!(
            decode_response(&request, &buffer[..used]).unwrap().outcome,
            Ok(Success::HistoryMaintenance(received)) if received == history
        ));
        let wrong = Request {
            command: Command::StorageUsage,
            ..request
        };
        assert!(matches!(
            decode_response(&wrong, &buffer[..used]),
            Err(Error::WrongResponse)
        ));
        buffer[used - 1] = 8;
        assert!(matches!(
            decode_response(&request, &buffer[..used]),
            Err(Error::InvalidLength)
        ));
    }

    #[test]
    fn initial_document_request_requires_the_launched_session_and_a_valid_operation() {
        let id = RequestId([1; 16]);
        let session = SessionId([2; 16]);
        let status = wire::encode_request(&crate::Request {
            version: PROTOCOL_VERSION,
            id,
            command: crate::Command::SessionStatus { session },
        })
        .unwrap();
        assert_eq!(
            initial_request(session, &status),
            Some(InitialRequest::Ready)
        );
        assert_eq!(initial_request(SessionId([3; 16]), &status), None);
        assert_eq!(initial_request(session, &status[..status.len() - 1]), None);
        let lock = wire::encode_request(&crate::Request {
            version: PROTOCOL_VERSION,
            id,
            command: crate::Command::Lock { session },
        })
        .unwrap();
        assert_eq!(
            initial_request(session, &lock),
            Some(InitialRequest::Lock(id))
        );
        let mut frame = [0; 128];
        let mut request = Request {
            id,
            session,
            command: Command::BeginOpen { limit: 128 },
        };
        let used = encode_request(&request, &mut frame).unwrap();
        assert_eq!(
            initial_request(session, &frame[..used]),
            Some(InitialRequest::Ready)
        );
        assert_eq!(initial_request(session, &frame[..used + 1]), None);
        frame[0] ^= 1;
        assert_eq!(initial_request(session, &frame[..used]), None);
        request.command = Command::BeginSave {
            expected: VersionId([4; 16]),
            length: 128,
        };
        let used = encode_request(&request, &mut frame).unwrap();
        assert_eq!(initial_request(session, &frame[..used]), None);
    }

    #[test]
    fn removed_history_requires_proof_or_a_continuation_and_uses_its_own_tag() {
        let request = Request {
            id: RequestId([1; 16]),
            session: SessionId([2; 16]),
            command: Command::RemovedHistory {
                after: None,
                include_restore: true,
                include_dates: false,
            },
        };
        let mut frame = [0; 1024];
        let used = encode_request(&request, &mut frame).unwrap();
        assert!(is_document_request(&frame[..used]));
        assert!(matches!(
            decode_request(&frame[..used]).unwrap().command,
            Command::RemovedHistory {
                after: None,
                include_restore: true,
                include_dates: false,
            }
        ));
        assert!(
            encode_response(
                &Response {
                    id: request.id,
                    outcome: Ok(Success::RemovedHistoryPage {
                        removed: None,
                        next: None,
                        versions: Vec::new(),
                        can_restore: false,
                        dates: None,
                    }),
                },
                &mut frame
            )
            .is_err()
        );
        let removed = VersionId([3; 16]);
        let outcome = Ok(Success::RemovedHistoryPage {
            removed: Some(removed),
            next: None,
            versions: vec![HistoryVersion {
                version: removed,
                length: 5,
            }],
            can_restore: true,
            dates: None,
        });
        let used = encode_response(
            &Response {
                id: request.id,
                outcome,
            },
            &mut frame,
        )
        .unwrap();
        assert!(
            matches!(decode_response(&request, &frame[..used]).unwrap().outcome,
            Ok(Success::RemovedHistoryPage { removed: Some(base), versions, next: None, can_restore: true, dates: None })
            if base == removed && versions == [HistoryVersion { version: removed, length: 5 }])
        );
        let legacy = Request {
            command: Command::RemovedHistory {
                after: None,
                include_restore: false,
                include_dates: false,
            },
            ..request
        };
        assert!(matches!(
            decode_response(&legacy, &frame[..used]),
            Err(Error::InvalidLength)
        ));
        let ordinary = Request {
            command: Command::History {
                after: None,
                include_restore: false,
                include_dates: false,
            },
            ..request
        };
        assert!(matches!(
            decode_response(&ordinary, &frame[..used]),
            Err(Error::WrongResponse)
        ));
    }

    #[test]
    fn history_frames_bind_bounded_metadata_and_fresh_continuations() {
        let next = [3; 16];
        let request = Request {
            id: RequestId([1; 16]),
            session: SessionId([2; 16]),
            command: Command::History {
                after: None,
                include_restore: false,
                include_dates: false,
            },
        };
        let mut frame = [0; 1024];
        let used = encode_request(&request, &mut frame).unwrap();
        assert!(is_document_request(&frame[..used]));
        assert!(matches!(
            decode_request(&frame[..used]).unwrap().command,
            Command::History {
                after: None,
                include_restore: false,
                include_dates: false,
            }
        ));
        assert!(decode_request(&frame[..used + 1]).is_err());
        let version = HistoryVersion {
            version: VersionId([4; 16]),
            length: 0,
        };
        let response = Response {
            id: request.id,
            outcome: Ok(Success::HistoryPage {
                current: VersionId([5; 16]),
                next: Some(next),
                versions: vec![version],
                can_restore: false,
                dates: None,
            }),
        };
        let used = encode_response(&response, &mut frame).unwrap();
        assert_eq!(used, response_capacity(&response.outcome));
        assert!(
            matches!(decode_response(&request, &frame[..used]).unwrap().outcome, Ok(Success::HistoryPage { next: Some(token), versions, .. }) if token == next && versions == [version])
        );
        assert!(decode_response(&request, &frame[..used - 1]).is_err());
        assert!(
            decode_response(
                &Request {
                    command: Command::History {
                        after: Some(next),
                        include_restore: false,
                        include_dates: false,
                    },
                    ..request
                },
                &frame[..used]
            )
            .is_err()
        );
        assert!(
            decode_response(
                &Request {
                    command: Command::Details,
                    ..request
                },
                &frame[..used]
            )
            .is_err()
        );
        frame[wire::HEADER + 32] = HISTORY_PAGE_VERSIONS as u8 + 1;
        assert!(decode_response(&request, &frame[..used]).is_err());
    }

    #[test]
    fn history_dates_are_opt_in_and_follow_the_exact_rows() {
        let request = Request {
            id: RequestId([1; 16]),
            session: SessionId([2; 16]),
            command: Command::History {
                after: None,
                include_restore: true,
                include_dates: true,
            },
        };
        let mut frame = [0; 1024];
        let used = encode_request(&request, &mut frame).unwrap();
        assert!(matches!(
            decode_request(&frame[..used]).unwrap().command,
            Command::History {
                include_dates: true,
                ..
            }
        ));
        assert!(matches!(
            decode_request(&frame[..used - 1]).unwrap().command,
            Command::History {
                include_dates: false,
                ..
            }
        ));
        let dates = HistoryDates {
            base: NonZeroU64::new(1_738_017_720),
            rows: vec![NonZeroU64::new(1_738_012_620), None],
        };
        let mut response = Response {
            id: request.id,
            outcome: Ok(Success::HistoryPage {
                current: VersionId([3; 16]),
                next: None,
                versions: vec![
                    HistoryVersion {
                        version: VersionId([4; 16]),
                        length: 42,
                    },
                    HistoryVersion {
                        version: VersionId([5; 16]),
                        length: 58,
                    },
                ],
                can_restore: true,
                dates: Some(HistoryDates {
                    base: dates.base,
                    rows: dates.rows.clone(),
                }),
            }),
        };
        let used = encode_response(&response, &mut frame).unwrap();
        assert_eq!(used, response_capacity(&response.outcome));
        assert!(matches!(
            decode_response(&request, &frame[..used]).unwrap().outcome,
            Ok(Success::HistoryPage { dates: Some(values), can_restore: true, .. }) if values == dates
        ));
        assert!(decode_response(&request, &frame[..used - 9]).is_err());
        let legacy_request = Request {
            command: Command::History {
                after: None,
                include_restore: true,
                include_dates: false,
            },
            ..request
        };
        assert!(decode_response(&legacy_request, &frame[..used]).is_err());
        let Ok(Success::HistoryPage {
            dates: Some(dates), ..
        }) = &mut response.outcome
        else {
            unreachable!();
        };
        dates.rows.pop();
        assert!(encode_response(&response, &mut frame).is_err());
    }

    #[test]
    fn location_frames_are_bounded_and_return_only_checked_display_components() {
        let request = Request {
            id: RequestId([1; 16]),
            session: SessionId([2; 16]),
            command: Command::Location,
        };
        let mut frame = [0; 128];
        let length = encode_request(&request, &mut frame).unwrap();
        assert!(is_document_request(&frame[..length]));
        assert!(matches!(
            decode_request(&frame[..length]).unwrap().command,
            Command::Location
        ));
        assert!(decode_request(&frame[..length + 1]).is_err());
        let version = VersionId([3; 16]);
        let mut reply = Response {
            id: request.id,
            outcome: Ok(Success::Located {
                version,
                components: vec!["Planning", "notes"],
            }),
        };
        let length = encode_response(&reply, &mut frame).unwrap();
        assert!(matches!(
            decode_response(&request, &frame[..length]).unwrap().outcome,
            Ok(Success::Located { version: bound, components }) if bound == version && components == ["Planning", "notes"]
        ));
        assert!(decode_response(&request, &frame[..length - 1]).is_err());
        let other = Request {
            command: Command::Open { limit: 8 },
            ..request
        };
        assert!(matches!(
            decode_response(&other, &frame[..length]),
            Err(Error::WrongResponse)
        ));
        frame[wire::HEADER + 18] = b'\\';
        assert!(matches!(
            decode_response(&request, &frame[..length]),
            Err(Error::InvalidName)
        ));
        reply.outcome = Ok(Success::Located {
            version,
            components: vec!["entry"; MAX_LOCATION_COMPONENTS + 1],
        });
        assert_eq!(
            encode_response(&reply, &mut frame),
            Err(Error::InvalidLength)
        );
    }

    #[test]
    fn details_are_correlated_and_preserve_large_logical_file_sizes() {
        let request = Request {
            id: RequestId([1; 16]),
            session: SessionId([2; 16]),
            command: Command::Details,
        };
        let mut frame = [0; 128];
        let used = encode_request(&request, &mut frame).unwrap();
        assert!(is_document_request(&frame[..used]));
        assert!(matches!(
            decode_request(&frame[..used]).unwrap().command,
            Command::Details
        ));
        assert!(decode_request(&frame[..used + 1]).is_err());

        let length = u64::from(u32::MAX) + 1;
        let version = VersionId([3; 16]);
        let reply = Response {
            id: request.id,
            outcome: Ok(Success::Described {
                version,
                length,
                components: vec!["Reports", "archive"],
                can_delete: false,
            }),
        };
        let used = encode_response(&reply, &mut frame).unwrap();
        assert_eq!(used, response_capacity(&reply.outcome));
        assert!(matches!(
            decode_response(&request, &frame[..used]).unwrap().outcome,
            Ok(Success::Described { version: bound, length: size, components, can_delete: false })
                if bound == version && size == length && components == ["Reports", "archive"]
        ));
        let location = Request {
            command: Command::Location,
            ..request
        };
        assert!(matches!(
            decode_response(&location, &frame[..used]),
            Err(Error::WrongResponse)
        ));
        assert!(decode_response(&request, &frame[..used - 1]).is_err());
        assert!(decode_response(&request, &frame[..used + 1]).is_err());
        let actions = Request {
            command: Command::DetailsActions,
            ..request
        };
        let reply = Response {
            id: request.id,
            outcome: Ok(Success::Described {
                version,
                length,
                components: vec!["archive"],
                can_delete: true,
            }),
        };
        let used = encode_response(&reply, &mut frame).unwrap();
        assert!(matches!(
            decode_response(&actions, &frame[..used]).unwrap().outcome,
            Ok(Success::Described {
                can_delete: true,
                ..
            })
        ));
        assert!(matches!(
            decode_response(&request, &frame[..used]),
            Err(Error::InvalidLength)
        ));
    }

    #[test]
    fn handoff_frames_are_bounded_and_correlated_to_the_document_request() {
        let handoff = Handoff {
            version: VersionId([3; 16]),
            recipient: ProfileId([4; 16]),
            mode: Mode::Edit,
        };
        let request = Request {
            id: RequestId([1; 16]),
            session: SessionId([2; 16]),
            command: Command::Handoff(handoff),
        };
        let mut buffer = [0; wire::HEADER + 50];
        let used = encode_request(&request, &mut buffer).unwrap();
        assert!(is_document_request(&buffer[..used]));
        let decoded = decode_request(&buffer[..used]).unwrap();
        assert_eq!(decoded.id, request.id);
        assert_eq!(decoded.session, request.session);
        assert!(matches!(decoded.command, Command::Handoff(value) if value == handoff));
        assert!(decode_request(&buffer[..used - 1]).is_err());
        assert!(decode_request(&buffer[..used + 1]).is_err());
        buffer[used - 1] = 3;
        assert!(decode_request(&buffer[..used]).is_err());

        let used = encode_response(
            &Response {
                id: request.id,
                outcome: Ok(Success::HandoffSubmitted),
            },
            &mut buffer,
        )
        .unwrap();
        assert!(matches!(
            decode_response(&request, &buffer[..used]).unwrap().outcome,
            Ok(Success::HandoffSubmitted)
        ));
        let wrong_kind = Request {
            command: Command::Open { limit: 8 },
            ..request
        };
        assert!(matches!(
            decode_response(&wrong_kind, &buffer[..used]),
            Err(Error::WrongResponse)
        ));
    }

    #[test]
    fn document_save_frames_enforce_the_binary_payload_bound() {
        let expected = VersionId([8; 16]);
        let bytes = vec![7; MAX_CONTENT_BYTES];
        let request = Request {
            id: RequestId([1; 16]),
            session: SessionId([2; 16]),
            command: Command::Save {
                expected,
                bytes: &bytes,
            },
        };
        let mut frame = vec![0; MAX_REQUEST_BYTES + 1];
        let used = encode_request(&request, &mut frame).unwrap();
        assert_eq!(used, wire::HEADER + 32 + MAX_CONTENT_BYTES);
        assert!(is_document_request(&frame[..used]));
        let decoded = decode_request(&frame[..used]).unwrap();
        assert_eq!(decoded.id, request.id);
        assert_eq!(decoded.session, request.session);
        assert!(
            matches!(decoded.command, Command::Save { expected: v, bytes: b } if v == expected && b == bytes)
        );
        assert!(matches!(decode_request(&frame), Err(Error::TooLarge)));
        let required = wire::HEADER + 32;
        assert!(matches!(
            decode_request(&frame[..required - 1]),
            Err(Error::InvalidLength)
        ));
    }

    #[test]
    fn open_chunks_require_the_requested_version_offset_and_size() {
        let version = VersionId([6; 16]);
        let mut request = Request {
            id: RequestId([1; 16]),
            session: SessionId([2; 16]),
            command: Command::ReadOpen {
                version,
                offset: 4,
                length: 2,
            },
        };
        let mut frame = vec![0; MAX_RESPONSE_BYTES];
        for (version, offset, bytes) in [
            (VersionId([7; 16]), 4, b"ab".as_slice()),
            (version, 5, b"ab".as_slice()),
            (version, 4, b"a".as_slice()),
        ] {
            let reply = Response {
                id: request.id,
                outcome: Ok(Success::OpenChunk {
                    version,
                    offset,
                    bytes,
                }),
            };
            let length = encode_response(&reply, &mut frame).unwrap();
            assert!(matches!(
                decode_response(&request, &frame[..length]),
                Err(Error::WrongResponse)
            ));
        }
        request.command = Command::ReadOpen {
            version,
            offset: MAX_SNAPSHOT_BYTES,
            length: 1,
        };
        assert_eq!(encode_request(&request, &mut frame), Err(Error::TooLarge));
    }

    #[test]
    fn large_snapshot_frames_keep_per_frame_and_requested_size_bounds() {
        let mut frame = vec![0; MAX_RESPONSE_BYTES];
        let mut request = Request {
            id: RequestId([1; 16]),
            session: SessionId([2; 16]),
            command: Command::BeginOpen {
                limit: MAX_SNAPSHOT_BYTES,
            },
        };
        let encoded = encode_request(&request, &mut frame).unwrap();
        assert!(requests_large_snapshot(&frame[..encoded]));
        assert!(matches!(
            decode_request(&frame[..encoded]),
            Ok(Request {
                command: Command::BeginOpen {
                    limit: MAX_SNAPSHOT_BYTES
                },
                ..
            })
        ));
        assert!(!requests_large_snapshot(&frame[..encoded - 1]));
        request.command = Command::BeginOpen {
            limit: MAX_SNAPSHOT_BYTES + 1,
        };
        assert_eq!(encode_request(&request, &mut frame), Err(Error::TooLarge));

        let version = VersionId([3; 16]);
        let reply = Response {
            id: request.id,
            outcome: Ok(Success::OpenSnapshot {
                version,
                editable: false,
                name: "extensionless",
                length: MAX_SNAPSHOT_BYTES,
            }),
        };
        let encoded = encode_response(&reply, &mut frame).unwrap();
        request.command = Command::BeginOpen {
            limit: MAX_OPEN_BYTES,
        };
        assert!(matches!(
            decode_response(&request, &frame[..encoded]),
            Err(Error::TooLarge)
        ));
        request.command = Command::BeginOpen {
            limit: MAX_SNAPSHOT_BYTES,
        };
        assert!(matches!(
            decode_response(&request, &frame[..encoded])
                .unwrap()
                .outcome,
            Ok(Success::OpenSnapshot {
                length: MAX_SNAPSHOT_BYTES,
                ..
            })
        ));
        let limit = MAX_CONTENT_BYTES as u32;
        for (offset, length, accepted) in [
            (MAX_SNAPSHOT_BYTES - limit, limit, true),
            (MAX_SNAPSHOT_BYTES - limit, limit + 1, false),
            (MAX_SNAPSHOT_BYTES, 1, false),
            (u32::MAX, 1, false),
        ] {
            request.command = Command::ReadOpen {
                version,
                offset,
                length,
            };
            assert_eq!(encode_request(&request, &mut frame).is_ok(), accepted);
        }
    }

    #[test]
    fn save_transfer_frames_enforce_bounds_and_correlate_progress() {
        let mut request = Request {
            id: RequestId([1; 16]),
            session: SessionId([2; 16]),
            command: Command::BeginSave {
                expected: VersionId([3; 16]),
                length: MAX_SAVE_UPLOAD_BYTES + 1,
            },
        };
        let mut frame = vec![0; MAX_REQUEST_BYTES];
        assert_eq!(encode_request(&request, &mut frame), Err(Error::TooLarge));
        let bytes = vec![7; MAX_CONTENT_BYTES];
        let transfer = RequestId([4; 16]);
        request.command = Command::BeginSave {
            expected: VersionId([3; 16]),
            length: MAX_SAVE_UPLOAD_BYTES,
        };
        let used = encode_request(&request, &mut frame).unwrap();
        assert!(matches!(
            decode_request(&frame[..used]).unwrap().command,
            Command::BeginSave {
                length: MAX_SAVE_UPLOAD_BYTES,
                ..
            }
        ));
        let offset = MAX_SAVE_UPLOAD_BYTES - MAX_CONTENT_BYTES as u32;
        request.command = Command::SaveChunk {
            transfer,
            offset,
            bytes: &bytes,
        };
        let used = encode_request(&request, &mut frame).unwrap();
        assert_eq!(used, MAX_REQUEST_BYTES);
        assert!(matches!(
            decode_request(&frame).unwrap().command,
            Command::SaveChunk { transfer: token, offset: start, bytes: chunk }
                if token == transfer && start == offset && chunk == bytes
        ));
        frame[wire::HEADER + 32..wire::HEADER + 36].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(matches!(decode_request(&frame), Err(Error::TooLarge)));
        let reply = Response {
            id: request.id,
            outcome: Ok(Success::SaveProgress {
                transfer,
                received: MAX_SAVE_UPLOAD_BYTES,
            }),
        };
        let used = encode_response(&reply, &mut frame).unwrap();
        assert!(matches!(
            decode_response(&request, &frame[..used]).unwrap().outcome,
            Ok(Success::SaveProgress {
                received: MAX_SAVE_UPLOAD_BYTES,
                ..
            })
        ));
        for (token, received) in [
            (RequestId([5; 16]), MAX_SAVE_UPLOAD_BYTES),
            (transfer, MAX_SAVE_UPLOAD_BYTES - 1),
        ] {
            let response = Response {
                id: request.id,
                outcome: Ok(Success::SaveProgress {
                    transfer: token,
                    received,
                }),
            };
            let used = encode_response(&response, &mut frame).unwrap();
            assert!(matches!(
                decode_response(&request, &frame[..used]),
                Err(Error::WrongResponse)
            ));
        }
    }

    #[test]
    fn vault_busy_save_reply_is_scoped_to_save_and_commit() {
        let id = RequestId([1; 16]);
        let response = Response {
            id,
            outcome: Err(Failure::SaveBusy),
        };
        let mut frame = [0; wire::HEADER];
        let used = encode_response(&response, &mut frame).unwrap();
        let mut request = Request {
            id,
            session: SessionId([2; 16]),
            command: Command::Save {
                expected: VersionId([3; 16]),
                bytes: b"work",
            },
        };
        for command in [
            Command::Save {
                expected: VersionId([3; 16]),
                bytes: b"work",
            },
            Command::CommitSave {
                transfer: RequestId([4; 16]),
            },
        ] {
            request.command = command;
            assert!(matches!(
                decode_response(&request, &frame[..used]).unwrap().outcome,
                Err(Failure::SaveBusy)
            ));
        }
        request.command = Command::Open { limit: 4 };
        assert!(matches!(
            decode_response(&request, &frame[..used]),
            Err(Error::WrongResponse)
        ));
    }

    #[test]
    fn document_reply_must_match_the_request_and_its_plaintext_limit() {
        let mut request = Request {
            id: RequestId([1; 16]),
            session: SessionId([2; 16]),
            command: Command::Open { limit: 3 },
        };
        let response = Response {
            id: request.id,
            outcome: Ok(Success::Opened {
                version: VersionId([9; 16]),
                editable: true,
                name: "private",
                bytes: b"data",
            }),
        };
        let mut frame = vec![0; response_capacity(&response.outcome)];
        let length = encode_response(&response, &mut frame).unwrap();
        assert!(matches!(
            decode_response(&request, &frame[..length]),
            Err(Error::TooLarge)
        ));
        request.command = Command::Open { limit: 4 };
        let response = decode_response(&request, &frame[..length]).unwrap();
        assert!(matches!(
            response.outcome,
            Ok(Success::Opened {
                editable: true,
                name: "private",
                bytes: b"data",
                ..
            })
        ));
        request.id = RequestId([3; 16]);
        assert!(matches!(
            decode_response(&request, &frame[..length]),
            Err(Error::WrongResponse)
        ));
    }
}
