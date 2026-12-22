//! Bounded initial import intake and status on the local broker.

use std::fmt;

use crate::{PROTOCOL_VERSION, RequestId, VaultId, wire};

use super::{
    DENIED, RESPONSE_BYTES, Refusal, UNAVAILABLE,
    recovery::{PACKAGE_BYTES, UNLOCK_BYTES},
};

pub(super) const START: u8 = 17;
pub(super) const STATUS: u8 = 18;
pub(super) const INSPECT: u8 = 19;
pub(super) const MIGRATE: u8 = 20;
pub(super) const MIGRATION_STATUS: u8 = 21;
pub(super) const MIGRATION_INSPECT: u8 = 22;
pub(super) const MIGRATION_INSPECT_PROGRESS: u8 = 135;
pub(super) const MIGRATE_REVIEWED: u8 = 209;
pub(super) const REVIEW_FOLDER_INVENTORY: u8 = 239;
const FOLDER_INVENTORY: u8 = 240;
const FOLDER_VERIFICATION: u8 = 241;
const INCLUDE_VERIFICATION: u8 = 1;
pub(super) const SQLITE_START: u8 = 31;
pub(super) const SQLITE_STATUS: u8 = 32;
pub(super) const SQLITE_INSPECT: u8 = 33;
pub(super) const POSTGRES_START: u8 = 35;
pub(super) const POSTGRES_STATUS: u8 = 36;
pub(super) const POSTGRES_INSPECT: u8 = 37;
pub(super) const SQL_SERVER_START: u8 = 216;
pub(super) const SQL_SERVER_STATUS: u8 = 217;
pub(super) const SQL_SERVER_INSPECT: u8 = 218;
pub(super) const DEDICATED_START: u8 = 212;
pub(super) const DEDICATED_STATUS: u8 = 213;
pub(super) const DEDICATED_INSPECT: u8 = 214;
const PENDING: u8 = 25;
const COMMITTED: u8 = 26;
const DECLINED: u8 = 27;
const FAILED: u8 = 28;
const UNCONFIRMED: u8 = 29;
const NO_SETUP_RECORD: u8 = 30;
const RETRY_REQUIRED: u8 = 31;
const FOLDER_STAGED_VERIFIED: u8 = 127;
const RECOVERY_MATERIAL_REJECTED: u8 = 139;
const FOLDER_SOURCE_CHANGED: u8 = 210;
const FOLDER_CAPACITY_BLOCKED: u8 = 211;
const MIGRATION_REPLY_OFFSET: u8 = 7;
const SQLITE_REPLY_OFFSET: u8 = 35;
const POSTGRES_REPLY_OFFSET: u8 = 43;
const SQL_SERVER_REPLY_OFFSET: u8 = 120;
const DEDICATED_REPLY_OFFSET: u8 = 175;
pub(crate) const MAX_SOURCE_BYTES: usize = 4096;
const SOURCE_OFFSET: usize = 32 + PACKAGE_BYTES + UNLOCK_BYTES;
pub const MAX_REQUEST_BYTES: usize = wire::HEADER + SOURCE_OFFSET + 32 + MAX_SOURCE_BYTES;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Kind {
    Document,
    Folder,
    Sqlite,
    Postgres,
    SqlServer,
    DedicatedRoot,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Start<'a> {
    pub vault: VaultId,
    pub collection: [u8; 16],
    pub source: &'a str,
    pub package: &'a [u8; PACKAGE_BYTES],
    pub unlock_key: &'a [u8; UNLOCK_BYTES],
}

impl fmt::Debug for Start<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Start")
            .field("vault", &self.vault)
            .field("collection", &self.collection)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Request<'a> {
    Start(Start<'a>),
    StartReviewedFolder {
        start: Start<'a>,
        fingerprint: [u8; 32],
    },
    Status(RequestId),
    FolderVerificationStatus(RequestId),
    Inspect {
        vault: VaultId,
        collection: [u8; 16],
    },
    InspectFolderProgress {
        vault: VaultId,
        collection: [u8; 16],
    },
    ReviewFolderInventory {
        vault: VaultId,
        collection: [u8; 16],
        path: &'a str,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FolderInventory {
    pub entries: u32,
    pub bytes: u64,
    pub matches_approved: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FolderVerification {
    pub verified: u32,
    pub total: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum State {
    Pending(RequestId),
    FolderVerifying(FolderVerification),
    Committed([u8; 16]),
    Declined,
    Failed,
    Unconfirmed,
    NoSetupRecord,
    RetryRequired,
    FolderStagedVerified,
    FolderSourceChanged,
    FolderCapacityBlocked(FolderCapacity),
    RecoveryMaterialRejected,
    FolderInventory(FolderInventory),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum FolderCapacity {
    DiskSpace = 1,
    Quota = 2,
    Unknown = 3,
}

pub fn valid_source_path(text: &str) -> bool {
    let [drive, b':', b'\\', ..] = text.as_bytes() else {
        return false;
    };
    drive.is_ascii_alphabetic()
        && text.len() <= MAX_SOURCE_BYTES
        && text[3..].split('\\').all(valid_source_component)
}

pub(super) fn valid_source_component(text: &str) -> bool {
    !text.is_empty()
        && !text.ends_with([' ', '.'])
        && !text
            .bytes()
            .any(|byte| byte.is_ascii_control() || b"<>:\"/\\|?*".contains(&byte))
}

fn valid_setup_source(kind: Kind, source: &str) -> bool {
    match kind {
        Kind::Sqlite | Kind::Postgres | Kind::SqlServer | Kind::DedicatedRoot => source.is_empty(),
        Kind::Document | Kind::Folder => valid_source_path(source),
    }
}

fn reply_offset(kind: Kind) -> u8 {
    match kind {
        Kind::Document => 0,
        Kind::Folder => MIGRATION_REPLY_OFFSET,
        Kind::Sqlite => SQLITE_REPLY_OFFSET,
        Kind::Postgres => POSTGRES_REPLY_OFFSET,
        Kind::SqlServer => SQL_SERVER_REPLY_OFFSET,
        Kind::DedicatedRoot => DEDICATED_REPLY_OFFSET,
    }
}

/// Supply a zeroizing request buffer for frames containing the unlock key.
pub fn encode_request(
    id: RequestId,
    request: Request<'_>,
    frame: &mut [u8; MAX_REQUEST_BYTES],
) -> Result<usize, wire::DecodeError> {
    encode_setup_request(Kind::Document, id, request, frame)
}

/// Supply a zeroizing request buffer for frames containing the unlock key.
pub fn encode_setup_request(
    kind: Kind,
    id: RequestId,
    request: Request<'_>,
    frame: &mut [u8; MAX_REQUEST_BYTES],
) -> Result<usize, wire::DecodeError> {
    use wire::DecodeError::InvalidLength;
    if id.0 == [0; 16] {
        return Err(InvalidLength);
    }
    let (start_tag, status_tag, inspect_tag) = match kind {
        Kind::Document => (START, STATUS, INSPECT),
        Kind::Folder => (MIGRATE, MIGRATION_STATUS, MIGRATION_INSPECT),
        Kind::Sqlite => (SQLITE_START, SQLITE_STATUS, SQLITE_INSPECT),
        Kind::Postgres => (POSTGRES_START, POSTGRES_STATUS, POSTGRES_INSPECT),
        Kind::SqlServer => (SQL_SERVER_START, SQL_SERVER_STATUS, SQL_SERVER_INSPECT),
        Kind::DedicatedRoot => (DEDICATED_START, DEDICATED_STATUS, DEDICATED_INSPECT),
    };
    let (header, payload) = frame.split_at_mut(wire::HEADER);
    match request {
        Request::Status(ticket) if ticket.0 != [0; 16] => {
            header.copy_from_slice(&wire::header(PROTOCOL_VERSION, id, status_tag));
            payload[..16].copy_from_slice(&ticket.0);
            Ok(wire::HEADER + 16)
        }
        Request::FolderVerificationStatus(ticket)
            if kind == Kind::Folder && ticket.0 != [0; 16] =>
        {
            header.copy_from_slice(&wire::header(PROTOCOL_VERSION, id, status_tag));
            payload[..16].copy_from_slice(&ticket.0);
            payload[16] = INCLUDE_VERIFICATION;
            Ok(wire::HEADER + 17)
        }
        Request::Inspect { vault, collection }
        | Request::InspectFolderProgress { vault, collection }
            if vault.0 != [0; 16] && collection != [0; 16] =>
        {
            let inspect_tag = if matches!(request, Request::InspectFolderProgress { .. }) {
                if kind != Kind::Folder {
                    return Err(InvalidLength);
                }
                MIGRATION_INSPECT_PROGRESS
            } else {
                inspect_tag
            };
            header.copy_from_slice(&wire::header(PROTOCOL_VERSION, id, inspect_tag));
            payload[..16].copy_from_slice(&vault.0);
            payload[16..32].copy_from_slice(&collection);
            Ok(wire::HEADER + 32)
        }
        Request::Start(start) | Request::StartReviewedFolder { start, .. }
            if start.vault.0 != [0; 16]
                && start.collection != [0; 16]
                && valid_setup_source(kind, start.source) =>
        {
            let mut source_offset = SOURCE_OFFSET;
            let start_tag = if let Request::StartReviewedFolder { fingerprint, .. } = request {
                if kind != Kind::Folder || fingerprint == [0; 32] {
                    return Err(InvalidLength);
                }
                source_offset += fingerprint.len();
                payload[SOURCE_OFFSET..source_offset].copy_from_slice(&fingerprint);
                MIGRATE_REVIEWED
            } else {
                start_tag
            };
            header.copy_from_slice(&wire::header(PROTOCOL_VERSION, id, start_tag));
            payload[..16].copy_from_slice(&start.vault.0);
            payload[16..32].copy_from_slice(&start.collection);
            payload[32..32 + PACKAGE_BYTES].copy_from_slice(start.package);
            payload[32 + PACKAGE_BYTES..SOURCE_OFFSET].copy_from_slice(start.unlock_key);
            let end = source_offset + start.source.len();
            payload[source_offset..end].copy_from_slice(start.source.as_bytes());
            Ok(wire::HEADER + end)
        }
        Request::ReviewFolderInventory {
            vault,
            collection,
            path,
        } if kind == Kind::Folder
            && vault.0 != [0; 16]
            && collection != [0; 16]
            && valid_source_path(path) =>
        {
            header.copy_from_slice(&wire::header(PROTOCOL_VERSION, id, REVIEW_FOLDER_INVENTORY));
            payload[..16].copy_from_slice(&vault.0);
            payload[16..32].copy_from_slice(&collection);
            payload[32..32 + path.len()].copy_from_slice(path.as_bytes());
            Ok(wire::HEADER + 32 + path.len())
        }
        _ => Err(InvalidLength),
    }
}

pub(super) fn decode_request(
    id: RequestId,
    tag: u8,
    payload: &[u8],
) -> Result<Request<'_>, wire::DecodeError> {
    use wire::DecodeError::{InvalidLength, UnknownTag};
    let (first, rest) = payload.split_first_chunk::<16>().ok_or(InvalidLength)?;
    if id.0 == [0; 16] || *first == [0; 16] {
        return Err(InvalidLength);
    }
    match tag {
        STATUS | MIGRATION_STATUS | SQLITE_STATUS | POSTGRES_STATUS | SQL_SERVER_STATUS
        | DEDICATED_STATUS
            if rest.is_empty() =>
        {
            Ok(Request::Status(RequestId(*first)))
        }
        MIGRATION_STATUS if rest == [INCLUDE_VERIFICATION] => {
            Ok(Request::FolderVerificationStatus(RequestId(*first)))
        }
        STATUS | MIGRATION_STATUS | SQLITE_STATUS | POSTGRES_STATUS | SQL_SERVER_STATUS
        | DEDICATED_STATUS => Err(InvalidLength),
        REVIEW_FOLDER_INVENTORY => {
            let (collection, path) = rest.split_first_chunk::<16>().ok_or(InvalidLength)?;
            let path = std::str::from_utf8(path).map_err(|_| InvalidLength)?;
            if *collection == [0; 16] || !valid_source_path(path) {
                return Err(InvalidLength);
            }
            Ok(Request::ReviewFolderInventory {
                vault: VaultId(*first),
                collection: *collection,
                path,
            })
        }
        INSPECT
        | MIGRATION_INSPECT
        | MIGRATION_INSPECT_PROGRESS
        | SQLITE_INSPECT
        | POSTGRES_INSPECT
        | SQL_SERVER_INSPECT
        | DEDICATED_INSPECT => {
            let collection: [u8; 16] = rest.try_into().map_err(|_| InvalidLength)?;
            if collection == [0; 16] {
                return Err(InvalidLength);
            }
            let vault = VaultId(*first);
            if tag == MIGRATION_INSPECT_PROGRESS {
                Ok(Request::InspectFolderProgress { vault, collection })
            } else {
                Ok(Request::Inspect { vault, collection })
            }
        }
        START | MIGRATE | MIGRATE_REVIEWED | SQLITE_START | POSTGRES_START | SQL_SERVER_START
        | DEDICATED_START => {
            let (collection, rest) = rest.split_first_chunk().ok_or(InvalidLength)?;
            let (package, rest) = rest.split_first_chunk().ok_or(InvalidLength)?;
            let (unlock_key, mut source) = rest.split_first_chunk().ok_or(InvalidLength)?;
            let fingerprint = if tag == MIGRATE_REVIEWED {
                let (fingerprint, remainder) =
                    source.split_first_chunk::<32>().ok_or(InvalidLength)?;
                if *fingerprint == [0; 32] {
                    return Err(InvalidLength);
                }
                source = remainder;
                Some(*fingerprint)
            } else {
                None
            };
            let source = std::str::from_utf8(source).map_err(|_| InvalidLength)?;
            let kind = match tag {
                SQLITE_START => Kind::Sqlite,
                POSTGRES_START => Kind::Postgres,
                SQL_SERVER_START => Kind::SqlServer,
                DEDICATED_START => Kind::DedicatedRoot,
                MIGRATE | MIGRATE_REVIEWED => Kind::Folder,
                _ => Kind::Document,
            };
            if *collection == [0; 16] || !valid_setup_source(kind, source) {
                return Err(InvalidLength);
            }
            let start = Start {
                vault: VaultId(*first),
                collection: *collection,
                source,
                package,
                unlock_key,
            };
            Ok(match fingerprint {
                Some(fingerprint) => Request::StartReviewedFolder { start, fingerprint },
                None => Request::Start(start),
            })
        }
        _ => Err(UnknownTag),
    }
}

pub fn encode_reply(id: RequestId, result: Result<State, Refusal>) -> [u8; RESPONSE_BYTES] {
    encode_setup_reply(Kind::Document, id, result)
}

pub fn encode_setup_reply(
    kind: Kind,
    id: RequestId,
    result: Result<State, Refusal>,
) -> [u8; RESPONSE_BYTES] {
    let (tag, payload) = match result {
        Ok(State::Pending(ticket)) => (PENDING, ticket.0),
        Ok(State::FolderVerifying(progress))
            if kind == Kind::Folder && progress.verified <= progress.total =>
        {
            let mut payload = [0; 16];
            payload[..4].copy_from_slice(&progress.verified.to_le_bytes());
            payload[4..8].copy_from_slice(&progress.total.to_le_bytes());
            (FOLDER_VERIFICATION, payload)
        }
        Ok(State::FolderVerifying(_)) => (UNCONFIRMED, [0; 16]),
        Ok(State::Committed(version)) => (COMMITTED, version),
        Ok(State::Declined) => (DECLINED, [0; 16]),
        Ok(State::Failed) => (FAILED, [0; 16]),
        Ok(State::Unconfirmed) => (UNCONFIRMED, [0; 16]),
        Ok(State::NoSetupRecord) => (NO_SETUP_RECORD, [0; 16]),
        Ok(State::RetryRequired) => (RETRY_REQUIRED, [0; 16]),
        Ok(State::FolderStagedVerified) if kind == Kind::Folder => {
            (FOLDER_STAGED_VERIFIED, [0; 16])
        }
        Ok(State::FolderStagedVerified) => (UNCONFIRMED, [0; 16]),
        Ok(State::FolderSourceChanged) if kind == Kind::Folder => (FOLDER_SOURCE_CHANGED, [0; 16]),
        Ok(State::FolderSourceChanged) => (UNCONFIRMED, [0; 16]),
        Ok(State::FolderCapacityBlocked(reason))
            if matches!(kind, Kind::Folder | Kind::DedicatedRoot) =>
        {
            let mut payload = [0; 16];
            payload[0] = reason as u8;
            (FOLDER_CAPACITY_BLOCKED, payload)
        }
        Ok(State::FolderCapacityBlocked(_)) => (UNCONFIRMED, [0; 16]),
        Ok(State::RecoveryMaterialRejected)
            if matches!(kind, Kind::Document | Kind::Folder | Kind::DedicatedRoot) =>
        {
            (RECOVERY_MATERIAL_REJECTED, [0; 16])
        }
        Ok(State::RecoveryMaterialRejected) => (UNCONFIRMED, [0; 16]),
        Ok(State::FolderInventory(inventory)) if kind == Kind::Folder => {
            let mut payload = [0; 16];
            payload[..4].copy_from_slice(&inventory.entries.to_le_bytes());
            payload[4..12].copy_from_slice(&inventory.bytes.to_le_bytes());
            payload[12] = u8::from(inventory.matches_approved);
            (FOLDER_INVENTORY, payload)
        }
        Ok(State::FolderInventory(_)) => (UNCONFIRMED, [0; 16]),
        Err(Refusal::Denied) => (DENIED, [0; 16]),
        Err(Refusal::Unavailable) => (UNAVAILABLE, [0; 16]),
    };
    let tag = if result.is_ok()
        && !matches!(
            tag,
            FOLDER_STAGED_VERIFIED
                | FOLDER_SOURCE_CHANGED
                | FOLDER_CAPACITY_BLOCKED
                | RECOVERY_MATERIAL_REJECTED
                | FOLDER_INVENTORY
                | FOLDER_VERIFICATION
        ) {
        tag + reply_offset(kind)
    } else {
        tag
    };
    let mut frame = [0; RESPONSE_BYTES];
    frame[..wire::HEADER].copy_from_slice(&wire::header(PROTOCOL_VERSION, id, tag));
    frame[wire::HEADER..].copy_from_slice(&payload);
    frame
}

pub fn decode_reply(
    expected: RequestId,
    bytes: &[u8],
) -> Result<Result<State, Refusal>, wire::DecodeError> {
    decode_setup_reply(Kind::Document, expected, bytes)
}

pub fn decode_setup_reply(
    kind: Kind,
    expected: RequestId,
    bytes: &[u8],
) -> Result<Result<State, Refusal>, wire::DecodeError> {
    use wire::DecodeError::{InvalidLength, UnknownTag};
    let (id, tag, payload) = wire::split_header(bytes)?;
    let payload: [u8; 16] = payload.try_into().map_err(|_| InvalidLength)?;
    if id != expected || id.0 == [0; 16] {
        return Err(UnknownTag);
    }
    if tag == FOLDER_VERIFICATION && kind == Kind::Folder && payload[8..] == [0; 8] {
        let verified = u32::from_le_bytes(payload[..4].try_into().unwrap());
        let total = u32::from_le_bytes(payload[4..8].try_into().unwrap());
        if verified > total {
            return Err(InvalidLength);
        }
        return Ok(Ok(State::FolderVerifying(FolderVerification {
            verified,
            total,
        })));
    }
    if tag == FOLDER_INVENTORY
        && kind == Kind::Folder
        && payload[12] <= 1
        && payload[13..] == [0; 3]
    {
        return Ok(Ok(State::FolderInventory(FolderInventory {
            entries: u32::from_le_bytes(payload[..4].try_into().unwrap()),
            bytes: u64::from_le_bytes(payload[4..12].try_into().unwrap()),
            matches_approved: payload[12] != 0,
        })));
    }
    if matches!(tag, FOLDER_STAGED_VERIFIED | FOLDER_SOURCE_CHANGED) {
        return if kind == Kind::Folder && payload == [0; 16] {
            Ok(Ok(if tag == FOLDER_STAGED_VERIFIED {
                State::FolderStagedVerified
            } else {
                State::FolderSourceChanged
            }))
        } else {
            Err(UnknownTag)
        };
    }
    if tag == FOLDER_CAPACITY_BLOCKED
        && matches!(kind, Kind::Folder | Kind::DedicatedRoot)
        && payload[1..] == [0; 15]
    {
        let reason = match payload[0] {
            1 => FolderCapacity::DiskSpace,
            2 => FolderCapacity::Quota,
            3 => FolderCapacity::Unknown,
            _ => return Err(UnknownTag),
        };
        return Ok(Ok(State::FolderCapacityBlocked(reason)));
    }
    if tag == RECOVERY_MATERIAL_REJECTED {
        return if matches!(kind, Kind::Document | Kind::Folder | Kind::DedicatedRoot)
            && payload == [0; 16]
        {
            Ok(Ok(State::RecoveryMaterialRejected))
        } else {
            Err(UnknownTag)
        };
    }
    let offset = reply_offset(kind);
    let tag = match tag {
        DENIED | UNAVAILABLE => tag,
        _ if (PENDING + offset..=RETRY_REQUIRED + offset).contains(&tag) => tag - offset,
        _ => return Err(UnknownTag),
    };
    match (tag, payload != [0; 16]) {
        (PENDING, true) => Ok(Ok(State::Pending(RequestId(payload)))),
        (COMMITTED, true) => Ok(Ok(State::Committed(payload))),
        (DECLINED, false) => Ok(Ok(State::Declined)),
        (FAILED, false) => Ok(Ok(State::Failed)),
        (UNCONFIRMED, false) => Ok(Ok(State::Unconfirmed)),
        (NO_SETUP_RECORD, false) => Ok(Ok(State::NoSetupRecord)),
        (RETRY_REQUIRED, false) => Ok(Ok(State::RetryRequired)),
        (DENIED, false) => Ok(Err(Refusal::Denied)),
        (UNAVAILABLE, false) => Ok(Err(Refusal::Unavailable)),
        _ => Err(UnknownTag),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::broker::{Command, decode_command};

    #[test]
    fn folder_inventory_review_uses_its_own_scope_and_result() {
        let id = RequestId([1; 16]);
        let request = Request::ReviewFolderInventory {
            vault: VaultId([2; 16]),
            collection: [3; 16],
            path: r"D:\Originals",
        };
        let mut frame = [0; MAX_REQUEST_BYTES];
        let used = encode_setup_request(Kind::Folder, id, request, &mut frame).unwrap();
        assert_eq!(
            decode_command(&frame[..used]),
            Ok(Command::Migration {
                id,
                command: request
            })
        );
        assert!(encode_setup_request(Kind::Document, id, request, &mut frame).is_err());
        let result = Ok(State::FolderInventory(FolderInventory {
            entries: 3,
            bytes: 29,
            matches_approved: true,
        }));
        let mut frame = encode_setup_reply(Kind::Folder, id, result);
        assert_eq!(decode_setup_reply(Kind::Folder, id, &frame), Ok(result));
        assert!(decode_setup_reply(Kind::Document, id, &frame).is_err());
        frame[wire::HEADER + 12] = 2;
        assert!(decode_setup_reply(Kind::Folder, id, &frame).is_err());
    }

    #[test]
    fn only_folder_status_can_report_a_verified_staging_checkpoint() {
        let id = RequestId([1; 16]);
        let request = Request::InspectFolderProgress {
            vault: VaultId([2; 16]),
            collection: [3; 16],
        };
        let mut frame = [0; MAX_REQUEST_BYTES];
        let used = encode_setup_request(Kind::Folder, id, request, &mut frame).unwrap();
        assert_eq!(
            decode_command(&frame[..used]),
            Ok(Command::Migration {
                id,
                command: request
            }),
        );
        assert!(encode_setup_request(Kind::Document, id, request, &mut frame).is_err());
        let state = State::FolderStagedVerified;
        let mut reply = encode_setup_reply(Kind::Folder, id, Ok(state));
        assert_eq!(decode_setup_reply(Kind::Folder, id, &reply), Ok(Ok(state)));
        for kind in [Kind::Document, Kind::Sqlite, Kind::Postgres] {
            assert!(decode_setup_reply(kind, id, &reply).is_err());
        }
        reply[wire::HEADER] = 1;
        assert!(decode_setup_reply(Kind::Folder, id, &reply).is_err());
    }

    #[test]
    fn folder_verification_requires_opt_in_and_bounded_counts() {
        let id = RequestId([1; 16]);
        let ticket = RequestId([2; 16]);
        let command = Request::FolderVerificationStatus(ticket);
        let mut frame = [0; MAX_REQUEST_BYTES];
        let used = encode_setup_request(Kind::Folder, id, command, &mut frame).unwrap();
        assert_eq!(
            decode_command(&frame[..used]),
            Ok(Command::Migration { id, command })
        );
        assert!(encode_setup_request(Kind::Document, id, command, &mut frame).is_err());
        let state = Ok(State::FolderVerifying(FolderVerification {
            verified: 2,
            total: 3,
        }));
        let mut reply = encode_setup_reply(Kind::Folder, id, state);
        assert_eq!(decode_setup_reply(Kind::Folder, id, &reply), Ok(state));
        assert!(decode_setup_reply(Kind::Document, id, &reply).is_err());
        reply[wire::HEADER] = 4;
        assert!(decode_setup_reply(Kind::Folder, id, &reply).is_err());
    }

    #[test]
    fn reviewed_folder_start_and_source_change_stay_folder_scoped() {
        let id = RequestId([1; 16]);
        let start = Start {
            vault: VaultId([2; 16]),
            collection: [3; 16],
            source: r"D:\Selected folder",
            package: &[4; PACKAGE_BYTES],
            unlock_key: &[5; UNLOCK_BYTES],
        };
        let command = Request::StartReviewedFolder {
            start,
            fingerprint: [6; 32],
        };
        let mut frame = [0; MAX_REQUEST_BYTES];
        let used = encode_setup_request(Kind::Folder, id, command, &mut frame).unwrap();
        assert_eq!(
            decode_command(&frame[..used]),
            Ok(Command::Migration { id, command })
        );
        assert!(encode_setup_request(Kind::Document, id, command, &mut frame).is_err());
        frame[wire::HEADER + SOURCE_OFFSET..wire::HEADER + SOURCE_OFFSET + 32].fill(0);
        assert!(decode_command(&frame[..used]).is_err());
        for state in [
            Ok(State::FolderSourceChanged),
            Ok(State::FolderCapacityBlocked(FolderCapacity::DiskSpace)),
            Ok(State::FolderCapacityBlocked(FolderCapacity::Quota)),
            Ok(State::FolderCapacityBlocked(FolderCapacity::Unknown)),
        ] {
            let mut reply = encode_setup_reply(Kind::Folder, id, state);
            assert_eq!(decode_setup_reply(Kind::Folder, id, &reply), Ok(state));
            assert!(decode_setup_reply(Kind::Document, id, &reply).is_err());
            reply[RESPONSE_BYTES - 1] = 1;
            assert!(decode_setup_reply(Kind::Folder, id, &reply).is_err());
        }
    }

    #[test]
    fn sqlite_setup_has_exact_media_frames_and_distinct_replies() {
        let id = RequestId([1; 16]);
        let vault = VaultId([2; 16]);
        let collection = [3; 16];
        let start = Start {
            vault,
            collection,
            source: "",
            package: &[4; PACKAGE_BYTES],
            unlock_key: &[5; UNLOCK_BYTES],
        };
        let mut bytes = [0; MAX_REQUEST_BYTES];
        for command in [
            Request::Start(start),
            Request::Status(id),
            Request::Inspect { vault, collection },
        ] {
            let used = encode_setup_request(Kind::Sqlite, id, command, &mut bytes).unwrap();
            assert_eq!(
                decode_command(&bytes[..used]),
                Ok(Command::SqliteSetup { id, command })
            );
            assert!(decode_command(&bytes[..used + 1]).is_err());
            assert!(decode_command(&bytes[..used - 1]).is_err());
        }
        assert!(
            encode_setup_request(Kind::Document, id, Request::Start(start), &mut bytes).is_err()
        );
        assert!(
            encode_setup_request(
                Kind::Sqlite,
                id,
                Request::Start(Start {
                    source: r"D:\data.db",
                    ..start
                }),
                &mut bytes
            )
            .is_err()
        );
        let result = Ok(State::Committed([6; 16]));
        let reply = encode_setup_reply(Kind::Sqlite, id, result);
        assert_eq!(decode_setup_reply(Kind::Sqlite, id, &reply), Ok(result));
        assert!(decode_setup_reply(Kind::Folder, id, &reply).is_err());
        assert!(decode_reply(id, &reply).is_err());
    }

    #[test]
    fn postgres_setup_frames_are_exact_and_use_a_separate_receipt() {
        let id = RequestId([1; 16]);
        let vault = VaultId([2; 16]);
        let collection = [3; 16];
        let start = Start {
            vault,
            collection,
            source: "",
            package: &[4; PACKAGE_BYTES],
            unlock_key: &[5; UNLOCK_BYTES],
        };
        let mut bytes = [0; MAX_REQUEST_BYTES];
        for command in [
            Request::Start(start),
            Request::Status(id),
            Request::Inspect { vault, collection },
        ] {
            let used = encode_setup_request(Kind::Postgres, id, command, &mut bytes).unwrap();
            assert_eq!(
                decode_command(&bytes[..used]),
                Ok(Command::PostgresSetup { id, command })
            );
            assert!(decode_command(&bytes[..used - 1]).is_err());
            assert!(decode_command(&bytes[..used + 1]).is_err());
        }
        let with_source = Request::Start(Start {
            source: r"D:\data.db",
            ..start
        });
        assert!(encode_setup_request(Kind::Postgres, id, with_source, &mut bytes).is_err());
        let result = Ok(State::Committed([6; 16]));
        let reply = encode_setup_reply(Kind::Postgres, id, result);
        assert_eq!(decode_setup_reply(Kind::Postgres, id, &reply), Ok(result));
        assert!(decode_setup_reply(Kind::Sqlite, id, &reply).is_err());
        let reply = encode_setup_reply(Kind::Sqlite, id, result);
        assert!(decode_setup_reply(Kind::Postgres, id, &reply).is_err());
    }

    #[test]
    fn dedicated_root_setup_accepts_only_pathless_requests() {
        let id = RequestId([1; 16]);
        let vault = VaultId([2; 16]);
        let collection = [3; 16];
        let start = Start {
            vault,
            collection,
            source: "",
            package: &[4; PACKAGE_BYTES],
            unlock_key: &[5; UNLOCK_BYTES],
        };
        let kind = Kind::DedicatedRoot;
        let mut bytes = [0; MAX_REQUEST_BYTES];
        for command in [
            Request::Start(start),
            Request::Status(id),
            Request::Inspect { vault, collection },
        ] {
            let used = encode_setup_request(kind, id, command, &mut bytes).unwrap();
            assert_eq!(
                decode_command(&bytes[..used]),
                Ok(Command::DedicatedRootSetup { id, command })
            );
            assert!(decode_command(&bytes[..used - 1]).is_err());
            assert!(decode_command(&bytes[..used + 1]).is_err());
        }
        let with_source = Request::Start(Start {
            source: r"C:\source.txt",
            ..start
        });
        assert!(encode_setup_request(kind, id, with_source, &mut bytes).is_err());
        assert!(encode_request(id, Request::Start(start), &mut bytes).is_err());
        let result = Ok(State::Committed([6; 16]));
        let reply = encode_setup_reply(kind, id, result);
        assert_eq!(decode_setup_reply(kind, id, &reply), Ok(result));
        assert!(decode_reply(id, &reply).is_err());
    }

    #[test]
    fn folder_migration_frames_are_dispatched_and_replied_to_separately() {
        let id = RequestId([1; 16]);
        let vault = VaultId([2; 16]);
        let collection = [3; 16];
        let start = Start {
            vault,
            collection,
            source: r"D:\Selected Folder",
            package: &[4; PACKAGE_BYTES],
            unlock_key: &[5; UNLOCK_BYTES],
        };
        let mut bytes = [0; MAX_REQUEST_BYTES];
        for command in [
            Request::Start(start),
            Request::Status(id),
            Request::Inspect { vault, collection },
        ] {
            let used = encode_setup_request(Kind::Folder, id, command, &mut bytes).unwrap();
            assert_eq!(
                decode_command(&bytes[..used]),
                Ok(Command::Migration { id, command })
            );
        }
        let result = Ok(State::Committed([6; 16]));
        let reply = encode_setup_reply(Kind::Folder, id, result);
        assert_eq!(decode_setup_reply(Kind::Folder, id, &reply), Ok(result));
        assert!(decode_reply(id, &reply).is_err());
        assert!(decode_setup_reply(Kind::Folder, id, &encode_reply(id, result)).is_err());
        assert!(decode_setup_reply(Kind::Folder, RequestId([7; 16]), &reply).is_err());
    }

    #[test]
    fn first_import_accepts_only_bounded_dos_paths_and_correlated_status() {
        let start = Start {
            vault: VaultId([2; 16]),
            collection: [3; 16],
            source: r"D:\Selected\annual.txt",
            package: &[165; PACKAGE_BYTES],
            unlock_key: &[189; UNLOCK_BYTES],
        };
        let id = RequestId([1; 16]);
        let command = Request::Start(start);
        let mut frame = [0; MAX_REQUEST_BYTES];
        let used = encode_request(id, command, &mut frame).unwrap();
        let decoded = decode_command(&frame[..used]).unwrap();
        assert_eq!(decoded, Command::Import { id, command });
        let debug = format!("{decoded:?}");
        assert!(!debug.contains("annual") && !debug.contains("165") && !debug.contains("189"));
        assert!(decode_command(&frame[..wire::HEADER + SOURCE_OFFSET]).is_err());
        assert!(decode_command(&frame[..used + 1]).is_err());
        for source in [
            r"\\host\share\annual.txt",
            r"D:\Selected\..\annual.txt",
            r"D:\annual.txt:stream",
            "D:\\annual.txt.",
            "D:\\",
        ] {
            assert!(
                encode_request(id, Request::Start(Start { source, ..start }), &mut frame).is_err()
            );
        }
        let ticket = RequestId([4; 16]);
        let used = encode_request(id, Request::Status(ticket), &mut frame).unwrap();
        assert_eq!(
            decode_command(&frame[..used]),
            Ok(Command::Import {
                id,
                command: Request::Status(ticket)
            })
        );
        for state in [
            State::Committed([5; 16]),
            State::Pending(ticket),
            State::Declined,
            State::Failed,
            State::Unconfirmed,
            State::NoSetupRecord,
            State::RetryRequired,
        ] {
            let reply = encode_reply(id, Ok(state));
            assert_eq!(decode_reply(id, &reply), Ok(Ok(state)));
            assert!(decode_reply(ticket, &reply).is_err());
        }
        let inspect = Request::Inspect {
            vault: start.vault,
            collection: start.collection,
        };
        let used = encode_request(id, inspect, &mut frame).unwrap();
        assert_eq!(used, wire::HEADER + 32);
        assert_eq!(
            decode_command(&frame[..used]),
            Ok(Command::Import {
                id,
                command: inspect
            })
        );
        assert!(decode_command(&frame[..used + 1]).is_err());
    }
}
