//! Requests for a service-bound database session. The endpoint supplies caller
//! identity and the database route.

use crate::{Operation, PROTOCOL_VERSION, RequestId, ResourceId, SessionId, wire};
use wire::DecodeError::{self, InvalidLength, UnknownTag};

pub const MAX_VALUE_BYTES: usize = 512;
pub const MAX_REQUEST_BYTES: usize = wire::HEADER + 40 + MAX_VALUE_BYTES;
pub const MAX_REPLY_BYTES: usize = wire::HEADER + 8 + MAX_VALUE_BYTES;

const READ: u8 = 50;
const PUT: u8 = 51;
const FOUND: u8 = 52;
const MISSING: u8 = 53;
const WRITTEN: u8 = 54;
const DENIED: u8 = 55;
const CONFLICT: u8 = 56;
const CAPACITY: u8 = 57;
const FAILED: u8 = 58;
const UNCONFIRMED: u8 = 59;
const STATUS: u8 = 60;
const ACTIVE: u8 = 61;
const DELETE: u8 = 62;
const BACKUP: u8 = 63;
const RESTORE: u8 = 64;
const COMPLETED: u8 = 65;
const LOCK: u8 = 83;
const LOCKED: u8 = 84;
const DESCRIBE: u8 = 166;
const DESCRIBED: u8 = 167;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Access {
    Read,
    Write,
    ReadWrite,
    Create,
    Update,
    Delete,
    Backup,
    Restore,
}

impl Access {
    pub const SCOPED_WRITE: [Self; 5] = [
        Self::Create,
        Self::Update,
        Self::Delete,
        Self::Backup,
        Self::Restore,
    ];
    pub const ALL: [Self; 8] = [
        Self::Read,
        Self::Write,
        Self::ReadWrite,
        Self::Create,
        Self::Update,
        Self::Delete,
        Self::Backup,
        Self::Restore,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::Read => "Read records",
            Self::Write => "Write records",
            Self::ReadWrite => "Read and write records",
            Self::Create => "Create records",
            Self::Update => "Update records",
            Self::Delete => "Delete records",
            Self::Backup => "Back up database",
            Self::Restore => "Restore database",
        }
    }

    pub(crate) fn wire_tag(self) -> u8 {
        match self {
            Self::Read => 1,
            Self::Write => 2,
            Self::ReadWrite => 3,
            Self::Create => 4,
            Self::Update => 5,
            Self::Delete => 6,
            Self::Backup => 7,
            Self::Restore => 8,
        }
    }

    pub(crate) fn from_tag(tag: u8) -> Option<Self> {
        Self::ALL.get(usize::from(tag.checked_sub(1)?)).copied()
    }

    pub fn operations(self) -> &'static [Operation] {
        use Operation::{DatabaseRead, DatabaseWrite};
        match self {
            Self::Read => &[DatabaseRead],
            Self::Write => &[DatabaseWrite],
            Self::ReadWrite => &[DatabaseRead, DatabaseWrite],
            Self::Create => &[Operation::DatabaseCreate],
            Self::Update => &[Operation::DatabaseUpdate],
            Self::Delete => &[Operation::DatabaseDelete],
            Self::Backup => &[Operation::DatabaseBackup],
            Self::Restore => &[Operation::DatabaseRestore],
        }
    }

    pub fn from_operations(operations: &[Operation]) -> Option<Self> {
        use Operation::{DatabaseRead, DatabaseWrite};
        match operations {
            [DatabaseRead] => Some(Self::Read),
            [DatabaseWrite] => Some(Self::Write),
            [DatabaseRead, DatabaseWrite] | [DatabaseWrite, DatabaseRead] => Some(Self::ReadWrite),
            _ => Self::SCOPED_WRITE
                .into_iter()
                .find(|access| access.operations() == operations),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RecordId(pub [u8; 16]);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BackupKind {
    Full,
    Log,
}

#[derive(Clone, Copy)]
pub enum Command<'a> {
    Status,
    Describe,
    Lock,
    Read(RecordId),
    Put {
        record: RecordId,
        expected_revision: u64,
        value: &'a [u8],
    },
    Delete {
        record: RecordId,
        expected_revision: u64,
    },
    Backup(BackupKind),
    Restore {
        unix_seconds: u64,
    },
}

#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub id: RequestId,
    pub session: SessionId,
    pub command: Command<'a>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Reply<'a> {
    Active(Access),
    Described {
        access: Access,
        resource: ResourceId,
        label: &'a str,
    },
    Locked,
    Completed,
    Found {
        revision: u64,
        value: &'a [u8],
    },
    Missing,
    Written(u64),
    Denied,
    Conflict,
    Capacity,
    Failed,
    Unconfirmed,
}

pub fn encode_request(
    request: Request<'_>,
    frame: &mut [u8; MAX_REQUEST_BYTES],
) -> Result<usize, DecodeError> {
    if request.id.0 == [0; 16] || request.session.0 == [0; 16] {
        return Err(InvalidLength);
    }
    frame[wire::HEADER..wire::HEADER + 16].copy_from_slice(&request.session.0);
    let control_tag = match request.command {
        Command::Status => Some(STATUS),
        Command::Describe => Some(DESCRIBE),
        Command::Lock => Some(LOCK),
        _ => None,
    };
    if let Some(tag) = control_tag {
        frame[..wire::HEADER].copy_from_slice(&wire::header(PROTOCOL_VERSION, request.id, tag));
        return Ok(wire::HEADER + 16);
    }
    if let Command::Backup(kind) = request.command {
        frame[..wire::HEADER].copy_from_slice(&wire::header(PROTOCOL_VERSION, request.id, BACKUP));
        frame[wire::HEADER + 16] = match kind {
            BackupKind::Full => 1,
            BackupKind::Log => 2,
        };
        return Ok(wire::HEADER + 17);
    }
    if let Command::Restore { unix_seconds } = request.command {
        if !valid_restore_time(unix_seconds) {
            return Err(InvalidLength);
        }
        frame[..wire::HEADER].copy_from_slice(&wire::header(PROTOCOL_VERSION, request.id, RESTORE));
        frame[wire::HEADER + 16..wire::HEADER + 24].copy_from_slice(&unix_seconds.to_le_bytes());
        return Ok(wire::HEADER + 24);
    }
    let (tag, record, rest) = match request.command {
        Command::Read(record) => (READ, record, &[][..]),
        Command::Put {
            record,
            expected_revision,
            value,
        } if expected_revision < i64::MAX as u64 && valid_value(value) => {
            let revision_start = wire::HEADER + 32;
            frame[revision_start..revision_start + 8]
                .copy_from_slice(&expected_revision.to_le_bytes());
            (PUT, record, value)
        }
        Command::Delete {
            record,
            expected_revision,
        } if valid_expected_delete(expected_revision) => {
            frame[wire::HEADER + 32..wire::HEADER + 40]
                .copy_from_slice(&expected_revision.to_le_bytes());
            (DELETE, record, &[][..])
        }
        _ => {
            return Err(InvalidLength);
        }
    };
    if record.0 == [0; 16] {
        return Err(InvalidLength);
    }
    frame[..wire::HEADER].copy_from_slice(&wire::header(PROTOCOL_VERSION, request.id, tag));
    frame[wire::HEADER + 16..wire::HEADER + 32].copy_from_slice(&record.0);
    if tag == READ {
        return Ok(wire::HEADER + 32);
    }
    let used = wire::HEADER + 40 + rest.len();
    frame[wire::HEADER + 40..used].copy_from_slice(rest);
    Ok(used)
}

pub fn decode_request(frame: &[u8]) -> Result<Request<'_>, DecodeError> {
    let (id, tag, payload) = wire::split_header(frame)?;
    let (session, payload) = payload.split_first_chunk::<16>().ok_or(InvalidLength)?;
    if id.0 == [0; 16] || *session == [0; 16] {
        return Err(InvalidLength);
    }
    if matches!(tag, STATUS | LOCK | DESCRIBE) {
        if !payload.is_empty() {
            return Err(InvalidLength);
        }
        return Ok(Request {
            id,
            session: SessionId(*session),
            command: match tag {
                LOCK => Command::Lock,
                DESCRIBE => Command::Describe,
                _ => Command::Status,
            },
        });
    }
    if matches!(tag, BACKUP | RESTORE) {
        let command = match (tag, payload) {
            (BACKUP, [1]) => Command::Backup(BackupKind::Full),
            (BACKUP, [2]) => Command::Backup(BackupKind::Log),
            (RESTORE, bytes) => {
                let unix_seconds = u64::from_le_bytes(bytes.try_into().map_err(|_| InvalidLength)?);
                if !valid_restore_time(unix_seconds) {
                    return Err(InvalidLength);
                }
                Command::Restore { unix_seconds }
            }
            _ => return Err(InvalidLength),
        };
        return Ok(Request {
            id,
            session: SessionId(*session),
            command,
        });
    }
    let (record, rest) = payload.split_first_chunk::<16>().ok_or(InvalidLength)?;
    if *record == [0; 16] {
        return Err(InvalidLength);
    }
    let record = RecordId(*record);
    let command = match tag {
        READ if rest.is_empty() => Command::Read(record),
        READ => return Err(InvalidLength),
        DELETE => {
            let expected_revision = u64::from_le_bytes(rest.try_into().map_err(|_| InvalidLength)?);
            if !valid_expected_delete(expected_revision) {
                return Err(InvalidLength);
            }
            Command::Delete {
                record,
                expected_revision,
            }
        }
        PUT => {
            let (expected, value) = rest.split_first_chunk().ok_or(InvalidLength)?;
            let expected_revision = u64::from_le_bytes(*expected);
            if expected_revision >= i64::MAX as u64 || !valid_value(value) {
                return Err(InvalidLength);
            }
            Command::Put {
                record,
                expected_revision,
                value,
            }
        }
        _ => return Err(UnknownTag),
    };
    Ok(Request {
        id,
        session: SessionId(*session),
        command,
    })
}

pub fn encode_reply(
    id: RequestId,
    reply: Reply<'_>,
    frame: &mut [u8; MAX_REPLY_BYTES],
) -> Result<usize, DecodeError> {
    if id.0 == [0; 16] {
        return Err(InvalidLength);
    }
    if let Reply::Active(access) | Reply::Described { access, .. } = reply {
        let (tag, used) = if let Reply::Described {
            resource, label, ..
        } = reply
        {
            if resource.0 == [0; 16] || crate::prompt::validate_label(label).is_err() {
                return Err(InvalidLength);
            }
            frame[wire::HEADER + 1..wire::HEADER + 17].copy_from_slice(&resource.0);
            frame[wire::HEADER + 17..wire::HEADER + 17 + label.len()]
                .copy_from_slice(label.as_bytes());
            (DESCRIBED, wire::HEADER + 17 + label.len())
        } else {
            (ACTIVE, wire::HEADER + 1)
        };
        frame[..wire::HEADER].copy_from_slice(&wire::header(PROTOCOL_VERSION, id, tag));
        frame[wire::HEADER] = access.wire_tag();
        return Ok(used);
    }
    let (tag, revision, value) = match reply {
        Reply::Found { revision, value } if valid_revision(revision) && valid_value(value) => {
            (FOUND, Some(revision), value)
        }
        Reply::Written(revision) if valid_revision(revision) => (WRITTEN, Some(revision), &[][..]),
        Reply::Found { .. } | Reply::Written(_) | Reply::Active(_) | Reply::Described { .. } => {
            return Err(InvalidLength);
        }
        Reply::Missing => (MISSING, None, &[][..]),
        Reply::Locked => (LOCKED, None, &[][..]),
        Reply::Completed => (COMPLETED, None, &[][..]),
        Reply::Denied => (DENIED, None, &[][..]),
        Reply::Conflict => (CONFLICT, None, &[][..]),
        Reply::Capacity => (CAPACITY, None, &[][..]),
        Reply::Failed => (FAILED, None, &[][..]),
        Reply::Unconfirmed => (UNCONFIRMED, None, &[][..]),
    };
    frame[..wire::HEADER].copy_from_slice(&wire::header(PROTOCOL_VERSION, id, tag));
    let Some(revision) = revision else {
        return Ok(wire::HEADER);
    };
    frame[wire::HEADER..wire::HEADER + 8].copy_from_slice(&revision.to_le_bytes());
    let used = wire::HEADER + 8 + value.len();
    frame[wire::HEADER + 8..used].copy_from_slice(value);
    Ok(used)
}

pub fn decode_reply(expected: RequestId, frame: &[u8]) -> Result<Reply<'_>, DecodeError> {
    let (id, tag, payload) = wire::split_header(frame)?;
    if id != expected || id.0 == [0; 16] {
        return Err(UnknownTag);
    }
    if matches!(tag, ACTIVE | DESCRIBED) {
        let (access, rest) = payload.split_first().ok_or(InvalidLength)?;
        let access = Access::from_tag(*access).ok_or(InvalidLength)?;
        return if tag == ACTIVE {
            rest.is_empty()
                .then_some(Reply::Active(access))
                .ok_or(InvalidLength)
        } else {
            let (resource, label) = rest.split_first_chunk::<16>().ok_or(InvalidLength)?;
            let label = std::str::from_utf8(label).map_err(|_| InvalidLength)?;
            if *resource == [0; 16] || crate::prompt::validate_label(label).is_err() {
                return Err(InvalidLength);
            }
            Ok(Reply::Described {
                access,
                resource: ResourceId(*resource),
                label,
            })
        };
    }
    if matches!(tag, FOUND | WRITTEN) {
        let (revision, value) = payload.split_first_chunk().ok_or(InvalidLength)?;
        let revision = u64::from_le_bytes(*revision);
        if !valid_revision(revision) {
            return Err(InvalidLength);
        }
        return match tag {
            FOUND if valid_value(value) => Ok(Reply::Found { revision, value }),
            WRITTEN if value.is_empty() => Ok(Reply::Written(revision)),
            _ => Err(InvalidLength),
        };
    }
    if !payload.is_empty() {
        return Err(InvalidLength);
    }
    match tag {
        MISSING => Ok(Reply::Missing),
        LOCKED => Ok(Reply::Locked),
        COMPLETED => Ok(Reply::Completed),
        DENIED => Ok(Reply::Denied),
        CONFLICT => Ok(Reply::Conflict),
        CAPACITY => Ok(Reply::Capacity),
        FAILED => Ok(Reply::Failed),
        UNCONFIRMED => Ok(Reply::Unconfirmed),
        _ => Err(UnknownTag),
    }
}

pub fn valid_restore_time(seconds: u64) -> bool {
    // DATETIME has a finite calendar range. The UTC policy route uses 1970 through 9999.
    (1..=253_402_300_799).contains(&seconds)
}

fn valid_expected_delete(revision: u64) -> bool {
    (1..i64::MAX as u64).contains(&revision)
}

fn valid_value(value: &[u8]) -> bool {
    (1..=MAX_VALUE_BYTES).contains(&value.len())
}

fn valid_revision(revision: u64) -> bool {
    (1..=i64::MAX as u64).contains(&revision)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sql_server_commands_are_exact_and_scopes_remain_separate() {
        let id = RequestId([8; 16]);
        let session = SessionId([9; 16]);
        let record = RecordId([10; 16]);
        let mut bytes = [0; MAX_REQUEST_BYTES];
        let mut reply = [0; MAX_REPLY_BYTES];
        for access in Access::SCOPED_WRITE {
            assert_eq!(Access::from_operations(access.operations()), Some(access));
            assert_ne!(access.operations(), Access::Write.operations());
            let size = encode_reply(id, Reply::Active(access), &mut reply).unwrap();
            assert!(decode_reply(id, &reply[..size]).unwrap() == Reply::Active(access));
        }
        let encode = |command, bytes: &mut [u8; MAX_REQUEST_BYTES]| {
            encode_request(
                Request {
                    id,
                    session,
                    command,
                },
                bytes,
            )
        };
        let length = encode(
            Command::Delete {
                record,
                expected_revision: 6,
            },
            &mut bytes,
        )
        .unwrap();
        assert!(matches!(decode_request(&bytes[..length]).unwrap().command,
            Command::Delete { record: decoded, expected_revision: 6 } if decoded == record));
        assert!(
            encode(
                Command::Delete {
                    record,
                    expected_revision: 0
                },
                &mut bytes
            )
            .is_err()
        );
        assert!(decode_request(&bytes[..length - 1]).is_err());
        let length = encode(Command::Backup(BackupKind::Log), &mut bytes).unwrap();
        assert!(matches!(
            decode_request(&bytes[..length]).unwrap().command,
            Command::Backup(BackupKind::Log)
        ));
        let length = encode(Command::Restore { unix_seconds: 60 }, &mut bytes).unwrap();
        assert!(matches!(
            decode_request(&bytes[..length]).unwrap().command,
            Command::Restore { unix_seconds: 60 }
        ));
        assert!(
            encode(
                Command::Restore {
                    unix_seconds: u64::MAX
                },
                &mut bytes
            )
            .is_err()
        );
    }

    #[test]
    fn describe_uses_a_bounded_label_and_a_correlated_resource() {
        let id = RequestId([1; 16]);
        let session = SessionId([2; 16]);
        let resource = ResourceId([3; 16]);
        let mut request = [0; MAX_REQUEST_BYTES];
        let used = encode_request(
            Request {
                id,
                session,
                command: Command::Describe,
            },
            &mut request,
        )
        .unwrap();
        let described = decode_request(&request[..used]).unwrap();
        assert_eq!(described.session, session);
        assert!(matches!(described.command, Command::Describe));
        assert!(decode_request(&request[..used + 1]).is_err());

        let mut response = [0; MAX_REPLY_BYTES];
        let expected = Reply::Described {
            access: Access::Write,
            resource,
            label: "Inventário",
        };
        let used = encode_reply(id, expected, &mut response).unwrap();
        assert!(decode_reply(id, &response[..used]).unwrap() == expected);
        assert!(decode_reply(RequestId([4; 16]), &response[..used]).is_err());
        response[used - 1] = 0;
        assert!(decode_reply(id, &response[..used]).is_err());
        let long = "x".repeat(256);
        for label in ["", " leading space", "bad\u{202e}label", &long] {
            assert!(
                encode_reply(
                    id,
                    Reply::Described {
                        access: Access::Write,
                        resource,
                        label
                    },
                    &mut response
                )
                .is_err()
            );
        }
    }

    #[test]
    fn lock_has_exact_lengths_and_a_correlated_reply() {
        let id = RequestId([1; 16]);
        let session = SessionId([2; 16]);
        let mut frame = [0; MAX_REQUEST_BYTES];
        let used = encode_request(
            Request {
                id,
                session,
                command: Command::Lock,
            },
            &mut frame,
        )
        .unwrap();
        let decoded = decode_request(&frame[..used]).unwrap();
        assert_eq!(decoded.session, session);
        assert!(matches!(decoded.command, Command::Lock));
        assert!(decode_request(&frame[..used + 1]).is_err());
        let mut reply = [0; MAX_REPLY_BYTES];
        let used = encode_reply(id, Reply::Locked, &mut reply).unwrap();
        assert!(decode_reply(id, &reply[..used]).unwrap() == Reply::Locked);
        assert!(decode_reply(id, &reply[..used + 1]).is_err());
        assert!(decode_reply(RequestId([3; 16]), &reply[..used]).is_err());
    }

    #[test]
    fn status_has_exact_lengths_and_a_correlated_operation_set() {
        let id = RequestId([1; 16]);
        let session = SessionId([2; 16]);
        let mut frame = [0; MAX_REQUEST_BYTES];
        let used = encode_request(
            Request {
                id,
                session,
                command: Command::Status,
            },
            &mut frame,
        )
        .unwrap();
        assert!(matches!(
            decode_request(&frame[..used]).unwrap().command,
            Command::Status
        ));
        assert!(decode_request(&frame[..used + 1]).is_err());
        let mut reply = [0; MAX_REPLY_BYTES];
        let used = encode_reply(id, Reply::Active(Access::Write), &mut reply).unwrap();
        assert!(decode_reply(id, &reply[..used]).unwrap() == Reply::Active(Access::Write));
        assert!(decode_reply(RequestId([3; 16]), &reply[..used]).is_err());
        reply[used - 1] = 0;
        assert!(decode_reply(id, &reply[..used]).is_err());
    }

    #[test]
    fn database_frames_bound_requests_and_reject_other_operation_tags() {
        let id = RequestId([1; 16]);
        let session = SessionId([2; 16]);
        let record = RecordId([3; 16]);
        let mut bytes = [0; MAX_REQUEST_BYTES];
        let mut request = Request {
            id,
            session,
            command: Command::Read(record),
        };
        let used = encode_request(request, &mut bytes).unwrap();
        assert!(
            matches!(decode_request(&bytes[..used]).unwrap().command, Command::Read(found) if found == record)
        );
        assert!(decode_request(&bytes[..used + 1]).is_err());
        assert!(wire::decode_request(&bytes[..used]).is_err());

        let value = [4; MAX_VALUE_BYTES];
        request.command = Command::Put {
            record,
            expected_revision: 0,
            value: &value,
        };
        let used = encode_request(request, &mut bytes).unwrap();
        assert_eq!(used, MAX_REQUEST_BYTES);
        assert!(matches!(decode_request(&bytes[..used]).unwrap().command,
            Command::Put { record: found, value: actual, expected_revision: 0 }
            if found == record && actual == value));
        assert!(decode_request(&[bytes.as_slice(), &[0]].concat()).is_err());
        bytes[wire::HEADER..wire::HEADER + 16].fill(0);
        assert!(decode_request(&bytes).is_err());

        request.command = Command::Put {
            record,
            expected_revision: i64::MAX as u64,
            value: &value,
        };
        assert!(encode_request(request, &mut bytes).is_err());
        let mut reply = [0; MAX_REPLY_BYTES];
        assert!(encode_reply(id, Reply::Written(0), &mut reply).is_err());
        let used = encode_reply(id, Reply::Unconfirmed, &mut reply).unwrap();
        assert!(decode_reply(id, &reply[..used]).unwrap() == Reply::Unconfirmed);
        assert!(decode_reply(id, &reply[..used + 1]).is_err());
    }
}
