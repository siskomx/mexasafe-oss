//! One complete frame per call. The transport must enforce the size limit
//! before buffering a peer's frame and bound the time spent reading it.

use super::*;

pub(super) const HEADER: usize = 19;
pub const MAX_REQUEST_BYTES: usize = HEADER + 49;
pub const RESPONSE_BYTES: usize = HEADER;
pub(super) const STATUS: u8 = 1;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DecodeError {
    InvalidLength,
    UnsupportedVersion,
    UnknownTag,
}

pub(super) fn header(version: u16, id: RequestId, tag: u8) -> [u8; HEADER] {
    let mut header = [0; HEADER];
    header[..2].copy_from_slice(&version.to_le_bytes());
    header[2..18].copy_from_slice(&id.0);
    header[18] = tag;
    header
}

pub(super) fn split_header(bytes: &[u8]) -> Result<(RequestId, u8, &[u8]), DecodeError> {
    let (header, payload) = bytes
        .split_first_chunk::<HEADER>()
        .ok_or(DecodeError::InvalidLength)?;
    if header[..2] != PROTOCOL_VERSION.to_le_bytes() {
        return Err(DecodeError::UnsupportedVersion);
    }
    let mut id = [0; 16];
    id.copy_from_slice(&header[2..18]);
    Ok((RequestId(id), header[18], payload))
}

/// The order here defines explicit v1 wire tags, independently of enum layout.
const OPERATIONS: [Operation; 18] = [
    Operation::View,
    Operation::Edit,
    Operation::Create,
    Operation::Delete,
    Operation::Export,
    Operation::Restore,
    Operation::ManageSharing,
    Operation::ManagePolicy,
    Operation::DatabaseRead,
    Operation::DatabaseWrite,
    Operation::DatabaseAdmin,
    Operation::Backup,
    Operation::BrowseMetadata,
    Operation::DatabaseCreate,
    Operation::DatabaseUpdate,
    Operation::DatabaseDelete,
    Operation::DatabaseBackup,
    Operation::DatabaseRestore,
];

pub fn encode_request(request: &Request) -> Result<Vec<u8>, DecodeError> {
    if request.version != PROTOCOL_VERSION {
        return Err(DecodeError::UnsupportedVersion);
    }
    let (tag, payload_length) = match request.command {
        Command::Status => (STATUS, 0),
        Command::Lock { .. } => (2, 16),
        Command::CheckAccess { .. } => (3, 49),
        Command::SessionStatus { .. } => (4, 16),
    };
    let mut bytes = Vec::with_capacity(HEADER + payload_length);
    bytes.extend(header(request.version, request.id, tag));
    match request.command {
        Command::Status => {}
        Command::Lock { session } | Command::SessionStatus { session } => bytes.extend(session.0),
        Command::CheckAccess {
            session,
            vault,
            resource,
            operation,
        } => {
            let index = OPERATIONS
                .iter()
                .position(|item| *item == operation)
                .ok_or(DecodeError::UnknownTag)?;
            bytes.extend(session.0);
            bytes.extend(vault.0);
            bytes.extend(resource.0);
            bytes.push(index as u8 + 1);
        }
    }
    Ok(bytes)
}

pub fn decode_request(bytes: &[u8]) -> Result<Request, DecodeError> {
    if bytes.len() > MAX_REQUEST_BYTES {
        return Err(DecodeError::InvalidLength);
    }
    let (id, tag, payload) = split_header(bytes)?;
    let command = match (tag, payload) {
        (STATUS, []) => Command::Status,
        (2, payload) => Command::Lock {
            session: SessionId(payload.try_into().map_err(|_| DecodeError::InvalidLength)?),
        },
        (3, [session @ .., operation]) if session.len() == 48 => {
            let (session_id, rest) = session
                .split_first_chunk()
                .ok_or(DecodeError::InvalidLength)?;
            let (vault, rest) = rest.split_first_chunk().ok_or(DecodeError::InvalidLength)?;
            let resource = rest.try_into().map_err(|_| DecodeError::InvalidLength)?;
            let operation = operation
                .checked_sub(1)
                .and_then(|tag| OPERATIONS.get(usize::from(tag)))
                .copied()
                .ok_or(DecodeError::UnknownTag)?;
            Command::CheckAccess {
                session: SessionId(*session_id),
                vault: VaultId(*vault),
                resource: ResourceId(resource),
                operation,
            }
        }
        (4, payload) => Command::SessionStatus {
            session: SessionId(payload.try_into().map_err(|_| DecodeError::InvalidLength)?),
        },
        (1..=4, _) => return Err(DecodeError::InvalidLength),
        _ => return Err(DecodeError::UnknownTag),
    };
    Ok(Request {
        version: PROTOCOL_VERSION,
        id,
        command,
    })
}

pub fn encode_response(response: Response) -> [u8; RESPONSE_BYTES] {
    let tag = match response.outcome {
        Ok(Success::ServiceResponding) => 1,
        Ok(Success::RevocationStarted) => 2,
        Ok(Success::AccessAllowed) => 3,
        Ok(Success::AwaitingApproval) => 4,
        Ok(Success::SessionActive) => 5,
        Err(ErrorCode::UnsupportedVersion) => 128,
        Err(ErrorCode::AccessDenied) => 129,
        Err(ErrorCode::Unavailable) => 130,
    };
    header(PROTOCOL_VERSION, response.id, tag)
}

pub fn decode_response(bytes: &[u8]) -> Result<Response, DecodeError> {
    if bytes.len() != RESPONSE_BYTES {
        return Err(DecodeError::InvalidLength);
    }
    let (id, tag, _) = split_header(bytes)?;
    let outcome = match tag {
        1 => Ok(Success::ServiceResponding),
        2 => Ok(Success::RevocationStarted),
        3 => Ok(Success::AccessAllowed),
        4 => Ok(Success::AwaitingApproval),
        5 => Ok(Success::SessionActive),
        128 => Err(ErrorCode::UnsupportedVersion),
        129 => Err(ErrorCode::AccessDenied),
        130 => Err(ErrorCode::Unavailable),
        _ => return Err(DecodeError::UnknownTag),
    };
    Ok(Response { id, outcome })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metadata_access_uses_its_own_operation_tag() {
        let request = Request {
            version: PROTOCOL_VERSION,
            id: RequestId([1; 16]),
            command: Command::CheckAccess {
                session: SessionId([2; 16]),
                vault: VaultId([3; 16]),
                resource: ResourceId([4; 16]),
                operation: Operation::BrowseMetadata,
            },
        };
        let frame = encode_request(&request).unwrap();
        assert_eq!(frame[MAX_REQUEST_BYTES - 1], 13);
        assert_eq!(decode_request(&frame), Ok(request));
    }

    #[test]
    fn v1_rejects_noncanonical_access_frames() {
        let request = Request {
            version: PROTOCOL_VERSION,
            id: RequestId([17; 16]),
            command: Command::CheckAccess {
                session: SessionId([18; 16]),
                vault: VaultId([19; 16]),
                resource: ResourceId([20; 16]),
                operation: Operation::Export,
            },
        };
        let mut expected = vec![1, 0];
        expected.extend([17; 16]);
        expected.push(3);
        expected.extend([18; 16]);
        expected.extend([19; 16]);
        expected.extend([20; 16]);
        expected.push(5);
        assert_eq!(encode_request(&request).unwrap(), expected);
        assert_eq!(decode_request(&expected), Ok(request));
        for length in 0..expected.len() {
            assert_eq!(
                decode_request(&expected[..length]),
                Err(DecodeError::InvalidLength)
            );
        }
        expected.push(0);
        assert_eq!(decode_request(&expected), Err(DecodeError::InvalidLength));
        expected.pop();
        expected[MAX_REQUEST_BYTES - 1] = 0;
        assert_eq!(decode_request(&expected), Err(DecodeError::UnknownTag));
        expected[0] = 2;
        assert_eq!(
            decode_request(&expected),
            Err(DecodeError::UnsupportedVersion)
        );
    }
}
