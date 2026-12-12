//! Fixed-size connection handoff record. The trusted launcher protects its
//! location and contents. A handle value is meaningful only in the child.

use crate::SessionId;

const HEADER: [u8; 8] = *b"MXBOOT\x03\0";
const SESSION_HEADER: [u8; 8] = *b"MXBOOT\x02\0";
const ADDRESS_BYTES: usize = 32;
pub const RECORD_BYTES: usize = HEADER.len() + ADDRESS_BYTES + 8 + 16;
pub const LAUNCH_FILE: &str = ".mexasafe-launch";
pub const PIPE_PREFIX: &str = r"\\.\pipe\Mexasafe-";
const SESSION_PIPE_PREFIX: &str = r"\\.\pipe\LOCAL\Mexasafe-";

pub struct LaunchRecord {
    address_suffix: [u8; ADDRESS_BYTES],
    session_scoped: bool,
    service_handle: u64,
    session: SessionId,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InvalidRecord;

impl LaunchRecord {
    pub fn new(name: &str, service_handle: u64, session: SessionId) -> Result<Self, InvalidRecord> {
        let address_suffix = address_suffix(name).ok_or(InvalidRecord)?;
        if !valid_fields(service_handle, session) {
            return Err(InvalidRecord);
        }
        Ok(Self {
            address_suffix,
            session_scoped: name.starts_with(SESSION_PIPE_PREFIX),
            service_handle,
            session,
        })
    }

    pub fn encode(&self) -> [u8; RECORD_BYTES] {
        let mut output = [0; RECORD_BYTES];
        output[..8].copy_from_slice(if self.session_scoped {
            &SESSION_HEADER
        } else {
            &HEADER
        });
        output[8..40].copy_from_slice(&self.address_suffix);
        output[40..48].copy_from_slice(&self.service_handle.to_le_bytes());
        output[48..].copy_from_slice(&self.session.0);
        output
    }

    pub fn decode(input: &[u8]) -> Result<Self, InvalidRecord> {
        if input.len() != RECORD_BYTES || (input[..8] != HEADER && input[..8] != SESSION_HEADER) {
            return Err(InvalidRecord);
        }
        let suffix = input[8..40].try_into().map_err(|_| InvalidRecord)?;
        if !valid_suffix(&suffix) {
            return Err(InvalidRecord);
        }
        let service_handle =
            u64::from_le_bytes(input[40..48].try_into().map_err(|_| InvalidRecord)?);
        let session = SessionId(input[48..].try_into().map_err(|_| InvalidRecord)?);
        if !valid_fields(service_handle, session) {
            return Err(InvalidRecord);
        }
        Ok(Self {
            address_suffix: suffix,
            session_scoped: input[..8] == SESSION_HEADER,
            service_handle,
            session,
        })
    }

    pub fn pipe_name(&self) -> String {
        let mut name = String::from(if self.session_scoped {
            SESSION_PIPE_PREFIX
        } else {
            PIPE_PREFIX
        });
        name.extend(self.address_suffix.iter().copied().map(char::from));
        name
    }

    pub fn session(&self) -> SessionId {
        self.session
    }

    pub fn service_handle(&self) -> u64 {
        self.service_handle
    }
}

const CANCELLATION_HEADER: [u8; 8] = *b"MXPROM\x01\0";
pub const CANCELLATION_FILE: &str = ".mexasafe-cancel";
pub const CANCELLATION_BYTES: usize = 40;

/// Handles owned by the launched prompt. Installed launchers must protect
/// this record and deliver it only in the matching child's workspace.
pub struct CancellationRecord {
    service: u64,
    event: u64,
    session: SessionId,
}

impl CancellationRecord {
    pub fn new(service: u64, event: u64, session: SessionId) -> Result<Self, InvalidRecord> {
        if !valid_fields(service, session) || !valid_fields(event, session) || service == event {
            return Err(InvalidRecord);
        }
        Ok(Self {
            service,
            event,
            session,
        })
    }

    pub fn encode(&self) -> [u8; CANCELLATION_BYTES] {
        let mut bytes = [0; CANCELLATION_BYTES];
        bytes[..8].copy_from_slice(&CANCELLATION_HEADER);
        bytes[8..16].copy_from_slice(&self.service.to_le_bytes());
        bytes[16..24].copy_from_slice(&self.event.to_le_bytes());
        bytes[24..].copy_from_slice(&self.session.0);
        bytes
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, InvalidRecord> {
        if bytes.len() != CANCELLATION_BYTES || bytes[..8] != CANCELLATION_HEADER {
            return Err(InvalidRecord);
        }
        Self::new(
            u64::from_le_bytes(bytes[8..16].try_into().map_err(|_| InvalidRecord)?),
            u64::from_le_bytes(bytes[16..24].try_into().map_err(|_| InvalidRecord)?),
            SessionId(bytes[24..].try_into().map_err(|_| InvalidRecord)?),
        )
    }

    pub fn handles(&self) -> (u64, u64) {
        (self.service, self.event)
    }

    pub fn session(&self) -> SessionId {
        self.session
    }
}

pub fn address_suffix(name: &str) -> Option<[u8; ADDRESS_BYTES]> {
    let suffix = name
        .strip_prefix(PIPE_PREFIX)
        .or_else(|| name.strip_prefix(SESSION_PIPE_PREFIX))?
        .as_bytes()
        .try_into()
        .ok()?;
    valid_suffix(&suffix).then_some(suffix)
}

fn valid_fields(handle: u64, session: SessionId) -> bool {
    handle != 0 && handle <= i64::MAX as u64 && session.0 != [0; 16]
}

fn valid_suffix(suffix: &[u8; ADDRESS_BYTES]) -> bool {
    suffix
        .iter()
        .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prompt_handoff_is_versioned_and_bound_to_one_session() {
        let session = SessionId([11; 16]);
        let bytes = CancellationRecord::new(80, 84, session).unwrap().encode();
        let parsed = CancellationRecord::decode(&bytes).unwrap();
        assert_eq!(parsed.handles(), (80, 84));
        assert_eq!(parsed.session(), session);
        assert!(CancellationRecord::new(80, 80, session).is_err());
        assert!(CancellationRecord::new(80, 0, session).is_err());
        assert!(CancellationRecord::new(u64::MAX, 84, session).is_err());
        assert!(CancellationRecord::new(80, 84, SessionId([0; 16])).is_err());
        assert!(LaunchRecord::decode(&bytes).is_err());
        assert!(CancellationRecord::decode(&bytes[..39]).is_err());
        let mut bytes = bytes;
        bytes[6] = 2;
        assert!(CancellationRecord::decode(&bytes).is_err());
    }

    #[test]
    fn protected_handoff_record_has_an_exact_versioned_shape() {
        let name = format!("{PIPE_PREFIX}0123456789abcdef0123456789abcdef");
        let session = SessionId([12; 16]);
        let record = LaunchRecord::new(&name, 80, session).unwrap();
        let bytes = record.encode();
        let decoded = LaunchRecord::decode(&bytes).unwrap();
        assert_eq!(decoded.pipe_name(), name);
        assert_eq!(decoded.service_handle(), 80);
        assert_eq!(decoded.session(), session);
        let legacy = format!("{SESSION_PIPE_PREFIX}0123456789abcdef0123456789abcdef");
        let legacy_record = LaunchRecord::new(&legacy, 80, session).unwrap().encode();
        assert_eq!(&legacy_record[..8], &SESSION_HEADER);
        assert_eq!(
            LaunchRecord::decode(&legacy_record).unwrap().pipe_name(),
            legacy
        );
        for prefix in 0..RECORD_BYTES {
            assert!(LaunchRecord::decode(&bytes[..prefix]).is_err());
        }
        for offset in [0, 8, 47] {
            let mut invalid = bytes;
            invalid[offset] = 255;
            assert!(LaunchRecord::decode(&invalid).is_err());
        }
        assert!(LaunchRecord::new(&name, u64::MAX, session).is_err());
        assert!(LaunchRecord::new("remote-pipe", 80, session).is_err());
    }
}
