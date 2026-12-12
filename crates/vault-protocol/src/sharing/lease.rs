//! Fixed-size status exchange for the lease on the current shared connection.

pub const FRAME_BYTES: usize = 6;
/// A connection must send another valid status query before this deadline.
pub const IDLE_TIMEOUT_MS: u64 = 5_000;
pub const STATUS_REQUEST: [u8; FRAME_BYTES] = *b"MXLS\x01\0";
const ACTIVE: [u8; FRAME_BYTES] = *b"MXLS\x02\x01";
const LOCKED: [u8; FRAME_BYTES] = *b"MXLS\x02\x02";
const REVOKED: [u8; FRAME_BYTES] = *b"MXLS\x02\x03";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InvalidStatusFrame;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Status {
    Active,
    Locked,
    /// The authenticated host confirmed a durable revocation for this share.
    Revoked,
}

pub fn check_request(frame: &[u8]) -> Result<(), InvalidStatusFrame> {
    (frame == STATUS_REQUEST)
        .then_some(())
        .ok_or(InvalidStatusFrame)
}

impl Status {
    pub fn encode(self) -> [u8; FRAME_BYTES] {
        match self {
            Self::Active => ACTIVE,
            Self::Locked => LOCKED,
            Self::Revoked => REVOKED,
        }
    }

    pub fn decode(frame: &[u8]) -> Result<Self, InvalidStatusFrame> {
        match frame {
            value if value == ACTIVE => Ok(Self::Active),
            value if value == LOCKED => Ok(Self::Locked),
            value if value == REVOKED => Ok(Self::Revoked),
            _ => Err(InvalidStatusFrame),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_frames_distinguish_revocation_from_lock_and_invalid_frames() {
        assert_eq!(check_request(&STATUS_REQUEST), Ok(()));
        assert_eq!(Status::decode(&ACTIVE), Ok(Status::Active));
        assert_eq!(Status::decode(&LOCKED), Ok(Status::Locked));
        assert_eq!(check_request(&ACTIVE), Err(InvalidStatusFrame));
        assert_eq!(Status::decode(&STATUS_REQUEST), Err(InvalidStatusFrame));
        assert_eq!(Status::decode(&LOCKED[..5]), Err(InvalidStatusFrame));
        assert_eq!(Status::Revoked.encode(), REVOKED);
        assert_eq!(Status::decode(&REVOKED), Ok(Status::Revoked));
        assert_eq!(check_request(&REVOKED), Err(InvalidStatusFrame));
        assert_eq!(Status::decode(b"MXLS\x02\x04"), Err(InvalidStatusFrame));
        assert_eq!(Status::decode(b"MXLS\x02\x01\0"), Err(InvalidStatusFrame));
    }
}
