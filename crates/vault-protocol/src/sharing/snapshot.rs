//! One bounded file snapshot on an already authorized connection.

use crate::VersionId;

pub const MAX_SHARED_SNAPSHOT_BYTES: u32 = 32 * 1024 * 1024;
pub const MAX_EXTENDED_SHARED_BYTES: u32 = crate::document::MAX_SNAPSHOT_BYTES;

pub const REQUEST: [u8; 6] = *b"MXSR\x01\x01";
pub const BOUNDED_REQUEST: [u8; 6] = *b"MXSR\x01\x05";
pub const EDIT_REQUEST: [u8; 6] = *b"MXSR\x01\x06";
pub const WINDOWED_REQUEST: [u8; 6] = *b"MXSR\x01\x07";
pub const WINDOWED_EDIT_REQUEST: [u8; 6] = *b"MXSR\x01\x08";
pub const NEXT_WINDOW: [u8; 6] = *b"MXSR\x01\x09";
const POLLED_REQUEST: [u8; 6] = *b"MXSR\x01\x0a";
const POLLED_EDIT_REQUEST: [u8; 6] = *b"MXSR\x01\x0b";
pub const CAPTURE_POLL: [u8; 6] = *b"MXSR\x01\x0c";
pub const WINDOW_BYTES: usize = 16 * crate::document::MAX_CONTENT_BYTES;
pub const REQUEST_BYTES: usize = BOUNDED_REQUEST.len() + 4;
const METADATA: &[u8; 6] = b"MXSR\x01\x02";
const TOO_LARGE: &[u8; 6] = b"MXSR\x01\x03";
const INTEGRITY_FAILED: &[u8; 6] = b"MXSR\x01\x04";
const CAPTURE_PENDING: &[u8; 6] = b"MXSR\x01\x0d";
const EXTENDED_EDIT_REQUEST: [u8; 6] = *b"MXSR\x01\x0e";
const REVOKED: &[u8; 6] = b"MXSR\x01\x0f";
pub const METADATA_BYTES: usize = 6 + 16 + 4;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InvalidFrame;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Delivery {
    Continuous,
    Windowed,
    PolledCapture,
}

impl Delivery {
    pub const fn byte_ceiling(self) -> u32 {
        match self {
            Self::PolledCapture => MAX_EXTENDED_SHARED_BYTES,
            _ => MAX_SHARED_SNAPSHOT_BYTES,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Request {
    pub limit: u32,
    pub edit: bool,
    pub delivery: Delivery,
}

impl Request {
    /// A receiver can narrow the bytes it accepts on this one-file connection.
    pub fn encode(self) -> Result<[u8; REQUEST_BYTES], InvalidFrame> {
        if self.limit > self.delivery.byte_ceiling() {
            return Err(InvalidFrame);
        }
        let tag = self.tag();
        let mut frame = [0; REQUEST_BYTES];
        frame[..tag.len()].copy_from_slice(&tag);
        frame[tag.len()..].copy_from_slice(&self.limit.to_le_bytes());
        Ok(frame)
    }

    fn tag(self) -> [u8; BOUNDED_REQUEST.len()] {
        match (self.delivery, self.edit) {
            (Delivery::Continuous, false) => BOUNDED_REQUEST,
            (Delivery::Continuous, true) => EDIT_REQUEST,
            (Delivery::Windowed, false) => WINDOWED_REQUEST,
            (Delivery::Windowed, true) => WINDOWED_EDIT_REQUEST,
            (Delivery::PolledCapture, false) => POLLED_REQUEST,
            (Delivery::PolledCapture, true) if self.limit > MAX_SHARED_SNAPSHOT_BYTES => {
                EXTENDED_EDIT_REQUEST
            }
            (Delivery::PolledCapture, true) => POLLED_EDIT_REQUEST,
        }
    }

    pub fn decode(frame: &[u8]) -> Result<Self, InvalidFrame> {
        if frame == REQUEST {
            return Ok(Self {
                limit: MAX_SHARED_SNAPSHOT_BYTES,
                edit: false,
                delivery: Delivery::Continuous,
            });
        }
        let (tag, body) = frame
            .split_at_checked(BOUNDED_REQUEST.len())
            .ok_or(InvalidFrame)?;
        let tag: [u8; BOUNDED_REQUEST.len()] = tag.try_into().map_err(|_| InvalidFrame)?;
        let (delivery, edit) = request_kind(tag).ok_or(InvalidFrame)?;
        let limit = u32::from_le_bytes(body.try_into().map_err(|_| InvalidFrame)?);
        let request = Self {
            limit,
            edit,
            delivery,
        };
        if limit > delivery.byte_ceiling() || request.tag() != tag {
            return Err(InvalidFrame);
        }
        Ok(request)
    }
}

pub fn has_byte_limit(prefix: [u8; BOUNDED_REQUEST.len()]) -> bool {
    request_kind(prefix).is_some()
}

fn request_kind(prefix: [u8; BOUNDED_REQUEST.len()]) -> Option<(Delivery, bool)> {
    Some(match prefix {
        BOUNDED_REQUEST => (Delivery::Continuous, false),
        EDIT_REQUEST => (Delivery::Continuous, true),
        WINDOWED_REQUEST => (Delivery::Windowed, false),
        WINDOWED_EDIT_REQUEST => (Delivery::Windowed, true),
        POLLED_REQUEST => (Delivery::PolledCapture, false),
        POLLED_EDIT_REQUEST | EXTENDED_EDIT_REQUEST => (Delivery::PolledCapture, true),
        _ => return None,
    })
}

/// This field follows a ready header only when the request asks to edit.
pub const EDIT_LIMIT_BYTES: usize = 4;

pub fn encode_edit_limit(
    metadata: Metadata,
    limit: u32,
) -> Result<[u8; EDIT_LIMIT_BYTES], InvalidFrame> {
    if !(metadata.length..=MAX_EXTENDED_SHARED_BYTES).contains(&limit) {
        return Err(InvalidFrame);
    }
    Ok(limit.to_le_bytes())
}

pub fn decode_edit_limit(
    metadata: Metadata,
    frame: [u8; EDIT_LIMIT_BYTES],
    requested_limit: u32,
) -> Result<u32, InvalidFrame> {
    let limit = u32::from_le_bytes(frame);
    encode_edit_limit(metadata, limit)?;
    if limit > requested_limit {
        return Err(InvalidFrame);
    }
    Ok(limit)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Metadata {
    pub version: VersionId,
    pub length: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Reply {
    CapturePending,
    Ready(Metadata),
    TooLarge,
    IntegrityFailed,
    Revoked,
}

impl Reply {
    pub fn encode(self) -> Result<[u8; METADATA_BYTES], InvalidFrame> {
        let tag = match self {
            Self::CapturePending => CAPTURE_PENDING,
            Self::Ready(metadata) => return metadata.encode(),
            Self::TooLarge => TOO_LARGE,
            Self::IntegrityFailed => INTEGRITY_FAILED,
            Self::Revoked => REVOKED,
        };
        let mut frame = [0; METADATA_BYTES];
        frame[..6].copy_from_slice(tag);
        Ok(frame)
    }

    pub fn decode(frame: &[u8]) -> Result<Self, InvalidFrame> {
        let frame: &[u8; METADATA_BYTES] = frame.try_into().map_err(|_| InvalidFrame)?;
        if frame[6..].iter().all(|&byte| byte == 0) {
            match &frame[..6] {
                tag if tag == CAPTURE_PENDING => return Ok(Self::CapturePending),
                tag if tag == TOO_LARGE => return Ok(Self::TooLarge),
                tag if tag == INTEGRITY_FAILED => return Ok(Self::IntegrityFailed),
                tag if tag == REVOKED => return Ok(Self::Revoked),
                _ => {}
            }
        }
        Metadata::decode(frame).map(Self::Ready)
    }
}

impl Metadata {
    pub fn encode(self) -> Result<[u8; METADATA_BYTES], InvalidFrame> {
        if self.version.0 == [0; 16] || self.length > MAX_EXTENDED_SHARED_BYTES {
            return Err(InvalidFrame);
        }
        let mut frame = [0; METADATA_BYTES];
        frame[..6].copy_from_slice(METADATA);
        frame[6..22].copy_from_slice(&self.version.0);
        frame[22..].copy_from_slice(&self.length.to_le_bytes());
        Ok(frame)
    }

    pub fn decode(frame: &[u8]) -> Result<Self, InvalidFrame> {
        let frame: &[u8; METADATA_BYTES] = frame.try_into().map_err(|_| InvalidFrame)?;
        if &frame[..6] != METADATA {
            return Err(InvalidFrame);
        }
        let version = VersionId(frame[6..22].try_into().map_err(|_| InvalidFrame)?);
        let length = u32::from_le_bytes(frame[22..].try_into().map_err(|_| InvalidFrame)?);
        if version.0 == [0; 16] || length > MAX_EXTENDED_SHARED_BYTES {
            return Err(InvalidFrame);
        }
        Ok(Self { version, length })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests_only_narrow_the_transfer_ceiling() {
        assert_eq!(
            Request::decode(&REQUEST),
            Ok(Request {
                limit: MAX_SHARED_SNAPSHOT_BYTES,
                edit: false,
                delivery: Delivery::Continuous,
            })
        );
        for delivery in [
            Delivery::Continuous,
            Delivery::Windowed,
            Delivery::PolledCapture,
        ] {
            for edit in [false, true] {
                let request = Request {
                    limit: 128,
                    edit,
                    delivery,
                };
                let bytes = request.encode().unwrap();
                assert_eq!(Request::decode(&bytes), Ok(request));
                assert_eq!(
                    Request::decode(&bytes[..bytes.len() - 1]),
                    Err(InvalidFrame)
                );
                let mut oversized = bytes;
                let ceiling = delivery.byte_ceiling();
                let at_ceiling = Request {
                    limit: ceiling,
                    ..request
                };
                assert_eq!(
                    Request::decode(&at_ceiling.encode().unwrap()),
                    Ok(at_ceiling)
                );
                oversized[BOUNDED_REQUEST.len()..].copy_from_slice(&(ceiling + 1).to_le_bytes());
                assert_eq!(Request::decode(&oversized), Err(InvalidFrame));
            }
        }
    }

    #[test]
    fn only_polled_requests_allow_extended_files() {
        for delivery in [
            Delivery::Continuous,
            Delivery::Windowed,
            Delivery::PolledCapture,
        ] {
            for edit in [false, true] {
                let request = Request {
                    delivery,
                    edit,
                    limit: MAX_SHARED_SNAPSHOT_BYTES + 1,
                };
                assert_eq!(
                    request.encode().is_ok(),
                    delivery == Delivery::PolledCapture
                );
            }
        }
    }

    #[test]
    fn extended_edits_require_the_extended_request_tag() {
        let legacy = Request {
            delivery: Delivery::PolledCapture,
            edit: true,
            limit: MAX_SHARED_SNAPSHOT_BYTES,
        };
        let legacy_frame = legacy.encode().unwrap();
        assert!(legacy_frame.starts_with(&POLLED_EDIT_REQUEST));
        let extended = Request {
            limit: legacy.limit + 1,
            ..legacy
        };
        let mut frame = extended.encode().unwrap();
        assert!(frame.starts_with(&EXTENDED_EDIT_REQUEST));
        assert_eq!(Request::decode(&frame), Ok(extended));
        frame[..POLLED_EDIT_REQUEST.len()].copy_from_slice(&POLLED_EDIT_REQUEST);
        assert_eq!(Request::decode(&frame), Err(InvalidFrame));
    }

    #[test]
    fn edit_ceiling_includes_the_initial_snapshot_and_respects_the_request() {
        let metadata = Metadata {
            version: VersionId([1; 16]),
            length: 100,
        };
        assert_eq!(encode_edit_limit(metadata, 99), Err(InvalidFrame));
        let bytes = encode_edit_limit(metadata, 120).unwrap();
        assert_eq!(decode_edit_limit(metadata, bytes, 119), Err(InvalidFrame));
        assert_eq!(decode_edit_limit(metadata, bytes, 120), Ok(120));
    }

    #[test]
    fn metadata_checks_frame_role_version_and_payload_bound() {
        for length in [
            0,
            crate::document::MAX_OPEN_BYTES + 1,
            MAX_SHARED_SNAPSHOT_BYTES,
            MAX_EXTENDED_SHARED_BYTES,
        ] {
            let metadata = Metadata {
                version: VersionId([1; 16]),
                length,
            };
            let frame = metadata.encode().unwrap();
            assert_eq!(Metadata::decode(&frame), Ok(metadata));
            assert_eq!(Reply::decode(&frame), Ok(Reply::Ready(metadata)));
            assert_eq!(Metadata::decode(&frame[..25]), Err(InvalidFrame));
            assert_eq!(
                Metadata::decode(&[frame.as_slice(), &[0]].concat()),
                Err(InvalidFrame)
            );
            let mut invalid = frame;
            invalid[22..].copy_from_slice(&(MAX_EXTENDED_SHARED_BYTES + 1).to_le_bytes());
            assert_eq!(Metadata::decode(&invalid), Err(InvalidFrame));
            invalid = frame;
            invalid[6..22].fill(0);
            assert_eq!(Metadata::decode(&invalid), Err(InvalidFrame));
            invalid = frame;
            invalid[..6].copy_from_slice(&REQUEST);
            assert_eq!(Metadata::decode(&invalid), Err(InvalidFrame));
        }
        for outcome in [
            Reply::TooLarge,
            Reply::IntegrityFailed,
            Reply::CapturePending,
            Reply::Revoked,
        ] {
            let mut refusal = outcome.encode().unwrap();
            assert_eq!(Reply::decode(&refusal), Ok(outcome));
            assert_eq!(Metadata::decode(&refusal), Err(InvalidFrame));
            assert_eq!(
                Reply::decode(&refusal[..METADATA_BYTES - 1]),
                Err(InvalidFrame)
            );
            refusal[METADATA_BYTES - 1] = 1;
            assert_eq!(Reply::decode(&refusal), Err(InvalidFrame));
        }
    }
}
