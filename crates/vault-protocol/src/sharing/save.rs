//! Admission for a version-bound upload on the current shared connection.

use crate::{RequestId, VersionId};

use super::snapshot::{MAX_EXTENDED_SHARED_BYTES, WINDOW_BYTES};

pub const BEGIN: [u8; 6] = *b"MXSW\x01\x01";
const RESPONSE: [u8; 6] = *b"MXSW\x01\x02";
pub const CHUNK: [u8; 6] = *b"MXSW\x01\x03";
pub const COMMIT: [u8; 6] = *b"MXSW\x01\x04";
pub const CANCEL: [u8; 6] = *b"MXSW\x01\x05";
const OUTCOME: [u8; 6] = *b"MXSW\x01\x06";
pub const COMMIT_WITH_POLLING: [u8; 6] = *b"MXSW\x01\x07";
pub const COMMIT_POLL: [u8; 6] = *b"MXSW\x01\x08";
pub const WINDOW_CHUNK: [u8; 6] = *b"MXSW\x01\x09";
pub const MAX_SAVE_WINDOW_BYTES: u32 = WINDOW_BYTES as u32;
pub const SAVE_TIMEOUT_MS: u64 = 45_000;
pub const BEGIN_BYTES: usize = BEGIN.len() + 16 + 16 + 4;
pub const REPLY_BYTES: usize = RESPONSE.len() + 16 + 1;
pub const STEP_BYTES: usize = BEGIN.len() + 16 + 4 + 4;
pub const OUTCOME_BYTES: usize = OUTCOME.len() + 16 + 1 + 16;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InvalidFrame;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Begin {
    pub id: RequestId,
    pub base: VersionId,
    pub length: u32,
}

impl Begin {
    pub fn encode(self) -> Result<[u8; BEGIN_BYTES], InvalidFrame> {
        if self.id.0 == [0; 16] || self.base.0 == [0; 16] || self.length > MAX_EXTENDED_SHARED_BYTES
        {
            return Err(InvalidFrame);
        }
        let mut frame = [0; BEGIN_BYTES];
        frame[..6].copy_from_slice(&BEGIN);
        frame[6..22].copy_from_slice(&self.id.0);
        frame[22..38].copy_from_slice(&self.base.0);
        frame[38..].copy_from_slice(&self.length.to_le_bytes());
        Ok(frame)
    }

    pub fn decode(frame: &[u8]) -> Result<Self, InvalidFrame> {
        let frame: &[u8; BEGIN_BYTES] = frame.try_into().map_err(|_| InvalidFrame)?;
        if frame[..6] != BEGIN {
            return Err(InvalidFrame);
        }
        let request = Self {
            id: RequestId(frame[6..22].try_into().map_err(|_| InvalidFrame)?),
            base: VersionId(frame[22..38].try_into().map_err(|_| InvalidFrame)?),
            length: u32::from_le_bytes(frame[38..].try_into().map_err(|_| InvalidFrame)?),
        };
        request.encode()?;
        Ok(request)
    }

    pub fn encode_reply(self, reply: Admission) -> [u8; REPLY_BYTES] {
        let mut frame = [0; REPLY_BYTES];
        frame[..6].copy_from_slice(&RESPONSE);
        frame[6..22].copy_from_slice(&self.id.0);
        frame[22] = match reply {
            Admission::Denied => 1,
            Admission::VersionChanged => 2,
            Admission::Unavailable => 3,
            Admission::Ready => 4,
            Admission::TooLarge => 5,
        };
        frame
    }

    pub fn decode_reply(self, frame: &[u8]) -> Result<Admission, InvalidFrame> {
        let frame: &[u8; REPLY_BYTES] = frame.try_into().map_err(|_| InvalidFrame)?;
        if frame[..6] != RESPONSE || frame[6..22] != self.id.0 || self.id.0 == [0; 16] {
            return Err(InvalidFrame);
        }
        match frame[22] {
            1 => Ok(Admission::Denied),
            2 => Ok(Admission::VersionChanged),
            3 => Ok(Admission::Unavailable),
            4 => Ok(Admission::Ready),
            5 => Ok(Admission::TooLarge),
            _ => Err(InvalidFrame),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Admission {
    Denied,
    VersionChanged,
    Unavailable,
    Ready,
    TooLarge,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Step {
    Chunk { offset: u32, length: u32 },
    Commit,
    CommitWithPolling,
    CommitPoll,
    Cancel,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Continue {
    pub id: RequestId,
    pub step: Step,
}

impl Continue {
    pub fn encode(self) -> Result<[u8; STEP_BYTES], InvalidFrame> {
        if self.id.0 == [0; 16] {
            return Err(InvalidFrame);
        }
        let (prefix, offset, length) = match self.step {
            Step::Chunk { offset, length }
                if (1..=MAX_SAVE_WINDOW_BYTES).contains(&length)
                    && offset
                        .checked_add(length)
                        .is_some_and(|end| end <= MAX_EXTENDED_SHARED_BYTES) =>
            {
                let prefix = if length <= crate::document::MAX_CONTENT_BYTES as u32 {
                    CHUNK
                } else {
                    WINDOW_CHUNK
                };
                (prefix, offset, length)
            }
            Step::Chunk { .. } => return Err(InvalidFrame),
            Step::Commit => (COMMIT, 0, 0),
            Step::CommitWithPolling => (COMMIT_WITH_POLLING, 0, 0),
            Step::CommitPoll => (COMMIT_POLL, 0, 0),
            Step::Cancel => (CANCEL, 0, 0),
        };
        let mut frame = [0; STEP_BYTES];
        frame[..6].copy_from_slice(&prefix);
        frame[6..22].copy_from_slice(&self.id.0);
        frame[22..26].copy_from_slice(&offset.to_le_bytes());
        frame[26..].copy_from_slice(&length.to_le_bytes());
        Ok(frame)
    }

    pub fn decode(frame: &[u8]) -> Result<Self, InvalidFrame> {
        let frame: &[u8; STEP_BYTES] = frame.try_into().map_err(|_| InvalidFrame)?;
        let offset = u32::from_le_bytes(frame[22..26].try_into().map_err(|_| InvalidFrame)?);
        let length = u32::from_le_bytes(frame[26..].try_into().map_err(|_| InvalidFrame)?);
        let prefix: [u8; 6] = frame[..6].try_into().map_err(|_| InvalidFrame)?;
        let step = match prefix {
            CHUNK | WINDOW_CHUNK => Step::Chunk { offset, length },
            COMMIT if offset == 0 && length == 0 => Step::Commit,
            COMMIT_WITH_POLLING if offset == 0 && length == 0 => Step::CommitWithPolling,
            COMMIT_POLL if offset == 0 && length == 0 => Step::CommitPoll,
            CANCEL if offset == 0 && length == 0 => Step::Cancel,
            _ => return Err(InvalidFrame),
        };
        let command = Self {
            id: RequestId(frame[6..22].try_into().map_err(|_| InvalidFrame)?),
            step,
        };
        if command.encode()? != *frame {
            return Err(InvalidFrame);
        }
        Ok(command)
    }

    pub fn encode_reply(self, outcome: Outcome) -> Result<[u8; OUTCOME_BYTES], InvalidFrame> {
        let mut frame = [0; OUTCOME_BYTES];
        frame[..6].copy_from_slice(&OUTCOME);
        frame[6..22].copy_from_slice(&self.id.0);
        frame[22] = match (self.step, outcome) {
            (Step::Chunk { offset, length }, Outcome::Staged(received))
                if offset.checked_add(length) == Some(received) =>
            {
                frame[23..27].copy_from_slice(&received.to_le_bytes());
                1
            }
            (
                Step::Commit | Step::CommitWithPolling | Step::CommitPoll,
                Outcome::Saved(version),
            ) if version.0 != [0; 16] => {
                frame[23..].copy_from_slice(&version.0);
                2
            }
            (Step::Cancel, Outcome::Canceled) => 3,
            (
                Step::Commit | Step::CommitWithPolling | Step::CommitPoll,
                Outcome::VersionChanged,
            ) => 4,
            (Step::Commit | Step::CommitWithPolling | Step::CommitPoll, Outcome::Busy) => 5,
            (Step::Commit | Step::CommitWithPolling | Step::CommitPoll, Outcome::Unconfirmed) => 6,
            (_, Outcome::Rejected) => 7,
            (Step::CommitWithPolling | Step::CommitPoll, Outcome::Pending) => 8,
            _ => return Err(InvalidFrame),
        };
        self.encode()?;
        Ok(frame)
    }

    pub fn decode_reply(self, frame: &[u8]) -> Result<Outcome, InvalidFrame> {
        let frame: &[u8; OUTCOME_BYTES] = frame.try_into().map_err(|_| InvalidFrame)?;
        let outcome = match frame[22] {
            1 => Outcome::Staged(u32::from_le_bytes(
                frame[23..27].try_into().map_err(|_| InvalidFrame)?,
            )),
            2 => Outcome::Saved(VersionId(frame[23..].try_into().map_err(|_| InvalidFrame)?)),
            3 => Outcome::Canceled,
            4 => Outcome::VersionChanged,
            5 => Outcome::Busy,
            6 => Outcome::Unconfirmed,
            7 => Outcome::Rejected,
            8 => Outcome::Pending,
            _ => return Err(InvalidFrame),
        };
        if self.encode_reply(outcome)? != *frame {
            return Err(InvalidFrame);
        }
        Ok(outcome)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Outcome {
    Pending,
    Staged(u32),
    Saved(VersionId),
    Canceled,
    VersionChanged,
    Busy,
    Unconfirmed,
    Rejected,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extended_chunks_use_separate_frames_and_bounded_offsets() {
        let request = Continue {
            id: RequestId([1; 16]),
            step: Step::Chunk {
                offset: MAX_EXTENDED_SHARED_BYTES - MAX_SAVE_WINDOW_BYTES,
                length: MAX_SAVE_WINDOW_BYTES,
            },
        };
        let mut frame = request.encode().unwrap();
        assert!(frame.starts_with(&WINDOW_CHUNK));
        assert_eq!(Continue::decode(&frame), Ok(request));
        frame[..CHUNK.len()].copy_from_slice(&CHUNK);
        assert_eq!(Continue::decode(&frame), Err(InvalidFrame));
        let past_ceiling = Continue {
            step: Step::Chunk {
                offset: MAX_EXTENDED_SHARED_BYTES,
                length: 1,
            },
            ..request
        };
        assert_eq!(past_ceiling.encode(), Err(InvalidFrame));
    }

    #[test]
    fn commit_polling_replies_are_bound_to_the_upload() {
        let commit = Continue {
            id: RequestId([1; 16]),
            step: Step::CommitWithPolling,
        };
        let poll = Continue {
            step: Step::CommitPoll,
            ..commit
        };
        for request in [commit, poll] {
            assert_eq!(Continue::decode(&request.encode().unwrap()), Ok(request));
            let pending = request.encode_reply(Outcome::Pending).unwrap();
            assert_eq!(request.decode_reply(&pending), Ok(Outcome::Pending));
            assert!(
                Continue {
                    step: Step::Commit,
                    ..request
                }
                .decode_reply(&pending)
                .is_err()
            );
            assert!(
                Continue {
                    id: RequestId([2; 16]),
                    ..request
                }
                .decode_reply(&pending)
                .is_err()
            );
            let saved = Outcome::Saved(VersionId([3; 16]));
            assert_eq!(
                request.decode_reply(&request.encode_reply(saved).unwrap()),
                Ok(saved)
            );
        }
    }

    #[test]
    fn binds_the_refusal_to_the_original_bounded_begin() {
        let request = Begin {
            id: RequestId([1; 16]),
            base: VersionId([2; 16]),
            length: MAX_EXTENDED_SHARED_BYTES,
        };
        let frame = request.encode().unwrap();
        assert_eq!(Begin::decode(&frame), Ok(request));
        assert!(Begin::decode(&frame[..frame.len() - 1]).is_err());
        assert!(
            Begin {
                length: request.length + 1,
                ..request
            }
            .encode()
            .is_err()
        );
        let frame = request.encode_reply(Admission::Denied);
        assert_eq!(request.decode_reply(&frame), Ok(Admission::Denied));
        assert_eq!(
            request.decode_reply(&request.encode_reply(Admission::TooLarge)),
            Ok(Admission::TooLarge),
        );
        assert!(
            Begin {
                id: RequestId([3; 16]),
                ..request
            }
            .decode_reply(&frame)
            .is_err()
        );
    }
}
