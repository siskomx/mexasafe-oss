//! Local requests to review a Windows application for a protected folder.

use crate::{PROTOCOL_VERSION, RequestId, VaultId, wire};

use super::{DENIED, Mode, Refusal, UNAVAILABLE, export::valid_windows_file_name};

pub(super) const REQUEST: u8 = 140;
const SUBMIT: u8 = 1;
const LIST: u8 = 2;
const ACCEPTED: u8 = 148;
const PAGE: u8 = 149;
pub const PAGE_LIMIT: usize = 6;
const LABEL_BYTES: usize = 255;
pub const MAX_CANDIDATE_BYTES: usize = 16 + 32 + 2 + 1 + LABEL_BYTES;
pub const REPLY_BYTES: usize = wire::HEADER + 2 + PAGE_LIMIT * (17 + MAX_CANDIDATE_BYTES);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Kind {
    Executable,
    Installer,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Candidate<Name> {
    pub collection: [u8; 16],
    pub digest: [u8; 32],
    pub kind: Kind,
    pub mode: Mode,
    pub name: Name,
}

impl<Name: AsRef<str>> Candidate<Name> {
    pub fn as_borrowed(&self) -> Candidate<&str> {
        Candidate {
            collection: self.collection,
            digest: self.digest,
            kind: self.kind,
            mode: self.mode,
            name: self.name.as_ref(),
        }
    }

    fn valid(&self) -> bool {
        let name = self.name.as_ref();
        let suffix = match self.kind {
            Kind::Executable => "exe",
            Kind::Installer => "msi",
        };
        self.collection != [0; 16]
            && self.digest != [0; 32]
            && name.len() <= LABEL_BYTES
            && valid_windows_file_name(name)
            && name
                .rsplit_once('.')
                .is_some_and(|(stem, ext)| !stem.is_empty() && ext.eq_ignore_ascii_case(suffix))
    }

    pub fn encode(&self, output: &mut Vec<u8>) -> Result<(), wire::DecodeError> {
        if !self.valid() {
            return Err(wire::DecodeError::InvalidLength);
        }
        let name = self.name.as_ref();
        output.extend(self.collection);
        output.extend(self.digest);
        output.push(match self.kind {
            Kind::Executable => 1,
            Kind::Installer => 2,
        });
        output.push(match self.mode {
            Mode::View => 1,
            Mode::Edit => 2,
        });
        output.push(name.len() as u8);
        output.extend(name.as_bytes());
        Ok(())
    }
}

impl<'a> Candidate<&'a str> {
    pub fn decode(frame: &mut &'a [u8]) -> Result<Self, wire::DecodeError> {
        use wire::DecodeError::InvalidLength;
        let (collection, tail) = frame.split_first_chunk::<16>().ok_or(InvalidLength)?;
        let (digest, tail) = tail.split_first_chunk::<32>().ok_or(InvalidLength)?;
        let ([kind, mode, len], tail) = tail.split_first_chunk::<3>().ok_or(InvalidLength)?;
        let (name, remaining) = tail
            .split_at_checked(usize::from(*len))
            .ok_or(InvalidLength)?;
        let name = std::str::from_utf8(name).map_err(|_| InvalidLength)?;
        let kind = match kind {
            1 => Kind::Executable,
            2 => Kind::Installer,
            _ => return Err(InvalidLength),
        };
        let mode = match mode {
            1 => Mode::View,
            2 => Mode::Edit,
            _ => return Err(InvalidLength),
        };
        let candidate = Self {
            collection: *collection,
            digest: *digest,
            kind,
            mode,
            name,
        };
        if !candidate.valid() {
            return Err(InvalidLength);
        }
        *frame = remaining;
        Ok(candidate)
    }

    pub fn into_owned(self) -> Candidate<String> {
        Candidate {
            collection: self.collection,
            digest: self.digest,
            kind: self.kind,
            mode: self.mode,
            name: self.name.to_owned(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::broker::{Command, decode_command};

    #[test]
    fn app_review_round_trip_rejects_paths_invalid_kinds_and_stale_pages() {
        let id = RequestId([1; 16]);
        let vault = VaultId([2; 16]);
        let candidate = Candidate {
            collection: [3; 16],
            digest: [4; 32],
            kind: Kind::Installer,
            mode: Mode::View,
            name: "Candidate.MSI",
        };
        let submit = Request::Submit { vault, candidate };
        let frame = submit.encode(id).unwrap();
        assert_eq!(
            decode_command(&frame),
            Ok(Command::AppReview {
                id,
                request: submit
            })
        );
        assert!(decode_command(&frame[..frame.len() - 1]).is_err());
        for name in [r"C:\Candidate.msi", "Candidate.exe"] {
            assert!(
                Request::Submit {
                    vault,
                    candidate: Candidate { name, ..candidate }
                }
                .encode(id)
                .is_err()
            );
        }
        let reply = encode_reply(id, Ok(Reply::Accepted));
        assert_eq!(submit.decode_reply(id, &reply), Ok(Ok(Reply::Accepted)));
        let later = RequestId([5; 16]);
        let reply = Reply::Page {
            entries: vec![Entry {
                ticket: later,
                state: State::Pending,
                candidate: candidate.into_owned(),
            }],
            more: false,
        };
        let frame = encode_reply(id, Ok(reply));
        assert!(
            Request::List { vault, after: None }
                .decode_reply(id, &frame)
                .is_ok()
        );
        assert!(
            Request::List {
                vault,
                after: Some(later)
            }
            .decode_reply(id, &frame)
            .is_err()
        );
        assert!(submit.decode_reply(id, &frame).is_err());
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Request<'a> {
    Submit {
        vault: VaultId,
        candidate: Candidate<&'a str>,
    },
    List {
        vault: VaultId,
        after: Option<RequestId>,
    },
}

impl<'a> Request<'a> {
    pub fn encode(self, id: RequestId) -> Result<Vec<u8>, wire::DecodeError> {
        let (tag, vault) = match self {
            Self::Submit { vault, .. } => (SUBMIT, vault),
            Self::List { vault, .. } => (LIST, vault),
        };
        if id.0 == [0; 16] || vault.0 == [0; 16] {
            return Err(wire::DecodeError::InvalidLength);
        }
        let mut frame = wire::header(PROTOCOL_VERSION, id, REQUEST).to_vec();
        frame.push(tag);
        frame.extend(vault.0);
        match self {
            Self::Submit { candidate, .. } => candidate.encode(&mut frame)?,
            Self::List { after, .. } => {
                if after.is_some_and(|after| after.0 == [0; 16]) {
                    return Err(wire::DecodeError::InvalidLength);
                }
                frame.extend(after.map_or([0; 16], |id| id.0));
            }
        }
        Ok(frame)
    }

    pub(super) fn decode(id: RequestId, payload: &'a [u8]) -> Result<Self, wire::DecodeError> {
        use wire::DecodeError::InvalidLength;
        let (tag, tail) = payload.split_first().ok_or(InvalidLength)?;
        let (vault, mut tail) = tail.split_first_chunk::<16>().ok_or(InvalidLength)?;
        if id.0 == [0; 16] || *vault == [0; 16] {
            return Err(InvalidLength);
        }
        let vault = VaultId(*vault);
        match *tag {
            SUBMIT => {
                let candidate = Candidate::decode(&mut tail)?;
                if !tail.is_empty() {
                    return Err(InvalidLength);
                }
                Ok(Self::Submit { vault, candidate })
            }
            LIST => {
                let after: [u8; 16] = tail.try_into().map_err(|_| InvalidLength)?;
                Ok(Self::List {
                    vault,
                    after: (after != [0; 16]).then_some(RequestId(after)),
                })
            }
            _ => Err(wire::DecodeError::UnknownTag),
        }
    }

    pub fn decode_reply(
        self,
        expected: RequestId,
        frame: &[u8],
    ) -> Result<Result<Reply, Refusal>, wire::DecodeError> {
        use wire::DecodeError::InvalidLength;
        let (id, tag, mut tail) = wire::split_header(frame)?;
        if id != expected || frame.len() != REPLY_BYTES {
            return Err(InvalidLength);
        }
        match (self, tag) {
            (_, DENIED) if tail.iter().all(|&b| b == 0) => Ok(Err(Refusal::Denied)),
            (_, UNAVAILABLE) if tail.iter().all(|&b| b == 0) => Ok(Err(Refusal::Unavailable)),
            (Self::Submit { .. }, ACCEPTED) if tail.iter().all(|&b| b == 0) => {
                Ok(Ok(Reply::Accepted))
            }
            (Self::List { after, .. }, PAGE) => {
                let ([count, more], remaining) =
                    tail.split_first_chunk::<2>().ok_or(InvalidLength)?;
                let (count, more) = (usize::from(*count), *more);
                if count > PAGE_LIMIT || more > 1 || (more == 1 && count != PAGE_LIMIT) {
                    return Err(InvalidLength);
                }
                tail = remaining;
                let mut entries = Vec::with_capacity(count);
                let mut previous = after.map_or([0; 16], |id| id.0);
                for _ in 0..count {
                    let (ticket, remaining) =
                        tail.split_first_chunk::<16>().ok_or(InvalidLength)?;
                    let (state, remaining) = remaining.split_first().ok_or(InvalidLength)?;
                    if *ticket <= previous {
                        return Err(InvalidLength);
                    }
                    previous = *ticket;
                    tail = remaining;
                    entries.push(Entry {
                        ticket: RequestId(*ticket),
                        state: State::decode(*state)?,
                        candidate: Candidate::decode(&mut tail)?.into_owned(),
                    });
                }
                if !tail.iter().all(|&b| b == 0) {
                    return Err(InvalidLength);
                }
                Ok(Ok(Reply::Page {
                    entries,
                    more: more == 1,
                }))
            }
            _ => Err(InvalidLength),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum State {
    Pending,
    Declined,
    Approved,
    Published,
}

impl State {
    fn encode(self) -> u8 {
        match self {
            Self::Pending => 1,
            Self::Declined => 2,
            Self::Approved => 3,
            Self::Published => 4,
        }
    }

    fn decode(value: u8) -> Result<Self, wire::DecodeError> {
        match value {
            1 => Ok(Self::Pending),
            2 => Ok(Self::Declined),
            3 => Ok(Self::Approved),
            4 => Ok(Self::Published),
            _ => Err(wire::DecodeError::InvalidLength),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Entry {
    pub ticket: RequestId,
    pub state: State,
    pub candidate: Candidate<String>,
}

#[derive(Debug, Eq, PartialEq)]
pub enum Reply {
    Accepted,
    Page { entries: Vec<Entry>, more: bool },
}

pub fn encode_reply(id: RequestId, outcome: Result<Reply, Refusal>) -> [u8; REPLY_BYTES] {
    let tag = match outcome {
        Err(Refusal::Denied) => DENIED,
        Err(Refusal::Unavailable) => UNAVAILABLE,
        Ok(Reply::Accepted) => ACCEPTED,
        Ok(Reply::Page { .. }) => PAGE,
    };
    let mut frame = wire::header(PROTOCOL_VERSION, id, tag).to_vec();
    let unavailable = || padded(&wire::header(PROTOCOL_VERSION, id, UNAVAILABLE));
    if let Ok(Reply::Page { entries, more }) = outcome {
        if entries.len() > PAGE_LIMIT || (more && entries.len() != PAGE_LIMIT) {
            return unavailable();
        }
        frame.extend([entries.len() as u8, u8::from(more)]);
        let mut previous = [0; 16];
        for entry in entries {
            if entry.ticket.0 <= previous {
                return unavailable();
            }
            previous = entry.ticket.0;
            frame.extend(entry.ticket.0);
            frame.push(entry.state.encode());
            if entry.candidate.encode(&mut frame).is_err() {
                return unavailable();
            }
        }
    }
    padded(&frame)
}

fn padded(frame: &[u8]) -> [u8; REPLY_BYTES] {
    let mut result = [0; REPLY_BYTES];
    result[..frame.len()].copy_from_slice(frame);
    result
}
