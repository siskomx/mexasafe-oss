//! Bounded transfers over an authenticated, bound document connection.

use std::{
    io::{self, Read, Write},
    time::Instant,
};

use zeroize::Zeroizing;

use crate::{RequestId, SessionId, VersionId};

use super::{
    Command, Failure, Handoff, MAX_CONTENT_BYTES, MAX_SAVE_UPLOAD_BYTES, MAX_SNAPSHOT_BYTES,
    Request, Response, Success,
};

/// The installed adapter uses the launcher-bound Windows client. A channel
/// must correlate each validated reply with its request before consuming it.
pub trait Channel {
    type Error;

    fn call<T>(
        &mut self,
        request: &Request<'_>,
        deadline: Instant,
        consume: impl FnOnce(Response<'_>) -> T,
    ) -> Result<T, Self::Error>;
}

#[derive(Debug)]
pub enum Error<E> {
    Transport(E),
    Refused(Failure),
    Local(io::Error),
    Entropy(getrandom::Error),
    InvalidReply,
    /// The commit request may have reached storage. Reopen to verify the version.
    CommitUnconfirmed(Option<E>),
    /// The broker may have queued the request. Avoid an automatic retry.
    HandoffUnconfirmed(Option<E>),
}

pub struct Snapshot {
    pub name: Zeroizing<String>,
    pub version: VersionId,
    pub editable: bool,
    pub length: u32,
}

pub struct Transfer<'a, C, D> {
    channel: &'a mut C,
    session: SessionId,
    deadline: D,
}

impl<'a, C: Channel, D: Fn() -> Instant> Transfer<'a, C, D> {
    /// Supply an absolute deadline for each message. Return the same instant
    /// each time to enforce an overall deadline across the transfer.
    pub fn new(channel: &'a mut C, session: SessionId, deadline: D) -> Self {
        Self {
            channel,
            session,
            deadline,
        }
    }

    /// Stream a complete version to a private stage. The stage must remain
    /// inaccessible to the app until this returns success and discard partial
    /// output on drop. The callback should honor cancellation and its own I/O
    /// deadline. It must not publish the stage when called with metadata.
    pub fn open<S: Write>(
        &mut self,
        limit: u32,
        mut check: impl FnMut() -> io::Result<()>,
        prepare: impl FnOnce(&Snapshot) -> io::Result<S>,
    ) -> Result<(Snapshot, S), Error<C::Error>> {
        if limit > MAX_SNAPSHOT_BYTES {
            return Err(Error::Refused(Failure::TooLarge));
        }
        self.check(&mut check)?;
        let snapshot = self.exchange(Command::BeginOpen { limit }, |success| match success {
            Success::OpenSnapshot {
                version,
                editable,
                name,
                length,
            } if length <= limit => Ok(Snapshot {
                name: Zeroizing::new(name.to_owned()),
                version,
                editable,
                length,
            }),
            _ => Err(Error::InvalidReply),
        })?;
        self.check(&mut check)?;
        let mut stage = prepare(&snapshot).map_err(Error::Local)?;
        let mut offset = 0;
        while offset < snapshot.length {
            self.check(&mut check)?;
            let length = (snapshot.length - offset).min(MAX_CONTENT_BYTES as u32);
            self.exchange(
                Command::ReadOpen {
                    version: snapshot.version,
                    offset,
                    length,
                },
                |success| match success {
                    Success::OpenChunk {
                        version,
                        offset: start,
                        bytes,
                    } if version == snapshot.version
                        && start == offset
                        && bytes.len() == length as usize =>
                    {
                        check().map_err(Error::Local)?;
                        stage.write_all(bytes).map_err(Error::Local)
                    }
                    _ => Err(Error::InvalidReply),
                },
            )?;
            offset += length;
        }
        self.check(&mut check)?;
        stage.flush().map_err(Error::Local)?;
        self.check(&mut check)?;
        Ok((snapshot, stage))
    }

    /// Upload exactly the declared length from a trusted reader. The caller
    /// bounds blocking reads. A precommit error attempts to cancel the upload.
    pub fn save(
        &mut self,
        expected: VersionId,
        length: u32,
        mut source: impl Read,
        mut check: impl FnMut() -> io::Result<()>,
    ) -> Result<VersionId, Error<C::Error>> {
        if length > MAX_SAVE_UPLOAD_BYTES {
            return Err(Error::Refused(Failure::TooLarge));
        }
        self.check(&mut check)?;
        let transfer =
            self.exchange(
                Command::BeginSave { expected, length },
                |success| match success {
                    Success::SaveProgress {
                        transfer,
                        received: 0,
                    } => Ok(transfer),
                    _ => Err(Error::InvalidReply),
                },
            )?;
        let upload = (|| {
            let mut buffer = Zeroizing::new(vec![0; MAX_CONTENT_BYTES]);
            let mut offset = 0;
            while offset < length {
                self.check(&mut check)?;
                let count = (length - offset).min(MAX_CONTENT_BYTES as u32);
                let bytes = &mut buffer[..count as usize];
                source.read_exact(bytes).map_err(Error::Local)?;
                self.check(&mut check)?;
                let next = offset + count;
                self.exchange(
                    Command::SaveChunk {
                        transfer,
                        offset,
                        bytes,
                    },
                    |success| match success {
                        Success::SaveProgress {
                            transfer: token,
                            received,
                        } if token == transfer && received == next => Ok(()),
                        _ => Err(Error::InvalidReply),
                    },
                )?;
                offset = next;
            }
            self.check(&mut check)?;
            match source.read_exact(&mut buffer[..1]) {
                Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => (),
                Err(error) => return Err(Error::Local(error)),
                Ok(()) => return Err(Error::Local(io::ErrorKind::InvalidData.into())),
            }
            self.check(&mut check)?;
            self.request(Command::CommitSave { transfer })
        })();
        let request = match upload {
            Ok(request) => request,
            Err(error) => {
                if Instant::now() < (self.deadline)() {
                    let _ = self.exchange(Command::CancelSave { transfer }, |_| Ok(()));
                }
                return Err(error);
            }
        };
        self.channel
            .call(&request, (self.deadline)(), |reply| match reply.outcome {
                Ok(Success::Saved { version }) if version.0 != [0; 16] && version != expected => {
                    Ok(version)
                }
                Err(Failure::SaveOutcomeUnknown) => Err(Error::CommitUnconfirmed(None)),
                Err(failure) => Err(Error::Refused(failure)),
                Ok(_) => Err(Error::CommitUnconfirmed(None)),
            })
            .map_err(|error| Error::CommitUnconfirmed(Some(error)))?
    }

    /// Submit a handoff for the exact version known to this adapter. Success
    /// acknowledges intake. The recipient still needs its own approval.
    pub fn handoff(&mut self, handoff: Handoff) -> Result<(), Error<C::Error>> {
        if super::require_handoff(handoff).is_err() {
            return Err(Error::Local(io::ErrorKind::InvalidInput.into()));
        }
        let deadline = (self.deadline)();
        if Instant::now() >= deadline {
            return Err(Error::Local(io::ErrorKind::TimedOut.into()));
        }
        let request = self.request(Command::Handoff(handoff))?;
        self.channel
            .call(&request, deadline, |reply| match reply.outcome {
                Ok(Success::HandoffSubmitted) => Ok(()),
                Err(failure) => Err(Error::Refused(failure)),
                Ok(_) => Err(Error::HandoffUnconfirmed(None)),
            })
            .map_err(|error| Error::HandoffUnconfirmed(Some(error)))?
    }

    fn check(&self, check: &mut impl FnMut() -> io::Result<()>) -> Result<(), Error<C::Error>> {
        check().map_err(Error::Local)?;
        if Instant::now() >= (self.deadline)() {
            return Err(Error::Local(io::ErrorKind::TimedOut.into()));
        }
        Ok(())
    }

    fn request<'command>(
        &self,
        command: Command<'command>,
    ) -> Result<Request<'command>, Error<C::Error>> {
        let mut id = [0; 16];
        getrandom::fill(&mut id).map_err(Error::Entropy)?;
        Ok(Request {
            id: RequestId(id),
            session: self.session,
            command,
        })
    }

    fn exchange<T>(
        &mut self,
        command: Command<'_>,
        consume: impl FnOnce(Success<'_>) -> Result<T, Error<C::Error>>,
    ) -> Result<T, Error<C::Error>> {
        let request = self.request(command)?;
        self.channel
            .call(&request, (self.deadline)(), |reply| {
                consume(reply.outcome.map_err(Error::Refused)?)
            })
            .map_err(Error::Transport)?
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{cell::Cell, time::Duration};

    const SESSION: SessionId = SessionId([1; 16]);
    const BASE: VersionId = VersionId([2; 16]);
    const SAVED: VersionId = VersionId([3; 16]);
    const TOKEN: RequestId = RequestId([4; 16]);

    #[derive(Default)]
    struct Fixture {
        content: Vec<u8>,
        uploaded: Vec<u8>,
        read: usize,
        expected_upload: Option<u32>,
        commits: usize,
        cancels: usize,
        lose_commit: bool,
        deny_read: bool,
        commit_failure: Option<Failure>,
        returned_version: Option<VersionId>,
        handoff: Option<Handoff>,
        lose_handoff: bool,
    }

    impl Channel for Fixture {
        type Error = &'static str;

        fn call<T>(
            &mut self,
            request: &Request<'_>,
            deadline: Instant,
            consume: impl FnOnce(Response<'_>) -> T,
        ) -> Result<T, Self::Error> {
            assert_eq!(request.session, SESSION);
            assert!(deadline > Instant::now());
            let mut frame = vec![0; super::super::MAX_RESPONSE_BYTES];
            let length = super::super::encode_request(request, &mut frame).unwrap();
            let decoded = super::super::decode_request(&frame[..length]).unwrap();
            let outcome = match decoded.command {
                Command::BeginOpen { limit } => {
                    assert!(self.content.len() <= limit as usize);
                    Ok(Success::OpenSnapshot {
                        version: BASE,
                        editable: true,
                        name: "sample.unknownformat",
                        length: self.content.len() as u32,
                    })
                }
                Command::ReadOpen {
                    version,
                    offset,
                    length,
                } => {
                    assert_eq!((version, offset as usize), (BASE, self.read));
                    if self.deny_read {
                        Err(Failure::AccessDenied)
                    } else {
                        let start = self.read;
                        self.read += length as usize;
                        Ok(Success::OpenChunk {
                            version,
                            offset,
                            bytes: &self.content[start..self.read],
                        })
                    }
                }
                Command::BeginSave { expected, length } => {
                    assert_eq!(expected, BASE);
                    self.expected_upload = Some(length);
                    Ok(Success::SaveProgress {
                        transfer: TOKEN,
                        received: 0,
                    })
                }
                Command::SaveChunk {
                    transfer,
                    offset,
                    bytes,
                } => {
                    assert_eq!((transfer, offset as usize), (TOKEN, self.uploaded.len()));
                    self.uploaded.extend_from_slice(bytes);
                    Ok(Success::SaveProgress {
                        transfer,
                        received: self.uploaded.len() as u32,
                    })
                }
                Command::CommitSave { transfer } => {
                    assert_eq!(transfer, TOKEN);
                    assert_eq!(self.expected_upload, Some(self.uploaded.len() as u32));
                    self.commits += 1;
                    if self.lose_commit {
                        return Err("commit reply lost");
                    }
                    self.commit_failure.map_or(
                        Ok(Success::Saved {
                            version: self.returned_version.unwrap_or(SAVED),
                        }),
                        Err,
                    )
                }
                Command::CancelSave { transfer } => {
                    assert_eq!(transfer, TOKEN);
                    self.cancels += 1;
                    Ok(Success::SaveDiscarded)
                }
                Command::Handoff(handoff) => {
                    self.handoff = Some(handoff);
                    if self.lose_handoff {
                        return Err("handoff reply lost");
                    }
                    Ok(Success::HandoffSubmitted)
                }
                _ => panic!("unexpected transfer request"),
            };
            let length = super::super::encode_response(
                &Response {
                    id: request.id,
                    outcome,
                },
                &mut frame,
            )
            .unwrap();
            Ok(consume(
                super::super::decode_response(request, &frame[..length]).unwrap(),
            ))
        }
    }

    fn deadline() -> Instant {
        Instant::now() + Duration::from_secs(5)
    }

    #[test]
    fn handoff_uses_the_confirmed_version_and_reports_a_lost_receipt() {
        let request = Handoff {
            version: SAVED,
            recipient: crate::ProfileId([5; 16]),
            mode: crate::broker::Mode::View,
        };
        let mut channel = Fixture::default();
        let mut transfer = Transfer::new(&mut channel, SESSION, deadline);
        let invalid = Handoff {
            version: VersionId([0; 16]),
            ..request
        };
        assert!(matches!(transfer.handoff(invalid), Err(Error::Local(_))));
        assert_eq!(channel.handoff, None);
        Transfer::new(&mut channel, SESSION, deadline)
            .handoff(request)
            .unwrap();
        assert_eq!(channel.handoff, Some(request));

        channel.lose_handoff = true;
        assert!(matches!(
            Transfer::new(&mut channel, SESSION, deadline).handoff(request),
            Err(Error::HandoffUnconfirmed(Some("handoff reply lost")))
        ));
    }

    #[test]
    fn open_and_save_stream_exact_opaque_bytes_in_bounded_frames() {
        let contents: Vec<_> = (0..MAX_CONTENT_BYTES * 2 + 1)
            .map(|index| (index % 251) as u8)
            .collect();
        let mut channel = Fixture {
            content: contents.clone(),
            ..Default::default()
        };
        let mut transfer = Transfer::new(&mut channel, SESSION, deadline);
        let (meta, output) = transfer
            .open(MAX_SNAPSHOT_BYTES, || Ok(()), |_| Ok(Vec::new()))
            .unwrap();
        assert_eq!(meta.name.as_str(), "sample.unknownformat");
        assert_eq!(meta.version, BASE);
        assert!(meta.editable);
        assert_eq!(output, contents);
        assert_eq!(
            transfer
                .save(BASE, output.len() as u32, output.as_slice(), || Ok(()))
                .unwrap(),
            SAVED,
        );
        assert_eq!(channel.uploaded, contents);
        assert_eq!((channel.commits, channel.cancels), (1, 0));
    }

    #[test]
    fn incorrect_source_lengths_cancel_before_commit() {
        for length in [1, 3] {
            let mut channel = Fixture::default();
            let result = Transfer::new(&mut channel, SESSION, deadline).save(
                BASE,
                length,
                b"ab".as_slice(),
                || Ok(()),
            );
            assert!(matches!(result, Err(Error::Local(_))));
            assert_eq!((channel.commits, channel.cancels), (0, 1));
        }
    }

    #[test]
    fn save_reports_lost_and_unconfirmed_commits_without_canceling() {
        for mut channel in [
            Fixture {
                lose_commit: true,
                ..Default::default()
            },
            Fixture {
                commit_failure: Some(Failure::SaveOutcomeUnknown),
                ..Default::default()
            },
            Fixture {
                returned_version: Some(BASE),
                ..Default::default()
            },
            Fixture {
                returned_version: Some(VersionId([0; 16])),
                ..Default::default()
            },
        ] {
            let result = Transfer::new(&mut channel, SESSION, deadline).save(
                BASE,
                0,
                io::empty(),
                || Ok(()),
            );
            assert!(matches!(result, Err(Error::CommitUnconfirmed(_))));
            assert_eq!((channel.commits, channel.cancels), (1, 0));
        }
    }

    #[test]
    fn denied_open_drops_the_private_stage() {
        struct Stage<'a>(&'a Cell<bool>);
        impl Write for Stage<'_> {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                panic!("denied content")
            }
            fn flush(&mut self) -> io::Result<()> {
                panic!("denied stage")
            }
        }
        impl Drop for Stage<'_> {
            fn drop(&mut self) {
                self.0.set(true);
            }
        }
        let dropped = Cell::new(false);
        let mut channel = Fixture {
            content: vec![1],
            deny_read: true,
            ..Default::default()
        };
        let result = Transfer::new(&mut channel, SESSION, deadline).open(
            1,
            || Ok(()),
            |_| Ok(Stage(&dropped)),
        );
        assert!(matches!(result, Err(Error::Refused(Failure::AccessDenied))));
        assert!(dropped.get());
    }
}
