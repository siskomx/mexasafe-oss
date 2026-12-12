//! Open one protected read handle on the launcher-bound adapter pipe.

use crate::{RequestId, SessionId, VersionId, broker::Mode, wire};

use super::{Error, MAX_NAME_BYTES, MAX_SNAPSHOT_BYTES, assemble, take};

const OPEN: u8 = 161;
const READY: u8 = 162;
const FAILED: u8 = 163;
const OPEN_WITH_ACCESS: u8 = 224;
const READY_WITH_ACCESS: u8 = 225;
pub const REQUEST_BYTES: usize = wire::HEADER + 20;
pub const REPLY_BYTES: usize = wire::HEADER + 30 + MAX_NAME_BYTES;
/// Upper bound for opt-in local profiles delivering a staged read-only file.
pub const MAX_LOCAL_HANDLE_BYTES: u32 = 1024 * 1024 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Request {
    pub id: RequestId,
    pub session: SessionId,
    pub limit: u32,
    /// Negotiate an access report alongside the read-only handle.
    pub report_access: bool,
}

#[derive(Debug, Eq, PartialEq)]
pub struct Ready<'a> {
    pub version: VersionId,
    pub length: u32,
    pub handle: u64,
    pub name: &'a str,
    /// The service-reported session mode. Legacy replies omit this field.
    pub access: Option<Mode>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Failure {
    Denied,
    Unavailable,
    TooLarge,
}

pub fn is_request(frame: &[u8]) -> bool {
    // Storage usage shares the legacy tag and has no limit field.
    frame.len() == REQUEST_BYTES
        && matches!(
            frame.get(wire::HEADER - 1),
            Some(&OPEN) | Some(&OPEN_WITH_ACCESS)
        )
}

impl Request {
    pub fn encode(self, buffer: &mut [u8]) -> Result<usize, Error> {
        self.validate()?;
        assemble(
            self.id,
            if self.report_access {
                OPEN_WITH_ACCESS
            } else {
                OPEN
            },
            &[&self.session.0, &self.limit.to_le_bytes()],
            buffer,
        )
    }

    fn validate(self) -> Result<(), Error> {
        if self.id.0 == [0; 16] || self.session.0 == [0; 16] {
            return Err(Error::InvalidLength);
        }
        let maximum = if self.report_access {
            MAX_LOCAL_HANDLE_BYTES
        } else {
            MAX_SNAPSHOT_BYTES
        };
        if self.limit > maximum {
            return Err(Error::TooLarge);
        }
        Ok(())
    }
}

pub fn decode_request(frame: &[u8]) -> Result<Request, Error> {
    let (id, tag, mut fields) = wire::split_header(frame).map_err(Error::Wire)?;
    if !matches!(tag, OPEN | OPEN_WITH_ACCESS) {
        return Err(Error::Wire(wire::DecodeError::UnknownTag));
    }
    let request = Request {
        id,
        session: SessionId(take(&mut fields)?),
        limit: u32::from_le_bytes(take(&mut fields)?),
        report_access: tag == OPEN_WITH_ACCESS,
    };
    if !fields.is_empty() {
        return Err(Error::InvalidLength);
    }
    request.validate()?;
    Ok(request)
}

pub fn encode_reply(
    request: Request,
    result: Result<Ready<'_>, Failure>,
    buffer: &mut [u8],
) -> Result<usize, Error> {
    request.validate()?;
    match result {
        Ok(ready) => {
            ready.validate(request)?;
            let flags = match ready.access {
                Some(Mode::View) => &[1][..],
                Some(Mode::Edit) => &[2][..],
                None => &[],
            };
            assemble(
                request.id,
                if request.report_access {
                    READY_WITH_ACCESS
                } else {
                    READY
                },
                &[
                    &ready.version.0,
                    &ready.length.to_le_bytes(),
                    &ready.handle.to_le_bytes(),
                    flags,
                    &[ready.name.len() as u8],
                    ready.name.as_bytes(),
                ],
                buffer,
            )
        }
        Err(failure) => {
            let code = match failure {
                Failure::Denied => 1,
                Failure::Unavailable => 2,
                Failure::TooLarge => 3,
            };
            assemble(request.id, FAILED, &[&[code]], buffer)
        }
    }
}

pub fn decode_reply(request: Request, frame: &[u8]) -> Result<Result<Ready<'_>, Failure>, Error> {
    request.validate()?;
    let (id, tag, mut fields) = wire::split_header(frame).map_err(Error::Wire)?;
    if id != request.id {
        return Err(Error::WrongResponse);
    }
    match tag {
        READY | READY_WITH_ACCESS if (tag == READY_WITH_ACCESS) == request.report_access => {
            let version = VersionId(take(&mut fields)?);
            let length = u32::from_le_bytes(take(&mut fields)?);
            let handle = u64::from_le_bytes(take(&mut fields)?);
            let access = if request.report_access {
                Some(match take(&mut fields)? {
                    [1] => Mode::View,
                    [2] => Mode::Edit,
                    _ => return Err(Error::InvalidLength),
                })
            } else {
                None
            };
            let [name_length] = take(&mut fields)?;
            if fields.len() != usize::from(name_length) {
                return Err(Error::InvalidLength);
            }
            let name = std::str::from_utf8(fields).map_err(|_| Error::InvalidName)?;
            let ready = Ready {
                version,
                length,
                handle,
                name,
                access,
            };
            ready.validate(request)?;
            Ok(Ok(ready))
        }
        FAILED => match fields {
            [1] => Ok(Err(Failure::Denied)),
            [2] => Ok(Err(Failure::Unavailable)),
            [3] => Ok(Err(Failure::TooLarge)),
            _ => Err(Error::InvalidLength),
        },
        _ => Err(Error::WrongResponse),
    }
}

impl Ready<'_> {
    fn validate(&self, request: Request) -> Result<(), Error> {
        if self.handle == 0
            || self.handle > i64::MAX as u64
            || self.version.0 == [0; 16]
            || self.access.is_some() != request.report_access
        {
            return Err(Error::InvalidLength);
        }
        if self.length > request.limit {
            return Err(Error::TooLarge);
        }
        if self.length > MAX_SNAPSHOT_BYTES && self.access != Some(Mode::View) {
            return Err(Error::WrongResponse);
        }
        if self.name.is_empty() || self.name.len() > MAX_NAME_BYTES {
            return Err(Error::InvalidName);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extended_handle_requires_a_view_access_report() {
        let request = Request {
            id: RequestId([1; 16]),
            session: SessionId([2; 16]),
            limit: MAX_LOCAL_HANDLE_BYTES,
            report_access: true,
        };
        let mut frame = [0; REPLY_BYTES];
        let used = request.encode(&mut frame).unwrap();
        assert_eq!(decode_request(&frame[..used]), Ok(request));
        let ready = Ready {
            version: VersionId([3; 16]),
            handle: 12,
            length: request.limit,
            name: "extensionless",
            access: Some(Mode::View),
        };
        assert_eq!(
            encode_reply(
                request,
                Ok(Ready {
                    access: Some(Mode::Edit),
                    ..ready
                }),
                &mut frame
            ),
            Err(Error::WrongResponse)
        );
        let used = encode_reply(request, Ok(Ready { ..ready }), &mut frame).unwrap();
        assert_eq!(decode_reply(request, &frame[..used]), Ok(Ok(ready)));
        for invalid in [
            Request {
                report_access: false,
                ..request
            },
            Request {
                limit: MAX_LOCAL_HANDLE_BYTES + 1,
                ..request
            },
        ] {
            assert_eq!(invalid.encode(&mut frame), Err(Error::TooLarge));
        }
    }

    #[test]
    fn access_report_requires_the_distinct_request_and_a_valid_mode() {
        let request = Request {
            id: RequestId([1; 16]),
            session: SessionId([2; 16]),
            limit: 5,
            report_access: true,
        };
        let mut frame = [0; REPLY_BYTES];
        let used = request.encode(&mut frame).unwrap();
        assert!(is_request(&frame[..used]));
        assert_eq!(decode_request(&frame[..used]), Ok(request));
        for mode in [Mode::View, Mode::Edit] {
            let ready = || Ready {
                version: VersionId([3; 16]),
                length: 5,
                handle: 12,
                name: "opaque.name",
                access: Some(mode),
            };
            let used = encode_reply(request, Ok(ready()), &mut frame).unwrap();
            assert_eq!(decode_reply(request, &frame[..used]), Ok(Ok(ready())));
            let legacy = Request {
                report_access: false,
                ..request
            };
            assert_eq!(
                decode_reply(legacy, &frame[..used]),
                Err(Error::WrongResponse)
            );
            frame[wire::HEADER + 28] = 0;
            assert_eq!(
                decode_reply(request, &frame[..used]),
                Err(Error::InvalidLength)
            );
        }
    }

    #[test]
    fn read_handle_reply_binds_request_and_length() {
        let request = Request {
            id: RequestId([1; 16]),
            session: SessionId([2; 16]),
            limit: 5,
            report_access: false,
        };
        let mut frame = [0; REPLY_BYTES];
        let used = request.encode(&mut frame).unwrap();
        assert_eq!(decode_request(&frame[..used]), Ok(request));
        assert!(is_request(&frame[..used]));
        let mut storage = [0; REQUEST_BYTES];
        let storage_len = super::super::encode_request(
            &super::super::Request {
                id: request.id,
                session: request.session,
                command: super::super::Command::StorageUsage,
            },
            &mut storage,
        )
        .unwrap();
        assert!(!is_request(&storage[..storage_len]));
        assert!(decode_request(&frame[..used - 1]).is_err());
        let ready = || Ready {
            version: VersionId([3; 16]),
            length: 5,
            handle: 12,
            name: "opaque.name",
            access: None,
        };
        let used = encode_reply(request, Ok(ready()), &mut frame).unwrap();
        assert_eq!(decode_reply(request, &frame[..used]), Ok(Ok(ready())));
        assert_eq!(
            decode_reply(
                Request {
                    id: RequestId([4; 16]),
                    ..request
                },
                &frame[..used]
            ),
            Err(Error::WrongResponse)
        );
        assert_eq!(
            decode_reply(
                Request {
                    limit: 4,
                    ..request
                },
                &frame[..used]
            ),
            Err(Error::TooLarge)
        );
        assert!(
            encode_reply(
                request,
                Ok(Ready {
                    handle: u64::MAX,
                    ..ready()
                }),
                &mut frame
            )
            .is_err()
        );
        let used = encode_reply(request, Err(Failure::Denied), &mut frame).unwrap();
        assert_eq!(
            decode_reply(request, &frame[..used]),
            Ok(Err(Failure::Denied))
        );
    }
}
