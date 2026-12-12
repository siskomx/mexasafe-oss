//! Bounded private messages between a trusted native provider and the broker.

use std::{io, str};

use vault_protocol::{
    SessionId, document::MAX_CONTENT_BYTES, document::edit_workspace::StreamInfo,
};
use windows_sys::Win32::Foundation::{
    NTSTATUS, STATUS_ACCESS_DENIED, STATUS_DEVICE_NOT_READY, STATUS_DISK_FULL, STATUS_FILE_INVALID,
    STATUS_FILE_IS_A_DIRECTORY, STATUS_FILE_TOO_LARGE, STATUS_INVALID_PARAMETER,
    STATUS_IO_DEVICE_ERROR, STATUS_NOT_A_DIRECTORY, STATUS_NOT_SUPPORTED,
    STATUS_OBJECT_NAME_COLLISION, STATUS_OBJECT_NAME_NOT_FOUND, STATUS_OBJECT_PATH_NOT_FOUND,
    STATUS_SHARING_VIOLATION, STATUS_SUCCESS,
};
use zeroize::Zeroize;

use super::{
    Coordinator, Data, Error, FileHandle, InvalidNativeOpenReason, Mutation, NativeOpen,
    OpenResult, Origin, Reply, Request, WindowsWorkspace, open::root_workspace_file,
};
use crate::documents::{DocumentError, OpenError};

const VERSION: u16 = 1;
const REQUEST_HEADER: usize = 40;
const REPLY_HEADER: usize = 32;
const MAX_PATH_BYTES: usize = 768;
const MAX_NATIVE_IO_BYTES: u32 = 1024 * 1024;
const RELEASE_CONTEXT: u8 = 12;
pub const MAX_REQUEST_BYTES: usize = REQUEST_HEADER + 16 + MAX_CONTENT_BYTES;
pub const MAX_REPLY_BYTES: usize = REPLY_HEADER + MAX_CONTENT_BYTES;

#[derive(Debug)]
pub enum FrameError {
    InvalidEnvelope,
    ReplyBuffer,
    Delivery(io::Error),
}

pub(super) fn request_binding(frame: &[u8]) -> Result<(SessionId, [u8; 16]), FrameError> {
    Envelope::decode(frame).map(|header| (header.session, header.id))
}

pub(super) fn cleanup_context(frame: &[u8]) -> Result<Option<u64>, FrameError> {
    let envelope = Envelope::decode(frame)?;
    if envelope.operation != RELEASE_CONTEXT {
        return Ok(None);
    }
    let number = u64::from_le_bytes(
        envelope
            .body
            .try_into()
            .map_err(|_| FrameError::InvalidEnvelope)?,
    );
    if number == 0 {
        return Err(FrameError::InvalidEnvelope);
    }
    Ok(Some(number))
}

struct Envelope<'a> {
    session: SessionId,
    id: [u8; 16],
    operation: u8,
    body: &'a [u8],
}

impl<'a> Envelope<'a> {
    fn decode(frame: &'a [u8]) -> Result<Self, FrameError> {
        if frame.len() > MAX_REQUEST_BYTES {
            return Err(FrameError::InvalidEnvelope);
        }
        let (header, body) = frame
            .split_first_chunk::<REQUEST_HEADER>()
            .ok_or(FrameError::InvalidEnvelope)?;
        if &header[..4] != b"MXFS" || header[4..6] != VERSION.to_le_bytes() || header[7] != 0 {
            return Err(FrameError::InvalidEnvelope);
        }
        let session = SessionId(header[8..24].try_into().expect("sized session"));
        let id = header[24..40].try_into().expect("sized request ID");
        if session.0 == [0; 16] || id == [0; 16] {
            return Err(FrameError::InvalidEnvelope);
        }
        Ok(Self {
            session,
            id,
            operation: header[6],
            body,
        })
    }

    fn request(&self, namespace: Option<[u8; 16]>) -> Result<Request<'a>, NTSTATUS> {
        let mut body = self.body;
        let request = match self.operation {
            1 => Request::Open(NativeOpen {
                desired_access: u32::from_le_bytes(take(&mut body)?),
                share_access: u32::from_le_bytes(take(&mut body)?),
                disposition: u32::from_le_bytes(take(&mut body)?),
                create_options: u32::from_le_bytes(take(&mut body)?),
                custom_security: flag(&mut body)?,
                path: path(&mut body)?,
            }),
            2 => {
                let file = context(&mut body, namespace)?;
                let offset = u64::from_le_bytes(take(&mut body)?);
                let length = u32::from_le_bytes(take(&mut body)?) as usize;
                if length > MAX_CONTENT_BYTES {
                    return Err(STATUS_INVALID_PARAMETER);
                }
                Request::Read {
                    file,
                    offset,
                    length,
                }
            }
            3 | 10 => Request::Write {
                file: context(&mut body, namespace)?,
                offset: i64::from_le_bytes(take(&mut body)?),
                bytes: std::mem::take(&mut body),
                return_position: self.operation == 10,
            },
            4 => Request::Inspect {
                file: context(&mut body, namespace)?,
            },
            6 => Request::Mutate(Mutation::Resize {
                handle: context(&mut body, namespace)?,
                length: u64::from(u32::from_le_bytes(take(&mut body)?)),
            }),
            7 => {
                let handle = context(&mut body, namespace)?;
                let replace_existing = flag(&mut body)?;
                let destination =
                    root_workspace_file(path(&mut body)?).ok_or(STATUS_INVALID_PARAMETER)?;
                Request::Mutate(Mutation::RenameTemporary {
                    handle,
                    destination,
                    replace_existing,
                })
            }
            8 => Request::Mutate(Mutation::DiscardTemporary {
                handle: context(&mut body, namespace)?,
            }),
            9 => Request::Flush {
                file: context(&mut body, namespace)?,
            },
            13 => Request::CheckRoot,
            14 => Request::RenameTarget(
                root_workspace_file(path(&mut body)?).ok_or(STATUS_INVALID_PARAMETER)?,
            ),
            15 => Request::Mutate(Mutation::SetTemporaryDisposition {
                handle: context(&mut body, namespace)?,
                delete: flag(&mut body)?,
            }),
            16 => Request::InspectState {
                file: context(&mut body, namespace)?,
            },
            17 => Request::ListRoot,
            18 => {
                let file = context(&mut body, namespace)?;
                let offset = i64::from_le_bytes(take(&mut body)?);
                let length = u32::from_le_bytes(take(&mut body)?);
                if length <= MAX_CONTENT_BYTES as u32 || length > MAX_NATIVE_IO_BYTES {
                    return Err(STATUS_INVALID_PARAMETER);
                }
                Request::CheckWriteRange {
                    file,
                    offset,
                    length: u64::from(length),
                }
            }
            _ => return Err(STATUS_NOT_SUPPORTED),
        };
        if !body.is_empty() {
            return Err(STATUS_INVALID_PARAMETER);
        }
        Ok(request)
    }
}

fn take<const N: usize>(body: &mut &[u8]) -> Result<[u8; N], NTSTATUS> {
    let (value, remaining) = body
        .split_first_chunk::<N>()
        .ok_or(STATUS_INVALID_PARAMETER)?;
    *body = remaining;
    Ok(*value)
}

fn flag(body: &mut &[u8]) -> Result<bool, NTSTATUS> {
    match take(body)? {
        [0] => Ok(false),
        [1] => Ok(true),
        _ => Err(STATUS_INVALID_PARAMETER),
    }
}

fn path<'a>(body: &mut &'a [u8]) -> Result<&'a str, NTSTATUS> {
    if body.is_empty() || body.len() > MAX_PATH_BYTES {
        return Err(STATUS_INVALID_PARAMETER);
    }
    str::from_utf8(std::mem::take(body)).map_err(|_| STATUS_INVALID_PARAMETER)
}

fn context(body: &mut &[u8], namespace: Option<[u8; 16]>) -> Result<FileHandle, NTSTATUS> {
    let number = u64::from_le_bytes(take(body)?);
    if number == 0 {
        return Err(STATUS_INVALID_PARAMETER);
    }
    Ok(FileHandle {
        namespace: namespace.ok_or(STATUS_DEVICE_NOT_READY)?,
        number,
    })
}

impl WindowsWorkspace {
    /// Complete one trusted provider exchange. The transport supplies the
    /// native callback's origin separately. Its nonblocking callback sends
    /// data and metadata replies while the broker holds view authority.
    pub(super) fn dispatch_frame(
        &mut self,
        authority: &Coordinator,
        origin: Origin<'_>,
        frame: &[u8],
        output: &mut [u8],
        check_request: &dyn Fn() -> io::Result<()>,
        send: impl FnOnce(&[u8]) -> io::Result<()>,
    ) -> Result<(), FrameError> {
        self.acknowledged_version = None;
        let output = output
            .get_mut(..MAX_REPLY_BYTES)
            .ok_or(FrameError::ReplyBuffer)?;
        output.zeroize();
        let envelope = Envelope::decode(frame)?;
        let mut payload = Payload {
            bytes: output,
            used: REPLY_HEADER,
        };
        let mut send = Some(send);
        let mut delivery_error = None;
        let result = if envelope.session != self.target().session {
            Err(STATUS_ACCESS_DENIED)
        } else {
            let namespace = self.workspace.as_ref().map(|workspace| workspace.namespace);
            envelope.request(namespace).and_then(|request| {
                self.dispatch(authority, origin, request, check_request, |data| {
                    payload.write_data(data)?;
                    let sender = send.take().ok_or(io::ErrorKind::BrokenPipe)?;
                    sender(payload.frame(envelope.id, STATUS_SUCCESS)).map_err(|error| {
                        let kind = error.kind();
                        delivery_error = Some(error);
                        io::Error::from(kind)
                    })
                })
                .map_err(status)
            })
        };
        let delivery = if let Some(sender) = send {
            let status = result
                .and_then(|reply| {
                    payload
                        .write_reply(reply)
                        .map_err(|_| STATUS_IO_DEVICE_ERROR)
                })
                .err()
                .unwrap_or(STATUS_SUCCESS);
            if status != STATUS_SUCCESS {
                payload.bytes[REPLY_HEADER..payload.used].zeroize();
                payload.used = REPLY_HEADER;
            }
            sender(payload.frame(envelope.id, status))
        } else {
            delivery_error.map_or(Ok(()), Err)
        };
        payload.bytes[..payload.used].zeroize();
        delivery.map_err(FrameError::Delivery)
    }

    /// A trusted kernel cleanup releases its numeric context without
    /// exposing data or saving. The transport correlates session and context.
    pub fn release_context(&mut self, session: SessionId, number: u64) -> Result<(), Error> {
        if session != self.target().session {
            return Err(Error::InvalidBinding);
        }
        let namespace = self.workspace.as_ref().ok_or(Error::NotOpened)?.namespace;
        self.release_file(FileHandle { namespace, number })
    }

    pub(super) fn dispatch_cleanup_frame(
        &mut self,
        frame: &[u8],
        send: impl FnOnce(&[u8]) -> io::Result<()>,
    ) -> Result<(), FrameError> {
        let (session, request) = request_binding(frame)?;
        let number = cleanup_context(frame)?.ok_or(FrameError::InvalidEnvelope)?;
        let outcome = self
            .release_context(session, number)
            .err()
            .map_or(STATUS_SUCCESS, status);
        let mut bytes = [0; REPLY_HEADER];
        let mut payload = Payload {
            bytes: &mut bytes,
            used: REPLY_HEADER,
        };
        send(payload.frame(request, outcome)).map_err(FrameError::Delivery)
    }
}

struct Payload<'a> {
    bytes: &'a mut [u8],
    used: usize,
}

impl Payload<'_> {
    fn frame(&mut self, id: [u8; 16], status: NTSTATUS) -> &[u8] {
        self.bytes[..4].copy_from_slice(b"MXFR");
        self.bytes[4..6].copy_from_slice(&VERSION.to_le_bytes());
        self.bytes[8..24].copy_from_slice(&id);
        self.bytes[24..28].copy_from_slice(&status.to_le_bytes());
        self.bytes[28..32].copy_from_slice(&((self.used - REPLY_HEADER) as u32).to_le_bytes());
        &self.bytes[..self.used]
    }

    fn put(&mut self, bytes: &[u8]) -> io::Result<()> {
        let end = self
            .used
            .checked_add(bytes.len())
            .ok_or(io::ErrorKind::WriteZero)?;
        self.bytes
            .get_mut(self.used..end)
            .ok_or(io::ErrorKind::WriteZero)?
            .copy_from_slice(bytes);
        self.used = end;
        Ok(())
    }

    fn put_file(&mut self, info: StreamInfo<'_>) -> io::Result<()> {
        // The minifilter frame keeps a 32-bit length; larger streams fail closed.
        let length = u32::try_from(info.length).map_err(|_| io::ErrorKind::FileTooLarge)?;
        self.put(&length.to_le_bytes())?;
        self.put(&(info.name.len() as u16).to_le_bytes())?;
        self.put(info.name.as_bytes())
    }

    fn put_identified_file(&mut self, info: StreamInfo<'_>) -> io::Result<()> {
        self.put(&info.id.to_le_bytes())?;
        self.put_file(info)
    }

    fn write_data(&mut self, data: Data<'_>) -> io::Result<()> {
        match data {
            Data::Bytes(bytes) => self.put(bytes),
            Data::WritePosition(position) => self.put(&position.to_le_bytes()),
            Data::File(info) => self.put_file(info),
            Data::FileState(info, delete_pending) => {
                self.put(&[u8::from(delete_pending)])?;
                self.put_identified_file(info)
            }
            Data::Root(files) => {
                self.put(&[files.len() as u8])?;
                for &file in files {
                    self.put_identified_file(file)?;
                }
                Ok(())
            }
            Data::TargetExists(exists) => self.put(&[u8::from(exists)]),
        }
    }

    fn write_reply(&mut self, reply: Reply) -> io::Result<()> {
        match reply {
            Reply::Opened { file, outcome } => {
                self.put(&file.number.to_le_bytes())?;
                self.put(&[match outcome {
                    OpenResult::Opened => 1,
                    OpenResult::Created => 2,
                    OpenResult::Overwritten => 3,
                }])
            }
            Reply::Complete => Ok(()),
            Reply::Flushed(None) => self.put(&[0]),
            Reply::Flushed(Some(version)) => {
                self.put(&[1])?;
                self.put(&version.0)
            }
        }
    }
}

pub(super) fn status(error: Error) -> NTSTATUS {
    match error {
        Error::Origin(_) | Error::InvalidBinding => STATUS_ACCESS_DENIED,
        Error::InvalidNativeOpen(InvalidNativeOpenReason::FileIsDirectory) => {
            STATUS_FILE_IS_A_DIRECTORY
        }
        Error::InvalidNativeOpen(InvalidNativeOpenReason::NotADirectory) => STATUS_NOT_A_DIRECTORY,
        Error::InvalidOpen | Error::InvalidNativeOpen(_) | Error::InvalidWriteOffset => {
            STATUS_INVALID_PARAMETER
        }
        Error::UnsupportedOpen | Error::RequiredModuleUnavailable => STATUS_NOT_SUPPORTED,
        Error::NotOpened => STATUS_DEVICE_NOT_READY,
        Error::MissingParentDirectory => STATUS_OBJECT_PATH_NOT_FOUND,
        Error::Workspace(OpenError::Document(error)) => match error {
            DocumentError::Authority(_) | DocumentError::WrongVault => STATUS_ACCESS_DENIED,
            DocumentError::StaleVersion => STATUS_FILE_INVALID,
            DocumentError::SaveBusy => STATUS_SHARING_VIOLATION,
            DocumentError::BulkReviewRequired(_) => STATUS_ACCESS_DENIED,
            DocumentError::InvalidLocation | DocumentError::InvalidLength => {
                STATUS_INVALID_PARAMETER
            }
            DocumentError::MissingDocument => STATUS_OBJECT_NAME_NOT_FOUND,
            DocumentError::NameOccupied => STATUS_OBJECT_NAME_COLLISION,
            DocumentError::DirectoryNotEmpty => {
                windows_sys::Win32::Foundation::STATUS_DIRECTORY_NOT_EMPTY
            }
            DocumentError::TooLarge => STATUS_FILE_TOO_LARGE,
            error if error.storage_full() => STATUS_DISK_FULL,
            _ => STATUS_IO_DEVICE_ERROR,
        },
        Error::Workspace(OpenError::Delivery(error)) => match error.kind() {
            io::ErrorKind::PermissionDenied => STATUS_ACCESS_DENIED,
            io::ErrorKind::NotFound => STATUS_OBJECT_NAME_NOT_FOUND,
            io::ErrorKind::AlreadyExists => STATUS_OBJECT_NAME_COLLISION,
            io::ErrorKind::ResourceBusy => STATUS_SHARING_VIOLATION,
            io::ErrorKind::StorageFull => STATUS_DISK_FULL,
            io::ErrorKind::Unsupported => STATUS_NOT_SUPPORTED,
            io::ErrorKind::FileTooLarge => STATUS_FILE_TOO_LARGE,
            io::ErrorKind::InvalidInput | io::ErrorKind::InvalidData => STATUS_INVALID_PARAMETER,
            _ => STATUS_IO_DEVICE_ERROR,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(operation: u8, body: &[u8]) -> Vec<u8> {
        let mut frame = Vec::from(&b"MXFS"[..]);
        frame.extend(VERSION.to_le_bytes());
        frame.extend([operation, 0]);
        frame.extend([1; 16]);
        frame.extend([2; 16]);
        frame.extend(body);
        frame
    }

    #[test]
    fn rejects_bad_lengths_and_preserves_context_scope() {
        let good = frame(4, &8u64.to_le_bytes());
        let request = Envelope::decode(&good)
            .unwrap()
            .request(Some([3; 16]))
            .unwrap();
        assert!(
            matches!(request, Request::Inspect { file } if file.number == 8 && file.namespace == [3; 16])
        );
        assert!(matches!(
            Envelope::decode(&good).unwrap().request(None),
            Err(STATUS_DEVICE_NOT_READY)
        ));

        for body in [&[0; 8][..], &[1; 7][..], &[1; 9][..]] {
            assert!(matches!(
                Envelope::decode(&frame(4, body))
                    .unwrap()
                    .request(Some([3; 16])),
                Err(STATUS_INVALID_PARAMETER)
            ));
        }
        let mut oversized = frame(5, &[]);
        oversized.resize(MAX_REQUEST_BYTES + 1, 0);
        assert!(matches!(
            Envelope::decode(&oversized),
            Err(FrameError::InvalidEnvelope)
        ));
    }
}
