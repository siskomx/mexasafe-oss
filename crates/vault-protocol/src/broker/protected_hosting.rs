//! Vault-wide hosting for configured protected mounts in the current sign-in.

use crate::{PROTOCOL_VERSION, RequestId, ResourceId, VaultId, wire};

use super::{DENIED, OpenReceipt, RESPONSE_BYTES, Refusal, UNAVAILABLE};

pub(super) const CONTROL: u8 = 110;
pub(super) const IDENTIFY_SOURCE: u8 = 114;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Action {
    Status,
    Start,
    Stop,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Request {
    pub vault: VaultId,
    pub action: Action,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Status {
    Stopped,
    Serving { folders: u16 },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SourceRequest<'a> {
    pub mount: OpenReceipt,
    pub path: &'a str,
}

impl<'a> SourceRequest<'a> {
    pub fn encode(self, id: RequestId) -> Result<Vec<u8>, wire::DecodeError> {
        if [id.0, self.mount.request.0, self.mount.session.0].contains(&[0; 16]) {
            return Err(wire::DecodeError::InvalidLength);
        }
        validate_source_path(self.path.as_bytes())?;
        let mut frame = Vec::with_capacity(wire::HEADER + 32 + self.path.len());
        frame.extend(wire::header(PROTOCOL_VERSION, id, IDENTIFY_SOURCE));
        frame.extend(self.mount.request.0);
        frame.extend(self.mount.session.0);
        frame.extend(self.path.as_bytes());
        Ok(frame)
    }

    pub(super) fn decode(id: RequestId, payload: &'a [u8]) -> Result<Self, wire::DecodeError> {
        let (receipt, path) = payload
            .split_first_chunk::<32>()
            .ok_or(wire::DecodeError::InvalidLength)?;
        Ok(Self {
            mount: super::decode_open_receipt(id, receipt)?,
            path: validate_source_path(path)?,
        })
    }
}

fn validate_source_path(path: &[u8]) -> Result<&str, wire::DecodeError> {
    let path = std::str::from_utf8(path).map_err(|_| wire::DecodeError::InvalidLength)?;
    if path.len() > super::import::MAX_SOURCE_BYTES
        || !path.split('\\').all(super::export::valid_windows_file_name)
    {
        return Err(wire::DecodeError::InvalidLength);
    }
    Ok(path)
}

pub fn encode_source_reply(
    id: RequestId,
    result: Result<ResourceId, Refusal>,
) -> [u8; RESPONSE_BYTES] {
    let (tag, resource) = match result {
        Ok(ResourceId(resource)) if resource != [0; 16] => (IDENTIFY_SOURCE, resource),
        Err(Refusal::Denied) => (DENIED, [0; 16]),
        _ => (UNAVAILABLE, [0; 16]),
    };
    let mut frame = [0; RESPONSE_BYTES];
    frame[..wire::HEADER].copy_from_slice(&wire::header(PROTOCOL_VERSION, id, tag));
    frame[wire::HEADER..].copy_from_slice(&resource);
    frame
}

pub fn decode_source_reply(
    id: RequestId,
    frame: &[u8],
) -> Result<Result<ResourceId, Refusal>, wire::DecodeError> {
    use wire::DecodeError::{InvalidLength, UnknownTag};
    let (actual, tag, body) = wire::split_header(frame)?;
    let resource: [u8; 16] = body.try_into().map_err(|_| InvalidLength)?;
    if actual != id || id.0 == [0; 16] {
        return Err(InvalidLength);
    }
    match tag {
        IDENTIFY_SOURCE if resource != [0; 16] => Ok(Ok(ResourceId(resource))),
        DENIED if resource == [0; 16] => Ok(Err(Refusal::Denied)),
        UNAVAILABLE if resource == [0; 16] => Ok(Err(Refusal::Unavailable)),
        _ => Err(UnknownTag),
    }
}

impl Request {
    pub fn encode(self, id: RequestId) -> [u8; wire::HEADER + 17] {
        let mut frame = [0; wire::HEADER + 17];
        frame[..wire::HEADER].copy_from_slice(&wire::header(PROTOCOL_VERSION, id, CONTROL));
        frame[wire::HEADER..wire::HEADER + 16].copy_from_slice(&self.vault.0);
        frame[wire::HEADER + 16] = match self.action {
            Action::Status => 1,
            Action::Start => 2,
            Action::Stop => 3,
        };
        frame
    }

    pub(super) fn decode(id: RequestId, payload: &[u8]) -> Result<Self, wire::DecodeError> {
        use wire::DecodeError::{InvalidLength, UnknownTag};
        let (vault, action) = payload.split_first_chunk::<16>().ok_or(InvalidLength)?;
        if id.0 == [0; 16] || *vault == [0; 16] {
            return Err(InvalidLength);
        }
        let action = match action {
            [1] => Action::Status,
            [2] => Action::Start,
            [3] => Action::Stop,
            _ => return Err(UnknownTag),
        };
        Ok(Self {
            vault: VaultId(*vault),
            action,
        })
    }
}

pub fn encode_reply(id: RequestId, status: Result<Status, Refusal>) -> [u8; RESPONSE_BYTES] {
    let mut reply = [0; RESPONSE_BYTES];
    let tag = match status {
        Ok(Status::Stopped) => CONTROL,
        Ok(Status::Serving { folders }) if folders > 0 => {
            reply[wire::HEADER..wire::HEADER + 2].copy_from_slice(&folders.to_le_bytes());
            CONTROL
        }
        Err(Refusal::Denied) => DENIED,
        _ => UNAVAILABLE,
    };
    reply[..wire::HEADER].copy_from_slice(&wire::header(PROTOCOL_VERSION, id, tag));
    reply
}

pub fn decode_reply(
    id: RequestId,
    frame: &[u8],
) -> Result<Result<Status, Refusal>, wire::DecodeError> {
    use wire::DecodeError::{InvalidLength, UnknownTag};
    let (actual, tag, body) = wire::split_header(frame)?;
    let body: &[u8; 16] = body.try_into().map_err(|_| InvalidLength)?;
    if actual != id || id.0 == [0; 16] || body[2..] != [0; 14] {
        return Err(InvalidLength);
    }
    let folders = u16::from_le_bytes([body[0], body[1]]);
    match (tag, folders) {
        (CONTROL, 0) => Ok(Ok(Status::Stopped)),
        (CONTROL, folders) => Ok(Ok(Status::Serving { folders })),
        (DENIED, 0) => Ok(Err(Refusal::Denied)),
        (UNAVAILABLE, 0) => Ok(Err(Refusal::Unavailable)),
        _ => Err(UnknownTag),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SessionId;

    #[test]
    fn source_lookup_binds_one_mount_and_relative_path() {
        let id = RequestId([1; 16]);
        let request = SourceRequest {
            mount: OpenReceipt {
                request: RequestId([2; 16]),
                session: SessionId([3; 16]),
            },
            path: r"Reports\June.xlsx",
        };
        let frame = request.encode(id).unwrap();
        assert_eq!(
            super::super::decode_command(&frame),
            Ok(super::super::Command::ProtectedShareSource { id, request })
        );
        for path in [r"..\June.xlsx", r"C:\June.xlsx", "June.xlsx:stream", ""] {
            assert!(SourceRequest { path, ..request }.encode(id).is_err());
        }
        let mut bad_receipt = frame;
        bad_receipt[wire::HEADER..wire::HEADER + 16].fill(0);
        assert!(super::super::decode_command(&bad_receipt).is_err());
    }

    #[test]
    fn source_reply_rejects_wrong_receipt_and_resource_on_a_refusal() {
        let id = RequestId([1; 16]);
        let resource = ResourceId([2; 16]);
        let reply = encode_source_reply(id, Ok(resource));
        assert_eq!(decode_source_reply(id, &reply), Ok(Ok(resource)));
        assert!(decode_source_reply(RequestId([3; 16]), &reply).is_err());
        let mut denied = encode_source_reply(id, Err(Refusal::Denied));
        assert_eq!(decode_source_reply(id, &denied), Ok(Err(Refusal::Denied)));
        denied[wire::HEADER] = 1;
        assert!(decode_source_reply(id, &denied).is_err());
    }

    #[test]
    fn control_binds_vault_action_and_exact_reply() {
        let id = RequestId([1; 16]);
        let request = Request {
            vault: VaultId([2; 16]),
            action: Action::Start,
        };
        let frame = request.encode(id);
        assert_eq!(
            super::super::decode_command(&frame),
            Ok(super::super::Command::ProtectedHosting { id, request })
        );
        let mut wrong = frame;
        wrong[wire::HEADER + 16] = 4;
        assert!(super::super::decode_command(&wrong).is_err());
        let status = Status::Serving { folders: 2 };
        assert_eq!(
            decode_reply(id, &encode_reply(id, Ok(status))),
            Ok(Ok(status))
        );
        let mut response = encode_reply(id, Err(Refusal::Denied));
        response[wire::HEADER] = 1;
        assert!(decode_reply(id, &response).is_err());
    }
}
