//! Read-only discovery of installed protected-folder policy.

use crate::{PROTOCOL_VERSION, RequestId, VaultId, wire};

use super::{DENIED, Refusal, UNAVAILABLE, import::MAX_SOURCE_BYTES};
use crate::prompt::document_change::ProtectedPolicyChange;

pub(super) const READ: u8 = 60;
const ROW: u8 = 61;
const END: u8 = 62;
const FEATURES: u8 = 65;
/// Explicit discovery keeps normal folder and program enumeration unchanged.
pub const FEATURES_INDEX: u32 = u32::MAX;

#[derive(Default, Clone, Copy, Debug, Eq, PartialEq)]
pub struct Features {
    pub sharing: bool,
    pub database: bool,
    pub sql_server: bool,
    pub directory: bool,
    pub audit: bool,
}
pub(super) const EDIT: u8 = 63;
pub(super) const EDIT_STATUS: u8 = 64;
pub const REPLY_BYTES: usize = wire::HEADER + 32 + 2 + MAX_SOURCE_BYTES;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Request {
    pub vault: VaultId,
    pub index: u32,
}

#[derive(Debug, Eq, PartialEq)]
pub enum Row {
    Features(Features),
    Folder { collection: [u8; 16], path: String },
    Program { path: String, signer: [u8; 32] },
}

/// An exact edit. Collection IDs for new folders are allocated by the service.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Edit<'a> {
    AddFolder { path: &'a str },
    RemoveFolder { path: &'a str, collection: [u8; 16] },
    AddProgram { path: &'a str, signer: [u8; 32] },
    RemoveProgram { path: &'a str, signer: [u8; 32] },
}

impl Edit<'_> {
    pub fn change(self) -> ProtectedPolicyChange {
        match self {
            Self::AddFolder { .. } => ProtectedPolicyChange::AddFolder,
            Self::RemoveFolder { .. } => ProtectedPolicyChange::RemoveFolder,
            Self::AddProgram { .. } => ProtectedPolicyChange::AddProgram,
            Self::RemoveProgram { .. } => ProtectedPolicyChange::RemoveProgram,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EditAction<'a> {
    Start(Edit<'a>),
    Status(RequestId),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EditRequest<'a> {
    pub vault: VaultId,
    pub action: EditAction<'a>,
}

impl<'a> EditRequest<'a> {
    pub fn encode(self, id: RequestId) -> Result<Vec<u8>, wire::DecodeError> {
        let mut frame = Vec::new();
        let tag = match self.action {
            EditAction::Start(_) => EDIT,
            EditAction::Status(_) => EDIT_STATUS,
        };
        frame.extend_from_slice(&wire::header(PROTOCOL_VERSION, id, tag));
        frame.extend_from_slice(&self.vault.0);
        match self.action {
            EditAction::Start(Edit::AddFolder { path }) => {
                frame.push(1);
                frame.extend_from_slice(path.as_bytes());
            }
            EditAction::Start(Edit::RemoveFolder { path, collection }) => {
                frame.push(2);
                frame.extend_from_slice(&collection);
                frame.extend_from_slice(path.as_bytes());
            }
            EditAction::Start(Edit::AddProgram { path, signer })
            | EditAction::Start(Edit::RemoveProgram { path, signer }) => {
                frame.push(
                    if matches!(self.action, EditAction::Start(Edit::AddProgram { .. })) {
                        3
                    } else {
                        4
                    },
                );
                frame.extend_from_slice(&signer);
                frame.extend_from_slice(path.as_bytes());
            }
            EditAction::Status(ticket) => frame.extend_from_slice(&ticket.0),
        }
        EditRequest::decode(&frame)?;
        Ok(frame)
    }

    pub fn decode(frame: &'a [u8]) -> Result<(RequestId, Self), wire::DecodeError> {
        let invalid = wire::DecodeError::InvalidLength;
        let (id, tag, data) = wire::split_header(frame)?;
        let (vault, body) = data.split_first_chunk::<16>().ok_or(invalid)?;
        if id.0 == [0; 16] || *vault == [0; 16] {
            return Err(invalid);
        }
        fn path(bytes: &[u8]) -> Result<&str, wire::DecodeError> {
            let path = std::str::from_utf8(bytes).map_err(|_| wire::DecodeError::InvalidLength)?;
            if super::import::valid_source_path(path) {
                Ok(path)
            } else {
                Err(wire::DecodeError::InvalidLength)
            }
        }
        let action = match tag {
            EDIT => {
                let (&kind, fields) = body.split_first().ok_or(invalid)?;
                EditAction::Start(match kind {
                    1 => Edit::AddFolder {
                        path: path(fields)?,
                    },
                    2 => {
                        let (collection, rest) = fields.split_first_chunk::<16>().ok_or(invalid)?;
                        if *collection == [0; 16] {
                            return Err(invalid);
                        }
                        Edit::RemoveFolder {
                            path: path(rest)?,
                            collection: *collection,
                        }
                    }
                    3 | 4 => {
                        let (signer, rest) = fields.split_first_chunk::<32>().ok_or(invalid)?;
                        if *signer == [0; 32] {
                            return Err(invalid);
                        }
                        let path = path(rest)?;
                        if kind == 3 {
                            Edit::AddProgram {
                                path,
                                signer: *signer,
                            }
                        } else {
                            Edit::RemoveProgram {
                                path,
                                signer: *signer,
                            }
                        }
                    }
                    _ => return Err(wire::DecodeError::UnknownTag),
                })
            }
            EDIT_STATUS => {
                let ticket: [u8; 16] = body.try_into().map_err(|_| invalid)?;
                if ticket == [0; 16] {
                    return Err(invalid);
                }
                EditAction::Status(RequestId(ticket))
            }
            _ => return Err(wire::DecodeError::UnknownTag),
        };
        Ok((
            id,
            Self {
                vault: VaultId(*vault),
                action,
            },
        ))
    }
}

impl Request {
    pub fn encode(self, id: RequestId) -> [u8; wire::HEADER + 20] {
        let mut frame = [0; wire::HEADER + 20];
        frame[..wire::HEADER].copy_from_slice(&wire::header(PROTOCOL_VERSION, id, READ));
        frame[wire::HEADER..wire::HEADER + 16].copy_from_slice(&self.vault.0);
        frame[wire::HEADER + 16..].copy_from_slice(&self.index.to_le_bytes());
        frame
    }

    pub(super) fn decode(id: RequestId, payload: &[u8]) -> Result<Self, wire::DecodeError> {
        let invalid = wire::DecodeError::InvalidLength;
        let (vault, index) = payload.split_first_chunk::<16>().ok_or(invalid)?;
        if id.0 == [0; 16] || *vault == [0; 16] {
            return Err(invalid);
        }
        Ok(Self {
            vault: VaultId(*vault),
            index: u32::from_le_bytes(index.try_into().map_err(|_| invalid)?),
        })
    }
}

pub fn encode_reply(id: RequestId, result: Result<Option<Row>, Refusal>) -> [u8; REPLY_BYTES] {
    let mut frame = [0; REPLY_BYTES];
    let tag = match result {
        Ok(Some(Row::Features(features))) => {
            frame[wire::HEADER] = u8::from(features.sharing)
                | u8::from(features.database) << 1
                | u8::from(features.sql_server) << 2
                | u8::from(features.directory) << 3
                | u8::from(features.audit) << 4;
            FEATURES
        }
        Ok(Some(row)) => {
            let (scope, path, program) = match row {
                Row::Folder { collection, path } => {
                    let mut scope = [0; 32];
                    scope[..16].copy_from_slice(&collection);
                    (scope, path, false)
                }
                Row::Program { path, signer } => (signer, path, true),
                Row::Features(_) => unreachable!(),
            };
            if scope == [0; 32] || !valid_path(&path) {
                return encode_reply(id, Err(Refusal::Unavailable));
            }
            let data = &mut frame[wire::HEADER..];
            data[..32].copy_from_slice(&scope);
            let length = (path.len() as u16) | if program { 0x8000 } else { 0 };
            data[32..34].copy_from_slice(&length.to_le_bytes());
            data[34..34 + path.len()].copy_from_slice(path.as_bytes());
            ROW
        }
        Ok(None) => END,
        Err(Refusal::Denied) => DENIED,
        Err(Refusal::Unavailable) => UNAVAILABLE,
    };
    frame[..wire::HEADER].copy_from_slice(&wire::header(PROTOCOL_VERSION, id, tag));
    frame
}

pub fn decode_reply(
    id: RequestId,
    frame: &[u8],
) -> Result<Result<Option<Row>, Refusal>, wire::DecodeError> {
    let invalid = wire::DecodeError::InvalidLength;
    let (actual, tag, data) = wire::split_header(frame)?;
    if frame.len() != REPLY_BYTES || actual != id || id.0 == [0; 16] {
        return Err(invalid);
    }
    if tag == FEATURES {
        let bits = data[0];
        if bits & !31 != 0 || data[1..].iter().any(|&byte| byte != 0) {
            return Err(invalid);
        }
        return Ok(Ok(Some(Row::Features(Features {
            sharing: bits & 1 != 0,
            database: bits & 2 != 0,
            sql_server: bits & 4 != 0,
            directory: bits & 8 != 0,
            audit: bits & 16 != 0,
        }))));
    }
    if tag != ROW {
        if data.iter().any(|&byte| byte != 0) {
            return Err(invalid);
        }
        return match tag {
            END => Ok(Ok(None)),
            DENIED => Ok(Err(Refusal::Denied)),
            UNAVAILABLE => Ok(Err(Refusal::Unavailable)),
            _ => Err(wire::DecodeError::UnknownTag),
        };
    }
    let (scope, data) = data.split_first_chunk::<32>().ok_or(invalid)?;
    let (length, text) = data.split_first_chunk::<2>().ok_or(invalid)?;
    let length = u16::from_le_bytes(*length);
    let (path, padding) = text
        .split_at_checked(usize::from(length & 0x7fff))
        .ok_or(invalid)?;
    let path = std::str::from_utf8(path).map_err(|_| invalid)?;
    if *scope == [0; 32] || padding.iter().any(|&byte| byte != 0) || !valid_path(path) {
        return Err(invalid);
    }
    let path = path.to_owned();
    if length & 0x8000 != 0 {
        return Ok(Ok(Some(Row::Program {
            path,
            signer: *scope,
        })));
    }
    let (collection, reserved) = scope.split_first_chunk::<16>().ok_or(invalid)?;
    if *collection == [0; 16] || reserved != [0; 16] {
        return Err(invalid);
    }
    Ok(Ok(Some(Row::Folder {
        collection: *collection,
        path,
    })))
}

fn valid_path(path: &str) -> bool {
    !path.is_empty() && path.len() <= MAX_SOURCE_BYTES && !path.chars().any(char::is_control)
}

#[test]
fn configured_business_features_are_scoped_to_the_request() {
    let id = RequestId([1; 16]);
    let features = Features {
        sql_server: true,
        audit: true,
        ..Features::default()
    };
    let mut bytes = encode_reply(id, Ok(Some(Row::Features(features))));
    assert_eq!(
        decode_reply(id, &bytes).unwrap().unwrap(),
        Some(Row::Features(features))
    );
    assert!(decode_reply(RequestId([2; 16]), &bytes).is_err());
    bytes[wire::HEADER] |= 128;
    assert!(decode_reply(id, &bytes).is_err());
}
