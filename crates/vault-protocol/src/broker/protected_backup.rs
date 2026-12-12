//! Request an archive only at the vault's installed backup destination.

use crate::{PROTOCOL_VERSION, RequestId, VaultId, wire};

use super::{Refusal, restore};

pub(super) const START: u8 = 65;
pub(super) const STATUS: u8 = 66;
pub const MAX_CONFIGURATION_BYTES: usize = 64 * 1024;

/// The administrator can update backup destinations independently of the
/// hardware-approved folder policy journal.
pub fn configuration_rows(record: &[u8]) -> Option<(VaultId, &str)> {
    if record.len() > MAX_CONFIGURATION_BYTES {
        return None;
    }
    let (header, rows) = std::str::from_utf8(record).ok()?.split_once('\n')?;
    // Version 2 adds the rotating `vault-backup-root` row (ADR 0816) and
    // version 3 the `vault-backup-seal` row for keyless backups (ADR 0817).
    let version = match header.trim_end_matches('\r') {
        "MexasafeBackupPolicy\t1" => 1,
        "MexasafeBackupPolicy\t2" => 2,
        "MexasafeBackupPolicy\t3" => 3,
        _ => return None,
    };
    let mut selected = None;
    let mut backup = false;
    for row in rows.lines().filter(|row| !row.is_empty()) {
        let mut fields = row.split('\t');
        let name = fields.next()?;
        let vault = fields.next()?;
        if vault.len() != 32 || !vault.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return None;
        }
        let id = VaultId(u128::from_str_radix(vault, 16).ok()?.to_be_bytes());
        if id.0 == [0; 16] || selected.is_some_and(|selected| selected != id) {
            return None;
        }
        selected = Some(id);
        let count = fields.count();
        match name {
            "vault-backup" if !backup && count == 7 => backup = true,
            "vault-backup-root" if version >= 2 && !backup && count == 6 => backup = true,
            "vault-backup-seal" if version == 3 && backup && count == 2 => (),
            "backup-collection-key" if backup && count == 3 => (),
            "vault-backup-pull-reader" if backup && count == 1 => (),
            _ => return None,
        }
    }
    Some((selected.filter(|_| backup)?, rows))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Request {
    pub vault: VaultId,
    pub status: Option<RequestId>,
}

impl Request {
    pub fn encode(self, id: RequestId) -> Result<Vec<u8>, wire::DecodeError> {
        let mut frame = Vec::with_capacity(wire::HEADER + 32);
        let tag = if self.status.is_some() { STATUS } else { START };
        frame.extend(wire::header(PROTOCOL_VERSION, id, tag));
        frame.extend(self.vault.0);
        if let Some(ticket) = self.status {
            frame.extend(ticket.0);
        }
        decode_request(id, tag, &frame[wire::HEADER..])?;
        Ok(frame)
    }
}

pub(super) fn decode_request(
    id: RequestId,
    tag: u8,
    payload: &[u8],
) -> Result<Request, wire::DecodeError> {
    use wire::DecodeError::{InvalidLength, UnknownTag};
    if id.0 == [0; 16] {
        return Err(InvalidLength);
    }
    match tag {
        START => {
            let vault = payload.try_into().map_err(|_| InvalidLength)?;
            if vault == [0; 16] {
                return Err(InvalidLength);
            }
            Ok(Request {
                vault: VaultId(vault),
                status: None,
            })
        }
        STATUS => {
            let (vault, ticket) = restore::decode_vault_status(payload)?;
            Ok(Request {
                vault,
                status: Some(ticket),
            })
        }
        _ => Err(UnknownTag),
    }
}

pub fn decode_reply(
    id: RequestId,
    request: Request,
    frame: &[u8],
) -> Result<Result<restore::State, Refusal>, wire::DecodeError> {
    restore::decode_receipt(id, request.status.unwrap_or(id), frame)
}

pub(super) const DESTINATION: u8 = 100;
const DESTINATION_REPLY: u8 = 100;
/// Longest destination path reported, in UTF-8 bytes.
pub const MAX_DESTINATION_BYTES: usize = 1024;
pub const DESTINATION_REPLY_BYTES: usize = wire::HEADER + 3 + MAX_DESTINATION_BYTES;

/// Where the installed backup policy writes this vault's archive, so the
/// user can confirm it before starting. `None` means no backup is configured.
pub type Destination = Option<String>;

pub fn encode_destination_request(id: RequestId, vault: VaultId) -> [u8; wire::HEADER + 16] {
    let mut frame = [0; wire::HEADER + 16];
    frame[..wire::HEADER].copy_from_slice(&wire::header(PROTOCOL_VERSION, id, DESTINATION));
    frame[wire::HEADER..].copy_from_slice(&vault.0);
    frame
}

pub(super) fn decode_destination_request(
    id: RequestId,
    payload: &[u8],
) -> Result<VaultId, wire::DecodeError> {
    let vault = payload
        .try_into()
        .map_err(|_| wire::DecodeError::InvalidLength)?;
    if id.0 == [0; 16] || vault == [0; 16] {
        return Err(wire::DecodeError::InvalidLength);
    }
    Ok(VaultId(vault))
}

pub fn encode_destination_reply(
    id: RequestId,
    result: Result<Destination, Refusal>,
) -> [u8; DESTINATION_REPLY_BYTES] {
    use super::{DENIED, UNAVAILABLE};
    let mut frame = [0; DESTINATION_REPLY_BYTES];
    let tag = match result {
        Ok(None) => DESTINATION_REPLY,
        Ok(Some(path)) if !path.is_empty() && path.len() <= MAX_DESTINATION_BYTES => {
            let body = &mut frame[wire::HEADER..];
            body[0] = 1;
            body[1..3].copy_from_slice(&(path.len() as u16).to_le_bytes());
            body[3..3 + path.len()].copy_from_slice(path.as_bytes());
            DESTINATION_REPLY
        }
        Err(Refusal::Denied) => DENIED,
        Ok(Some(_)) | Err(Refusal::Unavailable) => UNAVAILABLE,
    };
    frame[..wire::HEADER].copy_from_slice(&wire::header(PROTOCOL_VERSION, id, tag));
    frame
}

pub fn decode_destination_reply(
    id: RequestId,
    frame: &[u8],
) -> Result<Result<Destination, Refusal>, wire::DecodeError> {
    use super::{DENIED, UNAVAILABLE};
    use wire::DecodeError::{InvalidLength, UnknownTag};
    let (actual, tag, body) = wire::split_header(frame)?;
    if body.len() != DESTINATION_REPLY_BYTES - wire::HEADER {
        return Err(InvalidLength);
    }
    if actual != id || id.0 == [0; 16] {
        return Err(UnknownTag);
    }
    let empty = body.iter().all(|&byte| byte == 0);
    match tag {
        DENIED if empty => return Ok(Err(Refusal::Denied)),
        UNAVAILABLE if empty => return Ok(Err(Refusal::Unavailable)),
        DESTINATION_REPLY if empty => return Ok(Ok(None)),
        DESTINATION_REPLY if body[0] == 1 => (),
        _ => return Err(UnknownTag),
    }
    let length = usize::from(u16::from_le_bytes([body[1], body[2]]));
    if length == 0 || length > MAX_DESTINATION_BYTES || body[3 + length..].iter().any(|&b| b != 0) {
        return Err(InvalidLength);
    }
    let path = std::str::from_utf8(&body[3..3 + length]).map_err(|_| InvalidLength)?;
    if path.contains('\0') {
        return Err(InvalidLength);
    }
    Ok(Ok(Some(path.to_owned())))
}

#[cfg(test)]
mod destination_tests {
    use super::*;

    #[test]
    fn backup_root_row_needs_version_2() {
        let vault = "0404040404040404040404040404040404";
        let vault = &vault[..32];
        let row = format!("vault-backup-root\t{vault}\tC:\\Backups\tp\tr\tg\tpkg\tkey");
        let v2 = format!("MexasafeBackupPolicy\t2\n{row}\n");
        let (id, rows) = configuration_rows(v2.as_bytes()).unwrap();
        assert_eq!(id, VaultId([4; 16]));
        assert_eq!(rows, format!("{row}\n"));
        assert!(
            configuration_rows(format!("MexasafeBackupPolicy\t1\n{row}\n").as_bytes()).is_none()
        );
        assert!(configuration_rows(b"MexasafeBackupPolicy\t4\n").is_none());
        let seal = format!("vault-backup-seal\t{vault}\tpublic\tkey");
        let v3 = format!("MexasafeBackupPolicy\t3\n{row}\n{seal}\n");
        assert!(configuration_rows(v3.as_bytes()).is_some());
        for invalid in [
            format!("MexasafeBackupPolicy\t2\n{row}\n{seal}\n"),
            format!("MexasafeBackupPolicy\t3\n{seal}\n{row}\n"),
            format!("MexasafeBackupPolicy\t3\n{row}\n{seal}\textra\n"),
        ] {
            assert!(configuration_rows(invalid.as_bytes()).is_none());
        }
    }

    const ID: RequestId = RequestId([5; 16]);

    #[test]
    fn destination_replies_round_trip() {
        for result in [
            Ok(Some(r"\nas\backups\Mexasafe".to_owned())),
            Ok(None),
            Err(Refusal::Denied),
            Err(Refusal::Unavailable),
        ] {
            let frame = encode_destination_reply(ID, result.clone());
            assert_eq!(decode_destination_reply(ID, &frame), Ok(result));
        }
        assert!(
            decode_destination_reply(RequestId([6; 16]), &encode_destination_reply(ID, Ok(None)))
                .is_err()
        );
    }

    #[test]
    fn oversized_destination_is_reported_unavailable() {
        let frame = encode_destination_reply(ID, Ok(Some("x".repeat(MAX_DESTINATION_BYTES + 1))));
        assert_eq!(
            decode_destination_reply(ID, &frame),
            Ok(Err(Refusal::Unavailable))
        );
    }

    #[test]
    fn request_round_trips_through_the_broker_decoder() {
        let vault = VaultId([3; 16]);
        assert_eq!(
            super::super::decode_command(&encode_destination_request(ID, vault)),
            Ok(super::super::Command::BackupDestination { id: ID, vault })
        );
    }
}
