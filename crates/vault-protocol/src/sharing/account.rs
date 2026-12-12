//! Bounded Kerberos tokens exchanged before selecting a shared recipient.

use crate::VaultId;

pub const MAX_TOKEN_BYTES: usize = 64 * 1024;
pub const HEADER_BYTES: usize = 5;
pub const VAULT_SELECTION_BYTES: usize = 21;
const SELECT_VAULT: &[u8; 5] = b"MXVA\x01";
const ENROLL_VAULT: &[u8; 5] = b"MXVE\x01";
const CHECK_ENROLLMENT: &[u8; 5] = b"MXVC\x01";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VaultPurpose {
    Access,
    InitialEnrollment,
    EnrollmentStatus,
}

impl VaultPurpose {
    fn prefix(self) -> &'static [u8; 5] {
        match self {
            Self::Access => SELECT_VAULT,
            Self::InitialEnrollment => ENROLL_VAULT,
            Self::EnrollmentStatus => CHECK_ENROLLMENT,
        }
    }
}

#[derive(Clone, Copy)]
pub enum Message {
    Initiate = 1,
    Response = 2,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InvalidTokenFrame;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InvalidVaultSelection;

pub fn select_vault(vault: VaultId) -> Result<[u8; VAULT_SELECTION_BYTES], InvalidVaultSelection> {
    select_vault_for(vault, VaultPurpose::Access)
}

pub fn select_vault_for(
    vault: VaultId,
    purpose: VaultPurpose,
) -> Result<[u8; VAULT_SELECTION_BYTES], InvalidVaultSelection> {
    if vault.0 == [0; 16] {
        return Err(InvalidVaultSelection);
    }
    let mut frame = [0; VAULT_SELECTION_BYTES];
    frame[..5].copy_from_slice(purpose.prefix());
    frame[5..].copy_from_slice(&vault.0);
    Ok(frame)
}

pub fn decode_vault_selection(frame: &[u8]) -> Result<VaultId, InvalidVaultSelection> {
    let (vault, purpose) = decode_vault_request(frame)?;
    if purpose != VaultPurpose::Access {
        return Err(InvalidVaultSelection);
    }
    Ok(vault)
}

pub fn decode_vault_request(
    frame: &[u8],
) -> Result<(VaultId, VaultPurpose), InvalidVaultSelection> {
    let (prefix, id) = frame
        .split_first_chunk::<5>()
        .ok_or(InvalidVaultSelection)?;
    let id: [u8; 16] = id.try_into().map_err(|_| InvalidVaultSelection)?;
    let purpose = match prefix {
        SELECT_VAULT => VaultPurpose::Access,
        ENROLL_VAULT => VaultPurpose::InitialEnrollment,
        CHECK_ENROLLMENT => VaultPurpose::EnrollmentStatus,
        _ => return Err(InvalidVaultSelection),
    };
    if id == [0; 16] {
        return Err(InvalidVaultSelection);
    }
    Ok((VaultId(id), purpose))
}

pub fn token_length(
    message: Message,
    header: &[u8; HEADER_BYTES],
) -> Result<usize, InvalidTokenFrame> {
    let [kind, a, b, c, d] = *header;
    let length = u32::from_le_bytes([a, b, c, d]) as usize;
    if kind != message as u8 || !(1..=MAX_TOKEN_BYTES).contains(&length) {
        return Err(InvalidTokenFrame);
    }
    Ok(length)
}

pub fn encode(message: Message, token: &[u8]) -> Result<Vec<u8>, InvalidTokenFrame> {
    if !(1..=MAX_TOKEN_BYTES).contains(&token.len()) {
        return Err(InvalidTokenFrame);
    }
    let mut frame = Vec::with_capacity(HEADER_BYTES + token.len());
    frame.push(message as u8);
    frame.extend((token.len() as u32).to_le_bytes());
    frame.extend(token);
    Ok(frame)
}

pub fn decode(message: Message, frame: &[u8]) -> Result<&[u8], InvalidTokenFrame> {
    let (header, token) = frame
        .split_first_chunk::<HEADER_BYTES>()
        .ok_or(InvalidTokenFrame)?;
    if token.len() != token_length(message, header)? {
        return Err(InvalidTokenFrame);
    }
    Ok(token)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vault_selection_requires_a_single_nonzero_vault_id() {
        let vault = VaultId([1; 16]);
        let enrollment = select_vault_for(vault, VaultPurpose::InitialEnrollment).unwrap();
        assert_eq!(
            decode_vault_request(&enrollment),
            Ok((vault, VaultPurpose::InitialEnrollment))
        );
        assert!(decode_vault_selection(&enrollment).is_err());
        let mut frame = select_vault(vault).unwrap();
        assert_eq!(decode_vault_selection(&frame), Ok(vault));
        assert!(decode_vault_selection(&frame[..20]).is_err());
        assert!(decode_vault_selection(&[frame.as_slice(), &[0]].concat()).is_err());
        frame[4] = 2;
        assert!(decode_vault_selection(&frame).is_err());
        frame = select_vault(vault).unwrap();
        frame[5..].fill(0);
        assert!(decode_vault_selection(&frame).is_err());
        assert!(select_vault(VaultId([0; 16])).is_err());
    }

    #[test]
    fn account_frames_reject_mismatched_direction_and_overlong_tokens() {
        let mut frame = encode(Message::Initiate, &[4, 5, 6]).unwrap();
        assert_eq!(decode(Message::Initiate, &frame), Ok(&[4, 5, 6][..]));
        assert_eq!(decode(Message::Response, &frame), Err(InvalidTokenFrame));
        assert_eq!(
            decode(Message::Initiate, &frame[..7]),
            Err(InvalidTokenFrame)
        );
        frame.push(7);
        assert_eq!(decode(Message::Initiate, &frame), Err(InvalidTokenFrame));
        assert_eq!(encode(Message::Response, &[]), Err(InvalidTokenFrame));
        assert!(token_length(Message::Initiate, &[1, 1, 0, 1, 0]).is_err());
    }
}
