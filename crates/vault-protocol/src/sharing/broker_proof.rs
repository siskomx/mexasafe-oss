//! Fixed-size proof of a provisioned recipient broker key.

use super::document::{InvalidScope, OPEN_BYTES, Open};

const CHALLENGE: &[u8; 6] = b"MXBP\x01\x01";
const PROOF: &[u8; 6] = b"MXBP\x01\x02";
const PURPOSE: &[u8; 23] = b"Mexasafe broker proof 1";
pub const CHALLENGE_BYTES: usize = CHALLENGE.len() + 32;
pub const PROOF_BYTES: usize = PROOF.len() + 64;
pub const SIGNED_BYTES: usize = PURPOSE.len() + 32 + 32 + OPEN_BYTES + 16 * 3;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InvalidFrame;

pub fn encode_challenge(nonce: [u8; 32]) -> [u8; CHALLENGE_BYTES] {
    let mut bytes = [0; CHALLENGE_BYTES];
    bytes[..CHALLENGE.len()].copy_from_slice(CHALLENGE);
    bytes[CHALLENGE.len()..].copy_from_slice(&nonce);
    bytes
}

pub fn decode_challenge(bytes: &[u8]) -> Result<[u8; 32], InvalidFrame> {
    let nonce = bytes.strip_prefix(CHALLENGE).ok_or(InvalidFrame)?;
    let nonce = <[u8; 32]>::try_from(nonce).map_err(|_| InvalidFrame)?;
    (nonce != [0; 32]).then_some(nonce).ok_or(InvalidFrame)
}

pub fn encode_proof(signature: [u8; 64]) -> [u8; PROOF_BYTES] {
    let mut bytes = [0; PROOF_BYTES];
    bytes[..PROOF.len()].copy_from_slice(PROOF);
    bytes[PROOF.len()..].copy_from_slice(&signature);
    bytes
}

pub fn decode_proof(bytes: &[u8]) -> Result<[u8; 64], InvalidFrame> {
    bytes
        .strip_prefix(PROOF)
        .ok_or(InvalidFrame)?
        .try_into()
        .map_err(|_| InvalidFrame)
}

pub fn signed_message(
    nonce: [u8; 32],
    host_binding: [u8; 32],
    scope: Open,
    principal: [u8; 16],
    record: [u8; 16],
    key: [u8; 16],
) -> Result<[u8; SIGNED_BYTES], InvalidScope> {
    let scope = scope.encode()?;
    let mut message = [0; SIGNED_BYTES];
    let mut remaining = message.as_mut_slice();
    for value in [
        PURPOSE.as_slice(),
        &nonce,
        &host_binding,
        &scope,
        &principal,
        &record,
        &key,
    ] {
        let (target, rest) = remaining.split_at_mut(value.len());
        target.copy_from_slice(value);
        remaining = rest;
    }
    Ok(message)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn broker_proof_frames_enforce_role_length_and_nonzero_challenge() {
        let challenge = encode_challenge([1; 32]);
        let proof = encode_proof([2; 64]);
        assert_eq!(decode_challenge(&challenge), Ok([1; 32]));
        assert_eq!(decode_proof(&proof), Ok([2; 64]));
        assert_eq!(
            decode_challenge(&encode_challenge([0; 32])),
            Err(InvalidFrame)
        );
        assert_eq!(decode_challenge(&proof), Err(InvalidFrame));
        assert_eq!(decode_proof(&challenge), Err(InvalidFrame));
        assert_eq!(
            decode_challenge(&challenge[..CHALLENGE_BYTES - 1]),
            Err(InvalidFrame)
        );
        assert_eq!(
            decode_proof(&[proof.as_slice(), &[0]].concat()),
            Err(InvalidFrame)
        );
    }
}
