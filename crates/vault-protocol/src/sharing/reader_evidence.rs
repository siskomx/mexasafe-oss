//! Short-lived proof for a pinned recipient app and monitored key.

use super::{broker_proof, document::Open};

const CHALLENGE: &[u8; 6] = b"MXRE\x01\x01";
const PROOF: &[u8; 6] = b"MXRE\x01\x02";
pub const RENEW_REQUEST: [u8; super::lease::FRAME_BYTES] = *b"MXRE\x01\x03";
const PURPOSE: &[u8] = b"Mexasafe read-handle evidence 1";
const CLAIM_BYTES: usize = 3 * 32 + 2;
pub const CHALLENGE_BYTES: usize = CHALLENGE.len() + 32;
pub const PROOF_BYTES: usize = PROOF.len() + CLAIM_BYTES + 64;
pub const SIGNED_BYTES: usize = PURPOSE.len() + broker_proof::SIGNED_BYTES + CLAIM_BYTES;
pub const MAX_PRESENCE_MS: u16 = 2_000;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InvalidFrame;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReaderPins {
    pub broker_image: [u8; 32],
    pub reader_image: [u8; 32],
    pub publisher: [u8; 32],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Claims {
    pub pins: ReaderPins,
    /// Remaining monitored presence at the recipient at signing time.
    pub presence_ms: u16,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Proof {
    pub claims: Claims,
    pub signature: [u8; 64],
}

pub fn encode_challenge(nonce: [u8; 32]) -> Result<[u8; CHALLENGE_BYTES], InvalidFrame> {
    if nonce == [0; 32] {
        return Err(InvalidFrame);
    }
    let mut frame = [0; CHALLENGE_BYTES];
    frame[..CHALLENGE.len()].copy_from_slice(CHALLENGE);
    frame[CHALLENGE.len()..].copy_from_slice(&nonce);
    Ok(frame)
}

pub fn decode_challenge(frame: &[u8]) -> Result<[u8; 32], InvalidFrame> {
    let nonce: [u8; 32] = frame
        .strip_prefix(CHALLENGE)
        .ok_or(InvalidFrame)?
        .try_into()
        .map_err(|_| InvalidFrame)?;
    if nonce == [0; 32] {
        return Err(InvalidFrame);
    }
    Ok(nonce)
}

impl ReaderPins {
    pub fn is_valid(self) -> bool {
        self.broker_image != [0; 32] && self.reader_image != [0; 32] && self.publisher != [0; 32]
    }
}

impl Claims {
    fn is_valid(self) -> bool {
        self.pins.is_valid() && (1..=MAX_PRESENCE_MS).contains(&self.presence_ms)
    }

    fn encode(self) -> Result<[u8; CLAIM_BYTES], InvalidFrame> {
        if !self.is_valid() {
            return Err(InvalidFrame);
        }
        let mut bytes = [0; CLAIM_BYTES];
        bytes[..32].copy_from_slice(&self.pins.broker_image);
        bytes[32..64].copy_from_slice(&self.pins.reader_image);
        bytes[64..96].copy_from_slice(&self.pins.publisher);
        bytes[96..].copy_from_slice(&self.presence_ms.to_le_bytes());
        Ok(bytes)
    }
}

impl Proof {
    pub fn encode(self) -> Result<[u8; PROOF_BYTES], InvalidFrame> {
        let mut frame = [0; PROOF_BYTES];
        let (prefix, body) = frame.split_at_mut(PROOF.len());
        let (claims, signature) = body.split_at_mut(CLAIM_BYTES);
        prefix.copy_from_slice(PROOF);
        claims.copy_from_slice(&self.claims.encode()?);
        signature.copy_from_slice(&self.signature);
        Ok(frame)
    }

    pub fn decode(frame: &[u8]) -> Result<Self, InvalidFrame> {
        let body = frame.strip_prefix(PROOF).ok_or(InvalidFrame)?;
        let (claims, signature) = body
            .split_first_chunk::<CLAIM_BYTES>()
            .ok_or(InvalidFrame)?;
        let claims = Claims {
            pins: ReaderPins {
                broker_image: claims[..32].try_into().map_err(|_| InvalidFrame)?,
                reader_image: claims[32..64].try_into().map_err(|_| InvalidFrame)?,
                publisher: claims[64..96].try_into().map_err(|_| InvalidFrame)?,
            },
            presence_ms: u16::from_le_bytes(claims[96..].try_into().map_err(|_| InvalidFrame)?),
        };
        if !claims.is_valid() {
            return Err(InvalidFrame);
        }
        Ok(Self {
            claims,
            signature: signature.try_into().map_err(|_| InvalidFrame)?,
        })
    }
}

pub fn signed_message(
    nonce: [u8; 32],
    host_binding: [u8; 32],
    scope: Open,
    principal: [u8; 16],
    record: [u8; 16],
    key: [u8; 16],
    claims: Claims,
) -> Result<[u8; SIGNED_BYTES], InvalidFrame> {
    if nonce == [0; 32] || host_binding == [0; 32] {
        return Err(InvalidFrame);
    }
    let context = broker_proof::signed_message(nonce, host_binding, scope, principal, record, key)
        .map_err(|_| InvalidFrame)?;
    let mut message = [0; SIGNED_BYTES];
    let (prefix, rest) = message.split_at_mut(PURPOSE.len());
    let (binding, encoded_claims) = rest.split_at_mut(context.len());
    prefix.copy_from_slice(PURPOSE);
    binding.copy_from_slice(&context);
    encoded_claims.copy_from_slice(&claims.encode()?);
    Ok(message)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames_are_distinct_and_reject_invalid_presence_and_pins() {
        let challenge = encode_challenge([1; 32]).unwrap();
        let proof = Proof {
            claims: Claims {
                pins: ReaderPins {
                    broker_image: [2; 32],
                    reader_image: [3; 32],
                    publisher: [4; 32],
                },
                presence_ms: MAX_PRESENCE_MS,
            },
            signature: [5; 64],
        };
        let bytes = proof.encode().unwrap();
        assert_eq!(decode_challenge(&challenge), Ok([1; 32]));
        assert_eq!(Proof::decode(&bytes), Ok(proof));
        assert!(decode_challenge(&broker_proof::encode_challenge([1; 32])).is_err());
        assert!(Proof::decode(&broker_proof::encode_proof([5; 64])).is_err());
        assert!(encode_challenge([0; 32]).is_err());
        assert!(Proof::decode(&bytes[..bytes.len() - 1]).is_err());
        assert!(Proof::decode(&[bytes.as_slice(), &[0]].concat()).is_err());
        for invalid in [0, MAX_PRESENCE_MS + 1] {
            let mut malformed = bytes;
            malformed[PROOF.len() + 96..PROOF.len() + CLAIM_BYTES]
                .copy_from_slice(&invalid.to_le_bytes());
            assert!(Proof::decode(&malformed).is_err());
        }
        let mut malformed = bytes;
        malformed[PROOF.len()..PROOF.len() + 32].fill(0);
        assert!(Proof::decode(&malformed).is_err());
    }
}
