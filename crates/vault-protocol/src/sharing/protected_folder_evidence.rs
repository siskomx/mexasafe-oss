//! Broker evidence for a recipient protected-folder mount.

use crate::ProfileId;

use super::{broker_proof, document::Open, reader_evidence::MAX_PRESENCE_MS};

/// Reserved broker route for a recipient mount. This identifier cannot name an app.
pub const PROTECTED_SHARE_PROFILE: ProfileId = ProfileId([0xfd; 16]);

const CHALLENGE: &[u8; 6] = b"MXPF\x01\x01";
const PROOF: &[u8; 6] = b"MXPF\x01\x02";
const PURPOSE: &[u8] = b"Mexasafe protected-folder evidence 1";
const CLAIM_BYTES: usize = 32 + 32 + 2;
pub const CHALLENGE_BYTES: usize = CHALLENGE.len() + 32;
pub const PROOF_BYTES: usize = PROOF.len() + CLAIM_BYTES + 64;
pub const SIGNED_BYTES: usize = PURPOSE.len() + broker_proof::SIGNED_BYTES + CLAIM_BYTES;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InvalidFrame;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MountPins {
    pub broker_image: [u8; 32],
    /// Digest of the reviewed mount location and program allow-list.
    pub mount_policy: [u8; 32],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Claims {
    pub pins: MountPins,
    pub presence_ms: u16,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Proof {
    pub claims: Claims,
    pub signature: [u8; 64],
}

pub struct Binding {
    pub nonce: [u8; 32],
    pub host_channel: [u8; 32],
    pub scope: Open,
    pub principal: [u8; 16],
    pub credential: [u8; 16],
    pub generation: [u8; 16],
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
    let nonce = frame
        .strip_prefix(CHALLENGE)
        .ok_or(InvalidFrame)?
        .try_into()
        .map_err(|_| InvalidFrame)?;
    (nonce != [0; 32]).then_some(nonce).ok_or(InvalidFrame)
}

impl MountPins {
    pub fn is_valid(self) -> bool {
        self.broker_image != [0; 32] && self.mount_policy != [0; 32]
    }
}

impl Claims {
    fn valid(self) -> bool {
        self.pins.is_valid() && (1..=MAX_PRESENCE_MS).contains(&self.presence_ms)
    }

    fn encode(self) -> Result<[u8; CLAIM_BYTES], InvalidFrame> {
        if !self.valid() {
            return Err(InvalidFrame);
        }
        let mut bytes = [0; CLAIM_BYTES];
        bytes[..32].copy_from_slice(&self.pins.broker_image);
        bytes[32..64].copy_from_slice(&self.pins.mount_policy);
        bytes[64..].copy_from_slice(&self.presence_ms.to_le_bytes());
        Ok(bytes)
    }
}

impl Proof {
    pub fn encode(self) -> Result<[u8; PROOF_BYTES], InvalidFrame> {
        if self.signature == [0; 64] {
            return Err(InvalidFrame);
        }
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
        let signature = signature.try_into().map_err(|_| InvalidFrame)?;
        let claims = Claims {
            pins: MountPins {
                broker_image: claims[..32].try_into().map_err(|_| InvalidFrame)?,
                mount_policy: claims[32..64].try_into().map_err(|_| InvalidFrame)?,
            },
            presence_ms: u16::from_le_bytes(claims[64..].try_into().map_err(|_| InvalidFrame)?),
        };
        if !claims.valid() || signature == [0; 64] {
            return Err(InvalidFrame);
        }
        Ok(Self { claims, signature })
    }
}

pub fn signed_message(
    binding: &Binding,
    claims: Claims,
) -> Result<[u8; SIGNED_BYTES], InvalidFrame> {
    if binding.nonce == [0; 32]
        || binding.host_channel == [0; 32]
        || [binding.principal, binding.credential, binding.generation].contains(&[0; 16])
    {
        return Err(InvalidFrame);
    }
    let context = broker_proof::signed_message(
        binding.nonce,
        binding.host_channel,
        binding.scope,
        binding.principal,
        binding.credential,
        binding.generation,
    )
    .map_err(|_| InvalidFrame)?;
    let mut message = [0; SIGNED_BYTES];
    let (purpose, body) = message.split_at_mut(PURPOSE.len());
    let (binding, encoded_claims) = body.split_at_mut(context.len());
    purpose.copy_from_slice(PURPOSE);
    binding.copy_from_slice(&context);
    encoded_claims.copy_from_slice(&claims.encode()?);
    Ok(message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ProfileId, ResourceId, VaultId, broker::Mode, sharing::reader_evidence};

    fn claims() -> Claims {
        Claims {
            pins: MountPins {
                broker_image: [1; 32],
                mount_policy: [2; 32],
            },
            presence_ms: MAX_PRESENCE_MS,
        }
    }

    #[test]
    fn mount_evidence_rejects_legacy_reader_frames_and_unbounded_claims() {
        let challenge = encode_challenge([1; 32]).unwrap();
        assert!(reader_evidence::decode_challenge(&challenge).is_err());
        assert!(decode_challenge(&reader_evidence::encode_challenge([1; 32]).unwrap()).is_err());
        assert_eq!(decode_challenge(&challenge), Ok([1; 32]));

        let proof = Proof {
            claims: claims(),
            signature: [3; 64],
        };
        let frame = proof.encode().unwrap();
        assert_eq!(Proof::decode(&frame), Ok(proof));
        assert!(reader_evidence::Proof::decode(&frame).is_err());
        assert!(Proof::decode(&frame[..frame.len() - 1]).is_err());
        assert!(Proof::decode(&[frame.as_slice(), &[0]].concat()).is_err());
        let mut malformed = frame;
        malformed[PROOF.len() + 32..PROOF.len() + 64].fill(0);
        assert!(Proof::decode(&malformed).is_err());
        for presence_ms in [0, MAX_PRESENCE_MS + 1] {
            assert!(
                Proof {
                    claims: Claims {
                        presence_ms,
                        ..claims()
                    },
                    ..proof
                }
                .encode()
                .is_err()
            );
        }
    }

    #[test]
    fn signed_evidence_binds_host_generation_scope_and_mount_policy() {
        let mut binding = Binding {
            nonce: [1; 32],
            host_channel: [2; 32],
            scope: Open {
                vault: VaultId([3; 16]),
                resource: ResourceId([4; 16]),
                profile: ProfileId([5; 16]),
                mode: Mode::View,
            },
            principal: [6; 16],
            credential: [7; 16],
            generation: [8; 16],
        };
        let original = signed_message(&binding, claims()).unwrap();
        binding.host_channel = [9; 32];
        assert_ne!(signed_message(&binding, claims()).unwrap(), original);
        binding.host_channel = [2; 32];
        binding.generation = [9; 16];
        assert_ne!(signed_message(&binding, claims()).unwrap(), original);
        binding.generation = [8; 16];
        binding.scope.mode = Mode::Edit;
        assert_ne!(signed_message(&binding, claims()).unwrap(), original);
        binding.scope.mode = Mode::View;
        let mut altered = claims();
        altered.pins.mount_policy = [9; 32];
        assert_ne!(signed_message(&binding, altered).unwrap(), original);
        binding.host_channel = [0; 32];
        assert!(signed_message(&binding, altered).is_err());
    }
}
