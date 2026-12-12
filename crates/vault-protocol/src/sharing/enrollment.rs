//! Ordered frames for the remote initial enrollment ceremony.

use crate::prompt::{
    self, Error,
    enrollment::{self, Creation, Purpose},
};

use super::recipient;

pub const HEADER_BYTES: usize = 3;
const IDENTITY_BYTES: usize = 32;
const ASSERTION_MAX: usize = recipient::HEADER_BYTES
    + 6
    + prompt::MAX_CREDENTIAL_BYTES
    + prompt::MAX_AUTH_DATA_BYTES
    + prompt::MAX_SIGNATURE_BYTES;

#[derive(Clone, Copy)]
pub enum Stage {
    Offer = 21,
    Attestation = 22,
    Confirmation = 23,
    Assertion = 24,
    Committed = 25,
    StatusChallenge = 26,
    StatusProof = 27,
}

impl Stage {
    fn max_payload(self) -> usize {
        match self {
            Self::Offer => IDENTITY_BYTES + enrollment::MAX_STANDARD_CREATION_BYTES,
            Self::Attestation => enrollment::MAX_CAPTURE_BYTES,
            Self::Confirmation => enrollment::MAX_CONFIRMATION_BYTES,
            Self::Assertion => ASSERTION_MAX,
            Self::Committed => recipient::HEADER_BYTES + 32,
            Self::StatusChallenge => 64,
            Self::StatusProof => 65,
        }
    }

    pub fn header(self, length: usize) -> Result<[u8; HEADER_BYTES], Error> {
        if !(1..=self.max_payload()).contains(&length) {
            return Err(Error::InvalidScope);
        }
        let [lo, hi] = u16::try_from(length)
            .map_err(|_| Error::InvalidScope)?
            .to_le_bytes();
        Ok([self as u8, lo, hi])
    }

    pub fn payload_length(self, header: [u8; HEADER_BYTES]) -> Result<usize, Error> {
        let [_, lo, hi] = header;
        let length = usize::from(u16::from_le_bytes([lo, hi]));
        if self.header(length)? != header {
            return Err(Error::InvalidScope);
        }
        Ok(length)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Identity {
    pub record_id: [u8; 16],
    pub key_id: [u8; 16],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Offer<'a> {
    pub identity: Identity,
    pub creation: Creation<'a>,
}

impl Offer<'_> {
    pub fn encode(self) -> Result<Vec<u8>, Error> {
        self.check()?;
        let mut frame = vec![0; Stage::Offer.max_payload()];
        frame[..16].copy_from_slice(&self.identity.record_id);
        frame[16..IDENTITY_BYTES].copy_from_slice(&self.identity.key_id);
        let length = enrollment::encode_creation(&self.creation, &mut frame[IDENTITY_BYTES..])?;
        frame.truncate(IDENTITY_BYTES + length);
        Ok(frame)
    }

    fn check(self) -> Result<(), Error> {
        if self.creation.purpose != Purpose::Initial
            || self.creation.binding.challenge == [0; 32]
            || self.creation.binding.session.0 == [0; 16]
            || self.identity.record_id == [0; 16]
            || self.identity.key_id == [0; 16]
        {
            return Err(Error::InvalidScope);
        }
        Ok(())
    }
}

pub fn decode_offer(payload: &[u8]) -> Result<Offer<'_>, Error> {
    let (identity, payload) = payload
        .split_first_chunk::<IDENTITY_BYTES>()
        .ok_or(Error::InvalidScope)?;
    let (record, key) = identity.split_at(16);
    let identity = Identity {
        record_id: record.try_into().map_err(|_| Error::InvalidScope)?,
        key_id: key.try_into().map_err(|_| Error::InvalidScope)?,
    };
    let offer = Offer {
        identity,
        creation: enrollment::decode_creation(payload)?,
    };
    offer.check()?;
    Ok(offer)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Status {
    Committed = 1,
    Retry = 2,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StatusChallenge {
    pub nonce: [u8; 32],
    pub fingerprint: [u8; 32],
}

impl StatusChallenge {
    pub fn encode(self) -> [u8; 64] {
        let mut frame = [0; 64];
        frame[..32].copy_from_slice(&self.nonce);
        frame[32..].copy_from_slice(&self.fingerprint);
        frame
    }

    pub fn decode(payload: &[u8]) -> Result<Self, Error> {
        let (nonce, fingerprint) = payload
            .split_first_chunk::<32>()
            .ok_or(Error::InvalidScope)?;
        let fingerprint = fingerprint.try_into().map_err(|_| Error::InvalidScope)?;
        if *nonce == [0; 32] || fingerprint == [0; 32] {
            return Err(Error::InvalidScope);
        }
        Ok(Self {
            nonce: *nonce,
            fingerprint,
        })
    }

    pub fn reply(self, status: Status) -> [u8; 65] {
        let mut frame = [0; 65];
        frame[0] = status as u8;
        frame[1..].copy_from_slice(&self.encode());
        frame
    }

    pub fn verify_reply(self, payload: &[u8]) -> Result<Status, Error> {
        let (tag, challenge) = payload.split_first().ok_or(Error::InvalidScope)?;
        if Self::decode(challenge)? != self {
            return Err(Error::WrongBinding);
        }
        match tag {
            1 => Ok(Status::Committed),
            2 => Ok(Status::Retry),
            _ => Err(Error::InvalidScope),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{RequestId, SessionId, VaultId, prompt::Binding};

    #[test]
    fn enrollment_status_proof_requires_the_nonce_and_exact_fingerprint() {
        let challenge = StatusChallenge {
            nonce: [1; 32],
            fingerprint: [2; 32],
        };
        assert_eq!(StatusChallenge::decode(&challenge.encode()), Ok(challenge));
        for status in [Status::Committed, Status::Retry] {
            let payload = challenge.reply(status);
            assert_eq!(challenge.verify_reply(&payload), Ok(status));
            let wrong_nonce = StatusChallenge {
                nonce: [3; 32],
                ..challenge
            };
            let wrong_fingerprint = StatusChallenge {
                fingerprint: [4; 32],
                ..challenge
            };
            assert!(wrong_nonce.verify_reply(&payload).is_err());
            assert!(wrong_fingerprint.verify_reply(&payload).is_err());
            assert!(challenge.verify_reply(&payload[..64]).is_err());
        }
    }

    #[test]
    fn enrollment_role_and_offer_scope_are_checked() {
        let mut offer = Offer {
            identity: Identity {
                record_id: [1; 16],
                key_id: [2; 16],
            },
            creation: Creation {
                binding: Binding {
                    id: RequestId([3; 16]),
                    session: SessionId([4; 16]),
                    challenge: [5; 32],
                },
                vault: VaultId([6; 16]),
                principal: [7; 16],
                purpose: Purpose::Initial,
                verify_for_ms: 5000,
                user_label: "Recipient",
                vault_label: "Example vault",
                rp_id: "vault.example.invalid",
            },
        };
        let body = offer.encode().unwrap();
        assert_eq!(decode_offer(&body).unwrap(), offer);
        let header = Stage::Offer.header(body.len()).unwrap();
        assert_eq!(Stage::Offer.payload_length(header), Ok(body.len()));
        assert!(Stage::Attestation.payload_length(header).is_err());
        assert!(
            Stage::Attestation
                .header(enrollment::MAX_CAPTURE_BYTES + 1)
                .is_err()
        );
        assert!(decode_offer(&body[..body.len() - 1]).is_err());
        offer.creation.purpose = Purpose::Replacement;
        assert!(offer.encode().is_err());
        offer.creation.purpose = Purpose::SharedInitial {
            host_label: "host.example.invalid",
        };
        assert!(offer.encode().is_err());
        // Even a valid local approval frame cannot be supplied by the remote peer.
        let mut remote = vec![0; Stage::Offer.max_payload()];
        remote[..IDENTITY_BYTES].copy_from_slice(&body[..IDENTITY_BYTES]);
        let used =
            enrollment::encode_creation(&offer.creation, &mut remote[IDENTITY_BYTES..]).unwrap();
        assert!(decode_offer(&remote[..IDENTITY_BYTES + used]).is_err());
    }
}
