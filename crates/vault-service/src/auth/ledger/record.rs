//! Authenticated storage codec for enrollment metadata.

use chacha20poly1305::{AeadInOut, KeyInit, XChaCha20Poly1305};
use vault_core::{
    policy::PrincipalId,
    storage::envelope::{RecipientIdentity, RecipientKind},
};
use vault_protocol::VaultId;
use zeroize::Zeroizing;

use super::{EnrollmentRecord, Error, LedgerKey, VerifiedAssertion};

pub(super) const MARKER: &[u8] = b"Mexasafe credential ledger v1";
const HEADER: [u8; 8] = *b"MXKEY\0\x01\0";
const PREFIX: usize = HEADER.len() + 24;
const TAG: usize = 16;
pub(super) const MAX_SEALED_RECORD: usize = PREFIX + 2048 + TAG;
pub(super) const SEALED_RECORD_OVERHEAD: usize = PREFIX + TAG;

pub(super) struct Stored {
    pub record: EnrollmentRecord,
    pub revoked: bool,
    pub counter: u32,
    pub last_challenge: Option<[u8; 32]>,
}

impl Stored {
    pub fn new(record: EnrollmentRecord) -> Self {
        Self {
            record,
            revoked: false,
            counter: 0,
            last_challenge: None,
        }
    }

    pub(super) fn confirmed(record: EnrollmentRecord, proof: &VerifiedAssertion) -> Self {
        Self {
            record,
            revoked: false,
            counter: proof.observed_counter(),
            last_challenge: Some(proof.challenge()),
        }
    }

    pub fn encode(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::with_capacity(MAX_SEALED_RECORD));
        out.push(u8::from(self.revoked));
        out.extend(self.counter.to_le_bytes());
        match self.last_challenge {
            Some(challenge) => {
                out.push(1);
                out.extend(challenge);
            }
            None => out.push(0),
        }
        out.extend(self.record.recipient.principal.0);
        out.extend(self.record.recipient.key_id);
        out.extend(self.record.sec1_public_key);
        out.extend(self.record.prf_input);
        out.push(self.record.rp_id.len() as u8);
        out.extend((self.record.credential_id.len() as u16).to_le_bytes());
        out.extend_from_slice(self.record.rp_id.as_bytes());
        out.extend_from_slice(&self.record.credential_id);
        out
    }

    pub fn decode(vault: VaultId, id: [u8; 16], mut bytes: &[u8]) -> Result<Self, Error> {
        let revoked = match take::<1>(&mut bytes)?[0] {
            0 => false,
            1 => true,
            _ => return Err(Error::InvalidRecord),
        };
        let counter = u32::from_le_bytes(take(&mut bytes)?);
        let last_challenge = match take::<1>(&mut bytes)?[0] {
            0 => None,
            1 => Some(take(&mut bytes)?),
            _ => return Err(Error::InvalidRecord),
        };
        let recipient = RecipientIdentity {
            vault,
            kind: RecipientKind::Credential,
            principal: PrincipalId(take(&mut bytes)?),
            record_id: id,
            key_id: take(&mut bytes)?,
        };
        let public_key = take(&mut bytes)?;
        let prf_input = take(&mut bytes)?;
        let rp_length = usize::from(take::<1>(&mut bytes)?[0]);
        let id_length = usize::from(u16::from_le_bytes(take(&mut bytes)?));
        if bytes.len() != rp_length + id_length {
            return Err(Error::InvalidRecord);
        }
        let (rp_id, credential_id) = bytes.split_at(rp_length);
        let rp_id = std::str::from_utf8(rp_id).map_err(|_| Error::InvalidRecord)?;
        let record = EnrollmentRecord::new(recipient, rp_id, credential_id, public_key, prf_input)?;
        Ok(Self {
            record,
            revoked,
            counter,
            last_challenge,
        })
    }
}

pub(super) fn seal_row(
    key: &LedgerKey,
    id: [u8; 16],
    revision: i64,
    plain: Zeroizing<Vec<u8>>,
) -> Result<Vec<u8>, Error> {
    seal_payload(key, HEADER, &aad(key.vault, id, revision), plain)
}

pub(super) fn seal_payload(
    key: &LedgerKey,
    header: [u8; 8],
    associated_data: &[u8],
    mut plain: Zeroizing<Vec<u8>>,
) -> Result<Vec<u8>, Error> {
    if plain.len() + PREFIX + TAG > MAX_SEALED_RECORD {
        return Err(Error::InvalidRecord);
    }
    let mut nonce = [0; 24];
    getrandom::fill(&mut nonce).map_err(Error::Entropy)?;
    let tag = XChaCha20Poly1305::new((&*key.bytes).into())
        .encrypt_inout_detached(&nonce.into(), associated_data, plain.as_mut_slice().into())
        .map_err(|_| Error::Authentication)?;
    let mut sealed = Vec::with_capacity(PREFIX + plain.len() + TAG);
    sealed.extend(header);
    sealed.extend(nonce);
    sealed.extend_from_slice(&plain);
    sealed.extend(tag);
    Ok(sealed)
}

pub(super) fn open_row(
    key: &LedgerKey,
    id: [u8; 16],
    revision: i64,
    sealed: &[u8],
) -> Result<Zeroizing<Vec<u8>>, Error> {
    open_payload(key, HEADER, &aad(key.vault, id, revision), sealed)
}

pub(super) fn open_payload(
    key: &LedgerKey,
    header: [u8; 8],
    associated_data: &[u8],
    sealed: &[u8],
) -> Result<Zeroizing<Vec<u8>>, Error> {
    if !(PREFIX + TAG..=MAX_SEALED_RECORD).contains(&sealed.len()) || sealed[..8] != header {
        return Err(Error::InvalidRecord);
    }
    let nonce: [u8; 24] = sealed[8..PREFIX]
        .try_into()
        .map_err(|_| Error::InvalidRecord)?;
    let tag_offset = sealed.len() - TAG;
    let tag: [u8; 16] = sealed[tag_offset..]
        .try_into()
        .map_err(|_| Error::InvalidRecord)?;
    let mut plain = Zeroizing::new(sealed[PREFIX..tag_offset].to_vec());
    XChaCha20Poly1305::new((&*key.bytes).into())
        .decrypt_inout_detached(
            &nonce.into(),
            associated_data,
            plain.as_mut_slice().into(),
            &tag.into(),
        )
        .map_err(|_| Error::Authentication)?;
    Ok(plain)
}

fn aad(vault: VaultId, id: [u8; 16], revision: i64) -> [u8; 48] {
    let mut out = [0; 48];
    out[..8].copy_from_slice(&HEADER);
    out[8..24].copy_from_slice(&vault.0);
    out[24..40].copy_from_slice(&id);
    out[40..].copy_from_slice(&revision.to_le_bytes());
    out
}

fn take<const N: usize>(input: &mut &[u8]) -> Result<[u8; N], Error> {
    let (value, rest) = input.split_first_chunk().ok_or(Error::InvalidRecord)?;
    *input = rest;
    Ok(*value)
}
