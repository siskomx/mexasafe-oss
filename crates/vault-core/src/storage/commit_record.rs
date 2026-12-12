//! Authenticated root records shared by storage backends.

use chacha20poly1305::AeadInOut;

use super::{
    envelope::{CollectionKey, collection_context},
    manifest::ManifestId,
};

const RECORD_HEADER: [u8; 8] = *b"MXCMT\0\x01\0";
pub(super) const RECORD_BYTES: usize = 8 + 24 + 32 + 32 + 16;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Head {
    pub sequence: u64,
    pub root: ManifestId,
}

#[derive(Debug)]
pub enum RecordError {
    InvalidRecord,
    Entropy(getrandom::Error),
}

pub(super) fn id_bytes(id: ManifestId) -> [u8; 32] {
    let mut bytes = [0; 32];
    bytes[..16].copy_from_slice(&id.directory);
    bytes[16..].copy_from_slice(&id.revision);
    bytes
}

fn record_aad(key: &CollectionKey, sequence: u64) -> [u8; 64] {
    let mut aad = [0; 64];
    aad[..8].copy_from_slice(&RECORD_HEADER);
    aad[8..56].copy_from_slice(&collection_context(key.identity()));
    aad[56..].copy_from_slice(&sequence.to_le_bytes());
    aad
}

pub(super) fn seal_record(
    key: &CollectionKey,
    next: Head,
    previous: Option<ManifestId>,
) -> Result<[u8; RECORD_BYTES], RecordError> {
    let mut nonce = [0; 24];
    getrandom::fill(&mut nonce).map_err(RecordError::Entropy)?;
    let mut record = [0; RECORD_BYTES];
    record[..8].copy_from_slice(&RECORD_HEADER);
    record[8..32].copy_from_slice(&nonce);
    record[32..64].copy_from_slice(&id_bytes(next.root));
    if let Some(previous) = previous {
        record[64..96].copy_from_slice(&id_bytes(previous));
    }
    let tag = key
        .cipher()
        .encrypt_inout_detached(
            &nonce.into(),
            &record_aad(key, next.sequence),
            (&mut record[32..96]).into(),
        )
        .map_err(|_| RecordError::InvalidRecord)?;
    record[96..].copy_from_slice(&tag);
    Ok(record)
}

pub(super) fn open_record(
    key: &CollectionKey,
    sequence: u64,
    record: &[u8],
) -> Result<(ManifestId, [u8; 32]), RecordError> {
    if sequence == 0 || record.len() != RECORD_BYTES || record[..8] != RECORD_HEADER {
        return Err(RecordError::InvalidRecord);
    }
    let nonce: [u8; 24] = record[8..32]
        .try_into()
        .map_err(|_| RecordError::InvalidRecord)?;
    let tag: [u8; 16] = record[96..]
        .try_into()
        .map_err(|_| RecordError::InvalidRecord)?;
    let mut payload: [u8; 64] = record[32..96]
        .try_into()
        .map_err(|_| RecordError::InvalidRecord)?;
    key.cipher()
        .decrypt_inout_detached(
            &nonce.into(),
            &record_aad(key, sequence),
            payload.as_mut_slice().into(),
            &tag.into(),
        )
        .map_err(|_| RecordError::InvalidRecord)?;
    let root = ManifestId {
        directory: payload[..16]
            .try_into()
            .map_err(|_| RecordError::InvalidRecord)?,
        revision: payload[16..32]
            .try_into()
            .map_err(|_| RecordError::InvalidRecord)?,
    };
    let previous = payload[32..]
        .try_into()
        .map_err(|_| RecordError::InvalidRecord)?;
    Ok((root, previous))
}
