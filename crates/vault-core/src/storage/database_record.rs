//! Authenticate server-held row ciphertext to its vault, resource, and revision.

use chacha20poly1305::AeadInOut;
use vault_protocol::{
    ResourceId,
    database::{MAX_VALUE_BYTES, RecordId},
};
use zeroize::Zeroizing;

use super::envelope::{CollectionKey, collection_context};

const HEADER: [u8; 8] = *b"MXROW\0\x01\0";
const PREFIX_BYTES: usize = HEADER.len() + 24;
const TAG_BYTES: usize = 16;
pub const MAX_SEALED_BYTES: usize = PREFIX_BYTES + MAX_VALUE_BYTES + TAG_BYTES;

#[derive(Clone, Copy)]
pub struct Context {
    pub resource: ResourceId,
    pub record: RecordId,
    pub revision: u64,
}

#[derive(Debug)]
pub enum Error {
    InvalidEncoding,
    Entropy(getrandom::Error),
    Authentication,
}

pub fn seal(key: &CollectionKey, row: Context, value: &[u8]) -> Result<Vec<u8>, Error> {
    let aad = associated_data(key, row)?;
    if !(1..=MAX_VALUE_BYTES).contains(&value.len()) {
        return Err(Error::InvalidEncoding);
    }
    let mut nonce = [0; 24];
    getrandom::fill(&mut nonce).map_err(Error::Entropy)?;
    let mut payload = Zeroizing::new(value.to_vec());
    let tag = key
        .cipher()
        .encrypt_inout_detached(&nonce.into(), &aad, payload.as_mut_slice().into())
        .map_err(|_| Error::Authentication)?;
    let mut blob = Vec::with_capacity(PREFIX_BYTES + payload.len() + TAG_BYTES);
    blob.extend(HEADER);
    blob.extend(nonce);
    blob.extend_from_slice(&payload);
    blob.extend(tag);
    Ok(blob)
}

pub fn open(key: &CollectionKey, row: Context, blob: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
    if !(PREFIX_BYTES + TAG_BYTES + 1..=MAX_SEALED_BYTES).contains(&blob.len())
        || blob[..HEADER.len()] != HEADER
    {
        return Err(Error::InvalidEncoding);
    }
    let aad = associated_data(key, row)?;
    let nonce: [u8; 24] = blob[HEADER.len()..PREFIX_BYTES]
        .try_into()
        .map_err(|_| Error::InvalidEncoding)?;
    let tag_start = blob.len() - TAG_BYTES;
    let tag: [u8; TAG_BYTES] = blob[tag_start..]
        .try_into()
        .map_err(|_| Error::InvalidEncoding)?;
    let mut plain = Zeroizing::new(blob[PREFIX_BYTES..tag_start].to_vec());
    key.cipher()
        .decrypt_inout_detached(
            &nonce.into(),
            &aad,
            plain.as_mut_slice().into(),
            &tag.into(),
        )
        .map_err(|_| Error::Authentication)?;
    Ok(plain)
}

fn associated_data(key: &CollectionKey, row: Context) -> Result<[u8; 96], Error> {
    if row.record.0 == [0; 16]
        || row.resource.0 == [0; 16]
        || !(1..=i64::MAX as u64).contains(&row.revision)
    {
        return Err(Error::InvalidEncoding);
    }
    let mut aad = [0; 96];
    aad[..8].copy_from_slice(&HEADER);
    aad[8..56].copy_from_slice(&collection_context(key.identity()));
    aad[56..72].copy_from_slice(&row.resource.0);
    aad[72..88].copy_from_slice(&row.record.0);
    aad[88..].copy_from_slice(&row.revision.to_le_bytes());
    Ok(aad)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::envelope::CollectionIdentity;
    use vault_protocol::VaultId;

    #[test]
    fn ciphertext_is_bound_to_the_database_record_and_revision() {
        let key = CollectionKey::generate(CollectionIdentity {
            vault: VaultId([1; 16]),
            collection: [2; 16],
            key_id: [3; 16],
        })
        .unwrap();
        let context = Context {
            resource: ResourceId([4; 16]),
            record: RecordId([5; 16]),
            revision: 1,
        };
        let mut blob = seal(&key, context, b"verified row").unwrap();
        assert_eq!(
            open(&key, context, &blob).unwrap().as_slice(),
            b"verified row"
        );
        for wrong in [
            Context {
                revision: 2,
                ..context
            },
            Context {
                record: RecordId([6; 16]),
                ..context
            },
            Context {
                resource: ResourceId([7; 16]),
                ..context
            },
        ] {
            assert!(matches!(
                open(&key, wrong, &blob),
                Err(Error::Authentication)
            ));
        }
        blob[PREFIX_BYTES] ^= 1;
        assert!(matches!(
            open(&key, context, &blob),
            Err(Error::Authentication)
        ));
    }
}
