//! Authenticated wrapping for version and collection keys. The service supplies
//! trusted identities and enforces enrollment and recovery authorization.

pub mod backup_seal;
pub mod recovery;

use chacha20poly1305::{AeadInOut, KeyInit, XChaCha20Poly1305};
use vault_protocol::VaultId;
use zeroize::Zeroizing;

use super::{
    manifest::ManifestId,
    object::{ObjectIdentity, VersionKey},
};
use crate::{
    crypto::{derive_recipient_key, random_key},
    policy::PrincipalId,
};

const VERSION_HEADER: [u8; 8] = *b"MXENV\0\x01V";
const COLLECTION_HEADER: [u8; 8] = *b"MXENV\0\x02C";
const LEDGER_BACKUP_HEADER: [u8; 8] = *b"MXLBK\0\x01\0";
const NONCE_END: usize = 8 + 24;
const KEY_END: usize = NONCE_END + 32;
pub const ENVELOPE_BYTES: usize = KEY_END + 16;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CollectionIdentity {
    pub vault: VaultId,
    pub collection: [u8; 16],
    /// Identifies the expected generation of the collection's wrapping key.
    pub key_id: [u8; 16],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RecipientKind {
    Credential,
    Recovery,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RecipientIdentity {
    pub vault: VaultId,
    pub kind: RecipientKind,
    pub principal: PrincipalId,
    /// Stable enrollment or recovery record ID from trusted service metadata.
    pub record_id: [u8; 16],
    pub key_id: [u8; 16],
}

#[derive(Debug)]
pub enum Error {
    InvalidEnvelope,
    WrongVault,
    WrongRecipientKind,
    Derivation,
    Authentication,
    Entropy(getrandom::Error),
}

pub struct CollectionKey {
    identity: CollectionIdentity,
    secret: Zeroizing<[u8; 32]>,
}

pub struct RecipientKey {
    identity: RecipientIdentity,
    secret: Zeroizing<[u8; 32]>,
}

/// High-entropy secret for the offline recovery package. Keep it separate from
/// encrypted vault data and serialize only through the recovery package path.
pub struct RecoverySecret(Zeroizing<[u8; 32]>);

impl RecoverySecret {
    pub fn generate() -> Result<Self, Error> {
        random_key().map(Self).map_err(Error::Entropy)
    }

    /// Call after the service has checked the offline package and its identity.
    pub fn from_offline_package(secret: Zeroizing<[u8; 32]>) -> Self {
        Self(secret)
    }

    pub fn material_for_offline_package(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn recipient_key(&self, identity: RecipientIdentity) -> Result<RecipientKey, Error> {
        if identity.kind != RecipientKind::Recovery {
            return Err(Error::WrongRecipientKind);
        }
        RecipientKey::derive(identity, &self.0)
    }
}

impl CollectionKey {
    /// Allocate a fresh key for a new, service-assigned collection key ID.
    pub fn generate(identity: CollectionIdentity) -> Result<Self, Error> {
        Ok(Self {
            identity,
            secret: random_key().map_err(Error::Entropy)?,
        })
    }

    pub fn identity(&self) -> CollectionIdentity {
        self.identity
    }

    /// Locate one unpublished directory for the exact approved migration.
    pub fn folder_stage_id(
        &self,
        inventory: [u8; 32],
        volume: u64,
        file: [u8; 16],
    ) -> Result<ManifestId, Error> {
        self.migration_stage_id(
            b"Mexasafe folder migration manifest slot v1",
            inventory,
            volume,
            file,
        )
    }

    /// Locate the private checkpoint manifest for one completed source file.
    pub fn migration_file_stage_id(
        &self,
        inventory: [u8; 32],
        volume: u64,
        file: [u8; 16],
    ) -> Result<ManifestId, Error> {
        self.migration_stage_id(
            b"Mexasafe folder migration file slot v1",
            inventory,
            volume,
            file,
        )
    }

    fn migration_stage_id(
        &self,
        purpose: &[u8],
        inventory: [u8; 32],
        volume: u64,
        file: [u8; 16],
    ) -> Result<ManifestId, Error> {
        let context = [
            purpose,
            &collection_context(self.identity),
            &inventory,
            &volume.to_le_bytes(),
            &file,
        ]
        .concat();
        let id = derive_recipient_key(&self.secret, &context).map_err(|_| Error::Derivation)?;
        Ok(ManifestId {
            directory: id[..16].try_into().unwrap(),
            revision: id[16..].try_into().unwrap(),
        })
    }

    pub(super) fn cipher(&self) -> XChaCha20Poly1305 {
        XChaCha20Poly1305::new((&*self.secret).into())
    }

    pub fn wrap_version(
        &self,
        object: ObjectIdentity,
        key: &VersionKey,
    ) -> Result<[u8; ENVELOPE_BYTES], Error> {
        let aad = self.version_aad(object)?;
        wrap(&self.secret, key.wrapping_material(), VERSION_HEADER, &aad)
    }

    pub fn unwrap_version(
        &self,
        object: ObjectIdentity,
        envelope: &[u8],
    ) -> Result<VersionKey, Error> {
        let aad = self.version_aad(object)?;
        unwrap(&self.secret, envelope, VERSION_HEADER, &aad).map(VersionKey::from_unwrapped)
    }

    fn version_aad(&self, object: ObjectIdentity) -> Result<[u8; 88], Error> {
        if object.vault != self.identity.vault {
            return Err(Error::WrongVault);
        }
        let mut aad = [0; 88];
        aad[..8].copy_from_slice(&VERSION_HEADER);
        aad[8..56].copy_from_slice(&collection_context(self.identity));
        aad[56..72].copy_from_slice(&object.object.0);
        aad[72..].copy_from_slice(&object.version.0);
        Ok(aad)
    }
}

impl RecipientKey {
    /// Accept the 32-byte PRF result from the verified external credential.
    /// The service must validate authentication and PRF capability before
    /// invoking this API. This operation does not establish hardware presence.
    pub fn from_verified_prf(
        identity: RecipientIdentity,
        output: Zeroizing<[u8; 32]>,
    ) -> Result<Self, Error> {
        if identity.kind != RecipientKind::Credential {
            return Err(Error::WrongRecipientKind);
        }
        Self::derive(identity, &output)
    }

    fn derive(identity: RecipientIdentity, material: &[u8; 32]) -> Result<Self, Error> {
        let mut context = [0; 73];
        context[..8].copy_from_slice(b"MXKDF\0\x01\0");
        context[8..24].copy_from_slice(&identity.vault.0);
        context[24..].copy_from_slice(&recipient_context(identity));
        let secret = derive_recipient_key(material, &context).map_err(|_| Error::Derivation)?;
        Ok(Self { identity, secret })
    }

    pub fn identity(&self) -> RecipientIdentity {
        self.identity
    }

    pub fn wrap_collection(&self, key: &CollectionKey) -> Result<[u8; ENVELOPE_BYTES], Error> {
        let aad = self.collection_aad(key.identity)?;
        wrap(&self.secret, &key.secret, COLLECTION_HEADER, &aad)
    }

    pub fn unwrap_collection(
        &self,
        identity: CollectionIdentity,
        envelope: &[u8],
    ) -> Result<CollectionKey, Error> {
        let aad = self.collection_aad(identity)?;
        let secret = unwrap(&self.secret, envelope, COLLECTION_HEADER, &aad)?;
        Ok(CollectionKey { identity, secret })
    }

    /// The service must authenticate a separately configured vault backup custodian.
    pub fn wrap_ledger_backup_key(
        &self,
        vault: VaultId,
        backup: [u8; 16],
        key: &[u8; 32],
    ) -> Result<[u8; ENVELOPE_BYTES], Error> {
        let aad = self.ledger_backup_aad(vault, backup)?;
        wrap(&self.secret, key, LEDGER_BACKUP_HEADER, &aad)
    }

    pub fn unwrap_ledger_backup_key(
        &self,
        vault: VaultId,
        backup: [u8; 16],
        envelope: &[u8],
    ) -> Result<Zeroizing<[u8; 32]>, Error> {
        let aad = self.ledger_backup_aad(vault, backup)?;
        unwrap(&self.secret, envelope, LEDGER_BACKUP_HEADER, &aad)
    }

    fn ledger_backup_aad(&self, vault: VaultId, backup: [u8; 16]) -> Result<[u8; 89], Error> {
        if self.identity.kind != RecipientKind::Recovery {
            return Err(Error::WrongRecipientKind);
        }
        if self.identity.vault != vault {
            return Err(Error::WrongVault);
        }
        if backup == [0; 16] {
            return Err(Error::InvalidEnvelope);
        }
        let mut aad = [0; 89];
        aad[..8].copy_from_slice(&LEDGER_BACKUP_HEADER);
        aad[8..24].copy_from_slice(&vault.0);
        aad[24..40].copy_from_slice(&backup);
        aad[40..].copy_from_slice(&recipient_context(self.identity));
        Ok(aad)
    }

    fn collection_aad(&self, collection: CollectionIdentity) -> Result<[u8; 105], Error> {
        if collection.vault != self.identity.vault {
            return Err(Error::WrongVault);
        }
        let mut aad = [0; 105];
        aad[..8].copy_from_slice(&COLLECTION_HEADER);
        aad[8..56].copy_from_slice(&collection_context(collection));
        aad[56..].copy_from_slice(&recipient_context(self.identity));
        Ok(aad)
    }
}

fn recipient_context(identity: RecipientIdentity) -> [u8; 49] {
    let mut context = [0; 49];
    context[0] = match identity.kind {
        RecipientKind::Credential => 1,
        RecipientKind::Recovery => 2,
    };
    context[1..17].copy_from_slice(&identity.principal.0);
    context[17..33].copy_from_slice(&identity.record_id);
    context[33..].copy_from_slice(&identity.key_id);
    context
}

pub(super) fn is_collection_envelope(envelope: &[u8; ENVELOPE_BYTES]) -> bool {
    envelope.starts_with(&COLLECTION_HEADER)
}

pub(super) fn collection_context(identity: CollectionIdentity) -> [u8; 48] {
    let mut context = [0; 48];
    context[..16].copy_from_slice(&identity.vault.0);
    context[16..32].copy_from_slice(&identity.collection);
    context[32..].copy_from_slice(&identity.key_id);
    context
}

fn wrap(
    key: &[u8; 32],
    plaintext: &[u8; 32],
    header: [u8; 8],
    aad: &[u8],
) -> Result<[u8; ENVELOPE_BYTES], Error> {
    let mut nonce = [0; 24];
    getrandom::fill(&mut nonce).map_err(Error::Entropy)?;
    let mut buffer = Zeroizing::new([0; 32]);
    buffer.copy_from_slice(plaintext);
    let cipher = XChaCha20Poly1305::new(key.into());
    let tag = cipher
        .encrypt_inout_detached(&nonce.into(), aad, buffer.as_mut().into())
        .map_err(|_| Error::Authentication)?;
    let mut envelope = [0; ENVELOPE_BYTES];
    envelope[..8].copy_from_slice(&header);
    envelope[8..NONCE_END].copy_from_slice(&nonce);
    envelope[NONCE_END..KEY_END].copy_from_slice(buffer.as_ref());
    envelope[KEY_END..].copy_from_slice(&tag);
    Ok(envelope)
}

fn unwrap(
    key: &[u8; 32],
    envelope: &[u8],
    header: [u8; 8],
    aad: &[u8],
) -> Result<Zeroizing<[u8; 32]>, Error> {
    if envelope.len() != ENVELOPE_BYTES || envelope[..8] != header {
        return Err(Error::InvalidEnvelope);
    }
    let nonce: [u8; 24] = envelope[8..NONCE_END]
        .try_into()
        .map_err(|_| Error::InvalidEnvelope)?;
    let tag: [u8; 16] = envelope[KEY_END..]
        .try_into()
        .map_err(|_| Error::InvalidEnvelope)?;
    let mut buffer = Zeroizing::new([0; 32]);
    buffer.copy_from_slice(&envelope[NONCE_END..KEY_END]);
    XChaCha20Poly1305::new(key.into())
        .decrypt_inout_detached(&nonce.into(), aad, buffer.as_mut().into(), &tag.into())
        .map_err(|_| Error::Authentication)?;
    Ok(buffer)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recipient_derivation_matches_reference_and_separates_roles() {
        // Independent RFC 5869 extract and single-block expand using Python
        // hmac/SHA-256, with fixed synthetic inputs for the v1 info encoding.
        let credential = RecipientIdentity {
            vault: VaultId([1; 16]),
            kind: RecipientKind::Credential,
            principal: PrincipalId([6; 16]),
            record_id: [7; 16],
            key_id: [8; 16],
        };
        let recovery = RecipientIdentity {
            kind: RecipientKind::Recovery,
            ..credential
        };
        let secret = RecoverySecret::from_offline_package(Zeroizing::new([9; 32]));
        let credential_key =
            RecipientKey::from_verified_prf(credential, Zeroizing::new([9; 32])).unwrap();
        let recovery_key = secret.recipient_key(recovery).unwrap();
        assert_eq!(
            *credential_key.secret,
            [
                0x25, 0x52, 0x61, 0xfb, 0xe4, 0x31, 0xeb, 0x84, 0x1a, 0xce, 0x26, 0x27, 0xe1, 0xeb,
                0x00, 0x7d, 0x25, 0x38, 0x7e, 0x48, 0x35, 0xca, 0x2b, 0x68, 0x73, 0xb5, 0x8b, 0xbb,
                0xf6, 0xe7, 0x58, 0x0d,
            ]
        );
        assert_eq!(
            *recovery_key.secret,
            [
                0x21, 0x6d, 0x6b, 0xf6, 0xaf, 0xc0, 0x6e, 0xf9, 0x90, 0x38, 0xdf, 0x7e, 0xbd, 0x45,
                0x5e, 0x6d, 0xb5, 0x8a, 0xe6, 0x2a, 0x30, 0xc0, 0xaa, 0xf5, 0x66, 0x80, 0x2d, 0xa2,
                0x0d, 0xae, 0x77, 0x41,
            ]
        );
        assert!(matches!(
            secret.recipient_key(credential),
            Err(Error::WrongRecipientKind)
        ));
        assert!(matches!(
            RecipientKey::from_verified_prf(recovery, Zeroizing::new([9; 32])),
            Err(Error::WrongRecipientKind)
        ));
    }
}
