//! Backups that run without the recovery keys (ADR 0817).
//!
//! The backup custodian's P-256 key pair and the archive authentication key
//! are derived from the custodian recipient key, so the offline recovery
//! package is unchanged. The service holds only the public key and the
//! authentication key. Opening a sealed ledger key needs the recovery media.

use chacha20poly1305::{AeadInOut, KeyInit, XChaCha20Poly1305};
use p256::{NonZeroScalar, PublicKey, ecdh::diffie_hellman, elliptic_curve::sec1::ToSec1Point};
use vault_protocol::VaultId;
use zeroize::Zeroizing;

use super::{
    ENVELOPE_BYTES, Error, RecipientIdentity, RecipientKey, RecipientKind, recipient_context,
    unwrap, wrap,
};
use crate::crypto::derive_recipient_key;

const SEALED_LEDGER_HEADER: [u8; 8] = *b"MXLBK\0\x02\0";
const ARCHIVE_HEADER: [u8; 8] = *b"MXVBT\0\x01\0";
pub const PUBLIC_KEY_BYTES: usize = 65;
pub const SEALED_LEDGER_KEY_BYTES: usize = PUBLIC_KEY_BYTES + ENVELOPE_BYTES;
pub const ARCHIVE_TAG_BYTES: usize = 24 + 16;

/// What an unattended backup holds: the custodian public key and the
/// archive authentication key. Neither opens a backup.
pub struct BackupSealKey {
    identity: RecipientIdentity,
    public: PublicKey,
    authentication: Zeroizing<[u8; 32]>,
}

impl RecipientKey {
    /// Derive the unattended backup material. Setup records it in protected
    /// service policy; restore derives it again from the recovery media.
    pub fn backup_seal_key(&self) -> Result<BackupSealKey, Error> {
        Ok(BackupSealKey {
            identity: self.identity,
            public: PublicKey::from_secret_scalar(&*self.backup_scalar()?),
            authentication: self.backup_derive(b"Mexasafe backup archive authentication v1", 0)?,
        })
    }

    pub fn open_sealed_ledger_key(
        &self,
        vault: VaultId,
        backup: [u8; 16],
        sealed: &[u8],
    ) -> Result<Zeroizing<[u8; 32]>, Error> {
        if sealed.len() != SEALED_LEDGER_KEY_BYTES {
            return Err(Error::InvalidEnvelope);
        }
        let ephemeral = PublicKey::from_sec1_bytes(&sealed[..PUBLIC_KEY_BYTES])
            .map_err(|_| Error::InvalidEnvelope)?;
        let scalar = self.backup_scalar()?;
        let public = PublicKey::from_secret_scalar(&scalar);
        let shared = diffie_hellman(*scalar, ephemeral.as_affine());
        let (key, aad) = sealing_context(
            shared.raw_secret_bytes(),
            &ephemeral,
            &public,
            self.identity,
            vault,
            backup,
        )?;
        unwrap(
            &key,
            &sealed[PUBLIC_KEY_BYTES..],
            SEALED_LEDGER_HEADER,
            &aad,
        )
    }

    fn backup_scalar(&self) -> Result<Zeroizing<NonZeroScalar>, Error> {
        for counter in 0..=u8::MAX {
            let bytes = self.backup_derive(b"Mexasafe backup custodian key pair v1", counter)?;
            if let Ok(scalar) = NonZeroScalar::try_from(&bytes[..]) {
                return Ok(Zeroizing::new(scalar));
            }
        }
        Err(Error::Derivation)
    }

    fn backup_derive(&self, purpose: &[u8], counter: u8) -> Result<Zeroizing<[u8; 32]>, Error> {
        if self.identity.kind != RecipientKind::Recovery {
            return Err(Error::WrongRecipientKind);
        }
        let mut context = Vec::with_capacity(purpose.len() + 1 + 16 + 49);
        context.extend_from_slice(purpose);
        context.push(counter);
        context.extend_from_slice(&self.identity.vault.0);
        context.extend_from_slice(&recipient_context(self.identity));
        derive_recipient_key(&self.secret, &context).map_err(|_| Error::Derivation)
    }
}

impl BackupSealKey {
    /// Rebuild the material setup recorded in protected service policy.
    pub fn from_policy(
        identity: RecipientIdentity,
        public: &[u8],
        authentication: Zeroizing<[u8; 32]>,
    ) -> Result<Self, Error> {
        if identity.kind != RecipientKind::Recovery {
            return Err(Error::WrongRecipientKind);
        }
        if public.len() != PUBLIC_KEY_BYTES {
            return Err(Error::InvalidEnvelope);
        }
        Ok(Self {
            identity,
            public: PublicKey::from_sec1_bytes(public).map_err(|_| Error::InvalidEnvelope)?,
            authentication,
        })
    }

    pub fn identity(&self) -> RecipientIdentity {
        self.identity
    }

    pub fn public_key(&self) -> [u8; PUBLIC_KEY_BYTES] {
        encode(&self.public)
    }

    /// For setup to record in protected service policy only.
    pub fn authentication_key(&self) -> &[u8; 32] {
        &self.authentication
    }

    /// Seal the ledger key so only the custodian private key opens it.
    pub fn seal_ledger_key(
        &self,
        vault: VaultId,
        backup: [u8; 16],
        key: &[u8; 32],
    ) -> Result<[u8; SEALED_LEDGER_KEY_BYTES], Error> {
        let ephemeral = random_scalar()?;
        let ephemeral_public = PublicKey::from_secret_scalar(&ephemeral);
        let shared = diffie_hellman(*ephemeral, self.public.as_affine());
        let (wrapping, aad) = sealing_context(
            shared.raw_secret_bytes(),
            &ephemeral_public,
            &self.public,
            self.identity,
            vault,
            backup,
        )?;
        let envelope = wrap(&wrapping, key, SEALED_LEDGER_HEADER, &aad)?;
        let mut sealed = [0; SEALED_LEDGER_KEY_BYTES];
        sealed[..PUBLIC_KEY_BYTES].copy_from_slice(&encode(&ephemeral_public));
        sealed[PUBLIC_KEY_BYTES..].copy_from_slice(&envelope);
        Ok(sealed)
    }

    /// Authenticate a complete archive manifest. A public key alone can seal
    /// a ledger key, so restore requires this tag as proof of origin.
    pub fn tag_archive(
        &self,
        vault: VaultId,
        manifest: &[u8],
    ) -> Result<[u8; ARCHIVE_TAG_BYTES], Error> {
        let mut nonce = [0; 24];
        getrandom::fill(&mut nonce).map_err(Error::Entropy)?;
        let tag = XChaCha20Poly1305::new((&*self.authentication).into())
            .encrypt_inout_detached(
                &nonce.into(),
                &self.archive_aad(vault, manifest)?,
                (&mut [][..]).into(),
            )
            .map_err(|_| Error::Authentication)?;
        let mut result = [0; ARCHIVE_TAG_BYTES];
        result[..24].copy_from_slice(&nonce);
        result[24..].copy_from_slice(&tag);
        Ok(result)
    }

    pub fn check_archive(&self, vault: VaultId, manifest: &[u8], tag: &[u8]) -> Result<(), Error> {
        if tag.len() != ARCHIVE_TAG_BYTES {
            return Err(Error::InvalidEnvelope);
        }
        let nonce: [u8; 24] = tag[..24].try_into().map_err(|_| Error::InvalidEnvelope)?;
        let tag: [u8; 16] = tag[24..].try_into().map_err(|_| Error::InvalidEnvelope)?;
        XChaCha20Poly1305::new((&*self.authentication).into())
            .decrypt_inout_detached(
                &nonce.into(),
                &self.archive_aad(vault, manifest)?,
                (&mut [][..]).into(),
                &tag.into(),
            )
            .map_err(|_| Error::Authentication)
    }

    fn archive_aad(&self, vault: VaultId, manifest: &[u8]) -> Result<Vec<u8>, Error> {
        if vault != self.identity.vault {
            return Err(Error::WrongVault);
        }
        let mut aad = Vec::with_capacity(8 + 16 + 49 + manifest.len());
        aad.extend_from_slice(&ARCHIVE_HEADER);
        aad.extend_from_slice(&vault.0);
        aad.extend_from_slice(&recipient_context(self.identity));
        aad.extend_from_slice(manifest);
        Ok(aad)
    }
}

fn sealing_context(
    shared: &[u8],
    ephemeral: &PublicKey,
    recipient: &PublicKey,
    identity: RecipientIdentity,
    vault: VaultId,
    backup: [u8; 16],
) -> Result<(Zeroizing<[u8; 32]>, Vec<u8>), Error> {
    if identity.kind != RecipientKind::Recovery {
        return Err(Error::WrongRecipientKind);
    }
    if identity.vault != vault {
        return Err(Error::WrongVault);
    }
    if backup == [0; 16] {
        return Err(Error::InvalidEnvelope);
    }
    let mut aad = Vec::with_capacity(8 + 16 + 16 + 49 + 2 * PUBLIC_KEY_BYTES);
    aad.extend_from_slice(&SEALED_LEDGER_HEADER);
    aad.extend_from_slice(&vault.0);
    aad.extend_from_slice(&backup);
    aad.extend_from_slice(&recipient_context(identity));
    aad.extend_from_slice(&encode(ephemeral));
    aad.extend_from_slice(&encode(recipient));
    let mut material = Zeroizing::new([0; 32]);
    material.copy_from_slice(shared);
    let mut info = b"Mexasafe sealed ledger backup key v1".to_vec();
    info.extend_from_slice(&aad);
    let key = derive_recipient_key(&material, &info).map_err(|_| Error::Derivation)?;
    Ok((key, aad))
}

fn random_scalar() -> Result<Zeroizing<NonZeroScalar>, Error> {
    loop {
        let mut bytes = Zeroizing::new([0; 32]);
        getrandom::fill(bytes.as_mut()).map_err(Error::Entropy)?;
        if let Ok(scalar) = NonZeroScalar::try_from(&bytes[..]) {
            return Ok(Zeroizing::new(scalar));
        }
    }
}

fn encode(key: &PublicKey) -> [u8; PUBLIC_KEY_BYTES] {
    let point = key.as_affine().to_sec1_point(false);
    let mut bytes = [0; PUBLIC_KEY_BYTES];
    bytes.copy_from_slice(point.as_bytes());
    bytes
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{policy::PrincipalId, storage::envelope::RecoverySecret};

    fn custodian(secret: u8, record: u8) -> RecipientKey {
        RecoverySecret::from_offline_package(Zeroizing::new([secret; 32]))
            .recipient_key(RecipientIdentity {
                vault: VaultId([1; 16]),
                kind: RecipientKind::Recovery,
                principal: PrincipalId([2; 16]),
                record_id: [record; 16],
                key_id: [4; 16],
            })
            .unwrap()
    }

    fn from_policy(key: &RecipientKey) -> BackupSealKey {
        let derived = key.backup_seal_key().unwrap();
        BackupSealKey::from_policy(
            key.identity(),
            &derived.public_key(),
            Zeroizing::new(*derived.authentication_key()),
        )
        .unwrap()
    }

    #[test]
    fn only_the_custodian_opens_a_sealed_ledger_key() {
        let key = custodian(9, 3);
        let seal = from_policy(&key);
        let vault = VaultId([1; 16]);
        let sealed = seal.seal_ledger_key(vault, [5; 16], &[7; 32]).unwrap();
        assert_eq!(
            *key.open_sealed_ledger_key(vault, [5; 16], &sealed).unwrap(),
            [7; 32]
        );
        assert!(key.open_sealed_ledger_key(vault, [6; 16], &sealed).is_err());
        assert!(
            custodian(8, 3)
                .open_sealed_ledger_key(vault, [5; 16], &sealed)
                .is_err()
        );
        assert!(
            custodian(9, 4)
                .open_sealed_ledger_key(vault, [5; 16], &sealed)
                .is_err()
        );
        let mut tampered = sealed;
        tampered[PUBLIC_KEY_BYTES + 40] ^= 1;
        assert!(
            key.open_sealed_ledger_key(vault, [5; 16], &tampered)
                .is_err()
        );
        assert!(
            seal.seal_ledger_key(VaultId([2; 16]), [5; 16], &[7; 32])
                .is_err()
        );
    }

    #[test]
    fn archive_tag_needs_the_custodian_derived_key() {
        let key = custodian(9, 3);
        let seal = from_policy(&key);
        let vault = VaultId([1; 16]);
        let tag = seal.tag_archive(vault, b"manifest").unwrap();
        let restored = key.backup_seal_key().unwrap();
        restored.check_archive(vault, b"manifest", &tag).unwrap();
        assert!(restored.check_archive(vault, b"manifesT", &tag).is_err());
        let other = custodian(8, 3).backup_seal_key().unwrap();
        assert!(other.check_archive(vault, b"manifest", &tag).is_err());
    }
}
