//! Portable, encrypted offline recovery packages. Keep the random package
//! unlock key separately from the package and from vault backups.

use zeroize::Zeroizing;

use super::{
    ENVELOPE_BYTES, Error, RecipientIdentity, RecipientKey, RecipientKind, RecoverySecret,
    random_key, recipient_context, unwrap, wrap,
};

const HEADER: [u8; 8] = *b"MXREC\0\x01\0";
pub const PACKAGE_BYTES: usize = ENVELOPE_BYTES;

pub struct PackageKey(Zeroizing<[u8; 32]>);

/// Capability obtained by opening the offline package. Recovery policy and
/// collection envelope verification still belong to the service.
pub struct UnlockedPackage(RecipientKey);

impl UnlockedPackage {
    pub fn recipient_key(&self) -> &RecipientKey {
        &self.0
    }
}

impl PackageKey {
    pub fn generate() -> Result<Self, Error> {
        random_key().map(Self).map_err(Error::Entropy)
    }

    /// Accept a previously generated random unlock key from separate custody.
    pub fn from_offline_material(bytes: Zeroizing<[u8; 32]>) -> Self {
        Self(bytes)
    }

    /// For transfer to the protected offline custodian only.
    pub fn material_for_offline_custody(&self) -> &[u8; 32] {
        &self.0
    }

    /// Generate a new recovery secret and seal it to the expected recipient.
    /// The package contains no unauthenticated identity hints.
    pub fn create(&self, recipient: RecipientIdentity) -> Result<[u8; PACKAGE_BYTES], Error> {
        let context = context(recipient)?;
        let secret = RecoverySecret::generate()?;
        wrap(
            &self.0,
            secret.material_for_offline_package(),
            HEADER,
            &context,
        )
    }

    /// Authenticate the package against the trusted recovery identity and
    /// derive a recovery-only recipient key. The caller must prove this key
    /// opens the configured recovery envelope before authorizing recovery.
    pub fn unlock(
        &self,
        recipient: RecipientIdentity,
        package: &[u8],
    ) -> Result<UnlockedPackage, Error> {
        let context = context(recipient)?;
        let secret =
            RecoverySecret::from_offline_package(unwrap(&self.0, package, HEADER, &context)?);
        secret.recipient_key(recipient).map(UnlockedPackage)
    }
}

fn context(recipient: RecipientIdentity) -> Result<[u8; 73], Error> {
    if recipient.kind != RecipientKind::Recovery {
        return Err(Error::WrongRecipientKind);
    }
    let mut aad = [0; 73];
    aad[..8].copy_from_slice(&HEADER);
    aad[8..24].copy_from_slice(&recipient.vault.0);
    aad[24..].copy_from_slice(&recipient_context(recipient));
    Ok(aad)
}
