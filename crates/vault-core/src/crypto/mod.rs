use chacha20poly1305::{ChaCha20Poly1305, KeyInit};
use zeroize::Zeroizing;

/// One version's data key. The sealing API always generates a fresh key.
/// This type deliberately omits Debug and Clone.
pub struct VersionKey(Zeroizing<[u8; 32]>);

impl VersionKey {
    pub(crate) fn generate() -> Result<Self, getrandom::Error> {
        Ok(Self(random_key()?))
    }

    /// Reconstitute a key from authenticated envelope plaintext for reading.
    pub fn from_unwrapped(key: Zeroizing<[u8; 32]>) -> Self {
        Self(key)
    }

    /// Borrow the key for wrapping. Keep the output inside the service.
    pub fn wrapping_material(&self) -> &[u8; 32] {
        &self.0
    }

    pub(crate) fn cipher(&self) -> ChaCha20Poly1305 {
        ChaCha20Poly1305::new((&*self.0).into())
    }
}

pub(crate) fn random_key() -> Result<Zeroizing<[u8; 32]>, getrandom::Error> {
    let mut key = Zeroizing::new([0; 32]);
    getrandom::fill(key.as_mut())?;
    Ok(key)
}

/// Extract from a full-strength secret. The caller supplies a purpose-specific
/// context. This is not a password KDF.
pub(crate) fn derive_recipient_key(
    material: &[u8; 32],
    context: &[u8],
) -> Result<Zeroizing<[u8; 32]>, hkdf::InvalidLength> {
    const SALT: &[u8] = b"Mexasafe recipient key extract v1";
    let hk = hkdf::Hkdf::<sha2::Sha256>::new(Some(SALT), material);
    let mut output = Zeroizing::new([0; 32]);
    hk.expand(context, output.as_mut())?;
    Ok(output)
}
