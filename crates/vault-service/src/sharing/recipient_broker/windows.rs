//! Sign shared-open proofs in the dedicated Windows broker account's CNG store.

use std::{io, ptr::null};

use p256::ecdsa::VerifyingKey;
use sha2::{Digest, Sha256};
use vault_core::storage::manifest::Name;
use vault_protocol::sharing::reader_evidence::ReaderPins;
use windows_sys::Win32::{
    Security::Cryptography::{
        BCRYPT_ECCPUBLIC_BLOB, BCRYPT_ECDSA_PUBLIC_P256_MAGIC, MS_KEY_STORAGE_PROVIDER,
        NCRYPT_ALLOW_SIGNING_FLAG, NCRYPT_ECDSA_P256_ALGORITHM, NCRYPT_EXPORT_POLICY_PROPERTY,
        NCRYPT_HANDLE, NCRYPT_KEY_USAGE_PROPERTY, NCRYPT_PERSIST_FLAG, NCRYPT_SILENT_FLAG,
        NCryptCreatePersistedKey, NCryptDeleteKey, NCryptExportKey, NCryptFinalizeKey,
        NCryptFreeObject, NCryptGetProperty, NCryptOpenKey, NCryptOpenStorageProvider,
        NCryptSetProperty, NCryptSignHash,
    },
    Storage::FileSystem::FILE_ALL_ACCESS,
};
use windows_sys::core::PCWSTR;

use crate::{
    coordinator::Coordinator,
    ipc::windows::service_user_sid,
    sharing::{EndpointPins, PreparedLocalSharedView, PreparedSharedView},
    windows_security::Descriptor,
};

use super::{Connection, ExchangeError};

pub struct WindowsBrokerSigningKey {
    key: CngObject,
    _provider: CngObject,
    owner: String,
}

impl WindowsBrokerSigningKey {
    /// Create a fresh, named, signing-only key under the configured broker
    /// account. Return only its public key for protected host provisioning.
    pub fn provision_new(owner: &str, slot: [u8; 16]) -> io::Result<VerifyingKey> {
        let descriptor = broker_descriptor(owner)?;
        let name = key_name(slot)?;
        let provider = open_provider()?;
        let mut raw = 0;
        // SAFETY: the provider and terminated name are live and the output
        // points to a writable handle. No machine or overwrite flag is set.
        status(unsafe {
            NCryptCreatePersistedKey(
                provider.0,
                &mut raw,
                NCRYPT_ECDSA_P256_ALGORITHM,
                name.as_ptr(),
                0,
                0,
            )
        })?;
        let mut key = CngObject::new(raw)?;
        let result = (|| {
            key.set_dword(NCRYPT_EXPORT_POLICY_PROPERTY, 0)?;
            key.set_dword(NCRYPT_KEY_USAGE_PROPERTY, NCRYPT_ALLOW_SIGNING_FLAG)?;
            // SAFETY: this handle belongs to the newly created key.
            status(unsafe { NCryptFinalizeKey(key.0, 0) })?;
            descriptor.restrict_cng_key(key.0)?;
            let public = key.checked_public_key(&descriptor)?;
            drop(Self::open(owner, slot, &public)?);
            Ok(public)
        })();
        if result.is_err() {
            key.delete();
        }
        result
    }

    /// Open only the provisioned public identity from protected policy.
    /// A missing, changed, or weakened key requires explicit provisioning.
    pub fn open(owner: &str, slot: [u8; 16], public: &VerifyingKey) -> io::Result<Self> {
        let descriptor = broker_descriptor(owner)?;
        let name = key_name(slot)?;
        let provider = open_provider()?;
        let mut raw = 0;
        // SAFETY: the live provider and terminated name are borrowed. The
        // output points to a writable handle, in the current user's store.
        status(unsafe {
            NCryptOpenKey(provider.0, &mut raw, name.as_ptr(), 0, NCRYPT_SILENT_FLAG)
        })?;
        let key = CngObject::new(raw)?;
        if key.checked_public_key(&descriptor)? != *public {
            return Err(untrusted_key());
        }
        Ok(Self {
            key,
            _provider: provider,
            owner: owner.to_owned(),
        })
    }

    pub(crate) fn sign(&self, message: &[u8]) -> io::Result<[u8; 64]> {
        let descriptor = broker_descriptor(&self.owner)?;
        self.key.require_protection(&descriptor)?;
        let digest = Sha256::digest(message);
        let mut signature = [0; 64];
        let mut written = 0;
        // SAFETY: the key, SHA-256 digest and sized signature output remain
        // live. ECDSA requires no padding metadata.
        status(unsafe {
            NCryptSignHash(
                self.key.0,
                null(),
                digest.as_ptr(),
                digest.len() as u32,
                signature.as_mut_ptr(),
                signature.len() as u32,
                &mut written,
                NCRYPT_SILENT_FLAG,
            )
        })?;
        if written != signature.len() as u32 {
            return Err(untrusted_key());
        }
        Ok(signature)
    }
}

impl Connection {
    /// Use the service's verified CNG key through the scoped broker proof path.
    pub fn open_windows_broker_shared_document(
        self,
        authority: &Coordinator,
        local: PreparedLocalSharedView,
        name: Name,
        broker: (&WindowsBrokerSigningKey, Option<ReaderPins>),
        current: impl Fn() -> bool,
    ) -> Result<PreparedSharedView, ExchangeError> {
        self.open_windows_broker_shared_endpoint(
            authority,
            local,
            name,
            (broker.0, broker.1.map(EndpointPins::Reader)),
            current,
        )
    }

    pub(crate) fn open_windows_broker_shared_endpoint(
        self,
        authority: &Coordinator,
        local: PreparedLocalSharedView,
        name: Name,
        broker: (&WindowsBrokerSigningKey, Option<EndpointPins>),
        current: impl Fn() -> bool,
    ) -> Result<PreparedSharedView, ExchangeError> {
        let (signer, pins) = broker;
        let sign = |message: &[u8]| {
            if !current() {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            let signature = signer.sign(message)?;
            if !current() {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            Ok(signature)
        };
        match pins {
            Some(pins) => local.open_with_endpoint_evidence(authority, self, name, pins, sign),
            None => local.open(authority, self, name, sign),
        }
    }
}

struct CngObject(NCRYPT_HANDLE);

impl CngObject {
    fn new(raw: NCRYPT_HANDLE) -> io::Result<Self> {
        if raw == 0 {
            return Err(untrusted_key());
        }
        Ok(Self(raw))
    }

    fn delete(&mut self) {
        // SAFETY: only a freshly created key handle is passed. A successful
        // deletion also frees that handle.
        if unsafe { NCryptDeleteKey(self.0, NCRYPT_SILENT_FLAG) } == 0 {
            self.0 = 0;
        }
    }

    fn set_dword(&self, property: PCWSTR, value: u32) -> io::Result<()> {
        let bytes = value.to_le_bytes();
        // SAFETY: property is a CNG string constant and the sized input
        // and provider-owned handle remain live.
        status(unsafe {
            NCryptSetProperty(
                self.0,
                property,
                bytes.as_ptr(),
                bytes.len() as u32,
                NCRYPT_PERSIST_FLAG,
            )
        })
    }

    fn dword(&self, property: PCWSTR) -> io::Result<u32> {
        let mut bytes = [0; 4];
        let mut written = 0;
        // SAFETY: property is a CNG string constant and the handle and
        // both writable outputs stay live during the query.
        status(unsafe {
            NCryptGetProperty(
                self.0,
                property,
                bytes.as_mut_ptr(),
                bytes.len() as u32,
                &mut written,
                0,
            )
        })?;
        if written != bytes.len() as u32 {
            return Err(untrusted_key());
        }
        Ok(u32::from_le_bytes(bytes))
    }

    fn require_protection(&self, descriptor: &Descriptor) -> io::Result<()> {
        if self.dword(NCRYPT_EXPORT_POLICY_PROPERTY)? != 0
            || self.dword(NCRYPT_KEY_USAGE_PROPERTY)? != NCRYPT_ALLOW_SIGNING_FLAG
            || !descriptor.matches_cng_key(self.0)?
        {
            return Err(untrusted_key());
        }
        Ok(())
    }

    fn checked_public_key(&self, descriptor: &Descriptor) -> io::Result<VerifyingKey> {
        self.require_protection(descriptor)?;
        let mut blob = [0; 72];
        let mut written = 0;
        // SAFETY: the key and sized outputs remain live. This uses the
        // fixed native public-key blob format and exports no private data.
        status(unsafe {
            NCryptExportKey(
                self.0,
                0,
                BCRYPT_ECCPUBLIC_BLOB,
                null(),
                blob.as_mut_ptr(),
                blob.len() as u32,
                &mut written,
                NCRYPT_SILENT_FLAG,
            )
        })?;
        if written != blob.len() as u32
            || blob[..4] != BCRYPT_ECDSA_PUBLIC_P256_MAGIC.to_le_bytes()
            || blob[4..8] != 32_u32.to_le_bytes()
        {
            return Err(untrusted_key());
        }
        let mut point = [4; 65];
        point[1..].copy_from_slice(&blob[8..]);
        VerifyingKey::from_sec1_bytes(&point).map_err(|_| untrusted_key())
    }
}

impl Drop for CngObject {
    fn drop(&mut self) {
        if self.0 != 0 {
            // SAFETY: this guard owns the successful CNG allocation.
            unsafe { NCryptFreeObject(self.0) };
        }
    }
}

fn open_provider() -> io::Result<CngObject> {
    let mut raw = 0;
    // SAFETY: the named provider is a native string constant and the output
    // is a writable provider handle.
    status(unsafe { NCryptOpenStorageProvider(&mut raw, MS_KEY_STORAGE_PROVIDER, 0) })?;
    CngObject::new(raw)
}

fn key_name(slot: [u8; 16]) -> io::Result<Vec<u16>> {
    if slot == [0; 16] {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    Ok(
        format!("Mexasafe.SharedBroker.{:032x}", u128::from_be_bytes(slot))
            .encode_utf16()
            .chain([0])
            .collect(),
    )
}

fn broker_descriptor(owner: &str) -> io::Result<Descriptor> {
    let actual = service_user_sid().map_err(|_| untrusted_key())?;
    if actual != owner || matches!(owner, "S-1-5-18" | "S-1-5-19" | "S-1-5-20" | "S-1-5-32-544") {
        return Err(untrusted_key());
    }
    Descriptor::service_owned(owner, FILE_ALL_ACCESS)
}

fn status(code: i32) -> io::Result<()> {
    if code != 0 {
        return Err(io::Error::from_raw_os_error(code));
    }
    Ok(())
}

fn untrusted_key() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "untrusted recipient broker key",
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::{Signature, SigningKey, signature::Verifier};
    use windows_sys::Win32::Security::Cryptography::BCRYPT_ECCPRIVATE_BLOB;
    use zeroize::Zeroizing;

    #[test]
    #[ignore = "requires a dedicated disposable Windows broker account with a loaded profile"]
    fn native_broker_key_is_persistent_pinned_and_signing_only() {
        let owner = std::env::var("MEXASAFE_BROKER_FIXTURE_SID").unwrap();
        let mut slot = [0; 16];
        getrandom::fill(&mut slot).unwrap();
        let public = WindowsBrokerSigningKey::provision_new(&owner, slot).unwrap();
        let mut native = WindowsBrokerSigningKey::open(&owner, slot, &public).unwrap();
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            assert!(WindowsBrokerSigningKey::provision_new(&owner, slot).is_err());
            let other = SigningKey::from_slice(&[41; 32]).unwrap();
            assert!(WindowsBrokerSigningKey::open(&owner, slot, other.verifying_key()).is_err());
            assert!(WindowsBrokerSigningKey::open("S-1-5-18", slot, &public).is_err());
            let message = b"synthetic shared-open test";
            let signature = Signature::from_slice(&native.sign(message).unwrap()).unwrap();
            public.verify(message, &signature).unwrap();
            assert!(public.verify(b"changed message", &signature).is_err());
            let mut output = Zeroizing::new([0; 104]);
            let mut written = 0;
            // SAFETY: all buffers stay live. Any provider output is
            // zeroized even if the expected native refusal regresses.
            let result = unsafe {
                NCryptExportKey(
                    native.key.0,
                    0,
                    BCRYPT_ECCPRIVATE_BLOB,
                    null(),
                    output.as_mut_ptr(),
                    output.len() as u32,
                    &mut written,
                    NCRYPT_SILENT_FLAG,
                )
            };
            assert_ne!(result, 0);
        }));
        native.key.delete();
        assert_eq!(native.key.0, 0);
        if let Err(failure) = result {
            std::panic::resume_unwind(failure);
        }
    }
}
