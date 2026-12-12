//! Shared host identity backed by the Windows service account's CNG key.

use std::{io, ptr::null};

use schannel::{
    RawPointer,
    cert_context::CertContext,
    cert_store::CertStoreBuilder,
    schannel_cred::{Direction, Protocol, SchannelCred},
    tls_stream::{Builder, HandshakeError},
};
use sha2::{Digest, Sha256, Sha384, Sha512};
use windows_sys::{
    Win32::{
        Security::Cryptography::{
            CERT_NCRYPT_KEY_SPEC, CRYPT_ACQUIRE_COMPARE_KEY_FLAG,
            CRYPT_ACQUIRE_ONLY_NCRYPT_KEY_FLAG, CRYPT_ACQUIRE_SILENT_FLAG,
            CryptAcquireCertificatePrivateKey, NCRYPT_ALLOW_SIGNING_FLAG,
            NCRYPT_EXPORT_POLICY_PROPERTY, NCRYPT_KEY_HANDLE, NCRYPT_KEY_TYPE_PROPERTY,
            NCRYPT_KEY_USAGE_PROPERTY, NCRYPT_MACHINE_KEY_FLAG, NCryptFreeObject,
            NCryptGetProperty,
        },
        Storage::FileSystem::FILE_ALL_ACCESS,
    },
    core::PCWSTR,
};

use crate::{ipc::windows::service_user_sid, windows_security::Descriptor};

use super::{ConnectError, TimedSocket, Transport};

pub(super) struct ServiceCertificate {
    credentials: SchannelCred,
    leaf_sha256: [u8; 32],
    binding: Vec<u8>,
}

impl ServiceCertificate {
    pub(super) fn open(owner: &str, leaf_sha256: [u8; 32]) -> io::Result<Self> {
        if leaf_sha256 == [0; 32]
            || matches!(owner, "S-1-5-18" | "S-1-5-19" | "S-1-5-20" | "S-1-5-32-544")
            || service_user_sid().map_err(|_| untrusted())? != owner
        {
            return Err(untrusted());
        }

        let store = CertStoreBuilder::new()
            .read_only()
            .open_current_user("MY")?;
        let mut matching = store
            .certs()
            .filter(|cert| Sha256::digest(cert.to_der()).as_slice() == leaf_sha256);
        let cert = matching.next().ok_or_else(untrusted)?;
        if matching.next().is_some() {
            return Err(untrusted());
        }
        let key = PrivateKey::open(&cert)?;
        let descriptor = Descriptor::service_owned(owner, FILE_ALL_ACCESS)?;
        if key.dword(NCRYPT_EXPORT_POLICY_PROPERTY)? != 0
            || key.dword(NCRYPT_KEY_TYPE_PROPERTY)? & NCRYPT_MACHINE_KEY_FLAG != 0
            || key.dword(NCRYPT_KEY_USAGE_PROPERTY)? & NCRYPT_ALLOW_SIGNING_FLAG == 0
            || !descriptor.matches_cng_key(key.0)?
        {
            return Err(untrusted());
        }

        let signature = cert.sign_hash_algorithms()?;
        let binding = match signature.rsplit('/').next() {
            Some("SHA256") => leaf_sha256.to_vec(),
            Some("SHA384") => Sha384::digest(cert.to_der()).to_vec(),
            Some("SHA512") => Sha512::digest(cert.to_der()).to_vec(),
            _ => return Err(untrusted()),
        };
        let credentials = SchannelCred::builder()
            .cert(cert)
            .enabled_protocols(&[Protocol::Tls12, Protocol::Tls13])
            .acquire(Direction::Inbound)?;
        Ok(Self {
            credentials,
            leaf_sha256,
            binding,
        })
    }

    pub(super) fn accept(&self, socket: TimedSocket) -> Result<Transport, ConnectError> {
        let stream = Builder::new()
            .accept(self.credentials.clone(), socket)
            .map_err(|error| match error {
                HandshakeError::Failure(error) => ConnectError::Socket(error),
                HandshakeError::Interrupted(_) => ConnectError::IncompleteHandshake,
            })?;
        let leaf = stream.certificate().map_err(ConnectError::Socket)?;
        if Sha256::digest(leaf.to_der()).as_slice() != self.leaf_sha256 {
            return Err(ConnectError::WrongHost);
        }
        Ok(Transport::ServiceCertificate(stream, self.binding.clone()))
    }
}

struct PrivateKey(NCRYPT_KEY_HANDLE);

impl PrivateKey {
    fn open(cert: &CertContext) -> io::Result<Self> {
        let mut handle = 0;
        let mut spec = 0;
        let mut owned = 0;
        // SAFETY: the certificate context and writable outputs remain live.
        // CNG-only acquisition excludes legacy CryptoAPI key handles.
        let acquired = unsafe {
            CryptAcquireCertificatePrivateKey(
                cert.as_ptr().cast(),
                CRYPT_ACQUIRE_COMPARE_KEY_FLAG
                    | CRYPT_ACQUIRE_ONLY_NCRYPT_KEY_FLAG
                    | CRYPT_ACQUIRE_SILENT_FLAG,
                null(),
                &mut handle,
                &mut spec,
                &mut owned,
            )
        };
        if acquired == 0 {
            return Err(io::Error::last_os_error());
        }
        if handle == 0 || spec != CERT_NCRYPT_KEY_SPEC || owned == 0 {
            return Err(untrusted());
        }
        Ok(Self(handle))
    }

    fn dword(&self, property: PCWSTR) -> io::Result<u32> {
        let mut bytes = [0; 4];
        let mut size = 0;
        // SAFETY: the provider handle and writable buffers remain live and
        // the caller supplies a native CNG property constant.
        let status = unsafe {
            NCryptGetProperty(
                self.0,
                property,
                bytes.as_mut_ptr(),
                bytes.len() as u32,
                &mut size,
                0,
            )
        };
        if status != 0 {
            return Err(io::Error::from_raw_os_error(status));
        }
        if size != bytes.len() as u32 {
            return Err(untrusted());
        }
        Ok(u32::from_le_bytes(bytes))
    }
}

impl Drop for PrivateKey {
    fn drop(&mut self) {
        // SAFETY: successful CNG-only acquisition transferred the handle.
        unsafe { NCryptFreeObject(self.0) };
    }
}

fn untrusted() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "untrusted shared host certificate",
    )
}
