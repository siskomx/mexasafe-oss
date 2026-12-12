//! Windows trust validation for a model pinned by deployment policy.

use std::{
    ffi::CStr,
    io,
    mem::size_of,
    ptr::{null, null_mut},
    time::Instant,
};

use p256::ecdsa::VerifyingKey;
use windows_sys::{
    Win32::Security::Cryptography::*,
    core::{PCSTR, s},
};

use crate::auth::registration::{
    self, EnrollmentError, PackedAttestation, PendingEnrollment, PendingSharedEnrollment, Request,
    VaultRegistration,
};
use vault_core::storage::envelope::{RecipientIdentity, RecipientKind};
use vault_protocol::{SessionId, VaultId};

use super::RegistrationCapture;

const FIDO_AAGUID: PCSTR = s!("1.3.6.1.4.1.45724.1.1.4");
const P256_PARAMETERS: [u8; 10] = [0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];

/// The service obtains these certificates from protected hardware policy.
pub struct TrustedModel<'a> {
    pub aaguid: [u8; 16],
    pub root_der: &'a [u8],
    pub intermediates: &'a [Vec<u8>],
}

pub struct TrustedAttestation<'a> {
    candidate: PackedAttestation<'a>,
    request: &'a Request,
}

impl TrustedAttestation<'_> {
    pub fn candidate(&self) -> &PackedAttestation<'_> {
        &self.candidate
    }

    /// Called by authorized service management after verifying registration.
    pub fn begin_enrollment(self, vault: VaultId) -> Result<PendingEnrollment, EnrollmentError> {
        PendingEnrollment::from_attestation(
            vault,
            self.request,
            self.candidate.credential_id(),
            *self.candidate.public_key(),
            self.candidate.counter(),
        )
    }

    pub(crate) fn begin_reserved_enrollment(
        self,
        vault: VaultId,
        record_id: [u8; 16],
    ) -> Result<PendingEnrollment, EnrollmentError> {
        PendingEnrollment::from_attestation_for_record(
            vault,
            record_id,
            self.request,
            self.candidate.credential_id(),
            *self.candidate.public_key(),
            self.candidate.counter(),
        )
    }

    pub(crate) fn begin_recipient_enrollment(
        self,
        recipient: RecipientIdentity,
        confirmation: &crate::auth::AssertionRequest,
    ) -> Result<PendingEnrollment, EnrollmentError> {
        PendingEnrollment::from_shared_confirmation(
            recipient,
            self.request,
            self.candidate.credential_id(),
            *self.candidate.public_key(),
            self.candidate.counter(),
            confirmation,
        )
    }
}

/// Start only after resolving the verified account to a protected admission
/// and selecting that vault's registration policy.
pub struct SharedEnrollmentAttempt<'a> {
    recipient: RecipientIdentity,
    session: SessionId,
    policy: &'a VaultRegistration,
    creation: Request,
    deadline: Instant,
}

#[derive(Debug)]
pub enum SharedEnrollmentError {
    NotAuthorized,
    Ledger(crate::auth::ledger::Error),
    Request(registration::Error),
    Enrollment(EnrollmentError),
    Attestation(Error),
}

impl<'a> SharedEnrollmentAttempt<'a> {
    pub(crate) fn begin(
        recipient: RecipientIdentity,
        policy: &'a VaultRegistration,
        user_label: &str,
        deadline: Instant,
    ) -> Result<Self, SharedEnrollmentError> {
        if Instant::now() >= deadline {
            return Err(SharedEnrollmentError::Enrollment(EnrollmentError::Expired));
        }
        if recipient.vault.0 == [0; 16]
            || recipient.kind != RecipientKind::Credential
            || recipient.record_id == [0; 16]
            || recipient.key_id == [0; 16]
        {
            return Err(SharedEnrollmentError::Enrollment(
                EnrollmentError::InvalidScope,
            ));
        }
        let mut session = SessionId([0; 16]);
        getrandom::fill(&mut session.0)
            .map_err(|error| SharedEnrollmentError::Enrollment(EnrollmentError::Entropy(error)))?;
        if session.0 == [0; 16] {
            return Err(SharedEnrollmentError::Enrollment(
                EnrollmentError::InvalidScope,
            ));
        }
        let mut nonce = [0; 32];
        getrandom::fill(&mut nonce)
            .map_err(|error| SharedEnrollmentError::Enrollment(EnrollmentError::Entropy(error)))?;
        let creation = Request::new(policy.rp_id(), recipient.principal, user_label, nonce)
            .map_err(SharedEnrollmentError::Request)?;
        Ok(Self {
            recipient,
            session,
            policy,
            creation,
            deadline,
        })
    }

    pub fn request(&self) -> &Request {
        &self.creation
    }

    pub(crate) fn recipient(&self) -> RecipientIdentity {
        self.recipient
    }

    pub(crate) fn session(&self) -> SessionId {
        self.session
    }

    pub(crate) fn vault_label(&self) -> &str {
        self.policy.label()
    }

    pub fn verify_attestation(
        self,
        capture: &RegistrationCapture,
    ) -> Result<PendingSharedEnrollment, SharedEnrollmentError> {
        if Instant::now() >= self.deadline {
            return Err(SharedEnrollmentError::Enrollment(EnrollmentError::Expired));
        }
        let attestation = verify_packed_attestation(
            &self.creation,
            capture,
            &TrustedModel {
                aaguid: self.policy.aaguid(),
                root_der: self.policy.root_der(),
                intermediates: self.policy.intermediates(),
            },
        )
        .map_err(SharedEnrollmentError::Attestation)?;
        let credential = attestation.candidate();
        PendingSharedEnrollment::from_attestation(
            self.recipient,
            &self.creation,
            credential.credential_id(),
            *credential.public_key(),
            credential.counter(),
            self.session,
            self.deadline,
        )
        .map_err(SharedEnrollmentError::Enrollment)
    }
}

#[derive(Debug)]
pub enum Error {
    Registration(registration::Error),
    UnapprovedModel,
    InvalidCertificate,
    UntrustedChain,
    Native(io::Error),
}

/// Validate a captured packed attestation under an explicitly configured
/// model root. The enrollment path must independently verify a fresh
/// assertion. Local key release additionally requires trusted PRF output.
pub fn verify_packed_attestation<'a>(
    request: &'a Request,
    capture: &'a RegistrationCapture,
    model: &TrustedModel<'_>,
) -> Result<TrustedAttestation<'a>, Error> {
    let candidate = registration::parse_packed(
        request,
        &capture.credential_id,
        &capture.authenticator_data,
        &capture.attestation_object,
    )
    .map_err(Error::Registration)?;
    if candidate.aaguid() != model.aaguid || model.aaguid == [0; 16] {
        return Err(Error::UnapprovedModel);
    }
    let leaf = trusted_leaf(candidate.certificates(), model)?;
    candidate
        .verify_signature(&leaf)
        .map_err(Error::Registration)?;
    Ok(TrustedAttestation { candidate, request })
}

fn trusted_leaf(certificates: &[&[u8]], model: &TrustedModel<'_>) -> Result<VerifyingKey, Error> {
    if model.root_der.is_empty() || model.root_der.len() > registration::MAX_ROOT_BYTES {
        return Err(Error::InvalidCertificate);
    }
    let roots = Store::memory()?;
    roots.add(model.root_der)?;
    let supplied = Store::memory()?;
    let (leaf_der, rest) = certificates
        .split_first()
        .ok_or(Error::InvalidCertificate)?;
    let leaf = supplied.add(leaf_der)?;
    for der in rest {
        // FIDO x5c can include the root, which is already in the exclusive store.
        if *der != model.root_der {
            supplied.add(der)?;
        }
    }
    // Some authenticators omit their intermediates. Supply the configured
    // certificates to the offline chain builder as candidates only.
    for der in model.intermediates {
        if der != model.root_der && !certificates.contains(&der.as_slice()) {
            supplied.add(der)?;
        }
    }
    let engine = Engine::exclusive(&roots)?;
    let chain = engine.chain(&leaf, &supplied)?;
    chain.check(model.root_der)?;
    leaf.check_profile(model.aaguid)
}

struct Store(HCERTSTORE);

impl Store {
    fn memory() -> Result<Self, Error> {
        // SAFETY: the memory provider accepts null parameters and returns an
        // owned handle when successful.
        let raw = unsafe { CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, null()) };
        if raw.is_null() {
            return Err(last_error());
        }
        Ok(Self(raw))
    }

    fn add(&self, der: &[u8]) -> Result<Certificate, Error> {
        let size = u32::try_from(der.len()).map_err(|_| Error::InvalidCertificate)?;
        let mut cert = null_mut();
        // SAFETY: the store and DER slice stay live and the output is writable.
        let result = unsafe {
            CertAddEncodedCertificateToStore(
                self.0,
                X509_ASN_ENCODING,
                der.as_ptr(),
                size,
                CERT_STORE_ADD_NEW,
                &mut cert,
            )
        };
        if result == 0 || cert.is_null() {
            return Err(last_error());
        }
        Ok(Certificate(cert))
    }
}

impl Drop for Store {
    fn drop(&mut self) {
        // SAFETY: this is an owned native store.
        unsafe { CertCloseStore(self.0, 0) };
    }
}

struct Certificate(*const CERT_CONTEXT);

impl Drop for Certificate {
    fn drop(&mut self) {
        // SAFETY: this is an owned native certificate context.
        unsafe { CertFreeCertificateContext(self.0) };
    }
}

struct Engine(HCERTCHAINENGINE);

impl Engine {
    fn exclusive(roots: &Store) -> Result<Self, Error> {
        let config = CERT_CHAIN_ENGINE_CONFIG {
            cbSize: size_of::<CERT_CHAIN_ENGINE_CONFIG>() as u32,
            hExclusiveRoot: roots.0,
            ..Default::default()
        };
        let mut raw = null_mut();
        // SAFETY: config and output are live. The caller retains the root store.
        if unsafe { CertCreateCertificateChainEngine(&config, &mut raw) } == 0 || raw.is_null() {
            return Err(last_error());
        }
        Ok(Self(raw))
    }

    fn chain(&self, leaf: &Certificate, supplied: &Store) -> Result<Chain, Error> {
        let mut native = null_mut();
        let parameters = CERT_CHAIN_PARA {
            cbSize: size_of::<CERT_CHAIN_PARA>() as u32,
            ..Default::default()
        };
        let flags = CERT_CHAIN_CACHE_ONLY_URL_RETRIEVAL
            | CERT_CHAIN_DISABLE_AIA
            | CERT_CHAIN_DISABLE_AUTH_ROOT_AUTO_UPDATE;
        // SAFETY: all handles, parameters and the result pointer are valid.
        // Null time selects the current Windows clock.
        let result = unsafe {
            CertGetCertificateChain(
                self.0,
                leaf.0,
                null(),
                supplied.0,
                &parameters,
                flags,
                null(),
                &mut native,
            )
        };
        if result == 0 || native.is_null() {
            return Err(last_error());
        }
        Ok(Chain(native))
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        // SAFETY: this is an owned chain engine.
        unsafe { CertFreeCertificateChainEngine(self.0) };
    }
}

struct Chain(*const CERT_CHAIN_CONTEXT);

impl Chain {
    fn check(&self, expected_root: &[u8]) -> Result<(), Error> {
        // SAFETY: the chain context and nested arrays are native outputs
        // retained by this owner. Check counts before following pointers.
        unsafe {
            let chain = &*self.0;
            if chain.TrustStatus.dwErrorStatus != 0 || chain.cChain != 1 || chain.rgpChain.is_null()
            {
                return Err(Error::UntrustedChain);
            }
            let path = (*chain.rgpChain).as_ref().ok_or(Error::UntrustedChain)?;
            if !(2..=6).contains(&path.cElement) || path.rgpElement.is_null() {
                return Err(Error::UntrustedChain);
            }
            let tail = (*path.rgpElement.add(path.cElement as usize - 1))
                .as_ref()
                .ok_or(Error::UntrustedChain)?;
            let cert = tail.pCertContext.as_ref().ok_or(Error::UntrustedChain)?;
            if cert.cbCertEncoded as usize != expected_root.len()
                || cert.pbCertEncoded.is_null()
                || std::slice::from_raw_parts(cert.pbCertEncoded, expected_root.len())
                    != expected_root
            {
                return Err(Error::UntrustedChain);
            }
        }
        self.check_policy(CERT_CHAIN_POLICY_BASE, 0)?;
        self.check_policy(
            CERT_CHAIN_POLICY_BASIC_CONSTRAINTS,
            BASIC_CONSTRAINTS_CERT_CHAIN_POLICY_END_ENTITY_FLAG,
        )
    }

    fn check_policy(&self, policy: PCSTR, flags: u32) -> Result<(), Error> {
        let parameters = CERT_CHAIN_POLICY_PARA {
            cbSize: size_of::<CERT_CHAIN_POLICY_PARA>() as u32,
            dwFlags: flags,
            ..Default::default()
        };
        let mut status = CERT_CHAIN_POLICY_STATUS {
            cbSize: size_of::<CERT_CHAIN_POLICY_STATUS>() as u32,
            ..Default::default()
        };
        // SAFETY: policy is a native selector and all pointers are live.
        if unsafe { CertVerifyCertificateChainPolicy(policy, self.0, &parameters, &mut status) }
            == 0
        {
            return Err(last_error());
        }
        if status.dwError != 0 {
            return Err(Error::UntrustedChain);
        }
        Ok(())
    }
}

impl Drop for Chain {
    fn drop(&mut self) {
        // SAFETY: this is an owned chain context.
        unsafe { CertFreeCertificateChain(self.0) };
    }
}

fn last_error() -> Error {
    Error::Native(io::Error::last_os_error())
}

impl Certificate {
    fn check_profile(&self, aaguid: [u8; 16]) -> Result<VerifyingKey, Error> {
        // SAFETY: certificate info and native inner buffers stay live with
        // the certificate context owned by this guard.
        let info = unsafe { (*self.0).pCertInfo.as_ref() }.ok_or(Error::InvalidCertificate)?;
        if info.dwVersion != CERT_V3 {
            return Err(Error::InvalidCertificate);
        }
        let country = self.attribute(szOID_COUNTRY_NAME)?;
        if country.len() != 2 || !country.iter().all(|ch| (65..=90).contains(ch)) {
            return Err(Error::InvalidCertificate);
        }
        self.attribute(szOID_ORGANIZATION_NAME)?;
        self.attribute(szOID_COMMON_NAME)?;
        let unit: Vec<u16> = "Authenticator Attestation".encode_utf16().collect();
        if self.attribute(szOID_ORGANIZATIONAL_UNIT_NAME)? != unit {
            return Err(Error::InvalidCertificate);
        }
        self.check_extensions(info, aaguid)?;
        let public = &info.SubjectPublicKeyInfo;
        // SAFETY: a present algorithm identifier is a terminated OID
        // string owned by the native certificate context.
        if public.Algorithm.pszObjId.is_null()
            || unsafe { CStr::from_ptr(public.Algorithm.pszObjId.cast()) }.to_bytes()
                != b"1.2.840.10045.2.1"
        {
            return Err(Error::InvalidCertificate);
        }
        let parameters = public.Algorithm.Parameters;
        let point = public.PublicKey;
        if parameters.cbData as usize != P256_PARAMETERS.len()
            || parameters.pbData.is_null()
            || point.cUnusedBits != 0
            || point.cbData != 65
            || point.pbData.is_null()
        {
            return Err(Error::InvalidCertificate);
        }
        // SAFETY: these buffers are owned by info and their lengths and
        // presence were checked before creating slices.
        unsafe {
            if std::slice::from_raw_parts(parameters.pbData, P256_PARAMETERS.len())
                != P256_PARAMETERS
            {
                return Err(Error::InvalidCertificate);
            }
            VerifyingKey::from_sec1_bytes(std::slice::from_raw_parts(point.pbData, 65))
                .map_err(|_| Error::InvalidCertificate)
        }
    }

    fn attribute(&self, oid: PCSTR) -> Result<Vec<u16>, Error> {
        let mut output = [0u16; 512];
        // SAFETY: this borrows an owned native context, a terminated constant
        // OID and a writable UTF-16 array. Flags request the subject.
        let size = unsafe {
            CertGetNameStringW(
                self.0,
                CERT_NAME_ATTR_TYPE,
                0,
                oid.cast(),
                output.as_mut_ptr(),
                output.len() as u32,
            )
        } as usize;
        // A full buffer might have truncated the attribute.
        if !(2..output.len()).contains(&size)
            || output[size - 1] != 0
            || output[..size - 1].contains(&0)
        {
            return Err(Error::InvalidCertificate);
        }
        Ok(output[..size - 1].to_vec())
    }

    fn check_extensions(&self, info: &CERT_INFO, aaguid: [u8; 16]) -> Result<(), Error> {
        let constraints =
            extension(info, szOID_BASIC_CONSTRAINTS2).ok_or(Error::InvalidCertificate)?;
        let mut decoded = CERT_BASIC_CONSTRAINTS2_INFO::default();
        let mut length = size_of::<CERT_BASIC_CONSTRAINTS2_INFO>() as u32;
        // SAFETY: the native extension stays live and the decoder writes the
        // fixed-size output into the supplied aligned storage.
        let status = unsafe {
            CryptDecodeObjectEx(
                X509_ASN_ENCODING,
                X509_BASIC_CONSTRAINTS2,
                constraints.Value.pbData,
                constraints.Value.cbData,
                0,
                null(),
                (&raw mut decoded).cast(),
                &mut length,
            )
        };
        if status == 0 || decoded.fCA != 0 || decoded.fPathLenConstraint != 0 {
            return Err(Error::InvalidCertificate);
        }
        if extension(info, szOID_KEY_USAGE).is_some() {
            let mut usage = 0;
            // SAFETY: native cert info is live, and usage is a byte of output.
            if unsafe { CertGetIntendedKeyUsage(X509_ASN_ENCODING, info, &mut usage, 1) } == 0
                || usage & (CERT_DIGITAL_SIGNATURE_KEY_USAGE as u8) == 0
            {
                return Err(Error::InvalidCertificate);
            }
        }
        if let Some(binding) = extension(info, FIDO_AAGUID) {
            let value = binding.Value;
            if binding.fCritical != 0 || value.cbData != 18 || value.pbData.is_null() {
                return Err(Error::InvalidCertificate);
            }
            // SAFETY: Windows owns this extension buffer for the cert lifetime.
            let encoded = unsafe { std::slice::from_raw_parts(value.pbData, 18) };
            if encoded[..2] != [4, 16] || encoded[2..] != aaguid {
                return Err(Error::UnapprovedModel);
            }
        }
        Ok(())
    }
}

/// Search a native certificate's validated extension array by OID.
fn extension(info: &CERT_INFO, oid: PCSTR) -> Option<&CERT_EXTENSION> {
    // SAFETY: the certificate-info reference is obtained from a live
    // certificate context and the requested OID is a terminated constant.
    unsafe { CertFindExtension(oid, info.cExtension, info.rgExtension).as_ref() }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64ct::{Base64, Encoding};

    // Public certificates generated for this fixture. No private keys retained.
    const ROOT: &str = concat!(
        "MIIBlTCCATugAwIBAgIBATAKBggqhkjOPQQDAjA/MQswCQYDVQQGEwJVUzEXMBUGA1UECgwOU3lu",
        "dGhldGljIFRlc3QxFzAVBgNVBAMMDkNhbmRpZGF0ZSByb290MCAXDTAwMDEwMTAwMDAwMFoYDzIw",
        "OTkwMTAxMDAwMDAwWjA/MQswCQYDVQQGEwJVUzEXMBUGA1UECgwOU3ludGhldGljIFRlc3QxFzAV",
        "BgNVBAMMDkNhbmRpZGF0ZSByb290MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAED3eyIEJfDCdl",
        "HOWA/hV4QMP+KR5W+Vj78GGAD+Y97rON4zOEuIupfM0vL740+A34DdFf/C1nRFNQ9DiWBR3706Mm",
        "MCQwEgYDVR0TAQH/BAgwBgEB/wIBATAOBgNVHQ8BAf8EBAMCAQYwCgYIKoZIzj0EAwIDSAAwRQIh",
        "AMc5JIwWxGhGh8LFa5pbWtIRc0ERiDugRYx0p3ExMZPPAiBfKfN4AdF9yymZCbgVlPk89KND8588",
        "pCupL6O0Wc4Q0g==",
    );
    const UNRELATED_ROOT: &str = concat!(
        "MIIBlTCCATugAwIBAgIBAjAKBggqhkjOPQQDAjA/MQswCQYDVQQGEwJVUzEXMBUGA1UECgwOU3lu",
        "dGhldGljIFRlc3QxFzAVBgNVBAMMDkRpZmZlcmVudCByb290MCAXDTAwMDEwMTAwMDAwMFoYDzIw",
        "OTkwMTAxMDAwMDAwWjA/MQswCQYDVQQGEwJVUzEXMBUGA1UECgwOU3ludGhldGljIFRlc3QxFzAV",
        "BgNVBAMMDkRpZmZlcmVudCByb290MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEl9ue9sSBWM+q",
        "1mnciVE1MCMUxPop5Q6XnrgXyqzjNYdFxOUHZqAiodOy2Pqm9n05Ql20UFeJece/iLPLT+AgVaMm",
        "MCQwEgYDVR0TAQH/BAgwBgEB/wIBATAOBgNVHQ8BAf8EBAMCAQYwCgYIKoZIzj0EAwIDSAAwRQIh",
        "APwRTcvZEN/5ZeLADBjHYotp7AVXiqpYDRgDEjDRx6Y+AiA3VD9JXiCItk3MkdnryUcXdUc31R+d",
        "9SyBfkcQ3BMKaA==",
    );
    const LEAF: &str = concat!(
        "MIIB1TCCAXygAwIBAgIBAzAKBggqhkjOPQQDAjA/MQswCQYDVQQGEwJVUzEXMBUGA1UECgwOU3lu",
        "dGhldGljIFRlc3QxFzAVBgNVBAMMDkNhbmRpZGF0ZSByb290MCAXDTAwMDEwMTAwMDAwMFoYDzIw",
        "OTkwMTAxMDAwMDAwWjBjMQswCQYDVQQGEwJVUzEXMBUGA1UECgwOU3ludGhldGljIFRlc3QxIjAg",
        "BgNVBAsMGUF1dGhlbnRpY2F0b3IgQXR0ZXN0YXRpb24xFzAVBgNVBAMMDlN5bnRoZXRpYyBsZWFm",
        "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEB2RdIh4DqtC7jQW4LKyH2bdEdChHwLTG14CbWuJh",
        "T4IpLGVdMlhmWczWJXkOop5GaSysS6lxJbFq3XS+CDqgD6NDMEEwDAYDVR0TAQH/BAIwADAOBgNV",
        "HQ8BAf8EBAMCB4AwIQYLKwYBBAGC5RwBAQQEEgQQBwcHBwcHBwcHBwcHBwcHBzAKBggqhkjOPQQD",
        "AgNHADBEAiB/BztZE/Z9P2AkIb8j/6MVeLBswtGu58yS9ggzlJpiCQIgN+/BN9RMKlifzQyRh57m",
        "eq8TZ/97MyT8ZvdHvTXPEto=",
    );

    #[test]
    fn packed_chain_uses_only_its_configured_root_and_matches_the_model() {
        let decode = |encoded: &str| {
            let mut bytes = [0; 1024];
            Base64::decode(encoded, &mut bytes).unwrap().to_vec()
        };
        let root = decode(ROOT);
        let other = decode(UNRELATED_ROOT);
        let leaf = decode(LEAF);
        let model = TrustedModel {
            aaguid: [7; 16],
            root_der: &root,
            intermediates: &[],
        };
        trusted_leaf(&[&leaf], &model).unwrap();
        trusted_leaf(&[&leaf, &root], &model).unwrap();
        let wrong_model = TrustedModel {
            aaguid: [8; 16],
            ..model
        };
        assert!(matches!(
            trusted_leaf(&[&leaf], &wrong_model),
            Err(Error::UnapprovedModel)
        ));
        let wrong_root = TrustedModel {
            root_der: &other,
            intermediates: std::slice::from_ref(&root),
            ..model
        };
        assert!(matches!(
            trusted_leaf(&[&leaf, &root], &wrong_root),
            Err(Error::UntrustedChain)
        ));
    }
}
