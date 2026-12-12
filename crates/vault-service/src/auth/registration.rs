//! Registration evidence and confirmation for local and shared-vault enrollment.

use vault_core::policy::PrincipalId;
use vault_protocol::prompt;

use super::{client_data, valid_rp};

mod enrollment;
mod packed;
pub use enrollment::{ConfirmedEnrollment, EnrollmentError, PendingEnrollment};
#[cfg(any(windows, test))]
pub use enrollment::{ConfirmedSharedEnrollment, PendingSharedEnrollment};
pub use packed::{PackedAttestation, parse_packed};
pub(super) use prompt::enrollment::{MAX_ATTESTATION_BYTES, MIN_ATTESTED_DATA};
pub(crate) const MAX_ROOT_BYTES: usize = 8192;
const MAX_INTERMEDIATES: usize = 8;

use sha2::{Digest, Sha256};

#[derive(Debug, Eq, PartialEq)]
pub enum Error {
    InvalidRelyingParty,
    InvalidIdentity,
    InvalidLabel,
    InvalidChallenge,
    InvalidAttestation,
    InvalidPublicKey,
    InvalidSignature,
}

/// Deployment-selected enrollment policy for a vault. The root is public
/// certificate data supplied through protected machine configuration.
pub struct VaultRegistration {
    label: String,
    rp_id: String,
    aaguid: [u8; 16],
    root_der: Vec<u8>,
    intermediates: Vec<Vec<u8>>,
}

impl VaultRegistration {
    pub fn new(label: &str, rp_id: &str, aaguid: [u8; 16], root_der: Vec<u8>) -> Option<Self> {
        if !valid_rp(rp_id)
            || prompt::validate_label(label).is_err()
            || aaguid == [0; 16]
            || root_der.len() > MAX_ROOT_BYTES
            || !is_der_sequence(&root_der)
        {
            return None;
        }
        Some(Self {
            label: label.to_owned(),
            rp_id: rp_id.to_owned(),
            aaguid,
            root_der,
            intermediates: Vec::new(),
        })
    }

    pub fn label(&self) -> &str {
        &self.label
    }
    pub fn rp_id(&self) -> &str {
        &self.rp_id
    }
    pub fn aaguid(&self) -> [u8; 16] {
        self.aaguid
    }
    pub fn root_der(&self) -> &[u8] {
        &self.root_der
    }

    pub fn intermediates(&self) -> &[Vec<u8>] {
        &self.intermediates
    }

    pub(crate) fn add_intermediate(&mut self, der: Vec<u8>) -> Option<()> {
        if self.intermediates.len() >= MAX_INTERMEDIATES
            || der.len() > MAX_ROOT_BYTES
            || !is_der_sequence(&der)
            || der == self.root_der
            || self.intermediates.contains(&der)
        {
            return None;
        }
        self.intermediates.push(der);
        Some(())
    }
}

fn is_der_sequence(encoded: &[u8]) -> bool {
    match encoded {
        [0x30, length @ 1..=127, contents @ ..] => usize::from(*length) == contents.len(),
        [0x30, 0x81, length @ 128..=255, contents @ ..] => usize::from(*length) == contents.len(),
        [0x30, 0x82, high @ 1..=255, low, contents @ ..] => {
            usize::from(u16::from_be_bytes([*high, *low])) == contents.len()
        }
        _ => false,
    }
}

pub struct Request {
    rp_id: String,
    principal: PrincipalId,
    label: String,
    client_data: String,
    challenge: [u8; 32],
}

impl Request {
    /// Supply the service-selected origin, verified principal and a fresh
    /// challenge from the authorized management operation.
    pub fn new(
        rp_id: &str,
        principal: PrincipalId,
        label: &str,
        challenge: [u8; 32],
    ) -> Result<Self, Error> {
        if !valid_rp(rp_id) {
            return Err(Error::InvalidRelyingParty);
        }
        if principal.0 == [0; 16] {
            return Err(Error::InvalidIdentity);
        }
        prompt::validate_label(label).map_err(|_| Error::InvalidLabel)?;
        if challenge == [0; 32] {
            return Err(Error::InvalidChallenge);
        }
        let client_data = client_data("webauthn.create", rp_id, challenge)
            .map_err(|_| Error::InvalidChallenge)?;
        Ok(Self {
            rp_id: rp_id.to_owned(),
            principal,
            label: label.to_owned(),
            client_data,
            challenge,
        })
    }

    pub fn rp_id(&self) -> &str {
        &self.rp_id
    }
    pub fn principal(&self) -> PrincipalId {
        self.principal
    }
    pub fn label(&self) -> &str {
        &self.label
    }
    pub fn client_data(&self) -> &[u8] {
        self.client_data.as_bytes()
    }
    pub fn challenge(&self) -> [u8; 32] {
        self.challenge
    }
}

pub(super) fn check_authenticator_data<'a>(
    request: &Request,
    credential: &[u8],
    data: &'a [u8],
) -> Option<&'a [u8]> {
    const REQUIRED: u8 = 0x01 | 0x04 | 0x40; // UP, UV and AT
    const EXTENSIONS: u8 = 0x80;
    if !(MIN_ATTESTED_DATA..=prompt::MAX_AUTH_DATA_BYTES).contains(&data.len())
        || credential.is_empty()
        || credential.len() > prompt::MAX_CREDENTIAL_BYTES
    {
        return None;
    }
    let hash = Sha256::digest(request.rp_id.as_bytes());
    if data[..32] != hash[..] || data[32] & !EXTENSIONS != REQUIRED {
        return None;
    }
    let size = usize::from(u16::from_be_bytes([data[53], data[54]]));
    let (attested_credential, pending_cose_key) = data[55..].split_at_checked(size)?;
    (attested_credential == credential && !pending_cose_key.is_empty()).then_some(pending_cose_key)
}

#[cfg(test)]
mod tests {
    use super::*;

    const RP: &str = "vault.example.invalid";

    #[test]
    fn registration_request_binds_management_identity_and_creation_challenge() {
        let principal = PrincipalId([4; 16]);
        let request = Request::new(RP, principal, "Test owner", [255; 32]).unwrap();
        assert_eq!(request.principal(), principal);
        assert_eq!(request.label(), "Test owner");
        assert_eq!(request.client_data(), br#"{"type":"webauthn.create","challenge":"__________________________________________8","origin":"https://vault.example.invalid","crossOrigin":false}"#);
        assert!(matches!(
            Request::new(
                "https://vault.example.invalid",
                principal,
                "Test owner",
                [1; 32]
            ),
            Err(Error::InvalidRelyingParty)
        ));
        assert!(matches!(
            Request::new(RP, principal, "hidden\ntext", [1; 32]),
            Err(Error::InvalidLabel)
        ));
        assert!(matches!(
            Request::new(RP, PrincipalId([0; 16]), "Owner", [1; 32]),
            Err(Error::InvalidIdentity)
        ));
        assert!(matches!(
            Request::new(RP, principal, "Test owner", [0; 32]),
            Err(Error::InvalidChallenge)
        ));
    }

    #[test]
    fn registration_capture_requires_expected_rp_verified_flags_and_credential() {
        let request = Request::new(RP, PrincipalId([2; 16]), "Owner", [1; 32]).unwrap();
        let mut data = vec![0; MIN_ATTESTED_DATA];
        data[..32].copy_from_slice(&Sha256::digest(RP));
        data[32] = 0x45;
        data[54] = 1;
        data[55] = 3;
        data[56] = 0xa5;
        assert_eq!(
            check_authenticator_data(&request, &[3], &data),
            Some([0xa5].as_slice())
        );
        assert_eq!(check_authenticator_data(&request, &[4], &data), None);
        assert_eq!(check_authenticator_data(&request, &[3], &data[..56]), None);
        let other = Request::new(
            "other.example.invalid",
            PrincipalId([2; 16]),
            "Owner",
            [1; 32],
        )
        .unwrap();
        assert_eq!(check_authenticator_data(&other, &[3], &data), None);
        for flags in [0x44, 0x41, 0x05, 0x4d, 0x55, 0x47] {
            data[32] = flags;
            assert_eq!(check_authenticator_data(&request, &[3], &data), None);
        }
        data[32] = 0xc5;
        assert_eq!(
            check_authenticator_data(&request, &[3], &data),
            Some([0xa5].as_slice())
        );
        data[53] = 0xff;
        assert_eq!(check_authenticator_data(&request, &[3], &data), None);
    }
}
