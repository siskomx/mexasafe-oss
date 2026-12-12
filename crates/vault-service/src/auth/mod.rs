//! Input contract for native user verification and PRF retrieval.

use base64ct::{Base64UrlUnpadded, Encoding};

mod cbor;
pub mod ledger;
pub mod presence;
pub mod prompt;
#[cfg(any(windows, test))]
pub mod recovery_media;
pub mod registration;
pub mod verify;

#[cfg(all(test, windows))]
pub(crate) mod software_authenticator;

#[cfg(windows)]
#[allow(unsafe_code)]
pub mod windows;

#[cfg(windows)]
#[allow(unsafe_code)]
pub mod prompt_cancel;

pub use vault_protocol::prompt::MAX_CREDENTIAL_BYTES;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InputError {
    InvalidRelyingParty,
    InvalidCredential,
    Encoding,
}

/// The service constructs this request from its verified deployment origin,
/// stored enrollment, and a fresh coordinator challenge.
pub struct AssertionRequest {
    rp_id: String,
    credential_id: Vec<u8>,
    client_data: String,
    challenge: [u8; 32],
    prf_input: [u8; 32],
}

impl AssertionRequest {
    pub fn new(
        trusted_rp_id: &str,
        credential_id: &[u8],
        challenge: [u8; 32],
        prf_input: [u8; 32],
    ) -> Result<Self, InputError> {
        if !valid_rp(trusted_rp_id) {
            return Err(InputError::InvalidRelyingParty);
        }
        if credential_id.is_empty() || credential_id.len() > MAX_CREDENTIAL_BYTES {
            return Err(InputError::InvalidCredential);
        }
        let client_data = client_data("webauthn.get", trusted_rp_id, challenge)?;
        Ok(Self {
            rp_id: trusted_rp_id.to_owned(),
            credential_id: credential_id.to_vec(),
            client_data,
            challenge,
            prf_input,
        })
    }

    pub fn challenge(&self) -> [u8; 32] {
        self.challenge
    }

    pub fn rp_id(&self) -> &str {
        &self.rp_id
    }

    pub fn credential_id(&self) -> &[u8] {
        &self.credential_id
    }

    /// Hash these exact bytes during signature verification.
    pub fn client_data(&self) -> &[u8] {
        self.client_data.as_bytes()
    }

    /// Stable public PRF input retained for the enrollment. The native API
    /// applies WebAuthn PRF domain separation before calling the hardware.
    pub fn prf_input(&self) -> [u8; 32] {
        self.prf_input
    }
}

fn client_data(ceremony: &str, rp_id: &str, challenge: [u8; 32]) -> Result<String, InputError> {
    let mut encoded = [0; 43];
    let challenge =
        Base64UrlUnpadded::encode(&challenge, &mut encoded).map_err(|_| InputError::Encoding)?;
    Ok(format!(
        r#"{{"type":"{ceremony}","challenge":"{challenge}","origin":"https://{rp_id}","crossOrigin":false}}"#
    ))
}

pub(crate) fn valid_rp(rp: &str) -> bool {
    if rp.len() > 253 || !rp.contains('.') {
        return false;
    }
    let mut labels = rp.rsplit('.');
    let Some(last) = labels.next() else {
        return false;
    };
    last.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
        && std::iter::once(last).chain(labels).all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn assertion_client_data_binds_the_exact_challenge_to_the_trusted_origin() {
        let input =
            AssertionRequest::new("vault.example.invalid", &[3, 4], [255; 32], [5; 32]).unwrap();
        assert_eq!(
            input.client_data(),
            br#"{"type":"webauthn.get","challenge":"__________________________________________8","origin":"https://vault.example.invalid","crossOrigin":false}"#
        );
        assert_eq!(input.prf_input(), [5; 32]);
        assert_eq!(input.credential_id(), [3, 4]);
    }

    #[test]
    fn rp_and_enrollment_bounds_reject_untrusted_syntax() {
        for id in [
            "",
            "http://vault.example",
            "1.2.3.4",
            "vault.example/",
            "vault..example",
            "vault.example:80",
            "vault.example\n",
            "vault.Example",
            "vault.-example",
        ] {
            assert!(matches!(
                AssertionRequest::new(id, &[1], [0; 32], [1; 32]),
                Err(InputError::InvalidRelyingParty)
            ));
        }
        assert!(matches!(
            AssertionRequest::new("vault.example", &[], [0; 32], [1; 32]),
            Err(InputError::InvalidCredential)
        ));
        assert!(matches!(
            AssertionRequest::new(
                "vault.example",
                &[0; MAX_CREDENTIAL_BYTES + 1],
                [0; 32],
                [1; 32]
            ),
            Err(InputError::InvalidCredential)
        ));
    }
}
