//! Adapt the private prompt frames to the existing WebAuthn verifier.

use vault_protocol::{
    prompt::{self, Binding, Offer, Reply},
    sharing::recipient::Assertion as SharedAssertion,
};
use zeroize::Zeroizing;

use super::{
    AssertionRequest, InputError,
    ledger::CurrentEnrollment,
    verify::{self, UnverifiedAssertion, VerifiedAssertion},
};

#[derive(Debug, Eq, PartialEq)]
pub enum Error {
    Frame(prompt::Error),
    Request(InputError),
    Verification(verify::Error),
    ChangeApplication,
}

/// Called by the trusted prompt after it authenticates its service peer.
pub fn request_from_offer(offer: &Offer<'_>) -> Result<AssertionRequest, InputError> {
    AssertionRequest::new(
        offer.rp_id,
        offer.credential,
        offer.binding.challenge,
        offer.prf_input,
    )
}

/// The transport must use a zeroizing buffer and retain it only for delivery.
pub fn encode_capture(
    binding: Binding,
    assertion: &UnverifiedAssertion,
    output: &mut [u8],
) -> Result<usize, prompt::Error> {
    prompt::encode_reply(binding, capture_reply(assertion), output)
}

pub fn capture_reply(assertion: &UnverifiedAssertion) -> Reply<'_> {
    Reply::Assertion(prompt::Assertion {
        credential: &assertion.credential_id,
        authenticator_data: &assertion.authenticator_data,
        signature: &assertion.signature,
        prf: &assertion.prf_output,
    })
}

/// Use only after authenticating the exact service-launched prompt peer.
/// The raw PRF output relies on that trusted capture boundary. This checks
/// only assertion binding and verification. Ledger acceptance, current
/// approval, and independent presence still gate key release.
pub fn verify_capture(
    enrollment: &CurrentEnrollment,
    expected: Binding,
    bytes: &[u8],
) -> Result<Option<VerifiedAssertion>, Error> {
    let reply = prompt::decode_reply(expected, bytes).map_err(Error::Frame)?;
    if matches!(reply, Reply::ChangeApplication) {
        return Err(Error::ChangeApplication);
    }
    let Reply::Assertion(assertion) = reply else {
        return Ok(None);
    };
    let request = enrollment
        .request(expected.challenge)
        .map_err(Error::Request)?;
    enrollment
        .credential
        .verify(
            expected.challenge,
            enrollment.counter,
            &request,
            copy_assertion(assertion),
        )
        .map(Some)
        .map_err(Error::Verification)
}

/// The remote proof contains only the signed fields. The prompt's local
/// PRF output never enters the shared proof object.
pub struct SharedCapture {
    credential: Vec<u8>,
    authenticator_data: Vec<u8>,
    signature: Vec<u8>,
}

impl SharedCapture {
    pub fn assertion(&self) -> SharedAssertion<'_> {
        SharedAssertion {
            credential: &self.credential,
            authenticator_data: &self.authenticator_data,
            signature: &self.signature,
        }
    }
}

/// Verify a pinned prompt's reply for an exact host-issued challenge.
/// The host must independently verify and persist acceptance.
pub fn verify_shared_capture(
    enrollment: &CurrentEnrollment,
    expected: Binding,
    bytes: &[u8],
) -> Result<Option<SharedCapture>, Error> {
    let reply = prompt::decode_reply(expected, bytes).map_err(Error::Frame)?;
    let Reply::Assertion(assertion) = reply else {
        return Ok(None);
    };
    let request = enrollment
        .request(expected.challenge)
        .map_err(Error::Request)?;
    enrollment
        .credential
        .verify_signature(
            expected.challenge,
            enrollment.counter,
            &request,
            verify::SignedResponse {
                credential: assertion.credential,
                authenticator_data: assertion.authenticator_data,
                signature: assertion.signature,
            },
        )
        .map_err(Error::Verification)?;
    Ok(Some(SharedCapture {
        credential: assertion.credential.to_owned(),
        authenticator_data: assertion.authenticator_data.to_owned(),
        signature: assertion.signature.to_owned(),
    }))
}

pub(crate) fn copy_assertion(assertion: prompt::Assertion<'_>) -> UnverifiedAssertion {
    let mut prf_output = Zeroizing::new([0; 32]);
    prf_output.copy_from_slice(assertion.prf);
    UnverifiedAssertion {
        credential_id: assertion.credential.to_owned(),
        authenticator_data: assertion.authenticator_data.to_owned(),
        signature: assertion.signature.to_owned(),
        prf_output,
    }
}
