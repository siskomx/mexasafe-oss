//! Verify a captured external-key assertion against a stored ES256 enrollment.

use p256::ecdsa::{Signature, VerifyingKey, signature::Verifier};
use sha2::{Digest, Sha256};
use vault_core::storage::envelope::{self, RecipientIdentity, RecipientKey, RecipientKind};
use vault_protocol::prompt::{MAX_AUTH_DATA_BYTES, MAX_SIGNATURE_BYTES, MIN_AUTH_DATA_BYTES};
use zeroize::Zeroizing;

use super::{AssertionRequest, MAX_CREDENTIAL_BYTES, valid_rp};

const USER_PRESENT_AND_VERIFIED: u8 = 0x05;
#[cfg(any(windows, test))]
const USER_PRESENT: u8 = 0x01;
const EXTENSION_DATA: u8 = 0x80;

/// Evidence produced by the trusted Windows USB capture adapter. The returned
/// PRF is a native output. It is not authenticated if supplied by an arbitrary
/// IPC caller or separate untrusted process.
pub struct UnverifiedAssertion {
    pub(super) credential_id: Vec<u8>,
    pub(super) authenticator_data: Vec<u8>,
    pub(super) signature: Vec<u8>,
    pub(super) prf_output: Zeroizing<[u8; 32]>,
}

pub(super) struct SignedResponse<'a> {
    pub(super) credential: &'a [u8],
    pub(super) authenticator_data: &'a [u8],
    pub(super) signature: &'a [u8],
}

pub struct EnrolledCredential {
    recipient: RecipientIdentity,
    rp_id: String,
    credential_id: Vec<u8>,
    verifying_key: VerifyingKey,
    prf_input: [u8; 32],
}

/// Proof of the enrolled credential for a current challenge, plus the result of
/// the platform PRF request. This type carries no continued-presence authority.
pub struct VerifiedAssertion {
    recipient: RecipientIdentity,
    challenge: [u8; 32],
    enrollment_binding: [u8; 32],
    observed_counter: u32,
    prf_output: Zeroizing<[u8; 32]>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidEnrollment,
    ApprovalMismatch,
    WrongCredential,
    InvalidAuthenticatorData,
    WrongRelyingParty,
    UnsupportedFlags,
    InvalidSignature,
    CounterDidNotAdvance,
}

impl EnrolledCredential {
    #[cfg(windows)]
    pub(crate) fn challenge_scope(&self) -> (&str, &[u8]) {
        (&self.rp_id, &self.credential_id)
    }

    /// Accept only records whose enrollment, attestation and authorized user
    /// binding have already been validated by the service. The stored public
    /// key is an uncompressed SEC1 P-256 point from that enrollment.
    pub fn new(
        recipient: RecipientIdentity,
        rp_id: &str,
        credential_id: &[u8],
        sec1_public_key: &[u8],
        prf_input: [u8; 32],
    ) -> Result<Self, Error> {
        if recipient.kind != RecipientKind::Credential
            || !valid_rp(rp_id)
            || credential_id.is_empty()
            || credential_id.len() > MAX_CREDENTIAL_BYTES
            || sec1_public_key.len() != 65
            || sec1_public_key[0] != 4
        {
            return Err(Error::InvalidEnrollment);
        }
        let verifying_key =
            VerifyingKey::from_sec1_bytes(sec1_public_key).map_err(|_| Error::InvalidEnrollment)?;
        Ok(Self {
            recipient,
            rp_id: rp_id.to_owned(),
            credential_id: credential_id.to_vec(),
            verifying_key,
            prf_input,
        })
    }

    pub(crate) fn recipient(&self) -> RecipientIdentity {
        self.recipient
    }

    #[cfg(any(windows, test))]
    pub(super) fn same_enrollment(&self, other: &Self) -> bool {
        self.recipient == other.recipient && self.binding() == other.binding()
    }

    pub fn request(&self, challenge: [u8; 32]) -> Result<AssertionRequest, super::InputError> {
        AssertionRequest::new(&self.rp_id, &self.credential_id, challenge, self.prf_input)
    }

    pub(super) fn binding(&self) -> [u8; 32] {
        let mut hash = Sha256::new();
        hash.update(b"Mexasafe stored ES256 enrollment v1");
        hash.update((self.rp_id.len() as u32).to_le_bytes());
        hash.update(self.rp_id.as_bytes());
        hash.update((self.credential_id.len() as u32).to_le_bytes());
        hash.update(&self.credential_id);
        hash.update(self.verifying_key.to_sec1_point(false).as_bytes());
        hash.update(self.prf_input);
        hash.finalize().into()
    }

    pub fn verify(
        &self,
        pending_challenge: [u8; 32],
        prior_counter: u32,
        request: &AssertionRequest,
        assertion: UnverifiedAssertion,
    ) -> Result<VerifiedAssertion, Error> {
        let counter = self.verify_signature(
            pending_challenge,
            prior_counter,
            request,
            SignedResponse {
                credential: &assertion.credential_id,
                authenticator_data: &assertion.authenticator_data,
                signature: &assertion.signature,
            },
        )?;
        Ok(VerifiedAssertion {
            recipient: self.recipient,
            challenge: pending_challenge,
            enrollment_binding: self.binding(),
            observed_counter: counter,
            prf_output: assertion.prf_output,
        })
    }
    pub(super) fn verify_signature(
        &self,
        pending_challenge: [u8; 32],
        prior_counter: u32,
        request: &AssertionRequest,
        assertion: SignedResponse<'_>,
    ) -> Result<u32, Error> {
        self.verify_signature_with_presence(
            pending_challenge,
            prior_counter,
            request,
            assertion,
            USER_PRESENT_AND_VERIFIED,
        )
    }

    /// Association proof establishes possession of the enrolled device.
    /// This route never constructs a key-release assertion.
    #[cfg(any(windows, test))]
    pub(super) fn verify_device_touch_signature(
        &self,
        pending_challenge: [u8; 32],
        prior_counter: u32,
        request: &AssertionRequest,
        assertion: SignedResponse<'_>,
    ) -> Result<u32, Error> {
        if assertion.authenticator_data.len() != MIN_AUTH_DATA_BYTES {
            return Err(Error::InvalidAuthenticatorData);
        }
        self.verify_signature_with_presence(
            pending_challenge,
            prior_counter,
            request,
            assertion,
            USER_PRESENT,
        )
    }

    fn verify_signature_with_presence(
        &self,
        pending_challenge: [u8; 32],
        prior_counter: u32,
        request: &AssertionRequest,
        assertion: SignedResponse<'_>,
        required_flags: u8,
    ) -> Result<u32, Error> {
        if request.challenge() != pending_challenge
            || request.rp_id() != self.rp_id
            || request.prf_input() != self.prf_input
        {
            return Err(Error::ApprovalMismatch);
        }
        if request.credential_id() != self.credential_id
            || assertion.credential != self.credential_id
        {
            return Err(Error::WrongCredential);
        }
        let data = assertion.authenticator_data;
        let counter = authenticator_counter(data, &self.rp_id, required_flags)?;
        if assertion.signature.len() > MAX_SIGNATURE_BYTES {
            return Err(Error::InvalidSignature);
        }
        let signature =
            Signature::from_der(assertion.signature).map_err(|_| Error::InvalidSignature)?;
        let client_hash = Sha256::digest(request.client_data());
        let mut signed = Vec::with_capacity(data.len() + client_hash.len());
        signed.extend_from_slice(data);
        signed.extend_from_slice(&client_hash);
        self.verifying_key
            .verify(&signed, &signature)
            .map_err(|_| Error::InvalidSignature)?;
        if (counter != 0 || prior_counter != 0) && counter <= prior_counter {
            return Err(Error::CounterDidNotAdvance);
        }
        Ok(counter)
    }
}

impl VerifiedAssertion {
    pub fn recipient(&self) -> RecipientIdentity {
        self.recipient
    }

    pub fn challenge(&self) -> [u8; 32] {
        self.challenge
    }

    /// Persist and compare against the current enrolled counter before
    /// completing an approval. All-zero counters still require replay defense.
    pub fn observed_counter(&self) -> u32 {
        self.observed_counter
    }

    pub(super) fn matches_enrollment(&self, enrollment: &EnrolledCredential) -> bool {
        self.recipient == enrollment.recipient && self.enrollment_binding == enrollment.binding()
    }

    pub(super) fn into_recipient_key(self) -> Result<RecipientKey, envelope::Error> {
        RecipientKey::from_verified_prf(self.recipient, self.prf_output)
    }
}

fn authenticator_counter(data: &[u8], rp_id: &str, required_flags: u8) -> Result<u32, Error> {
    if !(MIN_AUTH_DATA_BYTES..=MAX_AUTH_DATA_BYTES).contains(&data.len()) {
        return Err(Error::InvalidAuthenticatorData);
    }
    let expected_hash = Sha256::digest(rp_id.as_bytes());
    if data[..32] != expected_hash[..] {
        return Err(Error::WrongRelyingParty);
    }
    let flags = data[32];
    // Both profiles refuse backup-eligible, backed-up, attested-data,
    // and reserved flag bits.
    if flags & required_flags != required_flags
        || flags & !(USER_PRESENT_AND_VERIFIED | EXTENSION_DATA) != 0
    {
        return Err(Error::UnsupportedFlags);
    }
    if (flags & EXTENSION_DATA != 0) != (data.len() > MIN_AUTH_DATA_BYTES) {
        return Err(Error::InvalidAuthenticatorData);
    }
    // Extension bytes are opaque here and form part of the signed message.
    // PRF output comes only from the trusted platform API, not this suffix.
    let count = data[33..37]
        .try_into()
        .map_err(|_| Error::InvalidAuthenticatorData)?;
    Ok(u32::from_be_bytes(count))
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::{SigningKey, signature::Signer};
    use vault_core::{
        policy::PrincipalId,
        storage::envelope::{CollectionIdentity, CollectionKey},
    };
    use vault_protocol::VaultId;

    const RP: &str = "vault.example.invalid";
    const ID: &[u8] = &[1, 2, 3];
    const CHALLENGE: [u8; 32] = [4; 32];
    const PRF_INPUT: [u8; 32] = [5; 32];
    const RECIPIENT: RecipientIdentity = RecipientIdentity {
        vault: VaultId([6; 16]),
        kind: RecipientKind::Credential,
        principal: PrincipalId([7; 16]),
        record_id: [8; 16],
        key_id: [9; 16],
    };

    fn fixture() -> (SigningKey, EnrolledCredential, AssertionRequest) {
        let key = SigningKey::from_slice(&[11; 32]).unwrap();
        let sec1 = key.verifying_key().to_sec1_point(false);
        let enrolled =
            EnrolledCredential::new(RECIPIENT, RP, ID, sec1.as_bytes(), PRF_INPUT).unwrap();
        let request = AssertionRequest::new(RP, ID, CHALLENGE, PRF_INPUT).unwrap();
        (key, enrolled, request)
    }

    fn signed(
        key: &SigningKey,
        request: &AssertionRequest,
        rp: &str,
        flags: u8,
        counter: u32,
        extension: &[u8],
    ) -> UnverifiedAssertion {
        let mut data = Sha256::digest(rp.as_bytes()).to_vec();
        data.push(flags);
        data.extend(counter.to_be_bytes());
        data.extend_from_slice(extension);
        let mut message = data.clone();
        message.extend(Sha256::digest(request.client_data()));
        let signature: Signature = key.sign(&message);
        UnverifiedAssertion {
            credential_id: ID.to_vec(),
            authenticator_data: data,
            signature: signature.to_der().as_bytes().to_vec(),
            prf_output: Zeroizing::new([12; 32]),
        }
    }

    #[test]
    fn association_requires_a_fresh_signed_credential_response() {
        use crate::auth::{
            ledger::CurrentEnrollment,
            presence::{DeviceAssociation, verify_association_proof},
        };

        let (key, enrolled, previous) = fixture();
        let enrollment = CurrentEnrollment {
            credential: enrolled,
            counter: 0,
        };
        let challenge = [40; 32];
        let current = enrollment.request(challenge).unwrap();
        let replay = signed(&key, &previous, RP, 0x05, 1, &[]);
        assert_eq!(
            verify_association_proof(
                &enrollment,
                challenge,
                &current,
                SignedResponse {
                    credential: &replay.credential_id,
                    authenticator_data: &replay.authenticator_data,
                    signature: &replay.signature,
                },
                DeviceAssociation::BuiltInVerification,
            ),
            Err(Error::InvalidSignature)
        );
        let proof = signed(&key, &current, RP, 0x05, 1, &[]);
        assert_eq!(
            verify_association_proof(
                &enrollment,
                challenge,
                &current,
                SignedResponse {
                    credential: &proof.credential_id,
                    authenticator_data: &proof.authenticator_data,
                    signature: &proof.signature,
                },
                DeviceAssociation::BuiltInVerification,
            ),
            Ok(RECIPIENT)
        );
        let touch = signed(&key, &current, RP, USER_PRESENT, 1, &[]);
        for (mode, result) in [
            (DeviceAssociation::Touch, Ok(RECIPIENT)),
            (
                DeviceAssociation::BuiltInVerification,
                Err(Error::UnsupportedFlags),
            ),
        ] {
            assert_eq!(
                verify_association_proof(
                    &enrollment,
                    challenge,
                    &current,
                    SignedResponse {
                        credential: &touch.credential_id,
                        authenticator_data: &touch.authenticator_data,
                        signature: &touch.signature,
                    },
                    mode,
                ),
                result,
            );
        }
        assert!(matches!(
            enrollment
                .credential
                .verify(challenge, enrollment.counter, &current, touch),
            Err(Error::UnsupportedFlags)
        ));
    }

    #[test]
    fn prompt_reply_still_requires_a_signature_for_the_original_challenge() {
        use crate::auth::{ledger::CurrentEnrollment, prompt as adapter};
        use vault_protocol::{RequestId, SessionId, prompt};

        let (key, enrolled, request) = fixture();
        let enrollment = CurrentEnrollment {
            credential: enrolled,
            counter: 0,
        };
        let binding = prompt::Binding {
            id: RequestId([31; 16]),
            session: SessionId([32; 16]),
            challenge: CHALLENGE,
        };
        let capture = signed(&key, &request, RP, 0x05, 1, &[]);
        let mut frame = Zeroizing::new(vec![0; prompt::MAX_REPLY_BYTES]);
        let size = adapter::encode_capture(binding, &capture, &mut frame).unwrap();
        assert!(
            adapter::verify_capture(&enrollment, binding, &frame[..size])
                .unwrap()
                .is_some()
        );

        let replay = prompt::Binding {
            challenge: [33; 32],
            ..binding
        };
        assert!(matches!(
            adapter::verify_capture(&enrollment, replay, &frame[..size]),
            Err(adapter::Error::Frame(prompt::Error::WrongBinding))
        ));
        let size = adapter::encode_capture(replay, &capture, &mut frame).unwrap();
        assert!(matches!(
            adapter::verify_capture(&enrollment, replay, &frame[..size]),
            Err(adapter::Error::Verification(Error::InvalidSignature))
        ));
    }

    #[test]
    fn verified_assertion_can_release_only_its_enrolled_wrapping_key() {
        let (key, enrolled, request) = fixture();
        let collection = CollectionIdentity {
            vault: RECIPIENT.vault,
            collection: [13; 16],
            key_id: [14; 16],
        };
        let collection_key = CollectionKey::generate(collection).unwrap();
        let expected_key =
            RecipientKey::from_verified_prf(RECIPIENT, Zeroizing::new([12; 32])).unwrap();
        let envelope = expected_key.wrap_collection(&collection_key).unwrap();
        let proof = enrolled
            .verify(
                CHALLENGE,
                10,
                &request,
                signed(&key, &request, RP, 0x85, 11, &[0xa0]),
            )
            .unwrap();
        assert_eq!(proof.challenge(), CHALLENGE);
        assert_eq!(proof.recipient(), RECIPIENT);
        assert_eq!(proof.observed_counter(), 11);
        proof
            .into_recipient_key()
            .unwrap()
            .unwrap_collection(collection, &envelope)
            .unwrap();
    }

    #[test]
    fn old_assertion_cannot_satisfy_a_new_approval_or_other_credential() {
        let (key, enrolled, request) = fixture();
        let fresh = AssertionRequest::new(RP, ID, [99; 32], PRF_INPUT).unwrap();
        assert!(matches!(
            enrolled.verify([99; 32], 0, &request, signed(&key, &request, RP, 5, 0, &[])),
            Err(Error::ApprovalMismatch)
        ));
        assert!(matches!(
            enrolled.verify([99; 32], 0, &fresh, signed(&key, &request, RP, 5, 0, &[])),
            Err(Error::InvalidSignature)
        ));
        let mut mismatched = signed(&key, &request, RP, 5, 0, &[]);
        mismatched.credential_id.push(0);
        assert!(matches!(
            enrolled.verify(CHALLENGE, 0, &request, mismatched),
            Err(Error::WrongCredential)
        ));
        let other_key = SigningKey::from_slice(&[81; 32]).unwrap();
        assert!(matches!(
            enrolled.verify(
                CHALLENGE,
                0,
                &request,
                signed(&other_key, &request, RP, 5, 0, &[])
            ),
            Err(Error::InvalidSignature)
        ));
    }

    #[test]
    fn signed_but_ineligible_flags_and_counter_rollback_are_rejected() {
        let (key, enrolled, request) = fixture();
        for flags in [1, 4, 5 | 8, 5 | 16, 5 | 64] {
            assert!(matches!(
                enrolled.verify(
                    CHALLENGE,
                    0,
                    &request,
                    signed(&key, &request, RP, flags, 0, &[])
                ),
                Err(Error::UnsupportedFlags)
            ));
        }
        assert!(matches!(
            enrolled.verify(
                CHALLENGE,
                0,
                &request,
                signed(&key, &request, "other.example.invalid", 5, 0, &[])
            ),
            Err(Error::WrongRelyingParty)
        ));
        assert!(matches!(
            enrolled.verify(
                CHALLENGE,
                0,
                &request,
                signed(&key, &request, RP, 0x85, 0, &[])
            ),
            Err(Error::InvalidAuthenticatorData)
        ));
        assert!(matches!(
            enrolled.verify(
                CHALLENGE,
                12,
                &request,
                signed(&key, &request, RP, 5, 11, &[])
            ),
            Err(Error::CounterDidNotAdvance)
        ));
        assert!(
            enrolled
                .verify(
                    CHALLENGE,
                    0,
                    &request,
                    signed(&key, &request, RP, 5, 0, &[])
                )
                .is_ok()
        );
    }
}
