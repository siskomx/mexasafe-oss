//! Bounded two-stage enrollment frames for the authenticated prompt pipe.

use crate::{VaultId, wire};

use super::{
    BINDING_BYTES, Binding, Error, MAX_AUTH_DATA_BYTES, MAX_CREDENTIAL_BYTES, MAX_LABEL_BYTES,
    MAX_RP_BYTES, Reply, check_field, check_text, decode_assertion_reply, encode_assertion_reply,
    field, frame, require_end, take, write_frame,
};

pub(super) const CREATE: u8 = 15;
const CREATE_DECLINED: u8 = 16;
const ATTESTATION: u8 = 17;
const CONFIRM: u8 = 18;
const CONFIRM_DECLINED: u8 = 19;
const PRF_ASSERTION: u8 = 20;

pub const MAX_ATTESTATION_BYTES: usize = 32 * 1024;
pub const MIN_ATTESTED_DATA: usize = 37 + 16 + 2 + 1 + 1;
pub(crate) const MAX_STANDARD_CREATION_BYTES: usize =
    BINDING_BYTES + 37 + 6 + 2 * MAX_LABEL_BYTES + MAX_RP_BYTES;
pub const MAX_CREATION_BYTES: usize = MAX_STANDARD_CREATION_BYTES + 2 + MAX_LABEL_BYTES;
pub const MAX_CAPTURE_BYTES: usize =
    BINDING_BYTES + 6 + MAX_CREDENTIAL_BYTES + MAX_AUTH_DATA_BYTES + MAX_ATTESTATION_BYTES;
pub const MAX_CONFIRMATION_BYTES: usize =
    BINDING_BYTES + 36 + 4 + MAX_RP_BYTES + MAX_CREDENTIAL_BYTES;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Purpose<'a> {
    Initial,
    Replacement,
    SharedInitial { host_label: &'a str },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Creation<'a> {
    pub binding: Binding,
    pub vault: VaultId,
    pub principal: [u8; 16],
    pub purpose: Purpose<'a>,
    pub verify_for_ms: u32,
    pub user_label: &'a str,
    pub vault_label: &'a str,
    pub rp_id: &'a str,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Capture<'a> {
    pub credential: &'a [u8],
    pub authenticator_data: &'a [u8],
    pub attestation_object: &'a [u8],
}

#[derive(Clone, Copy)]
pub struct Confirmation<'a> {
    pub binding: Binding,
    pub verify_for_ms: u32,
    pub rp_id: &'a str,
    pub credential: &'a [u8],
    pub prf_input: [u8; 32],
}

pub fn encode_creation(offer: &Creation<'_>, output: &mut [u8]) -> Result<usize, Error> {
    check_creation(offer)?;
    let fields = [
        check_text(offer.user_label.as_bytes(), MAX_LABEL_BYTES)?.as_bytes(),
        check_text(offer.vault_label.as_bytes(), MAX_LABEL_BYTES)?.as_bytes(),
        check_text(offer.rp_id.as_bytes(), MAX_RP_BYTES)?.as_bytes(),
    ];
    let lengths = fields.map(|field| (field.len() as u16).to_le_bytes());
    let (purpose, host_label) = match offer.purpose {
        Purpose::Initial => (1, &[][..]),
        Purpose::Replacement => (2, &[][..]),
        Purpose::SharedInitial { host_label } => (
            3,
            check_text(host_label.as_bytes(), MAX_LABEL_BYTES)?.as_bytes(),
        ),
    };
    let host_length = (host_label.len() as u16).to_le_bytes();
    write_frame(
        offer.binding,
        CREATE,
        &[
            &offer.vault.0,
            &offer.principal,
            &[purpose],
            &offer.verify_for_ms.to_le_bytes(),
            &lengths[0],
            fields[0],
            &lengths[1],
            fields[1],
            &lengths[2],
            fields[2],
            if purpose == 3 { &host_length } else { &[] },
            host_label,
        ],
        output,
    )
}

pub fn decode_creation(bytes: &[u8]) -> Result<Creation<'_>, Error> {
    let (binding, tag, mut rest) = frame(bytes, MAX_CREATION_BYTES)?;
    check_tag(tag, CREATE)?;
    let vault = VaultId(*take(&mut rest)?);
    let principal = *take(&mut rest)?;
    let purpose = *take::<1>(&mut rest)?;
    let verify_for_ms = u32::from_le_bytes(*take(&mut rest)?);
    let user_label = text(&mut rest, MAX_LABEL_BYTES)?;
    let vault_label = text(&mut rest, MAX_LABEL_BYTES)?;
    let rp_id = text(&mut rest, MAX_RP_BYTES)?;
    let offer = Creation {
        binding,
        vault,
        principal,
        purpose: match purpose {
            [1] => Purpose::Initial,
            [2] => Purpose::Replacement,
            [3] => Purpose::SharedInitial {
                host_label: text(&mut rest, MAX_LABEL_BYTES)?,
            },
            _ => return Err(Error::InvalidScope),
        },
        verify_for_ms,
        user_label,
        vault_label,
        rp_id,
    };
    require_end(rest)?;
    check_creation(&offer)?;
    Ok(offer)
}

pub fn encode_capture(
    binding: Binding,
    capture: Option<Capture<'_>>,
    output: &mut [u8],
) -> Result<usize, Error> {
    let Some(capture) = capture else {
        return write_frame(binding, CREATE_DECLINED, &[], output);
    };
    let fields = [
        check_field(capture.credential, 1, MAX_CREDENTIAL_BYTES)?,
        check_field(
            capture.authenticator_data,
            MIN_ATTESTED_DATA,
            MAX_AUTH_DATA_BYTES,
        )?,
        check_field(capture.attestation_object, 1, MAX_ATTESTATION_BYTES)?,
    ];
    let lengths = fields.map(|field| (field.len() as u16).to_le_bytes());
    write_frame(
        binding,
        ATTESTATION,
        &[
            &lengths[0],
            fields[0],
            &lengths[1],
            fields[1],
            &lengths[2],
            fields[2],
        ],
        output,
    )
}

pub fn decode_capture(expected: Binding, bytes: &[u8]) -> Result<Option<Capture<'_>>, Error> {
    let (binding, tag, mut rest) = frame(bytes, MAX_CAPTURE_BYTES)?;
    if binding != expected {
        return Err(Error::WrongBinding);
    }
    if tag == CREATE_DECLINED {
        require_end(rest)?;
        return Ok(None);
    }
    check_tag(tag, ATTESTATION)?;
    let capture = Capture {
        credential: field(&mut rest, 1, MAX_CREDENTIAL_BYTES)?,
        authenticator_data: field(&mut rest, MIN_ATTESTED_DATA, MAX_AUTH_DATA_BYTES)?,
        attestation_object: field(&mut rest, 1, MAX_ATTESTATION_BYTES)?,
    };
    require_end(rest)?;
    Ok(Some(capture))
}

pub fn encode_confirmation(
    creation: Binding,
    offer: &Confirmation<'_>,
    output: &mut [u8],
) -> Result<usize, Error> {
    check_confirmation(creation, offer)?;
    let rp = check_text(offer.rp_id.as_bytes(), MAX_RP_BYTES)?.as_bytes();
    let credential = check_field(offer.credential, 1, MAX_CREDENTIAL_BYTES)?;
    write_frame(
        offer.binding,
        CONFIRM,
        &[
            &offer.verify_for_ms.to_le_bytes(),
            &offer.prf_input,
            &(rp.len() as u16).to_le_bytes(),
            rp,
            &(credential.len() as u16).to_le_bytes(),
            credential,
        ],
        output,
    )
}

pub fn decode_confirmation(creation: Binding, bytes: &[u8]) -> Result<Confirmation<'_>, Error> {
    let (binding, tag, mut rest) = frame(bytes, MAX_CONFIRMATION_BYTES)?;
    check_tag(tag, CONFIRM)?;
    let offer = Confirmation {
        binding,
        verify_for_ms: u32::from_le_bytes(*take(&mut rest)?),
        prf_input: *take(&mut rest)?,
        rp_id: text(&mut rest, MAX_RP_BYTES)?,
        credential: field(&mut rest, 1, MAX_CREDENTIAL_BYTES)?,
    };
    require_end(rest)?;
    check_confirmation(creation, &offer)?;
    Ok(offer)
}

pub fn encode_confirmation_reply(
    binding: Binding,
    reply: Reply<'_>,
    output: &mut [u8],
) -> Result<usize, Error> {
    encode_assertion_reply(binding, reply, CONFIRM_DECLINED, PRF_ASSERTION, output)
}

pub fn decode_confirmation_reply(expected: Binding, bytes: &[u8]) -> Result<Reply<'_>, Error> {
    decode_assertion_reply(expected, bytes, CONFIRM_DECLINED, PRF_ASSERTION)
}

fn check_creation(offer: &Creation<'_>) -> Result<(), Error> {
    if offer.binding.id.0 == [0; 16]
        || offer.vault.0 == [0; 16]
        || offer.principal == [0; 16]
        || offer.verify_for_ms == 0
    {
        return Err(Error::InvalidScope);
    }
    Ok(())
}

fn check_confirmation(creation: Binding, offer: &Confirmation<'_>) -> Result<(), Error> {
    if offer.binding.id != creation.id
        || offer.binding.session != creation.session
        || offer.binding.challenge == creation.challenge
    {
        return Err(Error::WrongBinding);
    }
    if offer.verify_for_ms == 0 {
        return Err(Error::InvalidScope);
    }
    Ok(())
}

fn text<'a>(rest: &mut &'a [u8], maximum: usize) -> Result<&'a str, Error> {
    check_text(field(rest, 1, maximum)?, maximum)
}

fn check_tag(actual: u8, expected: u8) -> Result<(), Error> {
    if actual != expected {
        return Err(Error::Wire(wire::DecodeError::UnknownTag));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{RequestId, SessionId, prompt};

    fn creation() -> Creation<'static> {
        Creation {
            binding: Binding {
                id: RequestId([1; 16]),
                session: SessionId([2; 16]),
                challenge: [3; 32],
            },
            vault: VaultId([4; 16]),
            principal: [5; 16],
            purpose: Purpose::Replacement,
            verify_for_ms: 200,
            user_label: "Vault owner",
            vault_label: "Local vault",
            rp_id: "vault.example.invalid",
        }
    }

    #[test]
    fn verified_host_label_is_required_for_shared_initial_enrollment() {
        let shared = Creation {
            purpose: Purpose::SharedInitial {
                host_label: "host.example.invalid",
            },
            ..creation()
        };
        let mut bytes = [0; MAX_CREATION_BYTES];
        let used = encode_creation(&shared, &mut bytes).unwrap();
        assert_eq!(decode_creation(&bytes[..used]), Ok(shared));
        assert!(decode_creation(&bytes[..used - 1]).is_err());
        assert!(
            encode_creation(
                &Creation {
                    purpose: Purpose::SharedInitial { host_label: "" },
                    ..shared
                },
                &mut bytes
            )
            .is_err()
        );
    }

    #[test]
    fn enrollment_messages_require_separate_challenges_and_reply_tags() {
        let creation = creation();
        let mut bytes = vec![0; MAX_CREATION_BYTES];
        let used = encode_creation(&creation, &mut bytes).unwrap();
        assert_eq!(decode_creation(&bytes[..used]), Ok(creation));
        assert!(matches!(
            prompt::decode_initial_offer(&bytes[..used]),
            Ok(prompt::InitialOffer::Enrollment(offer)) if offer == creation
        ));
        assert!(prompt::decode_offer(&bytes[..used]).is_err());

        let binding = Binding {
            challenge: [7; 32],
            ..creation.binding
        };
        let confirmation = Confirmation {
            binding,
            verify_for_ms: 100,
            rp_id: creation.rp_id,
            credential: &[8],
            prf_input: [9; 32],
        };
        let mut bytes = vec![0; MAX_CONFIRMATION_BYTES];
        let reused = Confirmation {
            binding: creation.binding,
            ..confirmation
        };
        assert_eq!(
            encode_confirmation(creation.binding, &reused, &mut bytes),
            Err(Error::WrongBinding)
        );
        let used = encode_confirmation(creation.binding, &confirmation, &mut bytes).unwrap();
        assert!(prompt::decode_initial_offer(&bytes[..used]).is_err());
        let decoded = decode_confirmation(creation.binding, &bytes[..used]).unwrap();
        assert_eq!(decoded.binding, binding);
        assert_eq!(decoded.rp_id, creation.rp_id);
        assert_eq!(decoded.credential, &[8]);
        assert_eq!(decoded.prf_input, [9; 32]);
        let unrelated = Binding {
            session: SessionId([6; 16]),
            ..creation.binding
        };
        assert!(matches!(
            decode_confirmation(unrelated, &bytes[..used]),
            Err(Error::WrongBinding)
        ));

        let reply = Reply::Assertion(prompt::Assertion {
            credential: &[8],
            authenticator_data: &[0; prompt::MIN_AUTH_DATA_BYTES],
            signature: &[10],
            prf: &[11; 32],
        });
        let mut bytes = vec![0; prompt::MAX_REPLY_BYTES];
        let used = encode_confirmation_reply(binding, reply, &mut bytes).unwrap();
        assert!(matches!(
            decode_confirmation_reply(binding, &bytes[..used]),
            Ok(Reply::Assertion(assertion)) if assertion.prf == &[11; 32]
        ));
        assert!(prompt::decode_reply(binding, &bytes[..used]).is_err());
        assert!(decode_capture(binding, &bytes[..used]).is_err());
        assert!(matches!(
            decode_confirmation_reply(creation.binding, &bytes[..used]),
            Err(Error::WrongBinding)
        ));
    }

    #[test]
    fn registration_capture_is_bounded_and_matches_the_creation_attempt() {
        let binding = creation().binding;
        let credential = vec![4; MAX_CREDENTIAL_BYTES];
        let auth = vec![5; MAX_AUTH_DATA_BYTES];
        let attestation = vec![6; MAX_ATTESTATION_BYTES];
        let capture = Capture {
            credential: &credential,
            authenticator_data: &auth,
            attestation_object: &attestation,
        };
        let mut bytes = vec![0; MAX_CAPTURE_BYTES + 1];
        let used = encode_capture(binding, Some(capture), &mut bytes).unwrap();
        assert_eq!(used, MAX_CAPTURE_BYTES);
        assert_eq!(decode_capture(binding, &bytes[..used]), Ok(Some(capture)));
        assert!(decode_capture(binding, &bytes).is_err());
        assert!(decode_capture(binding, &bytes[..used - 1]).is_err());
        let unrelated = Binding {
            id: RequestId([7; 16]),
            ..binding
        };
        assert_eq!(
            decode_capture(unrelated, &bytes[..used]),
            Err(Error::WrongBinding)
        );
        let used = encode_capture(binding, None, &mut bytes).unwrap();
        assert_eq!(decode_capture(binding, &bytes[..used]), Ok(None));
        assert!(decode_confirmation_reply(binding, &bytes[..used]).is_err());
    }
}
