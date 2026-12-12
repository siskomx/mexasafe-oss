//! Packed FIDO2 capture for the test-only authenticator.

use p256::ecdsa::{Signature, SigningKey, signature::Signer};
use sha2::{Digest, Sha256};

use super::SoftwareAuthenticator;
use crate::auth::{registration::Request, windows::RegistrationCapture};

impl SoftwareAuthenticator {
    pub(crate) fn registration_capture(
        &self,
        request: &Request,
        aaguid: [u8; 16],
        leaf: &[u8],
        leaf_key: &SigningKey,
    ) -> Option<RegistrationCapture> {
        if self.removed
            || request.rp_id() != self.rp_id
            || request.principal() != self.recipient.principal
            || aaguid == [0; 16]
            || leaf.is_empty()
        {
            return None;
        }
        let mut data = Sha256::digest(self.rp_id.as_bytes()).to_vec();
        // User present, user verified, attested key and hmac-secret extension.
        data.push(0xc5);
        data.extend(self.counter.to_be_bytes());
        data.extend(aaguid);
        data.extend(32u16.to_be_bytes());
        data.extend(self.credential_id);

        let public = self.signing.verifying_key().to_sec1_point(false);
        data.extend(b"\xa5\x01\x02\x03\x26\x20\x01\x21\x58\x20");
        data.extend(public.x()?);
        data.extend(b"\x22\x58\x20");
        data.extend(public.y()?);
        data.extend(b"\xa1\x6bhmac-secret\xf5");

        let mut signed = data.clone();
        signed.extend(Sha256::digest(request.client_data()));
        let signature: Signature = leaf_key.sign(&signed);
        let mut object = b"\xa3\x63fmt\x66packed\x68authData".to_vec();
        append_bytes(&mut object, &data)?;
        object.extend(b"\x67attStmt\xa3\x63alg\x26\x63sig");
        append_bytes(&mut object, signature.to_der().as_bytes())?;
        object.extend(b"\x63x5c\x81");
        append_bytes(&mut object, leaf)?;
        Some(RegistrationCapture {
            credential_id: self.credential_id.to_vec(),
            authenticator_data: data,
            attestation_object: object,
        })
    }
}

fn append_bytes(output: &mut Vec<u8>, bytes: &[u8]) -> Option<()> {
    let length = u16::try_from(bytes.len()).ok()?;
    match length {
        0..=23 => output.push(0x40 | length as u8),
        24..=255 => output.extend([0x58, length as u8]),
        _ => {
            output.push(0x59);
            output.extend(length.to_be_bytes());
        }
    }
    output.extend(bytes);
    Some(())
}

#[cfg(test)]
mod tests {
    use vault_core::{
        policy::PrincipalId,
        storage::envelope::{RecipientIdentity, RecipientKind},
    };
    use vault_protocol::VaultId;

    use super::*;
    use crate::auth::registration::{self, PackedAttestation};

    #[test]
    fn software_registration_binds_the_credential_and_the_creation_challenge() {
        let identity = RecipientIdentity {
            vault: VaultId([1; 16]),
            principal: PrincipalId([2; 16]),
            record_id: [3; 16],
            key_id: [4; 16],
            kind: RecipientKind::Credential,
        };
        let rp = "recipient.test";
        let mut key = SoftwareAuthenticator::new(identity, rp);
        let leaf = SoftwareAuthenticator::new(identity, rp);
        let request = Request::new(rp, identity.principal, "Recipient", [5; 32]).unwrap();
        let changed = Request::new(rp, identity.principal, "Recipient", [6; 32]).unwrap();
        let wrong_user = Request::new(rp, PrincipalId([7; 16]), "Recipient", [5; 32]).unwrap();
        let aaguid = [8; 16];
        assert!(
            key.registration_capture(&wrong_user, aaguid, b"leaf", &leaf.signing)
                .is_none()
        );
        let capture = key
            .registration_capture(&request, aaguid, b"leaf", &leaf.signing)
            .unwrap();
        let parse = |request| {
            registration::parse_packed(
                request,
                &capture.credential_id,
                &capture.authenticator_data,
                &capture.attestation_object,
            )
            .unwrap()
        };
        let candidate: PackedAttestation<'_> = parse(&request);
        assert_eq!(candidate.aaguid(), aaguid);
        assert_eq!(candidate.credential_id(), key.credential_id);
        assert_eq!(
            candidate.public_key(),
            key.signing.verifying_key().to_sec1_point(false).as_bytes()
        );
        candidate
            .verify_signature(leaf.signing.verifying_key())
            .unwrap();
        assert!(
            parse(&changed)
                .verify_signature(leaf.signing.verifying_key())
                .is_err()
        );
        assert!(
            candidate
                .verify_signature(key.signing.verifying_key())
                .is_err()
        );

        key.removed = true;
        assert!(
            key.registration_capture(&request, aaguid, b"leaf", &leaf.signing)
                .is_none()
        );
    }
}
