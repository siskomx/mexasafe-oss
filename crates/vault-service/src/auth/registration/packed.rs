//! Parse the certificate-backed FIDO packed ES256 registration profile.

use p256::ecdsa::{Signature, VerifyingKey, signature::Verifier};
use sha2::{Digest, Sha256};
use vault_protocol::prompt::{MAX_AUTH_DATA_BYTES, MAX_SIGNATURE_BYTES};

use crate::auth::cbor::{byte, take};

use super::{Error, MAX_ATTESTATION_BYTES, Request, check_authenticator_data};

const MAX_CERTIFICATES: u8 = 5;
const MAX_CERTIFICATE_BYTES: usize = 8192;
const TEXT: u8 = 0x60;
const BYTES: u8 = 0x40;

pub struct PackedAttestation<'a> {
    credential_id: &'a [u8],
    public_key: [u8; 65],
    aaguid: [u8; 16],
    counter: u32,
    data: &'a [u8],
    client_hash: [u8; 32],
    statement: Statement<'a>,
}

impl PackedAttestation<'_> {
    pub fn credential_id(&self) -> &[u8] {
        self.credential_id
    }
    pub fn public_key(&self) -> &[u8; 65] {
        &self.public_key
    }
    pub fn aaguid(&self) -> [u8; 16] {
        self.aaguid
    }
    pub fn counter(&self) -> u32 {
        self.counter
    }
    pub fn certificates(&self) -> &[&[u8]] {
        &self.statement.certificates
    }

    /// Verify the signed registration bytes with the attestation leaf key
    /// independently validated by deployment policy. The caller must obtain
    /// that key from the certificate chain validated for this object.
    pub fn verify_signature(&self, trusted_leaf: &VerifyingKey) -> Result<(), Error> {
        let mut signed = Vec::with_capacity(self.data.len() + self.client_hash.len());
        signed.extend_from_slice(self.data);
        signed.extend_from_slice(&self.client_hash);
        trusted_leaf
            .verify(&signed, &self.statement.signature)
            .map_err(|_| Error::InvalidSignature)
    }
}

/// Parse the signed data using the original service request and compare it
/// with the authenticator data returned separately by Windows. The result
/// remains a candidate until chain, signature and PRF checks succeed.
pub fn parse_packed<'a>(
    request: &Request,
    credential_id: &'a [u8],
    native_data: &[u8],
    object: &'a [u8],
) -> Result<PackedAttestation<'a>, Error> {
    let (data, statement) = parse_object(object).ok_or(Error::InvalidAttestation)?;
    if data != native_data {
        return Err(Error::InvalidAttestation);
    }
    let cose =
        check_authenticator_data(request, credential_id, data).ok_or(Error::InvalidAttestation)?;
    let (public_key, extensions) = decode_public_key(cose).ok_or(Error::InvalidPublicKey)?;
    let valid_extensions = match data[32] & 0x80 {
        0 => extensions.is_empty(),
        _ => extensions == b"\xa1\x6bhmac-secret\xf5",
    };
    if !valid_extensions {
        return Err(Error::InvalidAttestation);
    }
    Ok(PackedAttestation {
        credential_id,
        public_key,
        aaguid: data[37..53]
            .try_into()
            .map_err(|_| Error::InvalidAttestation)?,
        counter: u32::from_be_bytes(
            data[33..37]
                .try_into()
                .map_err(|_| Error::InvalidAttestation)?,
        ),
        data,
        client_hash: Sha256::digest(request.client_data()).into(),
        statement,
    })
}

struct Statement<'a> {
    signature: Signature,
    certificates: Vec<&'a [u8]>,
}

fn parse_object(mut input: &[u8]) -> Option<(&[u8], Statement<'_>)> {
    if input.len() > MAX_ATTESTATION_BYTES || byte(&mut input)? != 0xa3 {
        return None;
    }
    let mut format = None;
    let mut data = None;
    let mut statement = None;
    for _ in 0..3 {
        match take(&mut input, TEXT, 8)? {
            b"fmt" if format.is_none() => format = Some(take(&mut input, TEXT, 6)?),
            b"authData" if data.is_none() => {
                data = Some(take(&mut input, BYTES, MAX_AUTH_DATA_BYTES)?)
            }
            b"attStmt" if statement.is_none() => statement = Some(parse_statement(&mut input)?),
            _ => return None,
        }
    }
    if format? != b"packed" || !input.is_empty() {
        return None;
    }
    Some((data?, statement?))
}

fn parse_statement<'a>(input: &mut &'a [u8]) -> Option<Statement<'a>> {
    if byte(input)? != 0xa3 {
        return None;
    }
    let mut algorithm = false;
    let mut signature = None;
    let mut certificates = None;
    for _ in 0..3 {
        match take(input, TEXT, 3)? {
            b"alg" if !algorithm && byte(input)? == 0x26 => algorithm = true,
            b"sig" if signature.is_none() => {
                signature = Some(take(input, BYTES, MAX_SIGNATURE_BYTES)?)
            }
            b"x5c" if certificates.is_none() => {
                let count = byte(input)?.checked_sub(0x80)?;
                if !(1..=MAX_CERTIFICATES).contains(&count) {
                    return None;
                }
                let mut chain = Vec::with_capacity(usize::from(count));
                for _ in 0..count {
                    let certificate = take(input, BYTES, MAX_CERTIFICATE_BYTES)?;
                    if certificate.is_empty() {
                        return None;
                    }
                    chain.push(certificate);
                }
                certificates = Some(chain);
            }
            _ => return None,
        }
    }
    Some(Statement {
        signature: Signature::from_der(signature?).ok()?,
        certificates: certificates?,
    })
}

fn decode_public_key(input: &[u8]) -> Option<([u8; 65], &[u8])> {
    // Canonical COSE EC2, ES256, P-256, followed by x and y.
    let mut input = input.strip_prefix(&[0xa5, 1, 2, 3, 0x26, 0x20, 1, 0x21])?;
    let x: &[u8; 32] = take(&mut input, BYTES, 32)?.try_into().ok()?;
    if byte(&mut input)? != 0x22 {
        return None;
    }
    let y: &[u8; 32] = take(&mut input, BYTES, 32)?.try_into().ok()?;
    let mut key = [4; 65];
    key[1..33].copy_from_slice(x);
    key[33..].copy_from_slice(y);
    VerifyingKey::from_sec1_bytes(&key).ok()?;
    Some((key, input))
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::{SigningKey, signature::Signer};
    use vault_core::policy::PrincipalId;

    const RP: &str = "vault.example.invalid";
    const CREDENTIAL: &[u8] = &[9, 10];

    fn authenticator_data(credential_key: &VerifyingKey) -> Vec<u8> {
        let point = credential_key.to_sec1_point(false);
        let mut data = Sha256::digest(RP).to_vec();
        data.push(0xc5);
        data.extend(12u32.to_be_bytes());
        data.extend([7; 16]);
        data.extend((CREDENTIAL.len() as u16).to_be_bytes());
        data.extend(CREDENTIAL);
        data.extend([0xa5, 1, 2, 3, 0x26, 0x20, 1, 0x21, 0x58, 32]);
        data.extend(&point.as_bytes()[1..33]);
        data.extend([0x22, 0x58, 32]);
        data.extend(&point.as_bytes()[33..]);
        data.extend(b"\xa1\x6bhmac-secret\xf5");
        data
    }

    fn object(leaf: &SigningKey, request: &Request, data: &[u8]) -> Vec<u8> {
        let mut signed = data.to_vec();
        signed.extend(Sha256::digest(request.client_data()));
        let signature: Signature = leaf.sign(&signed);
        let signature = signature.to_der();
        let mut value = b"\xa3\x63fmt\x66packed\x68authData".to_vec();
        value.extend([0x58, data.len().try_into().unwrap()]);
        value.extend(data);
        value.extend(b"\x67attStmt\xa3\x63alg\x26\x63sig");
        value.extend([0x58, signature.as_bytes().len().try_into().unwrap()]);
        value.extend(signature.as_bytes());
        // Synthetic certificate bytes. The parser hands them to trust policy.
        value.extend(b"\x63x5c\x81\x41\x30");
        value
    }

    #[test]
    fn packed_candidate_binds_the_leaf_signature_to_the_original_request_and_key() {
        let request = Request::new(RP, PrincipalId([2; 16]), "Owner", [3; 32]).unwrap();
        let challenge_changed = Request::new(RP, PrincipalId([2; 16]), "Owner", [4; 32]).unwrap();
        let credential_key = SigningKey::from_slice(&[5; 32]).unwrap();
        let leaf = SigningKey::from_slice(&[6; 32]).unwrap();
        let data = authenticator_data(credential_key.verifying_key());
        let object = object(&leaf, &request, &data);
        let capture = parse_packed(&request, CREDENTIAL, &data, &object).unwrap();
        assert_eq!(capture.credential_id(), CREDENTIAL);
        assert_eq!(
            capture.public_key(),
            credential_key
                .verifying_key()
                .to_sec1_point(false)
                .as_bytes()
        );
        assert_eq!(capture.aaguid(), [7; 16]);
        assert_eq!(capture.counter(), 12);
        assert_eq!(capture.certificates(), &[&[0x30][..]]);
        assert_eq!(capture.verify_signature(leaf.verifying_key()), Ok(()));
        assert_eq!(
            capture.verify_signature(credential_key.verifying_key()),
            Err(Error::InvalidSignature)
        );
        let changed = parse_packed(&challenge_changed, CREDENTIAL, &data, &object).unwrap();
        assert_eq!(
            changed.verify_signature(leaf.verifying_key()),
            Err(Error::InvalidSignature)
        );
    }

    #[test]
    fn malformed_or_substituted_attestation_cannot_be_parsed() {
        let request = Request::new(RP, PrincipalId([2; 16]), "Owner", [3; 32]).unwrap();
        let leaf = SigningKey::from_slice(&[6; 32]).unwrap();
        let mut data = authenticator_data(leaf.verifying_key());
        let good = object(&leaf, &request, &data);
        assert!(parse_packed(&request, &[1], &data, &good).is_err());
        for end in 0..good.len() {
            assert!(parse_packed(&request, CREDENTIAL, &data, &good[..end]).is_err());
        }
        let mut extra = good.clone();
        extra.push(0);
        assert!(parse_packed(&request, CREDENTIAL, &data, &extra).is_err());
        let mut bad_chain = good.clone();
        let count = bad_chain.len() - 3;
        bad_chain[count] = 0x80;
        assert!(parse_packed(&request, CREDENTIAL, &data, &bad_chain).is_err());
        data[32] &= !0x80;
        assert!(parse_packed(&request, CREDENTIAL, &data, &good).is_err());
        let malformed = object(&leaf, &request, &data);
        assert!(parse_packed(&request, CREDENTIAL, &data, &malformed).is_err());
        data[32] |= 0x80;
        // Keep the canonical structure, but encode a point off the curve.
        let x = 55 + CREDENTIAL.len() + 10;
        data[x..x + 32].fill(0);
        let malformed = object(&leaf, &request, &data);
        assert!(matches!(
            parse_packed(&request, CREDENTIAL, &data, &malformed),
            Err(Error::InvalidPublicKey)
        ));
    }
}
