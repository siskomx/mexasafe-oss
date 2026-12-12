//! Narrow CTAP2 getAssertion profile for exact-device association.

use sha2::{Digest, Sha256};
use vault_protocol::prompt::{MAX_CREDENTIAL_BYTES, MAX_SIGNATURE_BYTES, MIN_AUTH_DATA_BYTES};
use zeroize::Zeroizing;

use super::DeviceAssociation;
use crate::auth::{AssertionRequest, verify::SignedResponse};

const GET_ASSERTION: u8 = 0x02;
const BYTE_STRING: u8 = 0x40;
const TEXT_STRING: u8 = 0x60;
const MAX_DESCRIPTOR_BYTES: usize = 1 + 3 + 3 + MAX_CREDENTIAL_BYTES + 5 + 11;
pub(super) const MAX_RESPONSE_BYTES: usize = 2 // CTAP status and map header
    + (1 + MAX_DESCRIPTOR_BYTES)
    + (1 + 2 + MIN_AUTH_DATA_BYTES)
    + (1 + 2 + MAX_SIGNATURE_BYTES)
    + 2; // numCredentials key and value

#[derive(Debug, Eq, PartialEq)]
pub enum Error {
    DeviceStatus(u8),
    InvalidResponse,
    WrongCredential,
}

#[cfg(windows)]
impl Error {
    pub(crate) fn audit_reason(&self) -> String {
        match self {
            Self::DeviceStatus(status) => format!("device-ctap-{status:02x}"),
            Self::InvalidResponse => "device-assertion-format".into(),
            Self::WrongCredential => "device-assertion-credential".into(),
        }
    }
}

/// Requests the configured presence proof on the exact open device. The association
/// profile does not send PRF, hmac-secret, or PIN material.
pub(super) fn encode(request: &AssertionRequest, mode: DeviceAssociation) -> Zeroizing<Vec<u8>> {
    let mut output = Zeroizing::new(Vec::with_capacity(
        96 + request.rp_id().len() + request.credential_id().len(),
    ));
    output.extend_from_slice(&[GET_ASSERTION, 0xa4, 1]);
    append(&mut output, TEXT_STRING, request.rp_id().as_bytes());
    output.push(2);
    append(
        &mut output,
        BYTE_STRING,
        &Sha256::digest(request.client_data()),
    );
    output.extend_from_slice(&[3, 0x81, 0xa2]);
    append(&mut output, TEXT_STRING, b"id");
    append(&mut output, BYTE_STRING, request.credential_id());
    append(&mut output, TEXT_STRING, b"type");
    append(&mut output, TEXT_STRING, b"public-key");
    match mode {
        DeviceAssociation::BuiltInVerification => {
            output.extend_from_slice(&[5, 0xa2, 0x62, b'u', b'p', 0xf5, 0x62, b'u', b'v', 0xf5]);
        }
        DeviceAssociation::Touch => output.extend_from_slice(&[5, 0xa1, 0x62, b'u', b'p', 0xf5]),
    }
    output
}

pub(super) fn decode<'a>(
    mut input: &'a [u8],
    expected_id: &'a [u8],
) -> Result<SignedResponse<'a>, Error> {
    if input.len() > MAX_RESPONSE_BYTES
        || expected_id.is_empty()
        || expected_id.len() > MAX_CREDENTIAL_BYTES
    {
        return Err(Error::InvalidResponse);
    }
    let status = byte(&mut input)?;
    if status != 0 {
        return Err(Error::DeviceStatus(status));
    }
    let fields = byte(&mut input)?
        .checked_sub(0xa0)
        .ok_or(Error::InvalidResponse)?;
    if !(2..=4).contains(&fields) {
        return Err(Error::InvalidResponse);
    }
    let mut last = 0;
    let mut authenticator_data = None;
    let mut signature = None;
    for _ in 0..fields {
        let key = byte(&mut input)?;
        if key <= last {
            return Err(Error::InvalidResponse);
        }
        last = key;
        match key {
            1 => check_descriptor(&mut input, expected_id)?,
            2 => {
                let data = take(&mut input, BYTE_STRING, MIN_AUTH_DATA_BYTES)?;
                if data.len() != MIN_AUTH_DATA_BYTES {
                    return Err(Error::InvalidResponse);
                }
                authenticator_data = Some(data);
            }
            3 => {
                let bytes = take(&mut input, BYTE_STRING, MAX_SIGNATURE_BYTES)?;
                if bytes.is_empty() {
                    return Err(Error::InvalidResponse);
                }
                signature = Some(bytes);
            }
            5 if byte(&mut input)? == 1 => {}
            _ => return Err(Error::InvalidResponse),
        }
    }
    if !input.is_empty() {
        return Err(Error::InvalidResponse);
    }
    Ok(SignedResponse {
        credential: expected_id,
        authenticator_data: authenticator_data.ok_or(Error::InvalidResponse)?,
        signature: signature.ok_or(Error::InvalidResponse)?,
    })
}

fn check_descriptor(input: &mut &[u8], expected_id: &[u8]) -> Result<(), Error> {
    if byte(input)? != 0xa2 || take(input, TEXT_STRING, 4)? != b"id" {
        return Err(Error::InvalidResponse);
    }
    if take(input, BYTE_STRING, MAX_CREDENTIAL_BYTES)? != expected_id {
        return Err(Error::WrongCredential);
    }
    if take(input, TEXT_STRING, 4)? != b"type" || take(input, TEXT_STRING, 10)? != b"public-key" {
        return Err(Error::InvalidResponse);
    }
    Ok(())
}

fn append(output: &mut Vec<u8>, major: u8, value: &[u8]) {
    match value.len() {
        0..=23 => output.push(major | value.len() as u8),
        24..=255 => output.extend_from_slice(&[major | 24, value.len() as u8]),
        _ => {
            output.push(major | 25);
            output.extend_from_slice(&(value.len() as u16).to_be_bytes());
        }
    }
    output.extend_from_slice(value);
}

fn byte(input: &mut &[u8]) -> Result<u8, Error> {
    crate::auth::cbor::byte(input).ok_or(Error::InvalidResponse)
}

fn take<'a>(input: &mut &'a [u8], major: u8, maximum: usize) -> Result<&'a [u8], Error> {
    crate::auth::cbor::take(input, major, maximum).ok_or(Error::InvalidResponse)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn association_requests_one_credential_with_up_and_uv() {
        let request =
            AssertionRequest::new("vault.example.invalid", &[9], [10; 32], [11; 32]).unwrap();
        let encoded = encode(&request, DeviceAssociation::BuiltInVerification);
        assert_eq!(&encoded[..4], &[2, 0xa4, 1, 0x75]);
        let hash = Sha256::digest(request.client_data());
        assert!(encoded.windows(32).any(|bytes| bytes == &hash[..]));
        assert!(encoded.ends_with(&[5, 0xa2, 0x62, b'u', b'p', 0xf5, 0x62, b'u', b'v', 0xf5]));
        assert!(!encoded.windows(32).any(|bytes| bytes == [11; 32]));
        let touch = encode(&request, DeviceAssociation::Touch);
        assert!(touch.ends_with(&[5, 0xa1, 0x62, b'u', b'p', 0xf5]));
    }

    fn response() -> Vec<u8> {
        let mut output = vec![0, 0xa2, 2];
        append(&mut output, BYTE_STRING, &[3; MIN_AUTH_DATA_BYTES]);
        output.push(3);
        append(&mut output, BYTE_STRING, &[4; MAX_SIGNATURE_BYTES]);
        output
    }

    #[test]
    fn assertion_requires_bounded_ordered_fields_and_one_credential() {
        let mut valid = response();
        let capture = decode(&valid, &[9]).unwrap();
        assert_eq!(capture.credential, &[9]);
        assert_eq!(capture.authenticator_data, &[3; MIN_AUTH_DATA_BYTES]);
        assert_eq!(capture.signature, &[4; MAX_SIGNATURE_BYTES]);

        assert!(matches!(
            decode(&[0x36], &[9]),
            Err(Error::DeviceStatus(0x36))
        ));
        assert!(matches!(
            decode(&valid[..valid.len() - 1], &[9]),
            Err(Error::InvalidResponse)
        ));
        valid[1] = 0xa3;
        valid.extend_from_slice(&[5, 2]);
        assert!(matches!(decode(&valid, &[9]), Err(Error::InvalidResponse)));
        *valid.last_mut().unwrap() = 1;
        assert!(decode(&valid, &[9]).is_ok());
        valid.push(0);
        assert!(matches!(decode(&valid, &[9]), Err(Error::InvalidResponse)));

        let mut wrong = vec![
            0, 0xa3, 1, 0xa2, 0x62, b'i', b'd', 0x41, 8, 0x64, b't', b'y', b'p', b'e', 0x6a,
        ];
        wrong.extend_from_slice(b"public-key");
        wrong.extend_from_slice(&response()[2..]);
        assert!(matches!(decode(&wrong, &[9]), Err(Error::WrongCredential)));

        let credential = [9; MAX_CREDENTIAL_BYTES];
        let mut maximal = vec![0, 0xa4, 1, 0xa2];
        append(&mut maximal, TEXT_STRING, b"id");
        append(&mut maximal, BYTE_STRING, &credential);
        append(&mut maximal, TEXT_STRING, b"type");
        append(&mut maximal, TEXT_STRING, b"public-key");
        maximal.extend_from_slice(&response()[2..]);
        maximal.extend_from_slice(&[5, 1]);
        assert_eq!(maximal.len(), MAX_RESPONSE_BYTES);
        assert!(decode(&maximal, &credential).is_ok());
        maximal[2] = 2;
        assert!(matches!(
            decode(&maximal, &credential),
            Err(Error::InvalidResponse)
        ));

        let mut non_minimal = response();
        non_minimal.splice(3..5, [0x59, 0, MIN_AUTH_DATA_BYTES as u8]);
        assert!(matches!(
            decode(&non_minimal, &[9]),
            Err(Error::InvalidResponse)
        ));
    }
}
