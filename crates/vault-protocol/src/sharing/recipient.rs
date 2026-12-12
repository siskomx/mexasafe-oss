//! Bounded challenge, signed response, and verification receipt over shared TLS.

use crate::prompt::{
    MAX_AUTH_DATA_BYTES, MAX_CREDENTIAL_BYTES, MAX_SIGNATURE_BYTES, MIN_AUTH_DATA_BYTES,
};

const MAX_RP_BYTES: usize = 253;
pub const HEADER_BYTES: usize = 3;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidFrame,
}

#[derive(Clone, Copy)]
pub enum Message {
    Challenge = 1,
    Assertion = 2,
    Verified = 3,
}

pub fn body_length(message: Message, header: &[u8; HEADER_BYTES]) -> Result<usize, Error> {
    let [tag, lo, hi] = *header;
    let length = usize::from(u16::from_le_bytes([lo, hi]));
    let limits = match message {
        Message::Challenge => 38..=36 + MAX_RP_BYTES + MAX_CREDENTIAL_BYTES,
        Message::Assertion => {
            8 + MIN_AUTH_DATA_BYTES
                ..=6 + MAX_CREDENTIAL_BYTES + MAX_AUTH_DATA_BYTES + MAX_SIGNATURE_BYTES
        }
        Message::Verified => 32..=32,
    };
    if tag != message as u8 || !limits.contains(&length) {
        return Err(Error::InvalidFrame);
    }
    Ok(length)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Challenge<'a> {
    pub challenge: [u8; 32],
    pub rp_id: &'a str,
    pub credential: &'a [u8],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Assertion<'a> {
    pub credential: &'a [u8],
    pub authenticator_data: &'a [u8],
    pub signature: &'a [u8],
}

impl Challenge<'_> {
    pub fn encode(self) -> Result<Vec<u8>, Error> {
        field(self.rp_id.as_bytes(), 1, MAX_RP_BYTES)?;
        field(self.credential, 1, MAX_CREDENTIAL_BYTES)?;
        Ok(packet(
            Message::Challenge,
            &self.challenge,
            &[self.rp_id.as_bytes(), self.credential],
        ))
    }
}

impl Assertion<'_> {
    pub fn encode(self) -> Result<Vec<u8>, Error> {
        field(self.credential, 1, MAX_CREDENTIAL_BYTES)?;
        field(
            self.authenticator_data,
            MIN_AUTH_DATA_BYTES,
            MAX_AUTH_DATA_BYTES,
        )?;
        field(self.signature, 1, MAX_SIGNATURE_BYTES)?;
        Ok(packet(
            Message::Assertion,
            &[],
            &[self.credential, self.authenticator_data, self.signature],
        ))
    }
}

pub fn decode_challenge(frame: &[u8]) -> Result<Challenge<'_>, Error> {
    let mut body = body(Message::Challenge, frame)?;
    let (challenge, rest) = body.split_first_chunk::<32>().ok_or(Error::InvalidFrame)?;
    body = rest;
    let rp_id = std::str::from_utf8(take_field(&mut body, 1, MAX_RP_BYTES)?)
        .map_err(|_| Error::InvalidFrame)?;
    let credential = take_field(&mut body, 1, MAX_CREDENTIAL_BYTES)?;
    require_end(body)?;
    Ok(Challenge {
        challenge: *challenge,
        rp_id,
        credential,
    })
}

pub fn decode_assertion(frame: &[u8]) -> Result<Assertion<'_>, Error> {
    let mut body = body(Message::Assertion, frame)?;
    let credential = take_field(&mut body, 1, MAX_CREDENTIAL_BYTES)?;
    let authenticator_data = take_field(&mut body, MIN_AUTH_DATA_BYTES, MAX_AUTH_DATA_BYTES)?;
    let signature = take_field(&mut body, 1, MAX_SIGNATURE_BYTES)?;
    require_end(body)?;
    Ok(Assertion {
        credential,
        authenticator_data,
        signature,
    })
}

pub fn encode_verified(challenge: [u8; 32]) -> Vec<u8> {
    packet(Message::Verified, &challenge, &[])
}

pub fn decode_verified(frame: &[u8]) -> Result<[u8; 32], Error> {
    body(Message::Verified, frame)?
        .try_into()
        .map_err(|_| Error::InvalidFrame)
}

fn packet(message: Message, prefix: &[u8], fields: &[&[u8]]) -> Vec<u8> {
    let length = prefix.len() + fields.iter().map(|data| 2 + data.len()).sum::<usize>();
    let mut output = Vec::with_capacity(HEADER_BYTES + length);
    output.push(message as u8);
    output.extend((length as u16).to_le_bytes());
    output.extend(prefix);
    for data in fields {
        output.extend((data.len() as u16).to_le_bytes());
        output.extend(*data);
    }
    output
}

fn body(message: Message, frame: &[u8]) -> Result<&[u8], Error> {
    let (header, body) = frame
        .split_first_chunk::<HEADER_BYTES>()
        .ok_or(Error::InvalidFrame)?;
    if body.len() != body_length(message, header)? {
        return Err(Error::InvalidFrame);
    }
    Ok(body)
}

fn take_field<'a>(input: &mut &'a [u8], min: usize, max: usize) -> Result<&'a [u8], Error> {
    let (length, rest) = input.split_first_chunk::<2>().ok_or(Error::InvalidFrame)?;
    let length = usize::from(u16::from_le_bytes(*length));
    let (value, rest) = rest.split_at_checked(length).ok_or(Error::InvalidFrame)?;
    *input = rest;
    field(value, min, max)
}

fn field(input: &[u8], min: usize, max: usize) -> Result<&[u8], Error> {
    if !(min..=max).contains(&input.len()) {
        return Err(Error::InvalidFrame);
    }
    Ok(input)
}

fn require_end(rest: &[u8]) -> Result<(), Error> {
    if !rest.is_empty() {
        return Err(Error::InvalidFrame);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recipient_messages_enforce_direction_bounds_and_exact_fields() {
        let challenge = Challenge {
            challenge: [2; 32],
            rp_id: "vault.example.invalid",
            credential: b"test",
        };
        let challenge_bytes = challenge.encode().unwrap();
        assert_eq!(decode_challenge(&challenge_bytes), Ok(challenge));
        assert_eq!(decode_assertion(&challenge_bytes), Err(Error::InvalidFrame));
        let receipt = encode_verified(challenge.challenge);
        assert_eq!(decode_verified(&receipt), Ok(challenge.challenge));
        assert_eq!(
            decode_verified(&receipt[..receipt.len() - 1]),
            Err(Error::InvalidFrame)
        );
        assert_eq!(decode_verified(&challenge_bytes), Err(Error::InvalidFrame));

        let assertion = Assertion {
            credential: b"test",
            authenticator_data: &[3; MAX_AUTH_DATA_BYTES],
            signature: &[4; MAX_SIGNATURE_BYTES],
        };
        let mut frame = assertion.encode().unwrap();
        assert_eq!(decode_assertion(&frame), Ok(assertion));
        assert_eq!(
            decode_assertion(&frame[..frame.len() - 1]),
            Err(Error::InvalidFrame)
        );
        assert_eq!(
            body_length(Message::Assertion, &[2, 255, 255]),
            Err(Error::InvalidFrame)
        );
        frame[3] = 0;
        assert_eq!(decode_assertion(&frame), Err(Error::InvalidFrame));

        let mut extra = challenge_bytes;
        extra[1] += 1;
        extra.push(0);
        assert_eq!(decode_challenge(&extra), Err(Error::InvalidFrame));
    }
}
