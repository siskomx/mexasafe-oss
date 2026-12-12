//! Bounded discovery of enrolled recipients for one share-management scope.

use crate::{PROTOCOL_VERSION, RequestId, ResourceId, VaultId, wire};

use super::{Refusal, catalog};

pub(super) const LIST: u8 = 102;
const PAGE: u8 = 102;
pub(super) const HOSTED_CONNECTIONS: u8 = 103;
const CONNECTION_COUNTS: u8 = 103;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HostedConnections {
    pub vault: VaultId,
    pub resource: ResourceId,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ConnectionCounts {
    pub viewing: u16,
    pub editing: u16,
}

impl HostedConnections {
    pub fn encode(self, id: RequestId) -> [u8; wire::HEADER + 32] {
        let mut frame = [0; wire::HEADER + 32];
        frame[..wire::HEADER].copy_from_slice(&wire::header(
            PROTOCOL_VERSION,
            id,
            HOSTED_CONNECTIONS,
        ));
        frame[wire::HEADER..wire::HEADER + 16].copy_from_slice(&self.vault.0);
        frame[wire::HEADER + 16..].copy_from_slice(&self.resource.0);
        frame
    }

    pub(super) fn decode(id: RequestId, payload: &[u8]) -> Result<Self, wire::DecodeError> {
        use wire::DecodeError::InvalidLength;
        let (vault, resource) = payload.split_first_chunk::<16>().ok_or(InvalidLength)?;
        let resource = resource.try_into().map_err(|_| InvalidLength)?;
        if [id.0, *vault, resource].contains(&[0; 16]) {
            return Err(InvalidLength);
        }
        Ok(Self {
            vault: VaultId(*vault),
            resource: ResourceId(resource),
        })
    }
}

pub fn encode_connections(
    id: RequestId,
    counts: Result<ConnectionCounts, Refusal>,
) -> [u8; super::RESPONSE_BYTES] {
    let mut frame = [0; super::RESPONSE_BYTES];
    let tag = match counts {
        Ok(counts) => {
            frame[wire::HEADER..wire::HEADER + 2].copy_from_slice(&counts.viewing.to_le_bytes());
            frame[wire::HEADER + 2..wire::HEADER + 4]
                .copy_from_slice(&counts.editing.to_le_bytes());
            CONNECTION_COUNTS
        }
        Err(Refusal::Denied) => super::DENIED,
        Err(Refusal::Unavailable) => super::UNAVAILABLE,
    };
    frame[..wire::HEADER].copy_from_slice(&wire::header(PROTOCOL_VERSION, id, tag));
    frame
}

pub fn decode_connections(
    expected: RequestId,
    frame: &[u8],
) -> Result<Result<ConnectionCounts, Refusal>, wire::DecodeError> {
    use wire::DecodeError::{InvalidLength, UnknownTag};
    let (id, tag, payload) = wire::split_header(frame)?;
    let body: &[u8; 16] = payload.try_into().map_err(|_| InvalidLength)?;
    if id != expected || id.0 == [0; 16] || body[4..].iter().any(|byte| *byte != 0) {
        return Err(InvalidLength);
    }
    match tag {
        CONNECTION_COUNTS => Ok(Ok(ConnectionCounts {
            viewing: u16::from_le_bytes([body[0], body[1]]),
            editing: u16::from_le_bytes([body[2], body[3]]),
        })),
        super::DENIED if *body == [0; 16] => Ok(Err(Refusal::Denied)),
        super::UNAVAILABLE if *body == [0; 16] => Ok(Err(Refusal::Unavailable)),
        _ => Err(UnknownTag),
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Kind {
    Local,
    Hosted,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Request {
    pub vault: VaultId,
    pub resource: ResourceId,
    pub kind: Kind,
    pub after: Option<[u8; 16]>,
}

impl Request {
    pub fn encode(self, id: RequestId) -> [u8; wire::HEADER + 49] {
        let mut frame = [0; wire::HEADER + 49];
        let (header, body) = frame.split_at_mut(wire::HEADER);
        header.copy_from_slice(&wire::header(PROTOCOL_VERSION, id, LIST));
        body[..16].copy_from_slice(&self.vault.0);
        body[16..32].copy_from_slice(&self.resource.0);
        body[32..48].copy_from_slice(&self.after.unwrap_or([0; 16]));
        body[48] = match self.kind {
            Kind::Local => 1,
            Kind::Hosted => 2,
        };
        frame
    }

    pub(super) fn decode(id: RequestId, payload: &[u8]) -> Result<Self, wire::DecodeError> {
        use wire::DecodeError::{InvalidLength, UnknownTag};
        let body: &[u8; 49] = payload.try_into().map_err(|_| InvalidLength)?;
        let vault = body[..16].try_into().map_err(|_| InvalidLength)?;
        let resource = body[16..32].try_into().map_err(|_| InvalidLength)?;
        let after = body[32..48].try_into().map_err(|_| InvalidLength)?;
        if [id.0, vault, resource].contains(&[0; 16]) {
            return Err(InvalidLength);
        }
        let kind = match body[48] {
            1 => Kind::Local,
            2 => Kind::Hosted,
            _ => return Err(UnknownTag),
        };
        Ok(Self {
            vault: VaultId(vault),
            resource: ResourceId(resource),
            kind,
            after: (after != [0; 16]).then_some(after),
        })
    }

    pub fn decode_reply(
        self,
        id: RequestId,
        frame: &[u8],
    ) -> Result<Result<catalog::Page, Refusal>, wire::DecodeError> {
        catalog::decode_page(id, self.after, frame, PAGE)
    }
}

pub fn encode_reply(
    id: RequestId,
    outcome: Result<catalog::Page, Refusal>,
) -> [u8; catalog::REPLY_BYTES] {
    catalog::encode_page(id, outcome, PAGE)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hosted_counts_are_typed_and_refusals_cannot_carry_counts() {
        let id = RequestId([1; 16]);
        let request = HostedConnections {
            vault: VaultId([2; 16]),
            resource: ResourceId([3; 16]),
        };
        assert_eq!(
            super::super::decode_command(&request.encode(id)),
            Ok(super::super::Command::HostedConnections { id, request }),
        );
        let counts = ConnectionCounts {
            viewing: 3,
            editing: 1,
        };
        let frame = encode_connections(id, Ok(counts));
        assert_eq!(decode_connections(id, &frame), Ok(Ok(counts)));
        assert!(decode_connections(RequestId([2; 16]), &frame).is_err());
        let mut refusal = encode_connections(id, Err(Refusal::Denied));
        refusal[wire::HEADER] = 1;
        assert!(decode_connections(id, &refusal).is_err());
    }

    #[test]
    fn list_requires_an_exact_scope_and_recipient_page() {
        let request = Request {
            vault: VaultId([1; 16]),
            resource: ResourceId([2; 16]),
            kind: Kind::Hosted,
            after: Some([3; 16]),
        };
        let id = RequestId([4; 16]);
        let frame = request.encode(id);
        assert_eq!(
            super::super::decode_command(&frame),
            Ok(super::super::Command::ShareRecipients { id, request }),
        );
        let mut invalid = frame;
        invalid[wire::HEADER + 16..wire::HEADER + 32].fill(0);
        assert!(super::super::decode_command(&invalid).is_err());

        let entry = || catalog::Page {
            entries: vec![catalog::Entry {
                id: [4; 16],
                label: "LAB\\Alex".into(),
            }],
            more: false,
        };
        assert_eq!(
            request.decode_reply(id, &encode_reply(id, Ok(entry()))),
            Ok(Ok(entry()))
        );
        assert!(
            request
                .decode_reply(id, &catalog::encode_reply(id, Ok(entry())))
                .is_err()
        );
        let later = Request {
            after: Some([4; 16]),
            ..request
        };
        assert!(
            later
                .decode_reply(id, &encode_reply(id, Ok(entry())))
                .is_err()
        );
    }
}
