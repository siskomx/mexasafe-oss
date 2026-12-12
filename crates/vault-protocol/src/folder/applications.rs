//! Discover content-capable applications for a row in a protected folder.

use crate::{
    ProfileId, RequestId, ResourceId, SessionId, VersionId,
    broker::{Refusal, profiles},
    document::{Error, assemble, take},
    wire,
};

use super::Row;

const LIST: u8 = 119;
pub const REQUEST_BYTES: usize = wire::HEADER + 80;
pub const REPLY_BYTES: usize = profiles::REPLY_BYTES;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Request {
    pub id: RequestId,
    pub row: Row,
    pub after: Option<ProfileId>,
}

pub fn is_request(frame: &[u8]) -> bool {
    frame.get(wire::HEADER - 1) == Some(&LIST)
}

impl Request {
    pub fn encode(self) -> Result<[u8; REQUEST_BYTES], Error> {
        self.validate()?;
        let mut frame = [0; REQUEST_BYTES];
        let row = self.row;
        let after = self.after.map_or([0; 16], |profile| profile.0);
        assemble(
            self.id,
            LIST,
            &[
                &row.session.0,
                &row.snapshot,
                &row.resource.0,
                &row.version.0,
                &after,
            ],
            &mut frame,
        )?;
        Ok(frame)
    }

    pub fn encode_for_approved_folder(self) -> Result<[u8; REQUEST_BYTES + 1], Error> {
        let mut frame = [1; REQUEST_BYTES + 1];
        frame[..REQUEST_BYTES].copy_from_slice(&self.encode()?);
        Ok(frame)
    }

    fn validate(self) -> Result<(), Error> {
        if self.id.0 == [0; 16] || self.after.is_some_and(|after| after.0 == [0; 16]) {
            return Err(Error::InvalidLength);
        }
        self.row.validate()
    }
}

pub fn decode_request(frame: &[u8]) -> Result<Request, Error> {
    if frame.len() != REQUEST_BYTES {
        return Err(Error::InvalidLength);
    }
    let (id, tag, mut rest) = wire::split_header(frame).map_err(Error::Wire)?;
    if tag != LIST {
        return Err(Error::Wire(wire::DecodeError::UnknownTag));
    }
    let row = Row {
        session: SessionId(take(&mut rest)?),
        snapshot: take(&mut rest)?,
        resource: ResourceId(take(&mut rest)?),
        version: VersionId(take(&mut rest)?),
    };
    let after = take(&mut rest)?;
    let request = Request {
        id,
        row,
        after: (after != [0; 16]).then_some(ProfileId(after)),
    };
    request.validate()?;
    Ok(request)
}

pub fn decode_discovery(frame: &[u8]) -> Result<(Request, bool), Error> {
    if frame.len() == REQUEST_BYTES + 1 && frame[REQUEST_BYTES] == 1 {
        return decode_request(&frame[..REQUEST_BYTES]).map(|request| (request, true));
    }
    decode_request(frame).map(|request| (request, false))
}

pub fn encode_reply(id: RequestId, outcome: Result<profiles::Page, Refusal>) -> [u8; REPLY_BYTES] {
    profiles::encode_folder_reply(id, outcome)
}

pub fn decode_reply(
    request: Request,
    frame: &[u8],
) -> Result<Result<profiles::Page, Refusal>, Error> {
    request.validate()?;
    profiles::decode_folder_reply(request.id, request.after, frame).map_err(Error::Wire)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn folder_applications_bind_the_row_and_use_a_distinct_paged_reply() {
        let request = Request {
            id: RequestId([1; 16]),
            row: Row {
                session: SessionId([2; 16]),
                snapshot: [3; 16],
                resource: ResourceId([4; 16]),
                version: VersionId([5; 16]),
            },
            after: Some(ProfileId([6; 16])),
        };
        let frame = request.encode().unwrap();
        assert_eq!(decode_request(&frame), Ok(request));
        assert!(decode_request(&frame[..frame.len() - 1]).is_err());
        assert_eq!(decode_discovery(&frame), Ok((request, false)));
        let mut approved = request.encode_for_approved_folder().unwrap();
        assert_eq!(decode_discovery(&approved), Ok((request, true)));
        approved[REQUEST_BYTES] = 0;
        assert!(decode_discovery(&approved).is_err());
        let page = || profiles::Page {
            entries: vec![profiles::Entry {
                profile: ProfileId([7; 16]),
                label: "Approved app".into(),
                edit_granted: true,
                checkpoint_resume: false,
            }],
            more: false,
        };
        let frame = encode_reply(request.id, Ok(page()));
        assert_eq!(decode_reply(request, &frame), Ok(Ok(page())));
        assert!(
            decode_reply(
                Request {
                    after: Some(ProfileId([7; 16])),
                    ..request
                },
                &frame
            )
            .is_err()
        );
        assert!(decode_reply(request, &profiles::encode_reply(request.id, Ok(page()))).is_err());
    }
}
