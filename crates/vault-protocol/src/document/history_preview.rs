//! Request read-only access to a retained version from its live History view.

use crate::{ProfileId, RequestId, SessionId, VersionId, broker, wire};

use super::{Error, assemble, take};

const PREVIEW: u8 = 187;
const PREVIEW_PENDING: u8 = 188;
const LIST_PROFILES: u8 = 190;
const STATUS: u8 = 192;
const CLOSE: u8 = 193;
const STATE: u8 = 194;
pub const REQUEST_BYTES: usize = wire::HEADER + 64;
pub const CONTROL_BYTES: usize = wire::HEADER + 48;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Control {
    pub id: RequestId,
    pub source: SessionId,
    pub receipt: broker::OpenReceipt,
    pub close: bool,
}

impl Control {
    fn validate(self) -> Result<(), Error> {
        if [
            self.id.0,
            self.source.0,
            self.receipt.request.0,
            self.receipt.session.0,
        ]
        .contains(&[0; 16])
            || self.source == self.receipt.session
        {
            return Err(Error::InvalidLength);
        }
        Ok(())
    }

    pub fn encode(self) -> Result<[u8; CONTROL_BYTES], Error> {
        self.validate()?;
        let mut frame = [0; CONTROL_BYTES];
        assemble(
            self.id,
            if self.close { CLOSE } else { STATUS },
            &[
                &self.source.0,
                &self.receipt.request.0,
                &self.receipt.session.0,
            ],
            &mut frame,
        )?;
        Ok(frame)
    }
}

pub fn is_control(frame: &[u8]) -> bool {
    matches!(frame.get(wire::HEADER - 1), Some(&STATUS | &CLOSE))
}

pub fn decode_control(frame: &[u8]) -> Result<Control, Error> {
    let (id, tag, mut payload) = wire::split_header(frame).map_err(Error::Wire)?;
    if !matches!(tag, STATUS | CLOSE) {
        return Err(Error::Wire(wire::DecodeError::UnknownTag));
    }
    let command = Control {
        id,
        source: SessionId(take(&mut payload)?),
        receipt: broker::OpenReceipt {
            request: RequestId(take(&mut payload)?),
            session: SessionId(take(&mut payload)?),
        },
        close: tag == CLOSE,
    };
    if !payload.is_empty() {
        return Err(Error::InvalidLength);
    }
    command.validate()?;
    Ok(command)
}

pub fn encode_state(
    id: RequestId,
    state: Result<broker::OpenState, broker::Refusal>,
) -> [u8; broker::RESPONSE_BYTES] {
    broker::encode_open_status_as(id, state, STATE)
}

pub fn decode_state(
    command: Control,
    frame: &[u8],
) -> Result<Result<broker::OpenState, broker::Refusal>, Error> {
    broker::decode_open_status_as(command.id, frame, STATE).map_err(Error::Wire)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Request {
    pub id: RequestId,
    pub session: SessionId,
    /// The exact selected version. It may equal the current version shown.
    pub retained: VersionId,
    pub current: VersionId,
    pub profile: ProfileId,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ListProfiles {
    pub id: RequestId,
    pub session: SessionId,
    /// The exact selected version. It may equal the current version shown.
    pub retained: VersionId,
    pub current: VersionId,
    pub after: Option<ProfileId>,
}

impl ListProfiles {
    pub fn encode(self) -> Result<[u8; REQUEST_BYTES], Error> {
        check_selection(self.id, self.session, self.retained, self.current)?;
        if self.after.is_some_and(|profile| profile.0 == [0; 16]) {
            return Err(Error::InvalidLength);
        }
        let after = self.after.map_or([0; 16], |profile| profile.0);
        let mut frame = [0; REQUEST_BYTES];
        assemble(
            self.id,
            LIST_PROFILES,
            &[&self.session.0, &self.retained.0, &self.current.0, &after],
            &mut frame,
        )?;
        Ok(frame)
    }
}

impl Request {
    pub fn encode(self, output: &mut [u8]) -> Result<usize, Error> {
        self.validate()?;
        assemble(
            self.id,
            PREVIEW,
            &[
                &self.session.0,
                &self.retained.0,
                &self.current.0,
                &self.profile.0,
            ],
            output,
        )
    }

    fn validate(self) -> Result<(), Error> {
        check_selection(self.id, self.session, self.retained, self.current)?;
        if self.profile.0 == [0; 16] {
            return Err(Error::InvalidLength);
        }
        Ok(())
    }
}

fn check_selection(
    id: RequestId,
    session: SessionId,
    retained: VersionId,
    current: VersionId,
) -> Result<(), Error> {
    // Matching versions select the exact current version shown on the history page.
    if [id.0, session.0, retained.0, current.0].contains(&[0; 16]) {
        return Err(Error::InvalidLength);
    }
    Ok(())
}

pub fn is_request(frame: &[u8]) -> bool {
    frame.get(wire::HEADER - 1) == Some(&PREVIEW)
}

pub fn is_profile_request(frame: &[u8]) -> bool {
    frame.get(wire::HEADER - 1) == Some(&LIST_PROFILES)
}

pub fn decode_profile_request(frame: &[u8]) -> Result<ListProfiles, Error> {
    let (id, tag, mut payload) = wire::split_header(frame).map_err(Error::Wire)?;
    if tag != LIST_PROFILES {
        return Err(Error::Wire(wire::DecodeError::UnknownTag));
    }
    let session = SessionId(take(&mut payload)?);
    let retained = VersionId(take(&mut payload)?);
    let current = VersionId(take(&mut payload)?);
    let after = take(&mut payload)?;
    if !payload.is_empty() {
        return Err(Error::InvalidLength);
    }
    check_selection(id, session, retained, current)?;
    Ok(ListProfiles {
        id,
        session,
        retained,
        current,
        after: (after != [0; 16]).then_some(ProfileId(after)),
    })
}

pub fn encode_profile_reply(
    id: RequestId,
    outcome: Result<broker::profiles::Page, broker::Refusal>,
) -> [u8; broker::profiles::REPLY_BYTES] {
    broker::profiles::encode_history_preview_reply(id, outcome)
}

pub fn decode_profile_reply(
    request: ListProfiles,
    frame: &[u8],
) -> Result<Result<broker::profiles::Page, broker::Refusal>, Error> {
    broker::profiles::decode_history_preview_reply(request.id, request.after, frame)
        .map_err(Error::Wire)
}

pub fn decode_request(frame: &[u8]) -> Result<Request, Error> {
    let (id, tag, mut payload) = wire::split_header(frame).map_err(Error::Wire)?;
    if tag != PREVIEW {
        return Err(Error::Wire(wire::DecodeError::UnknownTag));
    }
    let request = Request {
        id,
        session: SessionId(take(&mut payload)?),
        retained: VersionId(take(&mut payload)?),
        current: VersionId(take(&mut payload)?),
        profile: ProfileId(take(&mut payload)?),
    };
    if !payload.is_empty() {
        return Err(Error::InvalidLength);
    }
    request.validate()?;
    Ok(request)
}

pub fn encode_reply(reply: broker::Reply) -> [u8; broker::RESPONSE_BYTES] {
    broker::encode_open_reply(reply, PREVIEW_PENDING)
}

pub fn decode_reply(request: Request, frame: &[u8]) -> Result<broker::Reply, Error> {
    let reply =
        broker::decode_open_reply(request.id, frame, PREVIEW_PENDING).map_err(Error::Wire)?;
    if reply
        .outcome
        .is_ok_and(|session| session == request.session || session.0 == [0; 16])
    {
        return Err(Error::WrongResponse);
    }
    Ok(reply)
}

#[cfg(test)]
#[test]
fn current_version_preview_round_trips_in_both_requests() {
    let version = VersionId([3; 16]);
    let request = Request {
        id: RequestId([1; 16]),
        session: SessionId([2; 16]),
        retained: version,
        current: version,
        profile: ProfileId([4; 16]),
    };
    let mut frame = [0; REQUEST_BYTES];
    let used = request.encode(&mut frame).unwrap();
    assert_eq!(decode_request(&frame[..used]).unwrap(), request);
    let lookup = ListProfiles {
        id: request.id,
        session: request.session,
        retained: version,
        current: version,
        after: None,
    };
    assert_eq!(
        decode_profile_request(&lookup.encode().unwrap()).unwrap(),
        lookup
    );
}
