//! Request separate approval from a row in an approved folder snapshot.

use crate::{
    ProfileId, RequestId, ResourceId, SessionId, VersionId,
    broker::{self, Mode, Refusal},
    document::{Error, assemble, take},
    wire,
};

use super::{CHECKING_DIRECTORY, DENIED, Failure, Row, STALE, UNAVAILABLE, UNCONFIRMED};

const OPEN: u8 = 117;
pub(super) const PENDING: u8 = 118;
const UP: u8 = 123;
const CHILD: u8 = 128;
const NAVIGATE_UP: u8 = 212;
const NAVIGATE_CHILD: u8 = 213;
const NAVIGATION_STATUS: u8 = 217;
const CANCEL_NAVIGATION: u8 = 218;
const FOLDER_PRESENTED: u8 = 228;
const IMPORT_FILES: u8 = 232;
const REVIEW_APP: u8 = 201;
const MANAGE_VAULT: u8 = 199;
const NAVIGATION_STATUS_WITH_SAVE: u8 = 237;
const LOCK_FILE: u8 = 248;
const REQUIRE_FOLDER_APPROVAL: u8 = 0x80;
pub const REQUEST_BYTES: usize = wire::HEADER + 81;
pub const PARENT_BYTES: usize = wire::HEADER + 64;
pub const REPLY_BYTES: usize = wire::HEADER;
pub const MAX_CHILD_NAME_BYTES: usize = crate::document::MAX_NAME_BYTES;
pub const STATUS_REQUEST_BYTES: usize = wire::HEADER + 32;
pub const STATUS_WITH_SAVE_BYTES: usize = broker::OPEN_OBSERVATION_BYTES;
/// Maximum number of recent opens retained by an approved folder view.
pub const MAX_OPEN_RECEIPTS: usize = 16;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Presentation {
    pub id: RequestId,
    pub session: SessionId,
    pub snapshot: [u8; 16],
}

impl Presentation {
    pub fn encode(self) -> Result<[u8; STATUS_REQUEST_BYTES], Error> {
        if [self.id.0, self.session.0, self.snapshot].contains(&[0; 16]) {
            return Err(Error::InvalidLength);
        }
        let mut frame = [0; STATUS_REQUEST_BYTES];
        assemble(
            self.id,
            FOLDER_PRESENTED,
            &[&self.session.0, &self.snapshot],
            &mut frame,
        )?;
        Ok(frame)
    }
}

pub fn is_presentation(frame: &[u8]) -> bool {
    frame.get(wire::HEADER - 1) == Some(&FOLDER_PRESENTED)
}

pub fn decode_presentation(frame: &[u8]) -> Result<Presentation, Error> {
    let (id, tag, mut rest) = wire::split_header(frame).map_err(Error::Wire)?;
    if tag != FOLDER_PRESENTED || frame.len() != STATUS_REQUEST_BYTES {
        return Err(Error::InvalidLength);
    }
    let session = SessionId(take(&mut rest)?);
    let snapshot = take(&mut rest)?;
    if [id.0, session.0, snapshot].contains(&[0; 16]) {
        return Err(Error::InvalidLength);
    }
    Ok(Presentation {
        id,
        session,
        snapshot,
    })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StatusRequest {
    pub id: RequestId,
    pub session: SessionId,
    pub navigation: RequestId,
    pub kind: StatusKind,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StatusKind {
    Observe,
    Cancel,
    ObserveWithSave,
    LockFile,
}

pub type Status = broker::OpenObservation;

impl StatusRequest {
    pub fn encode(self) -> Result<[u8; STATUS_REQUEST_BYTES], Error> {
        if [self.id.0, self.session.0, self.navigation.0].contains(&[0; 16]) {
            return Err(Error::InvalidLength);
        }
        let mut frame = [0; STATUS_REQUEST_BYTES];
        assemble(
            self.id,
            match self.kind {
                StatusKind::Observe => NAVIGATION_STATUS,
                StatusKind::Cancel => CANCEL_NAVIGATION,
                StatusKind::ObserveWithSave => NAVIGATION_STATUS_WITH_SAVE,
                StatusKind::LockFile => LOCK_FILE,
            },
            &[&self.session.0, &self.navigation.0],
            &mut frame,
        )?;
        Ok(frame)
    }

    pub fn encode_reply(
        self,
        result: Result<Status, Refusal>,
    ) -> ([u8; STATUS_WITH_SAVE_BYTES], usize) {
        if matches!(
            self.kind,
            StatusKind::ObserveWithSave | StatusKind::LockFile
        ) {
            let frame = broker::encode_open_observation(self.id, result);
            (frame, frame.len())
        } else {
            let mut frame = [0; STATUS_WITH_SAVE_BYTES];
            frame[..broker::RESPONSE_BYTES].copy_from_slice(&broker::encode_open_status_reply(
                self.id,
                result.map(|open| open.state),
            ));
            (frame, broker::RESPONSE_BYTES)
        }
    }

    pub fn decode_reply(self, frame: &[u8]) -> Result<Result<Status, Refusal>, wire::DecodeError> {
        if matches!(
            self.kind,
            StatusKind::ObserveWithSave | StatusKind::LockFile
        ) {
            broker::decode_open_observation(self.id, frame)
        } else {
            broker::decode_open_status_reply(self.id, frame).map(|result| {
                result.map(|state| Status {
                    state,
                    last_save: None,
                    handoff_resource: None,
                    reduced_desktop_protection: false,
                    unencrypted_companion_profile: false,
                })
            })
        }
    }
}

pub fn is_status_request(frame: &[u8]) -> bool {
    matches!(
        frame.get(wire::HEADER - 1),
        Some(&NAVIGATION_STATUS | &CANCEL_NAVIGATION | &NAVIGATION_STATUS_WITH_SAVE | &LOCK_FILE)
    )
}

pub fn decode_status_request(frame: &[u8]) -> Result<StatusRequest, Error> {
    let (id, tag, mut rest) = wire::split_header(frame).map_err(Error::Wire)?;
    if frame.len() != STATUS_REQUEST_BYTES {
        return Err(Error::InvalidLength);
    }
    let kind = match tag {
        NAVIGATION_STATUS => StatusKind::Observe,
        CANCEL_NAVIGATION => StatusKind::Cancel,
        NAVIGATION_STATUS_WITH_SAVE => StatusKind::ObserveWithSave,
        LOCK_FILE => StatusKind::LockFile,
        _ => return Err(Error::InvalidLength),
    };
    let session = SessionId(take(&mut rest)?);
    let navigation = RequestId(take(&mut rest)?);
    if [id.0, session.0, navigation.0].contains(&[0; 16]) {
        return Err(Error::InvalidLength);
    }
    Ok(StatusRequest {
        id,
        session,
        navigation,
        kind,
    })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Request {
    pub id: RequestId,
    pub session: SessionId,
    pub snapshot: [u8; 16],
    pub resource: ResourceId,
    pub version: VersionId,
    pub profile: ProfileId,
    pub mode: Mode,
    pub resume_checkpoint: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Command<'a> {
    Open(Request),
    OpenApproved(Request),
    Parent {
        id: RequestId,
        row: Row,
    },
    Handoff {
        id: RequestId,
        row: Row,
        kind: Handoff,
    },
    Child {
        id: RequestId,
        row: Row,
        name: &'a str,
    },
    Navigate {
        id: RequestId,
        session: SessionId,
        snapshot: [u8; 16],
        child: Option<&'a str>,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Handoff {
    Import,
    AppReview,
    ManageVault,
}

impl Command<'_> {
    pub fn id(self) -> RequestId {
        match self {
            Self::Open(request) | Self::OpenApproved(request) => request.id,
            Self::Parent { id, .. }
            | Self::Handoff { id, .. }
            | Self::Child { id, .. }
            | Self::Navigate { id, .. } => id,
        }
    }

    pub fn is_file_open(self) -> bool {
        matches!(self, Self::Open(_) | Self::OpenApproved(_))
    }
}

pub fn is_request(frame: &[u8]) -> bool {
    matches!(
        frame.get(wire::HEADER - 1),
        Some(
            &OPEN
                | &UP
                | &CHILD
                | &NAVIGATE_UP
                | &NAVIGATE_CHILD
                | &IMPORT_FILES
                | &REVIEW_APP
                | &MANAGE_VAULT
        )
    )
}

pub fn valid_child_name(name: &str) -> bool {
    crate::prompt::validate_label(name).is_ok() && super::require_component(name).is_ok()
}

pub fn encode_navigation(
    id: RequestId,
    session: SessionId,
    snapshot: [u8; 16],
    child: Option<&str>,
) -> Result<Vec<u8>, Error> {
    if [id.0, session.0, snapshot].contains(&[0; 16])
        || child.is_some_and(|name| !valid_child_name(name))
    {
        return Err(Error::InvalidLength);
    }
    let tag = if child.is_some() {
        NAVIGATE_CHILD
    } else {
        NAVIGATE_UP
    };
    let name = child.unwrap_or_default();
    let mut frame = vec![0; wire::HEADER + 32 + name.len()];
    assemble(
        id,
        tag,
        &[&session.0, &snapshot, name.as_bytes()],
        &mut frame,
    )?;
    Ok(frame)
}

pub fn encode_child(id: RequestId, row: Row, name: &str) -> Result<Vec<u8>, Error> {
    if id.0 == [0; 16] || !valid_child_name(name) {
        return Err(Error::InvalidLength);
    }
    row.validate()?;
    let mut frame = vec![0; PARENT_BYTES + name.len()];
    assemble(
        id,
        CHILD,
        &[
            &row.session.0,
            &row.snapshot,
            &row.resource.0,
            &row.version.0,
            name.as_bytes(),
        ],
        &mut frame,
    )?;
    Ok(frame)
}

pub fn encode_parent(id: RequestId, row: Row) -> Result<[u8; PARENT_BYTES], Error> {
    encode_row(id, row, UP)
}

pub fn encode_handoff(id: RequestId, row: Row, kind: Handoff) -> Result<[u8; PARENT_BYTES], Error> {
    encode_row(
        id,
        row,
        match kind {
            Handoff::Import => IMPORT_FILES,
            Handoff::AppReview => REVIEW_APP,
            Handoff::ManageVault => MANAGE_VAULT,
        },
    )
}

fn encode_row(id: RequestId, row: Row, tag: u8) -> Result<[u8; PARENT_BYTES], Error> {
    if id.0 == [0; 16] {
        return Err(Error::InvalidLength);
    }
    row.validate()?;
    let mut frame = [0; PARENT_BYTES];
    assemble(
        id,
        tag,
        &[
            &row.session.0,
            &row.snapshot,
            &row.resource.0,
            &row.version.0,
        ],
        &mut frame,
    )?;
    Ok(frame)
}

pub fn decode_command(frame: &[u8]) -> Result<Command<'_>, Error> {
    if matches!(
        frame.get(wire::HEADER - 1),
        Some(&NAVIGATE_UP | &NAVIGATE_CHILD)
    ) {
        let (id, tag, mut rest) = wire::split_header(frame).map_err(Error::Wire)?;
        let session = SessionId(take(&mut rest)?);
        let snapshot = take(&mut rest)?;
        if [id.0, session.0, snapshot].contains(&[0; 16]) {
            return Err(Error::InvalidLength);
        }
        let child = match tag {
            NAVIGATE_UP if rest.is_empty() => None,
            NAVIGATE_CHILD => {
                let name = std::str::from_utf8(rest).map_err(|_| Error::InvalidName)?;
                if !valid_child_name(name) {
                    return Err(Error::InvalidName);
                }
                Some(name)
            }
            _ => return Err(Error::InvalidLength),
        };
        return Ok(Command::Navigate {
            id,
            session,
            snapshot,
            child,
        });
    }
    if !matches!(
        frame.get(wire::HEADER - 1),
        Some(&UP | &CHILD | &IMPORT_FILES | &REVIEW_APP | &MANAGE_VAULT)
    ) {
        return decode_open(frame).map(|(request, approved)| {
            if approved {
                Command::OpenApproved(request)
            } else {
                Command::Open(request)
            }
        });
    }
    let (id, tag, mut rest) = wire::split_header(frame).map_err(Error::Wire)?;
    let row = Row {
        session: SessionId(take(&mut rest)?),
        snapshot: take(&mut rest)?,
        resource: ResourceId(take(&mut rest)?),
        version: VersionId(take(&mut rest)?),
    };
    if id.0 == [0; 16] {
        return Err(Error::InvalidLength);
    }
    row.validate()?;
    if tag == UP && rest.is_empty() {
        return Ok(Command::Parent { id, row });
    }
    if rest.is_empty() {
        let kind = match tag {
            IMPORT_FILES => Handoff::Import,
            REVIEW_APP => Handoff::AppReview,
            MANAGE_VAULT => Handoff::ManageVault,
            _ => return Err(Error::InvalidLength),
        };
        return Ok(Command::Handoff { id, row, kind });
    }
    if tag == CHILD {
        let name = std::str::from_utf8(rest).map_err(|_| Error::InvalidLength)?;
        if valid_child_name(name) {
            return Ok(Command::Child { id, row, name });
        }
    }
    Err(Error::InvalidLength)
}

impl Request {
    pub fn row(self) -> Row {
        Row {
            session: self.session,
            snapshot: self.snapshot,
            resource: self.resource,
            version: self.version,
        }
    }

    pub fn encode(self) -> Result<[u8; REQUEST_BYTES], Error> {
        self.encode_open(false)
    }

    /// Open the saved version under the current folder approval or refuse.
    pub fn encode_for_approved_folder(self) -> Result<[u8; REQUEST_BYTES], Error> {
        self.encode_open(true)
    }

    fn encode_open(self, approved: bool) -> Result<[u8; REQUEST_BYTES], Error> {
        self.validate()?;
        if approved && self.resume_checkpoint {
            return Err(Error::InvalidLength);
        }
        let mut frame = [0; REQUEST_BYTES];
        let mode = match (self.mode, self.resume_checkpoint) {
            (Mode::View, _) => 1,
            (Mode::Edit, false) => 2,
            (Mode::Edit, true) => 3,
        };
        let mode = if approved {
            mode | REQUIRE_FOLDER_APPROVAL
        } else {
            mode
        };
        assemble(
            self.id,
            OPEN,
            &[
                &self.session.0,
                &self.snapshot,
                &self.resource.0,
                &self.version.0,
                &self.profile.0,
                &[mode],
            ],
            &mut frame,
        )?;
        Ok(frame)
    }

    fn validate(self) -> Result<(), Error> {
        if [self.id.0, self.profile.0].contains(&[0; 16])
            || (self.resume_checkpoint && self.mode != Mode::Edit)
        {
            return Err(Error::InvalidLength);
        }
        self.row().validate()
    }
}

pub fn decode_request(frame: &[u8]) -> Result<Request, Error> {
    let (request, approved) = decode_open(frame)?;
    if approved {
        return Err(Error::InvalidLength);
    }
    Ok(request)
}

fn decode_open(frame: &[u8]) -> Result<(Request, bool), Error> {
    if frame.len() != REQUEST_BYTES {
        return Err(Error::InvalidLength);
    }
    let (id, tag, mut rest) = wire::split_header(frame).map_err(Error::Wire)?;
    if tag != OPEN {
        return Err(Error::Wire(wire::DecodeError::UnknownTag));
    }
    let session = SessionId(take(&mut rest)?);
    let snapshot = take(&mut rest)?;
    let resource = ResourceId(take(&mut rest)?);
    let version = VersionId(take(&mut rest)?);
    let profile = ProfileId(take(&mut rest)?);
    let mode_byte = take::<1>(&mut rest)?[0];
    let approved = mode_byte & REQUIRE_FOLDER_APPROVAL != 0;
    let (mode, resume_checkpoint) = match mode_byte & !REQUIRE_FOLDER_APPROVAL {
        1 => (Mode::View, false),
        2 => (Mode::Edit, false),
        3 if !approved => (Mode::Edit, true),
        _ => return Err(Error::InvalidLength),
    };
    let request = Request {
        id,
        session,
        snapshot,
        resource,
        version,
        profile,
        mode,
        resume_checkpoint,
    };
    request.validate()?;
    Ok((request, approved))
}

pub fn encode_reply(id: RequestId, outcome: Result<(), Failure>) -> [u8; REPLY_BYTES] {
    let tag = match outcome {
        Ok(()) => PENDING,
        Err(Failure::AccessDenied) => DENIED,
        Err(Failure::Unavailable) => UNAVAILABLE,
        Err(Failure::StaleSnapshot) => STALE,
        Err(Failure::Unconfirmed) => UNCONFIRMED,
        Err(Failure::CheckingDirectory) => CHECKING_DIRECTORY,
    };
    wire::header(crate::PROTOCOL_VERSION, id, tag)
}

pub fn decode_reply(request: Request, frame: &[u8]) -> Result<Result<(), Failure>, Error> {
    decode_command_reply(request.id, frame)
}

pub fn decode_command_reply(id: RequestId, frame: &[u8]) -> Result<Result<(), Failure>, Error> {
    if frame.len() != REPLY_BYTES {
        return Err(Error::InvalidLength);
    }
    let (reply_id, tag, _) = wire::split_header(frame).map_err(Error::Wire)?;
    if reply_id != id {
        return Err(Error::WrongResponse);
    }
    Ok(match tag {
        PENDING => Ok(()),
        DENIED => Err(Failure::AccessDenied),
        UNAVAILABLE => Err(Failure::Unavailable),
        STALE => Err(Failure::StaleSnapshot),
        UNCONFIRMED => Err(Failure::Unconfirmed),
        CHECKING_DIRECTORY => Err(Failure::CheckingDirectory),
        _ => return Err(Error::Wire(wire::DecodeError::UnknownTag)),
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn folder_presentation_carries_a_separate_nonzero_snapshot() {
        let report = Presentation {
            id: RequestId([1; 16]),
            session: SessionId([2; 16]),
            snapshot: [3; 16],
        };
        let frame = report.encode().unwrap();
        assert!(is_presentation(&frame));
        assert!(!is_status_request(&frame));
        assert_eq!(decode_presentation(&frame), Ok(report));
        assert!(decode_presentation(&frame[..frame.len() - 1]).is_err());
        assert!(
            Presentation {
                snapshot: [0; 16],
                ..report
            }
            .encode()
            .is_err()
        );
    }

    use super::*;

    #[test]
    fn selection_requires_a_nonzero_exact_row_snapshot_and_profile() {
        let request = Request {
            id: RequestId([1; 16]),
            session: SessionId([2; 16]),
            snapshot: [3; 16],
            resource: ResourceId([4; 16]),
            version: VersionId([5; 16]),
            profile: ProfileId([6; 16]),
            mode: Mode::Edit,
            resume_checkpoint: false,
        };
        let frame = request.encode().unwrap();
        assert!(is_request(&frame));
        assert_eq!(decode_request(&frame), Ok(request));
        let approved = request.encode_for_approved_folder().unwrap();
        assert!(is_request(&approved));
        assert_eq!(
            decode_command(&approved),
            Ok(Command::OpenApproved(request))
        );
        assert!(decode_request(&approved).is_err());
        let resume = Request {
            resume_checkpoint: true,
            ..request
        };
        assert!(resume.encode_for_approved_folder().is_err());
        let mut invalid = resume.encode().unwrap();
        invalid[REQUEST_BYTES - 1] |= REQUIRE_FOLDER_APPROVAL;
        assert!(decode_command(&invalid).is_err());
        assert_eq!(
            decode_command(&resume.encode().unwrap()),
            Ok(Command::Open(resume))
        );
        assert_eq!(
            Request {
                mode: Mode::View,
                ..resume
            }
            .encode(),
            Err(Error::InvalidLength)
        );
        let parent = encode_parent(request.id, request.row()).unwrap();
        assert!(is_request(&parent));
        assert_eq!(
            decode_command(&parent),
            Ok(Command::Parent {
                id: request.id,
                row: request.row()
            })
        );
        assert!(decode_request(&parent).is_err());
        assert!(decode_command(&parent[..parent.len() - 1]).is_err());
        let child = encode_child(request.id, request.row(), "Reports 2026").unwrap();
        assert!(is_request(&child));
        assert_eq!(
            decode_command(&child),
            Ok(Command::Child {
                id: request.id,
                row: request.row(),
                name: "Reports 2026"
            })
        );
        assert!(decode_command(&child[..PARENT_BYTES]).is_err());
        assert!(encode_child(request.id, request.row(), r"Reports\2026").is_err());
        assert!(encode_child(request.id, request.row(), "..").is_err());
        let frame_navigation =
            encode_navigation(request.id, request.session, request.snapshot, Some("Team")).unwrap();
        assert_eq!(
            decode_command(&frame_navigation),
            Ok(Command::Navigate {
                id: request.id,
                session: request.session,
                snapshot: request.snapshot,
                child: Some("Team"),
            }),
        );
        assert!(decode_request(&frame_navigation).is_err());
        assert!(encode_navigation(request.id, request.session, [0; 16], Some("Team")).is_err());
        assert!(encode_parent(RequestId([0; 16]), request.row()).is_err());
        assert!(super::super::decode_request(&frame).is_err());
        assert!(
            Request {
                version: VersionId([0; 16]),
                ..request
            }
            .encode()
            .is_err()
        );
        let selection_reply = encode_reply(request.id, Ok(()));
        assert_eq!(decode_reply(request, &selection_reply), Ok(Ok(())));
        let wait = encode_reply(request.id, Err(Failure::CheckingDirectory));
        assert_eq!(
            decode_reply(request, &wait),
            Ok(Err(Failure::CheckingDirectory))
        );
        let status = StatusRequest {
            id: request.id,
            session: request.session,
            navigation: RequestId([9; 16]),
            kind: StatusKind::Observe,
        };
        let frame = status.encode().unwrap();
        assert_eq!(decode_status_request(&frame), Ok(status));
        assert!(decode_command(&frame).is_err());
        assert!(decode_status_request(&frame[..frame.len() - 1]).is_err());
        let cancel = StatusRequest {
            kind: StatusKind::Cancel,
            ..status
        };
        assert_eq!(decode_status_request(&cancel.encode().unwrap()), Ok(cancel));
        let with_save = StatusRequest {
            kind: StatusKind::ObserveWithSave,
            ..status
        };
        assert_eq!(
            decode_status_request(&with_save.encode().unwrap()),
            Ok(with_save)
        );
        let active = Status {
            state: broker::OpenState::Active,
            last_save: Some(VersionId([4; 16])),
            handoff_resource: None,
            reduced_desktop_protection: true,
            unencrypted_companion_profile: false,
        };
        let (reply, used) = with_save.encode_reply(Ok(active));
        assert_eq!(with_save.decode_reply(&reply[..used]), Ok(Ok(active)));
        assert!(status.decode_reply(&reply[..used]).is_err());
        let lock = StatusRequest {
            kind: StatusKind::LockFile,
            ..status
        };
        let frame = lock.encode().unwrap();
        assert!(is_status_request(&frame));
        assert_eq!(decode_status_request(&frame), Ok(lock));
        let revoking = Status {
            state: broker::OpenState::Revoking,
            ..active
        };
        let (reply, used) = lock.encode_reply(Ok(revoking));
        assert_eq!(lock.decode_reply(&reply[..used]), Ok(Ok(revoking)));
        let (mut denied, used) = with_save.encode_reply(Err(Refusal::Denied));
        assert_eq!(
            with_save.decode_reply(&denied[..used]),
            Ok(Err(Refusal::Denied))
        );
        denied[broker::RESPONSE_BYTES] = 1;
        assert!(with_save.decode_reply(&denied[..used]).is_err());
        assert!(matches!(
            decode_reply(
                Request {
                    id: RequestId([8; 16]),
                    ..request
                },
                &selection_reply
            ),
            Err(Error::WrongResponse)
        ));
    }
}
