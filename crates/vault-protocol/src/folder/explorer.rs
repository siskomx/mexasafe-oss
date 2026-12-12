//! The narrow Explorer pipe carries metadata and approved app requests only.

use crate::{RequestId, ResourceId, SessionId, VaultId, VersionId, document::Error, wire};

use super::{Failure, applications, selection};

const CONNECT: u8 = 10;
const APP_REQUIREMENTS: u8 = 11;
const ROOT_COPY_SCOPE: u8 = 12;
const COPY_DESTINATION: u8 = 13;
pub const MAX_REQUEST_BYTES: usize = wire::HEADER + 32 + selection::MAX_CHILD_NAME_BYTES;

pub enum RequestKind {
    Connect(RequestId),
    Watch(RequestId),
    WatchRevision(RequestId),
    List,
    Applications,
    AppRequirements(RequestId, super::Row),
    RootCopyScope(RequestId),
    CopyDestination(RequestId),
    Open,
    NavigateChild,
    ObserveOpen(selection::StatusRequest),
    Presented(selection::Presentation),
}

pub fn endpoint_name(logon: u64) -> String {
    format!(r"\\.\pipe\Mexasafe.Explorer.{logon:016x}")
}

pub fn child_endpoint_name(logon: u64, session: SessionId) -> String {
    format!(
        "{}.{:032x}",
        endpoint_name(logon),
        u128::from_be_bytes(session.0)
    )
}

pub fn connect_reply(id: RequestId, session: SessionId) -> [u8; wire::HEADER + 16] {
    let mut reply = [0; wire::HEADER + 16];
    reply[..wire::HEADER].copy_from_slice(&wire::header(crate::PROTOCOL_VERSION, id, CONNECT));
    reply[wire::HEADER..].copy_from_slice(&session.0);
    reply
}

pub fn watch_reply(id: RequestId, session: SessionId, files: u16) -> [u8; wire::HEADER + 18] {
    let mut reply = [0; wire::HEADER + 18];
    reply[..wire::HEADER + 16].copy_from_slice(&connect_reply(id, session));
    reply[wire::HEADER + 16..].copy_from_slice(&files.to_le_bytes());
    reply
}

pub fn watch_revision_reply(
    id: RequestId,
    session: SessionId,
    files: u16,
    revision: u64,
) -> [u8; wire::HEADER + 26] {
    let mut reply = [0; wire::HEADER + 26];
    reply[..wire::HEADER + 18].copy_from_slice(&watch_reply(id, session, files));
    reply[wire::HEADER + 18..].copy_from_slice(&revision.to_le_bytes());
    reply
}

pub fn app_requirements_reply(
    id: RequestId,
    vault: VaultId,
    collection: [u8; 16],
) -> [u8; wire::HEADER + 32] {
    scope_reply(id, APP_REQUIREMENTS, vault, collection)
}

pub fn root_copy_scope_reply(
    id: RequestId,
    vault: VaultId,
    anchor: ResourceId,
) -> [u8; wire::HEADER + 32] {
    scope_reply(id, ROOT_COPY_SCOPE, vault, anchor.0)
}

pub fn copy_destination_reply(
    id: RequestId,
    vault: VaultId,
    session: SessionId,
) -> [u8; wire::HEADER + 32] {
    scope_reply(id, COPY_DESTINATION, vault, session.0)
}

fn scope_reply(
    id: RequestId,
    tag: u8,
    vault: VaultId,
    target: [u8; 16],
) -> [u8; wire::HEADER + 32] {
    let mut reply = [0; wire::HEADER + 32];
    reply[..wire::HEADER].copy_from_slice(&wire::header(crate::PROTOCOL_VERSION, id, tag));
    reply[wire::HEADER..wire::HEADER + 16].copy_from_slice(&vault.0);
    reply[wire::HEADER + 16..].copy_from_slice(&target);
    reply
}

pub fn child_open_reply(id: RequestId, outcome: Result<SessionId, Failure>) -> Vec<u8> {
    match outcome {
        Ok(session) => {
            let mut reply = Vec::with_capacity(wire::HEADER + 16);
            reply.extend(wire::header(
                crate::PROTOCOL_VERSION,
                id,
                selection::PENDING,
            ));
            reply.extend(session.0);
            reply
        }
        Err(failure) => selection::encode_reply(id, Err(failure)).into(),
    }
}

pub fn request_kind(frame: &[u8], session: SessionId) -> Result<RequestKind, Error> {
    let (id, tag, payload) = wire::split_header(frame).map_err(Error::Wire)?;
    if id.0 == [0; 16] || frame.len() > MAX_REQUEST_BYTES {
        return Err(Error::InvalidLength);
    }
    if tag == CONNECT && payload.is_empty() {
        return Ok(RequestKind::Connect(id));
    }
    if tag == CONNECT && payload == [1] {
        return Ok(RequestKind::Watch(id));
    }
    if tag == CONNECT && payload == [2] {
        return Ok(RequestKind::WatchRevision(id));
    }
    if matches!(tag, ROOT_COPY_SCOPE | COPY_DESTINATION) {
        return if session.0 != [0; 16] && payload == session.0 {
            Ok(if tag == COPY_DESTINATION {
                RequestKind::CopyDestination(id)
            } else {
                RequestKind::RootCopyScope(id)
            })
        } else {
            Err(Error::InvalidLength)
        };
    }
    if tag == APP_REQUIREMENTS && payload.len() == 64 {
        let row = super::Row {
            session: SessionId(payload[..16].try_into().unwrap()),
            snapshot: payload[16..32].try_into().unwrap(),
            resource: ResourceId(payload[32..48].try_into().unwrap()),
            version: VersionId(payload[48..].try_into().unwrap()),
        };
        row.validate()?;
        if row.session == session {
            return Ok(RequestKind::AppRequirements(id, row));
        }
        return Err(Error::InvalidLength);
    }
    if super::is_folder_request(frame) {
        let request = super::decode_request(frame)?;
        if request.session == session
            && (!request.include_child_request || request.include_children)
        {
            return Ok(RequestKind::List);
        }
    } else if applications::is_request(frame) {
        let (request, approved_only) = applications::decode_discovery(frame)?;
        if approved_only && request.row.session == session {
            return Ok(RequestKind::Applications);
        }
    } else if selection::is_presentation(frame) {
        let request = selection::decode_presentation(frame)?;
        if request.session == session {
            return Ok(RequestKind::Presented(request));
        }
    } else if selection::is_status_request(frame) {
        let request = selection::decode_status_request(frame)?;
        if request.session == session && request.kind == selection::StatusKind::Observe {
            return Ok(RequestKind::ObserveOpen(request));
        }
    } else {
        match selection::decode_command(frame)? {
            selection::Command::OpenApproved(request) if request.session == session => {
                return Ok(RequestKind::Open);
            }
            selection::Command::Navigate {
                session: requested,
                child: Some(_),
                ..
            } if requested == session => return Ok(RequestKind::NavigateChild),
            _ => {}
        }
    }
    Err(Error::InvalidLength)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ProfileId, ResourceId, VersionId, broker::Mode};

    #[test]
    fn root_copy_scope_requires_the_exact_session() {
        let id = RequestId([2; 16]);
        let session = SessionId([1; 16]);
        let mut request = wire::header(crate::PROTOCOL_VERSION, id, ROOT_COPY_SCOPE).to_vec();
        assert!(request_kind(&request, session).is_err());
        request.extend(session.0);
        assert!(matches!(
            request_kind(&request, session),
            Ok(RequestKind::RootCopyScope(received)) if received == id
        ));
        assert!(request_kind(&request, SessionId([3; 16])).is_err());
        request.push(0);
        assert!(request_kind(&request, session).is_err());
    }

    #[test]
    fn watch_extends_connect_only_when_requested() {
        let id = RequestId([2; 16]);
        let session = SessionId([1; 16]);
        let mut request = wire::header(crate::PROTOCOL_VERSION, id, CONNECT).to_vec();
        assert!(matches!(
            request_kind(&request, session),
            Ok(RequestKind::Connect(_))
        ));
        request.push(1);
        assert!(matches!(
            request_kind(&request, session),
            Ok(RequestKind::Watch(_))
        ));
        request.push(1);
        assert!(request_kind(&request, session).is_err());
        let reply = watch_reply(id, session, 256);
        assert_eq!(&reply[..wire::HEADER + 16], &connect_reply(id, session));
        assert_eq!(&reply[wire::HEADER + 16..], &[0, 1]);
        request.truncate(wire::HEADER);
        request.push(2);
        assert!(matches!(
            request_kind(&request, session),
            Ok(RequestKind::WatchRevision(_))
        ));
        let revised = watch_revision_reply(id, session, 256, 654);
        assert_eq!(&revised[..reply.len()], &reply);
        assert_eq!(&revised[reply.len()..], &654_u64.to_le_bytes());
    }

    #[test]
    fn explorer_accepts_only_metadata_and_saved_opens_under_the_bound_approval() {
        let session = SessionId([1; 16]);
        let open = selection::Request {
            id: RequestId([2; 16]),
            session,
            snapshot: [3; 16],
            resource: ResourceId([4; 16]),
            version: VersionId([5; 16]),
            profile: ProfileId([6; 16]),
            mode: Mode::Edit,
            resume_checkpoint: false,
        };
        let approved = open.encode_for_approved_folder().unwrap();
        assert!(matches!(
            request_kind(&approved, session),
            Ok(RequestKind::Open)
        ));
        assert!(request_kind(&approved, SessionId([7; 16])).is_err());
        assert!(request_kind(&open.encode().unwrap(), session).is_err());
        let applications = applications::Request {
            id: open.id,
            row: open.row(),
            after: None,
        };
        assert!(request_kind(&applications.encode().unwrap(), session).is_err());
        assert!(matches!(
            request_kind(&applications.encode_for_approved_folder().unwrap(), session),
            Ok(RequestKind::Applications)
        ));
        let export =
            selection::encode_handoff(open.id, open.row(), selection::Handoff::ManageVault)
                .unwrap();
        assert!(request_kind(&export, session).is_err());
        let mut list = super::super::Request {
            id: open.id,
            session,
            after: None,
            include_navigation: true,
            include_child_request: true,
            include_children: true,
            include_dates: false,
        };
        for include_dates in [false, true] {
            list.include_dates = include_dates;
            let nested = list.encode().unwrap();
            assert!(matches!(
                request_kind(&nested, session),
                Ok(RequestKind::List)
            ));
            assert!(request_kind(&nested, SessionId([7; 16])).is_err());
        }
        list.include_children = false;
        assert!(request_kind(&list.encode().unwrap(), session).is_err());
        let child =
            selection::encode_navigation(open.id, session, open.snapshot, Some("Schedules"))
                .unwrap();
        assert!(matches!(
            request_kind(&child, session),
            Ok(RequestKind::NavigateChild)
        ));
        assert!(request_kind(&child, SessionId([7; 16])).is_err());
        let parent = selection::encode_navigation(open.id, session, open.snapshot, None).unwrap();
        assert!(request_kind(&parent, session).is_err());
        let mut status = selection::StatusRequest {
            id: RequestId([8; 16]),
            session,
            navigation: open.id,
            kind: selection::StatusKind::Observe,
        };
        let frame = status.encode().unwrap();
        assert!(matches!(
            request_kind(&frame, session),
            Ok(RequestKind::ObserveOpen(receipt)) if receipt == status
        ));
        assert!(request_kind(&frame, SessionId([7; 16])).is_err());
        for kind in [
            selection::StatusKind::Cancel,
            selection::StatusKind::ObserveWithSave,
            selection::StatusKind::LockFile,
        ] {
            status.kind = kind;
            assert!(request_kind(&status.encode().unwrap(), session).is_err());
        }
    }

    #[test]
    fn explorer_child_endpoint_is_bound_to_the_pending_session() {
        let session = SessionId([0x3a; 16]);
        let request = RequestId([1; 16]);
        let reply = child_open_reply(request, Ok(session));
        let (id, tag, payload) = wire::split_header(&reply).unwrap();
        assert_eq!(
            (id, tag, payload),
            (request, selection::PENDING, &session.0[..])
        );
        assert_eq!(
            child_endpoint_name(23, session),
            r"\\.\pipe\Mexasafe.Explorer.0000000000000017.3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a"
        );
    }

    #[test]
    fn app_requirements_needs_a_complete_row_in_the_bound_session() {
        let id = RequestId([1; 16]);
        let session = SessionId([2; 16]);
        let mut frame = wire::header(crate::PROTOCOL_VERSION, id, APP_REQUIREMENTS).to_vec();
        for part in [session.0, [3; 16], [4; 16], [5; 16]] {
            frame.extend(part);
        }
        assert!(matches!(
            request_kind(&frame, session),
            Ok(RequestKind::AppRequirements(request, row))
                if request == id && row.resource == ResourceId([4; 16])
        ));
        assert!(request_kind(&frame, SessionId([9; 16])).is_err());
        assert!(request_kind(&frame[..frame.len() - 1], session).is_err());
        frame[wire::HEADER + 32..wire::HEADER + 48].fill(0);
        assert!(request_kind(&frame, session).is_err());

        let reply = app_requirements_reply(id, VaultId([6; 16]), [7; 16]);
        let (reply_id, tag, payload) = wire::split_header(&reply).unwrap();
        assert_eq!((reply_id, tag), (id, APP_REQUIREMENTS));
        assert_eq!(
            (&payload[..16], &payload[16..]),
            (&[6; 16][..], &[7; 16][..])
        );
    }
}
