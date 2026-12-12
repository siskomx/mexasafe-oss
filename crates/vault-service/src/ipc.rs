//! Dispatch after the adapter authenticates the endpoint and establishes a
//! fresh caller identity. Passing a frame alone supplies no caller authority.

use vault_core::policy::Grant;
use vault_protocol::{Command, ErrorCode, Request, Response, Success, wire};

#[cfg(windows)]
#[allow(unsafe_code)]
pub mod windows;

use crate::sessions::{AuthoritySnapshot, Check, ExecutionIdentity, Session, State};

/// A current service snapshot for the addressed session and caller.
pub struct Context<'a> {
    pub caller: ExecutionIdentity,
    pub pending_execution: Option<ExecutionIdentity>,
    pub now: u64,
    pub policy_revision: u64,
    pub revocation_generation: u64,
    pub grants: &'a [Grant],
}

/// The coordinator supplies the addressed session and serializes this call
/// with changes to policy, session state, and durable publication.
pub fn dispatch_frame(
    frame: &[u8],
    session: Option<&mut Session>,
    context: Context<'_>,
) -> Result<[u8; wire::RESPONSE_BYTES], wire::DecodeError> {
    let request = wire::decode_request(frame)?;
    Ok(dispatch(request, session, context))
}

pub(crate) fn dispatch(
    request: Request,
    session: Option<&mut Session>,
    context: Context<'_>,
) -> [u8; wire::RESPONSE_BYTES] {
    let outcome = match request.command {
        Command::Status => Ok(Success::ServiceResponding),
        Command::SessionStatus { session: id } => session
            .filter(|session| session.id() == id)
            .ok_or(ErrorCode::AccessDenied)
            .and_then(|session| match session.state() {
                State::Authenticating if context.pending_execution == Some(context.caller) => {
                    Ok(Success::AwaitingApproval)
                }
                State::Active if session.is_bound_to(context.caller) => session
                    .refresh_authority(AuthoritySnapshot {
                        now: context.now,
                        policy_revision: context.policy_revision,
                        revocation_generation: context.revocation_generation,
                    })
                    .map(|()| Success::SessionActive)
                    .map_err(|_| ErrorCode::AccessDenied),
                _ => Err(ErrorCode::AccessDenied),
            }),
        Command::Lock { session: id } => session
            .filter(|session| session.id() == id)
            .ok_or(ErrorCode::AccessDenied)
            .and_then(|session| {
                session
                    .lock(context.caller)
                    .map_err(|_| ErrorCode::AccessDenied)
            })
            .map(|()| Success::RevocationStarted),
        Command::CheckAccess {
            session: id,
            vault,
            resource,
            operation,
        } => session
            .filter(|session| session.id() == id)
            .ok_or(ErrorCode::AccessDenied)
            .and_then(|session| {
                session
                    .authorize(Check {
                        caller: context.caller,
                        vault,
                        resource,
                        operation,
                        now: context.now,
                        policy_revision: context.policy_revision,
                        revocation_generation: context.revocation_generation,
                        grants: context.grants,
                    })
                    .map_err(|_| ErrorCode::AccessDenied)
            })
            .map(|()| Success::AccessAllowed),
    };
    wire::encode_response(Response {
        id: request.id,
        outcome,
    })
}
