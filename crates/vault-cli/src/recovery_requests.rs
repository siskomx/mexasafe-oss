//! Submit offline recovery and inspect its durable credential state.

use std::{
    thread,
    time::{Duration, Instant},
};

use vault_protocol::{
    RequestId, VaultId,
    broker::{
        Refusal,
        recovery::{ConfirmedStart, Request, State},
    },
    windows::{BrokerOpenError, request_machine_recovery},
};

use crate::{offline_material::OfflineMaterial, setup_requests::request_id};

#[derive(Clone, Copy)]
pub struct Scope {
    pub vault: VaultId,
    pub lost: [u8; 16],
}

pub fn replace(
    scope: Scope,
    material: OfflineMaterial,
    on_pending: impl FnOnce(),
) -> Result<State, &'static str> {
    let OfflineMaterial {
        package,
        unlock_key,
    } = material;
    submit(
        move |ticket, deadline| {
            let request = Request::ConfirmedStart(ConfirmedStart {
                vault: scope.vault,
                lost: scope.lost,
                package: &package,
                unlock_key: &unlock_key,
            });
            request_machine_recovery(ticket, request, deadline)
        },
        on_pending,
    )
}

pub fn inspect(scope: Scope) -> Result<State, &'static str> {
    submit(
        |ticket, deadline| {
            request_machine_recovery(
                ticket,
                Request::Inspect {
                    vault: scope.vault,
                    lost: scope.lost,
                },
                deadline,
            )
        },
        || {},
    )
}

fn submit(
    initial: impl FnOnce(RequestId, Instant) -> Result<Result<State, Refusal>, BrokerOpenError>,
    on_pending: impl FnOnce(),
) -> Result<State, &'static str> {
    let ticket = request_id()?;
    let deadline = Instant::now() + Duration::from_secs(70);
    let next_deadline = || deadline.min(Instant::now() + Duration::from_secs(3));
    let mut reply = initial(ticket, next_deadline());
    let mut querying = false;
    let mut detailed_status = true;
    let mut on_pending = Some(on_pending);
    while Instant::now() < deadline {
        match reply {
            Ok(Ok(State::Pending(id))) if id == ticket => {
                if let Some(notify) = on_pending.take() {
                    notify();
                }
            }
            Ok(Ok(State::Pending(_))) => break,
            Ok(Ok(state)) => return Ok(state),
            Ok(Err(Refusal::Denied)) if !querying => {
                return Err("The service denied recovery for this credential.");
            }
            Ok(Err(Refusal::Unavailable)) if !querying => {
                return Err("The service could not start recovery.");
            }
            Ok(Err(_)) => break,
            Err(BrokerOpenError::BeforeSubmission(_)) if !querying => {
                return Err("Could not contact the Mexasafe service.");
            }
            Err(_) => {}
        }
        querying = true;
        thread::sleep(Duration::from_millis(250));
        let Ok(id) = request_id() else { break };
        if detailed_status {
            reply = request_machine_recovery(id, Request::DetailedStatus(ticket), next_deadline());
            if !matches!(reply, Err(BrokerOpenError::Unconfirmed(_))) {
                continue;
            }
            // A broker that predates detailed status closes the unrecognized
            // request. Read the original ticket through the legacy command.
            detailed_status = false;
            let Ok(id) = request_id() else { break };
            reply = request_machine_recovery(id, Request::Status(ticket), next_deadline());
        } else {
            reply = request_machine_recovery(id, Request::Status(ticket), next_deadline());
        }
    }
    Ok(State::Unconfirmed)
}
