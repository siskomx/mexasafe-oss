//! Submit or check an exact file restore or deletion.

use std::time::{Duration, Instant};

use vault_protocol::{
    RequestId,
    broker::{
        Refusal, delete,
        restore::{Request, State},
    },
    windows::{BrokerOpenError, request_machine_delete, request_machine_restore},
};

use crate::setup_requests::request_id;

pub struct Receipt {
    pub ticket: RequestId,
    pub state: State,
}

pub fn exchange(request: Request) -> Result<Receipt, &'static str> {
    let id = request_id()?;
    let ticket = match request {
        Request::Start(_) | Request::StartDeleted(_) => id,
        Request::Status(ticket) | Request::VaultStatus { ticket, .. } => ticket,
    };
    checked_receipt(
        ticket,
        request_machine_restore(id, request, Instant::now() + Duration::from_secs(3)),
        "The Mexasafe service denied the restore or could not find its receipt in this Windows sign-in.",
        match request {
            Request::Start(_) | Request::StartDeleted(_) => {
                "The service could not start the restore request."
            }
            Request::Status(_) | Request::VaultStatus { .. } => {
                "The service could not check the restore receipt."
            }
        },
    )
}

pub fn exchange_delete(request: delete::Request) -> Result<Receipt, &'static str> {
    let id = request_id()?;
    let ticket = match request {
        delete::Request::Start(_) => id,
        delete::Request::Status(ticket) | delete::Request::VaultStatus { ticket, .. } => ticket,
    };
    checked_receipt(
        ticket,
        request_machine_delete(id, request, Instant::now() + Duration::from_secs(3)),
        "The Mexasafe service denied the deletion or could not find its receipt in this Windows sign-in.",
        match request {
            delete::Request::Start(_) => "The service could not start the deletion request.",
            delete::Request::Status(_) | delete::Request::VaultStatus { .. } => {
                "The service could not check the deletion receipt."
            }
        },
    )
}

fn checked_receipt(
    ticket: RequestId,
    outcome: Result<Result<State, Refusal>, BrokerOpenError>,
    denied: &'static str,
    unavailable: &'static str,
) -> Result<Receipt, &'static str> {
    let state = match outcome {
        Ok(Ok(state)) => state,
        Ok(Err(Refusal::Denied)) => return Err(denied),
        Ok(Err(Refusal::Unavailable)) => return Err(unavailable),
        Err(BrokerOpenError::BeforeSubmission(_)) => {
            return Err("Could not contact the Mexasafe service.");
        }
        Err(BrokerOpenError::Unconfirmed(_)) => State::Unconfirmed,
    };
    Ok(Receipt { ticket, state })
}
