//! Exchange local sharing requests with the installed broker.

use std::time::{Duration, Instant};

use vault_protocol::{
    RequestId,
    broker::{
        Refusal,
        share::{Request, State},
    },
    windows::{BrokerOpenError, request_machine_share},
};

use crate::setup_requests::request_id;

pub struct Receipt {
    pub ticket: RequestId,
    pub state: State,
}

pub fn exchange(request: Request) -> Result<Receipt, &'static str> {
    let id = request_id()?;
    let ticket = match request {
        Request::Start(_)
        | Request::Remove(_)
        | Request::RemoveHosted(_)
        | Request::ReinstateHosted(_)
        | Request::OfferProtected(_)
        | Request::RevokeProtected(_) => id,
        Request::Join(ticket) | Request::Status(ticket) => ticket,
    };
    let state = match request_machine_share(id, request, Instant::now() + Duration::from_secs(3)) {
        Ok(Ok(State::Invited(received) | State::Pending(received))) if received != ticket => {
            State::Unconfirmed
        }
        Ok(Ok(state)) => state,
        Ok(Err(Refusal::Denied)) => return Err("The Mexasafe service denied the sharing request."),
        Ok(Err(Refusal::Unavailable)) => return Err("Local sharing is temporarily unavailable."),
        Err(BrokerOpenError::BeforeSubmission(_)) => {
            return Err("Could not contact the Mexasafe service.");
        }
        Err(BrokerOpenError::Unconfirmed(_)) => State::Unconfirmed,
    };
    Ok(Receipt { ticket, state })
}
