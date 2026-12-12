//! Client for policy-authorized initial hardware-key enrollment.

use std::{
    thread,
    time::{Duration, Instant},
};

use vault_protocol::{
    RequestId, VaultId,
    broker::{
        Refusal,
        enrollment::{INITIAL_ENROLLMENT_MS, Request, State},
    },
    windows::{BrokerOpenError, request_machine_enrollment},
};

use crate::setup_requests::request_id;

pub struct Receipt {
    pub ticket: RequestId,
    pub state: State,
}

pub fn enroll(vault: VaultId, on_pending: impl FnOnce()) -> Result<Receipt, &'static str> {
    start(Request::Start(vault), on_pending)
}

pub fn enroll_shared(vault: VaultId) -> Result<Receipt, &'static str> {
    start(Request::StartShared(vault), || {})
}

fn start(request: Request, on_pending: impl FnOnce()) -> Result<Receipt, &'static str> {
    let ticket = request_id()?;
    let deadline = Instant::now() + Duration::from_millis(INITIAL_ENROLLMENT_MS + 10_000);
    let next_deadline = || deadline.min(Instant::now() + Duration::from_secs(3));
    let mut reply = request_machine_enrollment(ticket, request, next_deadline());
    let mut on_pending = Some(on_pending);
    let mut checking = false;
    let state = loop {
        match reply {
            Ok(Ok(State::Pending(id))) if id == ticket => {
                if let Some(notify) = on_pending.take() {
                    notify();
                }
            }
            Ok(Ok(State::Pending(_))) => break State::Unconfirmed,
            Ok(Ok(terminal)) => break terminal,
            Ok(Err(Refusal::Denied)) if !checking => {
                return Err("The service denied key setup for this vault.");
            }
            Ok(Err(Refusal::Unavailable)) if !checking => {
                return Err("The service could not start key setup.");
            }
            Err(BrokerOpenError::BeforeSubmission(_)) if !checking => {
                return Err("Could not contact the Mexasafe service.");
            }
            Ok(Err(Refusal::Denied)) => break State::Unconfirmed,
            _ => {}
        }
        if Instant::now() >= deadline {
            break State::Unconfirmed;
        }
        checking = true;
        thread::sleep(Duration::from_millis(250));
        let Ok(id) = request_id() else {
            break State::Unconfirmed;
        };
        reply = request_machine_enrollment(id, Request::Status(ticket), next_deadline());
    };
    Ok(Receipt { ticket, state })
}

pub fn check(ticket: RequestId) -> Result<Receipt, &'static str> {
    let reply = request_machine_enrollment(
        request_id()?,
        Request::Status(ticket),
        Instant::now() + Duration::from_secs(3),
    );
    let state = match reply {
        Ok(Ok(State::Pending(id))) if id != ticket => State::Unconfirmed,
        Ok(Ok(state)) => state,
        Ok(Err(Refusal::Denied)) => {
            return Err(
                "The Mexasafe service could not find this key setup in your current Windows sign-in.",
            );
        }
        _ => State::Unconfirmed,
    };
    Ok(Receipt { ticket, state })
}
