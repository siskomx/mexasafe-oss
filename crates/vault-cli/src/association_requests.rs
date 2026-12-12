//! Bind an enrolled external key to its live Windows HID connection.

use std::{
    thread,
    time::{Duration, Instant},
};
use vault_protocol::{
    VaultId,
    broker::{Association, AssociationState, Refusal},
    windows::{BrokerOpenError, request_machine_association},
};

use crate::setup_requests::request_id;

pub fn monitoring(vault: VaultId) -> Result<bool, &'static str> {
    match request_machine_association(
        request_id()?,
        Association::Presence { vault },
        Instant::now() + Duration::from_secs(3),
    ) {
        Ok(Ok(AssociationState::Monitoring(active))) => Ok(active),
        Ok(Err(Refusal::Denied)) => {
            Err("The status of your security key is not available for this vault.")
        }
        _ => Err("Mexasafe could not check your security key."),
    }
}

pub fn associate(vault: VaultId, instance: &str) -> Result<(), &'static str> {
    associate_inner(Association::Start { vault, instance })
}

pub fn associate_assisted(vault: VaultId, instance: &str) -> Result<(), &'static str> {
    associate_inner(Association::StartAssisted { vault, instance })
}

pub fn associate_replacement(
    vault: VaultId,
    credential: [u8; 16],
    instance: &str,
) -> Result<(), &'static str> {
    associate_inner(Association::StartReplacement {
        vault,
        credential,
        instance,
    })
}

fn associate_inner(command: Association<'_>) -> Result<(), &'static str> {
    let assisted = !matches!(command, Association::Start { .. });
    let ticket = request_id()?;
    let deadline = Instant::now() + Duration::from_secs(if assisted { 100 } else { 40 });
    let next_deadline = || deadline.min(Instant::now() + Duration::from_secs(3));
    let mut reply = request_machine_association(ticket, command, next_deadline());
    let mut launch_helper = assisted;
    while Instant::now() < deadline {
        match reply {
            Ok(Ok(AssociationState::Published)) => return Ok(()),
            Ok(Ok(AssociationState::Failed)) => {
                return Err(
                    "Key association failed. Check the selected security key and its setup.",
                );
            }
            Ok(Ok(AssociationState::Pending(id))) if id == ticket => {
                if launch_helper {
                    start_helper(ticket, next_deadline())?;
                    launch_helper = false;
                }
            }
            Ok(Err(Refusal::Denied)) => {
                return Err("The service denied the association or status request.");
            }
            Ok(Err(Refusal::Unavailable)) => {
                return Err("The service could not start association.");
            }
            Ok(Ok(AssociationState::Pending(_))) => {
                return Err("The service returned an unexpected association ticket.");
            }
            Ok(Ok(AssociationState::Monitoring(_))) => {
                return Err("The service returned an unexpected monitoring status.");
            }
            Err(BrokerOpenError::Unconfirmed(_)) => {}
            Err(BrokerOpenError::BeforeSubmission(_)) => {
                return Err("Could not contact the Mexasafe service.");
            }
        }
        thread::sleep(Duration::from_millis(250));
        reply = request_machine_association(
            request_id()?,
            Association::Status { ticket },
            next_deadline(),
        );
    }
    Err("The service did not confirm key association before the deadline.")
}

#[allow(unsafe_code)]
fn start_helper(ticket: vault_protocol::RequestId, deadline: Instant) -> Result<(), &'static str> {
    use std::{os::windows::ffi::OsStrExt, ptr::null_mut};
    use vault_protocol::windows::presence_helper_installation;
    use windows_sys::{
        Win32::UI::{Shell::ShellExecuteW, WindowsAndMessaging::SW_SHOWNORMAL},
        core::w,
    };

    let (path, _) = presence_helper_installation(deadline)
        .map_err(|_| "Could not verify the installed USB helper.")?;
    let directory = path
        .parent()
        .ok_or("Could not locate the installed USB helper.")?;
    let directory: Vec<u16> = directory.as_os_str().encode_wide().chain([0]).collect();
    let path: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
    let arguments: Vec<u16> = format!("usb-presence-helper {:032x}", u128::from_be_bytes(ticket.0))
        .encode_utf16()
        .chain([0])
        .collect();
    // SAFETY: All strings are terminated and live until the shell returns.
    let result = unsafe {
        ShellExecuteW(
            null_mut(),
            w!("runas"),
            path.as_ptr(),
            arguments.as_ptr(),
            directory.as_ptr(),
            SW_SHOWNORMAL,
        )
    };
    if result as isize <= 32 {
        return Err("The administrator-assisted USB helper could not start.");
    }
    Ok(())
}
