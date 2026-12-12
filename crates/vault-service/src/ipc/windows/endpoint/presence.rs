//! One-shot administrative transport for a broker-selected FIDO HID handle.

use std::{
    io,
    os::windows::io::{AsHandle, AsRawHandle, FromRawHandle, OwnedHandle},
    thread,
    time::{Duration, Instant},
};

use vault_protocol::{
    RequestId,
    windows::{presence_helper_installation, presence_helper_pipe, send_presence_device},
};
use windows_sys::Win32::{
    Foundation::{DUPLICATE_SAME_ACCESS, DuplicateHandle, HANDLE},
    Security::{Authorization::SE_KERNEL_OBJECT, TOKEN_QUERY, TokenElevation, TokenSessionId},
    Storage::FileSystem::WRITE_DAC,
    System::{
        Pipes::GetNamedPipeClientProcessId,
        Threading::{
            GetCurrentProcess, GetCurrentProcessId, OpenProcess, PROCESS_ALL_ACCESS,
            PROCESS_DUP_HANDLE, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
        },
    },
};

use super::{Descriptor, Error, PIPE_CLIENT_ACCESS, Pipe};
use crate::{
    auth::presence::windows::open_helper_handle,
    ipc::windows::{
        LaunchIdentity, SidClass, capture_message_token, fixed_token_info, process_token, read_sid,
        require_live, service_user_sid, token_logon,
    },
    windows_security::pin_application_image,
};

const HELPER_QUERY: u32 =
    PROCESS_DUP_HANDLE | PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE;

pub(crate) fn receive_device(
    ticket: RequestId,
    caller: &LaunchIdentity,
    instance: &str,
    deadline: Instant,
    cancelled: &dyn Fn() -> bool,
) -> Result<OwnedHandle, Error> {
    let peer_error = |error| Error::Dispatch(super::DispatchError::Peer(error));
    let owner = service_user_sid().map_err(peer_error)?;
    let descriptor = Descriptor::parse(&format!(
        "O:{owner}D:P(A;;GA;;;{owner})(A;;{PIPE_CLIENT_ACCESS:#010x};;;BA)S:(ML;;NW;;;HI)"
    ))
    .map_err(Error::Io)?;
    let mut pipe = Pipe::create(&presence_helper_pipe(ticket), &descriptor, 1024)?;
    let current = || !cancelled() && Instant::now() < deadline;
    let wait = || thread::sleep(Duration::from_millis(20));
    let read = |pipe: &mut Pipe, frame: &mut [u8]| {
        while current() {
            if pipe.try_connect()?
                && let Some(used) = pipe.try_read(frame)?
            {
                return Ok(used);
            }
            wait();
        }
        Err(Error::Deadline)
    };
    let write = |frame: &[u8], pipe: &Pipe| {
        while current() {
            if pipe.try_write(frame)? {
                return Ok(());
            }
            wait();
        }
        Err(Error::Deadline)
    };
    let denied = || Error::InvalidInitialRequest;
    let verify_token = |token: &OwnedHandle| -> Result<u64, Error> {
        if !caller.matches_user(&read_sid(token.as_handle(), SidClass::User).map_err(peer_error)?)
            || fixed_token_info::<u32>(token, TokenElevation).map_err(peer_error)? != 1
            || fixed_token_info::<u32>(token, TokenSessionId).map_err(peer_error)?
                != caller.execution().windows_session
        {
            return Err(denied());
        }
        token_logon(token).map_err(peer_error)
    };
    let mut hello = [0];
    if read(&mut pipe, &mut hello)? != 1 || hello != [1] {
        return Err(denied());
    }
    let source =
        || capture_message_token(pipe.handle.as_raw_handle(), TOKEN_QUERY).map_err(peer_error);
    let logon = verify_token(&source()?)?;
    let mut pid = 0;
    // SAFETY: the pipe is owned and pid is writable.
    if unsafe { GetNamedPipeClientProcessId(pipe.handle.as_raw_handle(), &mut pid) } == 0 {
        return Err(super::last_error());
    }
    // SAFETY: use only the PID supplied by the local named pipe kernel query.
    let process = own(unsafe { OpenProcess(HELPER_QUERY, 0, pid) }).map_err(Error::Io)?;
    require_live(process.as_raw_handle()).map_err(peer_error)?;
    let image = pin_application_image(&std::env::current_exe().map_err(Error::Io)?, None)
        .map_err(Error::Io)?;
    // Authenticate the elevated token on the messages. Pin the process
    // separately so the offered handle can only come from that helper.
    if !image
        .matches_process(process.as_handle())
        .map_err(Error::Io)?
    {
        return Err(denied());
    }
    write(instance.as_bytes(), &pipe)?;
    let mut raw = [0; 8];
    if read(&mut pipe, &mut raw)? != raw.len()
        || verify_token(
            &capture_message_token(pipe.handle.as_raw_handle(), TOKEN_QUERY).map_err(peer_error)?,
        )? != logon
    {
        return Err(denied());
    }
    let number = usize::try_from(u64::from_le_bytes(raw)).map_err(|_| denied())?;
    if number == 0 || number >= usize::MAX - 15 {
        return Err(denied());
    }
    require_live(process.as_raw_handle()).map_err(peer_error)?;
    let mut handle = std::ptr::null_mut();
    // SAFETY: duplicate from the authenticated, retained helper process only.
    if unsafe {
        DuplicateHandle(
            process.as_raw_handle(),
            number as HANDLE,
            GetCurrentProcess(),
            &mut handle,
            0,
            0,
            DUPLICATE_SAME_ACCESS,
        )
    } == 0
    {
        return Err(super::last_error());
    }
    let device = own(handle).map_err(Error::Io)?;
    write(&[1], &pipe)?;
    Ok(device)
}

/// The elevated entry point grants the service access to this short-lived
/// process and opens only the HID interface selected by the confirmed request.
pub fn run_helper(ticket: RequestId) -> Result<(), io::Error> {
    let deadline = Instant::now() + Duration::from_secs(75);
    let (expected, owner) = presence_helper_installation(deadline)
        .map_err(|error| io::Error::other(format!("{error:?}")))?;
    let image = pin_application_image(&expected, None)?;
    // SAFETY: the current process IDs identify this helper and the first call uses a pseudo handle only for queries.
    let (process, token) = unsafe {
        (
            own(OpenProcess(WRITE_DAC, 0, GetCurrentProcessId()))?,
            process_token(GetCurrentProcess())
                .map_err(|error| io::Error::other(format!("{error:?}")))?,
        )
    };
    let current =
        own(unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, GetCurrentProcessId()) })?;
    if fixed_token_info::<u32>(&token, TokenElevation).ok() != Some(1)
        || !image.matches_process(current.as_handle())?
    {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Descriptor::parse(&format!("D:P(A;;{PROCESS_ALL_ACCESS:#010x};;;BA)(A;;{PROCESS_ALL_ACCESS:#010x};;;SY)(A;;{HELPER_QUERY:#010x};;;{owner})(A;;RC;;;OW)"))?
        .apply_protected_dacl(process.as_handle(), SE_KERNEL_OBJECT)?;
    send_presence_device(ticket, deadline, |instance| {
        open_helper_handle(instance, deadline).map_err(|error| {
            vault_protocol::windows::Error::Io(io::Error::other(format!(
                "Could not open the selected FIDO interface: {error:?}"
            )))
        })
    })
    .map_err(|error| io::Error::other(format!("{error:?}")))
}

fn own(raw: HANDLE) -> io::Result<OwnedHandle> {
    if raw.is_null() || raw as usize == usize::MAX {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: these calls return a newly owned, non-inherited handle.
    Ok(unsafe { OwnedHandle::from_raw_handle(raw) })
}
