//! Private local channel for the signed-in desktop helper.

use std::{
    io,
    os::windows::io::{AsHandle, AsRawHandle, BorrowedHandle, OwnedHandle},
    thread,
    time::{Duration, Instant},
};

use vault_protocol::windows::companion::{
    DESKTOP_HELPER_OPEN, DESKTOP_HELPER_READY, MAX_DESKTOP_LAUNCH_BYTES, desktop_helper_endpoint,
};
use windows_sys::Win32::{
    Foundation::CompareObjectHandles,
    Security::TOKEN_QUERY,
    System::{
        Pipes::GetNamedPipeClientProcessId,
        Threading::{
            GetProcessId, OpenProcess, PROCESS_DUP_HANDLE, PROCESS_QUERY_LIMITED_INFORMATION,
            PROCESS_SYNCHRONIZE, TerminateProcess,
        },
    },
};

use super::{Descriptor, Pipe, companion::send_process_handles};
use crate::ipc::windows::{capture_message_token, own_token, require_live, token_user_sid};

const LOCAL_SYSTEM: &str = "S-1-5-18";
const POLL: Duration = Duration::from_millis(20);
pub(crate) const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);

pub(crate) struct DesktopHelperListener(Pipe);

pub(crate) struct DesktopWorkspaceProcess(OwnedHandle);

impl AsHandle for DesktopWorkspaceProcess {
    fn as_handle(&self) -> BorrowedHandle<'_> {
        self.0.as_handle()
    }
}

impl Drop for DesktopWorkspaceProcess {
    fn drop(&mut self) {
        // SAFETY: this is the exact child from the authenticated launch.
        unsafe { TerminateProcess(self.0.as_raw_handle(), 1) };
    }
}

impl DesktopHelperListener {
    pub(crate) fn create(ticket: [u8; 16]) -> io::Result<Self> {
        let name = desktop_helper_endpoint(ticket).ok_or(io::ErrorKind::InvalidInput)?;
        let descriptor = Descriptor::parse("O:SYD:P(A;;GA;;;SY)")?;
        Pipe::create(&name, &descriptor, MAX_DESKTOP_LAUNCH_BYTES as u32)
            .map(Self)
            .map_err(native)
    }

    pub(crate) fn poll_launch(
        &self,
        runtime: BorrowedHandle<'_>,
        launch: impl FnOnce(&[u8], BorrowedHandle<'_>) -> io::Result<(OwnedHandle, OwnedHandle)>,
    ) -> io::Result<Option<DesktopWorkspaceProcess>> {
        let mut frame = zeroize::Zeroizing::new([0; MAX_DESKTOP_LAUNCH_BYTES]);
        let Some(used) = self.0.try_read(frame.as_mut()).map_err(native)? else {
            return Ok(None);
        };
        self.require_runtime_peer(runtime)?;
        let runtime = duplicate_access(runtime)?;
        let deadline = Instant::now() + CONNECT_TIMEOUT;
        let (process, thread) = launch(&frame[..used], runtime.as_handle())?;
        let process = DesktopWorkspaceProcess(process);
        require_live(runtime.as_raw_handle()).map_err(native)?;
        send_process_handles(
            &self.0,
            &runtime,
            process.0.as_handle(),
            thread.as_handle(),
            deadline,
        )?;
        Ok(Some(process))
    }

    pub(crate) fn authenticate(
        &mut self,
        runtime: BorrowedHandle<'_>,
        stopped: impl Fn() -> io::Result<bool>,
    ) -> io::Result<()> {
        let deadline = Instant::now() + CONNECT_TIMEOUT;
        let mut frame = [0; DESKTOP_HELPER_OPEN.len()];
        loop {
            if stopped()? {
                return Err(io::ErrorKind::Interrupted.into());
            }
            require_live(runtime.as_raw_handle()).map_err(native)?;
            if Instant::now() >= deadline {
                return Err(io::ErrorKind::TimedOut.into());
            }
            if self.0.try_connect().map_err(native)?
                && let Some(used) = self.0.try_read(&mut frame).map_err(native)?
            {
                if &frame[..used] != DESKTOP_HELPER_OPEN {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                self.require_runtime_peer(runtime)?;
                if !self.0.try_write(DESKTOP_HELPER_READY).map_err(native)? {
                    return Err(io::ErrorKind::WouldBlock.into());
                }
                return Ok(());
            }
            thread::sleep(POLL);
        }
    }

    fn require_runtime_peer(&self, runtime: BorrowedHandle<'_>) -> io::Result<()> {
        require_live(runtime.as_raw_handle()).map_err(native)?;
        let mut client_pid = 0;
        // SAFETY: the connected pipe, retained process and PID output are live.
        let matches = unsafe {
            GetNamedPipeClientProcessId(self.0.handle.as_raw_handle(), &mut client_pid) != 0
                && client_pid != 0
                && client_pid == GetProcessId(runtime.as_raw_handle())
        };
        let token =
            capture_message_token(self.0.handle.as_raw_handle(), TOKEN_QUERY).map_err(native)?;
        if !matches || token_user_sid(token.as_handle()).map_err(native)? != LOCAL_SYSTEM {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        require_live(runtime.as_raw_handle()).map_err(native)
    }
}

fn duplicate_access(runtime: BorrowedHandle<'_>) -> io::Result<OwnedHandle> {
    require_live(runtime.as_raw_handle()).map_err(native)?;
    // SAFETY: the original runtime handle is live; the reopened handle is compared below.
    let duplicate = own_token(unsafe {
        OpenProcess(
            PROCESS_DUP_HANDLE | PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
            0,
            GetProcessId(runtime.as_raw_handle()),
        )
    })?;
    // SAFETY: both handles are live and the comparison checks the exact process object.
    if unsafe { CompareObjectHandles(runtime.as_raw_handle(), duplicate.as_raw_handle()) } == 0 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    require_live(duplicate.as_raw_handle()).map_err(native)?;
    Ok(duplicate)
}

fn native(error: impl std::fmt::Debug) -> io::Error {
    io::Error::other(format!("{error:?}"))
}
