//! One request on the trusted Filter Manager workspace port.

use std::{
    io,
    mem::size_of,
    os::windows::io::{AsHandle, AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle},
    ptr::{self, addr_of_mut},
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};

use vault_protocol::SessionId;
use windows_sys::{
    Win32::{
        Foundation::{
            DuplicateHandle, ERROR_IO_INCOMPLETE, ERROR_IO_PENDING, INVALID_HANDLE_VALUE,
            WAIT_OBJECT_0, WAIT_TIMEOUT,
        },
        Security::TOKEN_QUERY,
        Storage::InstallableFileSystems::{
            FILTER_MESSAGE_HEADER, FilterConnectCommunicationPort, FilterGetMessage,
            FilterSendMessage,
        },
        System::{
            IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED},
            Threading::{
                CreateEventW, GetCurrentProcess, PROCESS_QUERY_LIMITED_INFORMATION,
                WaitForSingleObject,
            },
            WindowsProgramming::QueryInterruptTime,
        },
    },
    core::w,
};
use zeroize::{Zeroize, Zeroizing};

use super::{
    Coordinator, Origin, WindowsWorkspace,
    frames::{FrameError, MAX_REPLY_BYTES, MAX_REQUEST_BYTES, cleanup_context, request_binding},
    reply_slot::ReplySlot,
};

const CONNECT_BYTES: usize = 56;
const LIFECYCLE_BYTES: usize = 40;
const PROVIDER_HEADER: usize = 32;
const MESSAGE_BYTES: usize =
    size_of::<FILTER_MESSAGE_HEADER>() + PROVIDER_HEADER + MAX_REQUEST_BYTES;
const IO_PENDING: i32 = (0x8007_0000u32 | ERROR_IO_PENDING) as i32;
const POLL: Duration = Duration::from_millis(2);
const IDLE_POLL: Duration = Duration::from_millis(25);
const MAX_KERNEL_BUDGET: u64 = 60 * 10_000_000;
const CANCEL_DRAIN: Duration = Duration::from_millis(250);

#[derive(Debug)]
pub enum Error {
    Io(io::Error),
    Connect(i32),
    Receive(i32),
    Entropy(getrandom::Error),
    InvalidMessage,
    Frame(FrameError),
    Peer(crate::ipc::windows::Error),
    Authority(crate::coordinator::Error),
    Stopped,
}

impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

/// Attach the volume containing a provisioned, synchronous placeholder handle.
/// The caller keeps that volume unexposed until its service worker is ready.
pub fn attach_workspace_volume(
    session: SessionId,
    placeholder: BorrowedHandle<'_>,
    timeout_ms: u32,
) -> Result<(), Error> {
    if !(1..=60_000).contains(&timeout_ms) {
        return Err(Error::InvalidMessage);
    }
    workspace_volume_command(b"MXWA", session, placeholder, timeout_ms)
}

pub(crate) fn lifecycle_available() -> bool {
    connect_port(w!("\\MexasafeWorkspaceLifecycleV1"), &[]).is_ok()
}

/// Fence and detach a workspace after its app and receive worker have stopped.
pub fn detach_workspace_volume(
    session: SessionId,
    placeholder: BorrowedHandle<'_>,
) -> Result<(), Error> {
    workspace_volume_command(b"MXWD", session, placeholder, 0)
}

fn workspace_volume_command(
    magic: &[u8; 4],
    session: SessionId,
    placeholder: BorrowedHandle<'_>,
    timeout_ms: u32,
) -> Result<(), Error> {
    let handle = placeholder.as_raw_handle() as usize as u64;
    if session.0 == [0; 16] || handle == 0 || handle > i64::MAX as u64 {
        return Err(Error::InvalidMessage);
    }
    let mut request = [0; LIFECYCLE_BYTES];
    request[..4].copy_from_slice(magic);
    request[4..6].copy_from_slice(&1u16.to_le_bytes());
    request[8..24].copy_from_slice(&session.0);
    request[24..32].copy_from_slice(&handle.to_le_bytes());
    request[32..36].copy_from_slice(&timeout_ms.to_le_bytes());
    let port = connect_port(w!("\\MexasafeWorkspaceLifecycleV1"), &[])?;
    let mut returned = 0;
    // SAFETY: the port, placeholder handle, and request stay live throughout
    // the synchronous send. The lifecycle command returns status only.
    let status = unsafe {
        FilterSendMessage(
            port.as_raw_handle(),
            request.as_ptr().cast(),
            LIFECYCLE_BYTES as u32,
            ptr::null_mut(),
            0,
            &mut returned,
        )
    };
    if status < 0 {
        return Err(Error::Receive(status));
    }
    if status != 0 || returned != 0 {
        return Err(Error::InvalidMessage);
    }
    Ok(())
}

fn connect_port(name: *const u16, context: &[u8]) -> Result<OwnedHandle, Error> {
    let length = u16::try_from(context.len()).map_err(|_| Error::InvalidMessage)?;
    let address = if context.is_empty() {
        ptr::null()
    } else {
        context.as_ptr().cast()
    };
    let mut raw = ptr::null_mut();
    // SAFETY: callers provide a static terminated port name. The context and
    // result remain valid throughout connect. Options zero selects overlap.
    let status =
        unsafe { FilterConnectCommunicationPort(name, 0, address, length, ptr::null(), &mut raw) };
    if status < 0 {
        return Err(Error::Connect(status));
    }
    if raw.is_null() || raw == INVALID_HANDLE_VALUE {
        return Err(Error::InvalidMessage);
    }
    // SAFETY: successful connect returned an owned, non-inherited port.
    Ok(unsafe { OwnedHandle::from_raw_handle(raw) })
}

impl WindowsWorkspace {
    /// The caller registers the first receive before exposing the workspace
    /// to the approved app. Transport failure ends the workspace instance.
    pub fn serve_filter_port(
        mut self,
        authority: &Coordinator,
        mut registration: RegisteredReply,
        stop: &AtomicBool,
    ) -> Result<(), Error> {
        let target = self.target();
        let mut output = Zeroizing::new(vec![0; MAX_REPLY_BYTES]);
        let result: Result<(), Error> = (|| {
            let execution = self.peer.live_execution().map_err(Error::Peer)?;
            let check = || {
                if stop.load(Ordering::Acquire) {
                    return Err(Error::Stopped);
                }
                authority
                    .authorize_view(execution, target)
                    .map_err(Error::Authority)
            };
            loop {
                check()?;
                registration.dispatch_checked(
                    &mut self,
                    authority,
                    None,
                    &mut output,
                    &check,
                    Some(stop),
                )?;
                check()?;
                registration = RegisteredReply::connect(target.session)?;
            }
        })();
        if self
            .workspace
            .as_ref()
            .is_some_and(super::NamedWorkspace::has_uncheckpointed_changes)
        {
            let _ = authority.report_discarded_workspace_changes(target.session);
        }
        match result {
            Err(Error::Stopped | Error::Authority(crate::coordinator::Error::Denied(_))) => Ok(()),
            Err(error) => {
                if !stop.load(Ordering::Acquire) && !matches!(error, Error::Authority(_)) {
                    let _ = authority.revoke(
                        target.session,
                        crate::sessions::RevokeReason::IsolationFailed,
                    );
                }
                Err(error)
            }
            Ok(()) => Ok(()),
        }
    }
}

/// The installed kernel provider must own the reserved Filter Manager port
/// and authenticate the broker on connect. Each registration handles one
/// request and owns the reply mapping until consumption or teardown.
pub struct RegisteredReply {
    port: OwnedHandle,
    slot: ReplySlot,
    session: SessionId,
    request: [u8; 16],
}

impl RegisteredReply {
    pub fn connect(session: SessionId) -> Result<Self, Error> {
        let mut request = [0; 16];
        getrandom::fill(&mut request).map_err(Error::Entropy)?;
        let slot = ReplySlot::create(request)?;
        let context = registration(
            session,
            request,
            slot.mapping_handle().as_raw_handle() as usize as u64,
        )?;
        let port = connect_port(w!("\\MexasafeWorkspaceV1"), &context)?;
        Ok(Self {
            port,
            slot,
            session,
            request,
        })
    }

    /// Receive, dispatch and wait for the kernel's acknowledgement outside
    /// the coordinator lock. Failed or uncertain exchanges end this port.
    pub fn dispatch_one(
        self,
        workspace: &mut WindowsWorkspace,
        authority: &Coordinator,
        deadline: Instant,
        output: &mut [u8],
    ) -> Result<(), Error> {
        self.dispatch_checked(
            workspace,
            authority,
            Some(deadline),
            output,
            &|| Ok(()),
            None,
        )
    }

    fn dispatch_checked(
        self,
        workspace: &mut WindowsWorkspace,
        authority: &Coordinator,
        receive_deadline: Option<Instant>,
        output: &mut [u8],
        check: &impl Fn() -> Result<(), Error>,
        stop: Option<&AtomicBool>,
    ) -> Result<(), Error> {
        if self.session != workspace.target().session || output.len() < MAX_REPLY_BYTES {
            return Err(Error::InvalidMessage);
        }
        let mut receive = Receive::new(self.port.as_handle())?;
        let message = receive.run(receive_deadline, |pending| {
            check()?;
            let caller = workspace.peer.live_execution().map_err(Error::Peer)?;
            if let Some(stop) = stop
                && pending.active
            {
                workspace.checkpoint_when_idle(authority, caller, &|| {
                    if stop.load(Ordering::Acquire) {
                        return Err(io::ErrorKind::ConnectionAborted.into());
                    }
                    if !matches!(pending.wait(Duration::ZERO), Ok(false)) {
                        return Err(io::ErrorKind::WouldBlock.into());
                    }
                    Ok(())
                });
            }
            Ok(())
        })?;
        let request = KernelRequest::decode(message, self.session, self.request)?;
        let kernel_deadline = request.deadline;
        let sampled = Instant::now();
        let until_kernel_deadline = remaining_kernel_time(kernel_deadline)?;
        let deadline = receive_deadline.map_or(sampled + until_kernel_deadline, |caller| {
            caller.min(sampled + until_kernel_deadline)
        });
        let check_request = || {
            require_time(deadline)?;
            remaining_kernel_time(kernel_deadline)?;
            if self.slot.canceled() {
                return Err(io::ErrorKind::ConnectionAborted.into());
            }
            Ok(())
        };
        if request.process == 0 {
            check_request()?;
            workspace
                .cleanup_to_reply_slot(request.frame, &self.slot)
                .map_err(Error::Frame)?;
        } else {
            // The provider retains its source handles until this port is closed.
            // The broker obtains independent references before any workspace I/O.
            let process = duplicate_local(request.process, PROCESS_QUERY_LIMITED_INFORMATION)?;
            let effective_token = duplicate_local(request.token, TOKEN_QUERY)?;
            check_request()?;
            workspace
                .dispatch_to_reply_slot(
                    authority,
                    Origin {
                        process: process.as_handle(),
                        effective_token: effective_token.as_handle(),
                    },
                    request.frame,
                    output,
                    &self.slot,
                    &check_request,
                )
                .map_err(Error::Frame)?;
        }
        let acknowledged_version = if request.process == 0 {
            None
        } else {
            workspace.acknowledged_version.take()
        };
        drop(receive);
        while !self.slot.consumed() {
            check()?;
            check_request()?;
            std::thread::sleep(deadline.saturating_duration_since(Instant::now()).min(POLL));
        }
        if let Some((caller, version)) = acknowledged_version {
            check()?;
            workspace
                .acknowledge_delivery(authority, caller, version)
                .map_err(Error::Authority)?;
            workspace.delivered = true;
        }
        Ok(())
    }
}

fn registration(
    session: SessionId,
    request: [u8; 16],
    mapping: u64,
) -> Result<[u8; CONNECT_BYTES], Error> {
    if session.0 == [0; 16] || request == [0; 16] || mapping == 0 {
        return Err(Error::InvalidMessage);
    }
    let mut context = [0; CONNECT_BYTES];
    context[..4].copy_from_slice(b"MXKC");
    context[4..6].copy_from_slice(&1u16.to_le_bytes());
    context[8..24].copy_from_slice(&session.0);
    context[24..40].copy_from_slice(&request);
    context[40..48].copy_from_slice(&mapping.to_le_bytes());
    context[48..52].copy_from_slice(&(super::reply_slot::MAPPING_BYTES as u32).to_le_bytes());
    Ok(context)
}

struct KernelRequest<'a> {
    process: usize,
    token: usize,
    deadline: u64,
    frame: &'a [u8],
}

impl<'a> KernelRequest<'a> {
    fn decode(message: &'a [u8], session: SessionId, request: [u8; 16]) -> Result<Self, Error> {
        let (header, frame) = message
            .split_first_chunk::<PROVIDER_HEADER>()
            .ok_or(Error::InvalidMessage)?;
        if &header[..4] != b"MXKP" || header[4..8] != [2, 0, 0, 0] {
            return Err(Error::InvalidMessage);
        }
        if request_binding(frame).map_err(Error::Frame)? != (session, request) {
            return Err(Error::InvalidMessage);
        }
        let deadline = u64::from_le_bytes(header[24..32].try_into().expect("sized deadline"));
        if deadline == 0 {
            return Err(Error::InvalidMessage);
        }
        if cleanup_context(frame).map_err(Error::Frame)?.is_some() {
            if header[8..24] != [0; 16] {
                return Err(Error::InvalidMessage);
            }
            return Ok(Self {
                process: 0,
                token: 0,
                deadline,
                frame,
            });
        }
        let process = handle_number(header[8..16].try_into().expect("sized process handle"))?;
        let token = handle_number(header[16..24].try_into().expect("sized token handle"))?;
        if process == token {
            return Err(Error::InvalidMessage);
        }
        Ok(Self {
            process,
            token,
            deadline,
            frame,
        })
    }
}

fn handle_number(bytes: [u8; 8]) -> Result<usize, Error> {
    let value = usize::try_from(u64::from_le_bytes(bytes)).map_err(|_| Error::InvalidMessage)?;
    if value == 0 || value > isize::MAX as usize {
        return Err(Error::InvalidMessage);
    }
    Ok(value)
}

fn duplicate_local(number: usize, access: u32) -> Result<OwnedHandle, Error> {
    let mut handle = ptr::null_mut();
    // SAFETY: the signed provider holds the original in this process until
    // teardown and Windows checks the source handle and requested rights.
    let duplicated = unsafe {
        let current = GetCurrentProcess();
        DuplicateHandle(current, number as _, current, &mut handle, access, 0, 0)
    };
    if duplicated == 0 {
        return Err(io::Error::last_os_error().into());
    }
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return Err(Error::InvalidMessage);
    }
    // SAFETY: successful duplication returned an independently owned handle.
    Ok(unsafe { OwnedHandle::from_raw_handle(handle) })
}

#[repr(C)]
struct Message {
    header: FILTER_MESSAGE_HEADER,
    bytes: [u8; PROVIDER_HEADER + MAX_REQUEST_BYTES],
}

struct Pending {
    overlapped: OVERLAPPED,
    message: Message,
}

struct Receive<'a> {
    port: BorrowedHandle<'a>,
    event: OwnedHandle,
    pending: *mut Pending,
    active: bool,
}

impl<'a> Receive<'a> {
    fn new(port: BorrowedHandle<'a>) -> Result<Self, Error> {
        // SAFETY: create a private non-inheritable manual-reset event.
        let raw = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
        if raw.is_null() {
            return Err(io::Error::last_os_error().into());
        }
        // SAFETY: Windows transferred the fresh event.
        let event = unsafe { OwnedHandle::from_raw_handle(raw) };
        let pending = Box::into_raw(Box::new(Pending {
            overlapped: OVERLAPPED {
                hEvent: raw,
                ..Default::default()
            },
            message: Message {
                header: FILTER_MESSAGE_HEADER::default(),
                bytes: [0; PROVIDER_HEADER + MAX_REQUEST_BYTES],
            },
        }));
        Ok(Self {
            port,
            event,
            pending,
            active: false,
        })
    }

    fn run(
        &mut self,
        deadline: Option<Instant>,
        mut check: impl FnMut(&Self) -> Result<(), Error>,
    ) -> Result<&[u8], Error> {
        check(self)?;
        if let Some(deadline) = deadline {
            require_time(deadline)?;
        }
        self.active = true;
        // SAFETY: both pointers are stable until completion. Drop drains
        // unfinished I/O and Rust borrows the message only after completion.
        let status = unsafe {
            FilterGetMessage(
                self.port.as_raw_handle(),
                addr_of_mut!((*self.pending).message.header),
                MESSAGE_BYTES as u32,
                addr_of_mut!((*self.pending).overlapped),
            )
        };
        if status < 0 && status != IO_PENDING {
            self.active = false;
            return Err(Error::Receive(status));
        }
        let count = loop {
            check(self)?;
            if let Some(count) = self.complete()? {
                break count;
            }
            let delay = match deadline {
                Some(deadline) => {
                    require_time(deadline)?;
                    deadline.saturating_duration_since(Instant::now()).min(POLL)
                }
                None => IDLE_POLL,
            };
            self.wait(delay)?;
        };
        if let Some(deadline) = deadline {
            require_time(deadline)?;
        }
        let length = (count as usize)
            .checked_sub(size_of::<FILTER_MESSAGE_HEADER>())
            .filter(|length| *length <= PROVIDER_HEADER + MAX_REQUEST_BYTES)
            .ok_or(Error::InvalidMessage)?;
        // SAFETY: completed I/O no longer writes this buffer.
        let message = unsafe { &(*self.pending).message };
        if message.header.ReplyLength != 0 {
            return Err(Error::InvalidMessage);
        }
        Ok(&message.bytes[..length])
    }

    fn complete(&mut self) -> Result<Option<u32>, Error> {
        let mut count = 0;
        // SAFETY: the port and stable completion record remain alive.
        let status = unsafe {
            GetOverlappedResult(
                self.port.as_raw_handle(),
                addr_of_mut!((*self.pending).overlapped),
                &mut count,
                0,
            )
        };
        if status != 0 {
            self.active = false;
            return Ok(Some(count));
        }
        let error = io::Error::last_os_error();
        if matches!(error.raw_os_error(), Some(code) if code == ERROR_IO_INCOMPLETE as i32 || code == ERROR_IO_PENDING as i32)
        {
            return Ok(None);
        }
        self.active = false;
        Err(error.into())
    }

    fn wait(&self, time: Duration) -> Result<bool, Error> {
        // SAFETY: the completion event remains live through the short wait.
        match unsafe { WaitForSingleObject(self.event.as_raw_handle(), time.as_millis() as u32) } {
            WAIT_OBJECT_0 => Ok(true),
            WAIT_TIMEOUT => Ok(false),
            _ => Err(io::Error::last_os_error().into()),
        }
    }
}

impl Drop for Receive<'_> {
    fn drop(&mut self) {
        if self.active {
            // SAFETY: cancel only this receive. The allocation remains live
            // until Windows confirms completion.
            unsafe {
                CancelIoEx(
                    self.port.as_raw_handle(),
                    addr_of_mut!((*self.pending).overlapped),
                )
            };
            let end = Instant::now() + CANCEL_DRAIN;
            while self.active {
                let _ = self.complete();
                if self.active
                    && (Instant::now() >= end
                        || self
                            .wait(end.saturating_duration_since(Instant::now()).min(POLL))
                            .is_err())
                {
                    // Follow the service's existing native I/O rule for a
                    // driver that still owns user buffers after cancellation.
                    std::process::abort();
                }
            }
        }
        // SAFETY: the operation completed and the allocation is exclusively ours.
        unsafe { Box::from_raw(self.pending) }
            .message
            .bytes
            .zeroize();
    }
}

fn remaining_kernel_time(deadline: u64) -> io::Result<Duration> {
    let mut now = 0;
    // SAFETY: The output points to a live writable u64. The kernel and
    // user-mode interrupt clocks both count 100 ns units since boot.
    unsafe { QueryInterruptTime(&mut now) };
    let remaining = deadline.saturating_sub(now);
    if remaining == 0 {
        return Err(io::ErrorKind::TimedOut.into());
    }
    if remaining > MAX_KERNEL_BUDGET {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(Duration::from_nanos(remaining * 100))
}

fn require_time(deadline: Instant) -> io::Result<()> {
    if Instant::now() >= deadline {
        Err(io::ErrorKind::TimedOut.into())
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_only_the_registered_request_and_two_local_handle_values() {
        let session = SessionId([1; 16]);
        let request = [2; 16];
        let context = registration(session, request, 24).unwrap();
        assert_eq!(&context[40..48], &24u64.to_le_bytes());
        let mut message = Vec::from(&b"MXKP\x02\0\0\0"[..]);
        message.extend(8u64.to_le_bytes());
        message.extend(12u64.to_le_bytes());
        message.extend(42u64.to_le_bytes());
        message.extend(b"MXFS\x01\0\x05\0");
        message.extend(session.0);
        message.extend(request);
        let parsed = KernelRequest::decode(&message, session, request).unwrap();
        assert_eq!((parsed.process, parsed.token, parsed.deadline), (8, 12, 42));
        assert!(KernelRequest::decode(&message, session, [3; 16]).is_err());
        message[16..24].copy_from_slice(&8u64.to_le_bytes());
        assert!(KernelRequest::decode(&message, session, request).is_err());
    }
}
