//! Carry cancellation over a service-created event into a suspended prompt.

use std::{
    fs::File,
    io::{self, Read},
    os::windows::io::{AsHandle, AsRawHandle, FromRawHandle, OwnedHandle},
    ptr::{null, null_mut},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc::RecvTimeoutError,
    },
    thread::{self, JoinHandle},
    time::Duration,
};

use vault_protocol::{
    SessionId,
    bootstrap::{CANCELLATION_BYTES, CANCELLATION_FILE, CancellationRecord},
};
use windows_sys::Win32::{
    Foundation::{DuplicateHandle, WAIT_TIMEOUT},
    Storage::FileSystem::SYNCHRONIZE,
    System::Threading::{
        CreateEventW, EVENT_ALL_ACCESS, GetCurrentProcess, GetProcessId,
        PROCESS_QUERY_LIMITED_INFORMATION, SetEvent, WaitForMultipleObjects,
    },
};

use crate::{
    coordinator::ApprovalCancellation,
    ipc::windows::{endpoint::prompt::Endpoint, service_user_sid},
    isolation::windows::{self, RestrictedProcess, SuspendedProcess},
    windows_security::Descriptor,
};

const RELAY_POLL: Duration = Duration::from_millis(25);

pub struct CancellationRelay {
    session: SessionId,
    event: OwnedHandle,
    stop: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
}

impl CancellationRelay {
    /// Use one relay for one approval and keep it alive through verification.
    pub fn new(approval: ApprovalCancellation) -> io::Result<Self> {
        let session = approval.session();
        Self::from_wait(session, move || {
            approval.wait_timeout(RELAY_POLL) != Err(RecvTimeoutError::Timeout)
        })
    }

    pub(crate) fn for_browse(session: SessionId, canceled: Arc<AtomicBool>) -> io::Result<Self> {
        Self::from_wait(session, move || {
            thread::sleep(RELAY_POLL);
            canceled.load(Ordering::Acquire)
        })
    }

    fn from_wait(
        session: SessionId,
        canceled: impl Fn() -> bool + Send + 'static,
    ) -> io::Result<Self> {
        let event = private_event()?;
        let relay_event = event.try_clone()?;
        let stop = Arc::new(AtomicBool::new(false));
        let relay_stop = Arc::clone(&stop);
        let worker = thread::Builder::new()
            .name("mexasafe-approval-relay".into())
            .spawn(move || {
                while !relay_stop.load(Ordering::Acquire) {
                    if canceled() {
                        signal(&relay_event);
                        break;
                    }
                }
            })?;
        Ok(Self {
            session,
            event,
            stop,
            worker: Some(worker),
        })
    }

    pub fn launch_prompt(
        &self,
        prompt: SuspendedProcess,
    ) -> Result<(RestrictedProcess, Endpoint), windows::Error> {
        prompt.connect_prompt(self.event.as_handle(), self.session)
    }
}

impl Drop for CancellationRelay {
    fn drop(&mut self) {
        signal(&self.event);
        self.stop.store(true, Ordering::Release);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

fn private_event() -> io::Result<OwnedHandle> {
    let owner = service_user_sid().map_err(|_| io::Error::other("could not verify event owner"))?;
    let descriptor = Descriptor::service_owned(&owner, EVENT_ALL_ACCESS)?;
    let attributes = descriptor.attributes();
    // SAFETY: the service-owned descriptor stays live. No name creates an
    // unnamed, non-inheritable event. The caller owns the returned handle.
    let raw = unsafe { CreateEventW(&attributes, 1, 0, null()) };
    if raw.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: Windows transferred the new handle.
    Ok(unsafe { OwnedHandle::from_raw_handle(raw) })
}

fn signal(event: &OwnedHandle) {
    // SAFETY: this is a service-owned handle with modify-state rights.
    if unsafe { SetEvent(event.as_raw_handle()) } == 0 {
        // A signal failure on the owned event must end the service so the
        // original service-process wait can still terminate the prompt.
        std::process::abort();
    }
}

/// The prompt obtains these handles only through its authenticated
/// launcher. The process handle must refer to the original service.
pub struct RemoteCancellation {
    event: OwnedHandle,
    service: OwnedHandle,
}

impl RemoteCancellation {
    /// Read from the service-provisioned working directory before changing
    /// it. Call only in the trusted prompt launched for this approval.
    pub fn from_launch_workspace(expected: SessionId) -> io::Result<Self> {
        let mut bytes = Vec::with_capacity(CANCELLATION_BYTES + 1);
        File::open(CANCELLATION_FILE)?
            .take((CANCELLATION_BYTES + 1) as u64)
            .read_to_end(&mut bytes)?;
        let record = CancellationRecord::decode(&bytes).map_err(|_| io::ErrorKind::InvalidData)?;
        if record.session() != expected {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let (service, event) = record.handles();
        let service = duplicate_local(service, PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE)?;
        // SAFETY: the independently owned handle is live during the query.
        if unsafe { GetProcessId(service.as_raw_handle()) } == 0 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let event = duplicate_local(event, SYNCHRONIZE)?;
        Ok(Self::from_verified_launch(event, service))
    }

    pub fn from_verified_launch(event: OwnedHandle, service: OwnedHandle) -> Self {
        Self { event, service }
    }

    /// End the prompt on cancellation, service exit, or a failed wait.
    pub fn approval_ended(&self, timeout: Duration) -> bool {
        let handles = [self.event.as_raw_handle(), self.service.as_raw_handle()];
        let milliseconds = timeout.as_millis().min(u128::from(u32::MAX - 1)) as u32;
        // SAFETY: both handles and the fixed array stay live for the wait.
        unsafe { WaitForMultipleObjects(2, handles.as_ptr(), 0, milliseconds) != WAIT_TIMEOUT }
    }
}

fn duplicate_local(handle: u64, access: u32) -> io::Result<OwnedHandle> {
    let raw = usize::try_from(handle).map_err(|_| io::ErrorKind::InvalidData)?;
    let mut copy = null_mut();
    // SAFETY: raw is interpreted as a handle in this process's table, never
    // dereferenced or closed. Only the independently owned duplicate is used.
    let ok = unsafe {
        let current = GetCurrentProcess();
        DuplicateHandle(current, raw as _, current, &mut copy, access, 0, 0)
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a successful duplicate transfers a new handle.
    Ok(unsafe { OwnedHandle::from_raw_handle(copy) })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        coordinator::{ApprovalIntent, Coordinator},
        sessions::{ExecutionIdentity, PresenceProfile, RevokeReason},
    };
    use vault_core::policy::{Grant, PrincipalId};
    use vault_protocol::{Operation, ProfileId, ResourceId, VaultId};
    use windows_sys::Win32::Foundation::ERROR_ACCESS_DENIED;

    #[test]
    fn revocation_signals_a_read_only_prompt_event() {
        let principal = PrincipalId([1; 16]);
        let vault = VaultId([2; 16]);
        let resource = ResourceId([3; 16]);
        let execution = ExecutionIdentity {
            principal,
            logon: 1,
            windows_session: 2,
            process_instance: [4; 16],
            profile: ProfileId([5; 16]),
        };
        let coordinator = Coordinator::new(
            [6; 8],
            1,
            vec![Grant {
                principal,
                vault,
                resources: vec![resource],
                operations: vec![Operation::View],
            }],
        );
        let approval = coordinator
            .begin_authentication(
                u64::MAX,
                ApprovalIntent {
                    execution,
                    vault,
                    resources: vec![resource],
                    operations: vec![Operation::View],
                    credential: [7; 16],
                    presence_profile: PresenceProfile::ConnectionMonitored,
                    expires_at: u64::MAX,
                },
            )
            .unwrap();
        let observer = coordinator.watch_approval(approval, execution).unwrap();
        let relay = CancellationRelay::new(observer).unwrap();
        let wait = duplicate_local(relay.event.as_raw_handle().addr() as u64, SYNCHRONIZE).unwrap();
        // SAFETY: the pseudo handle names this running process.
        let service = duplicate_local(
            unsafe { GetCurrentProcess() }.addr() as u64,
            PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE,
        )
        .unwrap();
        // SAFETY: wait is live; the test intentionally requests a denied operation.
        assert_eq!(unsafe { SetEvent(wait.as_raw_handle()) }, 0);
        assert_eq!(
            io::Error::last_os_error().raw_os_error(),
            Some(ERROR_ACCESS_DENIED as i32)
        );
        let prompt = RemoteCancellation::from_verified_launch(wait, service);
        assert!(!prompt.approval_ended(Duration::ZERO));
        coordinator
            .revoke(approval.session, RevokeReason::WorkstationLocked)
            .unwrap();
        assert!(prompt.approval_ended(Duration::from_secs(2)));
    }
}
