//! Admit only processes from the exact native companion logon into its job.

use std::{
    io,
    mem::{offset_of, size_of},
    os::windows::io::{AsHandle, AsRawHandle, BorrowedHandle, OwnedHandle},
    ptr::null_mut,
    slice,
};

use vault_protocol::{ProfileId, windows::companion::JobRequest};
use windows_sys::Win32::{
    Foundation::{
        CompareObjectHandles, DuplicateHandle, ERROR_INVALID_PARAMETER, ERROR_MORE_DATA, FILETIME,
        HANDLE,
    },
    System::{
        JobObjects::{
            AssignProcessToJobObject, IsProcessInJob, JOBOBJECT_BASIC_PROCESS_ID_LIST,
            JobObjectBasicProcessIdList, QueryInformationJobObject,
        },
        RemoteDesktop::{
            WTS_CURRENT_SERVER_HANDLE, WTS_PROCESS_INFOW, WTSEnumerateProcessesW, WTSFreeMemory,
        },
        SystemServices::{JOB_OBJECT_ASSIGN_PROCESS, JOB_OBJECT_QUERY},
        Threading::{
            GetCurrentProcess, GetProcessId, GetProcessTimes, OpenProcess,
            PROCESS_QUERY_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SET_QUOTA,
            PROCESS_SYNCHRONIZE, PROCESS_TERMINATE, TerminateProcess,
        },
    },
};

use super::super::{
    WorkspaceImage, process_exit_code, require_code_policy, require_empty_job,
    require_job_process_limits,
};
use crate::ipc::windows::{
    NativeLogon, own_token, process_is_app_container, process_is_less_privileged_app_container,
    process_package_sid, require_live,
};

const QUERY_PROCESS: u32 = PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE;
const QUERY_ASSIGN_JOB: u32 = JOB_OBJECT_QUERY | JOB_OBJECT_ASSIGN_PROCESS;

#[derive(Clone)]
pub(crate) struct SuccessorPolicy {
    pub(crate) image: WorkspaceImage,
    pub(crate) less_privileged_container: bool,
}

pub(crate) struct Enrollment {
    root: OwnedHandle,
    broker_job: usize,
    approval_only: bool,
    workspace_profile: Option<ProfileId>,
    successor_policy: Option<SuccessorPolicy>,
    successor_package: Option<String>,
    successor: Option<OwnedHandle>,
    successor_confirmed: bool,
}

impl Enrollment {
    pub(crate) fn require_live_application(&self) -> io::Result<()> {
        if self.successor_confirmed {
            let successor = self
                .successor
                .as_ref()
                .ok_or(io::ErrorKind::PermissionDenied)?;
            return require_live(successor.as_raw_handle()).map_err(native);
        }
        require_live(self.root.as_raw_handle()).map_err(native)
    }

    pub(crate) fn confirm_successor(
        &mut self,
        broker: BorrowedHandle<'_>,
        logon: &NativeLogon,
        remote_process: usize,
    ) -> io::Result<()> {
        if self.successor_confirmed
            || process_exit_code(self.root.as_handle()).map_err(native)? != Some(0)
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        self.refresh_successor(broker, logon, 0)?;
        let expected = self
            .successor
            .as_ref()
            .ok_or(io::ErrorKind::PermissionDenied)?;
        let supplied = duplicate(broker, remote_process, QUERY_PROCESS)?;
        // SAFETY: both retained handles stay live and are owned or borrowed for this call.
        if unsafe { CompareObjectHandles(expected.as_raw_handle(), supplied.as_raw_handle()) } == 0
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        require_live(expected.as_raw_handle()).map_err(native)?;
        self.successor_confirmed = true;
        Ok(())
    }

    pub(crate) fn require_root_package(&self, expected: Option<&str>) -> io::Result<()> {
        let root = self.root.as_handle();
        let matches = if let Some(expected) = expected {
            process_package_sid(root).map_err(native)? == expected
        } else {
            !process_is_app_container(root).map_err(native)?
        };
        if !matches {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(())
    }

    pub(crate) fn register(
        broker: BorrowedHandle<'_>,
        request: JobRequest,
        logon: &NativeLogon,
        expected: Option<BorrowedHandle<'_>>,
        successor_policy: Option<SuccessorPolicy>,
        workspace_profile: Option<ProfileId>,
    ) -> io::Result<Self> {
        let root = duplicate(broker, request.process, QUERY_PROCESS)?;
        if let Some(expected) = expected {
            // SAFETY: both borrowed handles remain live through comparison.
            if unsafe { CompareObjectHandles(root.as_raw_handle(), expected.as_raw_handle()) } == 0
            {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
        }
        require_live(root.as_raw_handle()).map_err(native)?;
        let app_container = process_is_app_container(root.as_handle()).map_err(native)?;
        if request.approval_only && (app_container || successor_policy.is_some()) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let successor_package = (app_container && successor_policy.is_some())
            .then(|| process_package_sid(root.as_handle()).map_err(native))
            .transpose()?;
        let mut enrollment = Self {
            root,
            broker_job: request.job,
            approval_only: request.approval_only,
            workspace_profile,
            successor_policy,
            successor_package,
            successor: None,
            successor_confirmed: false,
        };
        enrollment.refresh(broker, logon)?;
        Ok(enrollment)
    }

    pub(crate) fn refresh(
        &mut self,
        broker: BorrowedHandle<'_>,
        logon: &NativeLogon,
    ) -> io::Result<()> {
        self.refresh_with_handoff_check(broker, logon, || {
            visit_logon(logon, ScanMode::Enrollment, |_, process| {
                check_handoff_process(logon, process)
            })
        })
    }

    fn refresh_with_handoff_check(
        &mut self,
        broker: BorrowedHandle<'_>,
        logon: &NativeLogon,
        check_handoff_logon: impl FnOnce() -> io::Result<()>,
    ) -> io::Result<()> {
        require_live(broker.as_raw_handle()).map_err(native)?;
        if let Some(code) = process_exit_code(self.root.as_handle()).map_err(native)? {
            self.refresh_successor(broker, logon, code)?;
            return check_handoff_logon();
        }
        let root = self.root.as_handle();
        require_live(root.as_raw_handle()).map_err(native)?;
        logon
            .require_write_restricted_process(root)
            .map_err(native)?;
        let job = self.verified_job(broker)?;
        let job = job.as_handle();
        visit_logon(logon, ScanMode::Enrollment, |pid, query| {
            if let Err(error) = logon.require_write_restricted_process(query) {
                if let Some(process) = reopen(pid, query, logon, PROCESS_TERMINATE)? {
                    terminate(&process)?;
                    return Err(native(error));
                }
                return Ok(());
            }
            if member(query, job)? {
                return Ok(());
            }
            if process_exit_code(root).map_err(native)?.is_some() {
                return Ok(());
            }
            if self.approval_only {
                if let Some(process) = reopen(pid, query, logon, PROCESS_TERMINATE)? {
                    terminate(&process)?;
                    return Err(io::ErrorKind::PermissionDenied.into());
                }
                return Ok(());
            }
            let Some(process) = reopen(pid, query, logon, PROCESS_SET_QUOTA | PROCESS_TERMINATE)?
            else {
                return Ok(());
            };
            if let Err(error) = logon.require_write_restricted_process(process.as_handle()) {
                if process_exited(process.as_handle())? {
                    return Ok(());
                }
                terminate(&process)?;
                return Err(native(error));
            }
            if process_exit_code(root).map_err(native)?.is_some() {
                return Ok(());
            }
            // SAFETY: the job passed validation with the pinned root and
            // the target is the same process with the verified restricted token.
            if unsafe { AssignProcessToJobObject(job.as_raw_handle(), process.as_raw_handle()) }
                == 0
            {
                let error = last_error("AssignProcessToJobObject");
                if !process_exited(process.as_handle())? && !member(process.as_handle(), job)? {
                    terminate(&process)?;
                    return Err(error);
                }
            } else if process_exit_code(root).map_err(native)?.is_some() {
                terminate(&process)?;
            } else if let Some(profile) = self.workspace_profile {
                record_assignment(profile, root, pid, process.as_handle());
            }
            Ok(())
        })
    }

    fn refresh_successor(
        &mut self,
        broker: BorrowedHandle<'_>,
        logon: &NativeLogon,
        root_exit: u32,
    ) -> io::Result<()> {
        let policy = self
            .successor_policy
            .as_ref()
            .ok_or(io::ErrorKind::BrokenPipe)?;
        if root_exit != 0 {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        let job = self.verified_job(broker)?;
        let (root_created, root_exited) = process_timestamps(self.root.as_handle())?;
        let verify = |process: &OwnedHandle| {
            verify_successor(
                policy,
                logon,
                job.as_handle(),
                process.as_handle(),
                self.successor_package.as_deref(),
                root_created..root_exited,
            )
        };
        if let Some(process) = &self.successor {
            return verify(process);
        }
        for pid in job_process_ids(job.as_handle())? {
            let Ok(process) =
                open_candidate(pid, PROCESS_QUERY_INFORMATION).or_else(|_| open_candidate(pid, 0))
            else {
                continue;
            };
            if verify(&process).is_ok() {
                self.successor = Some(process);
                return Ok(());
            }
        }
        Err(io::ErrorKind::BrokenPipe.into())
    }

    fn verified_job(&self, broker: BorrowedHandle<'_>) -> io::Result<OwnedHandle> {
        // Borrow the verified job for this sweep only. Holding it for the
        // life of the lease would delay kill-on-close if the broker exits.
        let job = duplicate(broker, self.broker_job, QUERY_ASSIGN_JOB)?;
        require_job_process_limits(job.as_handle(), !self.approval_only).map_err(native)?;
        if !member(self.root.as_handle(), job.as_handle())? {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(job)
    }
}

fn record_assignment(
    profile: ProfileId,
    root: BorrowedHandle<'_>,
    pid: u32,
    process: BorrowedHandle<'_>,
) {
    // SAFETY: The broker root remains pinned for this enrollment.
    let root_pid = unsafe { GetProcessId(root.as_raw_handle()) };
    if root_pid != 0
        && pid != 0
        && let (Ok((root_created, 0)), Ok((created, _))) =
            (process_timestamps(root), process_timestamps(process))
        && root_created != 0
        && created != 0
    {
        crate::host::publish_workspace_process_enrolled(
            profile,
            root_pid,
            root_created,
            pid,
            created,
        );
    }
}

fn check_handoff_process(logon: &NativeLogon, process: BorrowedHandle<'_>) -> io::Result<()> {
    match logon.require_write_restricted_process(process) {
        Ok(()) => Ok(()),
        Err(_) if process_exited(process)? => Ok(()),
        Err(error) => Err(native(error)),
    }
}

fn verify_successor(
    policy: &SuccessorPolicy,
    logon: &NativeLogon,
    job: BorrowedHandle<'_>,
    process: BorrowedHandle<'_>,
    package: Option<&str>,
    root_lifetime: std::ops::Range<u64>,
) -> io::Result<()> {
    require_live(process.as_raw_handle()).map_err(native)?;
    let (created, _) = process_timestamps(process)?;
    if !root_lifetime.contains(&created)
        || !member(process, job)?
        || !policy.image.pin.matches_process(process)?
    {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    logon
        .require_write_restricted_process(process)
        .map_err(native)?;
    let package_matches = match package {
        Some(expected) => process_package_sid(process).map_err(native)? == expected,
        None => !process_is_app_container(process).map_err(native)?,
    };
    if !package_matches
        || (policy.less_privileged_container
            && !process_is_less_privileged_app_container(process).map_err(native)?)
    {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    require_code_policy(process, policy.image.code).map_err(native)?;
    require_live(process.as_raw_handle()).map_err(native)
}

pub(crate) fn process_timestamps(process: BorrowedHandle<'_>) -> io::Result<(u64, u64)> {
    let (mut created, mut exited, mut kernel, mut user) = (
        FILETIME::default(),
        FILETIME::default(),
        FILETIME::default(),
        FILETIME::default(),
    );
    // SAFETY: the process handle and four distinct outputs remain valid through the call.
    if unsafe {
        GetProcessTimes(
            process.as_raw_handle(),
            &mut created,
            &mut exited,
            &mut kernel,
            &mut user,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let ticks =
        |time: FILETIME| u64::from(time.dwHighDateTime) << 32 | u64::from(time.dwLowDateTime);
    Ok((ticks(created), ticks(exited)))
}

pub(crate) fn job_process_ids(job: BorrowedHandle<'_>) -> io::Result<Vec<u32>> {
    const HEADER: usize = offset_of!(JOBOBJECT_BASIC_PROCESS_ID_LIST, ProcessIdList);
    const WORD: usize = size_of::<usize>();
    let mut capacity = 16;
    // The job can gain members between sizing and the next query.
    for _ in 0..3 {
        let words = HEADER / WORD + capacity;
        let bytes = u32::try_from(words * WORD).map_err(io::Error::other)?;
        let mut buffer = Vec::<usize>::new();
        buffer.try_reserve_exact(words).map_err(io::Error::other)?;
        buffer.resize(words, 0);
        let list = buffer
            .as_mut_ptr()
            .cast::<JOBOBJECT_BASIC_PROCESS_ID_LIST>();
        // SAFETY: the buffer has the structure's alignment and `bytes` writable bytes.
        let ok = unsafe {
            QueryInformationJobObject(
                job.as_raw_handle(),
                JobObjectBasicProcessIdList,
                list.cast(),
                bytes,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(ERROR_MORE_DATA as i32) {
                return Err(error);
            }
        }
        // SAFETY: the initialized buffer contains both header fields even on a short result.
        let (assigned, returned) = unsafe {
            (
                (*list).NumberOfAssignedProcesses as usize,
                (*list).NumberOfProcessIdsInList as usize,
            )
        };
        if ok != 0 && returned == assigned && returned <= capacity {
            return buffer[HEADER / WORD..HEADER / WORD + returned]
                .iter()
                .map(|&pid| u32::try_from(pid).map_err(io::Error::other))
                .collect();
        }
        capacity = assigned.max(capacity * 2);
    }
    Err(io::Error::from_raw_os_error(ERROR_MORE_DATA as i32))
}

pub(crate) fn borrow_empty_launch_job(
    broker: BorrowedHandle<'_>,
    remote: usize,
    allow_children: bool,
) -> io::Result<OwnedHandle> {
    let job = duplicate(broker, remote, QUERY_ASSIGN_JOB)?;
    require_job_process_limits(job.as_handle(), allow_children).map_err(native)?;
    require_empty_job(job.as_handle()).map_err(native)?;
    Ok(job)
}

pub(crate) fn borrow_workspace_job(
    broker: BorrowedHandle<'_>,
    remote: usize,
    root: BorrowedHandle<'_>,
) -> io::Result<OwnedHandle> {
    let job = duplicate(broker, remote, QUERY_ASSIGN_JOB)?;
    require_job_process_limits(job.as_handle(), true).map_err(native)?;
    require_live(root.as_raw_handle()).map_err(native)?;
    if !member(root, job.as_handle())? {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(job)
}

/// Terminate any remaining process from this exclusively leased logon.
/// Return true only when a subsequent scan finds no live members.
pub(crate) fn logon_drained(logon: &NativeLogon) -> io::Result<bool> {
    let mut found = false;
    visit_logon(logon, ScanMode::Drain, |pid, query| {
        found = true;
        if let Some(process) = reopen(pid, query, logon, PROCESS_TERMINATE)? {
            terminate(&process)?;
        }
        Ok(())
    })?;
    Ok(!found)
}

enum ScanMode {
    Enrollment,
    Drain,
}

fn visit_logon(
    logon: &NativeLogon,
    mode: ScanMode,
    mut visit: impl FnMut(u32, BorrowedHandle<'_>) -> io::Result<()>,
) -> io::Result<()> {
    struct ProcessList(*mut WTS_PROCESS_INFOW);
    impl Drop for ProcessList {
        fn drop(&mut self) {
            // SAFETY: the list was allocated by WTSEnumerateProcessesW.
            unsafe { WTSFreeMemory(self.0.cast()) };
        }
    }
    let mut entries = null_mut();
    let mut count = 0;
    // SAFETY: Windows writes the allocated local process list and its length to the outputs.
    if unsafe { WTSEnumerateProcessesW(WTS_CURRENT_SERVER_HANDLE, 0, 1, &mut entries, &mut count) }
        == 0
    {
        return Err(last_error("WTSEnumerateProcessesW"));
    }
    if entries.is_null() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let entries = ProcessList(entries);
    if count == 0 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut first_error = None;
    // SAFETY: the successful enumeration returned count entries valid until WTSFreeMemory.
    for entry in unsafe { slice::from_raw_parts(entries.0, count as usize) } {
        let pid = entry.ProcessId;
        if pid == 0 || entry.SessionId != logon.session() || entry.pUserSid.is_null() {
            continue;
        }
        // SAFETY: WTS owns the reported token SID for the lifetime of the list.
        if !unsafe { logon.matches_user_sid(entry.pUserSid) } {
            continue;
        }
        let result = (|| {
            let query = match open_candidate(pid, 0) {
                Ok(query) => query,
                Err(error) if error.raw_os_error() == Some(ERROR_INVALID_PARAMETER as i32) => {
                    return Ok(());
                }
                Err(error) => {
                    return Err(io::Error::other(format!(
                        "OpenProcess(companion scan): {error}"
                    )));
                }
            };
            let actual = NativeLogon::for_process(query.as_handle());
            if process_exited(query.as_handle())? {
                return Ok(());
            }
            if actual.map_err(native)? == *logon {
                visit(pid, query.as_handle())?;
            }
            Ok(())
        })();
        if let Err(error) = result {
            if matches!(mode, ScanMode::Enrollment) {
                return Err(error);
            }
            first_error.get_or_insert(error);
        }
    }
    first_error.map_or(Ok(()), Err)
}

fn open_candidate(pid: u32, access: u32) -> io::Result<OwnedHandle> {
    // SAFETY: Windows creates an owned handle for this PID and access mask.
    let process = unsafe { OpenProcess(access | QUERY_PROCESS, 0, pid) };
    if process.is_null() {
        return Err(io::Error::last_os_error());
    }
    own_token(process)
}

fn reopen(
    pid: u32,
    query: BorrowedHandle<'_>,
    logon: &NativeLogon,
    access: u32,
) -> io::Result<Option<OwnedHandle>> {
    let process = match open_candidate(pid, access) {
        Ok(process) => process,
        Err(_) if process_exited(query)? => return Ok(None),
        Err(error) => return Err(io::Error::other(format!("OpenProcess(companion): {error}"))),
    };
    // SAFETY: both kernel objects are held for the comparison.
    if unsafe { CompareObjectHandles(query.as_raw_handle(), process.as_raw_handle()) } == 0
        || process_exited(process.as_handle())?
    {
        return Ok(None);
    }
    let actual = NativeLogon::for_process(process.as_handle());
    if process_exited(process.as_handle())? || actual.map_err(native)? != *logon {
        return Ok(None);
    }
    Ok(Some(process))
}

fn member(process: BorrowedHandle<'_>, job: BorrowedHandle<'_>) -> io::Result<bool> {
    let mut member = 0;
    // SAFETY: the kernel objects remain held and member is writable.
    if unsafe { IsProcessInJob(process.as_raw_handle(), job.as_raw_handle(), &mut member) } == 0 {
        return Err(last_error("IsProcessInJob"));
    }
    Ok(member != 0)
}

fn terminate(process: &OwnedHandle) -> io::Result<()> {
    // SAFETY: the caller supplies a retained process with verified logon ownership.
    if unsafe { TerminateProcess(process.as_raw_handle(), 1) } == 0 {
        let error = last_error("TerminateProcess");
        if !process_exited(process.as_handle())? {
            return Err(error);
        }
    }
    Ok(())
}

fn process_exited(process: BorrowedHandle<'_>) -> io::Result<bool> {
    match require_live(process.as_raw_handle()) {
        Ok(()) => Ok(false),
        Err(crate::ipc::windows::Error::ProcessExited) => Ok(true),
        Err(error) => Err(native(error)),
    }
}

fn duplicate(broker: BorrowedHandle<'_>, remote: usize, access: u32) -> io::Result<OwnedHandle> {
    let mut local = null_mut();
    // SAFETY: the broker process is authenticated and held, the wire value
    // identifies a handle in that process, and only bounded access is copied.
    if unsafe {
        DuplicateHandle(
            broker.as_raw_handle(),
            remote as HANDLE,
            GetCurrentProcess(),
            &mut local,
            access,
            0,
            0,
        )
    } == 0
    {
        return Err(last_error("DuplicateHandle(companion job registration)"));
    }
    own_token(local)
}

fn native(error: impl std::fmt::Debug) -> io::Error {
    io::Error::other(format!("{error:?}"))
}

fn last_error(operation: &str) -> io::Error {
    let error = io::Error::last_os_error();
    io::Error::other(format!("{operation}: {error}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        application_image::CodePolicy,
        ipc::windows::restrict_companion_writes,
        isolation::windows::{Attributes, local_path, private_job, wait_for_process_exit},
        windows_security::pin_application_image,
    };
    use std::{
        path::{Path, PathBuf},
        ptr::null,
        sync::Arc,
        time::Duration,
    };
    use windows_sys::Win32::System::Threading::{
        CREATE_SUSPENDED, CreateProcessAsUserW, EXTENDED_STARTUPINFO_PRESENT, GetCurrentProcessId,
        PROC_THREAD_ATTRIBUTE_JOB_LIST, PROCESS_DUP_HANDLE, PROCESS_INFORMATION, STARTUPINFOEXW,
    };
    use windows_sys::Win32::{
        Security::{TOKEN_ASSIGN_PRIMARY, TOKEN_DUPLICATE, TOKEN_QUERY},
        System::Threading::OpenProcessToken,
    };

    #[test]
    fn a_failed_process_wait_is_not_an_exit() {
        // SAFETY: this opens an owned query and synchronization handle to this process.
        let current =
            own_token(unsafe { OpenProcess(QUERY_PROCESS, 0, GetCurrentProcessId()) }).unwrap();
        assert!(!process_exited(current.as_handle()).unwrap());

        // SAFETY: this opens the running test process without synchronization access.
        let query = own_token(unsafe {
            OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, GetCurrentProcessId())
        })
        .unwrap();
        assert!(process_exited(query.as_handle()).is_err());
    }

    #[test]
    fn a_valid_but_unrelated_job_cannot_be_registered() {
        // SAFETY: this opens query and duplication access to this test process.
        let broker = own_token(unsafe {
            OpenProcess(QUERY_PROCESS | PROCESS_DUP_HANDLE, 0, GetCurrentProcessId())
        })
        .unwrap();
        let root = broker.try_clone().unwrap();
        let unrelated = private_job(true).unwrap();
        let enrollment = Enrollment {
            root,
            broker_job: unrelated.as_raw_handle() as usize,
            approval_only: false,
            workspace_profile: None,
            successor_policy: None,
            successor_package: None,
            successor: None,
            successor_confirmed: false,
        };
        let denied = enrollment.verified_job(broker.as_handle()).unwrap_err();
        assert_eq!(denied.kind(), io::ErrorKind::PermissionDenied);
    }

    #[test]
    fn approval_only_job_requires_the_single_process_limit() {
        let prompt = private_job(false).unwrap();
        let workspace = private_job(true).unwrap();
        assert!(require_job_process_limits(prompt.as_handle(), false).is_ok());
        assert!(require_job_process_limits(workspace.as_handle(), false).is_err());
    }

    #[test]
    fn clean_root_exit_retains_only_the_verified_restricted_successor() {
        let mut token = null_mut();
        // SAFETY: GetCurrentProcess returns a pseudo handle and token is a writable output.
        assert_ne!(
            unsafe {
                OpenProcessToken(
                    GetCurrentProcess(),
                    TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY,
                    &mut token,
                )
            },
            0,
            "{}",
            io::Error::last_os_error()
        );
        let token = own_token(token).unwrap();
        let restricted = restrict_companion_writes(token.as_handle()).unwrap();
        let logon = NativeLogon::from_primary(restricted.as_handle()).unwrap();
        // SAFETY: the test queries and duplicates handles from itself.
        let broker = own_token(unsafe {
            OpenProcess(QUERY_PROCESS | PROCESS_DUP_HANDLE, 0, GetCurrentProcessId())
        })
        .unwrap();
        let job = private_job(true).unwrap();
        let launch_suspended = |path: &Path| {
            let path = local_path(path).unwrap();
            let jobs = [job.as_raw_handle()];
            let mut attributes = Attributes::new(1).unwrap();
            let mut startup = STARTUPINFOEXW::default();
            let mut result = PROCESS_INFORMATION::default();
            // SAFETY: the token, job, paths and attribute storage remain live for the call.
            // The fixture does not resume the synthetic processes.
            let created = unsafe {
                attributes
                    .set(PROC_THREAD_ATTRIBUTE_JOB_LIST, &jobs)
                    .unwrap();
                startup.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
                startup.lpAttributeList = attributes.as_raw();
                CreateProcessAsUserW(
                    restricted.as_raw_handle(),
                    path.as_ptr(),
                    null_mut(),
                    null(),
                    null(),
                    0,
                    CREATE_SUSPENDED | EXTENDED_STARTUPINFO_PRESENT,
                    null(),
                    null(),
                    &startup.StartupInfo,
                    &mut result,
                )
            };
            assert_ne!(created, 0, "{}", io::Error::last_os_error());
            drop(own_token(result.hThread).unwrap());
            own_token(result.hProcess).unwrap()
        };
        let root = launch_suspended(&std::env::current_exe().unwrap());
        let helper_image = PathBuf::from(std::env::var_os("SystemRoot").unwrap())
            .join("System32")
            .join("cmd.exe");
        let helper = launch_suspended(&helper_image);
        let backup = launch_suspended(&helper_image);
        let mut enrollment = Enrollment {
            root,
            broker_job: job.as_raw_handle() as usize,
            approval_only: false,
            workspace_profile: None,
            successor_policy: Some(SuccessorPolicy {
                image: WorkspaceImage {
                    pin: Arc::new(pin_application_image(&helper_image, None).unwrap()),
                    code: CodePolicy::Default,
                    launcher_successor: true,
                },
                less_privileged_container: false,
            }),
            successor_package: None,
            successor: None,
            successor_confirmed: false,
        };
        // SAFETY: the test owns this suspended root and uses zero as the synthetic exit code.
        assert_ne!(
            unsafe { TerminateProcess(enrollment.root.as_raw_handle(), 0) },
            0
        );
        assert!(
            wait_for_process_exit(enrollment.root.as_handle(), Duration::from_secs(5)).unwrap()
        );
        assert!(
            enrollment
                .refresh_successor(broker.as_handle(), &logon, 1)
                .is_err()
        );
        // The test uses exact process handles because its ordinary logon is shared.
        let mut handoff_checked = false;
        assert!(
            enrollment
                .refresh_with_handoff_check(broker.as_handle(), &logon, || {
                    handoff_checked = true;
                    check_handoff_process(&logon, broker.as_handle())
                })
                .is_err()
        );
        assert!(handoff_checked);
        enrollment
            .refresh_with_handoff_check(broker.as_handle(), &logon, || {
                check_handoff_process(&logon, helper.as_handle())
            })
            .unwrap();
        let successor = enrollment.successor.as_ref().unwrap();
        // SAFETY: the selected process and both fixture candidates are retained handles.
        let selected = if unsafe {
            CompareObjectHandles(successor.as_raw_handle(), helper.as_raw_handle()) != 0
        } {
            &helper
        } else {
            // SAFETY: both handles remain owned and live for this comparison.
            assert_ne!(
                unsafe { CompareObjectHandles(successor.as_raw_handle(), backup.as_raw_handle()) },
                0
            );
            &backup
        };
        assert!(enrollment.require_live_application().is_err());
        let other = if std::ptr::eq(selected, &helper) {
            &backup
        } else {
            &helper
        };
        assert!(
            enrollment
                .confirm_successor(broker.as_handle(), &logon, other.as_raw_handle() as usize)
                .is_err()
        );
        enrollment
            .confirm_successor(
                broker.as_handle(),
                &logon,
                selected.as_raw_handle() as usize,
            )
            .unwrap();
        assert!(enrollment.require_live_application().is_ok());
        assert!(
            enrollment
                .confirm_successor(
                    broker.as_handle(),
                    &logon,
                    selected.as_raw_handle() as usize
                )
                .is_err()
        );
        // SAFETY: the selected process is one of the two suspended fixture helpers above.
        assert_ne!(unsafe { TerminateProcess(selected.as_raw_handle(), 0) }, 0);
        assert!(wait_for_process_exit(selected.as_handle(), Duration::from_secs(5)).unwrap());
        assert!(enrollment.require_live_application().is_err());
        assert!(
            enrollment
                .refresh_with_handoff_check(broker.as_handle(), &logon, || {
                    panic!("a dead successor must be rejected before scanning the logon")
                })
                .is_err()
        );
    }
}
