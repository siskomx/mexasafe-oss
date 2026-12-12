//! Caller admission shared by the native workspace providers.

use std::{
    io,
    os::windows::io::{AsHandle, AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle},
    sync::Weak,
};

use windows_sys::Win32::{
    Foundation::FILETIME,
    System::{
        JobObjects::IsProcessInJob,
        SystemInformation::GetSystemTimePreciseAsFileTime,
        Threading::{
            OpenProcess, PROCESS_QUERY_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION,
            PROCESS_SYNCHRONIZE,
        },
    },
};

use crate::{
    application_image::CodePolicy,
    ipc::windows::{BoundPeer, Error},
    isolation::windows::{
        Error as IsolationError, WorkspaceImage,
        companion::jobs::{job_process_ids, process_timestamps},
        require_code_policy,
    },
};

/// The native mount must not keep the kill-on-close job alive after shutdown.
pub(crate) struct JobAdmission {
    job: Weak<OwnedHandle>,
    image: WorkspaceImage,
    helpers: Vec<WorkspaceImage>,
    created: u64,
}

impl JobAdmission {
    pub(crate) fn pin(
        job: Weak<OwnedHandle>,
        process: BorrowedHandle<'_>,
        image: WorkspaceImage,
        helpers: Vec<WorkspaceImage>,
    ) -> Result<Self, Error> {
        if !image.pin.matches_process(process).map_err(Error::Windows)? {
            return Err(Error::WrongPeer);
        }
        Ok(Self {
            job,
            image,
            helpers,
            created: process_creation_time(process)?,
        })
    }

    /// The caller must pass the same retained process object used at bind.
    pub(crate) fn verify(
        &self,
        process: BorrowedHandle<'_>,
        request_arrival: u64,
    ) -> Result<(), Error> {
        require_created_before(self.created, request_arrival)?;
        self.require_membership(process)
    }

    pub(crate) fn pin_requester(
        &self,
        pid: u32,
        request_arrival: u64,
    ) -> Result<OwnedHandle, Error> {
        self.pin_matching_process(
            pid,
            request_arrival,
            std::iter::once(&self.image).chain(&self.helpers),
        )
    }

    pub(crate) fn pin_successor(&self, peer: &BoundPeer) -> Result<Option<OwnedHandle>, Error> {
        let Some(image) = self.helpers.iter().find(|image| image.launcher_successor) else {
            return Ok(None);
        };
        let job = self.job.upgrade().ok_or(Error::ProcessExited)?;
        let snapshot_started = request_arrival();
        let mut failure = Error::WrongPeer;
        for pid in job_process_ids(job.as_handle()).map_err(Error::Windows)? {
            let candidate = peer
                .query_workspace_process(|| {
                    self.pin_matching_process(pid, snapshot_started, std::iter::once(image))
                })
                .and_then(|process| {
                    if process_creation_time(process.as_handle())? <= self.created {
                        return Err(Error::WrongPeer);
                    }
                    peer.verify_job_process(process.as_handle(), None)?;
                    Ok(process)
                });
            match candidate {
                Ok(process) => return Ok(Some(process)),
                Err(error @ Error::Windows(_)) if !matches!(failure, Error::Windows(_)) => {
                    failure = error;
                }
                Err(_) => {}
            }
        }
        Err(failure)
    }

    pub(crate) fn pin_successor_requester(
        &self,
        pid: u32,
        request_arrival: u64,
    ) -> Result<OwnedHandle, Error> {
        let image = self
            .helpers
            .iter()
            .find(|image| image.launcher_successor)
            .ok_or(Error::WrongPeer)?;
        self.pin_matching_process(pid, request_arrival, std::iter::once(image))
    }

    fn pin_matching_process<'a>(
        &self,
        pid: u32,
        request_arrival: u64,
        images: impl Iterator<Item = &'a WorkspaceImage> + Clone,
    ) -> Result<OwnedHandle, Error> {
        if pid == 0 {
            return Err(Error::WrongPeer);
        }
        let query_code = images
            .clone()
            .any(|image| image.code != CodePolicy::Default);
        #[allow(unsafe_code)]
        // SAFETY: the nonzero PID came from the provider callback.
        let handle = unsafe {
            let mut handle = std::ptr::null_mut();
            if query_code {
                handle = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_SYNCHRONIZE, 0, pid);
            }
            if handle.is_null() {
                handle = OpenProcess(
                    PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
                    0,
                    pid,
                );
            }
            handle
        };
        if handle.is_null() {
            return Err(Error::Windows(io::Error::last_os_error()));
        }
        #[allow(unsafe_code)]
        // SAFETY: OpenProcess returned a non-inheritable owned process handle.
        let process = unsafe { OwnedHandle::from_raw_handle(handle) };
        let borrowed = process.as_handle();
        self.require_membership(borrowed)?;
        require_created_before(process_creation_time(borrowed)?, request_arrival)?;
        let mut matched = false;
        for image in images {
            if image
                .pin
                .matches_process(borrowed)
                .map_err(Error::Windows)?
            {
                require_code_policy(borrowed, image.code).map_err(|error| match error {
                    IsolationError::Windows(error) => Error::Windows(error),
                    _ => Error::WrongPeer,
                })?;
                matched = true;
            }
        }
        matched.then_some(process).ok_or(Error::WrongPeer)
    }

    fn require_membership(&self, process: BorrowedHandle<'_>) -> Result<(), Error> {
        let job = self.job.upgrade().ok_or(Error::ProcessExited)?;
        let mut member = 0;
        #[allow(unsafe_code)]
        // SAFETY: both kernel handles are held and member is writable.
        let queried =
            unsafe { IsProcessInJob(process.as_raw_handle(), job.as_raw_handle(), &mut member) };
        if queried == 0 {
            return Err(Error::Windows(io::Error::last_os_error()));
        }
        if member == 0 {
            return Err(Error::WrongPeer);
        }
        Ok(())
    }
}

fn process_creation_time(process: BorrowedHandle<'_>) -> Result<u64, Error> {
    process_timestamps(process)
        .map(|(created, _)| created)
        .map_err(Error::Windows)
}

#[allow(unsafe_code)]
pub(crate) fn request_arrival() -> u64 {
    let mut timestamp = FILETIME::default();
    // SAFETY: timestamp is a writable FILETIME.
    unsafe { GetSystemTimePreciseAsFileTime(&mut timestamp) };
    filetime_value(timestamp)
}

fn filetime_value(timestamp: FILETIME) -> u64 {
    u64::from(timestamp.dwHighDateTime) << 32 | u64::from(timestamp.dwLowDateTime)
}

fn require_created_before(created: u64, request_arrival: u64) -> Result<(), Error> {
    if created == 0 || created >= request_arrival {
        return Err(Error::WrongPeer);
    }
    Ok(())
}

/// The caller must also prove that the process pinned at launch is still live.
/// The PID is evidence from a trusted provider callback, never from app input.
pub(crate) fn require_pinned_pid(expected: u32, observed: u32) -> Result<(), Error> {
    if observed == 0 || observed != expected {
        return Err(Error::WrongPeer);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::windows_security::pin_application_image;
    use std::sync::Arc;
    use windows_sys::Win32::System::{
        JobObjects::CreateJobObjectW, Threading::GetCurrentProcessId,
    };

    #[test]
    fn admission_rejects_unknown_and_unrelated_pids() {
        assert!(require_pinned_pid(42, 42).is_ok());
        assert!(matches!(require_pinned_pid(42, 0), Err(Error::WrongPeer)));
        assert!(matches!(require_pinned_pid(42, 43), Err(Error::WrongPeer)));
    }

    #[test]
    fn admission_requires_a_process_that_predates_the_request() {
        assert!(require_created_before(10, 11).is_ok());
        for created in [0, 11, 12] {
            assert!(matches!(
                require_created_before(created, 11),
                Err(Error::WrongPeer)
            ));
        }
    }

    #[test]
    #[allow(unsafe_code)]
    fn matching_image_outside_the_job_is_denied() {
        use std::ptr::null;

        // SAFETY: this creates an empty private job and returns a new handle.
        let job = unsafe { CreateJobObjectW(null(), null()) };
        assert!(!job.is_null());
        // SAFETY: the handle is owned and non-inheritable.
        let job = Arc::new(unsafe { OwnedHandle::from_raw_handle(job) });
        let image = pin_application_image(&std::env::current_exe().unwrap(), None).unwrap();
        // SAFETY: Windows returns the current process ID without side effects.
        let pid = unsafe { GetCurrentProcessId() };
        // SAFETY: this requests a real query handle to the test process.
        let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        assert!(!process.is_null());
        // SAFETY: a successful OpenProcess transfers ownership of the handle.
        let process = unsafe { OwnedHandle::from_raw_handle(process) };
        let admission = JobAdmission::pin(
            Arc::downgrade(&job),
            process.as_handle(),
            WorkspaceImage {
                pin: Arc::new(image),
                code: CodePolicy::Default,
                launcher_successor: false,
            },
            Vec::new(),
        )
        .unwrap();
        assert!(matches!(
            admission.pin_requester(pid, request_arrival()),
            Err(Error::WrongPeer)
        ));
        drop(job);
        assert!(matches!(
            admission.pin_requester(pid, request_arrival()),
            Err(Error::ProcessExited)
        ));
    }
}
