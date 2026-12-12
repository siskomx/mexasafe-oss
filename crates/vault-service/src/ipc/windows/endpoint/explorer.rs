//! An opt-in metadata endpoint for one hardware-approved Explorer view.

use std::{
    io,
    os::windows::io::{AsHandle, AsRawHandle, FromRawHandle, OwnedHandle},
    path::PathBuf,
    time::{Duration, Instant},
};

use vault_protocol::{SessionId, broker, folder};
use windows_sys::Win32::{
    Foundation::{ERROR_PIPE_NOT_CONNECTED, WAIT_TIMEOUT},
    System::{
        Pipes::{DisconnectNamedPipe, GetNamedPipeClientProcessId},
        Threading::{
            OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
            WaitForSingleObject,
        },
    },
};
use zeroize::Zeroizing;

use crate::{
    coordinator::Coordinator,
    documents::folder::{FolderApplications, FolderSubmission, SessionFolder},
    ipc::windows::LaunchIdentity,
    sessions::ExecutionIdentity,
    windows_security::{PinnedApplication, pin_application_image},
};

use super::{Error, Pipe, local_content_error, pipe_descriptor};

const CONNECTION_WINDOW: Duration = Duration::from_millis(900);

pub(crate) struct Endpoint {
    pipe: Pipe,
    owner: ExecutionIdentity,
    user_sid: String,
    image: PinnedApplication,
    expires: Option<Instant>,
    sent: bool,
    #[cfg(test)]
    fixture_trace: Option<PathBuf>,
}

impl Endpoint {
    pub(crate) fn create(
        service: &str,
        launch: &LaunchIdentity,
        child_session: Option<SessionId>,
    ) -> Result<Self, Error> {
        let windows = std::env::var_os("SystemRoot").ok_or(Error::Closed)?;
        let image = pin_application_image(&PathBuf::from(windows).join("explorer.exe"), None)
            .map_err(Error::Io)?;
        let owner = launch.execution();
        let descriptor = pipe_descriptor(service, launch.user_identity(), None)?;
        let name = match child_session {
            Some(session) => folder::explorer::child_endpoint_name(owner.logon, session),
            None => folder::explorer::endpoint_name(owner.logon),
        };
        let pipe = Pipe::create(&name, &descriptor, super::KERNEL_BUFFER_BYTES)?;
        Ok(Self {
            pipe,
            owner,
            user_sid: launch.user_sid(),
            image,
            expires: None,
            sent: false,
            #[cfg(test)]
            fixture_trace: None,
        })
    }

    #[cfg(test)]
    pub(crate) fn record_fixture_trace(&mut self, trace: PathBuf) {
        self.fixture_trace = Some(trace);
    }

    #[cfg(test)]
    fn trace_fixture(&self, event: std::fmt::Arguments<'_>) {
        use std::{fs::OpenOptions, io::Write};

        if let Some(path) = &self.fixture_trace
            && let Ok(mut log) = OpenOptions::new().append(true).create(true).open(path)
        {
            let _ = writeln!(log, "{event}");
        }
    }

    pub(crate) fn poll(
        &mut self,
        authority: &Coordinator,
        worker: &mut SessionFolder,
        current: impl FnOnce() -> bool,
        submit: impl FnOnce(FolderSubmission) -> Result<SessionId, folder::Failure>,
        discover: impl FnOnce(FolderApplications) -> Result<broker::profiles::Page, broker::Refusal>,
    ) -> Result<(), Error> {
        if self.expires.is_some_and(|until| Instant::now() >= until) {
            return self.reset();
        }
        if !self.pipe.try_connect()? {
            return Ok(());
        }
        self.expires
            .get_or_insert_with(|| Instant::now() + CONNECTION_WINDOW);
        let mut frame = Zeroizing::new([0; folder::explorer::MAX_REQUEST_BYTES]);
        let length = match self.pipe.try_read(frame.as_mut_slice()) {
            Ok(Some(length)) if !self.sent => length,
            Ok(None) => return Ok(()),
            _ => return self.reset(),
        };
        let frame = &frame[..length];
        let Ok(request) = folder::explorer::request_kind(frame, worker.session()) else {
            #[cfg(test)]
            self.trace_fixture(format_args!("request rejected: {:?}", frame.get(18)));
            return self.reset();
        };
        let Some(process) = self.authenticate() else {
            #[cfg(test)]
            self.trace_fixture(format_args!("caller rejected: {}", frame[18]));
            return self.reset();
        };
        if !current() {
            return self.reset();
        }
        #[cfg(test)]
        let reply_tag = std::cell::Cell::new(None);
        let send = |bytes: &[u8]| {
            // SAFETY: the retained handle refers to the authenticated process.
            if unsafe { WaitForSingleObject(process.as_raw_handle(), 0) } != WAIT_TIMEOUT {
                return Err(Error::Closed);
            }
            if !self.pipe.try_write(bytes)? {
                return Err(Error::Backpressure);
            }
            #[cfg(test)]
            reply_tag.set(bytes.get(18).copied());
            Ok(())
        };
        use folder::explorer::RequestKind;
        let result = match request {
            RequestKind::Connect(id) => authority
                .deliver_folder_metadata(self.owner, worker.metadata_target(), || {
                    send(&folder::explorer::connect_reply(id, worker.session()))
                })
                .map_err(|_| Error::Closed)
                .and_then(|result| result),
            RequestKind::Watch(id) | RequestKind::WatchRevision(id) => worker
                .refresh_explorer_copies(authority, self.owner)
                .map_err(|_| Error::Closed)
                .and_then(|files| {
                    let revision = if matches!(request, RequestKind::WatchRevision(_)) {
                        Some(worker.explorer_revision().map_err(|_| Error::Closed)?)
                    } else {
                        None
                    };
                    authority
                        .deliver_folder_metadata(self.owner, worker.metadata_target(), || {
                            if let Some(revision) = revision {
                                send(&folder::explorer::watch_revision_reply(
                                    id,
                                    worker.session(),
                                    files,
                                    revision,
                                ))
                            } else {
                                send(&folder::explorer::watch_reply(id, worker.session(), files))
                            }
                        })
                        .map_err(|_| Error::Closed)?
                }),
            RequestKind::List => worker
                .dispatch(authority, self.owner, frame, send)
                .map_err(local_content_error),
            RequestKind::Presented(request) => worker
                .dispatch_presentation(authority, self.owner, request, send)
                .map_err(local_content_error),
            RequestKind::Applications => worker
                .dispatch_applications(authority, self.owner, frame, discover, send)
                .map_err(local_content_error),
            RequestKind::AppRequirements(id, row) => worker
                .dispatch_app_requirements(authority, self.owner, id, row, send)
                .map_err(|_| Error::Closed)
                .and_then(|result| result),
            RequestKind::RootCopyScope(id) => worker
                .dispatch_root_copy_scope(authority, self.owner, id, send)
                .map_err(|_| Error::Closed)
                .and_then(|result| result),
            RequestKind::CopyDestination(id) => worker
                .dispatch_copy_destination(authority, self.owner, id, send)
                .map_err(|_| Error::Closed)
                .and_then(|result| result),
            RequestKind::Open | RequestKind::NavigateChild => worker
                .dispatch_selection(authority, self.owner, frame, submit, send)
                .map_err(local_content_error),
            RequestKind::ObserveOpen(request) => worker
                .dispatch_navigation_status(authority, self.owner, request, true, send)
                .map_err(local_content_error),
        };
        #[cfg(test)]
        self.trace_fixture(format_args!(
            "accepted {} -> {:?}; {:?}",
            frame[18],
            reply_tag.get(),
            result
        ));
        if result.is_err() {
            return self.reset();
        }
        self.sent = true;
        Ok(())
    }

    fn authenticate(&self) -> Option<OwnedHandle> {
        let caller = LaunchIdentity::capture_received(
            self.pipe.handle.as_handle(),
            self.owner.profile,
            |user| (user == self.user_sid).then_some(self.owner.principal),
        )
        .ok()?;
        if !same_logon(self.owner, caller.execution()) {
            return None;
        }
        let mut pid = 0;
        // SAFETY: the server pipe stays live and the writable PID slot is valid.
        if unsafe { GetNamedPipeClientProcessId(self.pipe.handle.as_raw_handle(), &mut pid) } == 0 {
            return None;
        }
        let process = caller
            .with_operator(|| {
                // SAFETY: only query and synchronize on the kernel-reported local client.
                let raw = unsafe {
                    OpenProcess(
                        PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
                        0,
                        pid,
                    )
                };
                // SAFETY: a non-null result is a new owned handle.
                (!raw.is_null()).then(|| unsafe { OwnedHandle::from_raw_handle(raw) })
            })
            .ok()??;
        self.image
            .matches_process(process.as_handle())
            .ok()?
            .then_some(process)
    }

    fn reset(&mut self) -> Result<(), Error> {
        // SAFETY: this is the retained server endpoint.
        if unsafe { DisconnectNamedPipe(self.pipe.handle.as_raw_handle()) } == 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(ERROR_PIPE_NOT_CONNECTED as i32) {
                return Err(Error::Io(error));
            }
        }
        self.pipe.connected = false;
        self.expires = None;
        self.sent = false;
        Ok(())
    }
}

fn same_logon(owner: ExecutionIdentity, caller: ExecutionIdentity) -> bool {
    (owner.principal, owner.logon, owner.windows_session)
        == (caller.principal, caller.logon, caller.windows_session)
}

#[cfg(test)]
mod tests {
    use super::*;
    use vault_core::policy::PrincipalId;
    use vault_protocol::ProfileId;

    #[test]
    fn explorer_portal_does_not_follow_a_user_across_logons_or_desktops() {
        let owner = ExecutionIdentity {
            principal: PrincipalId([1; 16]),
            logon: 11,
            windows_session: 12,
            profile: ProfileId([2; 16]),
            process_instance: [3; 16],
        };
        assert!(same_logon(
            owner,
            ExecutionIdentity {
                process_instance: [4; 16],
                ..owner
            }
        ));
        assert!(!same_logon(
            owner,
            ExecutionIdentity {
                principal: PrincipalId([5; 16]),
                ..owner
            }
        ));
        assert!(!same_logon(owner, ExecutionIdentity { logon: 13, ..owner }));
        assert!(!same_logon(
            owner,
            ExecutionIdentity {
                windows_session: 14,
                ..owner
            }
        ));
    }
}
