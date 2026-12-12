//! Resume a suspended app only after its brokered volume is ready.

use std::{
    io,
    num::NonZeroU32,
    os::windows::io::{AsHandle, AsRawHandle, OwnedHandle},
    sync::Arc,
    time::{Duration, Instant},
};

use vault_protocol::VersionId;
use windows_sys::Win32::{
    Foundation::ERROR_TIMEOUT,
    System::Threading::{GetProcessId, TerminateProcess},
};

use super::{RestrictedProcess, SuspendedProcess, process_exit_code, resume_thread};
use crate::{
    coordinator::{self, Coordinator, DocumentTarget},
    documents::endpoint::{
        SessionDocument,
        workspace::windows::{
            self, WindowsWorkspace,
            lifecycle::{AttachedWorkspace, CollectionSaveRetry},
            pool::VolumeLease,
        },
    },
    ipc::windows::LaunchIdentity,
    sessions::RevokeReason,
};

#[cfg(all(test, feature = "winfsp-pilot", mexasafe_native_workspace))]
mod path_fixture;

#[derive(Debug)]
pub enum Error {
    Isolation(super::Error),
    Authority(coordinator::Error),
    Binding(windows::Error),
    Provider(windows::lifecycle::Error),
    WorkerExited,
}

/// Limits come from the installed application policy. The provisioner
/// supplies the already-open placeholder on the private workspace volume.
pub struct WorkspaceLaunch {
    pub version: VersionId,
    pub workspace_name: Option<String>,
    pub stream_capacity: u64,
    pub workspace_budget: u64,
    pub view_scratch: bool,
    pub request_timeout_ms: u32,
    pub volume: VolumeLease,
    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    pub launch_observation: Option<WorkspaceLaunchObservation>,
}

#[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
pub struct WorkspaceLaunchObservation {
    pub form: &'static str,
    pub build: [u8; 32],
    pub extension: Option<[u8; 32]>,
    pub profile_revision: Option<[u8; 32]>,
}

#[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
impl WorkspaceLaunchObservation {
    pub(crate) fn extension_fingerprint(name: &str, build: [u8; 32]) -> Option<[u8; 32]> {
        use sha2::{Digest, Sha256};
        use std::path::Path;

        let extension = Path::new(name).extension()?.to_str()?;
        let mut bytes = extension.bytes();
        if extension.len() > 31
            || !bytes.next()?.is_ascii_alphanumeric()
            || !bytes.all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
        {
            return None;
        }
        let mut hash = Sha256::new();
        hash.update(b"mexasafe-workflow-extension-v1");
        hash.update(build);
        hash.update(b".");
        hash.update(extension.to_ascii_lowercase().as_bytes());
        Some(hash.finalize().into())
    }
}

#[cfg(all(test, feature = "winfsp-pilot", mexasafe_native_workspace))]
#[test]
fn workflow_extension_fingerprint_matches_the_analyzer() {
    let build = [0x4a; 32];
    let docx = WorkspaceLaunchObservation::extension_fingerprint("synthetic.DOCX", build);
    assert_eq!(
        docx,
        crate::installed_policy::hex_bytes(
            "898cd16a7635dc1eda4c984d470fcb0c306f566c6943080a807f22ba455721e8"
        )
    );
    assert_eq!(
        docx,
        WorkspaceLaunchObservation::extension_fingerprint("other.docx", build)
    );
    assert_ne!(
        docx,
        WorkspaceLaunchObservation::extension_fingerprint("other.docx", [0x5e; 32])
    );
    for name in [
        "extensionless",
        ".hidden",
        "synthetic.$secret",
        "synthetic.métrique",
    ] {
        assert_eq!(
            WorkspaceLaunchObservation::extension_fingerprint(name, build),
            None
        );
    }
}

pub struct RunningWorkspace {
    authority: Arc<Coordinator>,
    target: DocumentTarget,
    process: RestrictedProcess,
    helper_processes: Vec<Arc<OwnedHandle>>,
    launch: LaunchIdentity,
    provider: AttachedWorkspace,
    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    peer: Arc<super::WorkspacePeer>,
    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    successor_request: Option<std::thread::JoinHandle<Result<OwnedHandle, SuccessorFailure>>>,
    terminating: bool,
    cleaned: bool,
    settlement_deadline: Option<Instant>,
}

pub(crate) struct SuccessorFailure {
    pub(crate) stage: &'static str,
    pub(crate) status: Option<i32>,
}

pub(crate) enum SuccessorPoll {
    Inactive,
    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    Pending,
    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    Confirmed,
}

#[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
impl From<vault_protocol::windows::Error> for SuccessorFailure {
    fn from(error: vault_protocol::windows::Error) -> Self {
        use vault_protocol::windows::Error;
        let (stage, status) = match error {
            Error::Deadline => ("launcher-successor-confirmation-timed-out", None),
            Error::Io(error) => (
                "launcher-successor-confirmation-failed",
                error.raw_os_error(),
            ),
            _ => ("launcher-successor-confirmation-failed", None),
        };
        Self { stage, status }
    }
}

impl SuspendedProcess {
    /// The caller must bind the app's verified profile and activate the
    /// matching document session before requesting this launch.
    pub fn start_brokered_workspace(
        self,
        authority: Arc<Coordinator>,
        mut document: SessionDocument,
        launch: WorkspaceLaunch,
    ) -> Result<RunningWorkspace, Error> {
        let target = document.target();
        let peer = self
            .bind_workspace_peer(target.session)
            .map_err(Error::Isolation)?;
        document.set_workspace_name(launch.workspace_name);
        document.enable_folder_wide_edit(self.folder_wide_edit);
        let mut workspace = WindowsWorkspace::new(
            peer,
            document,
            launch.version,
            launch.stream_capacity,
            launch.workspace_budget,
        )
        .map_err(Error::Binding)?;
        #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
        {
            workspace.launch_observation = launch.launch_observation;
        }
        if launch.view_scratch {
            workspace.enable_view_scratch();
        }
        self.start_verified_workspace(
            authority,
            workspace,
            launch.volume,
            launch.request_timeout_ms,
        )
    }

    pub(crate) fn start_verified_workspace(
        mut self,
        authority: Arc<Coordinator>,
        mut workspace: WindowsWorkspace,
        volume: VolumeLease,
        timeout_ms: u32,
    ) -> Result<RunningWorkspace, Error> {
        let target = workspace.target();
        let execution = self.launch.execution();
        #[cfg(all(test, feature = "winfsp-pilot", mexasafe_native_workspace))]
        let path_probe = path_fixture::candidate(&volume);
        let result = (|| {
            if !self.restricted.companion_runtime_current() {
                return Err(Error::Isolation(super::Error::CompanionRuntime(
                    vault_protocol::windows::Error::ServiceExited,
                )));
            }
            if let Some(check) = self.take_initial_module_check().map_err(Error::Isolation)? {
                workspace.require_initial_modules(check);
            }
            // ADR 0776: a Contained workspace still has a pinned process and token.
            let container = self.container_sid.as_deref();
            if container.is_none()
                && self.isolation != crate::installed_policy::AppIsolation::Contained
            {
                return Err(Error::Isolation(super::Error::UnexpectedContainer));
            }
            let user = self.restricted.companion.as_ref().map_or_else(
                || self.launch.user_sid(),
                |companion| companion.user_sid.clone(),
            );
            #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
            let peer = workspace.retain_peer();
            let provider = AttachedWorkspace::start(
                Arc::clone(&authority),
                workspace,
                volume,
                timeout_ms,
                (container, &user),
            )
            .map_err(Error::Provider)?;
            let mut running = RunningWorkspace {
                authority: Arc::clone(&authority),
                target,
                process: self.restricted,
                helper_processes: Vec::with_capacity(self.workspace_helper_startups.len()),
                launch: self.launch,
                provider,
                #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
                peer,
                #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
                successor_request: None,
                terminating: false,
                cleaned: false,
                settlement_deadline: None,
            };
            authority
                .authorize_view(execution, target)
                .map_err(Error::Authority)?;
            if !running.companion_runtime_current() {
                return Err(Error::Isolation(super::Error::CompanionRuntime(
                    vault_protocol::windows::Error::ServiceExited,
                )));
            }
            if running.provider.worker_finished() {
                return Err(Error::WorkerExited);
            }
            #[cfg(all(test, feature = "winfsp-pilot", mexasafe_native_workspace))]
            if let Some((mount, report)) = path_probe {
                path_fixture::record(&running.process, &running.provider, &mount, &report);
            }
            if let Some(companion) = &running.process.companion {
                authority
                    .mark_companion_workspace_protection(
                        target.session,
                        companion.desktop_ticket.is_none(),
                        companion.connection.unencrypted_profile(),
                    )
                    .map_err(Error::Authority)?;
            } else if self.isolation == crate::installed_policy::AppIsolation::Contained {
                authority
                    .mark_companion_workspace_protection(target.session, true, false)
                    .map_err(Error::Authority)?;
            }
            running
                .process
                .show_companion_desktop()
                .map_err(Error::Isolation)?;
            authority
                .authorize_view(execution, target)
                .map_err(Error::Authority)?;
            let mut com_probes = Vec::new();
            let mut started_helpers = Vec::with_capacity(self.workspace_helper_startups.len());
            let helpers_started =
                self.workspace_helper_startups
                    .into_iter()
                    .try_for_each(|helper| {
                        resume_thread(helper.thread.as_handle()).map_err(|error| {
                            Error::Isolation(error.at_process_stage("helper-resume"))
                        })?;
                        // SAFETY: the broker retains this verified helper process handle.
                        let pid = unsafe { GetProcessId(helper.process.as_raw_handle()) };
                        if let Some(pid) = NonZeroU32::new(pid) {
                            started_helpers.push(pid);
                        }
                        running.helper_processes.push(helper.process);
                        com_probes.extend(helper.readiness);
                        Ok::<(), Error>(())
                    });
            // Record successful resumes before a partial startup or readiness failure closes the workspace.
            for pid in started_helpers {
                crate::host::publish_workspace_helper_started(
                    execution.profile,
                    target.session,
                    pid,
                );
            }
            helpers_started?;
            for (process, thread) in com_probes {
                running.wait_for_com_readiness(&authority, process, thread)?;
            }
            if !running.helper_processes.is_empty() {
                running.require_helpers_live().map_err(Error::Isolation)?;
                authority
                    .authorize_view(execution, target)
                    .map_err(Error::Authority)?;
            }
            resume_thread(self.thread.as_handle()).map_err(Error::Isolation)?;
            Ok(running)
        })();
        if result.is_err() {
            let _ = authority.revoke(target.session, RevokeReason::IsolationFailed);
        }
        result
    }
}

impl RunningWorkspace {
    fn wait_for_com_readiness(
        &self,
        authority: &Coordinator,
        process: OwnedHandle,
        thread: OwnedHandle,
    ) -> Result<(), Error> {
        const START: &str = "companion-com-readiness-start";
        const PROBE: &str = "companion-com-readiness";
        self.require_helpers_live().map_err(Error::Isolation)?;
        authority
            .authorize_view(self.launch.execution(), self.target)
            .map_err(Error::Authority)?;
        let result = (|| {
            resume_thread(thread.as_handle())
                .map_err(|error| Error::Isolation(error.at_process_stage(START)))?;
            // Bound an in-flight COM activation call independently of the probe's retry budget.
            let deadline = Instant::now() + Duration::from_secs(12);
            loop {
                if !self.companion_runtime_current() {
                    return Err(Error::Isolation(super::Error::WorkspaceRuntime(
                        PROBE,
                        vault_protocol::windows::Error::ServiceExited,
                    )));
                }
                self.require_helpers_live().map_err(Error::Isolation)?;
                let status = match process_exit_code(process.as_handle())
                    .map_err(|error| Error::Isolation(error.at_process_stage(PROBE)))?
                {
                    Some(0) => return Ok(()),
                    Some(status) => status,
                    None if Instant::now() < deadline => {
                        std::thread::sleep(Duration::from_millis(25));
                        continue;
                    }
                    None => ERROR_TIMEOUT,
                };
                return Err(Error::Isolation(super::Error::ProcessPreparation(
                    PROBE,
                    io::Error::from_raw_os_error(status as i32),
                )));
            }
        })();
        if result.is_err() {
            // SAFETY: this broker owns the verified readiness process handle.
            unsafe { TerminateProcess(process.as_raw_handle(), 1) };
        }
        result
    }

    pub(crate) fn credential_desktop(&self) -> Result<Option<super::CredentialDesktop>, Error> {
        self.process
            .credential_desktop(self.launch.execution())
            .map_err(Error::Isolation)
    }

    pub(crate) fn collection_save_retry(&self) -> Option<CollectionSaveRetry> {
        self.provider.collection_save_retry(self.launch.execution())
    }

    pub(crate) fn target(&self) -> DocumentTarget {
        self.target
    }

    pub(crate) fn launch_identity(&self) -> &LaunchIdentity {
        &self.launch
    }

    pub(crate) fn required_modules_current(&mut self) -> bool {
        self.process.required_modules_current()
    }

    pub(crate) fn companion_runtime_current(&self) -> bool {
        self.process.companion_runtime_current()
    }

    pub fn has_stopped(&self) -> Result<bool, Error> {
        Ok(self.provider.worker_finished() || self.application_exit_code()?.is_some())
    }

    pub(crate) fn application_exit_code(&self) -> Result<Option<u32>, Error> {
        #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
        if let Some(successor) = self.peer.confirmed_successor() {
            return process_exit_code(successor).map_err(Error::Isolation);
        }
        self.process.exit_code().map_err(Error::Isolation)
    }

    pub(crate) fn successor_confirmation_pending(&self) -> bool {
        #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
        {
            self.successor_request.is_some()
        }
        #[cfg(not(all(feature = "winfsp-pilot", mexasafe_native_workspace)))]
        false
    }

    /// Let the owner keep polling key and session state while the companion
    /// service verifies the candidate. The mount denies access until acceptance.
    pub(crate) fn poll_successor(&mut self) -> Result<SuccessorPoll, SuccessorFailure> {
        #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
        {
            if self.terminating
                || self.provider.worker_finished()
                || self.require_helpers_live().is_err()
            {
                return Ok(SuccessorPoll::Inactive);
            }
            if let Some(request) = self.successor_request.take() {
                if !request.is_finished() {
                    self.successor_request = Some(request);
                    return Ok(SuccessorPoll::Pending);
                }
                let outcome = request
                    .join()
                    .map_err(|_| SuccessorFailure {
                        stage: "launcher-successor-confirmation-failed",
                        status: None,
                    })
                    .and_then(|result| result)
                    .and_then(|process| {
                        self.peer.accept_companion_successor(process).map_err(|_| {
                            SuccessorFailure {
                                stage: "launcher-successor-revalidation-failed",
                                status: None,
                            }
                        })
                    });
                if outcome.is_err() {
                    self.peer.cancel_successor();
                }
                return outcome.map(|()| SuccessorPoll::Confirmed);
            }
            if self.peer.confirmed_successor().is_some()
                || self.process.module_monitor.is_some()
                || !matches!(self.process.exit_code(), Ok(Some(0)))
            {
                return Ok(SuccessorPoll::Inactive);
            }
            let Some(companion) = &self.process.companion else {
                return Ok(SuccessorPoll::Inactive);
            };
            let candidate = match self.peer.pin_companion_successor() {
                Ok(Some(candidate)) => candidate,
                Ok(None) => return Ok(SuccessorPoll::Inactive),
                Err(error) => {
                    let status = match error {
                        crate::ipc::windows::Error::Windows(error) => error.raw_os_error(),
                        _ => None,
                    };
                    return Err(SuccessorFailure {
                        stage: "launcher-successor-admission-failed",
                        status,
                    });
                }
            };
            let connection = Arc::clone(&companion.connection);
            let deadline = Instant::now() + super::SUCCESSOR_CONFIRMATION_TIMEOUT;
            match std::thread::Builder::new()
                .name("mexasafe-successor".into())
                .spawn(move || -> Result<OwnedHandle, SuccessorFailure> {
                    connection.confirm_successor(candidate.as_handle(), deadline)?;
                    Ok(candidate)
                }) {
                Ok(request) => {
                    self.successor_request = Some(request);
                    Ok(SuccessorPoll::Pending)
                }
                Err(error) => {
                    self.peer.cancel_successor();
                    Err(SuccessorFailure {
                        stage: "launcher-successor-confirmation-failed",
                        status: error.raw_os_error(),
                    })
                }
            }
        }
        #[cfg(not(all(feature = "winfsp-pilot", mexasafe_native_workspace)))]
        Ok(SuccessorPoll::Inactive)
    }

    pub(crate) fn verified_companion_successor_present(&self) -> bool {
        #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
        {
            matches!(self.peer.pin_companion_successor(), Ok(Some(_)))
        }
        #[cfg(not(all(feature = "winfsp-pilot", mexasafe_native_workspace)))]
        false
    }

    pub(crate) fn require_helpers_live(&self) -> Result<(), super::Error> {
        if self.terminating {
            return Ok(());
        }
        for process in &self.helper_processes {
            if let Some(code) = process_exit_code(process.as_handle())
                .map_err(|error| error.at_process_stage("workspace-helper-status"))?
            {
                return Err(super::Error::RequiredHelperExited(code));
            }
        }
        Ok(())
    }

    /// Settle previously authorized changes after a successful app exit,
    /// once the private job is empty and the workspace has no required helper.
    pub(crate) fn settle_clean_exit(&mut self) -> Result<bool, Error> {
        // An empty job would also prove that every required helper exited.
        if !self.helper_processes.is_empty()
            || !self.process.job_has_exited().map_err(Error::Isolation)?
        {
            return Ok(true);
        }
        let now = Instant::now();
        let deadline = *self
            .settlement_deadline
            .get_or_insert(now + Duration::from_secs(2));
        if now >= deadline {
            return Ok(true);
        }
        let caller = self.launch.execution();
        match self.provider.settle_collection(caller, deadline) {
            Ok(finished) => Ok(finished),
            Err(crate::documents::OpenError::Document(
                crate::documents::DocumentError::SaveBusy,
            )) => Ok(false),
            Err(_) => Ok(true),
        }
    }

    #[cfg(all(test, feature = "winfsp-pilot", mexasafe_native_workspace))]
    pub(crate) fn fixture_exit_code(&self, timeout: std::time::Duration) -> Option<u32> {
        self.process
            .wait_for_exit(timeout)
            .unwrap()
            .then(|| self.process.fixture_exit_code())
    }

    #[cfg(all(test, feature = "winfsp-pilot", mexasafe_native_workspace))]
    pub(crate) fn fixture_pid(&self) -> u32 {
        // SAFETY: The tested job retains the original process handle.
        let pid = unsafe { GetProcessId(self.process.process.as_raw_handle()) };
        assert_ne!(pid, 0);
        pid
    }

    pub(crate) fn begin_shutdown(&mut self, reason: RevokeReason) -> Result<(), Error> {
        if !self.terminating {
            let revoked = self
                .authority
                .revoke(self.target.session, reason)
                .map_err(Error::Authority);
            #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
            self.peer.cancel_successor();
            self.provider.begin_shutdown();
            if !matches!(self.process.job_has_exited(), Ok(true)) {
                self.process
                    .request_termination()
                    .map_err(Error::Isolation)?;
            }
            self.terminating = true;
            revoked?;
        }
        Ok(())
    }

    /// Poll from the session owner. Report completion after the job empties,
    /// worker exit, and successful provider detach.
    pub fn poll_shutdown(&mut self, reason: RevokeReason) -> Result<bool, Error> {
        if self.cleaned {
            return Ok(true);
        }
        self.begin_shutdown(reason)?;
        if !self.process.job_has_exited().map_err(Error::Isolation)?
            || !self.provider.worker_finished()
        {
            return Ok(false);
        }
        self.provider.shutdown().map_err(Error::Provider)?;
        self.cleaned = true;
        Ok(true)
    }
}

impl Drop for RunningWorkspace {
    fn drop(&mut self) {
        if !self.cleaned {
            let _ = self
                .authority
                .revoke(self.target.session, RevokeReason::IsolationFailed);
            #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
            self.peer.cancel_successor();
            self.provider.begin_shutdown();
            let _ = self.process.request_termination();
        }
    }
}
