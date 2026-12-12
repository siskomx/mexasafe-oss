//! Authenticated broker transport owned by the LocalSystem companion service.

use std::{
    collections::BTreeMap,
    io,
    os::windows::io::{AsHandle, AsRawHandle, BorrowedHandle, OwnedHandle},
    ptr::null_mut,
    thread,
    time::{Duration, Instant},
};

use vault_protocol::{
    ProfileId,
    windows::{
        PIPE_CLIENT_ACCESS,
        companion::{
            ApprovalLaunch, BrowserLaunch, ComReadinessRequest, DESKTOP_SHOW, DESKTOP_SHOWN,
            DesktopAccess, DesktopHelperLaunch, DesktopRequest, JOB_ACCEPTED, JobRequest,
            MAX_INITIAL_FRAME_BYTES, MAX_LEASE_FRAME_BYTES, OpenRequest, PIPE_NAME,
            SIGNED_IN_READY, SUCCESSOR_ACCEPTED, SUCCESSOR_REQUEST_BYTES, SignedInWorkspaceOpen,
            SignedInWorkspaceScope, SignedInWorkspaceTarget, WORKSPACE_PREPARED, WorkspaceLaunch,
            WorkspaceReview, WorkspaceTarget, decode_successor_request, encode_created_process,
            encode_desktop_ready, encode_token, installed_broker_owner, pin_broker,
        },
    },
};
use windows_sys::Win32::{
    Foundation::{
        CompareObjectHandles, DUPLICATE_CLOSE_SOURCE, DUPLICATE_SAME_ACCESS, DuplicateHandle,
        ERROR_TIMEOUT,
    },
    Security::{TOKEN_ASSIGN_PRIMARY, TOKEN_DUPLICATE, TOKEN_IMPERSONATE, TOKEN_QUERY},
    System::{
        Pipes::{GetNamedPipeClientProcessId, PeekNamedPipe},
        Threading::{
            GetCurrentProcess, GetProcessId, OpenProcess, PROCESS_ALL_ACCESS, PROCESS_DUP_HANDLE,
            PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE, THREAD_ALL_ACCESS,
            TerminateProcess,
        },
    },
};

use super::{Descriptor, Pipe};
use crate::{
    application_image::CodePolicy,
    host::{
        PreparedWorkspaceTarget, authorize_companion_lease, authorize_signed_in_workspace,
        browser_launch_program, companion_approval_program, companion_profile_program,
        companion_workspace_program, desktop::DesktopAgent, interactive::InteractiveSession,
        pin_companion_workspace_target, pin_signed_in_workspace_target,
        publish_workspace_launch_failure, signed_in_workspace_program,
    },
    installed_policy::AppIsolation,
    ipc::windows::{
        NativeLogon, capture_message_token, launch::workspace_operator_token, own_token,
        process_token, require_live, service_user_sid, token_user_sid,
    },
    isolation::windows::{
        Error as LaunchError, WorkspaceProgram,
        companion::{Error as ProfileError, ProfileLease, jobs},
        create_companion_approval, create_companion_workspace, create_folder_browser,
        local_com::{
            ActivationGrant, activation_failure_status, readiness_class, recover_activation_grants,
        },
        verify_signed_in_desktop_process, verify_signed_in_workspace_process,
    },
    windows_security::publish_process_query_to,
};

const MAX_INSTANCES: u32 = 16;
const POLL: Duration = Duration::from_millis(50);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
const REGISTRATION_TIMEOUT: Duration = Duration::from_secs(10);
const ENROLLMENT_INTERVAL: Duration = Duration::from_millis(250);
const CLEANUP_RETRY: Duration = Duration::from_millis(250);
pub(crate) const STOP_TIMEOUT: Duration = Duration::from_secs(20);

pub(crate) struct Listener {
    pipe: Pipe,
    descriptor: Descriptor,
    owner: String,
}

impl Listener {
    pub(crate) fn create() -> io::Result<Self> {
        if service_user_sid().map_err(native)? != "S-1-5-18" {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let owner = installed_broker_owner().map_err(native)?;
        if !owner.starts_with("S-1-")
            || !owner[4..]
                .bytes()
                .all(|byte| byte.is_ascii_digit() || byte == b'-')
            || owner == "S-1-5-18"
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let descriptor = Descriptor::parse(&format!(
            "O:SYD:P(A;;GA;;;SY)(A;;{PIPE_CLIENT_ACCESS:#010x};;;{owner})"
        ))?;
        publish_process_query_to(&owner)?;
        let pipe = Self::new_pipe(&descriptor, true)?;
        recover_activation_grants()?;
        Ok(Self {
            pipe,
            descriptor,
            owner,
        })
    }

    fn new_pipe(descriptor: &Descriptor, first: bool) -> io::Result<Pipe> {
        Pipe::create_instance(
            PIPE_NAME,
            descriptor,
            MAX_LEASE_FRAME_BYTES as u32,
            MAX_INSTANCES,
            first,
        )
        .map_err(native)
    }

    pub(crate) fn serve(
        mut self,
        stopping: impl Fn() -> bool,
        mut report_stop_progress: impl FnMut(),
    ) -> io::Result<()> {
        let mut leases = Vec::<ActiveLease>::new();
        let mut signed_in_leases = Vec::<SignedInWorkspaceLease>::new();
        let result = (|| {
            while !stopping() {
                poll_active_leases(&mut leases, &mut signed_in_leases, &self.owner);
                if leases.len() + signed_in_leases.len() < (MAX_INSTANCES - 1) as usize
                    && leases
                        .iter()
                        .all(|lease| lease.pipe.is_none() || lease.enrollment.is_some())
                    && self.pipe.try_connect().map_err(native)?
                {
                    // Keep a listening instance live before releasing the
                    // previous one so the fixed pipe name stays owned.
                    let waiting = Self::new_pipe(&self.descriptor, false)?;
                    let connected = std::mem::replace(&mut self.pipe, waiting);
                    match acquire(
                        connected,
                        &self.owner,
                        &stopping,
                        &mut leases,
                        &mut signed_in_leases,
                    ) {
                        Ok(Some(lease)) => leases.push(lease),
                        Ok(None) => {}
                        Err(error) => {
                            eprintln!("Mexasafe companion lease: {error}");
                            // SCM has no console for this disposable test executable.
                            #[cfg(test)]
                            if let Ok(image) = std::env::current_exe()
                                && let Some(stage) = image.parent()
                                && stage.join("enable-installed-office-software-key").is_file()
                            {
                                let _ = std::fs::write(
                                    stage.join("companion-fixture-error.txt"),
                                    error.to_string(),
                                );
                            }
                        }
                    }
                }
                thread::sleep(POLL);
            }
            Ok(())
        })();
        drop(self);
        signed_in_leases.retain_mut(|lease| lease.poll(None));
        for lease in &mut leases {
            lease.pipe = None;
        }
        report_stop_progress();
        let deadline = Instant::now() + STOP_TIMEOUT;
        while !leases.is_empty() || !signed_in_leases.is_empty() {
            let remaining = leases.len() + signed_in_leases.len();
            poll_leases(&mut leases, true);
            signed_in_leases.retain_mut(|lease| lease.poll(None));
            let active = leases.len() + signed_in_leases.len();
            if active == 0 {
                break;
            }
            if active < remaining {
                report_stop_progress();
            }
            if Instant::now() >= deadline {
                if !signed_in_leases.is_empty()
                    || leases.iter().any(|lease| lease.desktop.is_some())
                {
                    eprintln!(
                        "A protected desktop could not be cleaned up before the stop deadline."
                    );
                } else {
                    eprintln!(
                        "A companion profile could not be unloaded before the stop deadline."
                    );
                }
                return Err(io::Error::from_raw_os_error(ERROR_TIMEOUT as i32));
            }
            thread::sleep(POLL);
        }
        result
    }
}

fn poll_active_leases(
    leases: &mut Vec<ActiveLease>,
    signed_in_leases: &mut Vec<SignedInWorkspaceLease>,
    owner: &str,
) {
    poll_leases(leases, false);
    signed_in_leases.retain_mut(|lease| lease.poll(Some(owner)));
}

fn poll_leases(leases: &mut Vec<ActiveLease>, stopping: bool) {
    let mut per_user = BTreeMap::<String, usize>::new();
    for lease in leases.iter() {
        *per_user
            .entry(lease.profile.user_sid().to_owned())
            .or_default() += 1;
    }
    let mut index = 0;
    while index < leases.len() {
        let (before, rest) = leases.split_at_mut(index);
        let (lease, after) = rest
            .split_first_mut()
            .expect("index is within the lease list");
        let active = per_user
            .get_mut(lease.profile.user_sid())
            .expect("every managed profile lease was counted");
        if lease.poll(stopping, *active == 1, [before, after]) {
            *active -= 1;
            leases.remove(index);
        } else {
            index += 1;
        }
    }
}

struct ActiveLease {
    pipe: Option<Pipe>,
    broker: OwnedHandle,
    broker_owner: String,
    workspace: Option<WorkspaceReview>,
    prepared_workspace: Option<PreparedWorkspaceTarget>,
    profile: ProfileLease,
    logon: Option<NativeLogon>,
    enrollment: Option<jobs::Enrollment>,
    approval: Option<LeasedProcess>,
    workspace_root: Option<LeasedProcess>,
    workspace_launch: Option<WorkspaceLaunch>,
    workspace_helpers: BTreeMap<ProfileId, (WorkspaceReview, LeasedProcess)>,
    com_probes: BTreeMap<ProfileId, LeasedProcess>,
    activation_cleanup: Vec<ActivationGrant>,
    desktop: Option<LeaseDesktop>,
    registration_deadline: Instant,
    refresh_after: Instant,
    retry_after: Instant,
    cleanup_error_reported: bool,
}

struct LeasedProcess {
    process: OwnedHandle,
    job: usize,
    workspace_desktop: Option<[u8; 16]>,
    successor: Option<jobs::SuccessorPolicy>,
    activation: Option<ActivationGrant>,
}

impl Drop for LeasedProcess {
    fn drop(&mut self) {
        // SAFETY: the handle names exactly the prompt created under this lease.
        unsafe { TerminateProcess(self.process.as_raw_handle(), 1) };
    }
}

struct LeaseDesktop {
    agent: DesktopAgent,
    approval_only: bool,
    package: Option<String>,
    pending: Option<DesktopTransition>,
}

enum DesktopTransition {
    Preparing,
    Showing(Instant),
}

impl LeaseDesktop {
    fn poll(&mut self, pipe: &Pipe, pending: u32, now: Instant) -> io::Result<bool> {
        self.agent.require_live()?;
        let Some(transition) = &self.pending else {
            return Ok(false);
        };
        if pending != 0 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let complete = match transition {
            DesktopTransition::Preparing => self.agent.ready()?,
            DesktopTransition::Showing(deadline) if now < *deadline => self.agent.shown()?,
            DesktopTransition::Showing(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "protected desktop switch timed out",
                ));
            }
        };
        if complete {
            let ready = encode_desktop_ready(self.agent.ticket());
            let response = match transition {
                DesktopTransition::Preparing => ready.as_slice(),
                DesktopTransition::Showing(_) => DESKTOP_SHOWN.as_slice(),
            };
            if !pipe.try_write(response).map_err(native)? {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            self.pending = None;
        }
        Ok(true)
    }
}

impl ActiveLease {
    fn poll(&mut self, stopping: bool, last_profile_lease: bool, peers: [&[Self]; 2]) -> bool {
        if !stopping && self.pipe.is_some() {
            match self.supervise(peers) {
                Ok(()) => return false,
                Err(error) if error.kind() == io::ErrorKind::BrokenPipe => {}
                Err(error) => {
                    #[cfg(test)]
                    crate::host::desktop::report_fixture_preparation_error(&error);
                    eprintln!("Mexasafe companion enrollment: {error}");
                }
            }
        }
        self.pipe = None;
        self.enrollment = None;
        self.prepared_workspace = None;
        self.approval = None;
        self.workspace_root = None;
        self.com_probes.clear();
        self.activation_cleanup.extend(
            std::mem::take(&mut self.workspace_helpers)
                .into_values()
                .filter_map(|(_, mut helper)| helper.activation.take()),
        );
        if Instant::now() < self.retry_after {
            return false;
        }
        self.retry_after = Instant::now() + CLEANUP_RETRY;
        let desktop_clean = if let Some(desktop) = &mut self.desktop {
            match desktop.agent.poll_cleanup() {
                Ok(true) => {
                    self.desktop = None;
                    self.cleanup_error_reported = false;
                    true
                }
                Ok(false) => false,
                Err(error) => {
                    if !self.cleanup_error_reported {
                        eprintln!("Mexasafe companion desktop cleanup: {error}");
                        self.cleanup_error_reported = true;
                    }
                    false
                }
            }
        } else {
            true
        };
        // Desktop recovery runs as LocalSystem. Drain the app logon even
        // while recovery is still pending, but keep the profile until both finish.
        let drained = self.logon.as_ref().map_or(Ok(true), jobs::logon_drained);
        match drained.and_then(|drained| {
            self.activation_cleanup
                .iter_mut()
                .try_for_each(ActivationGrant::release)?;
            self.activation_cleanup.clear();
            if !drained || !desktop_clean {
                return Ok(false);
            }
            if last_profile_lease {
                self.profile.clear_scratch().map_err(native)?;
            }
            self.profile.unload().map_err(native)?;
            Ok(true)
        }) {
            Ok(drained) => drained,
            Err(error) => {
                if !self.cleanup_error_reported {
                    eprintln!("Mexasafe companion profile cleanup: {error}");
                    self.cleanup_error_reported = true;
                }
                false
            }
        }
    }

    fn supervise(&mut self, peers: [&[Self]; 2]) -> io::Result<()> {
        let pipe = self.pipe.as_ref().ok_or(io::ErrorKind::BrokenPipe)?;
        let logon = self.logon.as_ref().ok_or(io::ErrorKind::InvalidData)?;
        require_live(self.broker.as_raw_handle())
            .map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))?;
        let pending = pending_bytes(pipe).ok_or(io::ErrorKind::BrokenPipe)?;
        let now = Instant::now();
        if self.enrollment.is_none() && now >= self.registration_deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
        if now >= self.refresh_after {
            self.profile
                .require_current_launch_policy()
                .map_err(native)?;
            if let Some(ticket) = self
                .approval
                .as_ref()
                .and_then(|prompt| prompt.workspace_desktop)
            {
                self.require_workspace_desktop(peers, ticket)?;
            }
            if let Some(enrollment) = &mut self.enrollment {
                enrollment.refresh(self.broker.as_handle(), logon)?;
            }
            self.refresh_after = now + ENROLLMENT_INTERVAL;
        }
        if let Some(desktop) = &mut self.desktop
            && desktop.poll(pipe, pending, now)?
        {
            return Ok(());
        }
        if let Some(enrollment) = &mut self.enrollment {
            if pending != 0 {
                let mut frame = [0; SUCCESSOR_REQUEST_BYTES];
                if let Some(used) = pipe.try_read(&mut frame).map_err(native)? {
                    self.profile
                        .require_current_launch_policy()
                        .map_err(native)?;
                    let isolation = authorize_companion_lease(
                        &self.broker_owner,
                        self.profile.operator_sid(),
                        self.workspace,
                    )?;
                    if let Some(handle) = decode_successor_request(&frame[..used]) {
                        if isolation.is_none() {
                            return Err(io::ErrorKind::PermissionDenied.into());
                        }
                        enrollment.refresh(self.broker.as_handle(), logon)?;
                        enrollment.confirm_successor(self.broker.as_handle(), logon, handle)?;
                        if !pipe.try_write(SUCCESSOR_ACCEPTED).map_err(native)? {
                            return Err(io::ErrorKind::WouldBlock.into());
                        }
                        return Ok(());
                    }
                    if &frame[..used] != DESKTOP_SHOW {
                        return Err(io::ErrorKind::InvalidData.into());
                    }
                    let desktop = self
                        .desktop
                        .as_mut()
                        .ok_or(io::ErrorKind::PermissionDenied)?;
                    desktop.agent.request_show()?;
                    desktop.pending = Some(DesktopTransition::Showing(now + REQUEST_TIMEOUT));
                }
            }
            return Ok(());
        }
        if pending != 0 {
            let mut frame = zeroize::Zeroizing::new([0; MAX_LEASE_FRAME_BYTES]);
            if let Some(used) = pipe.try_read(frame.as_mut()).map_err(native)? {
                self.profile
                    .require_current_launch_policy()
                    .map_err(native)?;
                let isolation = authorize_companion_lease(
                    &self.broker_owner,
                    self.profile.operator_sid(),
                    self.workspace,
                )?;
                if let Some(target) = WorkspaceTarget::decode(&frame[..used]) {
                    let review = self.workspace.ok_or(io::ErrorKind::PermissionDenied)?;
                    if self.prepared_workspace.is_some() || self.desktop.is_some() {
                        return Err(io::ErrorKind::PermissionDenied.into());
                    }
                    let pin = pin_companion_workspace_target(&self.broker_owner, review, target)?;
                    if !pipe.try_write(WORKSPACE_PREPARED).map_err(native)? {
                        return Err(io::ErrorKind::WouldBlock.into());
                    }
                    self.prepared_workspace = Some(pin);
                    return Ok(());
                }
                if isolation.is_some() && self.prepared_workspace.is_none() {
                    return Err(io::ErrorKind::PermissionDenied.into());
                }
                if let Some(request) = ComReadinessRequest::decode(&frame[..used]) {
                    let review = self.workspace.ok_or(io::ErrorKind::PermissionDenied)?;
                    let probe = self
                        .launch_com_readiness_probe(pipe, request.helper)
                        .inspect_err(|error| {
                            publish_workspace_launch_failure(
                                review.profile,
                                "companion-com-readiness-start",
                                activation_failure_status(error),
                            );
                        })?;
                    self.com_probes.insert(request.helper.profile, probe);
                    return Ok(());
                }
                if let Some(request) = WorkspaceLaunch::decode(&frame[..used]) {
                    if let Some(helper) = request.helper {
                        if self.workspace_launch
                            != Some(WorkspaceLaunch {
                                helper: None,
                                ..request
                            })
                            || self.workspace_helpers.contains_key(&helper.profile)
                        {
                            return Err(io::ErrorKind::PermissionDenied.into());
                        }
                        let child = self.launch_workspace(pipe, request)?;
                        self.workspace_helpers
                            .insert(helper.profile, (helper, child));
                    } else {
                        if self.workspace_root.is_some() {
                            return Err(io::ErrorKind::PermissionDenied.into());
                        }
                        self.workspace_root = Some(self.launch_workspace(pipe, request)?);
                        self.workspace_launch = Some(request);
                    }
                    return Ok(());
                }
                if let Some(request) = ApprovalLaunch::decode(&frame[..used]) {
                    if isolation.is_some() || self.approval.is_some() {
                        return Err(io::ErrorKind::PermissionDenied.into());
                    }
                    let ticket = self.approval_desktop(peers, request.workspace_desktop)?;
                    self.approval = Some(self.create_approval(pipe, request, ticket)?);
                    return Ok(());
                }
                if let Some(request) = DesktopRequest::decode(&frame[..used]) {
                    if self.desktop.is_some()
                        || self.approval.is_some()
                        || self.workspace_root.is_some()
                    {
                        return Err(io::ErrorKind::InvalidData.into());
                    }
                    if !matches!(
                        (isolation, request.access),
                        (None, DesktopAccess::Approval)
                            | (Some(AppIsolation::Contained), DesktopAccess::Contained)
                            | (Some(AppIsolation::Strict), DesktopAccess::Strict(_))
                    ) {
                        return Err(io::ErrorKind::PermissionDenied.into());
                    }
                    let agent = DesktopAgent::start(
                        logon.session(),
                        self.profile.user_sid(),
                        request,
                        self.profile
                            .token()
                            .ok_or(io::ErrorKind::PermissionDenied)?,
                    )?;
                    self.desktop = Some(LeaseDesktop {
                        agent,
                        approval_only: request.access == DesktopAccess::Approval,
                        package: request.access.package().map(str::to_owned),
                        pending: Some(DesktopTransition::Preparing),
                    });
                    return Ok(());
                }
                let request =
                    JobRequest::decode(&frame[..used]).ok_or(io::ErrorKind::InvalidData)?;
                if request.approval_only != isolation.is_none()
                    || self
                        .desktop
                        .as_ref()
                        .is_some_and(|desktop| request.approval_only != desktop.approval_only)
                {
                    return Err(io::ErrorKind::PermissionDenied.into());
                }
                let root = self
                    .approval
                    .as_ref()
                    .or(self.workspace_root.as_ref())
                    .ok_or(io::ErrorKind::PermissionDenied)?;
                if request.job != root.job {
                    return Err(io::ErrorKind::PermissionDenied.into());
                }
                if let Some(ticket) = root.workspace_desktop {
                    self.require_workspace_desktop(peers, ticket)?;
                }
                let enrollment = jobs::Enrollment::register(
                    self.broker.as_handle(),
                    request,
                    logon,
                    Some(root.process.as_handle()),
                    root.successor.clone(),
                    self.workspace.map(|review| review.profile),
                )?;
                if let Some(desktop) = &self.desktop {
                    enrollment.require_root_package(desktop.package.as_deref())?;
                }
                // The broker can mount as soon as it receives the acknowledgement.
                self.prepared_workspace = None;
                if !pipe.try_write(JOB_ACCEPTED).map_err(native)? {
                    return Err(io::ErrorKind::WouldBlock.into());
                }
                self.enrollment = Some(enrollment);
                self.refresh_after = now + ENROLLMENT_INTERVAL;
            }
        }
        Ok(())
    }

    fn approval_desktop(
        &self,
        peers: [&[Self]; 2],
        workspace_desktop: Option<[u8; 16]>,
    ) -> io::Result<[u8; 16]> {
        if let Some(ticket) = workspace_desktop {
            if self.desktop.is_some() {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            let workspace = self.require_workspace_desktop(peers, ticket)?;
            workspace
                .profile
                .require_current_launch_policy()
                .map_err(native)?;
            authorize_companion_lease(
                &workspace.broker_owner,
                workspace.profile.operator_sid(),
                workspace.workspace,
            )?;
            return Ok(ticket);
        }
        self.desktop
            .as_ref()
            .filter(|desktop| desktop.approval_only && desktop.pending.is_none())
            .map(|desktop| desktop.agent.ticket())
            .ok_or_else(|| io::ErrorKind::PermissionDenied.into())
    }

    fn require_workspace_desktop<'a>(
        &self,
        peers: [&'a [Self]; 2],
        ticket: [u8; 16],
    ) -> io::Result<&'a Self> {
        let (workspace, desktop) = peers
            .into_iter()
            .flatten()
            .filter_map(|peer| peer.desktop.as_ref().map(|desktop| (peer, desktop)))
            .find(|(_, desktop)| desktop.agent.ticket() == ticket)
            .ok_or(io::ErrorKind::PermissionDenied)?;
        if desktop.approval_only
            || matches!(&desktop.pending, Some(DesktopTransition::Preparing))
            || workspace.workspace.is_none()
            || workspace.pipe.as_ref().and_then(pending_bytes).is_none()
            || !self.profile.same_operator_logon(&workspace.profile)
            || self.profile.user_sid() != workspace.profile.user_sid()
            || self.logon == workspace.logon
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        // SAFETY: both service process handles remain live for comparison.
        if unsafe {
            CompareObjectHandles(
                self.broker.as_raw_handle(),
                workspace.broker.as_raw_handle(),
            )
        } == 0
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        desktop.agent.require_live()?;
        workspace
            .enrollment
            .as_ref()
            .ok_or(io::ErrorKind::PermissionDenied)?
            .require_live_application()?;
        Ok(workspace)
    }

    fn create_approval(
        &self,
        pipe: &Pipe,
        request: ApprovalLaunch,
        ticket: [u8; 16],
    ) -> io::Result<LeasedProcess> {
        let installed = companion_approval_program(&self.broker_owner)?;
        let token = self
            .profile
            .token()
            .ok_or(io::ErrorKind::PermissionDenied)?;
        let job = jobs::borrow_empty_launch_job(self.broker.as_handle(), request.job, false)?;
        let (process, thread) = create_companion_approval(
            token,
            &self.broker_owner,
            self.profile.user_sid(),
            job.as_handle(),
            request.directory,
            ticket,
            installed,
        )
        .map_err(native)?;
        drop(job);
        let prompt = LeasedProcess {
            process,
            job: request.job,
            workspace_desktop: request.workspace_desktop,
            successor: None,
            activation: None,
        };
        self.publish_process(pipe, prompt, thread)
    }

    fn launch_workspace(&self, pipe: &Pipe, request: WorkspaceLaunch) -> io::Result<LeasedProcess> {
        let review = self.workspace.ok_or(io::ErrorKind::PermissionDenied)?;
        let workspace = self
            .prepared_workspace
            .as_ref()
            .ok_or(io::ErrorKind::PermissionDenied)?;
        let desktop = self
            .desktop
            .as_ref()
            .map(|desktop| (desktop.agent.ticket(), desktop.package.as_deref()));
        let installed = companion_workspace_program(
            &self.broker_owner,
            review,
            workspace,
            request.scope,
            desktop.is_some(),
            request.helper,
        )?;
        let successor = installed.successor.clone();
        let activation = installed.local_com.as_ref().and_then(|registration| {
            (installed.isolation == AppIsolation::Strict).then(|| {
                (
                    registration.clone(),
                    installed.path.clone(),
                    installed.arguments.clone(),
                )
            })
        });
        let job = if request.helper.is_some() {
            let root = self
                .workspace_root
                .as_ref()
                .ok_or(io::ErrorKind::PermissionDenied)?;
            jobs::borrow_workspace_job(
                self.broker.as_handle(),
                request.job,
                root.process.as_handle(),
            )?
        } else {
            jobs::borrow_empty_launch_job(self.broker.as_handle(), request.job, true)?
        };
        let (process, thread) = create_companion_workspace(
            &self.profile,
            &self.broker_owner,
            job.as_handle(),
            request,
            desktop,
            installed,
        )
        .map_err(|error| {
            let (stage, status) = match &error {
                LaunchError::RuntimeProfile(stage, status) => (*stage, Some(*status)),
                LaunchError::ProcessPreparation(stage, error) => (*stage, error.raw_os_error()),
                LaunchError::Windows(error)
                | LaunchError::Peer(crate::ipc::windows::Error::Windows(error)) => {
                    ("companion-process-preparation", error.raw_os_error())
                }
                LaunchError::UnexpectedContainer => ("companion-process-container", None),
                LaunchError::UnexpectedImage => ("companion-process-image", None),
                LaunchError::UnexpectedJob => ("companion-process-job", None),
                _ => ("companion-process-verification", None),
            };
            publish_workspace_launch_failure(review.profile, stage, status);
            native(error)
        })?;
        drop(job);
        let mut child = LeasedProcess {
            process,
            job: request.job,
            workspace_desktop: None,
            successor,
            activation: None,
        };
        if let Some((registration, executable, arguments)) = activation {
            let token = self
                .profile
                .token()
                .ok_or(io::ErrorKind::PermissionDenied)?;
            let package = crate::ipc::windows::process_package_sid(child.process.as_handle())
                .map_err(|error| match error {
                    crate::ipc::windows::Error::Windows(error) => error,
                    other => native(other),
                })
                .inspect_err(|error| {
                    publish_workspace_launch_failure(
                        review.profile,
                        "companion-com-package",
                        activation_failure_status(error),
                    );
                })?;
            let mut failure_stage = "companion-com-registration";
            child.activation = ActivationGrant::grant(
                &registration,
                &executable,
                &arguments,
                token,
                self.profile.user_sid(),
                &package,
                &mut failure_stage,
            )
            .inspect_err(|error| {
                publish_workspace_launch_failure(
                    review.profile,
                    failure_stage,
                    activation_failure_status(error),
                );
            })?;
        }
        self.publish_process(pipe, child, thread)
    }

    fn launch_com_readiness_probe(
        &self,
        pipe: &Pipe,
        review: WorkspaceReview,
    ) -> io::Result<LeasedProcess> {
        let workspace_review = self.workspace.ok_or(io::ErrorKind::PermissionDenied)?;
        let workspace = self
            .prepared_workspace
            .as_ref()
            .ok_or(io::ErrorKind::PermissionDenied)?;
        let launch = self
            .workspace_launch
            .ok_or(io::ErrorKind::PermissionDenied)?;
        let root = self
            .workspace_root
            .as_ref()
            .ok_or(io::ErrorKind::PermissionDenied)?;
        let (retained_review, helper) = self
            .workspace_helpers
            .get(&review.profile)
            .ok_or(io::ErrorKind::PermissionDenied)?;
        if *retained_review != review
            || launch.container.is_none()
            || self.enrollment.is_some()
            || self.com_probes.contains_key(&review.profile)
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        require_live(root.process.as_raw_handle()).map_err(native)?;
        require_live(helper.process.as_raw_handle()).map_err(native)?;
        let desktop = self
            .desktop
            .as_ref()
            .map(|desktop| (desktop.agent.ticket(), desktop.package.as_deref()));
        let mut installed = companion_workspace_program(
            &self.broker_owner,
            workspace_review,
            workspace,
            launch.scope,
            desktop.is_some(),
            Some(review),
        )?;
        if installed.isolation != AppIsolation::Strict
            || !installed
                .image
                .matches_process(helper.process.as_handle())?
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let token = self
            .profile
            .token()
            .ok_or(io::ErrorKind::PermissionDenied)?;
        let registration = installed
            .local_com
            .take()
            .ok_or(io::ErrorKind::PermissionDenied)?;
        let class = readiness_class(&registration, &installed.path, &installed.arguments, token)?;
        let (path, image) = companion_profile_program(&self.broker_owner)?;
        installed.path = path;
        installed.image = image;
        installed.arguments = vec!["probe-local-com".to_owned(), class];
        installed.required_settings.clear();
        installed.successor = None;
        let job = jobs::borrow_workspace_job(
            self.broker.as_handle(),
            launch.job,
            root.process.as_handle(),
        )?;
        let (process, thread) = create_companion_workspace(
            &self.profile,
            &self.broker_owner,
            job.as_handle(),
            launch,
            desktop,
            installed,
        )
        .map_err(|error| match error {
            LaunchError::ProcessPreparation(_, error) | LaunchError::Windows(error) => error,
            other => native(other),
        })?;
        let probe = LeasedProcess {
            process,
            job: launch.job,
            workspace_desktop: None,
            successor: None,
            activation: None,
        };
        send_process_handles(
            pipe,
            &self.broker,
            probe.process.as_handle(),
            thread.as_handle(),
            Instant::now() + REQUEST_TIMEOUT,
        )?;
        Ok(probe)
    }

    fn publish_process(
        &self,
        pipe: &Pipe,
        child: LeasedProcess,
        thread: OwnedHandle,
    ) -> io::Result<LeasedProcess> {
        send_process_handles(
            pipe,
            &self.broker,
            child.process.as_handle(),
            thread.as_handle(),
            self.registration_deadline,
        )?;
        Ok(child)
    }
}

pub(super) fn send_process_handles(
    pipe: &Pipe,
    broker: &OwnedHandle,
    process: BorrowedHandle<'_>,
    thread: BorrowedHandle<'_>,
    deadline: Instant,
) -> io::Result<()> {
    if Instant::now() >= deadline || !connected(pipe) {
        return Err(io::ErrorKind::TimedOut.into());
    }
    let process = duplicate_to_broker(process, broker, PROCESS_ALL_ACCESS)?;
    let thread = duplicate_to_broker(thread, broker, THREAD_ALL_ACCESS)
        .inspect_err(|_| close_unpublished_handle(broker, process))?;
    let result = encode_created_process(process as usize, thread as usize)
        .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidData))
        .and_then(|frame| {
            if pipe.try_write(&frame).map_err(native)? {
                Ok(())
            } else {
                Err(io::ErrorKind::WouldBlock.into())
            }
        });
    if result.is_err() {
        close_unpublished_handle(broker, thread);
        close_unpublished_handle(broker, process);
    }
    result
}

fn launch_browser(
    pipe: &Pipe,
    broker: &OwnedHandle,
    owner: &str,
    request: BrowserLaunch<'_>,
    deadline: Instant,
    stopping: &impl Fn() -> bool,
) -> io::Result<()> {
    let interactive = InteractiveSession::observe(request.session).map_err(native)?;
    let token = workspace_operator_token(request.session, request.logon_id, request.operator_sid)
        .map_err(native)?;
    let installed = browser_launch_program(owner, request)?;
    let job = jobs::borrow_empty_launch_job(broker.as_handle(), request.job, false)?;
    if stopping() || !connected(pipe) || Instant::now() >= deadline {
        return Err(io::ErrorKind::TimedOut.into());
    }
    require_live(broker.as_raw_handle()).map_err(native)?;
    let (process, thread) = create_folder_browser(
        token.as_handle(),
        owner,
        job.as_handle(),
        request,
        installed,
    )
    .map_err(native)?;
    drop(job);
    let transferred = (|| {
        if stopping() {
            return Err(io::ErrorKind::Interrupted.into());
        }
        interactive.require_current().map_err(native)?;
        workspace_operator_token(request.session, request.logon_id, request.operator_sid)
            .map_err(native)?;
        send_process_handles(
            pipe,
            broker,
            process.as_handle(),
            thread.as_handle(),
            deadline,
        )
    })();
    if transferred.is_err() {
        // SAFETY: this is the exact suspended process and it was not transferred.
        unsafe { TerminateProcess(process.as_raw_handle(), 1) };
    }
    transferred
}

struct SignedInWorkspaceLease {
    pipe: Option<Pipe>,
    broker: OwnedHandle,
    interactive: InteractiveSession,
    session: u32,
    logon_id: u64,
    operator_sid: String,
    review: WorkspaceReview,
    prepared_workspace: Option<(SignedInWorkspaceScope, PreparedWorkspaceTarget)>,
    desktop: Option<(LeaseDesktop, WorkspaceProgram)>,
    process: Option<LeasedProcess>,
    approval: Option<OwnedHandle>,
    active: bool,
    registration_deadline: Instant,
    retry_cleanup_after: Instant,
    cleanup_error_reported: bool,
}

impl SignedInWorkspaceLease {
    fn open(
        pipe: Pipe,
        owner: &str,
        request: SignedInWorkspaceOpen<'_>,
        deadline: Instant,
        stopping: &impl Fn() -> bool,
    ) -> io::Result<Self> {
        let broker = authenticate_broker(&pipe, owner, deadline)?;
        let interactive = InteractiveSession::observe(request.session).map_err(native)?;
        authorize_signed_in_workspace(owner, request)?;
        workspace_operator_token(request.session, request.logon_id, request.operator_sid)
            .map_err(native)?;
        interactive.require_current().map_err(native)?;
        require_live(broker.as_raw_handle()).map_err(native)?;
        if stopping() || Instant::now() >= deadline || !connected(&pipe) {
            return Err(io::ErrorKind::TimedOut.into());
        }
        if !pipe.try_write(SIGNED_IN_READY).map_err(native)? {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        Ok(Self {
            pipe: Some(pipe),
            broker,
            interactive,
            session: request.session,
            logon_id: request.logon_id,
            operator_sid: request.operator_sid.to_owned(),
            review: request.review,
            prepared_workspace: None,
            desktop: None,
            process: None,
            approval: None,
            active: false,
            registration_deadline: Instant::now() + REGISTRATION_TIMEOUT,
            retry_cleanup_after: Instant::now(),
            cleanup_error_reported: false,
        })
    }

    fn is_current(&self) -> bool {
        (self.active || Instant::now() < self.registration_deadline)
            && require_live(self.broker.as_raw_handle()).is_ok()
            && self.interactive.require_current().is_ok()
    }

    fn poll(&mut self, owner: Option<&str>) -> bool {
        if let Some(owner) = owner
            && self.pipe.is_some()
        {
            match self.supervise(owner) {
                Ok(true) => return true,
                Ok(false) => {}
                Err(error) => eprintln!("Mexasafe signed-in workspace lease: {error}"),
            }
        }
        self.pipe = None;
        self.approval = None;
        self.process = None;
        self.prepared_workspace = None;
        let Some((desktop, _)) = &mut self.desktop else {
            return false;
        };
        let now = Instant::now();
        if now < self.retry_cleanup_after {
            return true;
        }
        self.retry_cleanup_after = now + CLEANUP_RETRY;
        match desktop.agent.poll_cleanup() {
            Ok(complete) => !complete,
            Err(error) => {
                if !self.cleanup_error_reported {
                    eprintln!("Mexasafe signed-in desktop cleanup: {error}");
                    self.cleanup_error_reported = true;
                }
                true
            }
        }
    }

    fn supervise(&mut self, owner: &str) -> io::Result<bool> {
        let Some(pipe) = &self.pipe else {
            return Ok(false);
        };
        if !self.is_current() {
            return Ok(false);
        }
        let Some(pending) = pending_bytes(pipe) else {
            return Ok(false);
        };
        if let Some(process) = &self.process {
            require_live(process.process.as_raw_handle()).map_err(native)?;
        }
        if let Some((desktop, _)) = &mut self.desktop {
            let showing = matches!(desktop.pending, Some(DesktopTransition::Showing(_)));
            if desktop.poll(pipe, pending, Instant::now())? {
                self.active |= showing && desktop.pending.is_none();
                return Ok(true);
            }
        }
        if pending == 0 {
            return Ok(true);
        }
        let mut frame = zeroize::Zeroizing::new([0; MAX_LEASE_FRAME_BYTES]);
        let Some(used) = pipe.try_read(frame.as_mut()).map_err(native)? else {
            return Ok(true);
        };
        let request = SignedInWorkspaceOpen {
            operator_sid: &self.operator_sid,
            session: self.session,
            logon_id: self.logon_id,
            review: self.review,
        };
        if &frame[..used] == DESKTOP_SHOW {
            let (desktop, _) = self
                .desktop
                .as_mut()
                .ok_or(io::ErrorKind::PermissionDenied)?;
            if self.process.is_none() {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            if self.active {
                require_live(
                    self.approval
                        .as_ref()
                        .ok_or(io::ErrorKind::PermissionDenied)?
                        .as_raw_handle(),
                )
                .map_err(native)?;
            }
            workspace_operator_token(self.session, self.logon_id, &self.operator_sid)
                .map_err(native)?;
            desktop.agent.request_show()?;
            desktop.pending = Some(DesktopTransition::Showing(Instant::now() + REQUEST_TIMEOUT));
            return Ok(true);
        }
        if let Some(approval) = ApprovalLaunch::decode(&frame[..used]) {
            let (desktop, _) = self
                .desktop
                .as_ref()
                .ok_or(io::ErrorKind::PermissionDenied)?;
            if !self.active
                || self.process.is_none()
                || approval.workspace_desktop != Some(desktop.agent.ticket())
                || approval.directory == [0; 16]
            {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            authorize_signed_in_workspace(owner, request)?;
            let token = workspace_operator_token(self.session, self.logon_id, &self.operator_sid)
                .map_err(native)?;
            let (_, image, _) = companion_approval_program(owner)?;
            let job = jobs::borrow_empty_launch_job(self.broker.as_handle(), approval.job, false)?;
            let deadline = Instant::now() + REQUEST_TIMEOUT;
            let (process, thread) =
                desktop
                    .agent
                    .create_approval(job.as_handle(), approval.directory, deadline)?;
            verify_signed_in_desktop_process(
                token.as_handle(),
                job.as_handle(),
                &image,
                CodePolicy::NoDynamicCode,
                process.as_handle(),
                thread.as_handle(),
            )
            .map_err(native)?;
            if !self.is_current() {
                return Ok(false);
            }
            send_process_handles(
                pipe,
                &self.broker,
                process.as_handle(),
                thread.as_handle(),
                deadline,
            )?;
            self.approval = Some(process);
            return Ok(true);
        }
        if let Some(launch) = WorkspaceLaunch::decode(&frame[..used]) {
            if self.process.is_some() || launch.container.is_some() || launch.helper.is_some() {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            let (desktop, program) = self
                .desktop
                .as_ref()
                .ok_or(io::ErrorKind::PermissionDenied)?;
            let (scope, workspace) = self
                .prepared_workspace
                .as_ref()
                .ok_or(io::ErrorKind::PermissionDenied)?;
            if scope.folder_bytes() != launch.scope {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            let token = workspace_operator_token(self.session, self.logon_id, &self.operator_sid)
                .map_err(native)?;
            let job = jobs::borrow_empty_launch_job(self.broker.as_handle(), launch.job, false)?;
            let (process, thread) = desktop.agent.create_workspace(
                DesktopHelperLaunch {
                    job: job.as_raw_handle() as usize,
                    directory: launch.directory,
                    operator: request,
                    workspace: SignedInWorkspaceTarget {
                        scope: *scope,
                        target: workspace.target(),
                    },
                },
                self.registration_deadline,
            )?;
            let process = LeasedProcess {
                process,
                job: launch.job,
                workspace_desktop: Some(desktop.agent.ticket()),
                successor: None,
                activation: None,
            };
            verify_signed_in_workspace_process(
                token.as_handle(),
                job.as_handle(),
                program,
                process.process.as_handle(),
                thread.as_handle(),
            )
            .map_err(native)?;
            if !self.is_current() {
                return Ok(false);
            }
            send_process_handles(
                pipe,
                &self.broker,
                process.process.as_handle(),
                thread.as_handle(),
                self.registration_deadline,
            )?;
            self.process = Some(process);
            return Ok(true);
        }
        if let Some(desktop_request) = DesktopRequest::decode(&frame[..used]) {
            if self.desktop.is_some() || desktop_request.access != DesktopAccess::SignedInContained
            {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            let (scope, workspace) = self
                .prepared_workspace
                .as_ref()
                .ok_or(io::ErrorKind::PermissionDenied)?;
            let program = signed_in_workspace_program(owner, request, *scope, workspace)?;
            let token = workspace_operator_token(self.session, self.logon_id, &self.operator_sid)
                .map_err(native)?;
            if !self.is_current() || !connected(pipe) {
                return Ok(false);
            }
            self.desktop = Some((
                LeaseDesktop {
                    agent: DesktopAgent::start(
                        self.session,
                        &self.operator_sid,
                        desktop_request,
                        token.as_handle(),
                    )?,
                    approval_only: false,
                    package: None,
                    pending: Some(DesktopTransition::Preparing),
                },
                program,
            ));
            return Ok(true);
        }
        if self.prepared_workspace.is_some() {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let target =
            SignedInWorkspaceTarget::decode(&frame[..used]).ok_or(io::ErrorKind::InvalidData)?;
        let pin = pin_signed_in_workspace_target(owner, request, target)?;
        workspace_operator_token(self.session, self.logon_id, &self.operator_sid)
            .map_err(native)?;
        if !self.is_current() || !connected(pipe) {
            return Ok(false);
        }
        if !pipe.try_write(WORKSPACE_PREPARED).map_err(native)? {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        self.prepared_workspace = Some((target.scope, pin));
        Ok(true)
    }
}

fn acquire(
    pipe: Pipe,
    owner: &str,
    stopping: &impl Fn() -> bool,
    leases: &mut Vec<ActiveLease>,
    signed_in_leases: &mut Vec<SignedInWorkspaceLease>,
) -> io::Result<Option<ActiveLease>> {
    let deadline = Instant::now() + REQUEST_TIMEOUT;
    let mut frame = [0; MAX_INITIAL_FRAME_BYTES];
    let used = loop {
        if stopping() || Instant::now() >= deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
        if let Some(used) = pipe.try_read(&mut frame).map_err(native)? {
            break used;
        }
        if pending_bytes(&pipe).is_none() {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        // The listener also owns supervision for workspaces on other pipes.
        poll_active_leases(leases, signed_in_leases, owner);
        thread::sleep(POLL);
    };
    if let Some(request) = SignedInWorkspaceOpen::decode(&frame[..used]) {
        signed_in_leases.push(SignedInWorkspaceLease::open(
            pipe, owner, request, deadline, stopping,
        )?);
        return Ok(None);
    }
    if let Some(request) = BrowserLaunch::decode(&frame[..used]) {
        let broker = authenticate_broker(&pipe, owner, deadline)?;
        launch_browser(&pipe, &broker, owner, request, deadline, stopping)?;
        // Keep the pipe live while the client reads the handles and verifies
        // the server. This connection never accepts a second request.
        let reply_deadline = Instant::now() + REQUEST_TIMEOUT;
        while connected(&pipe) && !stopping() && Instant::now() < reply_deadline {
            poll_active_leases(leases, signed_in_leases, owner);
            thread::sleep(POLL);
        }
        return Ok(None);
    }
    let request = OpenRequest::decode(&frame[..used]).ok_or(io::ErrorKind::InvalidData)?;
    let broker = authenticate_broker(&pipe, owner, deadline)?;
    authorize_companion_lease(owner, request.operator_sid, request.workspace)?;
    let waiting_pipe = &pipe;
    let (profile, setup) = ProfileLease::open(request.operator_sid, request.session, |sid| {
        loop {
            if stopping() || !connected(waiting_pipe) {
                return Err(ProfileError::Windows(
                    "wait for previous companion profile cleanup",
                    io::Error::from(io::ErrorKind::BrokenPipe),
                ));
            }
            if Instant::now() >= deadline {
                return Err(ProfileError::Windows(
                    "wait for previous companion profile cleanup",
                    io::Error::from(io::ErrorKind::TimedOut),
                ));
            }
            if !leases.iter().any(|lease| {
                lease.profile.user_sid() == sid
                    && lease
                        .pipe
                        .as_ref()
                        .is_none_or(|pipe| pending_bytes(pipe).is_none())
            }) {
                break;
            }
            poll_active_leases(leases, signed_in_leases, owner);
            thread::sleep(POLL);
        }
        Ok(leases
            .iter()
            .filter(|lease| lease.pipe.is_some())
            .map(|lease| &lease.profile)
            .find(|profile| profile.user_sid() == sid))
    })
    .map_err(native)?;
    let mut lease = ActiveLease {
        pipe: None,
        broker,
        broker_owner: owner.to_owned(),
        workspace: request.workspace,
        prepared_workspace: None,
        profile,
        logon: None,
        enrollment: None,
        approval: None,
        workspace_root: None,
        workspace_launch: None,
        workspace_helpers: BTreeMap::new(),
        com_probes: BTreeMap::new(),
        activation_cleanup: Vec::new(),
        desktop: None,
        registration_deadline: Instant::now() + REGISTRATION_TIMEOUT,
        refresh_after: Instant::now(),
        retry_after: Instant::now(),
        cleanup_error_reported: false,
    };
    let delivery = (|| {
        setup.map_err(native)?;
        if stopping() || !connected(&pipe) {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        require_live(lease.broker.as_raw_handle()).map_err(native)?;
        lease
            .profile
            .require_current_launch_policy()
            .map_err(native)?;
        authorize_companion_lease(owner, request.operator_sid, request.workspace)?;
        let token = lease
            .profile
            .token()
            .ok_or(io::ErrorKind::PermissionDenied)?;
        let logon = NativeLogon::from_primary(token).map_err(native)?;
        let remote = duplicate_to_broker(
            token,
            &lease.broker,
            TOKEN_ASSIGN_PRIMARY | TOKEN_DUPLICATE | TOKEN_IMPERSONATE | TOKEN_QUERY,
        )?;
        let frame = encode_token(remote as usize, lease.profile.unencrypted_profile())
            .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidData));
        let published = frame.and_then(|frame| {
            if pipe.try_write(&frame).map_err(native)? {
                Ok(())
            } else {
                Err(io::ErrorKind::WouldBlock.into())
            }
        });
        if let Err(error) = published {
            close_unpublished_handle(&lease.broker, remote);
            return Err(error);
        }
        lease.logon = Some(logon);
        lease.pipe = Some(pipe);
        Ok(())
    })();
    if let Err(error) = delivery {
        leases.push(lease);
        return Err(error);
    }
    Ok(Some(lease))
}

fn connected(pipe: &Pipe) -> bool {
    pending_bytes(pipe) == Some(0)
}

fn pending_bytes(pipe: &Pipe) -> Option<u32> {
    let mut pending = 0;
    // SAFETY: the pipe is live and pending is writable. Peek consumes nothing.
    let available = unsafe {
        PeekNamedPipe(
            pipe.handle.as_raw_handle(),
            null_mut(),
            0,
            null_mut(),
            &mut pending,
            null_mut(),
        )
    };
    (available != 0).then_some(pending)
}

fn authenticate_broker(pipe: &Pipe, owner: &str, deadline: Instant) -> io::Result<OwnedHandle> {
    let message =
        capture_message_token(pipe.handle.as_raw_handle(), TOKEN_QUERY).map_err(native)?;
    if token_user_sid(message.as_handle()).map_err(native)? != owner {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let (installed, installed_owner) = pin_broker(deadline).map_err(native)?;
    let mut client_pid = 0;
    // SAFETY: the pipe handle and PID output are live.
    if unsafe { GetNamedPipeClientProcessId(pipe.handle.as_raw_handle(), &mut client_pid) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: SCM supplied the installed process object already pinned here.
    let installed_pid = unsafe { GetProcessId(installed.as_raw_handle()) };
    if client_pid == 0 || client_pid != installed_pid || installed_owner != owner {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    // SAFETY: OpenProcess returns an owned non-inheritable handle.
    let process = own_token(unsafe {
        OpenProcess(
            PROCESS_DUP_HANDLE | PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
            0,
            client_pid,
        )
    })?;
    // SAFETY: both retained handles must name the same process object.
    if unsafe { CompareObjectHandles(process.as_raw_handle(), installed.as_raw_handle()) } == 0 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let primary = process_token(process.as_raw_handle()).map_err(native)?;
    if token_user_sid(primary.as_handle()).map_err(native)? != owner {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    require_live(process.as_raw_handle()).map_err(native)?;
    Ok(process)
}

fn duplicate_to_broker(
    handle: std::os::windows::io::BorrowedHandle<'_>,
    broker: &OwnedHandle,
    access: u32,
) -> io::Result<windows_sys::Win32::Foundation::HANDLE> {
    let mut remote = null_mut();
    // SAFETY: this publishes a non-inheritable handle with the required access into
    // the authenticated process. The remote value is never closed locally.
    if unsafe {
        DuplicateHandle(
            GetCurrentProcess(),
            handle.as_raw_handle(),
            broker.as_raw_handle(),
            &mut remote,
            access,
            0,
            0,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(remote)
}

fn close_unpublished_handle(broker: &OwnedHandle, remote: windows_sys::Win32::Foundation::HANDLE) {
    let mut local = null_mut();
    // SAFETY: the response was not published, so only this routine owns the
    // remote value. DUPLICATE_CLOSE_SOURCE closes it in the broker only.
    if unsafe {
        DuplicateHandle(
            broker.as_raw_handle(),
            remote,
            GetCurrentProcess(),
            &mut local,
            0,
            0,
            DUPLICATE_CLOSE_SOURCE | DUPLICATE_SAME_ACCESS,
        )
    } != 0
    {
        let _ = own_token(local);
    }
}

fn native(error: impl std::fmt::Debug) -> io::Error {
    io::Error::other(format!("{error:?}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{os::windows::io::FromRawHandle, ptr::null};
    use windows_sys::Win32::{
        Foundation::INVALID_HANDLE_VALUE,
        Storage::FileSystem::{CreateFileW, OPEN_EXISTING},
    };

    #[test]
    fn companion_listener_retains_the_pipe_name_and_detects_disconnect() {
        let owner = service_user_sid().unwrap();
        let descriptor = Descriptor::parse(&format!("O:{owner}D:P(A;;GA;;;{owner})")).unwrap();
        let mut nonce = [0; 16];
        getrandom::fill(&mut nonce).unwrap();
        let name = format!(
            r"\\.\pipe\Mexasafe.CompanionFixture.{:032x}",
            u128::from_le_bytes(nonce)
        );
        let connect = || {
            let name = super::super::wide(&name);
            // SAFETY: the path is terminated and no attributes are inherited.
            let client = unsafe {
                CreateFileW(
                    name.as_ptr(),
                    PIPE_CLIENT_ACCESS,
                    0,
                    null(),
                    OPEN_EXISTING,
                    0,
                    null_mut(),
                )
            };
            assert_ne!(client, INVALID_HANDLE_VALUE);
            // SAFETY: successful CreateFileW returned an owned test pipe.
            unsafe { OwnedHandle::from_raw_handle(client) }
        };
        let mut first = Pipe::create_instance(&name, &descriptor, 64, 2, true).unwrap();
        let first_client = connect();
        assert!(first.try_connect().unwrap());
        let mut second = Pipe::create_instance(&name, &descriptor, 64, 2, false).unwrap();
        let second_client = connect();
        assert!(second.try_connect().unwrap());
        drop(first_client);
        assert_eq!(pending_bytes(&first), None);
        assert!(connected(&second));
        drop(first);
        drop(second_client);
        assert_eq!(pending_bytes(&second), None);
    }
}
