//! Launch a suspended approved process under a verified primary user token.
//! The broker must supply a verified, non-elevated primary user token and an
//! executable, dependency set and workspace protected by installation ACLs.

use std::{
    ffi::c_void,
    io,
    mem::size_of,
    os::windows::{
        ffi::OsStrExt,
        io::{AsHandle, AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle},
    },
    path::{Component, Path, PathBuf, Prefix},
    ptr::{null, null_mut},
    sync::{Arc, Weak},
    time::{Duration, Instant},
};

#[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
use crate::documents::endpoint::workspace::admission::JobAdmission;

use vault_protocol::{
    SessionId,
    windows::companion::{
        BrowserLaunch, ComReadinessRequest, DesktopAccess, DesktopLabels, DesktopRequest,
        LeaseConnection, SignedInWorkspaceOpen, SignedInWorkspaceTarget, WorkspaceLaunch,
        WorkspaceReview, WorkspaceTarget,
    },
};
use windows_sys::Win32::{
    Foundation::{
        DuplicateHandle, ERROR_INSUFFICIENT_BUFFER, HANDLE, RtlNtStatusToDosError, WAIT_FAILED,
        WAIT_OBJECT_0, WAIT_TIMEOUT,
    },
    Security::{
        FreeSid, GetLengthSid, IsValidSid, Isolation::DeriveAppContainerSidFromAppContainerName,
        PSID, SECURITY_CAPABILITIES, SID_AND_ATTRIBUTES, TOKEN_ASSIGN_PRIMARY, TOKEN_DUPLICATE,
        TOKEN_QUERY,
    },
    Storage::FileSystem::{
        FILE_GENERIC_READ, GetFileAttributesW, INVALID_FILE_ATTRIBUTES, SYNCHRONIZE,
    },
    System::{
        JobObjects::{
            CreateJobObjectW, IsProcessInJob, JOB_OBJECT_LIMIT_ACTIVE_PROCESS,
            JOB_OBJECT_LIMIT_BREAKAWAY_OK, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
            JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK, JOB_OBJECT_UILIMIT_EXITWINDOWS,
            JOB_OBJECT_UILIMIT_HANDLES, JOB_OBJECT_UILIMIT_READCLIPBOARD,
            JOB_OBJECT_UILIMIT_WRITECLIPBOARD, JOBOBJECT_BASIC_ACCOUNTING_INFORMATION,
            JOBOBJECT_BASIC_UI_RESTRICTIONS, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
            JobObjectBasicAccountingInformation, JobObjectBasicUIRestrictions,
            JobObjectExtendedLimitInformation, QueryInformationJobObject, SetInformationJobObject,
            TerminateJobObject,
        },
        LibraryLoader::{GetModuleHandleW, GetProcAddress},
        SystemInformation::GetSystemWindowsDirectoryW,
        Threading::{
            CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, CreateProcessAsUserW,
            DeleteProcThreadAttributeList, EXTENDED_STARTUPINFO_PRESENT, GetCurrentProcess,
            GetProcessMitigationPolicy, InitializeProcThreadAttributeList,
            LPPROC_THREAD_ATTRIBUTE_LIST, PROC_THREAD_ATTRIBUTE_ALL_APPLICATION_PACKAGES_POLICY,
            PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
            PROC_THREAD_ATTRIBUTE_JOB_LIST, PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY,
            PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, PROCESS_ALL_ACCESS, PROCESS_DUP_HANDLE,
            PROCESS_INFORMATION, PROCESS_MITIGATION_POLICY, PROCESS_QUERY_LIMITED_INFORMATION,
            PROCESS_SYNCHRONIZE, PROCESS_TERMINATE, ProcessChildProcessPolicy,
            ProcessDynamicCodePolicy, ProcessImageLoadPolicy, ProcessSignaturePolicy, ResumeThread,
            STARTUPINFOEXW, THREAD_ALL_ACCESS, TerminateProcess, UpdateProcThreadAttribute,
            WaitForSingleObject,
        },
        WindowsProgramming::{
            PROCESS_CREATION_ALL_APPLICATION_PACKAGES_OPT_OUT,
            PROCESS_CREATION_CHILD_PROCESS_RESTRICTED,
        },
    },
};

mod app_settings;
mod bootstrap;
#[cfg(test)]
mod broker_fixture;
pub mod companion;
#[cfg(all(test, feature = "dokany-pilot", mexasafe_native_workspace))]
pub(crate) mod console_fixture;
pub(crate) mod local_com;
mod modules;
pub mod named_workspace;
mod runtime_profile;
#[cfg(test)]
pub(crate) mod station_fixture;
#[cfg(test)]
pub(crate) mod storage_fixture;
#[cfg(test)]
mod workspace_fixture;
pub(crate) use modules::{InitialModuleCheck, RequiredModule};

use bootstrap::Workspace;

use crate::{
    application_image::CodePolicy,
    installed_policy::{AppIsolation, WorkspaceFileArgument},
    ipc::windows::{
        self, BoundPeer, LaunchIdentity,
        endpoint::{self, Endpoint},
    },
    sessions::ExecutionIdentity,
    windows_security::{
        ApplicationFileIdentity, Descriptor, PinnedApplication, pin_application_image,
    },
};

// WinBase.h defines IMAGE_LOAD_NO_REMOTE_ALWAYS_ON, IMAGE_LOAD_NO_LOW_LABEL_ALWAYS_ON,
// and IMAGE_LOAD_PREFER_SYSTEM32_ALWAYS_ON in the first mitigation DWORD64.
const IMAGE_LOAD_MITIGATIONS: u64 = (1 << 52) | (1 << 56) | (1 << 60);
// WinBase.h defines these in the first process creation mitigation DWORD64.
const PROHIBIT_DYNAMIC_CODE: u64 = 1 << 36;
const BLOCK_NON_MICROSOFT_BINARIES: u64 = 1 << 44;
const DISABLE_EXTENSION_POINTS: u64 = 1 << 32;
// WinNT.h exposes the effective mitigation settings as the first three Flags bits.
const REQUIRED_IMAGE_LOAD_FLAGS: u32 = 0b111;
const NO_CHILD_PROCESS_CREATION: u32 = 1 << 0;
const ALLOW_SECURE_PROCESS_CREATION: u32 = 1 << 2;
const REQUIRED_UI_RESTRICTIONS: u32 = JOB_OBJECT_UILIMIT_READCLIPBOARD
    | JOB_OBJECT_UILIMIT_WRITECLIPBOARD
    | JOB_OBJECT_UILIMIT_HANDLES
    | JOB_OBJECT_UILIMIT_EXITWINDOWS;

#[derive(Debug)]
pub enum Error {
    Windows(io::Error),
    ProcessPreparation(&'static str, io::Error),
    Entropy(getrandom::Error),
    AppContainer(i32),
    RuntimeProfile(&'static str, i32),
    LowBoxToken(io::Error),
    LaunchProcess {
        error: io::Error,
        workspace_directory_error: Option<i32>,
    },
    RequiredHelperExited(u32),
    InvalidInput,
    Peer(windows::Error),
    CompanionRuntime(vault_protocol::windows::Error),
    WorkspaceRuntime(&'static str, vault_protocol::windows::Error),
    UnexpectedContainer,
    UnexpectedUser,
    UnexpectedObjectSecurity,
    UnexpectedImage,
    UnexpectedImageLoadPolicy,
    UnexpectedCodePolicy,
    UnexpectedChildPolicy,
    UnexpectedJob,
    UntrustedWorkspace,
    Endpoint(endpoint::Error),
    ResumeState,
}

impl Error {
    // ADR 0776: retain the failing Windows operation for installed launch diagnostics.
    fn at_process_stage(self, stage: &'static str) -> Self {
        match self {
            Self::Windows(error)
            | Self::LaunchProcess {
                error,
                workspace_directory_error: None,
            } => Self::ProcessPreparation(stage, error),
            error => error,
        }
    }
}

pub struct SuspendedProcess {
    restricted: RestrictedProcess,
    thread: OwnedHandle,
    workspace_helper_startups: Vec<SuspendedWorkspaceHelper>,
    container_sid: Option<Vec<u8>>,
    launch: LaunchIdentity,
    isolation: AppIsolation,
    less_privileged_container: bool,
    allow_children: bool,
    required_loaded_modules: Vec<RequiredModule>,
    folder_wide_edit: bool,
    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    workspace_helpers: Vec<WorkspaceImage>,
    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    workspace_code: CodePolicy,
}

struct SuspendedWorkspaceHelper {
    process: Arc<OwnedHandle>,
    thread: OwnedHandle,
    readiness: Option<(OwnedHandle, OwnedHandle)>,
}

#[derive(Clone, Default)]
pub(crate) struct LaunchPolicy {
    // ADR 0776: only explicitly qualified profiles select Contained.
    pub(crate) isolation: AppIsolation,
    pub(crate) code: CodePolicy,
    pub(crate) less_privileged_container: bool,
    pub(crate) windows_system_environment: bool,
    pub(crate) use_interactive_launch_context: bool,
    pub(crate) companion_workspace: bool,
    pub(crate) workspace_temp_root: Option<String>,
    /// The mount under `workspace_temp_root` is a folder (collection): TEMP goes to its
    /// unlisted temp folder, never the root the user browses.
    pub(crate) collection_temp: bool,
    pub(crate) workspace_working_directory: Option<PathBuf>,
    pub(crate) workspace_desktop_hooks: bool,
    pub(crate) arguments: Vec<String>,
    pub(crate) file_argument: WorkspaceFileArgument,
    pub(crate) required_loaded_modules: Vec<RequiredModule>,
    pub(crate) required_settings: Vec<crate::installed_policy::RequiredAppSetting>,
    pub(crate) workspace_helpers: Vec<WorkspaceImage>,
    pub(crate) workspace_on_demand_helpers: Vec<WorkspaceHelperAdmission>,
    pub(crate) workspace_helper_startups: Vec<WorkspaceHelperStartup>,
    pub(crate) folder_wide_edit: bool,
    pub(crate) verified_image: Option<ApplicationFileIdentity>,
    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    pub(crate) verified_build: Option<[u8; 32]>,
    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    pub(crate) verified_profile_revision: Option<[u8; 32]>,
    pub(crate) browser_review: Option<WorkspaceReview>,
    pub(crate) workspace_review: Option<WorkspaceReview>,
}

#[derive(Clone)]
pub(crate) struct WorkspaceImage {
    pub(crate) pin: Arc<PinnedApplication>,
    pub(crate) code: CodePolicy,
    pub(crate) launcher_successor: bool,
}

#[derive(Clone)]
pub(crate) struct WorkspaceHelperAdmission {
    pub(crate) image: WorkspaceImage,
    pub(crate) required: bool,
    pub(crate) required_settings: Vec<crate::installed_policy::RequiredAppSetting>,
}

#[derive(Clone)]
pub(crate) struct WorkspaceHelperStartup {
    pub(crate) review: WorkspaceReview,
    pub(crate) path: PathBuf,
    pub(crate) prog_id: String,
    pub(crate) image: WorkspaceImage,
    pub(crate) arguments: Vec<String>,
    pub(crate) required_settings: Vec<crate::installed_policy::RequiredAppSetting>,
}

impl LaunchPolicy {
    pub(crate) fn place_workspace_path(&mut self, path: &str) -> Result<(), Error> {
        let Some(index) = self.file_argument.position(self.arguments.len()) else {
            return Ok(());
        };
        if index > self.arguments.len() {
            return Err(Error::InvalidInput);
        }
        self.arguments.insert(index, path.to_owned());
        Ok(())
    }

    fn uses_app_container(&self, approval: bool) -> bool {
        !approval && self.isolation == AppIsolation::Strict
    }
}

/// A service-side target for a read-only adapter handle. The target is made
/// from the isolated launch and retains the original kernel process object.
pub struct AdapterReaderTarget {
    process: OwnedHandle,
    execution: ExecutionIdentity,
    session: SessionId,
}

#[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
const SUCCESSOR_CONFIRMATION_TIMEOUT: Duration = Duration::from_secs(2);

#[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
#[derive(Default)]
struct SuccessorConfirmation {
    outcome: std::sync::OnceLock<Option<OwnedHandle>>,
    lock: std::sync::Mutex<()>,
    changed: std::sync::Condvar,
}

#[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
impl SuccessorConfirmation {
    fn complete(&self, process: Option<OwnedHandle>) -> Result<(), windows::Error> {
        let _guard = self
            .lock
            .lock()
            .map_err(|_| windows::Error::ProcessExited)?;
        self.outcome
            .set(process)
            .map_err(|_| windows::Error::WrongPeer)?;
        self.changed.notify_all();
        Ok(())
    }

    fn wait(&self, timeout: Duration) {
        if let Ok(guard) = self.lock.lock() {
            drop(
                self.changed
                    .wait_timeout_while(guard, timeout, |_| self.outcome.get().is_none()),
            );
        }
    }
}

/// Native origin bound to the exact isolated process and workspace session.
/// Only a trusted filesystem provider can supply the kernel request evidence.
pub struct WorkspacePeer {
    session: SessionId,
    peer: BoundPeer,
    companion: Option<Weak<vault_protocol::windows::companion::LeaseConnection>>,
    required_helpers: Vec<Weak<OwnedHandle>>,
    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    diagnostic_launch_context: &'static str,
    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    job_admission: Option<JobAdmission>,
    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    successor: SuccessorConfirmation,
}

impl WorkspacePeer {
    #[cfg(all(test, feature = "winfsp-pilot", mexasafe_native_workspace))]
    pub(crate) fn fixture_job(
        &mut self,
        process: BorrowedHandle<'_>,
        image: &Path,
    ) -> Result<Arc<OwnedHandle>, Error> {
        let job = Arc::new(private_job(true)?);
        // SAFETY: the fixture owns the live worker and the fresh job. The
        // worker waits for stdin before launching helpers or opening files.
        if unsafe {
            windows_sys::Win32::System::JobObjects::AssignProcessToJobObject(
                job.as_raw_handle(),
                process.as_raw_handle(),
            )
        } == 0
        {
            return Err(last_error());
        }
        self.job_admission = Some(
            JobAdmission::pin(
                Arc::downgrade(&job),
                process,
                WorkspaceImage {
                    pin: Arc::new(pin_application_image(image, None).map_err(Error::Windows)?),
                    code: CodePolicy::Default,
                    launcher_successor: false,
                },
                Vec::new(),
            )
            .map_err(Error::Peer)?,
        );
        Ok(job)
    }

    #[cfg(all(test, feature = "winfsp-pilot", mexasafe_native_workspace))]
    pub(crate) fn winfsp_fixture(session: SessionId, peer: BoundPeer) -> Self {
        Self {
            session,
            peer,
            companion: None,
            required_helpers: Vec::new(),
            diagnostic_launch_context: "fixture",
            job_admission: None,
            successor: SuccessorConfirmation::default(),
        }
    }

    pub(crate) fn session(&self) -> SessionId {
        self.session
    }

    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    pub(crate) fn is_companion(&self) -> bool {
        self.companion.is_some()
    }

    pub(crate) fn live_execution(&self) -> Result<ExecutionIdentity, windows::Error> {
        self.require_live_workspace()?;
        #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
        if let Some(successor) = self.confirmed_successor() {
            return self.peer.successor_execution(successor);
        }
        self.peer.live_execution()
    }

    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    fn confirmed_successor(&self) -> Option<BorrowedHandle<'_>> {
        self.successor
            .outcome
            .get()
            .and_then(Option::as_ref)
            .map(AsHandle::as_handle)
    }

    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    fn accept_companion_successor(&self, process: OwnedHandle) -> Result<(), windows::Error> {
        self.require_live_workspace()?;
        self.peer.verify_job_process(process.as_handle(), None)?;
        self.successor.complete(Some(process))
    }

    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    fn cancel_successor(&self) {
        let _ = self.successor.complete(None);
    }

    /// Park only a verified successor's native request, before taking the mount lock.
    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    pub(crate) fn await_successor_open(
        &self,
        pid: u32,
        effective_token: Option<BorrowedHandle<'_>>,
        arrival: u64,
    ) {
        if self.companion.is_none()
            || self.successor.outcome.get().is_some()
            || !matches!(process_exit_code(self.peer.process_handle()), Ok(Some(0)))
            || self.require_live_workspace().is_err()
        {
            return;
        }
        let Some(admission) = &self.job_admission else {
            return;
        };
        let Ok(requester) = self
            .peer
            .query_workspace_process(|| admission.pin_successor_requester(pid, arrival))
        else {
            return;
        };
        if self
            .peer
            .verify_job_process(requester.as_handle(), effective_token)
            .is_ok()
        {
            self.successor.wait(SUCCESSOR_CONFIRMATION_TIMEOUT);
        }
    }

    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    pub(crate) fn pin_companion_successor(&self) -> Result<Option<OwnedHandle>, windows::Error> {
        if self.companion.is_none() {
            return Ok(None);
        }
        self.require_live_workspace()?;
        match &self.job_admission {
            Some(admission) => admission.pin_successor(&self.peer),
            None => Ok(None),
        }
    }

    fn require_live_workspace(&self) -> Result<(), windows::Error> {
        if let Some(lease) = &self.companion
            && !lease.upgrade().is_some_and(|lease| lease.runtime_running())
        {
            return Err(windows::Error::ProcessExited);
        }
        for helper in &self.required_helpers {
            let helper = helper.upgrade().ok_or(windows::Error::ProcessExited)?;
            windows::require_live(helper.as_raw_handle())?;
        }
        Ok(())
    }

    /// The provider must supply both handles from the same active kernel
    /// request. The returned identity still needs the coordinator's live grant.
    pub fn identify_request(
        &self,
        session: SessionId,
        process: BorrowedHandle<'_>,
        effective_token: BorrowedHandle<'_>,
    ) -> Result<ExecutionIdentity, windows::Error> {
        if session != self.session {
            return Err(windows::Error::WrongPeer);
        }
        self.require_live_workspace()?;
        self.peer
            .identify_filesystem_origin(process, effective_token)
    }

    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    pub(crate) fn identify_winfsp_open(
        &self,
        pid: u32,
        effective_token: BorrowedHandle<'_>,
        request_arrival: u64,
    ) -> Result<ExecutionIdentity, windows::Error> {
        self.require_live_workspace()?;
        if let Some(admission) = &self.job_admission
            && pid != self.peer.winfsp_diagnostic_pid()
        {
            let requester = self
                .peer
                .query_workspace_process(|| admission.pin_requester(pid, request_arrival))?;
            return self.peer.identify_job_process(
                requester.as_handle(),
                Some(effective_token),
                self.confirmed_successor(),
            );
        }
        let execution = self.peer.identify_winfsp_open(pid, effective_token)?;
        self.require_job_origin(request_arrival)?;
        Ok(execution)
    }

    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    pub(crate) fn identify_native_pid(
        &self,
        pid: u32,
        request_arrival: u64,
    ) -> Result<ExecutionIdentity, windows::Error> {
        self.require_live_workspace()?;
        if let Some(admission) = &self.job_admission
            && pid != self.peer.winfsp_diagnostic_pid()
        {
            let requester = self
                .peer
                .query_workspace_process(|| admission.pin_requester(pid, request_arrival))?;
            return self.peer.identify_job_process(
                requester.as_handle(),
                None,
                self.confirmed_successor(),
            );
        }
        let execution = self.peer.identify_native_pid(pid)?;
        self.require_job_origin(request_arrival)?;
        Ok(execution)
    }

    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    fn require_job_origin(&self, request_arrival: u64) -> Result<(), windows::Error> {
        if let Some(admission) = &self.job_admission {
            admission.verify(self.peer.process_handle(), request_arrival)?;
        }
        Ok(())
    }

    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    pub(crate) fn winfsp_diagnostic_pid(&self) -> u32 {
        self.peer.winfsp_diagnostic_pid()
    }

    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    pub(crate) fn diagnostic_launch_context(&self) -> &'static str {
        self.diagnostic_launch_context
    }
}

/// A numeric handle in the adapter process. It is never used in the service.
pub struct AdapterReadHandle(u64);

impl AdapterReadHandle {
    pub fn value(&self) -> u64 {
        self.0
    }
}

impl AdapterReaderTarget {
    #[cfg(test)]
    pub(crate) fn fixture(
        process: OwnedHandle,
        session: SessionId,
        execution: ExecutionIdentity,
    ) -> Self {
        Self {
            process,
            execution,
            session,
        }
    }

    pub(crate) fn matches(&self, session: SessionId, execution: ExecutionIdentity) -> bool {
        self.session == session && self.execution == execution
    }

    pub(crate) fn duplicate_reader(
        &self,
        reader: BorrowedHandle<'_>,
    ) -> io::Result<AdapterReadHandle> {
        // SAFETY: the process handle is pinned and includes synchronize access.
        match unsafe { WaitForSingleObject(self.process.as_raw_handle(), 0) } {
            WAIT_TIMEOUT => (),
            WAIT_OBJECT_0 => return Err(io::ErrorKind::BrokenPipe.into()),
            _ => return Err(io::Error::last_os_error()),
        }
        duplicate_into_child(
            self.process.as_handle(),
            reader.as_raw_handle(),
            FILE_GENERIC_READ,
        )
        .map(AdapterReadHandle)
        .map_err(|error| match error {
            Error::Windows(error) => error,
            _ => io::ErrorKind::PermissionDenied.into(),
        })
    }

    pub(crate) fn terminate_failed_delivery(&self) {
        // SAFETY: this is the retained service-owned handle for the exact
        // isolated process. A failed delivery cannot close a remote handle
        // by number because the adapter may already have reused that slot.
        unsafe { TerminateProcess(self.process.as_raw_handle(), 1) };
    }
}

/// A pinned, bootstrapped process that has never run.
pub(crate) struct ReadyProcess {
    restricted: RestrictedProcess,
    thread: OwnedHandle,
    endpoint: Endpoint,
    launch: LaunchIdentity,
}

/// An exact approved image and read-only endpoint prepared while suspended.
pub struct ReadySharedReader {
    pub(crate) session: SessionId,
    pub(crate) ready: ReadyProcess,
}

impl ReadyProcess {
    pub(crate) fn execution(&self) -> crate::sessions::ExecutionIdentity {
        self.launch.execution()
    }

    pub(crate) fn bind_database_label(&mut self, label: &str) {
        self.endpoint.bind_database_label(label);
    }

    pub(crate) fn resume(self) -> Result<(RestrictedProcess, Endpoint, LaunchIdentity), Error> {
        resume_thread(self.thread.as_handle())?;
        Ok((self.restricted, self.endpoint, self.launch))
    }
}

fn resume_thread(thread: BorrowedHandle<'_>) -> Result<(), Error> {
    // SAFETY: the handle belongs to the prepared process's primary thread.
    let previous_count = unsafe { ResumeThread(thread.as_raw_handle()) };
    if previous_count == u32::MAX {
        return Err(last_error());
    }
    if previous_count != 1 {
        return Err(Error::ResumeState);
    }
    Ok(())
}

/// The job is non-inheritable and only the service retains ownership.
/// Dropping it requests termination of the process.
pub struct RestrictedProcess {
    job: Arc<OwnedHandle>,
    process: OwnedHandle,
    workspace: Workspace,
    image: Arc<PinnedApplication>,
    module_monitor: Option<modules::ModuleMonitor>,
    #[cfg(test)]
    _fixture_profile: Option<runtime_profile::RetainedFixtureProfile>,
    companion: Option<CompanionLaunch>,
    signed_in_desktop: Option<SignedInDesktop>,
}

struct SignedInDesktop {
    connection: Arc<LeaseConnection>,
    deadline: Instant,
    scope: [u8; 64],
    ticket: [u8; 16],
}

struct CompanionLaunch {
    token: OwnedHandle,
    user_sid: String,
    connection: Arc<vault_protocol::windows::companion::LeaseConnection>,
    startup_deadline: Instant,
    desktop_ticket: Option<[u8; 16]>,
    workspace_scope: Option<[u8; 64]>,
}

pub(crate) struct CredentialDesktop {
    ticket: [u8; 16],
    user_sid: String,
    companion_logon: Option<windows::NativeLogon>,
    operator: ExecutionIdentity,
    connection: Weak<vault_protocol::windows::companion::LeaseConnection>,
}

impl CredentialDesktop {
    pub(crate) fn show(&self, deadline: Instant) -> Result<(), Error> {
        self.connection
            .upgrade()
            .ok_or(Error::CompanionRuntime(
                vault_protocol::windows::Error::ServiceExited,
            ))?
            .show_desktop(deadline)
            .map_err(Error::CompanionRuntime)
    }
}

enum DesktopPlacement<'a> {
    Normal,
    Browser(WorkspaceReview),
    Workspace(DesktopLabels<'a>),
    // ADR 0801: protected desktop parked; kept out of the default path.
    #[allow(dead_code)]
    SignedInWorkspace(SignedInDesktop, DesktopLabels<'a>),
    InitialApproval(DesktopLabels<'a>),
    Approval(&'a CredentialDesktop, Instant),
}

impl CompanionLaunch {
    fn acquire(
        operator: &LaunchIdentity,
        workspace: Option<WorkspaceReview>,
        deadline: Instant,
    ) -> Result<Self, Error> {
        use vault_protocol::windows::companion::{LeaseConnection, OpenRequest};

        let operator_sid = operator.user_sid();
        let session = operator.execution().windows_session;
        let (connection, token) = LeaseConnection::acquire(
            &OpenRequest {
                operator_sid: &operator_sid,
                session,
                workspace,
            },
            deadline,
        )
        .map_err(Error::CompanionRuntime)?;
        let user_sid = windows::token_user_sid(token.as_handle()).map_err(Error::Peer)?;
        if user_sid == operator_sid
            || !vault_protocol::windows::companion::valid_operator_sid(&user_sid)
        {
            return Err(Error::UnexpectedUser);
        }
        windows::require_companion_token(token.as_handle(), &user_sid, session)
            .map_err(Error::Peer)?;
        Ok(Self {
            token,
            user_sid,
            connection: Arc::new(connection),
            startup_deadline: deadline,
            desktop_ticket: None,
            workspace_scope: None,
        })
    }
}

impl SuspendedProcess {
    #[cfg(all(test, feature = "winfsp-pilot", mexasafe_native_workspace))]
    pub(crate) fn resume_storage_control(self) -> Result<RestrictedProcess, Error> {
        self.restricted.require_private_job()?;
        resume_thread(self.thread.as_handle())?;
        Ok(self.restricted)
    }

    pub(crate) fn launch_identity(&self) -> &LaunchIdentity {
        &self.launch
    }

    pub(crate) fn execution(&self) -> ExecutionIdentity {
        self.launch.execution()
    }

    pub fn start(
        launch: LaunchIdentity,
        executable: &Path,
        workspace_parent: &Path,
    ) -> Result<Self, Error> {
        Self::start_with_policy(
            launch,
            executable,
            workspace_parent,
            LaunchPolicy::default(),
        )
    }

    pub(crate) fn start_with_policy(
        launch: LaunchIdentity,
        executable: &Path,
        workspace_parent: &Path,
        policy: LaunchPolicy,
    ) -> Result<Self, Error> {
        if policy.companion_workspace {
            return Err(Error::InvalidInput);
        }
        Self::start_process(
            launch,
            executable,
            workspace_parent,
            policy,
            false,
            None,
            DesktopPlacement::Normal,
        )
    }

    pub(crate) fn start_folder_browser(
        launch: LaunchIdentity,
        executable: &Path,
        workspace_parent: &Path,
        policy: LaunchPolicy,
    ) -> Result<Self, Error> {
        use vault_protocol::windows::companion::runtime_registered;

        let Some(review) = policy.browser_review else {
            return Self::start_with_policy(launch, executable, workspace_parent, policy);
        };
        if !runtime_registered().map_err(Error::CompanionRuntime)? {
            return Self::start_with_policy(launch, executable, workspace_parent, policy);
        }
        Self::start_process(
            launch,
            executable,
            workspace_parent,
            policy,
            false,
            None,
            DesktopPlacement::Browser(review),
        )
    }

    pub(crate) fn start_companion_workspace(
        launch: LaunchIdentity,
        executable: &Path,
        workspace_parent: &Path,
        policy: LaunchPolicy,
        target: (
            WorkspaceTarget<'_>,
            crate::installed_policy::FolderDesktopScope,
        ),
        deadline: Instant,
        desktop: Option<DesktopLabels<'_>>,
    ) -> Result<Self, Error> {
        if !cfg!(all(feature = "winfsp-pilot", mexasafe_native_workspace))
            || !policy.companion_workspace
            || !policy.use_interactive_launch_context
        {
            return Err(Error::InvalidInput);
        }
        let review = policy.workspace_review.ok_or(Error::InvalidInput)?;
        let mut companion = CompanionLaunch::acquire(&launch, Some(review), deadline)?;
        companion
            .connection
            .prepare_workspace(target.0, deadline)
            .map_err(Error::CompanionRuntime)?;
        let (vault, collection, key_id, directory) = target.1;
        let mut scope = [0; 64];
        scope[..16].copy_from_slice(&vault.0);
        scope[16..32].copy_from_slice(&collection);
        scope[32..48].copy_from_slice(&key_id);
        scope[48..].copy_from_slice(&directory);
        companion.workspace_scope = Some(scope);
        Self::start_process(
            launch,
            executable,
            workspace_parent,
            policy,
            false,
            Some(companion),
            desktop.map_or(DesktopPlacement::Normal, DesktopPlacement::Workspace),
        )
    }

    // ADR 0801: protected desktop parked; no default caller.
    #[allow(dead_code)]
    pub(crate) fn start_signed_in_workspace(
        launch: LaunchIdentity,
        executable: &Path,
        workspace_parent: &Path,
        policy: LaunchPolicy,
        target: SignedInWorkspaceTarget<'_>,
        deadline: Instant,
        labels: DesktopLabels<'_>,
    ) -> Result<Self, Error> {
        if !policy.use_interactive_launch_context
            || policy.companion_workspace
            || policy.isolation != AppIsolation::Contained
        {
            return Err(Error::InvalidInput);
        }
        let execution = launch.execution();
        let connection = LeaseConnection::acquire_signed_in_workspace(
            &SignedInWorkspaceOpen {
                operator_sid: &launch.user_sid(),
                session: execution.windows_session,
                logon_id: execution.logon,
                review: policy.workspace_review.ok_or(Error::InvalidInput)?,
            },
            deadline,
        )
        .map_err(|error| Error::WorkspaceRuntime("signed-in-workspace-lease", error))?;
        connection
            .prepare_signed_in_workspace(target, deadline)
            .map_err(|error| Error::WorkspaceRuntime("signed-in-workspace-target", error))?;
        Self::start_process(
            launch,
            executable,
            workspace_parent,
            policy,
            false,
            None,
            DesktopPlacement::SignedInWorkspace(
                SignedInDesktop {
                    connection: Arc::new(connection),
                    deadline,
                    scope: target.scope.folder_bytes(),
                    ticket: [0; 16],
                },
                labels,
            ),
        )
    }

    /// The first-party Windows credential prompt never receives document access.
    pub(crate) fn start_approval(
        launch: LaunchIdentity,
        executable: &Path,
        workspace_parent: &Path,
    ) -> Result<Self, Error> {
        Self::start_process(
            launch,
            executable,
            workspace_parent,
            LaunchPolicy {
                windows_system_environment: true,
                code: CodePolicy::NoDynamicCode,
                ..LaunchPolicy::default()
            },
            true,
            None,
            DesktopPlacement::Normal,
        )
    }

    pub(crate) fn start_approval_on_desktop(
        launch: LaunchIdentity,
        executable: &Path,
        workspace_parent: &Path,
        desktop: &CredentialDesktop,
        deadline: Instant,
    ) -> Result<Self, Error> {
        if !desktop.operator.same_sign_in(launch.execution()) {
            return Err(Error::UnexpectedUser);
        }
        let companion = if let Some(editor_logon) = &desktop.companion_logon {
            let companion = CompanionLaunch::acquire(&launch, None, deadline)?;
            let logon = windows::NativeLogon::from_primary(companion.token.as_handle())
                .map_err(Error::Peer)?;
            if companion.user_sid != desktop.user_sid || &logon == editor_logon {
                return Err(Error::UnexpectedUser);
            }
            Some(companion)
        } else {
            if launch.user_sid() != desktop.user_sid {
                return Err(Error::UnexpectedUser);
            }
            None
        };
        Self::start_process(
            launch,
            executable,
            workspace_parent,
            LaunchPolicy {
                windows_system_environment: true,
                use_interactive_launch_context: true,
                code: CodePolicy::NoDynamicCode,
                ..LaunchPolicy::default()
            },
            true,
            companion,
            DesktopPlacement::Approval(desktop, deadline),
        )
    }

    pub(crate) fn start_approval_on_new_desktop(
        launch: LaunchIdentity,
        executable: &Path,
        workspace_parent: &Path,
        labels: DesktopLabels<'_>,
        deadline: Instant,
    ) -> Result<Self, Error> {
        let companion = CompanionLaunch::acquire(&launch, None, deadline)?;
        Self::start_process(
            launch,
            executable,
            workspace_parent,
            LaunchPolicy {
                windows_system_environment: true,
                use_interactive_launch_context: true,
                code: CodePolicy::NoDynamicCode,
                ..LaunchPolicy::default()
            },
            true,
            Some(companion),
            DesktopPlacement::InitialApproval(labels),
        )
    }

    pub(crate) fn show_approval_desktop(&self) -> Result<(), Error> {
        self.restricted.show_companion_desktop()
    }

    fn start_process(
        launch: LaunchIdentity,
        executable: &Path,
        workspace_parent: &Path,
        mut policy: LaunchPolicy,
        approval: bool,
        mut companion: Option<CompanionLaunch>,
        desktop: DesktopPlacement<'_>,
    ) -> Result<Self, Error> {
        if policy.workspace_desktop_hooks
            && !matches!(&desktop, DesktopPlacement::SignedInWorkspace(..))
        {
            return Err(Error::ProcessPreparation(
                "workspace-desktop-hooks-require-protected-desktop",
                io::ErrorKind::PermissionDenied.into(),
            ));
        }
        let allow_children = companion.is_some() && !approval;
        if !allow_children
            && (!policy.workspace_helpers.is_empty()
                || !policy.workspace_on_demand_helpers.is_empty())
        {
            return Err(Error::InvalidInput);
        }
        if policy
            .workspace_helpers
            .iter()
            .chain(
                policy
                    .workspace_on_demand_helpers
                    .iter()
                    .map(|helper| &helper.image),
            )
            .filter(|image| image.launcher_successor)
            .count()
            > 1
        {
            return Err(Error::InvalidInput);
        }
        let application_token = companion
            .as_ref()
            .map_or_else(|| launch.token(), |companion| companion.token.as_handle());
        #[cfg(test)]
        let retain_fixture_profile = !approval
            && std::env::var_os("MEXASAFE_RETAIN_OFFICE_STARTUP_PROFILE_FIXTURE").is_some();
        #[cfg(test)]
        if retain_fixture_profile
            && (policy.arguments != ["/x"]
                || executable
                    .file_name()
                    .is_none_or(|name| !name.eq_ignore_ascii_case("EXCEL.EXE"))
                || std::env::var_os("MEXASAFE_OFFICE_FIXTURE_OBSERVE_ONLY").is_none())
        {
            return Err(Error::InvalidInput);
        }
        let program = local_path(executable)?;
        let mut command_line = launch_command_line(&program, &policy.arguments)?;
        let app_container = policy.uses_app_container(approval);
        let contained = policy.isolation == AppIsolation::Contained;
        let browser = match &desktop {
            DesktopPlacement::Browser(review) => {
                if approval
                    || companion.is_some()
                    || !app_container
                    || contained
                    || policy.companion_workspace
                    || policy.use_interactive_launch_context
                    || policy.verified_image.is_none()
                    || policy.workspace_temp_root.is_some()
                    || policy.workspace_working_directory.is_some()
                    || !(policy.arguments.is_empty()
                        || policy.arguments == ["--explorer-companion"])
                {
                    return Err(Error::InvalidInput);
                }
                Some(*review)
            }
            _ => None,
        };
        if !policy.workspace_helper_startups.is_empty() && (companion.is_none() || !allow_children)
        {
            return Err(Error::InvalidInput);
        }
        if policy.workspace_working_directory.is_some() && !allow_children {
            return Err(Error::InvalidInput);
        }
        let workspace_working = policy
            .workspace_working_directory
            .as_deref()
            .map(local_path)
            .transpose()?;
        if !app_container && policy.less_privileged_container {
            return Err(Error::InvalidInput);
        }
        let runtime_digest =
            if app_container && policy.use_interactive_launch_context && companion.is_none() {
                runtime_profile_digest()?
            } else {
                None
            };
        let image = pin_application_image(executable, None)
            .map_err(|error| Error::ProcessPreparation("process-image-pin", error))?;
        if let Some(expected) = policy.verified_image
            && image.file_identity().map_err(Error::Windows)? != expected
        {
            return Err(Error::UnexpectedImage);
        }
        local_path(workspace_parent)?;
        let owner = windows::service_user_sid().map_err(Error::Peer)?;
        let user = companion
            .as_ref()
            .map_or_else(|| launch.user_sid(), |app| app.user_sid.clone());
        if !policy.required_settings.is_empty() {
            windows::with_impersonation(application_token, || {
                app_settings::verify(&user, &policy.required_settings)
            })
            .map_err(Error::Peer)?
            .map_err(|error| Error::ProcessPreparation("process-required-app-settings", error))?;
        }
        for helper in &policy.workspace_helper_startups {
            windows::with_impersonation(application_token, || {
                app_settings::verify(&user, &helper.required_settings).map_err(|error| {
                    Error::ProcessPreparation("helper-required-app-settings", error)
                })?;
                local_com::verify_for_user(
                    &helper.prog_id,
                    &helper.path,
                    &helper.arguments,
                    application_token,
                )
                .map_err(|error| Error::ProcessPreparation("workspace-com-registration", error))
            })
            .map_err(Error::Peer)??;
        }
        for helper in std::mem::take(&mut policy.workspace_on_demand_helpers) {
            let verified = windows::with_impersonation(application_token, || {
                app_settings::verify(&user, &helper.required_settings)
            })
            .map_err(Error::Peer)?;
            match verified {
                Ok(()) => policy.workspace_helpers.push(helper.image),
                Err(error) if helper.required => {
                    return Err(Error::ProcessPreparation(
                        "helper-required-app-settings",
                        error,
                    ));
                }
                Err(_) => {}
            }
        }
        let remote_approval = matches!(
            &desktop,
            DesktopPlacement::InitialApproval(_) | DesktopPlacement::Approval(..)
        );
        let approval_desktop = match &desktop {
            DesktopPlacement::Approval(desktop, deadline) => Some((*desktop, *deadline)),
            _ => None,
        };
        let workspace_desktop = approval_desktop.map(|(desktop, _)| desktop.ticket);
        let (process_security, thread_security) = if approval {
            approval_object_security(&owner, &user, remote_approval)?
        } else {
            (
                Descriptor::service_owned(&owner, PROCESS_ALL_ACCESS).map_err(Error::Windows)?,
                Descriptor::service_owned(&owner, THREAD_ALL_ACCESS).map_err(Error::Windows)?,
            )
        };
        let process_attributes = process_security.attributes();
        let thread_attributes = thread_security.attributes();
        let job = private_job(allow_children)
            .map_err(|error| error.at_process_stage("process-job-create"))?;
        let container = app_container.then(ContainerSid::fresh).transpose()?;
        let write_restricted = companion
            .as_ref()
            .map(|_| windows::restrict_companion_writes(application_token))
            .transpose()
            .map_err(Error::Peer)?;
        let launch_token = write_restricted
            .as_ref()
            .map_or(application_token, AsHandle::as_handle);
        let token = if runtime_digest.is_some() || browser.is_some() {
            None
        } else {
            container
                .as_ref()
                .map(|sid| sid.token_for(launch_token))
                .transpose()?
        };
        if let Some(restricted) = &write_restricted {
            let expected =
                windows::NativeLogon::from_primary(application_token).map_err(Error::Peer)?;
            expected
                .require_write_restricted_token(
                    token
                        .as_ref()
                        .map_or(restricted.as_handle(), AsHandle::as_handle),
                )
                .map_err(Error::Peer)?;
        }
        let container_text = container
            .as_ref()
            .map(|sid| windows::native_sid_text(sid.bytes()))
            .transpose()
            .map_err(Error::Peer)?;
        let owns_desktop = approval_desktop.is_none();
        let mut signed_in_desktop = None;
        let ticket = match desktop {
            DesktopPlacement::Normal | DesktopPlacement::Browser(_) => None,
            DesktopPlacement::Workspace(labels) | DesktopPlacement::InitialApproval(labels) => {
                let runtime = companion.as_ref().ok_or(Error::InvalidInput)?;
                let access = match (approval, policy.isolation) {
                    (true, _) => DesktopAccess::Approval,
                    (false, AppIsolation::Contained) => DesktopAccess::Contained,
                    (false, AppIsolation::Strict) => DesktopAccess::Strict(
                        container_text
                            .as_deref()
                            .ok_or(Error::UnexpectedContainer)?,
                    ),
                };
                Some(
                    runtime
                        .connection
                        .prepare_desktop(
                            DesktopRequest { access, labels },
                            runtime.startup_deadline,
                        )
                        .map_err(Error::CompanionRuntime)?,
                )
            }
            DesktopPlacement::SignedInWorkspace(mut runtime, labels) => {
                let ticket = runtime
                    .connection
                    .prepare_desktop(
                        DesktopRequest {
                            access: DesktopAccess::SignedInContained,
                            labels,
                        },
                        runtime.deadline,
                    )
                    .map_err(|error| Error::WorkspaceRuntime("signed-in-desktop-prepare", error))?;
                runtime.ticket = ticket;
                signed_in_desktop = Some(runtime);
                Some(ticket)
            }
            DesktopPlacement::Approval(desktop, _) => Some(desktop.ticket),
        };
        let desktop_name = ticket.map_or_else(
            || "default".to_owned(),
            vault_protocol::windows::companion::protected_desktop_name,
        );
        let desktop_name = format!("winsta0\\{desktop_name}");
        let mut desktop: Vec<u16> = desktop_name.encode_utf16().chain([0]).collect();
        let runtime_profile = runtime_digest
            .map(|digest| {
                runtime_profile::RuntimeProfile::register(
                    &launch,
                    workspace_parent,
                    container.as_ref().ok_or(Error::UnexpectedContainer)?,
                    container_text
                        .as_deref()
                        .ok_or(Error::UnexpectedContainer)?,
                    digest,
                )
            })
            .transpose()?;
        let workspace = Workspace::create(workspace_parent, owner, user, container_text)
            .map_err(|error| error.at_process_stage("process-workspace-create"))?;
        let private_working = local_path(&workspace.path)?;
        let working = workspace_working.as_deref().unwrap_or(&private_working);
        let workspace_temp = policy
            .workspace_temp_root
            .as_deref()
            .map(|root| workspace_temp_directory(root, policy.collection_temp))
            .transpose()?;
        let environment = launch_environment(
            policy.windows_system_environment,
            workspace_temp.as_deref(),
            runtime_profile
                .as_ref()
                .map(|_| &private_working[..private_working.len() - 1]),
        )?;
        // ADR 0776: a dedicated service account cannot read another user's profile.
        // Read the environment as the verified user, then restore service context.
        let user_environment = if contained || companion.is_some() {
            Some(
                windows::with_impersonation(application_token, || {
                    runtime_profile::UserEnvironment::for_user(application_token)
                })
                .map_err(Error::Peer)?
                .map_err(|error| error.at_process_stage("process-user-environment"))?,
            )
        } else {
            None
        };
        let protected_environment = user_environment
            .as_ref()
            .and_then(|user| workspace_temp.as_deref().map(|temp| user.with_temp(temp)));
        let environment_ptr = if let Some(protected) = &protected_environment {
            protected.as_ptr().cast()
        } else if let Some(user) = &user_environment {
            user.as_ptr()
        } else {
            environment.as_ptr().cast()
        };
        #[cfg(test)]
        let fixture_environment = (retain_fixture_profile
            && std::env::var_os("MEXASAFE_WINDOWS_ENVIRONMENT_FIXTURE").is_some())
        .then(|| runtime_profile::UserEnvironment::for_user(application_token))
        .transpose()?;
        #[cfg(test)]
        let environment_ptr = fixture_environment
            .as_ref()
            .map_or(environment_ptr, runtime_profile::UserEnvironment::as_ptr);

        let jobs = [job.as_raw_handle()];
        let child_policy = PROCESS_CREATION_CHILD_PROCESS_RESTRICTED;
        let packages_policy = PROCESS_CREATION_ALL_APPLICATION_PACKAGES_OPT_OUT;
        let mut mitigation = IMAGE_LOAD_MITIGATIONS;
        if policy.code.blocks_dynamic_code() {
            mitigation |= PROHIBIT_DYNAMIC_CODE;
        }
        if policy.code.requires_microsoft_signatures() {
            mitigation |= BLOCK_NON_MICROSOFT_BINARIES;
        }
        if policy.windows_system_environment {
            // Approval windows: a window hook of the user's other programs
            // would otherwise load their code here (ADR 0824).
            mitigation |= DISABLE_EXTENSION_POINTS;
        }
        let capabilities = SECURITY_CAPABILITIES {
            AppContainerSid: container.as_ref().map_or(null_mut(), |sid| sid.0),
            ..SECURITY_CAPABILITIES::default()
        };
        let mut attributes = Attributes::new(
            2 + u32::from(!allow_children)
                + u32::from(policy.less_privileged_container)
                + u32::from(runtime_profile.is_some()),
        )?;
        // SAFETY: jobs and the policy values stay live through process
        // creation and attribute-list destruction. Windows borrows them.
        unsafe {
            attributes.set(PROC_THREAD_ATTRIBUTE_JOB_LIST, &jobs)?;
            if !allow_children {
                attributes.set(PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY, &child_policy)?;
            }
            attributes.set(PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY, &mitigation)?;
            if policy.less_privileged_container {
                attributes.set(
                    PROC_THREAD_ATTRIBUTE_ALL_APPLICATION_PACKAGES_POLICY,
                    &packages_policy,
                )?;
            }
            if runtime_profile.is_some() {
                attributes.set(PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, &capabilities)?;
            }
        }
        let mut startup = STARTUPINFOEXW::default();
        startup.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
        startup.lpAttributeList = attributes.as_raw();
        startup.StartupInfo.lpDesktop = desktop.as_mut_ptr();
        let create_suspended = |program: &[u16], mut command_line: Option<&mut [u16]>| {
            let mut info = PROCESS_INFORMATION::default();
            let mut create = || {
                // SAFETY: The job list enrolls the child before it can run.
                // All buffers and handles stay live while the child is created suspended.
                let ok = unsafe {
                    CreateProcessAsUserW(
                        token
                            .as_ref()
                            .map_or(launch_token, AsHandle::as_handle)
                            .as_raw_handle(),
                        program.as_ptr(),
                        command_line
                            .as_mut()
                            .map_or(null_mut(), |line| line.as_mut_ptr()),
                        &process_attributes,
                        &thread_attributes,
                        0,
                        CREATE_SUSPENDED
                            | CREATE_UNICODE_ENVIRONMENT
                            | EXTENDED_STARTUPINFO_PRESENT,
                        environment_ptr,
                        working.as_ptr(),
                        &startup.StartupInfo,
                        &mut info,
                    )
                };
                if ok == 0 {
                    let error = io::Error::last_os_error();
                    let workspace_directory_error = workspace_working.as_ref().and_then(|path| {
                        // SAFETY: the reviewed working directory is a terminated local path.
                        if unsafe { GetFileAttributesW(path.as_ptr()) } == INVALID_FILE_ATTRIBUTES {
                            io::Error::last_os_error().raw_os_error()
                        } else {
                            None
                        }
                    });
                    return Err(Error::LaunchProcess {
                        error,
                        workspace_directory_error,
                    });
                }
                Ok(())
            };
            if policy.use_interactive_launch_context {
                // Windows uses the verified caller's context for the launch check.
                windows::with_impersonation(application_token, create).map_err(Error::Peer)??;
            } else {
                create()?;
            }
            // SAFETY: successful creation transfers both independent handles.
            Ok::<_, Error>(unsafe {
                (
                    OwnedHandle::from_raw_handle(info.hProcess),
                    OwnedHandle::from_raw_handle(info.hThread),
                )
            })
        };
        let workspace_launch = if let Some(scope) = companion
            .as_ref()
            .and_then(|runtime| runtime.workspace_scope)
        {
            Some(WorkspaceLaunch {
                job: job.as_raw_handle() as usize,
                directory: workspace.nonce,
                container: container.as_ref().map(ContainerSid::nonce).transpose()?,
                scope,
                helper: None,
            })
        } else {
            None
        };
        let (process, thread) = if remote_approval {
            let (connection, deadline) = if let Some(runtime) = &companion {
                (Arc::clone(&runtime.connection), runtime.startup_deadline)
            } else {
                let (desktop, deadline) = approval_desktop.ok_or(Error::InvalidInput)?;
                (
                    desktop.connection.upgrade().ok_or(Error::CompanionRuntime(
                        vault_protocol::windows::Error::ServiceExited,
                    ))?,
                    deadline,
                )
            };
            connection
                .create_approval(
                    job.as_handle(),
                    workspace.nonce,
                    workspace_desktop,
                    deadline,
                )
                .map_err(Error::CompanionRuntime)?
        } else if let Some(request) = workspace_launch {
            let runtime = companion.as_ref().ok_or(Error::InvalidInput)?;
            runtime
                .connection
                .create_workspace(request, runtime.startup_deadline)
                .map_err(Error::CompanionRuntime)?
        } else if let Some(runtime) = &signed_in_desktop {
            runtime
                .connection
                .create_workspace(
                    WorkspaceLaunch {
                        job: job.as_raw_handle() as usize,
                        directory: workspace.nonce,
                        container: None,
                        scope: runtime.scope,
                        helper: None,
                    },
                    runtime.deadline,
                )
                .map_err(|error| Error::WorkspaceRuntime("signed-in-workspace-launch", error))?
        } else if let Some(review) = browser {
            let execution = launch.execution();
            vault_protocol::windows::companion::create_browser(
                BrowserLaunch {
                    operator_sid: &workspace.user,
                    session: execution.windows_session,
                    logon_id: execution.logon,
                    review,
                    job: job.as_raw_handle() as usize,
                    directory: workspace.nonce,
                    container: container
                        .as_ref()
                        .ok_or(Error::UnexpectedContainer)?
                        .nonce()?,
                    explorer: !policy.arguments.is_empty(),
                },
                Instant::now()
                    + std::time::Duration::from_millis(
                        vault_protocol::broker::INITIAL_FOLDER_PRESENTATION_MS,
                    ),
            )
            .map_err(Error::CompanionRuntime)?
        } else {
            create_suspended(&program, command_line.as_deref_mut())?
        };
        let runtime_security =
            (workspace_launch.is_some() || browser.is_some() || signed_in_desktop.is_some())
                .then(|| workspace_process_security(&workspace.owner))
                .transpose()?;
        let (process_security, thread_security) = runtime_security.as_ref().map_or(
            (&process_security, &thread_security),
            |(process, thread)| (process, thread),
        );
        // create_companion_workspace adds the ADR 0797 self-query ACE; verify exactly that.
        let companion_security = workspace_launch
            .is_some()
            .then(|| companion_process_security(&workspace.owner, &workspace.user))
            .transpose()?;
        let main_process_security = match &companion_security {
            Some(security) if !remote_approval => security,
            _ => process_security,
        };
        let mut workspace_helper_startups =
            Vec::with_capacity(policy.workspace_helper_startups.len());
        for helper in &policy.workspace_helper_startups {
            let runtime = companion.as_ref().ok_or(Error::InvalidInput)?;
            let mut request = workspace_launch.ok_or(Error::InvalidInput)?;
            request.helper = Some(helper.review);
            let (process, thread) = runtime
                .connection
                .create_workspace(request, runtime.startup_deadline)
                .map_err(Error::CompanionRuntime)?;
            if let Err(error) = require_process_in_job(process.as_handle(), job.as_handle()) {
                // SAFETY: the broker owns this still-suspended process handle.
                unsafe { TerminateProcess(process.as_raw_handle(), 1) };
                return Err(error);
            }
            let package_matches = windows::with_impersonation(application_token, || {
                let process = process.as_handle();
                let logon = windows::NativeLogon::from_primary(application_token)?;
                logon.require_write_restricted_process(process)?;
                match workspace.container.as_deref() {
                    Some(expected) => Ok(windows::process_package_sid(process)? == expected),
                    None => Ok(!windows::process_is_app_container(process)?),
                }
            })
            .map_err(Error::Peer)?
            .map_err(Error::Peer)?;
            if !package_matches {
                return Err(Error::UnexpectedContainer);
            }
            require_image_load_policy(process.as_handle())?;
            require_code_policy(process.as_handle(), helper.image.code)?;
            require_child_process_policy(process.as_handle(), allow_children)?;
            if !helper
                .image
                .pin
                .matches_process(process.as_handle())
                .map_err(Error::Windows)?
            {
                return Err(Error::UnexpectedImage);
            }
            if !companion_security
                .as_ref()
                .ok_or(Error::InvalidInput)?
                .matches_kernel_object(process.as_handle())
                .map_err(Error::Windows)?
                || !thread_security
                    .matches_kernel_object(thread.as_handle())
                    .map_err(Error::Windows)?
            {
                return Err(Error::UnexpectedObjectSecurity);
            }
            let readiness = if policy.isolation == AppIsolation::Strict {
                const STAGE: &str = "companion-com-readiness-start";
                let (probe, probe_thread) = runtime
                    .connection
                    .create_com_readiness_probe(
                        ComReadinessRequest {
                            helper: helper.review,
                        },
                        runtime.startup_deadline,
                    )
                    .map_err(|error| Error::WorkspaceRuntime(STAGE, error))?;
                require_process_in_job(probe.as_handle(), job.as_handle())
                    .map_err(|error| error.at_process_stage(STAGE))?;
                Some((probe, probe_thread))
            } else {
                None
            };
            workspace_helper_startups.push(SuspendedWorkspaceHelper {
                process: Arc::new(process),
                thread,
                readiness,
            });
        }
        #[cfg(test)]
        let fixture_profile = if retain_fixture_profile {
            Some(
                runtime_profile
                    .ok_or(Error::InvalidInput)?
                    .retain_for_fixture(&process)?,
            )
        } else {
            runtime_profile
                .map(|profile| profile.remove_before_resume(process.as_handle()))
                .transpose()?;
            None
        };
        #[cfg(not(test))]
        runtime_profile
            .map(|profile| profile.remove_before_resume(process.as_handle()))
            .transpose()?;
        if owns_desktop && let Some(runtime) = &mut companion {
            runtime.desktop_ticket = ticket;
        }
        let child = Self {
            restricted: RestrictedProcess {
                job: Arc::new(job),
                process,
                workspace,
                image: Arc::new(image),
                module_monitor: None,
                #[cfg(test)]
                _fixture_profile: fixture_profile,
                companion,
                signed_in_desktop,
            },
            thread,
            workspace_helper_startups,
            container_sid: container.as_ref().map(|sid| sid.bytes().to_vec()),
            launch,
            isolation: policy.isolation,
            allow_children,
            less_privileged_container: policy.less_privileged_container,
            required_loaded_modules: policy.required_loaded_modules,
            folder_wide_edit: policy.folder_wide_edit,
            #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
            workspace_helpers: policy.workspace_helpers,
            #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
            workspace_code: policy.code,
        };
        if let Err(error) = child.restricted.require_private_job() {
            // SAFETY: We own the suspended child handle. Direct termination
            // also covers a process whose job membership could not be verified.
            unsafe { TerminateProcess(child.restricted.process.as_raw_handle(), 1) };
            return Err(error);
        }
        // Windows binds UI restrictions to a session. Apply them after the
        // still-suspended child has placed the job in the interactive session.
        // ADR 0803: a Contained app is not UI-restricted. The job only marks
        // which processes the mount admits; clipboard limits broke Word Paste.
        if uses_job_ui_restrictions(policy.isolation, approval) {
            set_job_ui_restrictions(child.restricted.job.as_ref().as_handle())
                .map_err(|error| error.at_process_stage("process-job-ui-policy"))?;
        }
        let process = child.restricted.process.as_handle();
        require_image_load_policy(process)?;
        require_code_policy(process, policy.code)?;
        require_child_process_policy(process, allow_children)?;
        if !child
            .restricted
            .image
            .matches_process(child.restricted.process.as_handle())
            .map_err(Error::Windows)?
        {
            return Err(Error::UnexpectedImage);
        }
        if !main_process_security
            .matches_kernel_object(child.restricted.process.as_handle())
            .map_err(Error::Windows)?
            || !thread_security
                .matches_kernel_object(child.thread.as_handle())
                .map_err(Error::Windows)?
        {
            // Dropping the job terminates the child while it is still suspended.
            return Err(Error::UnexpectedObjectSecurity);
        }
        if let Some(companion) = &child.restricted.companion {
            companion
                .connection
                .attach_job(
                    child.restricted.job.as_ref().as_handle(),
                    child.restricted.process.as_handle(),
                    approval,
                    companion
                        .startup_deadline
                        .min(Instant::now() + Duration::from_secs(5)),
                )
                .map_err(Error::CompanionRuntime)?;
        }
        Ok(child)
    }

    /// Pin and connect the prompt before its first instruction, then attach
    /// the same service process handle to its pipe and cancellation records.
    pub(crate) fn connect_prompt(
        mut self,
        event: BorrowedHandle<'_>,
        session: SessionId,
    ) -> Result<(RestrictedProcess, endpoint::prompt::Endpoint), Error> {
        if self.container_sid.is_some() {
            return Err(Error::UnexpectedContainer);
        }
        let process = duplicate_query_handle(self.restricted.process.as_handle())?;
        let peer = if let Some(companion) = &self.restricted.companion {
            let token = companion.token.as_handle();
            windows::with_impersonation(token, || {
                BoundPeer::pin_approved_worker(process, self.execution(), token, false, false)?
                    .require_companion_write_restriction(token)
            })
            .map_err(Error::Peer)?
            .map_err(Error::Peer)?
        } else {
            let peer = self
                .launch
                .with_operator(|| BoundPeer::pin_approval(process, self.execution()))
                .map_err(Error::Peer)?
                .map_err(Error::Peer)?;
            if !peer.has_launch_user(&self.launch) {
                return Err(Error::UnexpectedUser);
            }
            peer
        };
        let endpoint =
            endpoint::prompt::Endpoint::create(&self.restricted.workspace.owner, peer, session)
                .map_err(Error::Endpoint)?;
        let child = self.restricted.process.as_handle();
        let wait = duplicate_into_child(child, event.as_raw_handle(), SYNCHRONIZE)?;
        let service = duplicate_service_into(child)?;
        self.restricted
            .workspace
            .write_bootstrap(endpoint.name(), service, session)?;
        self.restricted
            .workspace
            .write_cancellation(service, wait, session)?;
        resume_thread(self.thread.as_handle())?;
        Ok((self.restricted, endpoint))
    }

    /// Verify the actual process token against its approved launch identity.
    /// The broker first maps the user SID to the expected service principal.
    fn pin_peer(&self) -> Result<BoundPeer, Error> {
        let strict = self.isolation == AppIsolation::Strict;
        if strict != self.container_sid.is_some() {
            return Err(Error::UnexpectedContainer);
        }
        let process = duplicate_query_handle(self.restricted.process.as_handle())?;
        let token = self.restricted.companion.as_ref().map_or_else(
            || self.launch.token(),
            |companion| companion.token.as_handle(),
        );
        let pinned = windows::with_impersonation(token, || {
            let pinned = BoundPeer::pin_approved_worker(
                process,
                self.launch.execution(),
                token,
                self.less_privileged_container,
                strict,
            )?;
            if self.restricted.companion.is_some() {
                return pinned.require_companion_write_restriction(token);
            }
            Ok(pinned)
        })
        .map_err(Error::Peer)?
        .map_err(Error::Peer)?;
        if self
            .container_sid
            .as_deref()
            .is_some_and(|sid| !pinned.has_app_container_sid(sid))
        {
            return Err(Error::UnexpectedContainer);
        }
        if self.restricted.companion.is_none() && !pinned.has_launch_user(&self.launch) {
            return Err(Error::UnexpectedUser);
        }
        Ok(pinned)
    }

    /// Bind a provider before resuming the isolated process. This captures
    /// identity only. Hardware approval and workspace access are separate.
    pub fn bind_workspace_peer(&self, session: SessionId) -> Result<WorkspacePeer, Error> {
        if session.0 == [0; 16] {
            return Err(Error::InvalidInput);
        }
        self.restricted.require_private_job()?;
        require_job_process_limits(
            self.restricted.job.as_ref().as_handle(),
            self.allow_children,
        )?;
        let peer = self.pin_peer()?;
        #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
        let job_admission = JobAdmission::pin(
            Arc::downgrade(&self.restricted.job),
            peer.process_handle(),
            WorkspaceImage {
                pin: Arc::clone(&self.restricted.image),
                code: self.workspace_code,
                launcher_successor: false,
            },
            self.workspace_helpers.clone(),
        )
        .map_err(Error::Peer)?;
        Ok(WorkspacePeer {
            session,
            peer,
            companion: self
                .restricted
                .companion
                .as_ref()
                .map(|companion| Arc::downgrade(&companion.connection)),
            required_helpers: self
                .workspace_helper_startups
                .iter()
                .map(|helper| Arc::downgrade(&helper.process))
                .collect(),
            #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
            diagnostic_launch_context: match (&self.restricted.companion, self.isolation) {
                (Some(companion), AppIsolation::Strict) if companion.desktop_ticket.is_some() => {
                    "strict-companion-desktop"
                }
                (Some(_), AppIsolation::Strict) => "strict-companion-default",
                (Some(companion), AppIsolation::Contained)
                    if companion.desktop_ticket.is_some() =>
                {
                    "contained-companion-desktop"
                }
                (Some(_), AppIsolation::Contained) => "contained-companion-default",
                (None, AppIsolation::Strict) => "strict-signed-in",
                (None, AppIsolation::Contained) if self.restricted.signed_in_desktop.is_some() => {
                    "contained-signed-in-desktop"
                }
                (None, AppIsolation::Contained) => "contained-signed-in",
            },
            #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
            job_admission: Some(job_admission),
            #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
            successor: SuccessorConfirmation::default(),
        })
    }

    /// Prepare a read-only adapter capability before starting the process.
    /// Profile admission and the hardware approval remain broker decisions.
    pub fn bind_document_reader(&self, session: SessionId) -> Result<AdapterReaderTarget, Error> {
        if session.0 == [0; 16] || self.isolation == AppIsolation::Contained || self.allow_children
        {
            return Err(Error::InvalidInput);
        }
        self.restricted.require_private_job()?;
        self.pin_peer()?;
        let process = duplicate_process_handle(
            self.restricted.process.as_handle(),
            PROCESS_DUP_HANDLE | PROCESS_SYNCHRONIZE | PROCESS_TERMINATE,
        )?;
        Ok(AdapterReaderTarget {
            process,
            execution: self.launch.execution(),
            session,
        })
    }

    /// Pin the child, provision its endpoint and transfer a limited service
    /// handle before the first instruction of the restricted process runs.
    pub(crate) fn prepare_connection(self, session: SessionId) -> Result<ReadyProcess, Error> {
        if self.isolation == AppIsolation::Contained {
            return Err(Error::InvalidInput);
        }
        self.prepare_bound_connection(session, None)
    }

    pub(crate) fn prepare_read_handle_connection(
        self,
        session: SessionId,
        directory: PathBuf,
        mode: vault_protocol::broker::Mode,
    ) -> Result<ReadyProcess, Error> {
        let reader = self.bind_document_reader(session)?;
        self.prepare_bound_connection(session, Some((reader, directory, mode)))
    }

    /// Prepare a shared reader using image and publisher pins from the
    /// recipient machine's protected application policy.
    pub fn prepare_shared_reader(
        mut self,
        session: SessionId,
        directory: PathBuf,
        digest: [u8; 32],
        publisher: [u8; 32],
        transfer_limit: std::num::NonZeroU32,
    ) -> Result<ReadySharedReader, Error> {
        self.verify_shared_image(digest, publisher)?;
        let mut ready = self.prepare_read_handle_connection(
            session,
            directory,
            vault_protocol::broker::Mode::View,
        )?;
        ready.endpoint.bind_shared_reader_limit(transfer_limit);
        Ok(ReadySharedReader { session, ready })
    }

    pub(crate) fn verify_shared_image(
        &mut self,
        digest: [u8; 32],
        publisher: [u8; 32],
    ) -> Result<(), Error> {
        if digest == [0; 32]
            || publisher == [0; 32]
            || !Arc::get_mut(&mut self.restricted.image)
                .ok_or(Error::UnexpectedImage)?
                .matches_digest(digest)
                .map_err(Error::Windows)?
            || !self
                .restricted
                .image
                .matches_publisher(publisher)
                .map_err(Error::Windows)?
        {
            return Err(Error::UnexpectedImage);
        }
        Ok(())
    }

    fn take_initial_module_check(&mut self) -> Result<Option<InitialModuleCheck>, Error> {
        if self.required_loaded_modules.is_empty() {
            return Ok(None);
        }
        let process = self
            .restricted
            .process
            .try_clone()
            .map_err(Error::Windows)?;
        let (initial, monitor) =
            InitialModuleCheck::bind(process, std::mem::take(&mut self.required_loaded_modules));
        self.restricted.module_monitor = monitor;
        Ok(Some(initial))
    }

    fn prepare_bound_connection(
        mut self,
        session: SessionId,
        reader: Option<(AdapterReaderTarget, PathBuf, vault_protocol::broker::Mode)>,
    ) -> Result<ReadyProcess, Error> {
        if self.allow_children {
            return Err(Error::InvalidInput);
        }
        let peer = self.pin_peer()?;
        let mut endpoint =
            Endpoint::create(&self.restricted.workspace.owner, peer).map_err(Error::Endpoint)?;
        if let Some((reader, directory, mode)) = reader {
            endpoint.bind_read_handle(reader, directory, mode);
        }
        if let Some(check) = self.take_initial_module_check()? {
            endpoint.bind_initial_module_check(check);
        }
        let service = duplicate_service_into(self.restricted.process.as_handle())?;
        self.restricted
            .workspace
            .write_bootstrap(endpoint.name(), service, session)?;
        Ok(ReadyProcess {
            restricted: self.restricted,
            thread: self.thread,
            endpoint,
            launch: self.launch,
        })
    }
}

impl RestrictedProcess {
    fn credential_desktop(
        &self,
        operator: ExecutionIdentity,
    ) -> Result<Option<CredentialDesktop>, Error> {
        if let Some(runtime) = &self.signed_in_desktop {
            return Ok(Some(CredentialDesktop {
                ticket: runtime.ticket,
                user_sid: self.workspace.user.clone(),
                companion_logon: None,
                operator,
                connection: Arc::downgrade(&runtime.connection),
            }));
        }
        let Some(companion) = &self.companion else {
            return Ok(None);
        };
        let Some(ticket) = companion.desktop_ticket else {
            return Ok(None);
        };
        let editor_logon =
            windows::NativeLogon::from_primary(companion.token.as_handle()).map_err(Error::Peer)?;
        Ok(Some(CredentialDesktop {
            ticket,
            user_sid: companion.user_sid.clone(),
            companion_logon: Some(editor_logon),
            operator,
            connection: Arc::downgrade(&companion.connection),
        }))
    }

    fn show_companion_desktop(&self) -> Result<(), Error> {
        if let Some(runtime) = &self.signed_in_desktop {
            return runtime
                .connection
                .show_desktop(runtime.deadline)
                .map_err(|error| Error::WorkspaceRuntime("signed-in-desktop-switch", error));
        }
        if let Some(companion) = self
            .companion
            .as_ref()
            .filter(|companion| companion.desktop_ticket.is_some())
        {
            companion
                .connection
                .show_desktop(companion.startup_deadline)
                .map_err(Error::CompanionRuntime)?;
        }
        Ok(())
    }

    fn companion_runtime_current(&self) -> bool {
        self.companion
            .as_ref()
            .is_none_or(|companion| companion.connection.runtime_running())
            && self
                .signed_in_desktop
                .as_ref()
                .is_none_or(|runtime| runtime.connection.runtime_running())
    }

    fn require_private_job(&self) -> Result<(), Error> {
        require_process_in_job(self.process.as_handle(), self.job.as_ref().as_handle())
    }

    /// Request termination after coordinator revocation and endpoint closure.
    pub fn request_termination(&self) -> Result<(), Error> {
        // SAFETY: this job is live and service-owned, with terminate access.
        if unsafe { TerminateJobObject(self.job.as_raw_handle(), 1) } == 0 {
            return Err(last_error());
        }
        Ok(())
    }

    pub(crate) fn required_modules_current(&mut self) -> bool {
        self.module_monitor
            .as_mut()
            .is_none_or(|monitor| monitor.current(&self.process))
    }

    pub fn has_exited(&self) -> Result<bool, Error> {
        self.wait_for_exit(Duration::ZERO)
    }

    pub(crate) fn job_has_exited(&self) -> Result<bool, Error> {
        let mut accounting = JOBOBJECT_BASIC_ACCOUNTING_INFORMATION::default();
        // SAFETY: the job is service-owned and accounting is a writable output.
        let ok = unsafe {
            QueryInformationJobObject(
                self.job.as_raw_handle(),
                JobObjectBasicAccountingInformation,
                (&mut accounting as *mut JOBOBJECT_BASIC_ACCOUNTING_INFORMATION).cast(),
                size_of::<JOBOBJECT_BASIC_ACCOUNTING_INFORMATION>() as u32,
                null_mut(),
            )
        };
        if ok == 0 {
            return Err(last_error());
        }
        Ok(accounting.ActiveProcesses == 0 && self.has_exited()?)
    }

    pub(crate) fn exit_code(&self) -> Result<Option<u32>, Error> {
        process_exit_code(self.process.as_handle())
    }

    #[cfg(test)]
    pub(crate) fn fixture_exit_code(&self) -> u32 {
        self.exit_code()
            .unwrap()
            .expect("fixture process is still running")
    }

    pub(crate) fn wait_for_exit(&self, timeout: Duration) -> Result<bool, Error> {
        wait_for_process_exit(self.process.as_handle(), timeout)
    }
}

fn process_exit_code(process: BorrowedHandle<'_>) -> Result<Option<u32>, Error> {
    use windows_sys::Win32::System::Threading::GetExitCodeProcess;

    if !wait_for_process_exit(process, Duration::ZERO)? {
        return Ok(None);
    }
    let mut code = 0;
    // SAFETY: The process handle remains live and the output is writable.
    if unsafe { GetExitCodeProcess(process.as_raw_handle(), &mut code) } == 0 {
        return Err(last_error());
    }
    Ok(Some(code))
}

fn wait_for_process_exit(process: BorrowedHandle<'_>, timeout: Duration) -> Result<bool, Error> {
    let milliseconds = timeout.as_millis().min(u128::from(u32::MAX - 1)) as u32;
    // SAFETY: The process handle remains live during the wait.
    match unsafe { WaitForSingleObject(process.as_raw_handle(), milliseconds) } {
        WAIT_OBJECT_0 => Ok(true),
        WAIT_TIMEOUT => Ok(false),
        WAIT_FAILED => Err(last_error()),
        _ => Err(Error::InvalidInput),
    }
}

fn approval_object_security(
    broker: &str,
    user: &str,
    created_by_runtime: bool,
) -> Result<(Descriptor, Descriptor), Error> {
    let owner = if created_by_runtime { "SY" } else { broker };
    // Windows credential UI needs query access to identify its client.
    let query = PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE;
    let process = Descriptor::parse(&format!(
        "O:{owner}D:P(A;;{PROCESS_ALL_ACCESS:#010x};;;{broker})(A;;{PROCESS_ALL_ACCESS:#010x};;;SY)(A;;{query:#010x};;;{user})"
    )).map_err(Error::Windows)?;
    let thread = if created_by_runtime {
        Descriptor::parse(&format!(
            "O:SYD:P(A;;{THREAD_ALL_ACCESS:#010x};;;{broker})(A;;{THREAD_ALL_ACCESS:#010x};;;SY)"
        ))
    } else {
        Descriptor::service_owned(broker, THREAD_ALL_ACCESS)
    }
    .map_err(Error::Windows)?;
    Ok((process, thread))
}

pub(crate) fn create_companion_approval(
    token: BorrowedHandle<'_>,
    broker: &str,
    user: &str,
    job: BorrowedHandle<'_>,
    directory: [u8; 16],
    ticket: [u8; 16],
    installed: (PathBuf, PinnedApplication, PathBuf),
) -> Result<(OwnedHandle, OwnedHandle), Error> {
    let (path, image, parent) = installed;
    let program = local_path(&path)?;
    let (working, _pins) = bootstrap::pin_launch_directory(&parent, broker, user, directory, None)?;
    let working = local_path(&working)?;
    let desktop = vault_protocol::windows::companion::protected_desktop_name(ticket);
    let mut desktop: Vec<u16> = format!("winsta0\\{desktop}")
        .encode_utf16()
        .chain([0])
        .collect();
    let environment = runtime_profile::UserEnvironment::for_user(token)?;
    let restricted = windows::restrict_companion_writes(token).map_err(Error::Peer)?;
    let logon = windows::NativeLogon::from_primary(token).map_err(Error::Peer)?;
    logon
        .require_write_restricted_token(restricted.as_handle())
        .map_err(Error::Peer)?;
    let (process, thread) = approval_object_security(broker, user, true)?;
    let process_security = process.attributes();
    let thread_security = thread.attributes();
    let jobs = [job.as_raw_handle()];
    let child_policy = PROCESS_CREATION_CHILD_PROCESS_RESTRICTED;
    let mitigation = IMAGE_LOAD_MITIGATIONS | PROHIBIT_DYNAMIC_CODE;
    let mut attributes = Attributes::new(3)?;
    let mut startup = STARTUPINFOEXW::default();
    let mut info = PROCESS_INFORMATION::default();
    // SAFETY: all attribute values, descriptors, and terminated buffers are
    // live through creation. Windows assigns the job before the child runs.
    let created = unsafe {
        attributes.set(PROC_THREAD_ATTRIBUTE_JOB_LIST, &jobs)?;
        attributes.set(PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY, &child_policy)?;
        attributes.set(PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY, &mitigation)?;
        startup.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
        startup.StartupInfo.lpDesktop = desktop.as_mut_ptr();
        startup.lpAttributeList = attributes.as_raw();
        CreateProcessAsUserW(
            restricted.as_raw_handle(),
            program.as_ptr(),
            null_mut(),
            &process_security,
            &thread_security,
            0,
            CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT | EXTENDED_STARTUPINFO_PRESENT,
            environment.as_ptr(),
            working.as_ptr(),
            &startup.StartupInfo,
            &mut info,
        )
    };
    if created == 0 {
        return Err(last_error().at_process_stage("companion-approval-create-suspended"));
    }
    // SAFETY: successful creation returns independent owned handles.
    let (process, thread) = unsafe {
        (
            OwnedHandle::from_raw_handle(info.hProcess),
            OwnedHandle::from_raw_handle(info.hThread),
        )
    };
    let verify = || {
        require_process_in_job(process.as_handle(), job)?;
        if !image
            .matches_process(process.as_handle())
            .map_err(Error::Windows)?
        {
            return Err(Error::UnexpectedImage);
        }
        Ok(())
    };
    if let Err(error) = verify() {
        // SAFETY: this is the exact still-suspended process just created.
        unsafe { TerminateProcess(process.as_raw_handle(), 1) };
        return Err(error);
    }
    Ok((process, thread))
}

pub(crate) struct BrowserProgram {
    pub(crate) path: PathBuf,
    pub(crate) image: PinnedApplication,
    pub(crate) parent: PathBuf,
    pub(crate) code: CodePolicy,
    pub(crate) less_privileged_container: bool,
    pub(crate) windows_system_environment: bool,
    pub(crate) required_settings: Vec<crate::installed_policy::RequiredAppSetting>,
}

pub(crate) fn create_folder_browser(
    operator: BorrowedHandle<'_>,
    broker: &str,
    job: BorrowedHandle<'_>,
    request: BrowserLaunch<'_>,
    installed: BrowserProgram,
) -> Result<(OwnedHandle, OwnedHandle), Error> {
    let container = ContainerSid::from_nonce(request.container)?;
    let package = windows::native_sid_text(container.bytes()).map_err(Error::Peer)?;
    let token = container.token_for(operator)?;
    let (working, _directories) = bootstrap::pin_launch_directory(
        &installed.parent,
        broker,
        request.operator_sid,
        request.directory,
        Some(&package),
    )?;
    windows::with_impersonation(operator, || {
        app_settings::verify(request.operator_sid, &installed.required_settings)
    })
    .map_err(Error::Peer)?
    .map_err(|error| Error::ProcessPreparation("browser-required-settings", error))?;
    let working = local_path(&working)?;
    let program = local_path(&installed.path)?;
    let mut command = if request.explorer {
        launch_command_line(&program, &["--explorer-companion".to_owned()])?
    } else {
        None
    };
    let mut desktop: Vec<u16> = "winsta0\\default\0".encode_utf16().collect();
    let environment = launch_environment(installed.windows_system_environment, None, None)?;
    let (process, thread) = workspace_process_security(broker)?;
    let jobs = [job.as_raw_handle()];
    let child_policy = PROCESS_CREATION_CHILD_PROCESS_RESTRICTED;
    let packages_policy = PROCESS_CREATION_ALL_APPLICATION_PACKAGES_OPT_OUT;
    let mut mitigation = IMAGE_LOAD_MITIGATIONS;
    if installed.code.blocks_dynamic_code() {
        mitigation |= PROHIBIT_DYNAMIC_CODE;
    }
    if installed.code.requires_microsoft_signatures() {
        mitigation |= BLOCK_NON_MICROSOFT_BINARIES;
    }
    let mut attributes = Attributes::new(3 + u32::from(installed.less_privileged_container))?;
    let mut startup = STARTUPINFOEXW::default();
    let mut info = PROCESS_INFORMATION::default();
    // SAFETY: the validated token, job and terminated buffers remain live.
    // The process is enrolled at creation and its thread stays suspended.
    let created = unsafe {
        attributes.set(PROC_THREAD_ATTRIBUTE_JOB_LIST, &jobs)?;
        attributes.set(PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY, &child_policy)?;
        attributes.set(PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY, &mitigation)?;
        if installed.less_privileged_container {
            attributes.set(
                PROC_THREAD_ATTRIBUTE_ALL_APPLICATION_PACKAGES_POLICY,
                &packages_policy,
            )?;
        }
        startup.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
        startup.StartupInfo.lpDesktop = desktop.as_mut_ptr();
        startup.lpAttributeList = attributes.as_raw();
        CreateProcessAsUserW(
            token.as_raw_handle(),
            program.as_ptr(),
            command.as_mut().map_or(null_mut(), Vec::as_mut_ptr),
            &process.attributes(),
            &thread.attributes(),
            0,
            CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT | EXTENDED_STARTUPINFO_PRESENT,
            environment.as_ptr().cast(),
            working.as_ptr(),
            &startup.StartupInfo,
            &mut info,
        )
    };
    if created == 0 {
        return Err(last_error().at_process_stage("browser-create-suspended"));
    }
    // SAFETY: successful creation transfers two independent handles.
    let (process, thread) = unsafe {
        (
            OwnedHandle::from_raw_handle(info.hProcess),
            OwnedHandle::from_raw_handle(info.hThread),
        )
    };
    let verified = (|| {
        let handle = process.as_handle();
        require_process_in_job(handle, job)?;
        if windows::NativeLogon::for_process(handle).map_err(Error::Peer)?
            != windows::NativeLogon::from_primary(operator).map_err(Error::Peer)?
            || windows::process_package_sid(handle).map_err(Error::Peer)? != package
        {
            return Err(Error::UnexpectedContainer);
        }
        if !installed
            .image
            .matches_process(handle)
            .map_err(Error::Windows)?
        {
            return Err(Error::UnexpectedImage);
        }
        require_image_load_policy(handle)?;
        require_code_policy(handle, installed.code)?;
        require_child_process_policy(handle, false)
    })();
    if let Err(error) = verified {
        // SAFETY: only the exact suspended process created above is terminated.
        unsafe { TerminateProcess(process.as_raw_handle(), 1) };
        return Err(error);
    }
    Ok((process, thread))
}

pub(crate) struct WorkspaceProgram {
    pub(crate) path: PathBuf,
    pub(crate) parent: PathBuf,
    pub(crate) image: PinnedApplication,
    pub(crate) root: String,
    pub(crate) arguments: Vec<String>,
    pub(crate) isolation: AppIsolation,
    pub(crate) code: CodePolicy,
    pub(crate) less_privileged_container: bool,
    pub(crate) workspace_working_directory: bool,
    pub(crate) workspace_desktop_hooks: bool,
    pub(crate) workspace_temp: bool,
    pub(crate) required_settings: Vec<crate::installed_policy::RequiredAppSetting>,
    pub(crate) local_com: Option<String>,
    pub(crate) successor: Option<companion::jobs::SuccessorPolicy>,
}

fn workspace_process_security(broker: &str) -> Result<(Descriptor, Descriptor), Error> {
    let descriptor = |access| {
        Descriptor::parse(&format!(
            "O:SYD:P(A;;{access:#010x};;;{broker})(A;;{access:#010x};;;SY)"
        ))
        .map_err(Error::Windows)
    };
    Ok((
        descriptor(PROCESS_ALL_ACCESS)?,
        descriptor(THREAD_ALL_ACCESS)?,
    ))
}

/// Companion apps commonly open their own process by ID. Grant the companion user only
/// limited query and wait rights on it; no memory, thread, handle or token access (ADR 0797).
const COMPANION_SELF_ACCESS: u32 = PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE;

fn companion_process_security(broker: &str, companion: &str) -> Result<Descriptor, Error> {
    Descriptor::parse(&format!(
        "O:SYD:P(A;;{PROCESS_ALL_ACCESS:#010x};;;{broker})(A;;{PROCESS_ALL_ACCESS:#010x};;;SY)(A;;{COMPANION_SELF_ACCESS:#010x};;;{companion})"
    ))
    .map_err(Error::Windows)
}

pub(crate) fn create_signed_in_workspace(
    token: BorrowedHandle<'_>,
    broker: &str,
    job: BorrowedHandle<'_>,
    directory: [u8; 16],
    desktop: BorrowedHandle<'_>,
    installed: &WorkspaceProgram,
) -> Result<(OwnedHandle, OwnedHandle), Error> {
    if installed.isolation != AppIsolation::Contained {
        return Err(Error::InvalidInput);
    }
    let user = windows::token_user_sid(token).map_err(Error::Peer)?;
    let (working, _pins) =
        bootstrap::pin_launch_directory(&installed.parent, broker, &user, directory, None)?;
    let working = local_path(&working)?;
    let program = local_path(&installed.path)?;
    let mut command = launch_command_line(&program, &installed.arguments)?;
    let environment = windows::with_impersonation(token, || {
        app_settings::verify(&user, &installed.required_settings).map_err(|error| {
            Error::ProcessPreparation("signed-in-workspace-required-settings", error)
        })?;
        runtime_profile::UserEnvironment::for_user(token)
    })
    .map_err(Error::Peer)??;
    // Signed-in launches mount a folder: keep app temp in its unlisted, never-committed
    // temp folder instead of the visible folder root.
    let protected_temp = installed.workspace_temp.then(|| {
        environment.with_temp(&crate::documents::endpoint::workspace::app_temp_directory(
            &installed.root,
            true,
        ))
    });
    let environment = protected_temp
        .as_ref()
        .map_or(environment.as_ptr(), |temp| temp.as_ptr().cast());
    let launch = InheritedDesktopLaunch {
        program: &program,
        command: command.as_deref_mut(),
        working: &working,
        environment,
        security: workspace_process_security(broker)?,
        image: &installed.image,
        code: installed.code,
        stage: "signed-in-workspace-create-suspended",
    };
    create_inherited_desktop_process(token, job, desktop, launch)
}

pub(crate) fn create_signed_in_approval(
    token: BorrowedHandle<'_>,
    broker: &str,
    job: BorrowedHandle<'_>,
    directory: [u8; 16],
    desktop: BorrowedHandle<'_>,
    installed: &(PathBuf, PinnedApplication, PathBuf),
) -> Result<(OwnedHandle, OwnedHandle), Error> {
    let (path, image, parent) = installed;
    let user = windows::token_user_sid(token).map_err(Error::Peer)?;
    let (working, _pins) = bootstrap::pin_launch_directory(parent, broker, &user, directory, None)?;
    let program = local_path(path)?;
    let working = local_path(&working)?;
    let environment = launch_environment(true, None, None)?;
    let launch = InheritedDesktopLaunch {
        program: &program,
        command: None,
        working: &working,
        environment: environment.as_ptr().cast(),
        security: approval_object_security(broker, &user, true)?,
        image,
        code: CodePolicy::NoDynamicCode,
        stage: "signed-in-approval-create-suspended",
    };
    create_inherited_desktop_process(token, job, desktop, launch)
}

struct InheritedDesktopLaunch<'a> {
    program: &'a [u16],
    command: Option<&'a mut [u16]>,
    working: &'a [u16],
    environment: *const std::ffi::c_void,
    security: (Descriptor, Descriptor),
    image: &'a PinnedApplication,
    code: CodePolicy,
    stage: &'static str,
}

fn create_inherited_desktop_process(
    token: BorrowedHandle<'_>,
    job: BorrowedHandle<'_>,
    desktop: BorrowedHandle<'_>,
    launch: InheritedDesktopLaunch<'_>,
) -> Result<(OwnedHandle, OwnedHandle), Error> {
    let jobs = [job.as_raw_handle()];
    let handles = [desktop.as_raw_handle()];
    // An empty name selects Windows' connection rules for the inherited handle.
    let mut desktop_selection = [0u16];
    let child_policy = PROCESS_CREATION_CHILD_PROCESS_RESTRICTED;
    let mut mitigation = IMAGE_LOAD_MITIGATIONS;
    if launch.code.blocks_dynamic_code() {
        mitigation |= PROHIBIT_DYNAMIC_CODE;
    }
    if launch.code.requires_microsoft_signatures() {
        mitigation |= BLOCK_NON_MICROSOFT_BINARIES;
    }
    let mut attributes = Attributes::new(4)?;
    let mut startup = STARTUPINFOEXW::default();
    let mut info = PROCESS_INFORMATION::default();
    // SAFETY: the handles and descriptors remain live for the call. The
    // helper is already in the operator session and the only inherited
    // handle is the constrained handle to the protected desktop.
    let created = unsafe {
        attributes.set(PROC_THREAD_ATTRIBUTE_JOB_LIST, &jobs)?;
        attributes.set(PROC_THREAD_ATTRIBUTE_HANDLE_LIST, &handles)?;
        attributes.set(PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY, &child_policy)?;
        attributes.set(PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY, &mitigation)?;
        startup.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
        startup.StartupInfo.lpDesktop = desktop_selection.as_mut_ptr();
        startup.lpAttributeList = attributes.as_raw();
        CreateProcessAsUserW(
            token.as_raw_handle(),
            launch.program.as_ptr(),
            launch.command.map_or(null_mut(), <[u16]>::as_mut_ptr),
            &launch.security.0.attributes(),
            &launch.security.1.attributes(),
            1,
            CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT | EXTENDED_STARTUPINFO_PRESENT,
            launch.environment,
            launch.working.as_ptr(),
            &startup.StartupInfo,
            &mut info,
        )
    };
    if created == 0 {
        return Err(last_error().at_process_stage(launch.stage));
    }
    // SAFETY: successful creation transfers both handles.
    let (process, thread) = unsafe {
        (
            OwnedHandle::from_raw_handle(info.hProcess),
            OwnedHandle::from_raw_handle(info.hThread),
        )
    };
    if let Err(error) = verify_signed_in_desktop_process(
        token,
        job,
        launch.image,
        launch.code,
        process.as_handle(),
        thread.as_handle(),
    ) {
        // SAFETY: this is the still-suspended process created by this call.
        unsafe { TerminateProcess(process.as_raw_handle(), 1) };
        return Err(error);
    }
    Ok((process, thread))
}

pub(crate) fn verify_signed_in_workspace_process(
    token: BorrowedHandle<'_>,
    job: BorrowedHandle<'_>,
    installed: &WorkspaceProgram,
    process: BorrowedHandle<'_>,
    thread: BorrowedHandle<'_>,
) -> Result<(), Error> {
    verify_signed_in_desktop_process(
        token,
        job,
        &installed.image,
        installed.code,
        process,
        thread,
    )
}

pub(crate) fn verify_signed_in_desktop_process(
    token: BorrowedHandle<'_>,
    job: BorrowedHandle<'_>,
    image: &PinnedApplication,
    code: CodePolicy,
    process: BorrowedHandle<'_>,
    thread: BorrowedHandle<'_>,
) -> Result<(), Error> {
    use windows_sys::Win32::System::Threading::{GetProcessId, GetProcessIdOfThread};
    require_process_in_job(process, job)?;
    // SAFETY: both handles are retained for the process and thread queries.
    let pid = unsafe { GetProcessId(process.as_raw_handle()) };
    if pid == 0 || unsafe { GetProcessIdOfThread(thread.as_raw_handle()) } != pid {
        return Err(Error::UnexpectedJob);
    }
    if !windows::NativeLogon::matches_primary_process(token, process).map_err(Error::Peer)?
        || windows::process_is_app_container(process).map_err(Error::Peer)?
    {
        return Err(Error::UnexpectedUser);
    }
    if !image.matches_process(process).map_err(Error::Windows)? {
        return Err(Error::UnexpectedImage);
    }
    require_code_policy(process, code)?;
    require_child_process_policy(process, false)
}

pub(crate) fn create_companion_workspace(
    profile: &companion::ProfileLease,
    broker: &str,
    job: BorrowedHandle<'_>,
    request: vault_protocol::windows::companion::WorkspaceLaunch,
    desktop: Option<([u8; 16], Option<&str>)>,
    mut installed: WorkspaceProgram,
) -> Result<(OwnedHandle, OwnedHandle), Error> {
    let token = profile.token().ok_or(Error::UnexpectedUser)?;
    let user = profile.user_sid();
    let container = request
        .container
        .map(ContainerSid::from_nonce)
        .transpose()?;
    if container.is_some() != (installed.isolation == AppIsolation::Strict) {
        return Err(Error::UnexpectedContainer);
    }
    let package = container
        .as_ref()
        .map(|sid| windows::native_sid_text(sid.bytes()))
        .transpose()
        .map_err(Error::Peer)?;
    if desktop.is_some_and(|(_, expected)| expected != package.as_deref()) {
        return Err(Error::UnexpectedContainer);
    }
    let (working, _pins) = bootstrap::pin_launch_directory(
        &installed.parent,
        broker,
        user,
        request.directory,
        package.as_deref(),
    )?;
    let working = if installed.workspace_working_directory {
        Path::new(&installed.root)
    } else {
        &working
    };
    let working = local_path(working)?;
    let program = local_path(&installed.path)?;
    let desktop = desktop.map_or_else(
        || "default".to_owned(),
        |(ticket, _)| vault_protocol::windows::companion::protected_desktop_name(ticket),
    );
    let mut desktop: Vec<u16> = format!("winsta0\\{desktop}")
        .encode_utf16()
        .chain([0])
        .collect();
    windows::with_impersonation(token, || {
        app_settings::verify(user, &installed.required_settings)
            .map_err(|error| Error::ProcessPreparation("companion-required-app-settings", error))?;
        if let Some(prog_id) = &installed.local_com {
            local_com::verify_for_user(prog_id, &installed.path, &installed.arguments, token)
                .map_err(|error| {
                    Error::ProcessPreparation("companion-workspace-com-registration", error)
                })?;
        }
        Ok(())
    })
    .map_err(Error::Peer)??;
    if installed.local_com.is_some() {
        installed.arguments.push("-Embedding".to_owned());
    }
    let mut command = launch_command_line(&program, &installed.arguments)?;
    let environment = runtime_profile::UserEnvironment::for_user(token)?.with_temp(&installed.root);
    let restricted = windows::restrict_companion_writes(token).map_err(Error::Peer)?;
    let launch_token = restricted.as_handle();
    let logon = windows::NativeLogon::from_primary(token).map_err(Error::Peer)?;
    logon
        .require_write_restricted_token(launch_token)
        .map_err(Error::Peer)?;
    let mut runtime_profile = container
        .as_ref()
        .zip(package.as_deref())
        .map(|(sid, text)| {
            let helper = profile.isolated_profile_helper();
            runtime_profile::CompanionRuntimeProfile::register(
                helper.unwrap_or(token),
                sid,
                text,
                broker,
                helper.is_none().then_some(desktop.as_slice()),
            )
        })
        .transpose()?;
    let (_, thread) = workspace_process_security(broker)?;
    let process = companion_process_security(broker, user)?;
    let process_security = process.attributes();
    let thread_security = thread.attributes();
    let jobs = [job.as_raw_handle()];
    let packages_policy = PROCESS_CREATION_ALL_APPLICATION_PACKAGES_OPT_OUT;
    let mut mitigation = IMAGE_LOAD_MITIGATIONS;
    if installed.code.blocks_dynamic_code() {
        mitigation |= PROHIBIT_DYNAMIC_CODE;
    }
    if installed.code.requires_microsoft_signatures() {
        mitigation |= BLOCK_NON_MICROSOFT_BINARIES;
    }
    let capabilities = SECURITY_CAPABILITIES {
        AppContainerSid: container.as_ref().map_or(null_mut(), |sid| sid.0),
        ..SECURITY_CAPABILITIES::default()
    };
    let mut attributes = Attributes::new(
        2 + u32::from(installed.less_privileged_container) + u32::from(runtime_profile.is_some()),
    )?;
    let mut startup = STARTUPINFOEXW::default();
    let mut info = PROCESS_INFORMATION::default();
    // SAFETY: the attribute values and buffers remain live through creation.
    unsafe {
        attributes.set(PROC_THREAD_ATTRIBUTE_JOB_LIST, &jobs)?;
        attributes.set(PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY, &mitigation)?;
        if runtime_profile.is_some() {
            attributes.set(PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, &capabilities)?;
        }
        if installed.less_privileged_container {
            attributes.set(
                PROC_THREAD_ATTRIBUTE_ALL_APPLICATION_PACKAGES_POLICY,
                &packages_policy,
            )?;
        }
        startup.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
        startup.StartupInfo.lpDesktop = desktop.as_mut_ptr();
        startup.lpAttributeList = attributes.as_raw();
    }
    let mut caller_profile = container
        .as_ref()
        .zip(package.as_deref())
        .map(|(sid, text)| runtime_profile::CallerRuntimeProfile::register(sid, text))
        .transpose()?;
    let mut create = || {
        // SAFETY: the verified token, job attribute and descriptors outlive the
        // synchronous call. The child cannot run until verification succeeds.
        let created = unsafe {
            CreateProcessAsUserW(
                launch_token.as_raw_handle(),
                program.as_ptr(),
                command.as_mut().map_or(null_mut(), Vec::as_mut_ptr),
                &process_security,
                &thread_security,
                0,
                CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT | EXTENDED_STARTUPINFO_PRESENT,
                environment.as_ptr().cast(),
                working.as_ptr(),
                &startup.StartupInfo,
                &mut info,
            )
        };
        if created == 0 {
            return Err(last_error().at_process_stage("companion-workspace-create-suspended"));
        }
        Ok(())
    };
    // LocalSystem can initialize the interactive session's AppContainer namespace.
    // `launch_token` still determines the new process's restricted identity.
    create()?;
    // SAFETY: successful creation returned these independent owned handles.
    let (process, thread) = unsafe {
        (
            OwnedHandle::from_raw_handle(info.hProcess),
            OwnedHandle::from_raw_handle(info.hThread),
        )
    };
    let mut verify = || {
        require_process_in_job(process.as_handle(), job)?;
        if !installed
            .image
            .matches_process(process.as_handle())
            .map_err(Error::Windows)?
        {
            return Err(Error::UnexpectedImage);
        }
        if let Some(profile) = runtime_profile.as_mut() {
            logon
                .require_write_restricted_process(process.as_handle())
                .map_err(Error::Peer)?;
            let actual = windows::process_package_sid(process.as_handle()).map_err(Error::Peer)?;
            if package.as_deref() != Some(actual.as_str()) {
                return Err(Error::UnexpectedContainer);
            }
            caller_profile
                .as_mut()
                .ok_or(Error::UnexpectedContainer)?
                .remove()?;
            profile.remove_before_resume(process.as_handle())?;
        }
        Ok(())
    };
    if let Err(error) = verify() {
        // SAFETY: this still-suspended process was created by this call.
        unsafe { TerminateProcess(process.as_raw_handle(), 1) };
        if runtime_profile.is_some() {
            let _ = wait_for_process_exit(process.as_handle(), Duration::from_secs(5));
        }
        return Err(error);
    }
    Ok((process, thread))
}

fn local_path(path: &Path) -> Result<Vec<u16>, Error> {
    if !path.is_absolute()
        || !matches!(
            path.components().next(),
            Some(Component::Prefix(prefix)) if matches!(prefix.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_))
        )
    {
        return Err(Error::InvalidInput);
    }
    let mut wide: Vec<_> = path.as_os_str().encode_wide().collect();
    if wide.contains(&0) {
        return Err(Error::InvalidInput);
    }
    wide.push(0);
    Ok(wide)
}

fn launch_command_line(program: &[u16], arguments: &[String]) -> Result<Option<Vec<u16>>, Error> {
    if arguments.is_empty() {
        return Ok(None);
    }
    let mut line = Vec::new();
    append_quoted_argument(&mut line, program[..program.len() - 1].iter().copied());
    for argument in arguments {
        line.push(u16::from(b' '));
        // Some Windows apps interpret a quoted slash switch as a file name.
        if argument.strip_prefix('/').is_some_and(|switch| {
            !switch.is_empty() && switch.bytes().all(|b| b.is_ascii_alphanumeric())
        }) {
            line.extend(argument.encode_utf16());
        } else {
            append_quoted_argument(&mut line, argument.encode_utf16());
        }
    }
    line.push(0);
    if line.len() > 32_767 {
        return Err(Error::InvalidInput);
    }
    Ok(Some(line))
}

fn append_quoted_argument(line: &mut Vec<u16>, argument: impl IntoIterator<Item = u16>) {
    const QUOTE: u16 = b'"' as u16;
    const BACKSLASH: u16 = b'\\' as u16;
    line.push(QUOTE);
    let mut backslashes = 0;
    for unit in argument {
        if unit == BACKSLASH {
            backslashes += 1;
            continue;
        }
        let count = if unit == QUOTE {
            2 * backslashes + 1
        } else {
            backslashes
        };
        line.extend(std::iter::repeat_n(BACKSLASH, count));
        line.push(unit);
        backslashes = 0;
    }
    line.extend(std::iter::repeat_n(BACKSLASH, 2 * backslashes));
    line.push(QUOTE);
}

fn windows_directory() -> Result<Vec<u16>, Error> {
    let mut buffer = vec![0; 260];
    // SAFETY: Windows writes at most the supplied number of UTF-16 units.
    let mut length =
        unsafe { GetSystemWindowsDirectoryW(buffer.as_mut_ptr(), buffer.len() as u32) };
    if length > 32_767 {
        return Err(Error::InvalidInput);
    }
    if length as usize >= buffer.len() {
        buffer.resize(length as usize, 0);
        // SAFETY: the resized allocation is writable for the reported capacity.
        length = unsafe { GetSystemWindowsDirectoryW(buffer.as_mut_ptr(), buffer.len() as u32) };
    }
    if length == 0 {
        return Err(last_error());
    }
    if length < 3 || length as usize >= buffer.len() {
        return Err(Error::InvalidInput);
    }
    let root = &buffer[..length as usize];
    let drive = u8::try_from(root[0]).map_err(|_| Error::InvalidInput)?;
    if !drive.is_ascii_alphabetic()
        || root[1..3] != [b':' as u16, b'\\' as u16]
        || root.contains(&0)
    {
        return Err(Error::InvalidInput);
    }
    buffer.truncate(length as usize);
    Ok(buffer)
}

fn runtime_profile_digest() -> Result<Option<[u8; 32]>, Error> {
    let Some(hex) = option_env!("MEXASAFE_WINFSP_PROFILE_HELPER_SHA256") else {
        return Ok(None);
    };
    if hex.len() != 64 || !hex.bytes().all(|digit| digit.is_ascii_hexdigit()) {
        return Err(Error::InvalidInput);
    }
    let mut digest = [0; 32];
    for (index, byte) in digest.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[2 * index..2 * index + 2], 16)
            .map_err(|_| Error::InvalidInput)?;
    }
    Ok(Some(digest))
}

/// Validates `root` as a workspace mount root, then returns the app TEMP directory on it.
/// The root itself is validated, so a collection's temp folder below it is accepted only here.
#[allow(clippy::redundant_closure_call)] // Other builds return early inside it.
fn workspace_temp_directory(root: &str, collection: bool) -> Result<String, Error> {
    let validated = (|| {
        #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
        if crate::documents::endpoint::workspace::windows::winfsp::native::local_unc_root(root) {
            return Ok(root.to_owned());
        }
        #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
        if crate::installed_policy::winfsp_workspace_root(root).is_some()
            && crate::documents::endpoint::workspace::windows::pool::pin_winfsp_slot(root).is_ok()
        {
            // ADR 0776: the launch keeps the original local slot lease through attachment.
            return Ok(root.to_owned());
        }
        #[cfg(all(test, feature = "winfsp-pilot", mexasafe_native_workspace))]
        if std::env::var_os("MEXASAFE_WINFSP_TEST_MOUNT_MANAGER").is_some()
            && crate::documents::endpoint::workspace::windows::winfsp::native::registered_fixture_root(root)
        {
            return Ok(root.to_owned());
        }
        #[cfg(all(feature = "dokany-pilot", mexasafe_native_workspace))]
        if crate::installed_policy::winfsp_workspace_root(root).is_some()
            && crate::documents::endpoint::workspace::windows::pool::pin_dokany_slot(root).is_ok()
        {
            // The broker retains the original lease and its directory pin through launch.
            return Ok(root.to_owned());
        }
        crate::installed_policy::workspace_volume_root(root).ok_or(Error::InvalidInput)
    })()?;
    Ok(crate::documents::endpoint::workspace::app_temp_directory(
        &validated, collection,
    ))
}

/// `workspace_temp` must come from `workspace_temp_directory`.
fn launch_environment(
    windows_system: bool,
    workspace_temp: Option<&str>,
    startup_directory: Option<&[u16]>,
) -> Result<Vec<u16>, Error> {
    let root = windows_system.then(windows_directory).transpose()?;
    let temp = workspace_temp.map(|path| path.encode_utf16().collect::<Vec<_>>());
    let mut environment = Vec::new();
    let mut append = |name: &str, value: &[u16]| {
        environment.extend(name.encode_utf16());
        environment.extend_from_slice(value);
        environment.push(0);
    };
    // Windows expects case-insensitive alphabetical order.
    if let Some(directory) = startup_directory {
        append("APPDATA=", directory);
        append("LOCALAPPDATA=", directory);
    }
    if let Some(root) = &root {
        append("SystemDrive=", &root[..2]);
        append("SystemRoot=", root);
    }
    if let Some(temp) = temp.as_deref().or(startup_directory) {
        append("TEMP=", temp);
        append("TMP=", temp);
    }
    if let Some(directory) = startup_directory {
        append("USERPROFILE=", directory);
    }
    if let Some(root) = &root {
        append("windir=", root);
    }
    if environment.is_empty() {
        environment.push(0);
    }
    environment.push(0);
    Ok(environment)
}

fn require_image_load_policy(process: BorrowedHandle<'_>) -> Result<(), Error> {
    let flags = mitigation_flags(process, ProcessImageLoadPolicy)?;
    if flags & REQUIRED_IMAGE_LOAD_FLAGS != REQUIRED_IMAGE_LOAD_FLAGS {
        return Err(Error::UnexpectedImageLoadPolicy);
    }
    Ok(())
}

pub(crate) fn require_code_policy(
    process: BorrowedHandle<'_>,
    code: CodePolicy,
) -> Result<(), Error> {
    // Require enforcement without the thread opt-out or remote downgrade flags.
    if code.blocks_dynamic_code()
        && mitigation_flags(process, ProcessDynamicCodePolicy)? & 0b111 != 1
    {
        return Err(Error::UnexpectedCodePolicy);
    }
    // Require MicrosoftSignedOnly, without StoreSignedOnly or MitigationOptIn.
    if code.requires_microsoft_signatures()
        && mitigation_flags(process, ProcessSignaturePolicy)? & 0b111 != 1
    {
        return Err(Error::UnexpectedCodePolicy);
    }
    Ok(())
}

fn require_child_process_policy(
    process: BorrowedHandle<'_>,
    allow_children: bool,
) -> Result<(), Error> {
    let flags = mitigation_flags(process, ProcessChildProcessPolicy)?;
    let expected = if allow_children {
        0
    } else {
        NO_CHILD_PROCESS_CREATION
    };
    if flags & (NO_CHILD_PROCESS_CREATION | ALLOW_SECURE_PROCESS_CREATION) != expected {
        return Err(Error::UnexpectedChildPolicy);
    }
    Ok(())
}

fn mitigation_flags(
    process: BorrowedHandle<'_>,
    policy: PROCESS_MITIGATION_POLICY,
) -> Result<u32, Error> {
    let mut flags = 0u32;
    // SAFETY: The queried image, code, signature, and child process policy
    // layouts each contain a single u32 Flags field.
    let ok = unsafe {
        GetProcessMitigationPolicy(
            process.as_raw_handle(),
            policy,
            (&raw mut flags).cast(),
            size_of::<u32>(),
        )
    };
    if ok == 0 {
        return Err(last_error());
    }
    Ok(flags)
}

fn require_process_in_job(
    process: BorrowedHandle<'_>,
    job: BorrowedHandle<'_>,
) -> Result<(), Error> {
    let mut member = 0;
    // SAFETY: Both handles are live and member is a writable BOOL.
    let ok = unsafe { IsProcessInJob(process.as_raw_handle(), job.as_raw_handle(), &mut member) };
    if ok == 0 {
        return Err(last_error());
    }
    if member == 0 {
        return Err(Error::UnexpectedJob);
    }
    Ok(())
}

fn private_job(allow_children: bool) -> Result<OwnedHandle, Error> {
    // SAFETY: null attributes and name make a new unnamed, non-inheritable job.
    let raw = unsafe { CreateJobObjectW(null(), null()) };
    if raw.is_null() {
        return Err(last_error());
    }
    // SAFETY: CreateJobObjectW returned a new handle.
    let job = unsafe { OwnedHandle::from_raw_handle(raw) };
    let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    info.BasicLimitInformation.LimitFlags = job_flags(allow_children);
    info.BasicLimitInformation.ActiveProcessLimit = u32::from(!allow_children);
    // SAFETY: the job and documented information structure remain live.
    let ok = unsafe {
        SetInformationJobObject(
            job.as_raw_handle(),
            JobObjectExtendedLimitInformation,
            (&info as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
            size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        )
    };
    if ok == 0 {
        return Err(last_error());
    }
    require_job_process_limits(job.as_handle(), allow_children)?;
    Ok(job)
}

fn require_empty_job(job: BorrowedHandle<'_>) -> Result<(), Error> {
    let mut info = JOBOBJECT_BASIC_ACCOUNTING_INFORMATION::default();
    // SAFETY: the job and the documented accounting output remain live.
    let ok = unsafe {
        QueryInformationJobObject(
            job.as_raw_handle(),
            JobObjectBasicAccountingInformation,
            (&raw mut info).cast(),
            size_of::<JOBOBJECT_BASIC_ACCOUNTING_INFORMATION>() as u32,
            null_mut(),
        )
    };
    if ok == 0 {
        return Err(last_error());
    }
    if info.TotalProcesses != 0 || info.ActiveProcesses != 0 {
        return Err(Error::UnexpectedJob);
    }
    Ok(())
}

fn job_flags(allow_children: bool) -> u32 {
    if allow_children {
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
    } else {
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_ACTIVE_PROCESS
    }
}

fn uses_job_ui_restrictions(isolation: AppIsolation, approval: bool) -> bool {
    approval || isolation != AppIsolation::Contained
}

fn set_job_ui_restrictions(job: BorrowedHandle<'_>) -> Result<(), Error> {
    let restrictions = JOBOBJECT_BASIC_UI_RESTRICTIONS {
        UIRestrictionsClass: REQUIRED_UI_RESTRICTIONS,
    };
    // SAFETY: The job is live and the input is the documented UI restrictions buffer.
    let ok = unsafe {
        SetInformationJobObject(
            job.as_raw_handle(),
            JobObjectBasicUIRestrictions,
            (&raw const restrictions).cast(),
            size_of::<JOBOBJECT_BASIC_UI_RESTRICTIONS>() as u32,
        )
    };
    if ok == 0 {
        return Err(last_error());
    }
    require_ui_restrictions(job)
}

fn require_job_process_limits(job: BorrowedHandle<'_>, allow_children: bool) -> Result<(), Error> {
    let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    // SAFETY: This is an owned, live job and the output has the documented size.
    let ok = unsafe {
        QueryInformationJobObject(
            job.as_raw_handle(),
            JobObjectExtendedLimitInformation,
            (&raw mut info).cast(),
            size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            null_mut(),
        )
    };
    if ok == 0 {
        return Err(last_error());
    }
    let limits = info.BasicLimitInformation;
    let breakaway = JOB_OBJECT_LIMIT_BREAKAWAY_OK | JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK;
    let required = job_flags(allow_children);
    let checked = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_ACTIVE_PROCESS | breakaway;
    if limits.LimitFlags & checked != required
        || (!allow_children && limits.ActiveProcessLimit != 1)
    {
        return Err(Error::UnexpectedJob);
    }
    Ok(())
}

fn require_ui_restrictions(job: BorrowedHandle<'_>) -> Result<(), Error> {
    let mut restrictions = JOBOBJECT_BASIC_UI_RESTRICTIONS::default();
    // SAFETY: The job is live and restrictions has the documented output size.
    let ok = unsafe {
        QueryInformationJobObject(
            job.as_raw_handle(),
            JobObjectBasicUIRestrictions,
            (&raw mut restrictions).cast(),
            size_of::<JOBOBJECT_BASIC_UI_RESTRICTIONS>() as u32,
            null_mut(),
        )
    };
    if ok == 0 {
        return Err(last_error());
    }
    if restrictions.UIRestrictionsClass & REQUIRED_UI_RESTRICTIONS != REQUIRED_UI_RESTRICTIONS {
        return Err(Error::UnexpectedJob);
    }
    Ok(())
}

fn duplicate_service_into(child: BorrowedHandle<'_>) -> Result<u64, Error> {
    // SAFETY: this pseudo handle refers to the running service process.
    let current = unsafe { GetCurrentProcess() };
    duplicate_into_child(
        child,
        current,
        PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
    )
}

fn duplicate_into_child(
    child: BorrowedHandle<'_>,
    source: HANDLE,
    access: u32,
) -> Result<u64, Error> {
    let mut remote: HANDLE = null_mut();
    // SAFETY: the callers supply live local objects and the verified
    // child with duplication rights. The returned value belongs to that
    // child's handle table and is never used or closed in the service.
    let ok = unsafe {
        DuplicateHandle(
            GetCurrentProcess(),
            source,
            child.as_raw_handle(),
            &mut remote,
            access,
            0,
            0,
        )
    };
    if ok == 0 {
        return Err(last_error());
    }
    Ok(remote.addr() as u64)
}

fn duplicate_query_handle(process: BorrowedHandle<'_>) -> Result<OwnedHandle, Error> {
    duplicate_process_handle(
        process,
        PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
    )
}

fn duplicate_process_handle(
    process: BorrowedHandle<'_>,
    access: u32,
) -> Result<OwnedHandle, Error> {
    let mut duplicate: HANDLE = null_mut();
    // SAFETY: both process table arguments are the current-process pseudo
    // handle; the source handle is borrowed and the output is writable.
    let ok = unsafe {
        let current = GetCurrentProcess();
        DuplicateHandle(
            current,
            process.as_raw_handle(),
            current,
            &mut duplicate,
            access,
            0,
            0,
        )
    };
    if ok == 0 {
        return Err(last_error());
    }
    // SAFETY: DuplicateHandle transferred the new limited handle.
    Ok(unsafe { OwnedHandle::from_raw_handle(duplicate) })
}

struct ContainerSid(PSID, String);

impl ContainerSid {
    fn fresh() -> Result<Self, Error> {
        let mut entropy = [0; 16];
        getrandom::fill(&mut entropy).map_err(Error::Entropy)?;
        Self::from_nonce(entropy)
    }

    fn from_nonce(nonce: [u8; 16]) -> Result<Self, Error> {
        Self::derive(format!(
            "Mexasafe.Isolated.{:032x}",
            u128::from_le_bytes(nonce)
        ))
    }

    fn nonce(&self) -> Result<[u8; 16], Error> {
        let value = self
            .1
            .strip_prefix("Mexasafe.Isolated.")
            .ok_or(Error::InvalidInput)?;
        u128::from_str_radix(value, 16)
            .map(u128::to_le_bytes)
            .map_err(|_| Error::InvalidInput)
    }

    fn derive(name: String) -> Result<Self, Error> {
        let wide: Vec<_> = name.encode_utf16().chain(std::iter::once(0)).collect();
        let mut sid = null_mut();
        // SAFETY: Windows borrows the terminated name and writes a SID
        // allocated by the OS to the output pointer.
        let result = unsafe { DeriveAppContainerSidFromAppContainerName(wide.as_ptr(), &mut sid) };
        if result < 0 || sid.is_null() {
            return Err(Error::AppContainer(result));
        }
        let sid = Self(sid, name);
        // SAFETY: sid.0 designates the live allocation returned by Windows.
        if unsafe { IsValidSid(sid.0) } == 0 {
            return Err(Error::InvalidInput);
        }
        Ok(sid)
    }

    fn bytes(&self) -> &[u8] {
        // SAFETY: the validated SID is still owned and GetLengthSid reports
        // the layout length Windows allocated for it.
        unsafe { std::slice::from_raw_parts(self.0.cast(), GetLengthSid(self.0) as usize) }
    }

    fn token_for(&self, principal: BorrowedHandle<'_>) -> Result<OwnedHandle, Error> {
        type CreateLowBoxToken = unsafe extern "system" fn(
            *mut HANDLE,
            HANDLE,
            u32,
            *const c_void,
            PSID,
            u32,
            *const SID_AND_ATTRIBUTES,
            u32,
            *const HANDLE,
        ) -> i32;

        // SAFETY: ntdll is loaded for the lifetime of the process. The
        // documented entry point has the CreateLowBoxToken ABI above.
        let create: CreateLowBoxToken = unsafe {
            let ntdll = GetModuleHandleW(windows_sys::core::w!("ntdll.dll"));
            if ntdll.is_null() {
                return Err(last_error());
            }
            let address = GetProcAddress(ntdll, windows_sys::core::s!("NtCreateLowBoxToken"))
                .ok_or_else(last_error)?;
            std::mem::transmute::<unsafe extern "system" fn() -> isize, CreateLowBoxToken>(address)
        };
        let mut token = null_mut();
        // SAFETY: the input token and SID are live. No profile, capabilities,
        // or inherited object-directory handles are supplied.
        let status = unsafe {
            create(
                &mut token,
                principal.as_raw_handle(),
                TOKEN_ASSIGN_PRIMARY | TOKEN_DUPLICATE | TOKEN_QUERY,
                null(),
                self.0,
                0,
                null(),
                0,
                null(),
            )
        };
        if status != 0 {
            // SAFETY: The native API returns this NTSTATUS value.
            let error = unsafe { RtlNtStatusToDosError(status) };
            return Err(Error::LowBoxToken(io::Error::from_raw_os_error(
                error as i32,
            )));
        }
        if token.is_null() {
            return Err(Error::UnexpectedContainer);
        }
        // SAFETY: successful creation transfers the new, distinct handle.
        Ok(unsafe { OwnedHandle::from_raw_handle(token) })
    }
}

impl Drop for ContainerSid {
    fn drop(&mut self) {
        // SAFETY: the derivation API specifies FreeSid for this allocation.
        unsafe { FreeSid(self.0) };
    }
}

#[cfg(test)]
pub(crate) struct SuspendedPeerFixture {
    _job: OwnedHandle,
    process: OwnedHandle,
}

#[cfg(test)]
pub(crate) fn suspended_peer_fixture(executable: &Path) -> (SuspendedPeerFixture, OwnedHandle) {
    use windows_sys::Win32::System::Threading::OpenProcessToken;

    let program = local_path(executable).unwrap();
    let job = private_job(false).unwrap();
    let jobs = [job.as_raw_handle()];
    let mut principal = null_mut();
    // SAFETY: The current process is live and principal is writable.
    assert_ne!(
        unsafe {
            OpenProcessToken(
                GetCurrentProcess(),
                TOKEN_DUPLICATE | TOKEN_QUERY,
                &mut principal,
            )
        },
        0
    );
    // SAFETY: successful OpenProcessToken transfers the new handle.
    let principal = unsafe { OwnedHandle::from_raw_handle(principal) };
    let container = ContainerSid::fresh().unwrap();
    let token = container.token_for(principal.as_handle()).unwrap();
    let mut attributes = Attributes::new(1).unwrap();
    let mut startup = STARTUPINFOEXW::default();
    let mut info = PROCESS_INFORMATION::default();
    // SAFETY: the buffers stay live through creation and the job owns the
    // lifetime of the suspended child. The primary thread never resumes.
    let created = unsafe {
        attributes
            .set(PROC_THREAD_ATTRIBUTE_JOB_LIST, &jobs)
            .unwrap();
        startup.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
        startup.lpAttributeList = attributes.as_raw();
        CreateProcessAsUserW(
            token.as_raw_handle(),
            program.as_ptr(),
            null_mut(),
            null(),
            null(),
            0,
            CREATE_SUSPENDED | EXTENDED_STARTUPINFO_PRESENT,
            null(),
            null(),
            &startup.StartupInfo,
            &mut info,
        )
    };
    assert_ne!(created, 0, "{:?}", last_error());
    // SAFETY: creation succeeded and returned independently owned handles.
    let process = unsafe { OwnedHandle::from_raw_handle(info.hProcess) };
    let _thread = unsafe { OwnedHandle::from_raw_handle(info.hThread) };
    set_job_ui_restrictions(job.as_handle()).unwrap();
    let fixture = SuspendedPeerFixture { _job: job, process };
    let peer = fixture.process.try_clone().unwrap();
    (fixture, peer)
}

struct Attributes(Vec<usize>);

impl Attributes {
    fn new(count: u32) -> Result<Self, Error> {
        let mut size = 0;
        // SAFETY: null list requests the size. size is writable.
        let result = unsafe { InitializeProcThreadAttributeList(null_mut(), count, 0, &mut size) };
        let error = io::Error::last_os_error();
        if result != 0
            || error.raw_os_error() != Some(ERROR_INSUFFICIENT_BUFFER as i32)
            || size == 0
        {
            return Err(Error::Windows(error));
        }
        let mut storage = vec![0usize; size.div_ceil(size_of::<usize>())];
        // SAFETY: storage is word-aligned and at least size bytes. It never
        // grows after initialization. Only wrap a successfully initialized list.
        let ok = unsafe {
            InitializeProcThreadAttributeList(storage.as_mut_ptr().cast(), count, 0, &mut size)
        };
        if ok == 0 {
            return Err(last_error());
        }
        Ok(Self(storage))
    }

    fn as_raw(&mut self) -> LPPROC_THREAD_ATTRIBUTE_LIST {
        self.0.as_mut_ptr().cast()
    }

    /// The caller retains each value until this list is deleted.
    unsafe fn set<T>(&mut self, attribute: u32, value: &T) -> Result<(), Error> {
        // SAFETY: the caller guarantees the attribute uses this type and the
        // value lives through process creation and list destruction.
        let ok = unsafe {
            UpdateProcThreadAttribute(
                self.as_raw(),
                0,
                attribute as usize,
                (value as *const T).cast(),
                size_of::<T>(),
                null_mut(),
                null(),
            )
        };
        if ok == 0 {
            return Err(last_error());
        }
        Ok(())
    }
}

impl Drop for Attributes {
    fn drop(&mut self) {
        // SAFETY: initialization succeeded and the allocation remains live.
        unsafe { DeleteProcThreadAttributeList(self.as_raw()) };
    }
}

fn last_error() -> Error {
    Error::Windows(io::Error::last_os_error())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn companion_lowbox_requires_the_account_write_restriction() {
        use windows_sys::Win32::System::Threading::OpenProcessToken;

        let mut raw = null_mut();
        // SAFETY: the process pseudo handle is live and raw is writable.
        assert_ne!(
            unsafe {
                OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE, &mut raw)
            },
            0
        );
        let principal = windows::own_token(raw).unwrap();
        let logon = windows::NativeLogon::from_primary(principal.as_handle()).unwrap();
        let container = ContainerSid::fresh().unwrap();
        let ordinary = container.token_for(principal.as_handle()).unwrap();
        assert!(
            logon
                .require_write_restricted_token(ordinary.as_handle())
                .is_err()
        );
        let write_restricted = windows::restrict_companion_writes(principal.as_handle()).unwrap();
        let composed = container.token_for(write_restricted.as_handle()).unwrap();
        logon
            .require_write_restricted_token(composed.as_handle())
            .unwrap();
    }

    #[test]
    fn registered_open_keeps_argument_order_and_quotes_the_workspace_path() {
        let program = local_path(Path::new(r"C:\Program Files\Sample\Editor.exe")).unwrap();
        let mut policy = LaunchPolicy {
            arguments: vec!["/x".into(), "/safe".into()],
            file_argument: WorkspaceFileArgument::Index(1),
            ..LaunchPolicy::default()
        };
        policy
            .place_workspace_path(r"C:\Protected files\Pilot document.txt")
            .unwrap();
        let line = launch_command_line(&program, &policy.arguments)
            .unwrap()
            .unwrap();
        assert_eq!(
            String::from_utf16(&line[..line.len() - 1]).unwrap(),
            r#""C:\Program Files\Sample\Editor.exe" /x "C:\Protected files\Pilot document.txt" /safe"#
        );
    }

    #[test]
    fn reviewed_file_omission_preserves_fixed_arguments() {
        let path = r"C:\Protected files\Pilot document.txt";
        let mut policy = LaunchPolicy {
            arguments: vec!["/safe".into()],
            file_argument: WorkspaceFileArgument::Omit,
            ..LaunchPolicy::default()
        };
        policy.place_workspace_path(path).unwrap();
        assert_eq!(policy.arguments, ["/safe"]);
        policy.file_argument = WorkspaceFileArgument::Append;
        policy.place_workspace_path(path).unwrap();
        assert_eq!(policy.arguments, ["/safe", path]);
    }

    #[test]
    fn workspace_temp_environment_accepts_configured_volume_paths() {
        let root = r"\\?\Volume{01234567-89ab-cdef-0123-456789abcdef}\";
        let temp = workspace_temp_directory(root, false).unwrap();
        let expected: Vec<_> = format!("TEMP={root}\0TMP={root}\0\0")
            .encode_utf16()
            .collect();
        assert_eq!(
            launch_environment(false, Some(&temp), None).unwrap(),
            expected
        );
        assert_eq!(launch_environment(false, None, None).unwrap(), [0, 0]);
        assert!(workspace_temp_directory(r"C:\Users\Public", false).is_err());
        let mount = r"\\127.0.0.1\Mexasafe-0123456789abcdef0123456789abcdef";
        if cfg!(all(feature = "winfsp-pilot", mexasafe_native_workspace)) {
            assert_eq!(workspace_temp_directory(mount, false).unwrap(), mount);
            // Folder mounts: TEMP is the unlisted temp folder, never the browsed root.
            assert_eq!(
                workspace_temp_directory(mount, true).unwrap(),
                format!("{mount}\\~Mexasafe temp")
            );
        } else {
            assert!(workspace_temp_directory(mount, false).is_err());
        }
        // A caller cannot name a subfolder as the root, collection or not.
        for collection in [false, true] {
            assert!(workspace_temp_directory(&format!("{mount}\\scratch"), collection).is_err());
            let remote = r"\\example.invalid\Mexasafe-0123456789abcdef0123456789abcdef";
            assert!(workspace_temp_directory(remote, collection).is_err());
            assert!(workspace_temp_directory(&format!("{root}..\\scratch"), collection).is_err());
        }
    }
    use windows_sys::Win32::System::Threading::CreateProcessW;

    #[test]
    #[ignore = "requires native Windows EFS under the test account on a fixed local volume"]
    fn adapter_reader_duplicate_keeps_read_only_access_and_cleans_up() {
        use crate::{documents::endpoint::AdapterStage, ipc::windows::EncryptedAdapterStage};
        use std::{
            fs,
            io::{Read, Write},
        };
        use vault_core::policy::PrincipalId;
        use vault_protocol::ProfileId;
        use windows_sys::Win32::{
            Foundation::{GetHandleInformation, HANDLE_FLAG_INHERIT},
            System::Threading::{GetCurrentProcessId, OpenProcess},
        };

        let mut nonce = [0; 16];
        getrandom::fill(&mut nonce).unwrap();
        let root = std::env::temp_dir().join(format!(
            "mexasafe-adapter-reader-{:032x}",
            u128::from_le_bytes(nonce)
        ));
        let pin = crate::windows_security::create_service_directory(
            &root,
            &windows::service_user_sid().unwrap(),
        )
        .unwrap();
        let mut stage = EncryptedAdapterStage::create(&root).unwrap();
        stage.write_all(b"synthetic adapter document").unwrap();
        let stage = stage.finish().unwrap();
        let session = SessionId([1; 16]);
        let execution = ExecutionIdentity {
            principal: PrincipalId([2; 16]),
            logon: 3,
            windows_session: 4,
            process_instance: [5; 16],
            profile: ProfileId([6; 16]),
        };
        // SAFETY: the real process handle for this test stays live through
        // duplication and is owned locally. The test never terminates itself.
        let process = unsafe {
            OpenProcess(
                PROCESS_DUP_HANDLE | PROCESS_SYNCHRONIZE,
                0,
                GetCurrentProcessId(),
            )
        };
        assert!(!process.is_null());
        let target = AdapterReaderTarget {
            process: unsafe { OwnedHandle::from_raw_handle(process) },
            session,
            execution,
        };
        assert!(target.matches(session, execution));
        assert!(!target.matches(SessionId([7; 16]), execution));
        assert!(!target.matches(
            session,
            ExecutionIdentity {
                process_instance: [8; 16],
                ..execution
            }
        ));
        let remote = target.duplicate_reader(stage.as_handle()).unwrap();
        // SAFETY: only in this fixture the target process is the current
        // process. DuplicateHandle transferred ownership to its own table.
        let mut reader = unsafe { fs::File::from_raw_handle(remote.value() as usize as HANDLE) };
        drop(stage);
        let mut flags = 0;
        // SAFETY: the duplicated handle is live and flags is writable.
        assert_ne!(
            unsafe { GetHandleInformation(reader.as_raw_handle(), &mut flags) },
            0
        );
        assert_eq!(flags & HANDLE_FLAG_INHERIT, 0);
        assert_eq!(
            reader.write_all(b"denied").unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        let mut actual = Vec::new();
        reader.read_to_end(&mut actual).unwrap();
        assert_eq!(actual, b"synthetic adapter document");
        drop(reader);
        assert_eq!(fs::read_dir(&root).unwrap().count(), 0);
        drop(pin);
        fs::remove_dir(root).unwrap();
    }

    #[test]
    fn suspended_process_reports_launch_security_policies() {
        // ADR 0776: check the production descriptors and job on a normal-token process.
        let program = local_path(&std::env::current_exe().unwrap()).unwrap();
        let owner = windows::service_user_sid().unwrap();
        let process_security = Descriptor::service_owned(&owner, PROCESS_ALL_ACCESS).unwrap();
        let thread_security = Descriptor::service_owned(&owner, THREAD_ALL_ACCESS).unwrap();
        let process_attributes = process_security.attributes();
        let thread_attributes = thread_security.attributes();
        let job = private_job(false).unwrap();
        let jobs = [job.as_raw_handle()];
        let child_policy = PROCESS_CREATION_CHILD_PROCESS_RESTRICTED;
        let mitigations = IMAGE_LOAD_MITIGATIONS | PROHIBIT_DYNAMIC_CODE;
        let mut attributes = Attributes::new(3).unwrap();
        let mut startup = STARTUPINFOEXW::default();
        let mut info = PROCESS_INFORMATION::default();
        // SAFETY: The program, attribute value, and buffers remain live.
        // The child is created suspended and terminated without resuming.
        let created = unsafe {
            attributes
                .set(PROC_THREAD_ATTRIBUTE_JOB_LIST, &jobs)
                .unwrap();
            attributes
                .set(PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY, &child_policy)
                .unwrap();
            attributes
                .set(PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY, &mitigations)
                .unwrap();
            startup.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
            startup.lpAttributeList = attributes.as_raw();
            CreateProcessW(
                program.as_ptr(),
                null_mut(),
                &process_attributes,
                &thread_attributes,
                0,
                CREATE_SUSPENDED | EXTENDED_STARTUPINFO_PRESENT,
                null(),
                null(),
                &startup.StartupInfo,
                &mut info,
            )
        };
        assert_ne!(created, 0);
        // SAFETY: Successful creation yielded two independently owned handles.
        let process = unsafe { OwnedHandle::from_raw_handle(info.hProcess) };
        let thread = unsafe { OwnedHandle::from_raw_handle(info.hThread) };
        require_job_process_limits(job.as_handle(), false).unwrap();
        require_image_load_policy(process.as_handle()).unwrap();
        require_code_policy(process.as_handle(), CodePolicy::NoDynamicCode).unwrap();
        require_child_process_policy(process.as_handle(), false).unwrap();
        assert!(
            process_security
                .matches_kernel_object(process.as_handle())
                .unwrap()
        );
        assert!(
            thread_security
                .matches_kernel_object(thread.as_handle())
                .unwrap()
        );
        drop(job);
        // SAFETY: the process handle is still owned after the job closes.
        assert_eq!(
            unsafe { WaitForSingleObject(process.as_raw_handle(), 5000) },
            WAIT_OBJECT_0
        );
    }

    #[test]
    fn launch_isolation_selects_the_approved_token_kind() {
        // ADR 0776: the Contained branch shares the private job and object checks.
        let strict = LaunchPolicy::default();
        let contained = LaunchPolicy {
            isolation: AppIsolation::Contained,
            ..LaunchPolicy::default()
        };
        assert!(strict.uses_app_container(false));
        assert!(!contained.uses_app_container(false));
        assert!(!strict.uses_app_container(true));
        assert!(uses_job_ui_restrictions(AppIsolation::Strict, false));
        assert!(uses_job_ui_restrictions(AppIsolation::Contained, true));
        assert!(!uses_job_ui_restrictions(AppIsolation::Contained, false));
    }

    #[test]
    fn launch_job_enforces_process_count_and_ui_limits() {
        let job = private_job(false).unwrap();
        require_job_process_limits(job.as_handle(), false).unwrap();
        assert!(matches!(
            require_job_process_limits(job.as_handle(), true),
            Err(Error::UnexpectedJob)
        ));
        set_job_ui_restrictions(job.as_handle()).unwrap();
        require_ui_restrictions(job.as_handle()).unwrap();

        // SAFETY: Null attributes and name create an owned unnamed job.
        let raw = unsafe { CreateJobObjectW(null(), null()) };
        assert!(!raw.is_null());
        // SAFETY: CreateJobObjectW transferred the valid handle.
        let incomplete = unsafe { OwnedHandle::from_raw_handle(raw) };
        assert!(matches!(
            require_job_process_limits(incomplete.as_handle(), false),
            Err(Error::UnexpectedJob)
        ));
        for missing in [JOB_OBJECT_UILIMIT_HANDLES, JOB_OBJECT_UILIMIT_EXITWINDOWS] {
            let restrictions = JOBOBJECT_BASIC_UI_RESTRICTIONS {
                UIRestrictionsClass: REQUIRED_UI_RESTRICTIONS & !missing,
            };
            // SAFETY: This synthetic job has no child and the restrictions buffer remains live.
            let changed = unsafe {
                SetInformationJobObject(
                    incomplete.as_raw_handle(),
                    JobObjectBasicUIRestrictions,
                    (&raw const restrictions).cast(),
                    size_of::<JOBOBJECT_BASIC_UI_RESTRICTIONS>() as u32,
                )
            };
            assert_ne!(changed, 0);
            assert!(matches!(
                require_ui_restrictions(incomplete.as_handle()),
                Err(Error::UnexpectedJob)
            ));
        }
    }

    #[test]
    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    fn successor_wait_times_out_or_observes_terminal_cancellation() {
        let confirmation = SuccessorConfirmation::default();
        confirmation.wait(Duration::ZERO);
        assert!(confirmation.outcome.get().is_none());
        std::thread::scope(|scope| {
            let (ready, waiter_ready) = std::sync::mpsc::channel();
            let waiting = &confirmation;
            let waiter = scope.spawn(move || {
                ready.send(()).unwrap();
                waiting.wait(Duration::from_secs(5));
                assert!(matches!(waiting.outcome.get(), Some(None)));
            });
            waiter_ready.recv().unwrap();
            confirmation.complete(None).unwrap();
            waiter.join().unwrap();
        });
        assert!(confirmation.complete(None).is_err());
    }

    #[test]
    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    fn workspace_job_pins_matching_processes_and_terminates_all_members() {
        use crate::documents::endpoint::workspace::admission::request_arrival;
        use vault_core::policy::PrincipalId;
        use vault_protocol::ProfileId;

        let job = Arc::new(private_job(true).unwrap());
        let jobs = [job.as_raw_handle()];
        let launch_suspended = |path: &Path| {
            let program = local_path(path).unwrap();
            let mut attributes = Attributes::new(1).unwrap();
            let mut startup = STARTUPINFOEXW::default();
            let mut info = PROCESS_INFORMATION::default();
            // SAFETY: all attribute data stays live through process creation.
            // The test retains the child suspended until it closes the job.
            let created = unsafe {
                attributes
                    .set(PROC_THREAD_ATTRIBUTE_JOB_LIST, &jobs)
                    .unwrap();
                startup.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
                startup.lpAttributeList = attributes.as_raw();
                CreateProcessW(
                    program.as_ptr(),
                    null_mut(),
                    null(),
                    null(),
                    0,
                    CREATE_SUSPENDED | EXTENDED_STARTUPINFO_PRESENT,
                    null(),
                    null(),
                    &startup.StartupInfo,
                    &mut info,
                )
            };
            assert_ne!(created, 0, "{:?}", last_error());
            // SAFETY: successful creation returned two owned handles.
            let process = unsafe { OwnedHandle::from_raw_handle(info.hProcess) };
            let _thread = unsafe { OwnedHandle::from_raw_handle(info.hThread) };
            (info.dwProcessId, process)
        };
        let approved = std::env::current_exe().unwrap();
        let helper_path = PathBuf::from(std::env::var_os("SystemRoot").unwrap())
            .join("System32")
            .join("cmd.exe");
        let (_, root) = launch_suspended(&approved);
        let (matching_pid, matching) = launch_suspended(&approved);
        let (different_pid, different) = launch_suspended(&helper_path);
        require_child_process_policy(root.as_handle(), true).unwrap();
        let admission = JobAdmission::pin(
            Arc::downgrade(&job),
            root.as_handle(),
            WorkspaceImage {
                pin: Arc::new(pin_application_image(&approved, None).unwrap()),
                code: CodePolicy::Default,
                launcher_successor: false,
            },
            Vec::new(),
        )
        .unwrap();
        assert!(
            admission
                .pin_requester(matching_pid, request_arrival())
                .is_ok()
        );
        assert!(matches!(
            admission.pin_requester(different_pid, request_arrival()),
            Err(windows::Error::WrongPeer)
        ));
        let helper_admission = JobAdmission::pin(
            Arc::downgrade(&job),
            root.as_handle(),
            WorkspaceImage {
                pin: Arc::new(pin_application_image(&approved, None).unwrap()),
                code: CodePolicy::Default,
                launcher_successor: false,
            },
            vec![WorkspaceImage {
                pin: Arc::new(pin_application_image(&helper_path, None).unwrap()),
                code: CodePolicy::Default,
                launcher_successor: true,
            }],
        )
        .unwrap();
        assert!(
            helper_admission
                .pin_requester(different_pid, request_arrival())
                .is_ok()
        );
        let peer = BoundPeer::winfsp_fixture_process(
            root.try_clone().unwrap(),
            ExecutionIdentity {
                principal: PrincipalId([1; 16]),
                logon: 0,
                windows_session: 0,
                process_instance: [2; 16],
                profile: ProfileId([3; 16]),
            },
        )
        .unwrap();
        let helper = helper_admission
            .pin_requester(different_pid, request_arrival())
            .unwrap();
        assert!(
            peer.identify_job_process(helper.as_handle(), None, None)
                .is_ok()
        );
        assert!(admission.pin_successor(&peer).unwrap().is_none());

        // SAFETY: This is the suspended synthetic root owned by the fixture.
        assert_ne!(unsafe { TerminateProcess(root.as_raw_handle(), 0) }, 0);
        assert!(wait_for_process_exit(root.as_handle(), Duration::from_secs(5)).unwrap());
        assert_eq!(process_exit_code(root.as_handle()).unwrap(), Some(0));
        require_process_in_job(root.as_handle(), job.as_handle()).unwrap();
        let successor = helper_admission.pin_successor(&peer).unwrap().unwrap();
        assert!(
            helper_admission
                .pin_successor_requester(matching_pid, request_arrival())
                .is_err()
        );
        assert!(
            helper_admission
                .pin_successor_requester(different_pid, request_arrival())
                .is_ok()
        );
        // SAFETY: both retained handles are valid process objects.
        assert_ne!(
            unsafe {
                windows_sys::Win32::Foundation::CompareObjectHandles(
                    successor.as_raw_handle(),
                    different.as_raw_handle(),
                )
            },
            0
        );
        let helper = helper_admission
            .pin_requester(different_pid, request_arrival())
            .unwrap();
        assert!(matches!(
            peer.identify_job_process(helper.as_handle(), None, None),
            Err(windows::Error::ProcessExited)
        ));
        assert!(
            peer.identify_job_process(helper.as_handle(), None, Some(successor.as_handle()))
                .is_ok()
        );
        drop(job);
        for process in [root, matching, different] {
            // SAFETY: each process handle is retained while waiting for exit.
            assert_eq!(
                unsafe { WaitForSingleObject(process.as_raw_handle(), 5000) },
                WAIT_OBJECT_0
            );
        }
    }

    #[test]
    fn isolated_launches_use_distinct_valid_container_sids() {
        let first = ContainerSid::fresh().unwrap();
        let second = ContainerSid::fresh().unwrap();
        assert_ne!(first.bytes(), second.bytes());
    }

    #[test]
    fn launcher_rejects_relative_and_unc_paths() {
        assert!(matches!(
            local_path(Path::new("editor.exe")),
            Err(Error::InvalidInput)
        ));
        assert!(matches!(
            local_path(Path::new(r"\\host\share\editor.exe")),
            Err(Error::InvalidInput)
        ));
        assert!(local_path(Path::new(r"C:\Mexasafe\editor.exe")).is_ok());
    }
}
