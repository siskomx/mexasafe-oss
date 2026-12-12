//! Native identity checks for a service-owned local named pipe. The endpoint
//! must serialize reading a whole frame, checking its peer, and dispatching.
//! The endpoint ACL and the client's verification of the service are separate.

use std::{
    fmt::Write as _,
    io,
    mem::{MaybeUninit, size_of},
    os::windows::io::{AsHandle, AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle},
    ptr::{null, null_mut},
};

use windows_sys::Win32::{
    Foundation::{CompareObjectHandles, ERROR_NO_TOKEN, HANDLE, WAIT_FAILED, WAIT_TIMEOUT},
    Security::{
        GetTokenInformation, RevertToSelf, SecurityIdentification, SecurityImpersonation,
        TOKEN_ACCESS_MASK, TOKEN_APPCONTAINER_INFORMATION, TOKEN_INFORMATION_CLASS,
        TOKEN_MANDATORY_LABEL, TOKEN_QUERY, TOKEN_STATISTICS, TOKEN_USER, TokenAppContainerSid,
        TokenCapabilities, TokenElevation, TokenImpersonation, TokenImpersonationLevel,
        TokenIntegrityLevel, TokenIsAppContainer, TokenIsLessPrivilegedAppContainer, TokenPrimary,
        TokenSessionId, TokenStatistics, TokenType, TokenUser,
    },
    System::{
        Pipes::{
            GetNamedPipeClientProcessId, GetNamedPipeInfo, ImpersonateNamedPipeClient,
            PIPE_SERVER_END, PIPE_TYPE_MESSAGE,
        },
        SystemServices::{
            SECURITY_MANDATORY_HIGH_RID, SECURITY_MANDATORY_LOW_RID, SECURITY_MANDATORY_MEDIUM_RID,
        },
        Threading::{
            GetCurrentProcess, GetCurrentThread, GetProcessId, OpenProcessToken, OpenThreadToken,
            WaitForSingleObject,
        },
    },
};

use vault_protocol::wire;
pub mod endpoint;
mod launch;
pub use launch::{
    BoundExportDestination, CapturedWriteBack, EncryptedAdapterStage, Error as LaunchIdentityError,
    ImportSourceError, LaunchIdentity, ManagedDirectoryLookup, PreparedExportFile,
    ReadyEncryptedAdapterStage,
};
pub(crate) use launch::{CiphertextStage, recover_private_document_stages};
pub(crate) use launch::{
    ManagedDiscoveryEvidence, shared_managed_rules, with_impersonation, workspace_operator_token,
};

use crate::{
    coordinator::{self, Coordinator},
    sessions::ExecutionIdentity,
};

#[derive(Debug)]
pub enum Error {
    Windows(io::Error),
    WrongEndpoint,
    AlreadyImpersonating,
    ProcessExited,
    InvalidToken,
    WrongPeer,
}

#[derive(Debug)]
pub enum DispatchError {
    Peer(Error),
    Request(coordinator::Error),
}

/// A process instance started and retained by the trusted isolation launcher.
/// Each launch must have a distinct AppContainer SID and no transferable pipe
/// handles. The launcher must validate the profile and map the process's user
/// SID to the internal principal before registering it here.
pub struct BoundPeer {
    process: OwnedHandle,
    pid: u32,
    expected: TokenIdentity,
    execution: ExecutionIdentity,
    less_privileged_container: bool,
    requires_account_restriction: bool,
    companion_query_token: Option<OwnedHandle>,
    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    winfsp_token_state: (i32, u32, u32, u32),
}

impl BoundPeer {
    #[cfg(all(test, feature = "winfsp-pilot", mexasafe_native_workspace))]
    pub(crate) fn winfsp_fixture(execution: ExecutionIdentity) -> Result<Self, Error> {
        use windows_sys::Win32::System::Threading::{
            GetCurrentProcessId, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
            PROCESS_SYNCHRONIZE,
        };
        // SAFETY: open a real owned handle to this test process.
        let process = unsafe {
            OpenProcess(
                PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
                0,
                GetCurrentProcessId(),
            )
        };
        if process.is_null() {
            return Err(last_error());
        }
        // SAFETY: OpenProcess succeeded and transferred ownership.
        let process = unsafe { OwnedHandle::from_raw_handle(process) };
        Self::winfsp_fixture_process(process, execution)
    }

    #[cfg(all(test, feature = "winfsp-pilot", mexasafe_native_workspace))]
    pub(crate) fn winfsp_fixture_process(
        process: OwnedHandle,
        mut execution: ExecutionIdentity,
    ) -> Result<Self, Error> {
        let token = process_token(process.as_raw_handle())?;
        execution.logon = token_logon(&token)?;
        execution.windows_session = fixed_token_info(&token, TokenSessionId)?;
        Self::pin_approval(process, execution)
    }

    pub(crate) fn live_execution(&self) -> Result<ExecutionIdentity, Error> {
        require_live(self.process.as_raw_handle())?;
        if self.requires_account_restriction {
            let primary = self.query_primary_token(self.process.as_raw_handle())?;
            self.require_matching_token(&primary)?;
        }
        Ok(self.execution)
    }

    pub(crate) fn require_companion_write_restriction(
        mut self,
        launch_token: BorrowedHandle<'_>,
    ) -> Result<Self, Error> {
        self.requires_account_restriction = true;
        self.live_execution()?;
        self.companion_query_token = Some(launch::companion_query_token(launch_token)?);
        Ok(self)
    }

    fn query_primary_token(&self, process: HANDLE) -> Result<OwnedHandle, Error> {
        if let Some(token) = &self.companion_query_token {
            // Cross-account token queries use the pinned companion logon.
            // The scope ends before checking grants or touching the workspace.
            return with_impersonation(token.as_handle(), || process_token(process))?;
        }
        process_token(process)
    }

    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    pub(crate) fn query_workspace_process(
        &self,
        query: impl Fn() -> Result<OwnedHandle, Error>,
    ) -> Result<OwnedHandle, Error> {
        let result = query();
        if let Err(Error::Windows(error)) = &result
            && error.kind() == io::ErrorKind::PermissionDenied
            && let Some(token) = &self.companion_query_token
        {
            // Child process objects can use the companion logon's default ACL.
            return with_impersonation(token.as_handle(), query)?;
        }
        result
    }

    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    pub(crate) fn process_handle(&self) -> BorrowedHandle<'_> {
        self.process.as_handle()
    }

    /// Retain the original process handle rather than looking up a PID supplied
    /// by a client. The handle must support limited query and synchronize.
    pub fn pin(
        process: OwnedHandle,
        execution: ExecutionIdentity,
        less_privileged_container: bool,
    ) -> Result<Self, Error> {
        Self::pin_process(process, execution, None, less_privileged_container, true)
    }

    /// Keep the broker approval identity separate from the native token used
    /// to create the worker. The token must come from the trusted launcher.
    pub(crate) fn pin_approved_worker(
        process: OwnedHandle,
        approval: ExecutionIdentity,
        launch_token: BorrowedHandle<'_>,
        less_privileged_container: bool,
        app_container: bool,
    ) -> Result<Self, Error> {
        if fixed_token_info::<i32>(&launch_token, TokenType)? != TokenPrimary {
            return Err(Error::InvalidToken);
        }
        let launch = TokenIdentity::inspect(&launch_token, false)?;
        if launch.windows_session != approval.windows_session {
            return Err(Error::WrongPeer);
        }
        Self::pin_process(
            process,
            approval,
            Some(launch),
            less_privileged_container,
            app_container,
        )
    }

    pub(crate) fn pin_approval(
        process: OwnedHandle,
        execution: ExecutionIdentity,
    ) -> Result<Self, Error> {
        Self::pin_process(process, execution, None, false, false)
    }

    fn pin_process(
        process: OwnedHandle,
        execution: ExecutionIdentity,
        launch: Option<TokenIdentity>,
        less_privileged_container: bool,
        app_container: bool,
    ) -> Result<Self, Error> {
        let handle = process.as_raw_handle();
        require_live(handle)?;
        // SAFETY: the owned process handle remains open for this call.
        let pid = unsafe { GetProcessId(handle) };
        if pid == 0 {
            return Err(last_error());
        }
        let token = process_token(handle)?;
        let expected = TokenIdentity::inspect(&token, app_container)?;
        if less_privileged_container
            && fixed_token_info::<u32>(&token, TokenIsLessPrivilegedAppContainer)? != 1
        {
            return Err(Error::InvalidToken);
        }
        let matches_launch = match launch {
            Some(launch) => {
                expected.user == launch.user
                    && expected.logon == launch.logon
                    && expected.windows_session == launch.windows_session
            }
            None => {
                expected.logon == execution.logon
                    && expected.windows_session == execution.windows_session
            }
        };
        if !matches_launch {
            return Err(Error::WrongPeer);
        }
        require_live(handle)?;
        Ok(Self {
            process,
            pid,
            expected,
            execution,
            less_privileged_container,
            requires_account_restriction: false,
            companion_query_token: None,
            #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
            winfsp_token_state: winfsp_token_state(&token)?,
        })
    }

    pub(crate) fn has_app_container_sid(&self, sid: &[u8]) -> bool {
        let mut expected = [0; 68];
        let Some(prefix) = expected.get_mut(..sid.len()) else {
            return false;
        };
        prefix.copy_from_slice(sid);
        self.expected
            .app_container
            .as_ref()
            .is_some_and(|sid| sid.0 == expected)
    }

    pub(crate) fn has_launch_user(&self, launch: &LaunchIdentity) -> bool {
        launch.matches_user(&self.expected.user)
    }

    /// The endpoint passes the bounded frame it just read, with exclusive
    /// access to this pipe until caller authentication and dispatch finish.
    pub fn dispatch_received(
        &self,
        coordinator: &Coordinator,
        pipe: BorrowedHandle<'_>,
        frame: &[u8],
    ) -> Result<[u8; wire::RESPONSE_BYTES], DispatchError> {
        let caller = self.identify_received(pipe).map_err(DispatchError::Peer)?;
        coordinator
            .dispatch_frame(caller, frame)
            .map_err(DispatchError::Request)
    }

    /// Check the token of the last complete message read on this connection.
    /// Call on a non-impersonating worker, before any other read or disconnect.
    /// Use only with a server endpoint that rejects remote clients. Treat any
    /// failure as denial and disconnect the caller.
    fn identify_received(&self, pipe: BorrowedHandle<'_>) -> Result<ExecutionIdentity, Error> {
        require_live(self.process.as_raw_handle())?;
        let pipe = pipe.as_raw_handle();
        require_message_server(pipe)?;
        let mut pid = 0;
        // SAFETY: the pipe remains open for this call and pid is writable.
        if unsafe { GetNamedPipeClientProcessId(pipe, &mut pid) } == 0 {
            return Err(last_error());
        }
        if pid != self.pid {
            return Err(Error::WrongPeer);
        }
        let token = capture_message_token(pipe, TOKEN_QUERY)?;
        // Identification allows token inspection without acting as the caller.
        let level: i32 = fixed_token_info(&token, TokenImpersonationLevel)?;
        if level != SecurityIdentification && level != SecurityImpersonation {
            return Err(Error::InvalidToken);
        }
        self.require_matching_token(&token)?;
        self.live_execution()
    }

    /// The native provider must obtain both handles from the same trusted
    /// kernel operation. A PID, image name, or file handle from app input
    /// cannot stand in for either value.
    pub(crate) fn identify_filesystem_origin(
        &self,
        process: BorrowedHandle<'_>,
        effective_token: BorrowedHandle<'_>,
    ) -> Result<ExecutionIdentity, Error> {
        let expected = self.process.as_raw_handle();
        require_live(expected)?;
        // SAFETY: both handles refer to live kernel objects for this call.
        if unsafe { CompareObjectHandles(expected, process.as_raw_handle()) } == 0 {
            return Err(Error::WrongPeer);
        }
        self.require_filesystem_token(effective_token)?;
        self.live_execution()
    }

    fn require_filesystem_token(&self, effective_token: BorrowedHandle<'_>) -> Result<(), Error> {
        let token_type: i32 = fixed_token_info(&effective_token, TokenType)?;
        if token_type == TokenImpersonation {
            let level: i32 = fixed_token_info(&effective_token, TokenImpersonationLevel)?;
            if level != SecurityIdentification && level != SecurityImpersonation {
                return Err(Error::InvalidToken);
            }
        } else if token_type != TokenPrimary {
            return Err(Error::InvalidToken);
        }
        self.require_matching_token(&effective_token)
    }

    /// WinFsp supplies the PID and effective-token handle together on create.
    /// A live, pinned process rules out reuse of that PID.
    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    pub(crate) fn identify_winfsp_open(
        &self,
        pid: u32,
        effective_token: BorrowedHandle<'_>,
    ) -> Result<ExecutionIdentity, Error> {
        require_live(self.process.as_raw_handle())?;
        crate::documents::endpoint::workspace::admission::require_pinned_pid(self.pid, pid)?;
        if winfsp_token_state(&effective_token)? != self.winfsp_token_state {
            return Err(Error::WrongPeer);
        }
        self.identify_filesystem_origin(self.process.as_handle(), effective_token)
    }

    /// Check the provider's PID against the live process pinned at launch.
    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    pub(crate) fn identify_native_pid(&self, pid: u32) -> Result<ExecutionIdentity, Error> {
        let execution = self.live_execution()?;
        crate::documents::endpoint::workspace::admission::require_pinned_pid(self.pid, pid)?;
        Ok(execution)
    }

    /// The native workspace must first verify private job membership, creation
    /// time and image on this same retained process object.
    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    pub(crate) fn identify_job_process(
        &self,
        process: BorrowedHandle<'_>,
        effective_token: Option<BorrowedHandle<'_>>,
        successor: Option<BorrowedHandle<'_>>,
    ) -> Result<ExecutionIdentity, Error> {
        self.verify_job_process(process, effective_token)?;
        match successor {
            Some(successor) => self.successor_execution(successor),
            None => self.live_execution(),
        }
    }

    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    pub(crate) fn successor_execution(
        &self,
        process: BorrowedHandle<'_>,
    ) -> Result<ExecutionIdentity, Error> {
        self.verify_job_process(process, None)?;
        Ok(self.execution)
    }

    /// Verify a job member's token and liveness without granting workspace access.
    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    pub(crate) fn verify_job_process(
        &self,
        process: BorrowedHandle<'_>,
        effective_token: Option<BorrowedHandle<'_>>,
    ) -> Result<(), Error> {
        let raw = process.as_raw_handle();
        require_live(raw)?;
        let primary = self.query_primary_token(raw)?;
        self.require_matching_token(&primary)?;
        if let Some(effective) = effective_token {
            if winfsp_token_state(&effective)? != winfsp_token_state(&primary)? {
                return Err(Error::WrongPeer);
            }
            self.require_filesystem_token(effective)?;
        }
        require_live(raw)
    }

    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    pub(crate) fn winfsp_diagnostic_pid(&self) -> u32 {
        self.pid
    }

    fn require_matching_token(&self, token: &impl AsHandle) -> Result<(), Error> {
        if TokenIdentity::inspect(token, self.expected.app_container.is_some())? != self.expected {
            return Err(Error::WrongPeer);
        }
        if self.less_privileged_container
            && fixed_token_info::<u32>(token, TokenIsLessPrivilegedAppContainer)? != 1
        {
            return Err(Error::WrongPeer);
        }
        if self.requires_account_restriction {
            require_account_restriction(token.as_handle(), &self.expected.user)?;
        }
        Ok(())
    }
}

#[derive(PartialEq, Eq)]
struct TokenIdentity {
    user: Sid,
    app_container: Option<Sid>,
    integrity: Sid,
    logon: u64,
    windows_session: u32,
}

impl TokenIdentity {
    fn inspect(token: &impl AsHandle, app_container: bool) -> Result<Self, Error> {
        let is_app_container: u32 = fixed_token_info(token, TokenIsAppContainer)?;
        if is_app_container != u32::from(app_container) {
            return Err(Error::InvalidToken);
        }
        let integrity = read_sid(token.as_handle(), SidClass::Integrity)?;
        let app_container = if app_container {
            require_empty_capabilities(token.as_handle())?;
            if !integrity.is_low_integrity() {
                return Err(Error::InvalidToken);
            }
            Some(read_sid(token.as_handle(), SidClass::AppContainer)?)
        } else {
            let medium = SECURITY_MANDATORY_MEDIUM_RID as u32..SECURITY_MANDATORY_HIGH_RID as u32;
            if fixed_token_info::<u32>(token, TokenElevation)? != 0
                || !integrity
                    .integrity_rid()
                    .is_some_and(|rid| medium.contains(&rid))
            {
                return Err(Error::InvalidToken);
            }
            None
        };
        Ok(Self {
            user: read_sid(token.as_handle(), SidClass::User)?,
            app_container,
            integrity,
            logon: token_logon(token)?,
            windows_session: fixed_token_info(token, TokenSessionId)?,
        })
    }
}

// SECURITY_MAX_SID_SIZE, including the revision and authority fields.
#[repr(align(4))]
#[derive(Clone, PartialEq, Eq)]
struct Sid([u8; 68]);

impl Sid {
    fn is_low_integrity(&self) -> bool {
        self.integrity_rid()
            .is_some_and(|rid| rid <= SECURITY_MANDATORY_LOW_RID as u32)
    }

    fn integrity_rid(&self) -> Option<u32> {
        // The mandatory label SID uses authority 16 and one subauthority.
        (self.0[..8] == [1, 1, 0, 0, 0, 0, 0, 16])
            .then(|| u32::from_le_bytes([self.0[8], self.0[9], self.0[10], self.0[11]]))
    }

    fn to_sddl(&self) -> String {
        let mut authority = [0; 8];
        authority[2..].copy_from_slice(&self.0[2..8]);
        let authority = u64::from_be_bytes(authority);
        let mut output = if authority <= u32::MAX.into() {
            format!("S-1-{authority}")
        } else {
            format!("S-1-0x{authority:012x}")
        };
        for item in self.0[8..].chunks_exact(4).take(usize::from(self.0[1])) {
            let subauthority = u32::from_le_bytes([item[0], item[1], item[2], item[3]]);
            let _ = write!(output, "-{subauthority}");
        }
        output
    }
}

/// Owner selected from the service process primary token, not from an
/// impersonated thread or a caller-supplied account name.
pub(crate) fn service_user_sid() -> Result<String, Error> {
    require_unimpersonated()?;
    // SAFETY: the pseudo handle refers to this process and is not owned.
    let process = unsafe { GetCurrentProcess() };
    let token = process_token(process)?;
    token_user_sid(token.as_handle())
}

pub(crate) fn token_user_sid(token: BorrowedHandle<'_>) -> Result<String, Error> {
    Ok(read_sid(token, SidClass::User)?.to_sddl())
}

pub(crate) fn token_logon_sid(token: BorrowedHandle<'_>) -> Result<String, Error> {
    use windows_sys::Win32::Security::TokenLogonSid;

    let sid = read_sid(token, SidClass::SingleGroup(TokenLogonSid))?.to_sddl();
    if !sid.starts_with("S-1-5-5-") {
        return Err(Error::InvalidToken);
    }
    Ok(sid)
}

pub(crate) fn process_package_sid(process: BorrowedHandle<'_>) -> Result<String, Error> {
    let token = process_token(process.as_raw_handle())?;
    Ok(read_sid(token.as_handle(), SidClass::AppContainer)?.to_sddl())
}

pub(crate) fn process_is_app_container(process: BorrowedHandle<'_>) -> Result<bool, Error> {
    use windows_sys::Win32::Security::TokenIsAppContainer;

    let token = process_token(process.as_raw_handle())?;
    Ok(fixed_token_info::<u32>(&token, TokenIsAppContainer)? != 0)
}

pub(crate) fn process_is_less_privileged_app_container(
    process: BorrowedHandle<'_>,
) -> Result<bool, Error> {
    let token = process_token(process.as_raw_handle())?;
    Ok(fixed_token_info::<u32>(&token, TokenIsLessPrivilegedAppContainer)? == 1)
}

/// S-1-5-12 (RESTRICTED): revision 1, one subauthority, NT authority 5, RID 12.
const RESTRICTED_CODE_SID: [u8; 12] = [1, 1, 0, 0, 0, 0, 0, 5, 12, 0, 0, 0];

/// Require a grant to the companion account or to RESTRICTED for writes, while retaining
/// ordinary read access. RESTRICTED lets COM servers register their endpoints (ADR 0798).
pub(crate) fn restrict_companion_writes(token: BorrowedHandle<'_>) -> Result<OwnedHandle, Error> {
    use windows_sys::Win32::Security::{
        CreateRestrictedToken, DISABLE_MAX_PRIVILEGE, SID_AND_ATTRIBUTES, WRITE_RESTRICTED,
    };

    let mut user = read_sid(token, SidClass::User)?;
    // RESTRICTED_CODE_SID as aligned little-endian words.
    let mut restricted_code = [1u32 | (1 << 8), 5 << 24, 12];
    let sids = [
        SID_AND_ATTRIBUTES {
            Sid: user.0.as_mut_ptr().cast(),
            Attributes: 0,
        },
        SID_AND_ATTRIBUTES {
            Sid: restricted_code.as_mut_ptr().cast(),
            Attributes: 0,
        },
    ];
    let mut restricted = null_mut();
    // SAFETY: the verified token and aligned user SID remain live. On success
    // Windows transfers a new token into the writable output.
    let ok = unsafe {
        CreateRestrictedToken(
            token.as_raw_handle(),
            WRITE_RESTRICTED | DISABLE_MAX_PRIVILEGE,
            0,
            null(),
            0,
            null(),
            sids.len() as u32,
            sids.as_ptr(),
            &mut restricted,
        )
    };
    if ok == 0 {
        return Err(last_error());
    }
    own_token(restricted).map_err(Error::Windows)
}

pub(crate) fn require_companion_token(
    token: BorrowedHandle<'_>,
    user_sid: &str,
    session: u32,
) -> Result<(), Error> {
    if session == 0 {
        return Err(Error::InvalidToken);
    }
    require_companion_primary(token, user_sid, session)
}

pub(crate) fn require_profile_helper_token(
    token: BorrowedHandle<'_>,
    user_sid: &str,
) -> Result<(), Error> {
    require_companion_primary(token, user_sid, 0)
}

fn require_companion_primary(
    token: BorrowedHandle<'_>,
    user_sid: &str,
    session: u32,
) -> Result<(), Error> {
    use windows_sys::Win32::Security::{
        TOKEN_ELEVATION, TokenElevation, TokenElevationType, TokenElevationTypeDefault,
    };

    let elevation: TOKEN_ELEVATION = fixed_token_info(&token, TokenElevation)?;
    if fixed_token_info::<u32>(&token, TokenSessionId)? != session
        || fixed_token_info::<i32>(&token, TokenType)? != TokenPrimary
        || fixed_token_info::<u32>(&token, TokenIsAppContainer)? != 0
        || fixed_token_info::<i32>(&token, TokenElevationType)? != TokenElevationTypeDefault
        || elevation.TokenIsElevated != 0
        || token_user_sid(token)? != user_sid
    {
        return Err(Error::InvalidToken);
    }
    Ok(())
}

/// Windows assigns a fresh AuthenticationId to each companion logon,
/// including separate logons under the same local account.
#[derive(PartialEq, Eq)]
pub(crate) struct NativeLogon {
    user: Sid,
    session: u32,
    authentication: u64,
}

impl NativeLogon {
    pub(crate) fn from_primary(token: BorrowedHandle<'_>) -> Result<Self, Error> {
        let logon = Self::read_primary(token)?;
        if logon.session == 0 {
            return Err(Error::InvalidToken);
        }
        Ok(logon)
    }

    fn read_primary(token: BorrowedHandle<'_>) -> Result<Self, Error> {
        let session = fixed_token_info::<u32>(&token, TokenSessionId)?;
        let authentication = token_logon(&token)?;
        if authentication == 0 || fixed_token_info::<i32>(&token, TokenType)? != TokenPrimary {
            return Err(Error::InvalidToken);
        }
        Ok(Self {
            user: read_sid(token, SidClass::User)?,
            session,
            authentication,
        })
    }

    pub(crate) fn for_process(process: BorrowedHandle<'_>) -> Result<Self, Error> {
        let token = process_token(process.as_raw_handle())?;
        Self::from_primary(token.as_handle())
    }

    #[cfg(any(test, all(feature = "winfsp-pilot", mexasafe_native_workspace)))]
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn matches_request_token(&self, token: BorrowedHandle<'_>) -> Result<bool, Error> {
        let token_type: i32 = fixed_token_info(&token, TokenType)?;
        if token_type == TokenImpersonation {
            let level: i32 = fixed_token_info(&token, TokenImpersonationLevel)?;
            if level != SecurityIdentification && level != SecurityImpersonation {
                return Err(Error::InvalidToken);
            }
        } else if token_type != TokenPrimary {
            return Err(Error::InvalidToken);
        }
        Ok(read_sid(token, SidClass::User)? == self.user
            && fixed_token_info::<u32>(&token, TokenSessionId)? == self.session
            && token_logon(&token)? == self.authentication)
    }

    pub(crate) fn matches_primary_process(
        token: BorrowedHandle<'_>,
        process: BorrowedHandle<'_>,
    ) -> Result<bool, Error> {
        let actual = process_token(process.as_raw_handle())?;
        Ok(Self::read_primary(token)? == Self::read_primary(actual.as_handle())?)
    }

    pub(crate) fn require_write_restricted_process(
        &self,
        process: BorrowedHandle<'_>,
    ) -> Result<(), Error> {
        let token = process_token(process.as_raw_handle())?;
        self.require_write_restricted_token(token.as_handle())
    }

    pub(crate) fn require_write_restricted_token(
        &self,
        token: BorrowedHandle<'_>,
    ) -> Result<(), Error> {
        if Self::from_primary(token)? != *self {
            return Err(Error::InvalidToken);
        }
        require_account_restriction(token, &self.user)
    }

    pub(crate) fn session(&self) -> u32 {
        self.session
    }

    /// The caller must supply a valid Windows SID for the duration of the call.
    pub(crate) unsafe fn matches_user_sid(&self, sid: windows_sys::Win32::Security::PSID) -> bool {
        use windows_sys::Win32::Security::EqualSid;

        // SAFETY: the registered logon holds a validated SID and the caller retains the other.
        unsafe { EqualSid(self.user.0.as_ptr().cast_mut().cast(), sid) != 0 }
    }
}

pub(crate) fn native_sid_text(bytes: &[u8]) -> Result<String, Error> {
    Ok(normalize_sid(bytes)?.to_sddl())
}

enum SidClass {
    User,
    AppContainer,
    Integrity,
    SingleGroup(TOKEN_INFORMATION_CLASS),
}

fn require_account_restriction(token: BorrowedHandle<'_>, user: &Sid) -> Result<(), Error> {
    let sids = read_restricting_sids(token)?;
    let restricted = normalize_sid(&RESTRICTED_CODE_SID)?;
    // Exactly the companion account and RESTRICTED, in either order (ADR 0798).
    if sids.len() != 2 || !sids.contains(user) || !sids.contains(&restricted) {
        return Err(Error::InvalidToken);
    }
    Ok(())
}

fn read_restricting_sids(token: BorrowedHandle<'_>) -> Result<Vec<Sid>, Error> {
    use windows_sys::Win32::Security::{SID_AND_ATTRIBUTES, TOKEN_GROUPS, TokenRestrictedSids};

    let mut buffer = AlignedTokenBuffer([0; 128]);
    let mut written = 0;
    // SAFETY: the live token and aligned buffer remain available.
    let ok = unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenRestrictedSids,
            buffer.0.as_mut_ptr().cast(),
            buffer.0.len() as u32,
            &mut written,
        )
    };
    if ok == 0 {
        return Err(last_error());
    }
    let bytes = buffer
        .0
        .get(..written as usize)
        .ok_or(Error::InvalidToken)?;
    if bytes.len() < size_of::<TOKEN_GROUPS>() {
        return Err(Error::InvalidToken);
    }
    // SAFETY: the aligned buffer holds a TOKEN_GROUPS header; only its count is read.
    let count = unsafe { bytes.as_ptr().cast::<TOKEN_GROUPS>().read() }.GroupCount as usize;
    let entries = std::mem::offset_of!(TOKEN_GROUPS, Groups);
    let header_len = count
        .checked_mul(size_of::<SID_AND_ATTRIBUTES>())
        .and_then(|len| len.checked_add(entries))
        .filter(|len| *len <= bytes.len())
        .ok_or(Error::InvalidToken)?;
    (0..count)
        .map(|index| {
            // SAFETY: the entry lies inside the checked header; only its pointer is copied.
            let entry = unsafe {
                bytes
                    .as_ptr()
                    .add(entries + index * size_of::<SID_AND_ATTRIBUTES>())
                    .cast::<SID_AND_ATTRIBUTES>()
                    .read()
            };
            let offset = entry
                .Sid
                .addr()
                .checked_sub(bytes.as_ptr().addr())
                .filter(|offset| *offset >= header_len)
                .ok_or(Error::InvalidToken)?;
            normalize_sid(bytes.get(offset..).ok_or(Error::InvalidToken)?)
        })
        .collect()
}

#[repr(align(8))]
struct AlignedTokenBuffer([u8; 128]);

fn read_sid(token: BorrowedHandle<'_>, class: SidClass) -> Result<Sid, Error> {
    use windows_sys::Win32::Security::TOKEN_GROUPS;

    let mut buffer = AlignedTokenBuffer([0; 128]);
    let class_id = match class {
        SidClass::User => TokenUser,
        SidClass::AppContainer => TokenAppContainerSid,
        SidClass::Integrity => TokenIntegrityLevel,
        SidClass::SingleGroup(class_id) => class_id,
    };
    let mut written = 0;
    // SAFETY: the live token and aligned buffer remain available. The buffer
    // covers each supported header structure and a maximum-size inline SID.
    let ok = unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            class_id,
            buffer.0.as_mut_ptr().cast(),
            buffer.0.len() as u32,
            &mut written,
        )
    };
    if ok == 0 {
        return Err(last_error());
    }
    let bytes = buffer
        .0
        .get(..written as usize)
        .ok_or(Error::InvalidToken)?;
    let (pointer, header_len) = match class {
        SidClass::User if bytes.len() >= size_of::<TOKEN_USER>() => {
            // SAFETY: GetTokenInformation returned a TOKEN_USER in this aligned
            // buffer. Read the pointer value only, without dereferencing it.
            let info = unsafe { bytes.as_ptr().cast::<TOKEN_USER>().read() };
            (info.User.Sid, size_of::<TOKEN_USER>())
        }
        SidClass::AppContainer if bytes.len() >= size_of::<TOKEN_APPCONTAINER_INFORMATION>() => {
            // SAFETY: GetTokenInformation returned the aligned structure for
            // TokenAppContainerSid. The SID pointer is validated below.
            let info = unsafe {
                bytes
                    .as_ptr()
                    .cast::<TOKEN_APPCONTAINER_INFORMATION>()
                    .read()
            };
            (
                info.TokenAppContainer,
                size_of::<TOKEN_APPCONTAINER_INFORMATION>(),
            )
        }
        SidClass::Integrity if bytes.len() >= size_of::<TOKEN_MANDATORY_LABEL>() => {
            // SAFETY: This aligned buffer contains the complete mandatory
            // label header. The inline SID pointer is checked below.
            let info = unsafe { bytes.as_ptr().cast::<TOKEN_MANDATORY_LABEL>().read() };
            (info.Label.Sid, size_of::<TOKEN_MANDATORY_LABEL>())
        }
        SidClass::SingleGroup(_) if bytes.len() >= size_of::<TOKEN_GROUPS>() => {
            // SAFETY: the aligned header includes the first group. Only the
            // pointer value is copied before checking the inline SID below.
            let groups = unsafe { bytes.as_ptr().cast::<TOKEN_GROUPS>().read() };
            if groups.GroupCount != 1 {
                return Err(Error::InvalidToken);
            }
            (groups.Groups[0].Sid, size_of::<TOKEN_GROUPS>())
        }
        _ => return Err(Error::InvalidToken),
    };
    let offset = pointer
        .addr()
        .checked_sub(bytes.as_ptr().addr())
        .ok_or(Error::InvalidToken)?;
    if offset < header_len {
        return Err(Error::InvalidToken);
    }
    let inline = bytes.get(offset..).ok_or(Error::InvalidToken)?;
    normalize_sid(inline)
}

fn require_empty_capabilities(token: BorrowedHandle<'_>) -> Result<(), Error> {
    let mut buffer = AlignedTokenBuffer([0; 128]);
    let mut written = 0;
    // SAFETY: the live token and aligned output remain valid. The caller
    // accepts only an empty TOKEN_GROUPS result and follows no SID pointers.
    let ok = unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenCapabilities,
            buffer.0.as_mut_ptr().cast(),
            buffer.0.len() as u32,
            &mut written,
        )
    };
    if ok == 0 {
        return Err(last_error());
    }
    let count = buffer
        .0
        .get(..written as usize)
        .and_then(|bytes| bytes.first_chunk::<4>());
    if count != Some(&[0; 4]) {
        return Err(Error::InvalidToken);
    }
    Ok(())
}

fn normalize_sid(inline: &[u8]) -> Result<Sid, Error> {
    let [1, count, ..] = inline else {
        return Err(Error::InvalidToken);
    };
    if *count > 15 {
        return Err(Error::InvalidToken);
    }
    let sid = inline
        .get(..8 + 4 * usize::from(*count))
        .ok_or(Error::InvalidToken)?;
    let mut normalized = [0; 68];
    normalized[..sid.len()].copy_from_slice(sid);
    Ok(Sid(normalized))
}

// Private and used only for fixed-size Win32 integer and statistics outputs.
fn fixed_token_info<T: Copy>(
    token: &impl AsHandle,
    class: TOKEN_INFORMATION_CLASS,
) -> Result<T, Error> {
    let mut output = MaybeUninit::<T>::uninit();
    let mut written = 0;
    // SAFETY: each call site supplies the documented output type for this
    // class. Windows receives writable storage of exactly that size.
    let ok = unsafe {
        GetTokenInformation(
            token.as_handle().as_raw_handle(),
            class,
            output.as_mut_ptr().cast(),
            size_of::<T>() as u32,
            &mut written,
        )
    };
    if ok == 0 {
        return Err(last_error());
    }
    if written as usize != size_of::<T>() {
        return Err(Error::InvalidToken);
    }
    // SAFETY: Windows succeeded and filled the documented scalar or structure.
    Ok(unsafe { output.assume_init() })
}

fn token_logon(token: &impl AsHandle) -> Result<u64, Error> {
    let stats: TOKEN_STATISTICS = fixed_token_info(token, TokenStatistics)?;
    let authentication = stats.AuthenticationId;
    Ok((u64::from(authentication.HighPart as u32) << 32) | u64::from(authentication.LowPart))
}

#[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
fn winfsp_token_state(token: &impl AsHandle) -> Result<(i32, u32, u32, u32), Error> {
    let stats: TOKEN_STATISTICS = fixed_token_info(token, TokenStatistics)?;
    // WinFsp can return an impersonation copy with a different token ID.
    Ok((
        stats.ModifiedId.HighPart,
        stats.ModifiedId.LowPart,
        stats.GroupCount,
        stats.PrivilegeCount,
    ))
}

fn require_message_server(pipe: HANDLE) -> Result<(), Error> {
    let mut flags = 0;
    // SAFETY: the server pipe stays open and flags is writable.
    if unsafe { GetNamedPipeInfo(pipe, &mut flags, null_mut(), null_mut(), null_mut()) } == 0 {
        return Err(last_error());
    }
    let required = PIPE_SERVER_END | PIPE_TYPE_MESSAGE;
    if flags & required != required {
        return Err(Error::WrongEndpoint);
    }
    Ok(())
}

fn require_unimpersonated() -> Result<(), Error> {
    match thread_token(TOKEN_QUERY) {
        Ok(_) => Err(Error::AlreadyImpersonating),
        Err(error) if error.raw_os_error() == Some(ERROR_NO_TOKEN as i32) => Ok(()),
        Err(error) => Err(Error::Windows(error)),
    }
}

fn capture_message_token(pipe: HANDLE, access: TOKEN_ACCESS_MASK) -> Result<OwnedHandle, Error> {
    require_unimpersonated()?;
    // SAFETY: the pipe is live. This worker was verified to have no ambient
    // impersonation. The guard restores the process identity on this thread.
    if unsafe { ImpersonateNamedPipeClient(pipe) } == 0 {
        return Err(last_error());
    }
    let guard = RevertOnDrop;
    let token = thread_token(access);
    drop(guard);
    token.map_err(Error::Windows)
}

struct RevertOnDrop;

impl Drop for RevertOnDrop {
    fn drop(&mut self) {
        // SAFETY: created only after successful impersonation and dropped on
        // the same worker before inspecting the token or dispatching anything.
        if unsafe { RevertToSelf() } == 0 {
            // Continuing as the peer could apply its token to service I/O.
            std::process::abort();
        }
    }
}

/// Run a service-side check from inside an impersonation scope, then resume
/// the same impersonation. Live authority checks touch service state and may
/// impersonate on their own, so they must not run as the operator.
pub(crate) fn outside_impersonation<T>(operation: impl FnOnce() -> T) -> Result<T, Error> {
    use windows_sys::Win32::{Security::TOKEN_IMPERSONATE, System::Threading::SetThreadToken};

    let token = match thread_token(TOKEN_IMPERSONATE) {
        Ok(token) => token,
        Err(error) if error.raw_os_error() == Some(ERROR_NO_TOKEN as i32) => {
            return Ok(operation());
        }
        Err(error) => return Err(Error::Windows(error)),
    };
    // SAFETY: this thread holds the impersonation token captured above.
    if unsafe { RevertToSelf() } == 0 {
        return Err(last_error());
    }
    let result = operation();
    // SAFETY: a null thread pointer selects the current thread; the captured
    // token is live and was opened with TOKEN_IMPERSONATE.
    if unsafe { SetThreadToken(null(), token.as_raw_handle()) } == 0 {
        // The enclosing scope would continue its operator I/O as the service.
        std::process::abort();
    }
    Ok(result)
}

fn thread_token(access: TOKEN_ACCESS_MASK) -> io::Result<OwnedHandle> {
    let mut token = null_mut();
    // SAFETY: the pseudo-handle refers to the current thread. The output is
    // writable. OpenAsSelf performs the token access check as the service.
    if unsafe { OpenThreadToken(GetCurrentThread(), access, 1, &mut token) } == 0 {
        return Err(io::Error::last_os_error());
    }
    own_token(token)
}

fn process_token(process: HANDLE) -> Result<OwnedHandle, Error> {
    let mut token = null_mut();
    // SAFETY: the retained process handle is live and token is writable.
    if unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) } == 0 {
        return Err(last_error());
    }
    own_token(token).map_err(Error::Windows)
}

#[cfg(test)]
pub(crate) fn fixture_process_token(process: BorrowedHandle<'_>) -> Result<OwnedHandle, Error> {
    process_token(process.as_raw_handle())
}

#[cfg(test)]
pub(crate) fn with_fixture_process_token<T>(
    process: BorrowedHandle<'_>,
    operation: impl FnOnce() -> T,
) -> Result<T, Error> {
    let token = fixture_duplicate_process_token(process)?;
    launch::with_impersonation(token.as_handle(), operation)
}

#[cfg(test)]
pub(crate) fn fixture_duplicate_process_token(
    process: BorrowedHandle<'_>,
) -> Result<OwnedHandle, Error> {
    use windows_sys::Win32::Security::TOKEN_DUPLICATE;

    let mut token = null_mut();
    // SAFETY: the retained suspended-process handle is live and token is writable.
    if unsafe {
        OpenProcessToken(
            process.as_raw_handle(),
            TOKEN_QUERY | TOKEN_DUPLICATE,
            &mut token,
        )
    } == 0
    {
        return Err(last_error());
    }
    own_token(token).map_err(Error::Windows)
}

pub(crate) fn own_token(token: HANDLE) -> io::Result<OwnedHandle> {
    if token.is_null() {
        return Err(io::Error::from(io::ErrorKind::InvalidData));
    }
    // SAFETY: the caller holds the new, exclusively owned token handle.
    Ok(unsafe { OwnedHandle::from_raw_handle(token) })
}

pub(crate) fn require_live(process: HANDLE) -> Result<(), Error> {
    // SAFETY: the retained process handle remains valid. Zero timeout polls
    // the signaled state without blocking the worker.
    match unsafe { WaitForSingleObject(process, 0) } {
        WAIT_TIMEOUT => Ok(()),
        WAIT_FAILED => Err(last_error()),
        _ => Err(Error::ProcessExited),
    }
}

fn last_error() -> Error {
    Error::Windows(io::Error::last_os_error())
}

#[cfg(test)]
mod tests {
    use super::*;
    use vault_core::policy::PrincipalId;
    use vault_protocol::ProfileId;
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcessId, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
    };

    #[test]
    fn checks_run_outside_impersonation_and_resume_it() {
        use windows_sys::Win32::Security::ImpersonateSelf;

        let unimpersonated = outside_impersonation(|| require_unimpersonated().is_ok()).unwrap();
        assert!(unimpersonated);
        // SAFETY: impersonates this process's own token on the current thread.
        assert_ne!(unsafe { ImpersonateSelf(SecurityImpersonation) }, 0);
        let guard = RevertOnDrop;
        assert!(require_unimpersonated().is_err());
        // A nested impersonation check, as InteractiveSession does, succeeds.
        let nested = outside_impersonation(|| require_unimpersonated().is_ok()).unwrap();
        assert!(nested);
        assert!(require_unimpersonated().is_err(), "impersonation resumed");
        drop(guard);
        assert!(require_unimpersonated().is_ok());
    }

    #[test]
    fn companion_write_restriction_keeps_the_account_and_logon() {
        use windows_sys::Win32::Security::{
            IsTokenRestricted, TOKEN_DUPLICATE, TokenRestrictedSids,
        };

        let mut raw = null_mut();
        // SAFETY: the current process is live and raw is a writable output.
        assert_ne!(
            unsafe {
                OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE, &mut raw)
            },
            0
        );
        let original = own_token(raw).unwrap();
        let restricted = restrict_companion_writes(original.as_handle()).unwrap();
        // SAFETY: both tokens are live and queryable.
        assert_eq!(unsafe { IsTokenRestricted(original.as_raw_handle()) }, 0);
        assert_ne!(unsafe { IsTokenRestricted(restricted.as_raw_handle()) }, 0);
        assert!(matches!(
            read_sid(
                original.as_handle(),
                SidClass::SingleGroup(TokenRestrictedSids)
            ),
            Err(Error::InvalidToken)
        ));
        let user = read_sid(original.as_handle(), SidClass::User).unwrap();
        let sids = read_restricting_sids(restricted.as_handle()).unwrap();
        assert!(sids.len() == 2 && sids[0] == user);
        assert!(sids[1] == normalize_sid(&RESTRICTED_CODE_SID).unwrap());
        require_account_restriction(restricted.as_handle(), &user).unwrap();
        // An unrestricted token is refused.
        assert!(require_account_restriction(original.as_handle(), &user).is_err());
        assert!(
            NativeLogon::from_primary(original.as_handle()).unwrap()
                == NativeLogon::from_primary(restricted.as_handle()).unwrap()
        );
    }

    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    #[test]
    fn companion_provider_checks_the_restriction_on_primary_and_effective_tokens() {
        use windows_sys::Win32::Security::TOKEN_DUPLICATE;

        let execution = ExecutionIdentity {
            principal: PrincipalId([0; 16]),
            logon: 0,
            windows_session: 0,
            process_instance: [0; 16],
            profile: ProfileId([0; 16]),
        };
        let mut peer = BoundPeer::winfsp_fixture(execution).unwrap();
        let mut raw = null_mut();
        // SAFETY: the process pseudo handle and writable raw output remain live.
        assert_ne!(
            unsafe {
                OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE, &mut raw)
            },
            0
        );
        let original = own_token(raw).unwrap();
        let restricted = restrict_companion_writes(original.as_handle()).unwrap();

        peer.identify_filesystem_origin(peer.process.as_handle(), original.as_handle())
            .unwrap();
        peer.requires_account_restriction = true;
        assert!(matches!(
            peer.require_filesystem_token(original.as_handle()),
            Err(Error::InvalidToken)
        ));
        peer.require_filesystem_token(restricted.as_handle())
            .unwrap();
        assert!(matches!(
            peer.identify_filesystem_origin(peer.process.as_handle(), restricted.as_handle()),
            Err(Error::InvalidToken)
        ));
    }

    #[test]
    fn ordinary_process_cannot_be_registered_as_a_restricted_peer() {
        // SAFETY: this opens a separate owned handle to the test runner.
        let raw = unsafe {
            OpenProcess(
                PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
                0,
                GetCurrentProcessId(),
            )
        };
        assert!(!raw.is_null());
        // SAFETY: the successful OpenProcess call transferred ownership.
        let process = unsafe { OwnedHandle::from_raw_handle(raw) };
        let execution = ExecutionIdentity {
            principal: PrincipalId([0; 16]),
            logon: 0,
            windows_session: 0,
            process_instance: [0; 16],
            profile: ProfileId([0; 16]),
        };
        assert!(matches!(
            BoundPeer::pin(process, execution, false),
            Err(Error::InvalidToken)
        ));
    }

    #[test]
    #[ignore = "requires an unelevated Windows console and a local test executable"]
    fn approved_worker_is_bound_to_its_native_token_and_approval_session() {
        use crate::isolation::windows::suspended_peer_fixture;

        let image = std::env::current_exe().unwrap();
        let (fixture, process) = suspended_peer_fixture(&image);
        let worker = process_token(process.as_raw_handle()).unwrap();
        // SAFETY: the current process is live throughout the test.
        let raw =
            unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, GetCurrentProcessId()) };
        assert!(!raw.is_null());
        // SAFETY: successful OpenProcess transferred ownership of a real handle.
        let current = unsafe { OwnedHandle::from_raw_handle(raw) };
        let launch = process_token(current.as_raw_handle()).unwrap();
        let mut approval = ExecutionIdentity {
            principal: PrincipalId([1; 16]),
            logon: token_logon(&launch).unwrap() ^ 1,
            windows_session: fixed_token_info(&launch, TokenSessionId).unwrap(),
            process_instance: [2; 16],
            profile: ProfileId([3; 16]),
        };
        assert!(matches!(
            BoundPeer::pin(process.try_clone().unwrap(), approval, false),
            Err(Error::WrongPeer)
        ));
        let peer = BoundPeer::pin_approved_worker(
            process.try_clone().unwrap(),
            approval,
            launch.as_handle(),
            false,
            true,
        )
        .unwrap();
        assert_eq!(
            peer.identify_filesystem_origin(process.as_handle(), worker.as_handle())
                .unwrap(),
            approval
        );
        assert!(matches!(
            peer.identify_filesystem_origin(current.as_handle(), launch.as_handle()),
            Err(Error::WrongPeer)
        ));
        assert!(matches!(
            peer.identify_filesystem_origin(process.as_handle(), launch.as_handle()),
            Err(Error::InvalidToken | Error::WrongPeer)
        ));
        approval.windows_session ^= 1;
        assert!(matches!(
            BoundPeer::pin_approved_worker(
                process.try_clone().unwrap(),
                approval,
                launch.as_handle(),
                false,
                true
            ),
            Err(Error::WrongPeer)
        ));
        drop(fixture);
        // SAFETY: wait on the retained child after the fixture closes its job.
        assert_eq!(
            unsafe { WaitForSingleObject(process.as_raw_handle(), 5000) },
            0
        );
        assert!(peer.live_execution().is_err());
    }
}
