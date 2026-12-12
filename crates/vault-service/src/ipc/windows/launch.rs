//! Bind a pending editor launch to the native identity of a broker request.

use std::{
    os::windows::io::{AsHandle, AsRawHandle, BorrowedHandle, OwnedHandle},
    ptr::{null, null_mut},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread::{self, JoinHandle},
    time::Instant,
};

use vault_core::policy::{Grant, PrincipalId};
use vault_protocol::ProfileId;
use windows_sys::Win32::{
    Security::{
        CheckTokenMembership, CreateWellKnownSid, DuplicateTokenEx, ImpersonateLoggedOnUser,
        SecurityImpersonation, TOKEN_ACCESS_MASK, TOKEN_ASSIGN_PRIMARY, TOKEN_DUPLICATE,
        TOKEN_ELEVATION, TOKEN_IMPERSONATE, TOKEN_QUERY, TOKEN_TYPE, TokenElevation,
        TokenImpersonation, TokenImpersonationLevel, TokenIsAppContainer, TokenPrimary,
        TokenSessionId, TokenType, WinInteractiveSid,
    },
    System::{Pipes::GetNamedPipeClientSessionId, RemoteDesktop::WTSQueryUserToken},
};

use super::{
    Error as NativeError, RevertOnDrop, Sid, SidClass, capture_message_token, fixed_token_info,
    last_error, own_token, read_sid, require_message_server, require_unimpersonated, token_logon,
};
use crate::{
    coordinator::{
        self, ApprovalIntent, Coordinator, ManagedDocumentObservation,
        ScheduledManagedDocumentObservation,
    },
    domain::{self, ManagedDocumentGrant},
    sessions::ExecutionIdentity,
};

mod directory;
mod source;
pub use source::{
    BoundExportDestination, CapturedWriteBack, EncryptedAdapterStage, Error as ImportSourceError,
    PreparedExportFile, ReadyEncryptedAdapterStage,
};
pub(crate) use source::{CiphertextStage, recover_private_document_stages};

pub struct LaunchIdentity {
    token: OwnedHandle,
    user: Sid,
    execution: ExecutionIdentity,
}

/// A dedicated Windows directory call. Results are published only when
/// the broker collects a completed lookup and its reservation is current.
pub struct ManagedDirectoryLookup {
    observation: ScheduledManagedDocumentObservation,
    task: JoinHandle<Result<(LaunchIdentity, Vec<Grant>), Error>>,
}

/// Rules verified by both the original token and the directory lookup.
/// Discovery rechecks the token presented when the result is read.
pub(crate) struct ManagedDiscoveryEvidence {
    original: ExecutionIdentity,
    user: Sid,
    rules: Vec<ManagedDocumentGrant>,
}

impl ManagedDiscoveryEvidence {
    pub(crate) fn rules_for(
        &self,
        launch: &LaunchIdentity,
    ) -> Result<Vec<ManagedDocumentGrant>, Error> {
        let before = self.original;
        let current = launch.execution;
        if self.user != launch.user
            || (before.principal, before.logon, before.windows_session)
                != (current.principal, current.logon, current.windows_session)
        {
            return Ok(Vec::new());
        }
        let token = duplicate_token(&launch.token, TOKEN_QUERY, TokenImpersonation)?;
        domain::matching_document_rules(&self.rules, &launch.user_sid(), |group| {
            token_member(&token, &mut group.native_sid())
        })
        .map_err(Error::from)
    }
}

// SCM hosts one broker in this process. A stalled S4U call retains this
// slot even if its result is no longer needed.
static DIRECTORY_LOOKUP_RUNNING: AtomicBool = AtomicBool::new(false);

struct DirectoryLookupSlot;

impl DirectoryLookupSlot {
    fn acquire() -> Result<Self, Error> {
        DIRECTORY_LOOKUP_RUNNING
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .map_err(|_| Error::DirectoryLookupBusy)?;
        Ok(Self)
    }
}

impl Drop for DirectoryLookupSlot {
    fn drop(&mut self) {
        DIRECTORY_LOOKUP_RUNNING.store(false, Ordering::Release);
    }
}

impl ManagedDirectoryLookup {
    pub fn is_finished(&self) -> bool {
        self.task.is_finished()
    }

    pub fn complete<T>(
        self,
        use_observation: impl FnOnce(LaunchIdentity, &ManagedDocumentObservation<'_>) -> T,
    ) -> Result<T, Error> {
        if !self.task.is_finished() {
            return Err(Error::DirectoryLookupPending);
        }
        let (launch, grants) = self
            .task
            .join()
            .map_err(|_| Error::DirectoryLookupFailed)??;
        self.observation
            .complete(grants, |observation| use_observation(launch, observation))
            .map_err(Error::Authority)
    }
}

#[derive(Debug)]
pub enum Error {
    Native(NativeError),
    Entropy(getrandom::Error),
    Authority(coordinator::Error),
    UnknownPrincipal,
    DirectoryLookupBusy,
    DirectoryLookupPending,
    DirectoryLookupFailed,
}

impl From<NativeError> for Error {
    fn from(value: NativeError) -> Self {
        Self::Native(value)
    }
}

impl LaunchIdentity {
    #[cfg(test)]
    pub(crate) fn active_console_fixture() -> Result<Self, Error> {
        let pid = match std::env::var("MEXASAFE_TEST_INTERACTIVE_PID") {
            Ok(pid) => Some(pid.parse().map_err(|_| NativeError::InvalidToken)?),
            Err(std::env::VarError::NotPresent) => None,
            Err(_) => return Err(NativeError::InvalidToken.into()),
        };
        Self::interactive_fixture(pid, PrincipalId([1; 16]))
    }

    #[cfg(test)]
    pub(crate) fn interactive_fixture(
        pid: Option<u32>,
        principal: PrincipalId,
    ) -> Result<Self, Error> {
        use windows_sys::Win32::{
            System::RemoteDesktop::{WTSGetActiveConsoleSessionId, WTSQueryUserToken},
            System::Threading::{OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION},
        };

        let mut token = null_mut();
        let session = match pid {
            Some(pid) => {
                // SAFETY: The PID selects a disposable fixture process.
                let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
                let process = own_token(process).map_err(NativeError::Windows)?;
                // SAFETY: The process is pinned and the output is writable.
                if unsafe {
                    OpenProcessToken(
                        process.as_raw_handle(),
                        TOKEN_ASSIGN_PRIMARY | TOKEN_DUPLICATE | TOKEN_QUERY,
                        &mut token,
                    )
                } == 0
                {
                    return Err(last_error().into());
                }
                None
            }
            None => {
                // SAFETY: The output is writable. This fixture runs as LocalSystem.
                let session = unsafe { WTSGetActiveConsoleSessionId() };
                if unsafe { WTSQueryUserToken(session, &mut token) } == 0 {
                    return Err(last_error().into());
                }
                Some(session)
            }
        };
        let token = own_token(token).map_err(NativeError::Windows)?;
        let session = match session {
            Some(session) => session,
            None => fixed_token_info(&token, TokenSessionId)?,
        };
        require_interactive(&duplicate_token(&token, TOKEN_QUERY, TokenImpersonation)?)?;
        require_unelevated_session(&token, session)?;
        let user = read_sid(token.as_handle(), SidClass::User)?;
        let logon = token_logon(&token)?;
        let mut process_instance = [0; 16];
        getrandom::fill(&mut process_instance).map_err(Error::Entropy)?;
        Ok(Self {
            token,
            user,
            execution: ExecutionIdentity {
                principal,
                logon,
                windows_session: session,
                process_instance,
                profile: ProfileId([2; 16]),
            },
        })
    }

    /// The broker must own a local-only message endpoint and call this just
    /// after reading a complete request, with no intervening reads. Resolve
    /// the SID against service-owned account policy and select a trusted app
    /// profile. Capturing a launch identity conveys no approval or vault key.
    pub fn capture_received(
        pipe: BorrowedHandle<'_>,
        profile: ProfileId,
        resolve: impl FnOnce(&str) -> Option<PrincipalId>,
    ) -> Result<Self, Error> {
        let pipe = pipe.as_raw_handle();
        require_message_server(pipe)?;
        let mut session = 0;
        // SAFETY: the pipe stays borrowed and the session output is writable.
        if unsafe { GetNamedPipeClientSessionId(pipe, &mut session) } == 0 {
            return Err(last_error().into());
        }
        let source = capture_message_token(pipe, TOKEN_QUERY | TOKEN_DUPLICATE)?;
        if fixed_token_info::<i32>(&source, TokenImpersonationLevel)? != SecurityImpersonation {
            return Err(NativeError::InvalidToken.into());
        }
        require_interactive(&source)?;
        let user = read_sid(source.as_handle(), SidClass::User)?;
        let logon = token_logon(&source)?;
        require_unelevated_session(&source, session)?;
        let principal = resolve(&user.to_sddl()).ok_or(Error::UnknownPrincipal)?;

        let token = duplicate_token(
            &source,
            TOKEN_ASSIGN_PRIMARY | TOKEN_DUPLICATE | TOKEN_QUERY,
            TokenPrimary,
        )?;
        require_unelevated_session(&token, session)?;
        if fixed_token_info::<i32>(&token, TokenType)? != TokenPrimary
            || read_sid(token.as_handle(), SidClass::User)? != user
            || token_logon(&token)? != logon
        {
            return Err(NativeError::WrongPeer.into());
        }
        let mut process_instance = [0; 16];
        getrandom::fill(&mut process_instance).map_err(Error::Entropy)?;
        Ok(Self {
            token,
            user,
            execution: ExecutionIdentity {
                principal,
                logon,
                windows_session: session,
                process_instance,
                profile,
            },
        })
    }

    pub fn execution(&self) -> ExecutionIdentity {
        self.execution
    }

    pub(crate) fn for_profile(&self, profile: ProfileId) -> Result<Self, Error> {
        let token = self.token.try_clone().map_err(NativeError::Windows)?;
        let mut process_instance = [0; 16];
        getrandom::fill(&mut process_instance).map_err(Error::Entropy)?;
        Ok(Self {
            token,
            user: self.user.clone(),
            execution: ExecutionIdentity {
                process_instance,
                profile,
                ..self.execution
            },
        })
    }

    pub(crate) fn token(&self) -> BorrowedHandle<'_> {
        self.token.as_handle()
    }

    /// Run one synchronous native operation as the verified interactive user.
    /// Keep network and service-owned I/O outside this scope.
    pub(crate) fn with_operator<T>(&self, operation: impl FnOnce() -> T) -> Result<T, NativeError> {
        with_impersonation(self.token.as_handle(), operation)
    }

    pub(crate) fn user_sid(&self) -> String {
        self.user.to_sddl()
    }

    pub(super) fn user_identity(&self) -> &Sid {
        &self.user
    }

    /// Begin on the service thread with the exact launch identity and a
    /// deadline fixed before the native call. Dropping the task withholds
    /// its result. The native worker retains the single process-wide slot
    /// until the call returns.
    pub(crate) fn schedule_managed_document_lookup(
        self,
        authority: &Arc<Coordinator>,
        policy: Arc<[ManagedDocumentGrant]>,
        intent: &ApprovalIntent,
        folder_metadata: bool,
    ) -> Result<ManagedDirectoryLookup, Error> {
        let slot = DirectoryLookupSlot::acquire()?;
        let observation = if folder_metadata {
            authority.schedule_managed_folder_observation(intent)
        } else {
            let [resource] = intent.resources.as_slice() else {
                return Err(Error::Authority(coordinator::Error::Denied(
                    crate::sessions::Denied::InvalidApproval,
                )));
            };
            authority.schedule_managed_document_observation_for_file(
                self.execution,
                intent.vault,
                *resource,
                intent.expires_at,
            )
        }
        .map_err(Error::Authority)?;
        let task = thread::Builder::new()
            .name("mexasafe-directory-lookup".into())
            .spawn(move || {
                let _slot = slot;
                let grants = self.managed_document_grants(&policy)?;
                Ok((self, grants))
            })
            .map_err(NativeError::Windows)?;
        Ok(ManagedDirectoryLookup { observation, task })
    }

    /// Look up app-discovery facts without reserving or replacing open authority.
    pub(crate) fn inspect_managed_discovery(
        self,
        policy: Vec<ManagedDocumentGrant>,
    ) -> Result<JoinHandle<Result<ManagedDiscoveryEvidence, Error>>, Error> {
        let slot = DirectoryLookupSlot::acquire()?;
        Ok(thread::Builder::new()
            .name("mexasafe-discovery-lookup".into())
            .spawn(move || {
                let _slot = slot;
                let rules = self.managed_document_rules(&policy)?;
                Ok(ManagedDiscoveryEvidence {
                    original: self.execution,
                    user: self.user,
                    rules,
                })
            })
            .map_err(NativeError::Windows)?)
    }

    /// Resolve fresh membership without invalidating or extending an existing observation.
    pub(crate) fn lookup_renewal_grants(
        self,
        rules: Vec<ManagedDocumentGrant>,
    ) -> Result<JoinHandle<Result<Vec<Grant>, Error>>, Error> {
        let slot = DirectoryLookupSlot::acquire()?;
        Ok(thread::Builder::new()
            .name("mexasafe-renewal-directory".into())
            .spawn(move || {
                let _slot = slot;
                self.managed_document_grants(&rules)
            })
            .map_err(NativeError::Windows)?)
    }

    /// Require an enabled group in both the authenticated request token
    /// and a SID-based Windows authorization context.
    pub fn refresh_managed_document_grants<'a>(
        &self,
        authority: &'a Coordinator,
        policy: &[ManagedDocumentGrant],
        valid_until: u64,
    ) -> Result<ManagedDocumentObservation<'a>, Error> {
        let pending = authority
            .begin_managed_document_observation(self.execution, valid_until)
            .map_err(Error::Authority)?;
        pending
            .complete(self.managed_document_grants(policy)?)
            .map_err(Error::Authority)
    }

    fn managed_document_grants(
        &self,
        policy: &[ManagedDocumentGrant],
    ) -> Result<Vec<Grant>, Error> {
        Ok(self
            .managed_document_rules(policy)?
            .into_iter()
            .map(|rule| rule.grant_for(self.execution.principal))
            .collect())
    }

    fn managed_document_rules(
        &self,
        policy: &[ManagedDocumentGrant],
    ) -> Result<Vec<ManagedDocumentGrant>, Error> {
        let token = duplicate_token(&self.token, TOKEN_QUERY, TokenImpersonation)?;
        managed_rules_for_token(&token, &self.user, policy)
    }

    pub(super) fn matches_user(&self, sid: &Sid) -> bool {
        self.user == *sid
    }
}

pub(crate) fn with_impersonation<T>(
    token: BorrowedHandle<'_>,
    operation: impl FnOnce() -> T,
) -> Result<T, NativeError> {
    require_unimpersonated()?;
    // SAFETY: the verified token remains live throughout the synchronous call.
    if unsafe { ImpersonateLoggedOnUser(token.as_raw_handle()) } == 0 {
        return Err(last_error());
    }
    let guard = RevertOnDrop;
    let result = operation();
    drop(guard);
    Ok(result)
}

pub(super) fn companion_query_token(
    source: BorrowedHandle<'_>,
) -> Result<OwnedHandle, NativeError> {
    duplicate_token(&source, TOKEN_QUERY | TOKEN_IMPERSONATE, TokenImpersonation)
}

/// Query membership on the authenticated Kerberos token without impersonation.
pub(crate) fn shared_managed_rules(
    token: &OwnedHandle,
    policy: Vec<ManagedDocumentGrant>,
    deadline: Instant,
) -> Result<Vec<ManagedDocumentGrant>, Error> {
    if policy.is_empty() || Instant::now() >= deadline {
        return Ok(Vec::new());
    }
    let slot = DirectoryLookupSlot::acquire()?;
    let token = token.try_clone().map_err(NativeError::Windows)?;
    let (send, receive) = std::sync::mpsc::sync_channel(1);
    thread::Builder::new()
        .name("mexasafe-shared-directory-lookup".into())
        .spawn(move || {
            let _slot = slot;
            let result = read_sid(token.as_handle(), SidClass::User)
                .map_err(Error::from)
                .and_then(|user| managed_rules_for_token(&token, &user, &policy));
            let _ = send.send(result);
        })
        .map_err(NativeError::Windows)?;
    receive
        .recv_timeout(deadline.saturating_duration_since(Instant::now()))
        .map_err(|_| Error::DirectoryLookupFailed)?
}

fn managed_rules_for_token(
    token: &OwnedHandle,
    user: &Sid,
    policy: &[ManagedDocumentGrant],
) -> Result<Vec<ManagedDocumentGrant>, Error> {
    let mut directory = None;
    domain::matching_document_rules(policy, &user.to_sddl(), |group| {
        if !token_member(token, &mut group.native_sid())? {
            return Ok(false);
        }
        let context = match &directory {
            Some(context) => context,
            None => directory.insert(directory::Membership::query(user)?),
        };
        context.contains(group).map_err(Error::from)
    })
}

fn require_unelevated_session(token: &OwnedHandle, session: u32) -> Result<(), NativeError> {
    let elevation: TOKEN_ELEVATION = fixed_token_info(token, TokenElevation)?;
    if session == 0
        || fixed_token_info::<u32>(token, TokenSessionId)? != session
        || fixed_token_info::<u32>(token, TokenIsAppContainer)? != 0
        || elevation.TokenIsElevated != 0
    {
        return Err(NativeError::InvalidToken);
    }
    Ok(())
}

pub(crate) fn workspace_operator_token(
    session: u32,
    logon_id: u64,
    operator_sid: &str,
) -> Result<OwnedHandle, NativeError> {
    let mut raw = null_mut();
    // SAFETY: Windows returns an owned primary token for the specified session.
    if unsafe { WTSQueryUserToken(session, &mut raw) } == 0 {
        return Err(last_error());
    }
    let token = own_token(raw).map_err(NativeError::Windows)?;
    require_unelevated_session(&token, session)?;
    require_interactive(&duplicate_token(&token, TOKEN_QUERY, TokenImpersonation)?)?;
    if fixed_token_info::<i32>(&token, TokenType)? != TokenPrimary
        || token_logon(&token)? != logon_id
        || super::token_user_sid(token.as_handle())? != operator_sid
    {
        return Err(NativeError::InvalidToken);
    }
    Ok(token)
}

fn require_interactive(token: &OwnedHandle) -> Result<(), NativeError> {
    // SECURITY_MAX_SID_SIZE, aligned to accommodate a native SID.
    let mut sid = [0u32; 17];
    let mut bytes = std::mem::size_of_val(&sid) as u32;
    // SAFETY: the live stack buffer is sized for a maximum SID.
    unsafe {
        if CreateWellKnownSid(
            WinInteractiveSid,
            null_mut(),
            sid.as_mut_ptr().cast(),
            &mut bytes,
        ) == 0
        {
            return Err(last_error());
        }
    }
    if !token_member(token, &mut sid)? {
        return Err(NativeError::InvalidToken);
    }
    Ok(())
}

fn token_member(token: &OwnedHandle, sid: &mut [u32]) -> Result<bool, NativeError> {
    let mut member = 0;
    // SAFETY: the explicit impersonation token and aligned initialized SID
    // remain live. The membership output has the native BOOL size.
    if unsafe { CheckTokenMembership(token.as_raw_handle(), sid.as_mut_ptr().cast(), &mut member) }
        == 0
    {
        return Err(last_error());
    }
    Ok(member == 1)
}

fn duplicate_token(
    source: &impl AsRawHandle,
    access: TOKEN_ACCESS_MASK,
    token_type: TOKEN_TYPE,
) -> Result<OwnedHandle, NativeError> {
    let mut token = null_mut();
    // SAFETY: the source stays open, and null attributes make the result
    // non-inheritable. The output receives a fresh, owned handle.
    if unsafe {
        DuplicateTokenEx(
            source.as_raw_handle(),
            access,
            null(),
            SecurityImpersonation,
            token_type,
            &mut token,
        )
    } == 0
    {
        return Err(last_error());
    }
    own_token(token).map_err(NativeError::Windows)
}

#[cfg(test)]
mod tests {
    use super::{DirectoryLookupSlot, Error};
    use crate::domain::ManagedDomain;
    use windows_sys::Win32::Security::{GetLengthSid, IsValidSid};

    #[test]
    fn a_discarded_directory_task_still_owns_the_worker_slot() {
        use std::{sync::mpsc, thread, time::Duration};

        let slot = DirectoryLookupSlot::acquire().unwrap();
        let (release, wait) = mpsc::sync_channel(0);
        let (notify, finished) = mpsc::sync_channel(0);
        let thread = thread::spawn(move || {
            wait.recv_timeout(Duration::from_secs(2)).unwrap();
            drop(slot);
            notify.send(()).unwrap();
        });
        drop(thread);
        assert!(matches!(
            DirectoryLookupSlot::acquire(),
            Err(Error::DirectoryLookupBusy)
        ));
        release.send(()).unwrap();
        finished.recv_timeout(Duration::from_secs(2)).unwrap();
        assert!(DirectoryLookupSlot::acquire().is_ok());
    }

    #[test]
    fn managed_group_has_a_valid_native_sid() {
        let domain = ManagedDomain::parse("S-1-5-21-101-102-103").unwrap();
        let mut sid = domain
            .group("S-1-5-21-101-102-103-512")
            .unwrap()
            .native_sid();
        let raw = sid.as_mut_ptr().cast();
        // SAFETY: the aligned array contains a complete native SID.
        unsafe {
            assert_ne!(IsValidSid(raw), 0);
            assert_eq!(GetLengthSid(raw) as usize, std::mem::size_of_val(&sid));
        }
    }
}
