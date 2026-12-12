//! Switch desktops only on commands from a live LocalSystem broker.

use std::{
    ffi::OsStr,
    io,
    mem::size_of,
    os::windows::{
        ffi::OsStrExt,
        io::{AsHandle, AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle},
    },
    ptr::{null, null_mut},
    time::Instant,
};

use vault_protocol::windows::companion::{
    ApprovalLaunch, DesktopAccess, DesktopHelperConnection, DesktopHelperLaunch, DesktopLabels,
    DesktopRequest, installed_broker_owner, protected_desktop_name, valid_operator_sid,
    valid_package_sid,
};
use windows_sys::Win32::{
    Foundation::{
        ERROR_ALREADY_EXISTS, GetLastError, HANDLE, SetLastError, WAIT_OBJECT_0, WAIT_TIMEOUT,
    },
    Security::{
        DuplicateTokenEx, SecurityImpersonation, SetTokenInformation, TOKEN_ADJUST_DEFAULT,
        TOKEN_ADJUST_SESSIONID, TOKEN_ASSIGN_PRIMARY, TOKEN_DUPLICATE, TOKEN_QUERY, TokenPrimary,
        TokenSessionId,
    },
    Storage::FileSystem::READ_CONTROL,
    System::{
        RemoteDesktop::ProcessIdToSessionId,
        Threading::{
            CREATE_NO_WINDOW, CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, CreateEventW,
            CreateProcessAsUserW, EVENT_ALL_ACCESS, EVENT_MODIFY_STATE, GetCurrentProcess,
            GetCurrentProcessId, GetExitCodeProcess, INFINITE, OpenEventW, OpenProcess,
            OpenProcessToken, PROCESS_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION,
            PROCESS_SYNCHRONIZE, ResumeThread, STARTUPINFOW, SetEvent, TerminateProcess,
            WaitForSingleObject,
        },
    },
    UI::WindowsAndMessaging::{MWMO_INPUTAVAILABLE, MsgWaitForMultipleObjectsEx, QS_ALLINPUT},
};

use crate::{
    host::{
        companion_approval_program, interactive::InteractiveSession,
        pin_signed_in_workspace_target, signed_in_workspace_program,
    },
    ipc::windows::{
        endpoint::desktop_helper::{
            CONNECT_TIMEOUT, DesktopHelperListener, DesktopWorkspaceProcess,
        },
        service_user_sid, workspace_operator_token,
    },
    isolation::windows::{companion::jobs, create_signed_in_approval, create_signed_in_workspace},
    windows_security::{Descriptor, pin_application_image, wide_local_path},
};

use super::{ProtectedDesktop, frame::Frame, wide};

const SYSTEM: &str = "S-1-5-18";
const NO_STATION_GRANT: &str = "-";
const READY: &str = "ready";
const SHOW: &str = "show";
const SHOWN: &str = "shown";
const STOP: &str = "stop";
const ARMED: &str = "armed";
const CLEANED: &str = "cleaned";
const HELPER: &str = "protected-desktop-helper";
const RECOVERY: &str = "protected-desktop-recovery";
const APP_LABEL: &str = "MEXASAFE_DESKTOP_APPLICATION";
const FOLDER_LABEL: &str = "MEXASAFE_DESKTOP_FOLDER";
#[cfg(test)]
const FIXTURE_ARGUMENTS: &str = "MEXASAFE_DESKTOP_FIXTURE_ARGUMENTS";
#[cfg(test)]
pub(super) const FIXTURE_TRACE: &str = "MEXASAFE_DESKTOP_FIXTURE_TRACE";
#[cfg(test)]
const FIXTURE_RESCUE_TICKET: &str = "MEXASAFE_DESKTOP_FIXTURE_RESCUE_TICKET";
#[cfg(test)]
const FIXTURE_RESCUE_READY: &str = "fixture-rescue-ready";
#[cfg(test)]
const FIXTURE_RESCUE_HOLDS_DESKTOP: &str = "fixture-rescue-holds-desktop";

pub(crate) struct DesktopAgent {
    ticket: [u8; 16],
    session: u32,
    logon_sid: String,
    process: OwnedHandle,
    ready: OwnedHandle,
    show: OwnedHandle,
    shown: OwnedHandle,
    stop: OwnedHandle,
    armed: OwnedHandle,
    cleaned: OwnedHandle,
    recovery: Option<OwnedHandle>,
    launch_channel: Option<DesktopHelperConnection>,
}

impl DesktopAgent {
    pub(crate) fn start(
        session: u32,
        companion: &str,
        request: DesktopRequest<'_>,
        companion_token: BorrowedHandle<'_>,
    ) -> io::Result<Self> {
        if session == 0
            || !valid_operator_sid(companion)
            || !request.access.package().is_none_or(valid_package_sid)
            || !request.labels.valid()
            || service_user_sid().ok().as_deref() != Some(SYSTEM)
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let mut ticket = [0; 16];
        getrandom::fill(&mut ticket).map_err(io::Error::other)?;
        if ticket == [0; 16] {
            return Err(io::Error::other("desktop ticket was zero"));
        }
        let ready = create_control_event(ticket, READY, false)?;
        let show = create_control_event(ticket, SHOW, false)?;
        let shown = create_control_event(ticket, SHOWN, false)?;
        let stop = create_control_event(ticket, STOP, true)?;
        let armed = create_control_event(ticket, ARMED, true)?;
        let cleaned = create_control_event(ticket, CLEANED, true)?;
        let logon_sid = if request.access == DesktopAccess::SignedInContained {
            NO_STATION_GRANT.to_owned()
        } else {
            crate::ipc::windows::token_logon_sid(companion_token)
                .map_err(|error| io::Error::other(format!("{error:?}")))?
        };
        let arguments = format!(
            "{} {companion} {} {logon_sid}",
            process_arguments(ticket, session),
            request.access.marker()
        );
        let process = start_process(HELPER, &arguments, session, request.labels)?;
        Ok(Self {
            ticket,
            session,
            logon_sid,
            process,
            ready,
            show,
            shown,
            stop,
            armed,
            cleaned,
            recovery: None,
            launch_channel: None,
        })
    }

    pub(crate) fn ticket(&self) -> [u8; 16] {
        self.ticket
    }

    pub(crate) fn ready(&mut self) -> io::Result<bool> {
        if !self.signaled(&self.ready)? {
            return Ok(false);
        }
        if self.logon_sid == NO_STATION_GRANT {
            if let Some(channel) = &self.launch_channel {
                channel.require_current().map_err(|error| {
                    io::Error::other(format!("desktop launch channel: {error:?}"))
                })?;
            } else {
                self.launch_channel = Some(
                    DesktopHelperConnection::connect(
                        self.ticket,
                        self.process.try_clone()?,
                        Instant::now() + CONNECT_TIMEOUT,
                    )
                    .map_err(|error| {
                        io::Error::other(format!("desktop launch channel: {error:?}"))
                    })?,
                );
            }
        }
        Ok(true)
    }

    pub(crate) fn request_show(&self) -> io::Result<()> {
        signal(&self.show)
    }

    pub(crate) fn create_workspace(
        &self,
        request: DesktopHelperLaunch<'_>,
        deadline: Instant,
    ) -> io::Result<(OwnedHandle, OwnedHandle)> {
        self.launch_channel
            .as_ref()
            .ok_or(io::ErrorKind::PermissionDenied)?
            .create_workspace(request, deadline)
            .map_err(|error| io::Error::other(format!("desktop workspace launch: {error:?}")))
    }

    pub(crate) fn create_approval(
        &self,
        job: BorrowedHandle<'_>,
        directory: [u8; 16],
        deadline: Instant,
    ) -> io::Result<(OwnedHandle, OwnedHandle)> {
        self.launch_channel
            .as_ref()
            .ok_or(io::ErrorKind::PermissionDenied)?
            .create_approval(
                ApprovalLaunch {
                    job: job.as_raw_handle() as usize,
                    directory,
                    workspace_desktop: Some(self.ticket),
                },
                deadline,
            )
            .map_err(|error| io::Error::other(format!("desktop approval launch: {error:?}")))
    }

    pub(crate) fn shown(&self) -> io::Result<bool> {
        self.signaled(&self.shown)
    }

    pub(crate) fn require_live(&self) -> io::Result<()> {
        require_live(self.process.as_handle())
    }

    pub(crate) fn poll_cleanup(&mut self) -> io::Result<bool> {
        if !signaled(&self.process)? {
            signal(&self.stop)?;
            return Ok(false);
        }
        if let Some(process) = &self.recovery {
            if !signaled(process)? {
                return Ok(false);
            }
            let status = exit_status(process.as_handle())?;
            self.recovery = None;
            if status == 0 {
                return Ok(true);
            }
            return Err(io::Error::other(format!(
                "protected desktop recovery exited with status 0x{status:08X}"
            )));
        }
        if !signaled(&self.armed)? || signaled(&self.cleaned)? {
            return Ok(true);
        }
        let arguments = format!(
            "{} {}",
            process_arguments(self.ticket, self.session),
            self.logon_sid
        );
        self.recovery = Some(start_process(
            RECOVERY,
            &arguments,
            self.session,
            DesktopLabels {
                application: "",
                folder: "",
            },
        )?);
        Ok(false)
    }

    fn signaled(&self, event: &OwnedHandle) -> io::Result<bool> {
        let signaled = signaled(event)?;
        if signaled {
            self.require_live()?;
        }
        Ok(signaled)
    }
}

fn signaled(handle: &impl AsHandle) -> io::Result<bool> {
    // SAFETY: the handle stays live for this nonblocking wait.
    match unsafe { WaitForSingleObject(handle.as_handle().as_raw_handle(), 0) } {
        WAIT_OBJECT_0 => Ok(true),
        WAIT_TIMEOUT => Ok(false),
        _ => Err(io::Error::last_os_error()),
    }
}

fn exit_status(process: BorrowedHandle<'_>) -> io::Result<u32> {
    let mut status = 0;
    // SAFETY: the signaled process handle has query access and the output is writable.
    if unsafe { GetExitCodeProcess(process.as_raw_handle(), &mut status) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(status)
}

fn require_live(process: BorrowedHandle<'_>) -> io::Result<()> {
    if !signaled(&process)? {
        return Ok(());
    }
    let status = exit_status(process)?;
    Err(io::Error::other(format!(
        "the protected desktop helper exited with status 0x{status:08X}"
    )))
}

impl Drop for DesktopAgent {
    fn drop(&mut self) {
        if signal(&self.stop).is_err() {
            // The helper also watches this runtime's process handle.
            std::process::abort();
        }
    }
}

fn authenticate(ticket: [u8; 16], session: u32, parent: u32) -> io::Result<OwnedHandle> {
    #[cfg(test)]
    fixture_stage("validate helper token and Windows session");
    if ticket == [0; 16]
        || session == 0
        || parent == 0
        || service_user_sid().ok().as_deref() != Some(SYSTEM)
    {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let mut current_session = 0;
    // SAFETY: the current process ID is live and the session output is writable.
    if unsafe { ProcessIdToSessionId(GetCurrentProcessId(), &mut current_session) } == 0 {
        return Err(io::Error::last_os_error());
    }
    if current_session != session {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    #[cfg(test)]
    fixture_stage("authenticate the runtime parent");
    // SAFETY: this opens a query and wait handle for the broker-supplied process ID.
    let broker = owned(unsafe {
        OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
            0,
            parent,
        )
    })?;
    let image = pin_application_image(&std::env::current_exe()?, None)?;
    if !image.matches_process(broker.as_handle())? {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(broker)
}

pub fn run_recovery(ticket: [u8; 16], session: u32, parent: u32, logon: &str) -> io::Result<()> {
    let _runtime = authenticate(ticket, session, parent)?;
    let armed = control_event(ticket, ARMED, PROCESS_SYNCHRONIZE)?;
    if !signaled(&armed)? {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let station = if logon == NO_STATION_GRANT {
        Ok(())
    } else {
        super::station_access::revoke(logon)
    };
    let desktop = super::restore_input(ticket, logon == NO_STATION_GRANT);
    let _restored_input = station.and(desktop)?;
    #[cfg(test)]
    if _restored_input && super::input_name()?.eq_ignore_ascii_case(super::DEFAULT) {
        fixture_stage("recovery switched protected input to Default");
    }
    #[cfg(test)]
    fixture_stage("recovered the desktop input and station grant after helper exit");
    Ok(())
}

pub fn run_helper(
    ticket: [u8; 16],
    session: u32,
    parent: u32,
    companion_sid: &str,
    access_marker: &str,
    logon_sid: &str,
) -> io::Result<()> {
    let broker = authenticate(ticket, session, parent)?;
    let access = DesktopAccess::from_marker(access_marker).ok_or(io::ErrorKind::InvalidInput)?;
    let signed_in = access == DesktopAccess::SignedInContained;
    if signed_in != (logon_sid == NO_STATION_GRANT) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    #[cfg(test)]
    if std::env::var_os(FIXTURE_TRACE).is_some() {
        match super::station_read_fixture::compare(companion_sid) {
            Ok(report) => fixture_stage(&report),
            Err(error) => fixture_stage(&format!("LocalSystem station readback failed: {error:?}")),
        }
    }
    #[cfg(test)]
    fixture_stage("open the private desktop control events");
    let ready = control_event(ticket, READY, EVENT_MODIFY_STATE)?;
    let show = control_event(ticket, SHOW, PROCESS_SYNCHRONIZE)?;
    let shown = control_event(ticket, SHOWN, EVENT_MODIFY_STATE)?;
    let stop = control_event(ticket, STOP, PROCESS_SYNCHRONIZE)?;
    let armed = control_event(ticket, ARMED, EVENT_MODIFY_STATE)?;
    let cleaned = control_event(ticket, CLEANED, EVENT_MODIFY_STATE)?;
    let mut station_grant = if signed_in {
        signal(&armed)?;
        None
    } else {
        Some(super::station_access::Grant::install(logon_sid, || {
            signal(&armed)
        })?)
    };
    #[cfg(test)]
    if station_grant.is_some() {
        fixture_stage("installed the companion logon station ACE");
    }
    #[cfg(test)]
    if station_grant.is_some()
        && std::env::var_os(FIXTURE_TRACE).is_some_and(|trace| {
            std::path::Path::new(&trace)
                .with_file_name("fixture-exit-after-station-grant")
                .is_file()
        })
    {
        fixture_stage("exiting after station grant without running destructors");
        std::process::exit(0x42);
    }
    #[cfg(test)]
    let exit_on_input = std::env::var_os(FIXTURE_TRACE).is_some_and(|trace| {
        std::path::Path::new(&trace)
            .with_file_name("fixture-exit-on-protected-input")
            .is_file()
    });
    #[cfg(test)]
    let rescue = exit_on_input
        .then(|| arm_fixture_desktop_rescue(ticket))
        .transpose()?;
    #[cfg(test)]
    fixture_stage("create the protected desktop");
    let approval_desktop = signed_in
        .then(|| ProtectedDesktop::create_signed_in_approval(ticket))
        .transpose()?;
    let desktop = if signed_in {
        ProtectedDesktop::create_signed_in(ticket)?
    } else {
        ProtectedDesktop::create(ticket, companion_sid, access.package())?
    };
    #[cfg(test)]
    fixture_stage("attach the protected desktop thread and create the frame");
    desktop.attach_frame_thread()?;
    let application = std::env::var(APP_LABEL).map_err(io::Error::other)?;
    let folder = std::env::var(FOLDER_LABEL).map_err(io::Error::other)?;
    let frame = Frame::create(
        DesktopLabels {
            application: &application,
            folder: &folder,
        },
        access == DesktopAccess::Approval,
    )?;
    let mut launch_channel = if signed_in {
        Some(DesktopHelperListener::create(ticket)?)
    } else {
        None
    };
    signal(&ready)?;
    if let Some(channel) = &mut launch_channel {
        channel.authenticate(broker.as_handle(), || signaled(&stop))?;
    }
    #[cfg(test)]
    fixture_stage("signalled protected desktop readiness");
    let waits = [
        stop.as_raw_handle(),
        broker.as_raw_handle(),
        show.as_raw_handle(),
    ];
    let mut workspace_process: Option<DesktopWorkspaceProcess> = None;
    let mut approval_process: Option<DesktopWorkspaceProcess> = None;
    let mut workspace_shown = false;
    let mut workspace_logon_id = None;
    #[cfg(test)]
    let mut window_sample: Option<(std::time::Instant, u8)> = None;
    loop {
        if let Some(approval) = &approval_process
            && signaled(approval)?
        {
            let prompt = approval_desktop
                .as_ref()
                .ok_or(io::ErrorKind::PermissionDenied)?;
            if let Some(workspace) = &workspace_process
                && !signaled(workspace)?
            {
                let _restored = prompt.restore_to(&desktop)?;
                #[cfg(test)]
                if _restored {
                    fixture_stage("restored workspace input after the approval process exited");
                }
            } else {
                prompt.return_to_normal()?;
            }
            approval_process = None;
        }
        let wait = if launch_channel.is_some() {
            50
        } else {
            INFINITE
        };
        #[cfg(test)]
        let wait = if let Some((deadline, sample)) = window_sample {
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            if remaining.is_zero() {
                if sample == 5
                    && exit_on_input
                    && super::input_name()?.eq_ignore_ascii_case(&desktop.name)
                {
                    if !signaled(rescue.as_ref().expect("the exit fixture armed a rescue"))? {
                        return Err(io::Error::other(
                            "desktop rescue fixture did not retain input",
                        ));
                    }
                    fixture_stage("exiting while protected desktop owns input");
                    std::process::exit(0x43);
                }
                fixture_window_sample(
                    &desktop,
                    workspace_process.as_ref().map(AsHandle::as_handle),
                    &format!("{sample}s"),
                );
                window_sample =
                    (sample == 5).then(|| (deadline + std::time::Duration::from_secs(20), 25));
                continue;
            }
            wait.min(remaining.as_millis() as u32 + 1)
        } else {
            wait
        };
        // SAFETY: these three handles remain owned and the helper dispatches
        // only its protected desktop thread's window messages.
        let selected = unsafe {
            MsgWaitForMultipleObjectsEx(
                waits.len() as u32,
                waits.as_ptr(),
                wait,
                QS_ALLINPUT,
                MWMO_INPUTAVAILABLE,
            )
        };
        match selected.checked_sub(WAIT_OBJECT_0) {
            Some(0 | 1) => {
                drop(approval_process.take());
                drop(workspace_process.take());
                if let Some(prompt) = &approval_desktop {
                    prompt.return_to_normal()?;
                }
                desktop.return_to_normal()?;
                #[cfg(test)]
                if super::input_name()?.eq_ignore_ascii_case(super::DEFAULT) {
                    fixture_stage("confirmed Windows input desktop returned to Default");
                }
                if let Some(grant) = &mut station_grant {
                    grant.remove()?;
                    #[cfg(test)]
                    fixture_stage("removed the companion logon station ACE");
                }
                signal(&cleaned)?;
                return Ok(());
            }
            Some(2) => {
                if signed_in && workspace_shown {
                    let prompt = approval_desktop
                        .as_ref()
                        .ok_or(io::ErrorKind::PermissionDenied)?;
                    let approval = approval_process
                        .as_ref()
                        .ok_or(io::ErrorKind::PermissionDenied)?;
                    require_live(approval.as_handle())?;
                    prompt.show_from(Some(&desktop))?;
                    #[cfg(test)]
                    if super::input_name()?.eq_ignore_ascii_case(&prompt.name) {
                        fixture_stage(
                            "confirmed separate approval desktop became the Windows input desktop",
                        );
                    }
                    signal(&shown)?;
                    continue;
                }
                #[cfg(test)]
                fixture_stage(&format!(
                    "show request input desktop: {:?}",
                    super::input_name()
                ));
                desktop.show()?;
                workspace_shown = true;
                #[cfg(test)]
                if super::input_name()?.eq_ignore_ascii_case(&desktop.name) {
                    fixture_stage("confirmed protected desktop became the Windows input desktop");
                    window_sample = Some((
                        std::time::Instant::now() + std::time::Duration::from_secs(5),
                        5,
                    ));
                }
                frame.show();
                signal(&shown)?;
            }
            Some(3) => {
                if frame.pump()? {
                    #[cfg(test)]
                    if let Some(workspace) = &workspace_process {
                        fixture_window_sample(
                            &desktop,
                            Some(workspace.as_handle()),
                            "before return",
                        );
                    }
                    desktop.return_to_normal()?;
                }
            }
            _ if selected == WAIT_TIMEOUT => {
                if let Some(channel) = &launch_channel {
                    if workspace_process.is_none() {
                        workspace_process =
                            channel.poll_launch(broker.as_handle(), |bytes, runtime| {
                                let request = DesktopHelperLaunch::decode(bytes)
                                    .ok_or(io::ErrorKind::InvalidData)?;
                                if request.operator.session != session
                                    || request.operator.operator_sid != companion_sid
                                {
                                    return Err(io::ErrorKind::PermissionDenied.into());
                                }
                                let launched = launch_workspace(&desktop, request, runtime)?;
                                workspace_logon_id = Some(request.operator.logon_id);
                                Ok(launched)
                            })?;
                    } else if let Some(approval) =
                        channel.poll_launch(broker.as_handle(), |bytes, runtime| {
                            let request =
                                ApprovalLaunch::decode(bytes).ok_or(io::ErrorKind::InvalidData)?;
                            if request.workspace_desktop != Some(ticket)
                                || request.directory == [0; 16]
                            {
                                return Err(io::ErrorKind::PermissionDenied.into());
                            }
                            let workspace = workspace_process
                                .as_ref()
                                .ok_or(io::ErrorKind::PermissionDenied)?;
                            require_live(workspace.as_handle())?;
                            let prompt = approval_desktop
                                .as_ref()
                                .ok_or(io::ErrorKind::PermissionDenied)?;
                            if let Some(previous) = &approval_process {
                                if !signaled(previous)? {
                                    return Err(io::ErrorKind::PermissionDenied.into());
                                }
                                prompt.restore_to(&desktop)?;
                            }
                            let logon_id =
                                workspace_logon_id.ok_or(io::ErrorKind::PermissionDenied)?;
                            let token = workspace_operator_token(session, logon_id, companion_sid)
                                .map_err(|error| {
                                    io::Error::other(format!(
                                        "desktop approval operator: {error:?}"
                                    ))
                                })?;
                            let owner = installed_broker_owner().map_err(|error| {
                                io::Error::other(format!("desktop approval broker: {error:?}"))
                            })?;
                            let program = companion_approval_program(&owner)?;
                            let job = jobs::borrow_empty_launch_job(runtime, request.job, false)?;
                            prompt.with_inheritable_app_handle(false, |handle| {
                                create_signed_in_approval(
                                    token.as_handle(),
                                    &owner,
                                    job.as_handle(),
                                    request.directory,
                                    handle,
                                    &program,
                                )
                                .map_err(|error| {
                                    io::Error::other(format!("desktop approval launch: {error:?}"))
                                })
                            })
                        })?
                    {
                        approval_process = Some(approval);
                    }
                }
            }
            _ => return Err(io::Error::last_os_error()),
        }
    }
}

fn launch_workspace(
    desktop: &ProtectedDesktop,
    request: DesktopHelperLaunch<'_>,
    runtime: BorrowedHandle<'_>,
) -> io::Result<(OwnedHandle, OwnedHandle)> {
    let native = |error| io::Error::other(format!("desktop workspace launch: {error:?}"));
    let owner = installed_broker_owner().map_err(native)?;
    let interactive = InteractiveSession::observe(request.operator.session)
        .map_err(|error| io::Error::other(format!("desktop launch session: {error:?}")))?;
    let workspace = pin_signed_in_workspace_target(&owner, request.operator, request.workspace)?;
    let program = signed_in_workspace_program(
        &owner,
        request.operator,
        request.workspace.scope,
        &workspace,
    )?;
    let token = workspace_operator_token(
        request.operator.session,
        request.operator.logon_id,
        request.operator.operator_sid,
    )
    .map_err(|error| io::Error::other(format!("desktop launch operator: {error:?}")))?;
    let job = jobs::borrow_empty_launch_job(runtime, request.job, false)?;
    interactive
        .require_current()
        .map_err(|error| io::Error::other(format!("desktop launch session: {error:?}")))?;
    desktop.with_inheritable_app_handle(program.workspace_desktop_hooks, |handle| {
        create_signed_in_workspace(
            token.as_handle(),
            &owner,
            job.as_handle(),
            request.directory,
            handle,
            &program,
        )
        .map_err(|error| io::Error::other(format!("desktop workspace launch: {error:?}")))
    })
}

#[cfg(test)]
fn fixture_window_sample(
    desktop: &ProtectedDesktop,
    workspace: Option<BorrowedHandle<'_>>,
    stage: &str,
) {
    use windows_sys::Win32::{
        Foundation::{HWND, LPARAM},
        System::{StationsAndDesktops::EnumDesktopWindows, Threading::GetProcessId},
        UI::WindowsAndMessaging::{GetClassNameW, GetWindowThreadProcessId, IsWindowVisible},
    };

    #[derive(Debug)]
    struct Window {
        pid: u32,
        visible: bool,
        dialog: bool,
    }

    unsafe extern "system" fn record(window: HWND, context: LPARAM) -> i32 {
        // SAFETY: EnumDesktopWindows passes back the live buffer for this synchronous call.
        let windows = unsafe { &mut *(context as *mut Vec<Window>) };
        let mut pid = 0;
        let mut class = [0; 16];
        // SAFETY: the callback supplies the window and both output buffers are valid.
        unsafe {
            if GetWindowThreadProcessId(window, &mut pid) != 0 {
                let len = GetClassNameW(window, class.as_mut_ptr(), class.len() as i32);
                windows.push(Window {
                    pid,
                    visible: IsWindowVisible(window) != 0,
                    dialog: len == 6
                        && class[..6]
                            .iter()
                            .copied()
                            .eq(b"#32770".iter().copied().map(u16::from)),
                });
            }
        }
        1
    }

    if std::env::var_os(FIXTURE_TRACE).is_none() {
        return;
    }
    // SAFETY: the helper retains the workspace process handle while sampling.
    let workspace_pid = workspace.map(|handle| unsafe { GetProcessId(handle.as_raw_handle()) });
    if workspace_pid == Some(0) {
        fixture_stage(&format!(
            "workspace PID query failed: {:?}",
            io::Error::last_os_error()
        ));
        return;
    }
    let desktops = [
        ("protected", &desktop.protected),
        ("Default", &desktop.normal),
    ];
    for (name, handle) in desktops
        .into_iter()
        .take(if workspace_pid.is_some() { 2 } else { 1 })
    {
        let mut windows = Vec::<Window>::new();
        // SAFETY: the helper owns the desktop and the buffer outlives enumeration.
        let result =
            unsafe { EnumDesktopWindows(handle.0, Some(record), (&raw mut windows) as LPARAM) };
        if result == 0 {
            fixture_stage(&format!(
                "{name} desktop window sample at {stage} failed: {:?}",
                io::Error::last_os_error()
            ));
            continue;
        }
        if let Some(pid) = workspace_pid {
            windows.retain(|window| window.pid == pid);
        }
        fixture_stage(&format!(
            "{name} desktop window sample at {stage}: {} windows (workspace PID {workspace_pid:?})",
            windows.len()
        ));
        for Window {
            pid,
            visible,
            dialog,
        } in windows
        {
            fixture_stage(&format!(
                "window pid={pid} visible={visible} standard_dialog={dialog}"
            ));
        }
    }
}

fn process_arguments(ticket: [u8; 16], session: u32) -> String {
    // SAFETY: this query returns the calling runtime's process ID.
    let parent = unsafe { GetCurrentProcessId() };
    format!("{:032x} {session} {parent}", u128::from_be_bytes(ticket))
}

fn start_process(
    command: &str,
    arguments: &str,
    session: u32,
    labels: DesktopLabels<'_>,
) -> io::Result<OwnedHandle> {
    let executable = std::env::current_exe()?;
    let image = pin_application_image(&executable, None)?;
    let program = wide_local_path(&executable)?;
    let working = wide_local_path(executable.parent().ok_or(io::ErrorKind::InvalidInput)?)?;
    #[cfg(not(test))]
    let suffix = format!("\" {command} {arguments}");
    #[cfg(test)]
    let helper_arguments = format!("{command} {arguments}");
    #[cfg(test)]
    let suffix =
        "\" --ignored --exact host::desktop::agent::installed_protected_desktop_helper_fixture";
    let mut arguments = [u16::from(b'"')]
        .into_iter()
        .chain(executable.as_os_str().encode_wide())
        .chain(suffix.encode_utf16())
        .chain([0])
        .collect::<Vec<_>>();
    let token = interactive_system_token(session)?;
    let system_root = std::env::var_os("SystemRoot").ok_or(io::ErrorKind::NotFound)?;
    #[cfg(test)]
    let trace = super::super::installed::desktop_trace_fixture_root()
        .map(|root| root.join("protected-desktop-helper.log"));
    let environment = desktop_environment(
        &system_root,
        labels,
        #[cfg(test)]
        Some(&helper_arguments),
        #[cfg(test)]
        trace.as_deref().map(std::path::Path::as_os_str),
    );
    let mut normal = wide("winsta0\\Default");
    let startup = STARTUPINFOW {
        cb: size_of::<STARTUPINFOW>() as u32,
        lpDesktop: normal.as_mut_ptr(),
        ..Default::default()
    };
    let mut info = PROCESS_INFORMATION::default();
    // SAFETY: the authenticated runtime owns the token and all buffers are live.
    // Handles are never inherited across the Windows session boundary.
    let ok = unsafe {
        CreateProcessAsUserW(
            token.as_raw_handle(),
            program.as_ptr(),
            arguments.as_mut_ptr(),
            null(),
            null(),
            0,
            CREATE_NO_WINDOW | CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT,
            environment.as_ptr().cast(),
            working.as_ptr(),
            &startup,
            &mut info,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    let process = owned(info.hProcess)?;
    let thread = owned(info.hThread)?;
    let result = (|| {
        if !image.matches_process(process.as_handle())? {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        // SAFETY: Windows created exactly one suspended primary thread.
        if unsafe { ResumeThread(thread.as_raw_handle()) } != 1 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    })();
    if let Err(error) = result {
        // SAFETY: this is the new helper; it had no opportunity to switch desktops.
        unsafe { TerminateProcess(process.as_raw_handle(), 1) };
        return Err(error);
    }
    Ok(process)
}

fn desktop_environment(
    system_root: &OsStr,
    labels: DesktopLabels<'_>,
    #[cfg(test)] fixture_arguments: Option<&str>,
    #[cfg(test)] fixture_trace: Option<&OsStr>,
) -> zeroize::Zeroizing<Vec<u16>> {
    let mut environment = zeroize::Zeroizing::new(Vec::new());
    let entries = [(APP_LABEL, OsStr::new(labels.application))];
    #[cfg(test)]
    let entries = entries
        .into_iter()
        .chain(fixture_arguments.map(|value| (FIXTURE_ARGUMENTS, OsStr::new(value))))
        .chain(fixture_trace.map(|value| (FIXTURE_TRACE, value)));
    for (key, value) in entries.into_iter().chain([
        (FOLDER_LABEL, OsStr::new(labels.folder)),
        ("SystemRoot", system_root),
        ("WINDIR", system_root),
    ]) {
        environment.extend(
            key.encode_utf16()
                .chain([u16::from(b'=')])
                .chain(value.encode_wide())
                .chain([0]),
        );
    }
    environment.push(0);
    environment
}

#[cfg(test)]
pub(super) fn fixture_stage(stage: &str) {
    use std::io::Write;

    if let Some(path) = std::env::var_os(FIXTURE_TRACE)
        && let Ok(mut file) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
    {
        let _ = writeln!(file, "{stage}");
    }
}

#[cfg(test)]
#[test]
#[ignore = "requires the installed LocalSystem companion and its private control events"]
fn installed_protected_desktop_helper_fixture() {
    let arguments = std::env::var(FIXTURE_ARGUMENTS).unwrap();
    let fields: Vec<_> = arguments.split_ascii_whitespace().collect();
    let (ticket, session, parent, remaining) = match fields.as_slice() {
        [command, ticket, session, parent, rest @ ..] => (
            u128::from_str_radix(ticket, 16).unwrap().to_be_bytes(),
            session.parse().unwrap(),
            parent.parse().unwrap(),
            (*command, rest),
        ),
        _ => panic!("invalid fixture desktop arguments"),
    };
    let result = match remaining {
        (HELPER, [companion, package, logon]) => {
            run_helper(ticket, session, parent, companion, package, logon)
        }
        (RECOVERY, [logon]) => run_recovery(ticket, session, parent, logon),
        _ => panic!("invalid fixture desktop command"),
    };
    if let Err(error) = &result {
        fixture_stage(&format!("desktop helper failed: {error:?}"));
    }
    result.unwrap();
}

#[cfg(test)]
fn arm_fixture_desktop_rescue(ticket: [u8; 16]) -> io::Result<OwnedHandle> {
    use std::os::windows::process::CommandExt;

    let ready = create_control_event(ticket, FIXTURE_RESCUE_READY, true)?;
    let holds_desktop = create_control_event(ticket, FIXTURE_RESCUE_HOLDS_DESKTOP, true)?;
    let _child = std::process::Command::new(std::env::current_exe()?)
        .creation_flags(CREATE_NO_WINDOW)
        .args([
            "--ignored",
            "--exact",
            "host::desktop::agent::installed_desktop_rescue_fixture",
        ])
        .env(
            FIXTURE_RESCUE_TICKET,
            format!("{:032x}", u128::from_be_bytes(ticket)),
        )
        .spawn()?;
    // SAFETY: ready is the owned, private event created for this one fixture.
    match unsafe { WaitForSingleObject(ready.as_raw_handle(), 5000) } {
        WAIT_OBJECT_0 => Ok(holds_desktop),
        WAIT_TIMEOUT => Err(io::Error::other("desktop rescue fixture did not arm")),
        _ => Err(io::Error::last_os_error()),
    }
}

#[cfg(test)]
#[test]
#[ignore = "requires the installed LocalSystem fixture and its private rescue event"]
fn installed_desktop_rescue_fixture() {
    assert_eq!(service_user_sid().unwrap(), SYSTEM);
    let ticket = std::env::var(FIXTURE_RESCUE_TICKET).unwrap();
    let ticket = u128::from_str_radix(&ticket, 16).unwrap().to_be_bytes();
    let ready = control_event(ticket, FIXTURE_RESCUE_READY, EVENT_MODIFY_STATE).unwrap();
    let holds_desktop =
        control_event(ticket, FIXTURE_RESCUE_HOLDS_DESKTOP, EVENT_MODIFY_STATE).unwrap();
    let normal = super::DesktopHandle::open(
        super::DEFAULT,
        super::DESKTOP_SWITCHDESKTOP | super::DESKTOP_CREATEWINDOW | super::DESKTOP_READOBJECTS,
    )
    .unwrap();
    assert!(
        super::input_name()
            .unwrap()
            .eq_ignore_ascii_case(super::DEFAULT)
    );
    fixture_stage("independent desktop rescue armed on Default");
    signal(&ready).unwrap();
    let name = protected_desktop_name(ticket);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    while !super::input_name().unwrap().eq_ignore_ascii_case(&name) {
        if std::time::Instant::now() >= deadline {
            fixture_stage("independent desktop rescue never observed protected input");
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    let protected = super::DesktopHandle::open(
        &name,
        super::DESKTOP_CREATEWINDOW | super::DESKTOP_READOBJECTS | super::DESKTOP_WRITEOBJECTS,
    )
    .unwrap();
    // SAFETY: this test thread has no windows and owns the exact desktop handle.
    assert_ne!(unsafe { super::SetThreadDesktop(protected.0) }, 0);
    let frame = Frame::create(
        DesktopLabels {
            application: "Recovery test",
            folder: "Synthetic fixture",
        },
        false,
    )
    .unwrap();
    fixture_stage("independent desktop rescue retained a window on protected input");
    signal(&holds_desktop).unwrap();
    std::thread::sleep(deadline.saturating_duration_since(std::time::Instant::now()));
    let input = super::input_name().unwrap();
    if input.eq_ignore_ascii_case(&name) {
        normal.switch().unwrap();
        fixture_stage("independent desktop rescue switched input to Default");
    } else if input.eq_ignore_ascii_case(super::DEFAULT) {
        fixture_stage("independent desktop rescue verified Default without intervention");
    }
    drop(frame);
    // SAFETY: the fixture frame was destroyed before detaching its owner thread.
    assert_ne!(unsafe { super::SetThreadDesktop(normal.0) }, 0);
}

#[cfg(test)]
#[test]
fn desktop_helper_liveness_preserves_the_windows_exit_status() {
    const CHILD: &str = "MEXASAFE_TEST_DESKTOP_HELPER_EXIT";
    if std::env::var_os(CHILD).is_some() {
        std::process::exit(259);
    }
    let mut process = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "host::desktop::agent::desktop_helper_liveness_preserves_the_windows_exit_status",
        ])
        .env(CHILD, "1")
        .stdout(std::process::Stdio::null())
        .spawn()
        .unwrap();
    assert_eq!(process.wait().unwrap().code(), Some(259));
    assert_eq!(
        require_live(process.as_handle()).unwrap_err().to_string(),
        "the protected desktop helper exited with status 0x00000103"
    );
}

fn interactive_system_token(session: u32) -> io::Result<OwnedHandle> {
    let mut raw = null_mut();
    // SAFETY: the current process pseudo-handle is live and raw is writable.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY, &mut raw) }
        == 0
    {
        return Err(io::Error::last_os_error());
    }
    let primary = owned(raw)?;
    let mut raw = null_mut();
    // Windows checks default-attribute access when assigning a new token session.
    let access = TOKEN_QUERY
        | TOKEN_DUPLICATE
        | TOKEN_ASSIGN_PRIMARY
        | TOKEN_ADJUST_SESSIONID
        | TOKEN_ADJUST_DEFAULT;
    // SAFETY: the source token is retained and the output is writable.
    if unsafe {
        DuplicateTokenEx(
            primary.as_raw_handle(),
            access,
            null(),
            SecurityImpersonation,
            TokenPrimary,
            &mut raw,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let token = owned(raw)?;
    // SAFETY: this is the new primary token and the session ID has the documented size.
    if unsafe {
        SetTokenInformation(
            token.as_raw_handle(),
            TokenSessionId,
            (&raw const session).cast(),
            size_of::<u32>() as u32,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(token)
}

fn create_control_event(ticket: [u8; 16], role: &str, reset: bool) -> io::Result<OwnedHandle> {
    let path = event_path(ticket, role);
    let descriptor = Descriptor::service_owned(SYSTEM, EVENT_ALL_ACCESS)?;
    let attributes = descriptor.attributes();
    // SAFETY: the descriptor and terminated name remain live through creation.
    let raw = unsafe {
        SetLastError(0);
        CreateEventW(&attributes, i32::from(reset), 0, path.as_ptr())
    };
    // SAFETY: immediately read the native collision result on this thread.
    let status = unsafe { GetLastError() };
    let event = owned(raw)?;
    if status == ERROR_ALREADY_EXISTS {
        return Err(io::ErrorKind::AlreadyExists.into());
    }
    Ok(event)
}

fn signal(event: &OwnedHandle) -> io::Result<()> {
    // SAFETY: the live control event has modify-state access.
    if unsafe { SetEvent(event.as_raw_handle()) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn event_path(ticket: [u8; 16], role: &str) -> Vec<u16> {
    wide(&format!(
        "Global\\{}.{}",
        protected_desktop_name(ticket),
        role
    ))
}

fn control_event(ticket: [u8; 16], role: &str, access: u32) -> io::Result<OwnedHandle> {
    let path = event_path(ticket, role);
    // SAFETY: the terminated name is trustworthy and Windows returns a new event handle.
    let event = owned(unsafe { OpenEventW(READ_CONTROL | access, 0, path.as_ptr()) })?;
    if !Descriptor::service_owned(SYSTEM, EVENT_ALL_ACCESS)?
        .matches_kernel_object(event.as_handle())?
    {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(event)
}

fn owned(handle: HANDLE) -> io::Result<OwnedHandle> {
    if handle.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: both callers return a newly opened, noninheritable kernel handle.
    Ok(unsafe { OwnedHandle::from_raw_handle(handle) })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_environment_preserves_both_unicode_labels() {
        let labels = DesktopLabels {
            application: "Planificación",
            folder: "資料",
        };
        let environment = desktop_environment(OsStr::new(r"C:\Windows"), labels, None, None);
        let expected = "MEXASAFE_DESKTOP_APPLICATION=Planificación\0MEXASAFE_DESKTOP_FOLDER=資料\0SystemRoot=C:\\Windows\0WINDIR=C:\\Windows\0\0";
        assert_eq!(
            environment.as_slice(),
            expected.encode_utf16().collect::<Vec<_>>()
        );
    }
}
