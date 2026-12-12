//! Initialize the AppContainer runtime without leaving profile storage accessible.

use std::{
    io,
    mem::size_of,
    os::windows::io::{AsHandle, AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle},
    path::{Path, PathBuf},
    ptr::null_mut,
    time::Duration,
};
use windows_sys::Win32::{
    Foundation::{ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND},
    Security::{
        EqualSid, FreeSid,
        Isolation::{
            CreateAppContainerProfile, DeleteAppContainerProfile, GetAppContainerFolderPath,
            GetAppContainerRegistryLocation,
        },
        TOKEN_DUPLICATE, TOKEN_QUERY,
    },
    Storage::FileSystem::{GetFileAttributesW, INVALID_FILE_ATTRIBUTES},
    System::{
        Com::CoTaskMemFree,
        Registry::{KEY_WRITE, RegCloseKey},
        Threading::{
            CREATE_NO_WINDOW, CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, CreateProcessAsUserW,
            EXTENDED_STARTUPINFO_PRESENT, GetExitCodeProcess, OpenProcessToken,
            PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY, PROC_THREAD_ATTRIBUTE_JOB_LIST,
            PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY, PROCESS_INFORMATION, STARTUPINFOEXW,
        },
    },
};

use super::{
    Attributes, CodePolicy, ContainerSid, Error, IMAGE_LOAD_MITIGATIONS, LaunchPolicy,
    PROCESS_CREATION_CHILD_PROCESS_RESTRICTED, PROHIBIT_DYNAMIC_CODE, SuspendedProcess, last_error,
    launch_command_line, launch_environment, local_path, private_job, process_exit_code,
    require_image_load_policy, resume_thread, verify_signed_in_desktop_process,
    wait_for_process_exit, workspace_process_security,
};
use crate::{
    ipc::windows::{LaunchIdentity, with_impersonation},
    windows_security::{ApplicationFileIdentity, PinnedApplication, pin_application_image},
};

pub(super) struct RuntimeProfile<'a> {
    operator: &'a LaunchIdentity,
    workspace_parent: &'a Path,
    helper: ProfileHelper,
    _pin: PinnedApplication,
    folder: *mut u16,
    registered: bool,
}

/// Own the transient profile created under the verified companion identity.
pub(super) struct CompanionRuntimeProfile<'a> {
    user: BorrowedHandle<'a>,
    name: String,
    desktop: Option<Vec<u16>>,
    broker: &'a str,
    path: PathBuf,
    image: PinnedApplication,
    folder: *mut u16,
    registered: bool,
}

impl<'a> CompanionRuntimeProfile<'a> {
    pub(super) fn register(
        user: BorrowedHandle<'a>,
        container: &ContainerSid,
        sid_text: &str,
        broker: &'a str,
        desktop: Option<&[u16]>,
    ) -> Result<Self, Error> {
        let (path, image) = crate::host::companion_profile_program(broker)
            .map_err(|error| Error::ProcessPreparation("companion-profile-helper-image", error))?;
        let mut profile = Self {
            user,
            name: container.1.clone(),
            desktop: desktop.map(<[u16]>::to_vec),
            broker,
            path,
            image,
            folder: null_mut(),
            registered: false,
        };
        let status = profile.run("create")?;
        if status != 0 {
            return Err(Error::RuntimeProfile(
                "companion-profile-registration",
                status as i32,
            ));
        }
        profile.registered = true;
        let sid_text: Vec<_> = sid_text.encode_utf16().chain([0]).collect();
        let status = with_impersonation(user, || {
            // SAFETY: The SID text is terminated and the output slot is writable.
            unsafe { GetAppContainerFolderPath(sid_text.as_ptr(), &mut profile.folder) }
        })
        .map_err(Error::Peer)?;
        if status != 0 || profile.folder.is_null() {
            return Err(Error::RuntimeProfile("companion-profile-folder", status));
        }
        Ok(profile)
    }

    pub(super) fn remove_before_resume(
        &mut self,
        process: BorrowedHandle<'_>,
    ) -> Result<(), Error> {
        let token = require_registered_token(open_process_token(process)?)?;
        self.remove()?;
        verify_registry_removed(token.as_handle())?;
        self.registered = false;
        Ok(())
    }

    fn verify_folder_removed(&self) -> Result<(), Error> {
        verify_folder_removed(
            with_impersonation(self.user, || folder_status(self.folder)).map_err(Error::Peer)?,
        )
    }

    fn remove(&mut self) -> Result<(), Error> {
        let status = self.run("remove")?;
        if status != 0 {
            return Err(Error::RuntimeProfile(
                "companion-profile-removal",
                status as i32,
            ));
        }
        if self.folder.is_null() {
            Ok(())
        } else {
            self.verify_folder_removed()
        }
    }

    fn run(&self, operation: &str) -> Result<u32, Error> {
        let program = local_path(&self.path)?;
        let working = local_path(self.path.parent().ok_or(Error::InvalidInput)?)?;
        let environment = launch_environment(true, None, None)?;
        let arguments = vec![operation.to_owned(), self.name.clone()];
        let mut command = launch_command_line(&program, &arguments)?.ok_or(Error::InvalidInput)?;
        let mut desktop = self.desktop.clone();
        let job = private_job(false)?;
        let jobs = [job.as_raw_handle()];
        let child_policy = PROCESS_CREATION_CHILD_PROCESS_RESTRICTED;
        let mitigation = IMAGE_LOAD_MITIGATIONS | PROHIBIT_DYNAMIC_CODE;
        let (process, thread) = workspace_process_security(self.broker)?;
        let process_security = process.attributes();
        let thread_security = thread.attributes();
        let mut attributes = Attributes::new(3)?;
        let mut startup = STARTUPINFOEXW::default();
        let mut info = PROCESS_INFORMATION::default();
        // SAFETY: The pinned image, token, job, descriptors and buffers stay live.
        let created = unsafe {
            attributes.set(PROC_THREAD_ATTRIBUTE_JOB_LIST, &jobs)?;
            attributes.set(PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY, &child_policy)?;
            attributes.set(PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY, &mitigation)?;
            startup.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
            startup.StartupInfo.lpDesktop = desktop.as_mut().map_or(null_mut(), Vec::as_mut_ptr);
            startup.lpAttributeList = attributes.as_raw();
            CreateProcessAsUserW(
                self.user.as_raw_handle(),
                program.as_ptr(),
                command.as_mut_ptr(),
                &process_security,
                &thread_security,
                0,
                CREATE_NO_WINDOW
                    | CREATE_SUSPENDED
                    | CREATE_UNICODE_ENVIRONMENT
                    | EXTENDED_STARTUPINFO_PRESENT,
                environment.as_ptr().cast(),
                working.as_ptr(),
                &startup.StartupInfo,
                &mut info,
            )
        };
        if created == 0 {
            return Err(last_error().at_process_stage("companion-profile-helper-start"));
        }
        // SAFETY: Success returned two independent, owned handles.
        let (process, thread) = unsafe {
            (
                OwnedHandle::from_raw_handle(info.hProcess),
                OwnedHandle::from_raw_handle(info.hThread),
            )
        };
        let process = process.as_handle();
        verify_signed_in_desktop_process(
            self.user,
            job.as_handle(),
            &self.image,
            CodePolicy::NoDynamicCode,
            process,
            thread.as_handle(),
        )?;
        require_image_load_policy(process)?;
        resume_thread(thread.as_handle())?;
        if !wait_for_process_exit(process, Duration::from_secs(5))? {
            return Err(Error::RuntimeProfile("companion-profile-helper-timeout", 0));
        }
        process_exit_code(process)?
            .ok_or(Error::RuntimeProfile("companion-profile-helper-status", 0))
    }
}

impl Drop for CompanionRuntimeProfile<'_> {
    fn drop(&mut self) {
        if self.registered
            && let Err(error) = self.remove()
        {
            eprintln!("Mexasafe companion profile cleanup failed: {error:?}");
        }
        // SAFETY: This pointer is null or was allocated by GetAppContainerFolderPath.
        unsafe { CoTaskMemFree(self.folder.cast()) };
    }
}

/// The privileged launcher needs its own empty package registration during creation.
pub(super) struct CallerRuntimeProfile {
    name: Vec<u16>,
    sid: Vec<u16>,
    folder: *mut u16,
    registered: bool,
}

impl CallerRuntimeProfile {
    pub(super) fn register(container: &ContainerSid, sid: &str) -> Result<Self, Error> {
        if crate::ipc::windows::service_user_sid().map_err(Error::Peer)? != "S-1-5-18" {
            return Err(Error::UnexpectedUser);
        }
        let mut profile = Self {
            name: container.1.encode_utf16().chain([0]).collect(),
            sid: sid.encode_utf16().chain([0]).collect(),
            folder: null_mut(),
            registered: false,
        };
        profile.require_mapping_absent()?;
        let mut actual = null_mut();
        // SAFETY: The strings are terminated and `actual` is a writable SID output.
        let (status, matches) = unsafe {
            let status = CreateAppContainerProfile(
                profile.name.as_ptr(),
                windows_sys::core::w!("Mexasafe launch context"),
                windows_sys::core::w!("Temporary launcher profile"),
                std::ptr::null(),
                0,
                &mut actual,
            );
            let matches = !actual.is_null() && EqualSid(actual, container.0) != 0;
            if !actual.is_null() {
                FreeSid(actual);
            }
            (status, matches)
        };
        if status != 0 {
            return Err(Error::RuntimeProfile("caller-profile-registration", status));
        }
        profile.registered = true;
        if !matches {
            return Err(Error::UnexpectedContainer);
        }
        // SAFETY: The SID is terminated and the folder output slot is writable.
        let status =
            unsafe { GetAppContainerFolderPath(profile.sid.as_ptr(), &mut profile.folder) };
        if status != 0 || profile.folder.is_null() {
            return Err(Error::RuntimeProfile("caller-profile-folder", status));
        }
        Ok(profile)
    }

    pub(super) fn remove(&mut self) -> Result<(), Error> {
        // SAFETY: This is the terminated name successfully registered by this guard.
        let status = unsafe { DeleteAppContainerProfile(self.name.as_ptr()) };
        if status != 0 {
            return Err(Error::RuntimeProfile("caller-profile-removal", status));
        }
        self.registered = false;
        self.require_mapping_absent()?;
        if !self.folder.is_null() {
            verify_folder_removed(folder_status(self.folder))?;
        }
        Ok(())
    }

    fn require_mapping_absent(&self) -> Result<(), Error> {
        let mut folder = null_mut();
        // SAFETY: The SID is terminated and Windows allocates the returned path.
        let status = unsafe {
            let status = GetAppContainerFolderPath(self.sid.as_ptr(), &mut folder);
            CoTaskMemFree(folder.cast());
            status
        };
        match status as u32 {
            0x8007_0002 | 0x8007_0003 => Ok(()),
            _ => Err(Error::RuntimeProfile(
                "caller-profile-mapping-present",
                status,
            )),
        }
    }
}

impl Drop for CallerRuntimeProfile {
    fn drop(&mut self) {
        if self.registered
            && let Err(error) = self.remove()
        {
            eprintln!("Mexasafe caller profile cleanup failed: {error:?}");
        }
        // SAFETY: The folder pointer is null or was allocated by Windows.
        unsafe { CoTaskMemFree(self.folder.cast()) };
    }
}

#[derive(Clone)]
struct ProfileHelper {
    image: PathBuf,
    identity: ApplicationFileIdentity,
    name: String,
}

#[cfg(test)]
pub(super) struct RetainedFixtureProfile {
    operator: LaunchIdentity,
    workspace_parent: PathBuf,
    helper: ProfileHelper,
    process: OwnedHandle,
    token: OwnedHandle,
    folder: Vec<u16>,
    registered: bool,
}

// ADR 0776: use the existing signed-in profile for normal-token launches.
pub(super) struct UserEnvironment(*mut std::ffi::c_void);

impl UserEnvironment {
    pub(super) fn for_user(token: BorrowedHandle<'_>) -> Result<Self, Error> {
        use windows_sys::Win32::System::Environment::CreateEnvironmentBlock;

        let mut environment = null_mut();
        // SAFETY: The output slot is writable and the interactive user token is retained.
        if unsafe { CreateEnvironmentBlock(&mut environment, token.as_raw_handle(), 0) } == 0 {
            return Err(last_error());
        }
        Ok(Self(environment))
    }

    pub(super) fn as_ptr(&self) -> *const std::ffi::c_void {
        self.0
    }

    pub(super) fn with_temp(&self, temp: &str) -> Vec<u16> {
        let mut source = self.0.cast::<u16>();
        let mut entries = Vec::new();
        // SAFETY: the Windows environment block contains terminated strings,
        // with an additional null marking the end of the block.
        unsafe {
            while *source != 0 {
                let mut length = 1;
                while *source.add(length) != 0 {
                    length += 1;
                }
                let entry = std::slice::from_raw_parts(source, length);
                let name = entry
                    .split(|&unit| unit == b'=' as u16)
                    .next()
                    .unwrap_or_default();
                let name = String::from_utf16_lossy(name).to_uppercase();
                if name != "TEMP" && name != "TMP" {
                    entries.push((name, entry.to_vec()));
                }
                source = source.add(length + 1);
            }
        }
        for name in ["TEMP", "TMP"] {
            entries.push((
                name.to_owned(),
                format!("{name}={temp}").encode_utf16().collect(),
            ));
        }
        entries.sort_by(|(left, _), (right, _)| left.cmp(right));
        let mut environment = Vec::new();
        for (_, entry) in entries {
            environment.extend(entry);
            environment.push(0);
        }
        environment.push(0);
        environment
    }
}

impl Drop for UserEnvironment {
    fn drop(&mut self) {
        use windows_sys::Win32::System::Environment::DestroyEnvironmentBlock;

        // SAFETY: Windows allocated the block and the child has its own copy after creation.
        unsafe { DestroyEnvironmentBlock(self.0) };
    }
}

impl<'a> RuntimeProfile<'a> {
    pub(super) fn register(
        operator: &'a LaunchIdentity,
        workspace_parent: &'a Path,
        container: &ContainerSid,
        sid_text: &str,
        digest: [u8; 32],
    ) -> Result<Self, Error> {
        let helper = std::env::current_exe()
            .map_err(Error::Windows)?
            .with_file_name("vault-profile-runtime.exe");
        let mut pin = pin_application_image(&helper, None).map_err(Error::Windows)?;
        if !pin.matches_digest(digest).map_err(Error::Windows)? {
            return Err(Error::RuntimeProfile("profile-helper-image", 0));
        }
        let helper_identity = pin.file_identity().map_err(Error::Windows)?;
        let mut profile = Self {
            operator,
            workspace_parent,
            helper: ProfileHelper {
                image: helper,
                identity: helper_identity,
                name: container.1.clone(),
            },
            _pin: pin,
            folder: null_mut(),
            registered: false,
        };
        // If creation times out, the job is killed before deletion is attempted.
        profile.registered = true;
        if let Err(error) = profile.run_helper("create", "profile-registration") {
            if matches!(&error, Error::RuntimeProfile("profile-registration", code) if *code == 0x8007_00b7_u32 as i32)
            {
                profile.registered = false;
            }
            return Err(error);
        }
        let sid_text: Vec<_> = sid_text.encode_utf16().chain([0]).collect();
        let status = operator
            .with_operator(|| {
                // SAFETY: The SID text is terminated and the output slot is writable.
                unsafe { GetAppContainerFolderPath(sid_text.as_ptr(), &mut profile.folder) }
            })
            .map_err(Error::Peer)?;
        if status != 0 || profile.folder.is_null() {
            return Err(Error::RuntimeProfile("profile-folder", status));
        }
        Ok(profile)
    }

    pub(super) fn remove_before_resume(mut self, process: BorrowedHandle<'_>) -> Result<(), Error> {
        let token = self.open_registered_token(process)?;
        self.run_helper("remove", "profile-removal")?;
        verify_removal(self.operator, self.folder, token.as_handle())?;
        self.registered = false;
        Ok(())
    }

    fn open_registered_token(&self, process: BorrowedHandle<'_>) -> Result<OwnedHandle, Error> {
        let token = self
            .operator
            .with_operator(|| open_process_token(process))
            .map_err(Error::Peer)??;
        require_registered_token(token)
    }

    #[cfg(test)]
    pub(super) fn retain_for_fixture(
        mut self,
        process: &OwnedHandle,
    ) -> Result<RetainedFixtureProfile, Error> {
        use windows_sys::Win32::System::WindowsProgramming::uaw_lstrlenW;

        let token = self.open_registered_token(process.as_handle())?;
        // SAFETY: the profile API returned this terminated UTF-16 path.
        let folder = unsafe {
            let length = uaw_lstrlenW(self.folder) as usize;
            std::slice::from_raw_parts(self.folder, length + 1).to_vec()
        };
        let retained = RetainedFixtureProfile {
            operator: self
                .operator
                .for_profile(self.operator.execution().profile)
                .map_err(|_| Error::InvalidInput)?,
            workspace_parent: self.workspace_parent.to_path_buf(),
            helper: self.helper.clone(),
            process: process.try_clone().map_err(Error::Windows)?,
            token,
            folder,
            registered: true,
        };
        self.registered = false;
        Ok(retained)
    }

    fn run_helper(&self, action: &str, stage: &'static str) -> Result<(), Error> {
        self.helper
            .run(self.operator, self.workspace_parent, action, stage)
    }
}

fn open_process_token(process: BorrowedHandle<'_>) -> Result<OwnedHandle, Error> {
    let mut token = null_mut();
    // SAFETY: The suspended child and writable output slot are live.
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
    // SAFETY: Windows transfers the token handle on success.
    Ok(unsafe { OwnedHandle::from_raw_handle(token) })
}

fn require_registered_token(token: OwnedHandle) -> Result<OwnedHandle, Error> {
    let before = registry_status(token.as_handle())?;
    if before != 0 {
        return Err(Error::RuntimeProfile(
            "profile-registry-verification",
            before,
        ));
    }
    Ok(token)
}

impl ProfileHelper {
    fn run(
        &self,
        operator: &LaunchIdentity,
        workspace_parent: &Path,
        action: &str,
        stage: &'static str,
    ) -> Result<(), Error> {
        let operator = operator
            .for_profile(operator.execution().profile)
            .map_err(|_| Error::InvalidInput)?;
        let child = SuspendedProcess::start_process(
            operator,
            &self.image,
            workspace_parent,
            LaunchPolicy {
                windows_system_environment: true,
                code: CodePolicy::NoDynamicCode,
                arguments: vec![action.to_owned(), self.name.clone()],
                verified_image: Some(self.identity),
                ..LaunchPolicy::default()
            },
            true,
            None,
            super::DesktopPlacement::Normal,
        )?;
        resume_thread(child.thread.as_handle())?;
        if !child.restricted.wait_for_exit(Duration::from_secs(5))? {
            return Err(Error::RuntimeProfile("profile-helper-timeout", 0));
        }
        let mut code = 0;
        // SAFETY: The helper's retained process handle and output slot are live.
        if unsafe { GetExitCodeProcess(child.restricted.process.as_raw_handle(), &mut code) } == 0 {
            return Err(last_error());
        }
        if code != 0 {
            return Err(Error::RuntimeProfile(stage, code as i32));
        }
        Ok(())
    }
}

#[cfg(test)]
impl RetainedFixtureProfile {
    pub(super) fn remove(&mut self) -> Result<(), Error> {
        use windows_sys::Win32::{
            Foundation::WAIT_OBJECT_0, System::Threading::WaitForSingleObject,
        };

        if !self.registered {
            return Ok(());
        }
        // SAFETY: The fixture retains the original process handle until cleanup.
        if unsafe { WaitForSingleObject(self.process.as_raw_handle(), 5000) } != WAIT_OBJECT_0 {
            return Err(Error::RuntimeProfile("fixture-worker-still-running", 0));
        }
        self.helper.run(
            &self.operator,
            &self.workspace_parent,
            "remove",
            "fixture-profile-removal",
        )?;
        verify_removal(&self.operator, self.folder.as_ptr(), self.token.as_handle())?;
        self.registered = false;
        Ok(())
    }
}

#[cfg(test)]
impl Drop for RetainedFixtureProfile {
    fn drop(&mut self) {
        if let Err(error) = self.remove() {
            eprintln!("Retained fixture profile cleanup failed: {error:?}");
        }
    }
}

impl Drop for RuntimeProfile<'_> {
    fn drop(&mut self) {
        if self.registered {
            let _ = self.run_helper("remove", "profile-removal");
        }
        // SAFETY: This pointer is null or was allocated by GetAppContainerFolderPath.
        unsafe { CoTaskMemFree(self.folder.cast()) };
    }
}

fn registry_status(token: BorrowedHandle<'_>) -> Result<i32, Error> {
    with_impersonation(token, || {
        let mut key = null_mut();
        // SAFETY: The output slot is writable and any returned handle is closed.
        let status = unsafe { GetAppContainerRegistryLocation(KEY_WRITE, &mut key) };
        if !key.is_null() {
            // SAFETY: Windows transferred ownership of this handle.
            unsafe { RegCloseKey(key) };
        }
        status
    })
    .map_err(Error::Peer)
}

fn verify_removal(
    operator: &LaunchIdentity,
    folder: *const u16,
    token: BorrowedHandle<'_>,
) -> Result<(), Error> {
    verify_folder_removed(
        operator
            .with_operator(|| folder_status(folder))
            .map_err(Error::Peer)?,
    )?;
    verify_registry_removed(token)
}

fn folder_status(folder: *const u16) -> Option<i32> {
    // SAFETY: The caller keeps the terminated profile path live throughout this call.
    if unsafe { GetFileAttributesW(folder) } == INVALID_FILE_ATTRIBUTES {
        io::Error::last_os_error().raw_os_error()
    } else {
        None
    }
}

fn verify_folder_removed(status: Option<i32>) -> Result<(), Error> {
    if !matches!(status, Some(code) if code == ERROR_FILE_NOT_FOUND as i32 || code == ERROR_PATH_NOT_FOUND as i32)
    {
        return Err(Error::RuntimeProfile(
            "profile-folder-removal",
            status.unwrap_or(0),
        ));
    }
    Ok(())
}

fn verify_registry_removed(token: BorrowedHandle<'_>) -> Result<(), Error> {
    let after = registry_status(token)?;
    if after != 0x8007_0002_u32 as i32 {
        return Err(Error::RuntimeProfile("profile-registry-removal", after));
    }
    Ok(())
}
