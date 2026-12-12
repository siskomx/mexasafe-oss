//! Console qualification of an AppContainer created by the signed-in VM user.

use std::ffi::OsStr;
use windows_sys::Win32::{
    Security::Isolation::{CreateAppContainerProfile, DeleteAppContainerProfile},
    System::Threading::{CREATE_NO_WINDOW, CreateProcessW},
};

use super::*;

pub(crate) struct ConsoleFixture {
    job: OwnedHandle,
    process: OwnedHandle,
    thread: OwnedHandle,
}

pub(crate) struct ConsoleContainer {
    sid: ContainerSid,
    owns_registration: bool,
}

#[derive(PartialEq, Eq)]
enum ConsoleControl {
    StrictContainer,
    ContainerDefaultObjects,
    JobOnly,
    OfflineVmJob,
}

impl ConsoleContainer {
    pub(crate) fn fresh() -> Self {
        let derived = ContainerSid::fresh().unwrap();
        let registered = Self::register(&derived.1);
        assert_eq!(registered.sid.bytes(), derived.bytes());
        registered
    }

    pub(crate) fn register(profile_name: &str) -> Self {
        let name: Vec<_> = profile_name.encode_utf16().chain([0]).collect();
        let mut sid = null_mut();
        // SAFETY: Name and labels are terminated. No capabilities are granted.
        let result = unsafe {
            CreateAppContainerProfile(
                name.as_ptr(),
                windows_sys::core::w!("Mexasafe VM fixture"),
                windows_sys::core::w!("Disposable console qualification"),
                null(),
                0,
                &mut sid,
            )
        };
        assert_eq!(result, 0, "CreateAppContainerProfile {result:#x}");
        assert!(!sid.is_null());
        Self {
            sid: ContainerSid(sid, profile_name.to_owned()),
            owns_registration: true,
        }
    }

    /// The VM provisioner seeded this disposable profile before mounting the encrypted hive.
    pub(crate) fn existing_fixture(profile_name: String) -> Self {
        let suffix = profile_name
            .strip_prefix("Mexasafe.DedicatedProbe.")
            .unwrap();
        assert!(suffix.len() == 32 && suffix.bytes().all(|byte| byte.is_ascii_hexdigit()));
        let fixture = Self {
            sid: ContainerSid::derive(profile_name).unwrap(),
            owns_registration: false,
        };
        let sid: Vec<_> = fixture.sid().encode_utf16().chain([0]).collect();
        let mut folder = null_mut();
        // SAFETY: The terminated SID text and output slot remain live.
        let status = unsafe {
            windows_sys::Win32::Security::Isolation::GetAppContainerFolderPath(
                sid.as_ptr(),
                &mut folder,
            )
        };
        // SAFETY: The API uses the COM task allocator for the returned path.
        unsafe { windows_sys::Win32::System::Com::CoTaskMemFree(folder.cast()) };
        assert_eq!(status, 0, "the dedicated VM AppContainer is not registered");
        fixture
    }

    pub(crate) fn sid(&self) -> String {
        windows::native_sid_text(self.sid.bytes()).unwrap()
    }

    pub(crate) fn sid_bytes(&self) -> &[u8] {
        self.sid.bytes()
    }

    pub(crate) fn launch(&self, image: &Path, command: &OsStr) -> ConsoleFixture {
        self.launch_with_startup(image, command, None)
    }

    pub(crate) fn launch_with_startup(
        &self,
        image: &Path,
        command: &OsStr,
        startup_directory: Option<&Path>,
    ) -> ConsoleFixture {
        self.launch_control(
            image,
            command,
            startup_directory,
            None,
            ConsoleControl::StrictContainer,
        )
    }

    pub(crate) fn launch_in_working_directory(
        &self,
        image: &Path,
        command: &OsStr,
        directory: &Path,
    ) -> ConsoleFixture {
        self.launch_control(
            image,
            command,
            None,
            Some(directory),
            ConsoleControl::StrictContainer,
        )
    }

    /// A native NTFS comparison with the same job and child policy, independent of vault delivery.
    pub(crate) fn launch_job_only_control(&self, image: &Path, command: &OsStr) -> ConsoleFixture {
        self.launch_control(image, command, None, None, ConsoleControl::JobOnly)
    }

    #[cfg(feature = "dokany-pilot")]
    pub(crate) fn launch_offline_vm_job(&self, image: &Path, command: &OsStr) -> ConsoleFixture {
        self.launch_control(image, command, None, None, ConsoleControl::OfflineVmJob)
    }

    /// Separates process-object access descriptors from the AppContainer token in native controls.
    pub(crate) fn launch_container_default_objects_control(
        &self,
        image: &Path,
        command: &OsStr,
    ) -> ConsoleFixture {
        self.launch_control(
            image,
            command,
            None,
            None,
            ConsoleControl::ContainerDefaultObjects,
        )
    }

    fn launch_control(
        &self,
        image: &Path,
        command: &OsStr,
        startup_directory: Option<&Path>,
        working_directory: Option<&Path>,
        control: ConsoleControl,
    ) -> ConsoleFixture {
        let app_container = matches!(
            control,
            ConsoleControl::StrictContainer | ConsoleControl::ContainerDefaultObjects
        );
        let strict_objects = matches!(
            control,
            ConsoleControl::StrictContainer | ConsoleControl::OfflineVmJob
        );
        let program = local_path(image).unwrap();
        let mut command: Vec<_> = command.encode_wide().chain([0]).collect();
        let job = private_job(false).unwrap();
        let jobs = [job.as_raw_handle()];
        let capabilities = SECURITY_CAPABILITIES {
            AppContainerSid: self.sid.0,
            ..SECURITY_CAPABILITIES::default()
        };
        // In the same-user VM fixture, Owner Rights suppresses implicit WRITE_DAC.
        // The worker's own package can use its process objects during startup.
        let package = self.sid();
        let process_descriptor = Descriptor::parse(&format!(
            "D:P(A;;GA;;;SY)(A;;GA;;;{package})(A;;RC;;;OW)(A;;0x00101000;;;WD)"
        ))
        .unwrap();
        let thread_descriptor =
            Descriptor::parse(&format!("D:P(A;;GA;;;SY)(A;;GA;;;{package})(A;;RC;;;OW)")).unwrap();
        let process_security = process_descriptor.attributes();
        let thread_security = thread_descriptor.attributes();
        let child_policy = PROCESS_CREATION_CHILD_PROCESS_RESTRICTED;
        let use_image_mitigations = control == ConsoleControl::OfflineVmJob;
        let mut attributes =
            Attributes::new(2 + u32::from(app_container) + u32::from(use_image_mitigations))
                .unwrap();
        let mut startup = STARTUPINFOEXW::default();
        let mut info = PROCESS_INFORMATION::default();
        let directory =
            local_path(working_directory.unwrap_or_else(|| image.parent().unwrap())).unwrap();
        let environment = startup_directory.map(|startup| {
            // Windows uses the signed-in profile variables while it creates
            // an AppContainer. Preserve the rest of the console environment.
            let mut variables = std::collections::BTreeMap::new();
            for (key, value) in std::env::vars_os() {
                let key = key.to_string_lossy().to_ascii_uppercase();
                variables.insert(key, value);
            }
            for (key, relative) in [
                ("APPDATA", r"AppData\Roaming"),
                ("LOCALAPPDATA", r"AppData\Local"),
                ("TEMP", r"AppData\Local\Temp"),
                ("TMP", r"AppData\Local\Temp"),
                ("USERPROFILE", ""),
            ] {
                let path = if relative.is_empty() {
                    startup.to_path_buf()
                } else {
                    startup.join(relative)
                };
                variables.insert(key.to_owned(), path.into_os_string());
            }
            let mut block = Vec::new();
            for (key, value) in variables {
                block.extend(key.encode_utf16());
                block.push(b'=' as u16);
                block.extend(value.encode_wide());
                block.push(0);
            }
            block.push(0);
            block
        });
        let environment_ptr = environment
            .as_ref()
            .map_or(null(), |block| block.as_ptr().cast());
        let mut desktop: Vec<_> = "winsta0\\default\0".encode_utf16().collect();
        // SAFETY: All attributes and buffers are live through process creation.
        // The process starts suspended and joins the private job at creation.
        let created = unsafe {
            attributes
                .set(PROC_THREAD_ATTRIBUTE_JOB_LIST, &jobs)
                .unwrap();
            if app_container {
                attributes
                    .set(PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, &capabilities)
                    .unwrap();
            }
            attributes
                .set(PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY, &child_policy)
                .unwrap();
            if use_image_mitigations {
                attributes
                    .set(
                        PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY,
                        &IMAGE_LOAD_MITIGATIONS,
                    )
                    .unwrap();
            }
            startup.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
            startup.StartupInfo.lpDesktop = desktop.as_mut_ptr();
            startup.lpAttributeList = attributes.as_raw();
            CreateProcessW(
                program.as_ptr(),
                command.as_mut_ptr(),
                if strict_objects {
                    &process_security
                } else {
                    null()
                },
                if strict_objects {
                    &thread_security
                } else {
                    null()
                },
                0,
                CREATE_SUSPENDED
                    | EXTENDED_STARTUPINFO_PRESENT
                    | CREATE_NO_WINDOW
                    | CREATE_UNICODE_ENVIRONMENT,
                environment_ptr,
                directory.as_ptr(),
                &startup.StartupInfo,
                &mut info,
            )
        };
        assert_ne!(created, 0, "{}", io::Error::last_os_error());
        // SAFETY: Windows transferred ownership of both handles.
        let process = unsafe { OwnedHandle::from_raw_handle(info.hProcess) };
        let thread = unsafe { OwnedHandle::from_raw_handle(info.hThread) };
        set_job_ui_restrictions(job.as_handle()).unwrap();
        let fixture = ConsoleFixture {
            job,
            process,
            thread,
        };
        require_child_process_policy(fixture.process.as_handle(), false).unwrap();
        if use_image_mitigations {
            require_image_load_policy(fixture.process.as_handle()).unwrap();
        }
        fixture
    }
}

impl Drop for ConsoleContainer {
    fn drop(&mut self) {
        if !self.owns_registration {
            return;
        }
        let name: Vec<_> = self.sid.1.encode_utf16().chain([0]).collect();
        // SAFETY: This is the terminated name of the disposable profile we created.
        let status = unsafe { DeleteAppContainerProfile(name.as_ptr()) };
        if status < 0 {
            eprintln!("DeleteAppContainerProfile failed: {status:#x}");
        }
    }
}

impl ConsoleFixture {
    pub(crate) fn process(&self) -> &OwnedHandle {
        &self.process
    }

    pub(crate) fn resume(&self) {
        // SAFETY: This is the live worker's suspended main thread.
        assert_eq!(unsafe { ResumeThread(self.thread.as_raw_handle()) }, 1);
    }

    pub(crate) fn exited(&self) -> bool {
        // SAFETY: The process remains live as a Windows object while this handle is owned.
        unsafe { WaitForSingleObject(self.process.as_raw_handle(), 0) == WAIT_OBJECT_0 }
    }

    pub(crate) fn exit_code(&self) -> u32 {
        let mut code = 0;
        // SAFETY: This is the retained process handle and code is writable.
        let ok = unsafe {
            windows_sys::Win32::System::Threading::GetExitCodeProcess(
                self.process.as_raw_handle(),
                &mut code,
            )
        };
        assert_ne!(ok, 0, "{}", io::Error::last_os_error());
        code
    }

    pub(crate) fn terminate_and_verify_empty(&self) {
        let mut accounting = JOBOBJECT_BASIC_ACCOUNTING_INFORMATION::default();
        // SAFETY: Handles and the writable accounting structure stay live.
        unsafe {
            assert_ne!(TerminateJobObject(self.job.as_raw_handle(), 1), 0);
            assert_eq!(
                WaitForSingleObject(self.process.as_raw_handle(), 5000),
                WAIT_OBJECT_0
            );
            assert_ne!(
                QueryInformationJobObject(
                    self.job.as_raw_handle(),
                    JobObjectBasicAccountingInformation,
                    (&raw mut accounting).cast(),
                    size_of::<JOBOBJECT_BASIC_ACCOUNTING_INFORMATION>() as u32,
                    null_mut(),
                ),
                0
            );
        }
        assert_eq!(accounting.ActiveProcesses, 0);
    }
}

impl Drop for ConsoleFixture {
    fn drop(&mut self) {
        if !self.exited() {
            // SAFETY: Both handles are owned by the fixture. Closing the job
            // will also terminate the worker if the explicit request fails.
            unsafe {
                TerminateJobObject(self.job.as_raw_handle(), 1);
                WaitForSingleObject(self.process.as_raw_handle(), 5000);
            }
        }
    }
}
