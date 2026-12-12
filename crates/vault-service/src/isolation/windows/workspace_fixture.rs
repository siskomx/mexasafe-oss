//! Native qualification of read-only named paths using synthetic bytes.

use std::{
    fs::{self, File, OpenOptions},
    io::{self, Write},
    os::windows::{
        fs::OpenOptionsExt,
        io::{AsHandle, FromRawHandle},
    },
    path::{Path, PathBuf},
    ptr::null_mut,
};

use vault_protocol::SessionId;
use windows_sys::Win32::{
    Foundation::INVALID_HANDLE_VALUE,
    Storage::FileSystem::{
        CREATE_NEW, CreateDirectoryW, CreateFileW, DELETE, FILE_ALL_ACCESS,
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_EXECUTE, FILE_GENERIC_READ, FILE_WRITE_DATA,
        WRITE_DAC,
    },
};

use super::{LaunchIdentity, SuspendedProcess, windows};
use crate::windows_security::{
    Descriptor, create_service_directory, open_checked_directory, pin_service_directory,
    wide_local_path,
};

const TEST_BYTES: &[u8] = b"Mexasafe synthetic named workspace\n";

#[cfg(all(feature = "dokany-pilot", mexasafe_native_workspace))]
#[test]
#[ignore = "requires the activated Office VM, LocalSystem, and a disposable NTFS directory"]
fn contained_word_opens_ntfs_control() {
    use std::{os::windows::io::AsRawHandle, time::Duration};
    use windows_sys::Win32::{
        Security::{DACL_SECURITY_INFORMATION, SetFileSecurityW},
        System::Threading::GetProcessId,
    };

    use super::{LaunchPolicy, resume_thread};
    use crate::installed_policy::AppIsolation;

    // ADR 0776: retain the Contained launcher and normal TEMP while changing only the document provider.
    let owner = windows::service_user_sid().unwrap();
    assert_eq!(owner, "S-1-5-18");
    let parent = PathBuf::from(std::env::var_os("MEXASAFE_WINFSP_FIXTURE_MOUNT_PARENT").unwrap());
    let _parent = crate::windows_security::pin_workspace_mount_directory(&parent, &owner).unwrap();
    let root = parent.join("word-ntfs-control");
    drop(create_service_directory(&root, &owner).unwrap());
    let scratch = Scratch(root);
    let runtime = scratch.0.join("runtime");
    drop(create_service_directory(&runtime, &owner).unwrap());
    let storage = scratch.0.join("documents");
    drop(create_service_directory(&storage, &owner).unwrap());
    let launch = LaunchIdentity::active_console_fixture().unwrap();
    let user = launch.user_sid();
    for (directory, access) in [(&scratch.0, "0x001000a0"), (&storage, "0x1301bf")] {
        let acl = Descriptor::parse(&format!("D:P(A;OICI;FA;;;SY)(A;;{access};;;{user})")).unwrap();
        let path = wide_local_path(directory).unwrap();
        // SAFETY: the terminated path and its descriptor remain live through the call.
        assert_ne!(
            unsafe { SetFileSecurityW(path.as_ptr(), DACL_SECURITY_INFORMATION, acl.as_raw()) },
            0,
            "{}",
            io::Error::last_os_error()
        );
    }
    let document = storage.join("Sample report.docx");
    let original =
        fs::read(std::env::var_os("MEXASAFE_WINFSP_SYNTHETIC_DOCUMENT").unwrap()).unwrap();
    assert!(original.starts_with(b"PK\x03\x04") && original.len() < 1_048_576);
    let acl = Descriptor::parse(&format!("O:SYD:P(A;;FA;;;SY)(A;;0x1301bf;;;{user})")).unwrap();
    write_synthetic_file(&document, &acl, &original);
    let executable = PathBuf::from(std::env::var_os("ProgramFiles").unwrap())
        .join(r"Microsoft Office\root\Office16\WINWORD.EXE");
    let child = SuspendedProcess::start_with_policy(
        launch,
        &executable,
        &runtime,
        LaunchPolicy {
            isolation: AppIsolation::Contained,
            use_interactive_launch_context: true,
            arguments: vec!["/n".to_owned(), document.to_str().unwrap().to_owned()],
            ..LaunchPolicy::default()
        },
    )
    .unwrap();
    let process = child.restricted.process.as_handle();
    windows::with_fixture_process_token(process, || {
        assert_eq!(fs::read(&document).unwrap(), original);
        drop(OpenOptions::new().write(true).open(&document).unwrap());
    })
    .unwrap();
    // SAFETY: the launcher retains the original process object.
    let pid = unsafe { GetProcessId(process.as_raw_handle()) };
    assert_ne!(pid, 0);
    fs::write(
        std::env::var_os("MEXASAFE_DOKANY_OFFICE_FIXTURE_PID").unwrap(),
        pid.to_string(),
    )
    .unwrap();
    resume_thread(child.thread.as_handle()).unwrap();
    assert!(
        !child
            .restricted
            .wait_for_exit(Duration::from_secs(19))
            .unwrap(),
        "Word must remain available for the edit-mode observation"
    );
    child.restricted.request_termination().unwrap();
    assert!(
        child
            .restricted
            .wait_for_exit(Duration::from_secs(5))
            .unwrap()
    );
}

#[cfg(all(feature = "dokany-pilot", mexasafe_native_workspace))]
#[test]
#[ignore = "requires the installed Excel app, a disposable Windows console, and LocalSystem"]
fn isolated_excel_saves_ntfs_startup_control() {
    use std::{
        os::windows::io::AsRawHandle,
        time::{Duration, Instant},
    };
    use windows_sys::Win32::{
        Security::{DACL_SECURITY_INFORMATION, LABEL_SECURITY_INFORMATION, SetFileSecurityW},
        System::Threading::GetProcessId,
    };

    use super::{LaunchPolicy, resume_thread};

    let owner = windows::service_user_sid().unwrap();
    assert_eq!(owner, "S-1-5-18");
    let parent = PathBuf::from(
        std::env::var_os("MEXASAFE_WINFSP_FIXTURE_MOUNT_PARENT")
            .expect("disposable control parent"),
    );
    let _parent = crate::windows_security::pin_workspace_mount_directory(&parent, &owner).unwrap();
    let control_root = parent.join("ntfs-control");
    drop(create_service_directory(&control_root, &owner).unwrap());
    let scratch = Scratch(control_root);
    let runtime = scratch.0.join("runtime");
    drop(create_service_directory(&runtime, &owner).unwrap());
    let storage = scratch.0.join("documents");
    drop(create_service_directory(&storage, &owner).unwrap());
    let document = storage.join("Sample workbook.xlsx");
    let original =
        fs::read(std::env::var_os("MEXASAFE_WINFSP_SYNTHETIC_WORKBOOK").unwrap()).unwrap();
    assert!(original.starts_with(b"PK\x03\x04") && original.len() < 1_048_576);
    let executable = PathBuf::from(std::env::var_os("ProgramFiles").unwrap())
        .join(r"Microsoft Office\root\Office16\EXCEL.EXE");
    let warm_target = std::env::var_os("MEXASAFE_OFFICE_WARM_OPEN_TARGET");
    let mut arguments = vec!["/x".into()];
    if warm_target.is_none() {
        arguments.push(document.to_str().unwrap().to_owned());
    }
    let mut child = SuspendedProcess::start_with_policy(
        LaunchIdentity::active_console_fixture().unwrap(),
        &executable,
        &runtime,
        LaunchPolicy {
            use_interactive_launch_context: true,
            windows_system_environment: true,
            workspace_temp_root: Some(storage.to_str().unwrap().to_owned()),
            arguments,
            ..LaunchPolicy::default()
        },
    )
    .unwrap();
    let sid = windows::native_sid_text(child.container_sid.as_deref().unwrap()).unwrap();
    let user = child.launch.user_sid();
    // AppContainer checks both principals. These files contain only disposable test data.
    let traversal = Descriptor::parse(&format!(
        "D:P(A;OICI;FA;;;SY)(A;;0x001000a0;;;{user})(A;;0x001000a0;;;{sid})"
    ))
    .unwrap();
    let root = wide_local_path(&scratch.0).unwrap();
    // SAFETY: The path and descriptor are live for the call.
    assert_ne!(
        unsafe { SetFileSecurityW(root.as_ptr(), DACL_SECURITY_INFORMATION, traversal.as_raw()) },
        0,
        "{}",
        io::Error::last_os_error()
    );
    let acl = Descriptor::parse(&format!(
        "D:P(A;OICI;FA;;;SY)(A;OICI;0x1301bf;;;{user})(A;OICI;0x1301bf;;;{sid})S:(ML;OICI;NW;;;LW)"
    ))
    .unwrap();
    let path = wide_local_path(&storage).unwrap();
    // SAFETY: The terminated path and descriptor are live for the call.
    assert_ne!(
        unsafe {
            SetFileSecurityW(
                path.as_ptr(),
                DACL_SECURITY_INFORMATION | LABEL_SECURITY_INFORMATION,
                acl.as_raw(),
            )
        },
        0,
        "{}",
        io::Error::last_os_error()
    );
    let file_acl = Descriptor::parse(&format!(
        "O:SYD:P(A;;FA;;;SY)(A;;0x1301bf;;;{user})(A;;0x1301bf;;;{sid})S:(ML;;NW;;;LW)"
    ))
    .unwrap();
    write_synthetic_file(&document, &file_acl, &original);
    let process = child.restricted.process.as_handle();
    windows::with_fixture_process_token(process, || {
        assert_eq!(
            fs::read(&document).expect("the exact package can read its NTFS input"),
            original
        );
        drop(
            OpenOptions::new()
                .write(true)
                .open(&document)
                .expect("the exact package can write its NTFS input"),
        );
    })
    .unwrap();
    // SAFETY: The fixture owns the original process handle for the private job.
    let id = unsafe { GetProcessId(process.as_raw_handle()) };
    assert_ne!(id, 0);
    if let Some(path) = warm_target {
        fs::write(path, document.to_str().unwrap()).unwrap();
    }
    fs::write(
        std::env::var_os("MEXASAFE_DOKANY_OFFICE_FIXTURE_PID").unwrap(),
        id.to_string(),
    )
    .unwrap();
    resume_thread(child.thread.as_handle()).unwrap();
    let observe_only = std::env::var_os("MEXASAFE_OFFICE_FIXTURE_OBSERVE_ONLY").is_some();
    let deadline = Instant::now() + Duration::from_secs(if observe_only { 17 } else { 28 });
    let edited = loop {
        if let Ok(bytes) = fs::read(&document)
            && bytes.starts_with(b"PK\x03\x04")
            && bytes != original
            && bytes
                .windows(4)
                .rev()
                .take(65_557)
                .any(|tag| tag == b"PK\x05\x06")
        {
            break Some(bytes);
        }
        if child.restricted.has_exited().unwrap() || Instant::now() >= deadline {
            break None;
        }
        std::thread::sleep(Duration::from_millis(100));
    };
    child.restricted.request_termination().unwrap();
    assert!(
        child
            .restricted
            .wait_for_exit(Duration::from_secs(5))
            .unwrap()
    );
    assert!(child.restricted.job_has_exited().unwrap());
    if let Some(profile) = &mut child.restricted._fixture_profile {
        profile
            .remove()
            .expect("remove and verify the retained startup profile after the job stops");
        eprintln!(
            "Removed the retained startup profile and verified its folder and registry cleanup"
        );
    }
    drop(child);
    if observe_only {
        assert!(edited.is_none());
        eprintln!("Closed the blank Excel job after observing startup");
        return;
    }
    let edited = edited.expect("Excel must save an edited copy in the private NTFS control");
    fs::write(
        std::env::var_os("MEXASAFE_DOKANY_SYNTHETIC_SAVED_OUTPUT").unwrap(),
        edited,
    )
    .unwrap();
}

#[test]
#[ignore = "requires a disposable Windows console, LocalSystem, and a fixed NTFS volume"]
fn named_workspace_allows_only_the_bound_read_only_app() {
    let owner = windows::service_user_sid().unwrap();
    assert_eq!(owner, "S-1-5-18", "run the fixture as LocalSystem");
    let root = PathBuf::from(
        std::env::var_os("MEXASAFE_NAMED_WORKSPACE_ROOT")
            .expect("set MEXASAFE_NAMED_WORKSPACE_ROOT to a service-owned test directory"),
    );
    let _root = pin_service_directory(&root, &owner).unwrap();
    let mut nonce = [0; 16];
    getrandom::fill(&mut nonce).unwrap();
    let scratch = Scratch(root.join(format!("named-probe-{:032x}", u128::from_le_bytes(nonce))));
    let _scratch = create_service_directory(&scratch.0, &owner).unwrap();

    let executable = std::env::current_exe().unwrap();
    let launch = LaunchIdentity::active_console_fixture().unwrap();
    let child = SuspendedProcess::start(launch, &executable, &scratch.0).unwrap();
    let other = SuspendedProcess::start(
        LaunchIdentity::active_console_fixture().unwrap(),
        &executable,
        &scratch.0,
    )
    .unwrap();
    let _approved_peer = child.pin_peer().unwrap();
    let _other_peer = other.pin_peer().unwrap();
    assert_eq!(child.launch.user_sid(), other.launch.user_sid());
    assert_ne!(child.container_sid, other.container_sid);
    let session = SessionId([1; 16]);
    let bound = child.bind_workspace_peer(session).unwrap();
    let approved_process = child.restricted.process.as_handle();
    let other_process = other.restricted.process.as_handle();
    let approved_token = windows::fixture_process_token(approved_process).unwrap();
    let other_token = windows::fixture_process_token(other_process).unwrap();
    assert_eq!(
        bound
            .identify_request(session, approved_process, approved_token.as_handle())
            .unwrap(),
        child.launch.execution()
    );
    for (claimed_session, process, effective_token) in [
        (
            SessionId([2; 16]),
            approved_process,
            approved_token.as_handle(),
        ),
        (session, other_process, approved_token.as_handle()),
        (session, approved_process, other_token.as_handle()),
        (session, approved_process, child.launch.token()),
    ] {
        assert!(
            bound
                .identify_request(claimed_session, process, effective_token)
                .is_err()
        );
    }
    let sid = windows::native_sid_text(child.container_sid.as_deref().unwrap()).unwrap();

    let workspace = scratch.0.join("named");
    let directory_acl =
        readonly_descriptor(&sid, FILE_GENERIC_READ | FILE_GENERIC_EXECUTE).unwrap();
    let path = wide_local_path(&workspace).unwrap();
    let attributes = directory_acl.attributes();
    // SAFETY: the terminated path and descriptor stay live. Creation fails
    // if the fresh leaf already exists.
    assert_ne!(unsafe { CreateDirectoryW(path.as_ptr(), &attributes) }, 0);
    let _workspace = open_checked_directory(&workspace, &directory_acl).unwrap();
    let document = workspace.join("extensionless");
    write_synthetic_file(
        &document,
        &readonly_descriptor(&sid, FILE_GENERIC_READ).unwrap(),
        TEST_BYTES,
    );
    assert_eq!(fs::read(&document).unwrap().as_slice(), TEST_BYTES);

    child
        .launch
        .with_operator(|| {
            require_denied(fs::read_dir(&workspace), "ordinary listing");
            require_denied(fs::read(&document), "ordinary known-path read");
            require_denied(open_with(&document, WRITE_DAC), "ordinary DACL change");
        })
        .unwrap();
    windows::with_fixture_process_token(other.restricted.process.as_handle(), || {
        require_denied(fs::read(&document), "different package known-path read");
    })
    .unwrap();
    windows::with_fixture_process_token(child.restricted.process.as_handle(), || {
        assert_eq!(fs::read(&document).unwrap().as_slice(), TEST_BYTES);
        require_denied(open_with(&document, FILE_WRITE_DATA), "approved app write");
        require_denied(open_with(&document, DELETE), "approved app delete");
        require_denied(open_with(&document, WRITE_DAC), "approved app DACL change");
        require_denied(
            OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(workspace.join("sibling")),
            "approved app sibling creation",
        );
    })
    .unwrap();
}

fn readonly_descriptor(container: &str, access: u32) -> io::Result<Descriptor> {
    Descriptor::parse(&format!(
        "O:SYD:P(A;;{FILE_ALL_ACCESS:#010x};;;SY)(A;;{access:#010x};;;{container})"
    ))
}

fn write_synthetic_file(path: &Path, descriptor: &Descriptor, contents: &[u8]) {
    let path = wide_local_path(path).unwrap();
    let attributes = descriptor.attributes();
    // SAFETY: the buffers stay live for exclusive, non-inheritable creation.
    let raw = unsafe {
        CreateFileW(
            path.as_ptr(),
            FILE_ALL_ACCESS,
            0,
            &attributes,
            CREATE_NEW,
            FILE_FLAG_OPEN_REPARSE_POINT,
            null_mut(),
        )
    };
    assert_ne!(raw, INVALID_HANDLE_VALUE);
    // SAFETY: successful creation transfers this file handle to the fixture.
    let mut file = unsafe { File::from_raw_handle(raw) };
    assert!(descriptor.matches_file(file.as_handle(), 0).unwrap());
    file.write_all(contents).unwrap();
    file.sync_all().unwrap();
}

fn open_with(path: &Path, access: u32) -> io::Result<File> {
    OpenOptions::new()
        .access_mode(access)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
}

fn require_denied<T>(result: io::Result<T>, operation: &str) {
    assert!(
        matches!(result, Err(ref error) if error.kind() == io::ErrorKind::PermissionDenied),
        "{operation} did not return access denied"
    );
}

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
