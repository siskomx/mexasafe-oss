//! Dokany containment qualification with a disposable, capability-free AppContainer.

use std::{ffi::OsStr, io};
use windows_sys::Win32::{
    Foundation::{ERROR_ACCESS_DENIED, ERROR_NOT_SUPPORTED, ERROR_SHARING_VIOLATION, HWND, LPARAM},
    Storage::FileSystem::CreateDirectoryW,
    System::Threading::{GetProcessId, OpenProcess, PROCESS_DUP_HANDLE, PROCESS_VM_READ},
    UI::WindowsAndMessaging::{
        EnumChildWindows, EnumWindows, GetClassNameW, GetWindowTextW, GetWindowThreadProcessId,
        IsWindowVisible,
    },
};

use super::*;
use crate::isolation::windows::console_fixture::{ConsoleContainer, ConsoleFixture};

const NAME: &str = "disposable.bin";
const ORIGINAL: &[u8] = b"original synthetic content";
const SAVED: &[u8] = b"protected synthetic save";

#[test]
#[ignore = "requires signed Dokany and an interactive Windows VM"]
fn dokany_broker_lifecycle_releases_clean_slot_after_software_key_revocation() {
    use crate::{
        documents::endpoint::workspace::windows::lifecycle::AttachedWorkspace,
        installed_policy::WorkspaceBackend,
    };

    const STREAM_LIMIT: u32 = 8192;
    let scratch = Scratch::create();
    let app = ConsoleContainer::fresh();
    let user = service_user_sid().unwrap();
    let markers = scratch.0.join("markers");
    create_observation_directory(&markers, &user, &app.sid());
    let slot = scratch.0.join("mount");
    drop(create_service_directory(&slot, &user).unwrap());
    let pool = WorkspacePool::from_installed([(
        slot.to_str().unwrap().to_owned(),
        WorkspaceBackend::Dokany,
    )]);
    let lease = pool.acquire_with_scratch(&scratch.0, 0, None).unwrap();
    assert!(pool.acquire_with_scratch(&scratch.0, 0, None).is_err());
    let path = lease.document_path(NAME).unwrap();
    let executable = PathBuf::from(
        std::env::var_os("MEXASAFE_DOKANY_FIXTURE_WORKER").expect("disposable native worker path"),
    );
    assert!(
        Command::new(&executable)
            .arg("--try-noop-child")
            .status()
            .unwrap()
            .success(),
        "the standard account must be able to launch the harmless child outside the job"
    );
    let command = format!(
        "\"{}\" \"{}\" \"{}\" --try-noop-child",
        executable.display(),
        path.display(),
        markers.display()
    );
    let child = app.launch(&executable, OsStr::new(&command));
    let peer = pin_console_peer(&child);
    let (authority, document, old_head, mut authenticator) =
        software_approved_workspace(&scratch, peer.live_execution().unwrap(), NAME, ORIGINAL);
    let store = Store::open(&scratch.0.join("sealed.db"), document.storage.scope()).unwrap();
    let key = Arc::clone(&document.key);
    let workspace = WindowsWorkspace::new(
        WorkspacePeer::winfsp_fixture(document.target().session, peer),
        document,
        INITIAL,
        u64::from(STREAM_LIMIT),
        edit_workspace_budget(STREAM_LIMIT, true),
    )
    .unwrap();
    let mut provider = AttachedWorkspace::start(
        Arc::clone(&authority),
        workspace,
        lease,
        5_000,
        (Some(app.sid_bytes()), &user), // ADR 0776: the strict fixture supplies its package SID.
    )
    .unwrap();
    assert!(!provider.worker_finished());
    child.resume();
    assert_eq!(worker_result(&child, &markers, "holding"), "mapped");
    assert_eq!(
        worker_result(&child, &markers, "child-status"),
        windows_sys::Win32::Foundation::ERROR_CHILD_PROCESS_BLOCKED.to_string()
    );
    let saved = store.head(&key).unwrap().unwrap();
    assert_ne!(saved, old_head);
    authenticator.disconnect(&authority);
    provider.begin_shutdown();
    assert!(provider.worker_finished());
    fs::write(markers.join("revoked"), b"").unwrap();
    assert!(matches!(
        worker_result(&child, &markers, "result").as_str(),
        "save-denied" | "save-denied;cached-page-readable"
    ));
    child.terminate_and_verify_empty();
    provider.shutdown().unwrap();
    assert!(pool.acquire_with_scratch(&scratch.0, 0, None).is_err());
    drop(provider);
    let lease = pool.acquire_with_scratch(&scratch.0, 0, None).unwrap();
    assert_eq!(lease.document_path(NAME).unwrap(), path);
    assert_eq!(store.head(&key).unwrap(), Some(saved));
    let entries = store.read_directory(&key, saved.root).unwrap();
    let mut bytes = Vec::new();
    store
        .read_object(&key, &entries[0].target, &mut bytes)
        .unwrap();
    assert_eq!(bytes, SAVED);
}

#[test]
#[ignore = "requires signed Dokany and an interactive Windows VM"]
fn dokany_mapping_stays_inside_revoked_app_job() {
    qualify_dokany_mapping_containment(false, false);
}

#[test]
#[ignore = "requires signed Dokany and an interactive Windows VM"]
fn dokany_mapping_stays_inside_revoked_app_job_on_directory_mount() {
    qualify_dokany_mapping_containment(true, false);
}

#[test]
#[ignore = "requires signed Dokany and an interactive Windows VM"]
fn dokany_relative_read_from_working_directory_selected_before_mount() {
    qualify_dokany_mapping_containment(true, true);
}

fn qualify_dokany_mapping_containment(directory_mount: bool, use_mount_as_working_directory: bool) {
    const STREAM_LIMIT: u32 = 8192;
    let scratch = Scratch::create();
    let app = ConsoleContainer::fresh();
    let user = service_user_sid().unwrap();
    let package = app.sid();
    let markers = scratch.0.join("markers");
    create_observation_directory(&markers, &user, &package);
    if use_mount_as_working_directory {
        fs::write(markers.join("execute-control.bin"), ORIGINAL).unwrap();
    }
    let mount_path = if directory_mount {
        let path = scratch.0.join("mount");
        create_fixture_directory(
            &path,
            &format!("D:P(A;;FA;;;{user})(A;;0x1200a9;;;{package})"),
        );
        path
    } else {
        super::super::dokany::unused_drive()
    };
    let protected = mount_path.join(NAME);
    let executable = PathBuf::from(
        std::env::var_os("MEXASAFE_DOKANY_FIXTURE_WORKER").expect("disposable native worker path"),
    );
    let mut command = format!(
        "\"{}\" \"{}\" \"{}\"",
        executable.display(),
        protected.display(),
        markers.display()
    );
    let child = if use_mount_as_working_directory {
        command.push_str(" --check-relative-read");
        app.launch_in_working_directory(&executable, OsStr::new(&command), &mount_path)
    } else {
        app.launch(&executable, OsStr::new(&command))
    };
    let peer = pin_console_peer(&child);
    let (authority, document, old_head, mut authenticator) =
        software_approved_workspace(&scratch, peer.live_execution().unwrap(), NAME, ORIGINAL);
    let workspace = WindowsWorkspace::new(
        WorkspacePeer::winfsp_fixture(document.target().session, peer),
        document,
        INITIAL,
        u64::from(STREAM_LIMIT),
        edit_workspace_budget(STREAM_LIMIT, true),
    )
    .unwrap();
    let descriptor = volume_descriptor(&user, &package);
    let mount = super::super::dokany::Mount::start(
        &mount_path,
        &descriptor,
        WinFspWorkspace::new(Arc::clone(&authority), workspace),
    )
    .unwrap();
    child.resume();
    assert_eq!(worker_result(&child, &markers, "holding"), "mapped");
    if use_mount_as_working_directory {
        assert_eq!(
            worker_result(&child, &markers, "relative-read-status"),
            "0",
            "the exact mounted bytes must be readable relative to the working directory"
        );
        let status = worker_result(&child, &markers, "execution-status");
        let (ordinary_open, rest) = status.split_once(',').unwrap();
        let (ordinary_mapping, mounted) = rest.split_once(',').unwrap();
        let (mounted_open, mounted_mapping) = mounted.split_once(',').unwrap();
        eprintln!(
            "Executable access: NTFS open {ordinary_open}, NTFS mapping {ordinary_mapping}, Dokany open {mounted_open}, Dokany mapping {mounted_mapping}"
        );
        assert_eq!(ordinary_open, "0");
        assert_eq!(ordinary_mapping, "0");
        assert!(matches!(
            mounted_open.parse().unwrap(),
            ERROR_ACCESS_DENIED | ERROR_NOT_SUPPORTED
        ));
        assert_eq!(mounted_mapping.parse(), Ok(ERROR_ACCESS_DENIED));
    }

    // SAFETY: The retained process handle refers to the still-live fixture.
    let pid = unsafe { GetProcessId(child.process().as_raw_handle()) };
    assert_ne!(pid, 0);
    let outsider = Command::new(std::env::current_exe().unwrap())
        .args(["dokany_containment_outsider", "--ignored", "--nocapture"])
        .env("MEXASAFE_DOKANY_FIXTURE_PID", pid.to_string())
        .env("MEXASAFE_DOKANY_FIXTURE_FILE", &protected)
        .output()
        .unwrap();
    assert!(
        outsider.status.success(),
        "{}{}",
        String::from_utf8_lossy(&outsider.stdout),
        String::from_utf8_lossy(&outsider.stderr)
    );

    authenticator.disconnect(&authority);
    fs::write(markers.join("revoked"), b"").unwrap();
    let result = worker_result(&child, &markers, "result");
    assert!(matches!(
        result.as_str(),
        "save-denied" | "save-denied;cached-page-readable"
    ));
    eprintln!("Dokany holder after broker revocation: {result}");
    child.terminate_and_verify_empty();
    assert_eq!(
        fs::File::open(&protected).unwrap_err().kind(),
        io::ErrorKind::PermissionDenied
    );

    let guard = mount.state.lock().unwrap();
    let worker = guard.workspace.worker.as_ref().unwrap();
    let head = worker.storage.head(&worker.key).unwrap().unwrap();
    assert_ne!(head, old_head);
    let files = worker
        .storage
        .read_directory(&worker.key, head.root)
        .unwrap();
    let mut bytes = Vec::new();
    worker
        .storage
        .read_object(&worker.key, &files[0].target, &mut bytes)
        .unwrap();
    assert_eq!(bytes, SAVED);
}

fn create_observation_directory(path: &Path, user: &str, package: &str) {
    create_fixture_directory(
        path,
        &format!("D:P(A;OICI;FA;;;{user})(A;OICI;FA;;;{package})S:(ML;OICI;NW;;;LW)"),
    );
}

fn create_fixture_directory(path: &Path, descriptor: &str) {
    let descriptor = Descriptor::parse(descriptor).unwrap();
    let path: Vec<_> = path.as_os_str().encode_wide().chain([0]).collect();
    // SAFETY: The terminated path and descriptor are live for the call.
    assert_ne!(
        unsafe { CreateDirectoryW(path.as_ptr(), &descriptor.attributes()) },
        0,
        "{}",
        io::Error::last_os_error()
    );
}

#[test]
#[ignore = "requires the Windows VM and the disposable profile path inspection worker"]
fn inspect_office_appcontainer_profile_paths() {
    let scratch = Scratch::create();
    let (app, startup) = office_console_profile();
    let observations = scratch.0.join("observations");
    create_observation_directory(&observations, &service_user_sid().unwrap(), &app.sid());
    let report = observations.join("profile.txt");
    let executable = PathBuf::from(
        std::env::var_os("MEXASAFE_OFFICE_PROFILE_PATHS_WORKER")
            .expect("profile paths worker image"),
    );
    let mut command = format!("\"{}\" \"{}\"", executable.display(), report.display());
    if let Some(startup) = &startup {
        command.push_str(&format!(
            " \"{}\"",
            startup.join(r"AppData\Roaming").display()
        ));
    } else if std::env::var_os("MEXASAFE_OFFICE_PREPARED_VM_PROFILE").is_some() {
        let profile = PathBuf::from(std::env::var_os("USERPROFILE").unwrap());
        command.push_str(&format!(
            " \"{}\" \"{}\"",
            profile.join(r"AppData\Roaming").display(),
            profile.display()
        ));
    }
    let child = app.launch_with_startup(&executable, OsStr::new(&command), startup.as_deref());
    report_fixture_pid(&child);
    child.resume();
    let deadline = Instant::now() + Duration::from_secs(8);
    while !child.exited() {
        assert!(
            Instant::now() < deadline,
            "profile paths worker did not finish"
        );
        std::thread::sleep(Duration::from_millis(25));
    }
    assert_eq!(child.exit_code(), 0);
    let values = fs::read_to_string(report).unwrap();
    assert!(values.contains("CSIDL_APPDATA:"));
    eprintln!("{values}");
}

fn report_fixture_pid(child: &ConsoleFixture) -> u32 {
    // SAFETY: The worker process handle is owned by this fixture.
    let pid = unsafe { GetProcessId(child.process().as_raw_handle()) };
    report_office_pid(pid);
    pid
}

fn report_office_pid(pid: u32) {
    assert_ne!(pid, 0);
    if let Some(report) = std::env::var_os("MEXASAFE_DOKANY_OFFICE_FIXTURE_PID") {
        fs::write(report, pid.to_string()).unwrap();
    }
    if let Some(path) = std::env::var_os("MEXASAFE_OFFICE_VM_TRACE_READY") {
        let ready = PathBuf::from(path);
        let deadline = Instant::now() + Duration::from_secs(18);
        while !ready.is_file() {
            assert!(
                Instant::now() < deadline,
                "the Office VM trace did not start"
            );
            std::thread::sleep(Duration::from_millis(25));
        }
    }
}

fn office_console_profile() -> (ConsoleContainer, Option<PathBuf>) {
    if let Ok(name) = std::env::var("MEXASAFE_OFFICE_PREPARED_VM_PROFILE") {
        return (ConsoleContainer::existing_fixture(name), None);
    }
    let Some(root) = std::env::var_os("MEXASAFE_OFFICE_ENCRYPTED_PROFILE_FIXTURE") else {
        return (ConsoleContainer::fresh(), None);
    };
    let root = PathBuf::from(root);
    assert!(root.is_absolute());
    assert_eq!(
        fs::read_dir(&root).unwrap_err().kind(),
        io::ErrorKind::PermissionDenied,
        "the uncontained VM sign-in must not read private startup files"
    );
    let name = std::env::var("MEXASAFE_OFFICE_ENCRYPTED_PROFILE_NAME").unwrap();
    assert!(name.starts_with("Mexasafe.OfficeStartup."));
    (ConsoleContainer::register(&name), Some(root))
}

fn pin_console_peer(child: &ConsoleFixture) -> BoundPeer {
    let execution = BoundPeer::winfsp_fixture(ExecutionIdentity {
        principal: PrincipalId([1; 16]),
        logon: 0,
        windows_session: 0,
        process_instance: [6; 16],
        profile: ProfileId([7; 16]),
    })
    .unwrap()
    .live_execution()
    .unwrap();
    BoundPeer::pin(child.process().try_clone().unwrap(), execution, false).unwrap()
}

fn volume_descriptor(user: &str, package: &str) -> String {
    format!("O:{user}G:SYD:P(A;;GA;;;SY)(A;;GA;;;{user})(A;;GRGWGX;;;{package})S:(ML;;NW;;;LW)")
}

#[test]
#[ignore = "requires a disposable interactive Windows VM with signed Excel and Dokany"]
fn dokany_isolated_excel_reads_encrypted_workbook() {
    dokany_isolated_office_reads_encrypted_file(
        "EXCEL.EXE",
        "/x",
        "Disposable workbook.xlsx",
        "MEXASAFE_WINFSP_SYNTHETIC_WORKBOOK",
        false,
    );
}

#[test]
#[ignore = "requires a disposable interactive Windows VM with signed Word and Dokany"]
fn dokany_isolated_word_reads_encrypted_document() {
    dokany_isolated_office_reads_encrypted_file(
        "WINWORD.EXE",
        "/n",
        "Disposable report.docx",
        "MEXASAFE_WINFSP_SYNTHETIC_DOCUMENT",
        false,
    );
}

#[test]
#[ignore = "requires the disposable interactive VM and a synthetic Word document"]
fn ordinary_word_opens_disposable_control() {
    let path = PathBuf::from(
        std::env::var_os("MEXASAFE_WINFSP_SYNTHETIC_DOCUMENT").expect("disposable Word document"),
    );
    let filename = path.file_stem().unwrap().to_string_lossy();
    let (probe, thread) = office_probe("WINWORD.EXE", "/n", &path, None);
    // SAFETY: The original process and suspended thread are owned by this fixture.
    let pid = unsafe { GetProcessId(probe.0.as_raw_handle()) };
    assert_ne!(pid, 0);
    if let Some(report) = std::env::var_os("MEXASAFE_DOKANY_OFFICE_CONTROL_PID") {
        fs::write(report, pid.to_string()).unwrap();
    }
    assert_eq!(unsafe { ResumeThread(thread.as_raw_handle()) }, 1);
    let deadline = Instant::now() + Duration::from_secs(12);
    loop {
        let windows = office_windows(pid);
        if windows
            .iter()
            .any(|(class, title)| class == "OpusApp" && title.contains(filename.as_ref()))
        {
            eprintln!("Ordinary VM Word opened its disposable control: {windows:?}");
            break;
        }
        assert!(
            Instant::now() < deadline,
            "ordinary Word control did not open: {windows:?}"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[test]
#[ignore = "requires the interactive VM, signed Excel and Dokany, and a targeted UI editor"]
fn dokany_isolated_excel_saves_encrypted_workbook() {
    dokany_isolated_office_reads_encrypted_file(
        "EXCEL.EXE",
        "/x",
        "Disposable workbook.xlsx",
        "MEXASAFE_WINFSP_SYNTHETIC_WORKBOOK",
        true,
    );
}

#[test]
#[ignore = "requires the dedicated interactive VM profile, signed Word and Dokany, and a targeted UI editor"]
fn dokany_isolated_word_saves_encrypted_document() {
    dokany_isolated_office_reads_encrypted_file(
        "WINWORD.EXE",
        "/n",
        "Disposable report.docx",
        "MEXASAFE_WINFSP_SYNTHETIC_DOCUMENT",
        true,
    );
}

#[test]
#[ignore = "requires the dedicated interactive VM profile, signed Word and Dokany, and a targeted UI editor"]
fn dokany_isolated_word_without_startup_addins_saves_encrypted_document() {
    dokany_isolated_office_reads_encrypted_file(
        "WINWORD.EXE",
        "/a",
        "Disposable report.docx",
        "MEXASAFE_WINFSP_SYNTHETIC_DOCUMENT",
        true,
    );
}

#[test]
#[ignore = "requires the disconnected disposable Hyper-V Office VM and a targeted UI editor"]
fn offline_vm_word_saves_encrypted_document() {
    assert!(std::env::var_os("MEXASAFE_OFFICE_OFFLINE_VM_FIXTURE").is_some());
    office_reads_encrypted_file(
        "WINWORD.EXE",
        "/n",
        "Disposable report.docx",
        "MEXASAFE_WINFSP_SYNTHETIC_DOCUMENT",
        true,
        OfficeMountLaunch::OfflineVm,
    );
}

#[test]
#[ignore = "requires the disconnected disposable Hyper-V Office VM and a targeted UI editor"]
fn offline_vm_excel_saves_encrypted_workbook() {
    assert!(std::env::var_os("MEXASAFE_OFFICE_OFFLINE_VM_FIXTURE").is_some());
    office_reads_encrypted_file(
        "EXCEL.EXE",
        "/x",
        "Disposable workbook.xlsx",
        "MEXASAFE_WINFSP_SYNTHETIC_WORKBOOK",
        true,
        OfficeMountLaunch::OfflineVm,
    );
}

#[test]
#[ignore = "requires the disconnected disposable Hyper-V Office VM and targeted Word and Excel editors"]
fn offline_vm_office_saves_under_one_folder_approval() {
    assert!(std::env::var_os("MEXASAFE_OFFICE_OFFLINE_VM_FIXTURE").is_some());
    let stage = PathBuf::from(std::env::var_os("MEXASAFE_OFFICE_OFFLINE_NATIVE_CONTROL").unwrap());
    let host_gate = std::env::var_os("MEXASAFE_OFFICE_FIXTURE_HOST_GATE").map(PathBuf::from);
    let disconnect_before_excel_save =
        std::env::var_os("MEXASAFE_OFFICE_FIXTURE_DROP_BEFORE_EXCEL_SAVE").is_some();
    let excel_first = std::env::var_os("MEXASAFE_OFFICE_FIXTURE_EXCEL_FIRST").is_some();
    assert!(!excel_first || !disconnect_before_excel_save);
    assert!(!disconnect_before_excel_save || host_gate.is_some());
    if let Some(gate) = &host_gate {
        assert!(gate.join("active").is_file() && !gate.join("revoked").exists());
    }
    let delegated_scope =
        std::env::var_os("MEXASAFE_OFFICE_FIXTURE_REQUIRE_HOST_SCOPE").map(|_| {
            let gate = host_gate
                .as_ref()
                .expect("host scope requires the authenticated fixture gate");
            let scope = fs::read(gate.join("scope")).unwrap();
            <[u8; 64]>::try_from(scope).expect("exact host scope frame")
        });
    let scratch = Scratch::create();
    let (word, word_peer) = prepare_office_run(
        "WINWORD.EXE",
        "/n",
        "Disposable report.docx",
        "MEXASAFE_WINFSP_SYNTHETIC_DOCUMENT",
        OfficeMountLaunch::OfflineVm,
        true,
    );
    let (excel, excel_peer) = prepare_office_run(
        "EXCEL.EXE",
        "/x",
        "Disposable workbook.xlsx",
        "MEXASAFE_WINFSP_SYNTHETIC_WORKBOOK",
        OfficeMountLaunch::OfflineVm,
        !disconnect_before_excel_save,
    );
    let word_identity = word_peer.live_execution().unwrap();
    let excel_identity = excel_peer.live_execution().unwrap();
    let (authority, head, mut authenticator, mut open) = software_approved_folder(
        &scratch,
        &[
            (word_identity, word.name, &word.original),
            (excel_identity, excel.name, &excel.original),
        ],
        delegated_scope.as_ref(),
    );
    let (first, first_peer, first_label, second, second_peer, second_label) = if excel_first {
        (
            excel,
            excel_peer,
            "Excel-shared",
            word,
            word_peer,
            "Word-shared",
        )
    } else {
        (
            word,
            word_peer,
            "Word-shared",
            excel,
            excel_peer,
            "Excel-shared",
        )
    };
    let first_document = open(first_peer.live_execution().unwrap(), first.name);
    first.exercise(
        &authority,
        first_document,
        head,
        first_peer,
        Some(&stage.join(first_label)),
        |first| {
            authenticator.confirm_present(&authority);
            let second_document = open(second_peer.live_execution().unwrap(), second.name);
            let second_target = second_document.target();
            second.exercise(
                &authority,
                second_document,
                head,
                second_peer,
                Some(&stage.join(second_label)),
                |second| {
                    assert!(
                        !first.exited() && !second.exited(),
                        "both Office jobs must remain live until simulated removal"
                    );
                    if disconnect_before_excel_save {
                        let observation = authority.observed_open(second_target.session).unwrap();
                        assert_eq!(observation.state, OpenState::Active);
                        assert!(observation.last_save.is_none());
                    }
                    let host_disconnected = host_gate.as_ref().is_none_or(|gate| {
                        fs::write(stage.join("office-ready-to-revoke"), []).unwrap();
                        let deadline = Instant::now() + Duration::from_secs(25);
                        loop {
                            if gate.join("revoked").is_file() {
                                break true;
                            }
                            if first.exited() || second.exited() || Instant::now() >= deadline {
                                break false;
                            }
                            std::thread::sleep(Duration::from_millis(30));
                        }
                    });
                    authenticator.disconnect(&authority);
                    if disconnect_before_excel_save {
                        assert!(
                            authority
                                .observed_open(second_target.session)
                                .unwrap()
                                .last_save
                                .is_none()
                        );
                    }
                    assert!(host_disconnected, "the host disconnect was not observed");
                },
            );
        },
    );
}

#[test]
#[ignore = "requires the dedicated interactive VM profile and targeted Office UI editor"]
fn isolated_word_saves_native_profile_control() {
    office_saves_native_profile_control(
        "WINWORD.EXE",
        "/n",
        "Disposable report.docx",
        "MEXASAFE_WINFSP_SYNTHETIC_DOCUMENT",
        OfficeNativeLaunch::AppContainer,
    );
}

#[test]
#[ignore = "requires the dedicated interactive VM profile and targeted Office UI editor"]
fn isolated_word_without_startup_addins_saves_native_profile_control() {
    office_saves_native_profile_control(
        "WINWORD.EXE",
        "/a",
        "Disposable report.docx",
        "MEXASAFE_WINFSP_SYNTHETIC_DOCUMENT",
        OfficeNativeLaunch::AppContainer,
    );
}

#[test]
#[ignore = "requires the dedicated interactive VM profile and targeted Office UI editor"]
fn isolated_excel_saves_native_profile_control() {
    office_saves_native_profile_control(
        "EXCEL.EXE",
        "/x",
        "Disposable workbook.xlsx",
        "MEXASAFE_WINFSP_SYNTHETIC_WORKBOOK",
        OfficeNativeLaunch::AppContainer,
    );
}

#[test]
#[ignore = "requires the disposable dedicated VM profile and a synthetic Word document"]
fn ordinary_word_saves_native_profile_control() {
    office_saves_native_profile_control(
        "WINWORD.EXE",
        "/n",
        "Disposable report.docx",
        "MEXASAFE_WINFSP_SYNTHETIC_DOCUMENT",
        OfficeNativeLaunch::Ordinary,
    );
}

#[test]
#[ignore = "requires the disposable dedicated VM profile and a synthetic Excel workbook"]
fn ordinary_excel_saves_native_profile_control() {
    office_saves_native_profile_control(
        "EXCEL.EXE",
        "/x",
        "Disposable workbook.xlsx",
        "MEXASAFE_WINFSP_SYNTHETIC_WORKBOOK",
        OfficeNativeLaunch::Ordinary,
    );
}

#[test]
#[ignore = "requires the disposable dedicated VM profile and a synthetic Word document"]
fn job_only_word_saves_native_profile_control() {
    office_saves_native_profile_control(
        "WINWORD.EXE",
        "/n",
        "Disposable report.docx",
        "MEXASAFE_WINFSP_SYNTHETIC_DOCUMENT",
        OfficeNativeLaunch::JobOnly,
    );
}

#[test]
#[ignore = "requires the disposable dedicated VM profile and a synthetic Excel workbook"]
fn job_only_excel_saves_native_profile_control() {
    office_saves_native_profile_control(
        "EXCEL.EXE",
        "/x",
        "Disposable workbook.xlsx",
        "MEXASAFE_WINFSP_SYNTHETIC_WORKBOOK",
        OfficeNativeLaunch::JobOnly,
    );
}

#[test]
#[ignore = "requires the disconnected disposable Hyper-V Office VM and a targeted UI editor"]
fn offline_vm_word_saves_native_profile_control() {
    office_saves_native_profile_control(
        "WINWORD.EXE",
        "/n",
        "Disposable report.docx",
        "MEXASAFE_WINFSP_SYNTHETIC_DOCUMENT",
        OfficeNativeLaunch::OfflineVmJob,
    );
}

#[test]
#[ignore = "requires the disconnected disposable Hyper-V Office VM and a targeted UI editor"]
fn offline_vm_excel_saves_native_profile_control() {
    office_saves_native_profile_control(
        "EXCEL.EXE",
        "/x",
        "Disposable workbook.xlsx",
        "MEXASAFE_WINFSP_SYNTHETIC_WORKBOOK",
        OfficeNativeLaunch::OfflineVmJob,
    );
}

#[test]
#[ignore = "requires the disposable dedicated VM profile and a synthetic Word document"]
fn default_objects_container_word_saves_native_profile_control() {
    office_saves_native_profile_control(
        "WINWORD.EXE",
        "/n",
        "Disposable report.docx",
        "MEXASAFE_WINFSP_SYNTHETIC_DOCUMENT",
        OfficeNativeLaunch::DefaultContainerObjects,
    );
}

#[derive(PartialEq, Eq)]
enum OfficeNativeLaunch {
    Ordinary,
    JobOnly,
    OfflineVmJob,
    AppContainer,
    DefaultContainerObjects,
}

fn office_saves_native_profile_control(
    image: &str,
    switch: &str,
    name: &str,
    source: &str,
    launch: OfficeNativeLaunch,
) {
    let original = synthetic_office_file(source);
    let (app, startup) = office_console_profile();
    assert!(startup.is_none());
    assert!(
        std::env::var_os("MEXASAFE_OFFICE_PREPARED_VM_PROFILE").is_some()
            || launch == OfficeNativeLaunch::OfflineVmJob
    );
    let profile = PathBuf::from(std::env::var_os("USERPROFILE").unwrap());
    let control = if launch == OfficeNativeLaunch::OfflineVmJob {
        assert!(std::env::var_os("MEXASAFE_OFFICE_OFFLINE_VM_FIXTURE").is_some());
        let stage = std::env::var_os("MEXASAFE_OFFICE_OFFLINE_NATIVE_CONTROL").unwrap();
        PathBuf::from(stage).join("native-control")
    } else if std::env::var_os("MEXASAFE_OFFICE_VM_DOCUMENTS_CONTROL").is_some() {
        profile.join("Documents/MexasafeNativeControl")
    } else {
        profile.join("AppData/Local/MexasafeFixture/NativeControl")
    };
    if launch == OfficeNativeLaunch::OfflineVmJob {
        fs::create_dir(&control).unwrap();
    } else {
        fs::create_dir_all(&control).unwrap();
    }
    let path = control.join(name);
    fs::write(&path, &original).unwrap();
    let saved = if launch == OfficeNativeLaunch::Ordinary {
        let (child, thread) = office_probe(image, switch, &path, None);
        // SAFETY: The fixture owns the original suspended process and its thread.
        let pid = unsafe { GetProcessId(child.0.as_raw_handle()) };
        report_office_pid(pid);
        assert_eq!(unsafe { ResumeThread(thread.as_raw_handle()) }, 1);
        wait_for_native_office_save(image, pid, &path, &original, Duration::from_secs(60))
    } else {
        let executable = office_executable(image);
        let command = format!(
            "\"{}\" {switch} \"{}\"",
            executable.display(),
            path.display()
        );
        let child = match launch {
            OfficeNativeLaunch::JobOnly => {
                app.launch_job_only_control(&executable, OsStr::new(&command))
            }
            OfficeNativeLaunch::OfflineVmJob => {
                app.launch_offline_vm_job(&executable, OsStr::new(&command))
            }
            OfficeNativeLaunch::AppContainer => {
                app.launch_with_startup(&executable, OsStr::new(&command), None)
            }
            OfficeNativeLaunch::DefaultContainerObjects => {
                app.launch_container_default_objects_control(&executable, OsStr::new(&command))
            }
            OfficeNativeLaunch::Ordinary => unreachable!("ordinary launch is handled above"),
        };
        let _peer = (launch == OfficeNativeLaunch::AppContainer).then(|| pin_console_peer(&child));
        let pid = report_fixture_pid(&child);
        if launch == OfficeNativeLaunch::DefaultContainerObjects {
            for rights in [PROCESS_DUP_HANDLE, PROCESS_VM_READ] {
                // SAFETY: This probes a fresh handle for a synthetic process and does not use it.
                let handle = unsafe { OpenProcess(rights, 0, pid) };
                if handle.is_null() {
                    eprintln!(
                        "Default process descriptor: {rights:#x} returned {}",
                        io::Error::last_os_error()
                    );
                } else {
                    // SAFETY: OpenProcess returned ownership of the diagnostic handle.
                    drop(unsafe { OwnedHandle::from_raw_handle(handle) });
                    eprintln!("Default process descriptor: {rights:#x} granted");
                }
            }
        }
        child.resume();
        let timeout = if matches!(
            launch,
            OfficeNativeLaunch::JobOnly | OfficeNativeLaunch::OfflineVmJob
        ) {
            60
        } else {
            35
        };
        let saved =
            wait_for_native_office_save(image, pid, &path, &original, Duration::from_secs(timeout));
        child.terminate_and_verify_empty();
        saved
    };
    fs::remove_file(&path).unwrap();
    if launch == OfficeNativeLaunch::OfflineVmJob {
        for entry in fs::read_dir(&control).unwrap() {
            let entry = entry.unwrap();
            assert!(entry.file_type().unwrap().is_file());
            fs::remove_file(entry.path()).unwrap();
        }
        fs::remove_dir(&control).unwrap();
    }
    let saved = saved.expect("the Office native-profile control must publish an edited file");
    let verify = std::env::var_os("MEXASAFE_DOKANY_SYNTHETIC_SAVED_OUTPUT")
        .expect("disposable output path for verifying the native profile control");
    fs::write(verify, saved).unwrap();
}

fn wait_for_native_office_save(
    image: &str,
    pid: u32,
    path: &Path,
    original: &[u8],
    timeout: Duration,
) -> Option<Vec<u8>> {
    let deadline = Instant::now() + timeout;
    let saved = loop {
        if let Ok(bytes) = fs::read(path)
            && bytes != original
            && bytes.starts_with(b"PK\x03\x04")
        {
            break Some(bytes);
        }
        if Instant::now() >= deadline {
            break None;
        }
        std::thread::sleep(Duration::from_millis(100));
    };
    eprintln!(
        "{image} native NTFS control windows: {:?}",
        office_windows(pid)
    );
    saved
}

fn dokany_isolated_office_reads_encrypted_file(
    image: &str,
    switch: &str,
    name: &str,
    source: &str,
    require_save: bool,
) {
    office_reads_encrypted_file(
        image,
        switch,
        name,
        source,
        require_save,
        OfficeMountLaunch::AppContainer,
    );
}

#[derive(Clone, Copy)]
enum OfficeMountLaunch {
    AppContainer,
    OfflineVm,
}

fn office_reads_encrypted_file(
    image: &str,
    switch: &str,
    name: &str,
    source: &str,
    require_save: bool,
    launch: OfficeMountLaunch,
) {
    let scratch = Scratch::create();
    let (run, peer) = prepare_office_run(image, switch, name, source, launch, require_save);
    let (authority, document, original_head, mut authenticator) = software_approved_workspace(
        &scratch,
        peer.live_execution().unwrap(),
        name,
        &run.original,
    );
    run.exercise(&authority, document, original_head, peer, None, |_| {
        authenticator.disconnect(&authority);
    });
}

struct OfficeRun<'a> {
    image: &'a str,
    name: &'a str,
    original: Vec<u8>,
    app: ConsoleContainer,
    child: ConsoleFixture,
    mount_path: PathBuf,
    offline: bool,
    local_unc: bool,
    use_winfsp: bool,
    require_save: bool,
}

fn prepare_office_run<'a>(
    image: &'a str,
    switch: &str,
    name: &'a str,
    source: &str,
    launch: OfficeMountLaunch,
    require_save: bool,
) -> (OfficeRun<'a>, BoundPeer) {
    let original = synthetic_office_file(source);
    let (app, startup) = office_console_profile();
    let offline = matches!(launch, OfficeMountLaunch::OfflineVm);
    let winfsp_control = offline
        .then(|| std::env::var("MEXASAFE_OFFICE_OFFLINE_WINFSP_CONTROL").ok())
        .flatten();
    let use_winfsp = winfsp_control.is_some();
    let local_unc = winfsp_control.as_deref() == Some("local-unc");
    let mount_path = match launch {
        OfficeMountLaunch::AppContainer => super::super::dokany::unused_drive(),
        OfficeMountLaunch::OfflineVm if local_unc => {
            let path = super::super::new_local_unc_root().unwrap();
            assert!(super::super::local_unc_available(&path));
            PathBuf::from(path)
        }
        OfficeMountLaunch::OfflineVm => {
            // Match the directory class of the passing native NTFS control.
            let stage = std::env::var_os("MEXASAFE_OFFICE_OFFLINE_NATIVE_CONTROL").unwrap();
            let leaf = if image == "WINWORD.EXE" {
                "mounted-word"
            } else {
                "mounted-excel"
            };
            let directory = PathBuf::from(stage).join(leaf);
            if !use_winfsp {
                fs::create_dir(&directory).unwrap();
            }
            directory
        }
    };
    let path = mount_path.join(name);
    let executable = office_executable(image);
    let command = format!(
        "\"{}\" {switch} \"{}\"",
        executable.display(),
        path.display()
    );
    let child = match launch {
        OfficeMountLaunch::AppContainer => {
            app.launch_with_startup(&executable, OsStr::new(&command), startup.as_deref())
        }
        OfficeMountLaunch::OfflineVm => {
            assert!(startup.is_none());
            app.launch_offline_vm_job(&executable, OsStr::new(&command))
        }
    };
    let peer = match launch {
        OfficeMountLaunch::AppContainer => pin_console_peer(&child),
        OfficeMountLaunch::OfflineVm => BoundPeer::winfsp_fixture_process(
            child.process().try_clone().unwrap(),
            ExecutionIdentity {
                principal: PrincipalId([1; 16]),
                logon: 0,
                windows_session: 0,
                process_instance: if image == "WINWORD.EXE" {
                    [6; 16]
                } else {
                    [8; 16]
                },
                profile: if image == "WINWORD.EXE" {
                    ProfileId([7; 16])
                } else {
                    ProfileId([9; 16])
                },
            },
        )
        .unwrap(),
    };
    (
        OfficeRun {
            image,
            name,
            original,
            app,
            child,
            mount_path,
            offline,
            local_unc,
            use_winfsp,
            require_save,
        },
        peer,
    )
}

impl OfficeRun<'_> {
    fn exercise(
        self,
        authority: &Arc<Coordinator>,
        document: SessionDocument,
        original_head: Head,
        peer: BoundPeer,
        paired_report: Option<&Path>,
        finish: impl FnOnce(&ConsoleFixture),
    ) {
        const STREAM_LIMIT: u32 = 1_048_576;
        let Self {
            image,
            name,
            original,
            app,
            child,
            mount_path,
            offline,
            local_unc,
            use_winfsp,
            require_save,
        } = self;
        let path = mount_path.join(name);
        let target = document.target();
        let session = target.session;
        let execution = peer.live_execution().unwrap();
        let workspace = WindowsWorkspace::new(
            WorkspacePeer::winfsp_fixture(session, peer),
            document,
            INITIAL,
            u64::from(STREAM_LIMIT),
            edit_workspace_budget(STREAM_LIMIT, true),
        )
        .unwrap();
        let user = service_user_sid().unwrap();
        let workspace = WinFspWorkspace::new(Arc::clone(authority), workspace);
        let winfsp;
        let dokany;
        let temp = std::env::temp_dir();
        let state = if use_winfsp {
            let mount_security = format!("O:{user}D:P(A;;FA;;;{user})");
            let location = if local_unc {
                MountLocation::LocalUnc(mount_path.to_str().unwrap(), &temp)
            } else {
                MountLocation::Disk(&mount_path, Some(&mount_security))
            };
            let file_security = format!("O:{user}G:SYD:P(A;;FA;;;{user})");
            winfsp = Mount::start(location, &file_security, workspace).unwrap();
            &winfsp._state
        } else {
            let descriptor = if offline {
                format!("O:{user}G:SYD:P(A;;FA;;;SY)(A;;FA;;;{user})")
            } else {
                volume_descriptor(&user, &app.sid())
            };
            dokany =
                super::super::dokany::Mount::start(&mount_path, &descriptor, workspace).unwrap();
            &dokany.state
        };
        let pid = if let Some(report) = paired_report {
            // SAFETY: The worker process handle is owned by this fixture.
            let pid = unsafe { GetProcessId(child.process().as_raw_handle()) };
            assert_ne!(pid, 0);
            fs::write(report.with_extension("pid"), pid.to_string()).unwrap();
            pid
        } else {
            report_fixture_pid(&child)
        };
        if offline {
            let deadline = Instant::now() + Duration::from_secs(5);
            // The driver can complete early opens before registering its event wait.
            loop {
                match fs::File::open(&path) {
                    Err(error) if error.kind() == io::ErrorKind::PermissionDenied => break,
                    Ok(mut early_handle) => {
                        let mut byte = [0; 1];
                        assert!(!matches!(early_handle.read(&mut byte), Ok(1)));
                    }
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                    Err(error) => panic!("unexpected access check result: {error}"),
                }
                assert!(
                    Instant::now() < deadline,
                    "the mount never denied the outside open"
                );
                std::thread::sleep(Duration::from_millis(25));
            }
            // SAFETY: This probes access rights to the disposable worker without using those rights.
            let handle = unsafe { OpenProcess(PROCESS_DUP_HANDLE | PROCESS_VM_READ, 0, pid) };
            if !handle.is_null() {
                // SAFETY: OpenProcess transferred ownership of the unexpected diagnostic handle.
                drop(unsafe { OwnedHandle::from_raw_handle(handle) });
                panic!("the VM console process gained access to the Office worker");
            }
            assert_eq!(
                io::Error::last_os_error().raw_os_error(),
                Some(ERROR_ACCESS_DENIED as i32)
            );
        }
        child.resume();
        let deadline = Instant::now() + Duration::from_secs(33);
        let delivered = loop {
            let read_data = state
                .lock()
                .unwrap()
                .diagnostics
                .as_ref()
                .is_some_and(|diagnostics| diagnostics.data_reads > 0);
            if read_data && authority.observed_open_state(session).unwrap() == OpenState::Active {
                break true;
            }
            if child.exited() || Instant::now() >= deadline {
                eprintln!(
                    "{image} did not read its broker-backed file. Process exit status: {:#010x}",
                    child.exit_code()
                );
                break false;
            }
            std::thread::sleep(Duration::from_millis(50));
        };
        eprintln!("{image} windows: {:?}", office_windows(pid));
        if delivered && offline {
            let denied = fs::File::open(&path).unwrap_err();
            assert!(
                matches!(
                    denied.raw_os_error().map(|code| code as u32),
                    Some(ERROR_ACCESS_DENIED | ERROR_SHARING_VIOLATION)
                ),
                "{denied}"
            );
        }
        let saved = if delivered && require_save {
            let deadline = Instant::now() + Duration::from_secs(28);
            loop {
                let observation = authority.observed_open(session).unwrap();
                if observation
                    .last_save
                    .is_some_and(|version| version != INITIAL)
                {
                    let guard = state.lock().unwrap();
                    let worker = guard.workspace.worker.as_ref().unwrap();
                    let head = worker.storage.head(&worker.key).unwrap().unwrap();
                    assert_ne!(head, original_head);
                    let entries = worker
                        .storage
                        .read_directory(&worker.key, head.root)
                        .unwrap();
                    let mut bytes = zeroize::Zeroizing::new(Vec::new());
                    let entry = entries
                        .iter()
                        .find(|entry| entry.name.as_str() == name)
                        .unwrap();
                    worker
                        .storage
                        .read_object(&worker.key, &entry.target, &mut *bytes)
                        .unwrap();
                    assert_ne!(bytes.as_slice(), original);
                    assert!(bytes.starts_with(b"PK\x03\x04"));
                    let verify = if let Some(report) = paired_report {
                        if std::env::var_os("MEXASAFE_OFFICE_FIXTURE_PROTECT_RETURN").is_some() {
                            stage_protected_office_fixture_save(report, &mut bytes).unwrap();
                            break true;
                        }
                        report.with_extension("zip")
                    } else {
                        PathBuf::from(
                            std::env::var_os("MEXASAFE_DOKANY_SYNTHETIC_SAVED_OUTPUT").expect(
                                "disposable output path for checking the edited Office file",
                            ),
                        )
                    };
                    fs::write(verify, bytes).unwrap();
                    break true;
                }
                if child.exited() || Instant::now() >= deadline {
                    eprintln!(
                        "{image} did not publish an edited save. Current windows: {:?}",
                        office_windows(pid)
                    );
                    break false;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        } else {
            !require_save
        };
        finish(&child);
        if offline {
            assert!(authority.observed_open_state(session).unwrap() != OpenState::Active);
            assert!(authority.authorize_edit(execution, target).is_err());
        }
        child.terminate_and_verify_empty();
        if offline {
            assert_eq!(
                fs::File::open(&path).unwrap_err().kind(),
                io::ErrorKind::PermissionDenied
            );
        }
        assert!(delivered, "{image} must read from its broker-backed file");
        assert!(saved, "{image} must publish an edited encrypted version");
    }
}

fn stage_protected_office_fixture_save(report: &Path, bytes: &mut [u8]) -> io::Result<()> {
    use std::ptr::null;
    use windows_sys::Win32::{
        Foundation::LocalFree,
        Security::Cryptography::{CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData},
    };

    assert!((4..=1_048_576).contains(&bytes.len()));
    let gate = PathBuf::from(std::env::var_os("MEXASAFE_OFFICE_FIXTURE_HOST_GATE").unwrap());
    let nonce = gate.file_name().unwrap().to_str().unwrap();
    let label = report.file_name().unwrap().to_str().unwrap();
    let mut context = format!("{nonce}/{label}").into_bytes();
    let blob = |buffer: &mut [u8]| CRYPT_INTEGER_BLOB {
        cbData: buffer.len().try_into().unwrap(),
        pbData: buffer.as_mut_ptr(),
    };
    let mut protected: CRYPT_INTEGER_BLOB = unsafe { std::mem::zeroed() };
    // SAFETY: Both blobs borrow live buffers. DPAPI allocates the ciphertext,
    // which is kept valid through the write and then released with LocalFree.
    unsafe {
        if CryptProtectData(
            &blob(bytes),
            null(),
            &blob(&mut context),
            null(),
            null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut protected,
        ) == 0
        {
            return Err(io::Error::last_os_error());
        }
        let result = fs::write(
            report.with_extension("sealed"),
            std::slice::from_raw_parts(protected.pbData, protected.cbData as usize),
        );
        LocalFree(protected.pbData.cast());
        result
    }
}

fn office_windows(pid: u32) -> Vec<(String, String)> {
    struct Snapshot {
        pid: u32,
        windows: Vec<(String, String)>,
    }

    unsafe extern "system" fn visit(window: HWND, snapshot: LPARAM) -> i32 {
        let mut owner = 0;
        let mut title = [0u16; 256];
        let mut class = [0u16; 128];
        // SAFETY: The enumeration is synchronous and the probe keeps the
        // snapshot alive while Windows calls back with live window handles.
        unsafe {
            let snapshot = &mut *(snapshot as *mut Snapshot);
            GetWindowThreadProcessId(window, &mut owner);
            if owner == snapshot.pid && IsWindowVisible(window) != 0 {
                let title_length = GetWindowTextW(window, title.as_mut_ptr(), title.len() as i32);
                let class_length = GetClassNameW(window, class.as_mut_ptr(), class.len() as i32);
                if title_length > 0 && class_length > 0 {
                    snapshot.windows.push((
                        String::from_utf16_lossy(&class[..class_length as usize]),
                        String::from_utf16_lossy(&title[..title_length as usize]),
                    ));
                }
            }
        }
        1
    }

    unsafe extern "system" fn top(window: HWND, snapshot: LPARAM) -> i32 {
        let mut owner = 0;
        // SAFETY: Windows invokes this during the synchronous window enumeration.
        unsafe {
            GetWindowThreadProcessId(window, &mut owner);
            if owner == (*(snapshot as *const Snapshot)).pid {
                visit(window, snapshot);
                EnumChildWindows(window, Some(visit), snapshot);
            }
        }
        1
    }

    let mut snapshot = Snapshot {
        pid,
        windows: Vec::new(),
    };
    // SAFETY: EnumWindows does not retain the stack state after it returns.
    unsafe { EnumWindows(Some(top), (&raw mut snapshot) as LPARAM) };
    snapshot.windows
}

fn worker_result(child: &ConsoleFixture, markers: &Path, name: &str) -> String {
    let deadline = Instant::now() + Duration::from_secs(8);
    loop {
        if let Ok(result) = fs::read_to_string(markers.join(name))
            && !result.is_empty()
        {
            return result;
        }
        if let Ok(error) = fs::read_to_string(markers.join("error"))
            && !error.is_empty()
        {
            panic!("isolated Dokany worker: {error}");
        }
        assert!(
            !child.exited(),
            "isolated worker exited before {name} ({:#010x})",
            child.exit_code()
        );
        assert!(
            Instant::now() < deadline,
            "isolated worker never reported {name}"
        );
        std::thread::sleep(Duration::from_millis(25));
    }
}

#[test]
#[ignore = "unrelated same-user check for the Dokany mapping containment fixture"]
fn dokany_containment_outsider() {
    let pid = std::env::var("MEXASAFE_DOKANY_FIXTURE_PID")
        .unwrap()
        .parse()
        .unwrap();
    for rights in [PROCESS_DUP_HANDLE, PROCESS_VM_READ] {
        // SAFETY: This is a negative access check on the disposable worker.
        let handle = unsafe { OpenProcess(rights, 0, pid) };
        if !handle.is_null() {
            // SAFETY: OpenProcess returned a new handle on unexpected success.
            drop(unsafe { OwnedHandle::from_raw_handle(handle) });
            panic!("an unrelated same-user process could open the worker with {rights:#x}");
        }
        assert_eq!(
            io::Error::last_os_error().raw_os_error(),
            Some(ERROR_ACCESS_DENIED as i32)
        );
    }
    let protected = std::env::var_os("MEXASAFE_DOKANY_FIXTURE_FILE").unwrap();
    assert_eq!(
        fs::File::open(protected).unwrap_err().kind(),
        io::ErrorKind::PermissionDenied
    );
}
