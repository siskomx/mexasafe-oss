//! Ordinary NTFS startup under the production companion token, desktop and DACL.

use super::*;
use std::{fs, thread, time::Instant};
use vault_protocol::windows::companion::{
    DesktopAccess, DesktopLabels, DesktopRequest, WorkspaceLaunch,
};

/// Opt-in control: repeat the ExitWindowsEx attacker in a job without UI limits.
/// It logs off the disposable Sandbox session, so it runs only when requested.
const EXIT_WINDOWS_CONTROL: &str = "MEXASAFE_L1_EXITWINDOWS_CONTROL";

/// Exit-code tag: the attacker reached ExitWindowsEx and Windows refused it.
const REFUSED: u32 = 0x4000_0000;

/// Named-object attacker: global events the fixture creates for it (ADR 0798), with
/// DACLs granting Everyone; Everyone and RESTRICTED; the companion; the companion and
/// RESTRICTED. Exit code: reached tag, bit i = opened for modify, bit 4+i = opened to wait.
/// Measured on Sandbox bba5cceb: a companion process opens none of them, even to wait.
const NAMED_EVENTS: [&str; 4] = [
    r"Global\MexasafeL1EveryoneEvent",
    r"Global\MexasafeL1RestrictedEvent",
    r"Global\MexasafeL1CompanionEvent",
    r"Global\MexasafeL1CompanionRestrictedEvent",
];
const NAMED_REACHED: u32 = 0x2000_0000;
#[test]
#[ignore = "requires the stopped disposable installed Sandbox fixture, LocalSystem and existing companion pairing"]
fn broker_self_query_on_service_owned_desktop() {
    assert_eq!(crate::ipc::windows::service_user_sid().unwrap(), "S-1-5-18");
    let image = std::env::current_exe().unwrap();
    let stage = image.parent().unwrap();
    assert_eq!(stage, Path::new(r"C:\Program Files\Mexasafe"));
    assert!(stage.join("enable-installed-office-software-key").is_file());
    let id = fs::read_to_string(stage.join("folder-first-fixture-id")).unwrap();
    let id = id.trim();
    assert_eq!(id.len(), 32);
    assert!(id.bytes().all(|byte| byte.is_ascii_hexdigit()));
    let root = PathBuf::from(r"C:\ProgramData\MexasafeFolderFirstLab").join(id);
    let _root = crate::windows_security::create_service_directory(&root, "S-1-5-18").unwrap();
    let launch = LaunchIdentity::active_console_fixture().unwrap();
    println!(
        "RUN companion profile: session={}",
        launch.execution().windows_session
    );
    let (mut profile, setup) = companion::ProfileLease::open(
        &launch.user_sid(),
        launch.execution().windows_session,
        |_| Ok(None),
    )
    .unwrap();
    setup.unwrap();
    println!("PASS existing companion profile; RUN service-owned desktop");
    let token = profile.token().unwrap();
    let mut desktop = crate::host::desktop::DesktopAgent::start(
        launch.execution().windows_session,
        profile.user_sid(),
        DesktopRequest {
            access: DesktopAccess::Contained,
            labels: DesktopLabels {
                application: "Synthetic broker",
                folder: "Synthetic NTFS fixture",
            },
        },
        token,
    )
    .unwrap();
    let deadline = Instant::now() + Duration::from_secs(15);
    while !desktop.ready().unwrap() {
        assert!(
            Instant::now() < deadline,
            "service-owned desktop readiness timed out"
        );
        thread::sleep(Duration::from_millis(20));
    }
    desktop.request_show().unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while !desktop.shown().unwrap() {
        desktop.require_live().unwrap();
        assert!(
            Instant::now() < deadline,
            "service-owned desktop switch timed out"
        );
        thread::sleep(Duration::from_millis(20));
    }
    println!("PASS service-owned desktop; RUN production suspended workspace creation");
    // Launch like the broker: production token, mitigations and private job, with the
    // job UI limits applied after the suspended child binds the job to the session.
    let launch_child = |path: &str, arguments: Vec<String>, ui_limits: bool| {
        let bootstrap =
            bootstrap::Workspace::create(&root, "S-1-5-18".into(), profile.user_sid().into(), None)
                .unwrap();
        let job = private_job(false).unwrap();
        let path = PathBuf::from(path);
        let pinned = pin_application_image(&path, None).unwrap();
        let request = WorkspaceLaunch {
            job: job.as_raw_handle() as usize,
            directory: bootstrap.nonce,
            container: None,
            scope: [1; 64],
            helper: None,
        };
        let (process, primary) = create_companion_workspace(
            &profile,
            "S-1-5-18",
            job.as_handle(),
            request,
            Some((desktop.ticket(), None)),
            WorkspaceProgram {
                path,
                parent: root.clone(),
                image: pinned,
                root: bootstrap.path.to_str().unwrap().to_owned(),
                arguments,
                isolation: AppIsolation::Contained,
                code: CodePolicy::default(),
                less_privileged_container: false,
                workspace_working_directory: false,
                workspace_desktop_hooks: false,
                workspace_temp: false,
                required_settings: Vec::new(),
                local_com: None,
                successor: None,
            },
        )
        .unwrap();
        if ui_limits {
            set_job_ui_restrictions(job.as_handle()).unwrap();
        }
        resume_thread(primary.as_handle()).unwrap();
        assert!(wait_for_process_exit(process.as_handle(), Duration::from_secs(40)).unwrap());
        process_exit_code(process.as_handle()).unwrap().unwrap()
    };
    println!(
        "PASS production process/thread DACL and job creation; RUN NTFS/User32/self-query fixture"
    );
    let status = launch_child(
        r"C:\Program Files\MexasafeSyntheticComActivation\mexasafe-com-fixture-client.exe",
        Vec::new(),
        true,
    );
    println!("RESULT synthetic broker startup status=0x{status:08X} ({status})");
    // L4: the COM fixture server registers its class without any activation. Success
    // ends in WAIT_TIMEOUT after 25 s; L4 saw RPC_S_DUPLICATE_ENDPOINT within 40 ms.
    let server = launch_child(
        r"C:\Program Files\MexasafeSyntheticComActivation\mexasafe-com-fixture-server.exe",
        vec![r"C:\Windows\win.ini".into(), "-Embedding".into()],
        true,
    );
    println!("RESULT COM server registration status=0x{server:08X} ({server})");
    // Attacker: a companion process with the WinSta0 grant asks Windows to log off.
    let attacker_image = image.to_str().unwrap().to_owned();
    let attacker_arguments = || {
        [
            "--exact",
            "isolation::windows::broker_fixture::exit_windows_attacker",
            "--ignored",
            "--test-threads=1",
        ]
        .map(str::to_owned)
        .to_vec()
    };
    let attacker = launch_child(&attacker_image, attacker_arguments(), true);
    // Named-object attacker: RESTRICTED must not make an Everyone-only object writable.
    // Low labels keep integrity out of the result, so only the DACL decides.
    let companion = profile.user_sid().to_owned();
    let events = NAMED_EVENTS
        .into_iter()
        .zip([
            "(A;;GA;;;WD)".to_owned(),
            "(A;;GA;;;WD)(A;;GA;;;RC)".to_owned(),
            format!("(A;;GA;;;{companion})"),
            format!("(A;;GA;;;{companion})(A;;GA;;;RC)"),
        ])
        .map(|(name, aces)| {
            let security = Descriptor::parse(&format!("D:{aces}S:(ML;;NW;;;LW)")).unwrap();
            let attributes = security.attributes();
            let name: Vec<u16> = name.encode_utf16().chain([0]).collect();
            // SAFETY: the attributes and name stay live for the call; the handle is owned below.
            let raw = unsafe {
                windows_sys::Win32::System::Threading::CreateEventW(
                    &attributes,
                    1,
                    0,
                    name.as_ptr(),
                )
            };
            assert!(!raw.is_null());
            // SAFETY: CreateEventW returned a new handle owned by this test.
            unsafe { OwnedHandle::from_raw_handle(raw) }
        })
        .collect::<Vec<_>>();
    let named = launch_child(
        &attacker_image,
        [
            "--exact",
            "isolation::windows::broker_fixture::named_object_attacker",
            "--ignored",
            "--test-threads=1",
        ]
        .map(str::to_owned)
        .to_vec(),
        true,
    );
    drop(events);
    println!("RESULT named-object attacker status=0x{named:08X} ({named})");
    println!(
        "RESULT ExitWindowsEx attacker in UI-limited job status=0x{attacker:08X} ({attacker})"
    );
    if std::env::var_os(EXIT_WINDOWS_CONTROL).is_some() {
        let control = launch_child(&attacker_image, attacker_arguments(), false);
        println!("CONTROL ExitWindowsEx without UI limits status=0x{control:08X} ({control})");
    }
    drop(desktop);
    profile.unload().unwrap();
    assert_ne!(
        attacker & REFUSED,
        0,
        "a UI-limited companion job must start the attacker and refuse ExitWindowsEx"
    );
    assert_eq!(
        named, NAMED_REACHED,
        "a companion process must not open any fixture event in the global namespace"
    );
    assert_eq!(
        server, 0x8007_0102,
        "the COM server must register its class object under the production launch contract"
    );
    assert_eq!(
        status, 0,
        "ordinary NTFS/User32/self-query must succeed under the production launch contract"
    );
}

#[test]
#[ignore = "attacker child of broker_self_query_on_service_owned_desktop; asks Windows to log off"]
fn exit_windows_attacker() {
    #[link(name = "user32")]
    unsafe extern "system" {
        fn ExitWindowsEx(flags: u32, reason: u32) -> i32;
    }
    // SAFETY: EWX_LOGOFF (0) with no reason code. The fixture expects the job UI
    // limit to refuse it; success logs off the interactive session.
    let ok = unsafe { ExitWindowsEx(0, 0) };
    if ok != 0 {
        std::process::exit(0);
    }
    // SAFETY: reads this thread's last error immediately after the failed call.
    let error = unsafe { windows_sys::Win32::Foundation::GetLastError() };
    // Tag refusals so the fixture can tell them from a startup failure.
    std::process::exit((REFUSED | error) as i32);
}

#[test]
#[ignore = "attacker child of broker_self_query_on_service_owned_desktop; opens fixture events"]
fn named_object_attacker() {
    use windows_sys::Win32::{
        Foundation::CloseHandle,
        System::Threading::{EVENT_MODIFY_STATE, OpenEventW, SYNCHRONIZATION_SYNCHRONIZE},
    };
    let mut result = NAMED_REACHED;
    for (index, name) in NAMED_EVENTS.into_iter().enumerate() {
        let name: Vec<u16> = name.encode_utf16().chain([0]).collect();
        for (access, bit) in [
            (EVENT_MODIFY_STATE, 1 << index),
            (SYNCHRONIZATION_SYNCHRONIZE, 0x10 << index),
        ] {
            // SAFETY: the name is NUL-terminated; a returned handle is closed below.
            let handle = unsafe { OpenEventW(access, 0, name.as_ptr()) };
            if !handle.is_null() {
                result |= bit;
                // SAFETY: this process owns the handle it just opened.
                unsafe { CloseHandle(handle) };
            }
        }
    }
    std::process::exit(result as i32);
}
