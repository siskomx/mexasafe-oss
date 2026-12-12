use std::{
    collections::BTreeMap,
    fs::{self, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    os::windows::{
        ffi::OsStrExt,
        fs::OpenOptionsExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    path::{Path, PathBuf},
    process::Command,
    ptr::null,
    sync::Arc,
    time::{Duration, Instant},
};

#[test]
#[ignore = "requires the signed WinFsp x64 runtime installed in Program Files"]
fn binds_the_installed_signed_runtime_without_a_mount() {
    super::require_runtime().unwrap();
}

#[test]
#[ignore = "requires the signed WinFsp driver running on Windows"]
fn preflights_both_winfsp_devices_without_a_mount() {
    assert!(super::available(false), "local WinFsp device unavailable");
    assert!(super::available(true), "loopback WinFsp device unavailable");
}

#[cfg(feature = "dokany-pilot")]
#[test]
#[ignore = "requires installed signed providers and a disabled WinFsp driver in a disposable Windows guest"]
fn automatic_skips_stopped_winfsp_but_explicit_pin_stays_bound() {
    use crate::documents::endpoint::workspace::windows::pool::pin_winfsp_slot;
    use crate::installed_policy::{AppIsolation, WorkspaceBackend};
    use vault_protocol::document::DEFAULT_LOCAL_TRANSFER_BYTES;

    super::require_runtime().unwrap();
    assert!(!super::available(false));
    assert!(!super::available(true));

    let scratch = Scratch::create();
    let owner = service_user_sid().unwrap();
    let winfsp_parent = scratch.0.join("a-winfsp");
    let dokany = scratch.0.join("b-dokany");
    drop(create_service_directory(&winfsp_parent, &owner).unwrap());
    drop(create_service_directory(&dokany, &owner).unwrap());
    let winfsp = winfsp_parent.join("mount");
    let winfsp = winfsp.to_str().unwrap();
    drop(pin_winfsp_slot(winfsp).expect("verify the configured WinFsp slot independently"));
    let pool = WorkspacePool::from_installed([
        (winfsp.to_owned(), WorkspaceBackend::WinFspLocal),
        (
            dokany.to_str().unwrap().to_owned(),
            WorkspaceBackend::Dokany,
        ),
    ]);
    let acquire = |provider| {
        pool.acquire(
            &scratch.0,
            DEFAULT_LOCAL_TRANSFER_BYTES,
            0,
            AppIsolation::Contained,
            true,
            provider,
        )
    };
    let automatic = acquire(None).expect("Automatic should use the eligible Dokany slot");
    assert_eq!(automatic.backend(), WorkspaceBackend::Dokany);
    drop(automatic);
    assert!(matches!(
        acquire(Some(WorkspaceBackend::WinFspLocal)),
        Err(error) if error.kind() == std::io::ErrorKind::ResourceBusy
    ));
}

use vault_core::{
    policy::{Grant, PrincipalId},
    storage::{
        envelope::{CollectionIdentity, CollectionKey, RecipientIdentity, RecipientKind},
        manifest::{Entry, ManifestId, Name},
        sqlite::{Head, Store},
    },
};
use vault_protocol::{
    Operation, ProfileId, RequestId, ResourceId, VaultId, VersionId,
    broker::{Mode, OpenState},
    folder,
};
use windows_sys::Win32::System::Memory::{
    CreateFileMappingW, FILE_MAP_READ, MEMORY_MAPPED_VIEW_ADDRESS, MapViewOfFile, PAGE_READONLY,
    UnmapViewOfFile,
};
use windows_sys::Win32::{
    Foundation::{GetHandleInformation, HANDLE_FLAG_INHERIT, WAIT_OBJECT_0},
    Security::{DACL_SECURITY_INFORMATION, SetFileSecurityW},
    Storage::FileSystem::ReplaceFileW,
    System::Threading::{
        CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, CreateProcessW, GetCurrentProcess,
        PROCESS_INFORMATION, ResumeThread, STARTUPINFOW, TerminateProcess, WaitForSingleObject,
    },
};

use super::{Mount, MountLocation, WinFspWorkspace, winfsp_create_options};
use crate::{
    auth::{
        ledger::{Ledger, LedgerKey, catalog},
        presence::windows::FidoRemovalFixture,
        software_authenticator::SoftwareAuthenticator,
    },
    coordinator::{
        ApprovalIntent, AuthenticationEvidence, Coordinator, DocumentTarget, FolderSource,
    },
    documents::approval::{Binding, FolderBinding, Prepared, PreparedFolder},
    documents::endpoint::{
        SessionDocument,
        workspace::{
            edit_workspace_budget, local_edit_workspace_budget,
            windows::{WindowsWorkspace, pool::WorkspacePool},
        },
    },
    ipc::windows::{BoundPeer, endpoint::office_fixture_launch, service_user_sid},
    isolation::windows::{
        LaunchPolicy, SuspendedProcess, WorkspacePeer, named_workspace::WorkspaceLaunch,
    },
    sessions::{ExecutionIdentity, PresenceProfile, RevokeReason},
    windows_security::{
        Descriptor, create_service_directory, pin_service_directory, pin_workspace_mount_directory,
    },
};

mod any_app_conformance;
#[cfg(feature = "dokany-pilot")]
mod dokany_containment;

struct Scratch(PathBuf);

#[test]
fn activity_summary_reports_bounded_provider_counts_without_request_data() {
    use super::{
        Request, ResultData, STATUS_ACCESS_DENIED, STATUS_SUCCESS, WorkspaceActivity, null_mut,
    };

    let mut activity = WorkspaceActivity::default();
    let file_name = [b'x' as u16, 0];
    let mut request = Request {
        operation: 1,
        pid: 21,
        token: null_mut(),
        name: file_name.as_ptr(),
        handle: 0,
        offset: 0,
        access: 0,
        share: 0,
        options: 0,
        length: 0,
        buffer: null_mut(),
    };
    let mut response = ResultData {
        handle: 2,
        id: 2,
        length: 0,
        transferred: 0,
        directory: 0,
    };
    activity.record(20, &request, STATUS_SUCCESS, &response);
    request.pid = 23;
    activity.record(20, &request, STATUS_ACCESS_DENIED, &response);
    request.pid = 20;
    response.transferred = 1;
    activity.record(20, &request, STATUS_SUCCESS, &response);
    request.operation = 4;
    activity.record(20, &request, STATUS_SUCCESS, &response);
    request.operation = 8;
    activity.record(20, &request, STATUS_SUCCESS, &response);
    assert_eq!(
        activity.summary(vault_protocol::SessionId([2; 16]), 20),
        "session=02020202020202020202020202020202 root_pid=20 helpers=21 opened=1 created=1 writes=1 resizes=0 renames=0 delete_marks=0 flushes=1 open_denials=1 write_denials=0 other_denials=0"
    );
}

#[cfg(feature = "dokany-pilot")]
#[test]
#[ignore = "requires the signed Dokany 2.3.1 driver on an interactive Windows VM"]
fn software_key_folder_open_saves_and_revokes_dokany_access() {
    qualify_dokany_folder_save_and_revocation(false, false);
}

#[cfg(feature = "dokany-pilot")]
#[test]
#[ignore = "requires the signed Dokany 2.3.1 driver on an interactive Windows VM"]
fn software_key_folder_open_saves_and_revokes_dokany_directory_access() {
    qualify_dokany_folder_save_and_revocation(true, false);
}

#[cfg(feature = "dokany-pilot")]
#[test]
#[ignore = "requires the signed Dokany driver and its x64 runtime DLL"]
fn software_key_dokany_directory_supports_native_file_replacement() {
    qualify_dokany_folder_save_and_revocation(true, true);
}

#[cfg(feature = "dokany-pilot")]
fn qualify_dokany_folder_save_and_revocation(directory_mount: bool, native_replace: bool) {
    use std::os::windows::fs::MetadataExt;
    use windows_sys::Win32::Storage::FileSystem::{
        DELETE, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS,
        FILE_FLAG_DELETE_ON_CLOSE, FILE_GENERIC_WRITE, FILE_WRITE_ATTRIBUTES, GetDiskFreeSpaceExW,
    };

    const STREAM_LIMIT: u32 = 8192;
    let scratch = Scratch::create();
    let peer = BoundPeer::winfsp_fixture(ExecutionIdentity {
        principal: PrincipalId([1; 16]),
        logon: 0,
        windows_session: 0,
        process_instance: [6; 16],
        profile: ProfileId([7; 16]),
    })
    .unwrap();
    let name = "disposable.bin";
    let original = b"original synthetic content";
    let (authority, document, old_head, mut authenticator) =
        software_approved_workspace(&scratch, peer.live_execution().unwrap(), name, original);
    let workspace = WindowsWorkspace::new(
        WorkspacePeer::winfsp_fixture(document.target().session, peer),
        document,
        INITIAL,
        u64::from(STREAM_LIMIT),
        edit_workspace_budget(STREAM_LIMIT, true),
    )
    .unwrap();
    let user = service_user_sid().unwrap();
    let descriptor = format!("O:{user}G:SYD:P(A;;GA;;;SY)(A;;GA;;;{user})");
    let mount_path = if directory_mount {
        let path = scratch.0.join("mount");
        fs::create_dir(&path).unwrap();
        path
    } else {
        super::dokany::unused_drive()
    };
    let mount = super::dokany::Mount::start(
        &mount_path,
        &descriptor,
        WinFspWorkspace::new(Arc::clone(&authority), workspace),
    )
    .unwrap();

    let path = mount_path.join(name);
    // The driver can complete opens before its event wait is registered. Wait
    // for an actual broker-backed metadata response before exercising the mount.
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match fs::metadata(&path) {
            Ok(metadata) if metadata.len() == original.len() as u64 => break,
            result if Instant::now() >= deadline => {
                panic!("Dokany never served metadata: {result:?}")
            }
            _ => std::thread::sleep(Duration::from_millis(25)),
        }
    }
    if directory_mount {
        let root: Vec<_> = mount_path.as_os_str().encode_wide().chain([0]).collect();
        let (mut available, mut capacity) = (0, 0);
        // SAFETY: The mounted path is terminated and both output slots are valid.
        let reported = unsafe {
            GetDiskFreeSpaceExW(
                root.as_ptr(),
                &mut available,
                &mut capacity,
                std::ptr::null_mut(),
            )
        };
        assert_ne!(reported, 0, "{}", std::io::Error::last_os_error());
        assert!(available >= u64::from(STREAM_LIMIT));
        assert!(capacity >= available);
        eprintln!("Dokany directory volume: {available} bytes available of {capacity}");

        let lock_path = mount_path.join("delete-on-close.lock");
        let lock = OpenOptions::new()
            .write(true)
            .access_mode(FILE_GENERIC_WRITE | DELETE)
            .custom_flags(FILE_FLAG_DELETE_ON_CLOSE)
            .create_new(true)
            .open(&lock_path)
            .unwrap();
        let attributes = OpenOptions::new()
            .access_mode(FILE_WRITE_ATTRIBUTES)
            .open(&lock_path)
            .unwrap();
        drop(attributes);
        drop(lock);
        assert!(!lock_path.exists());
    }
    if directory_mount {
        let read_only = fs::File::open(&path).unwrap();
        let mapped = HeldPage::map(&read_only);
        assert_eq!(
            mapped.read_byte(),
            original.first().copied(),
            "a newly mapped Dokany file did not return the first document byte"
        );
    }
    assert_eq!(fs::read(&path).unwrap(), original);
    let entries: Vec<_> = fs::read_dir(&mount_path)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    assert_eq!(entries, [std::ffi::OsString::from(name)]);
    let root = OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(&mount_path)
        .unwrap();
    assert!(root.metadata().unwrap().is_dir());
    let mut handle = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .unwrap();
    let mut bytes = vec![0; original.len()];
    handle.read_exact(&mut bytes).unwrap();
    assert_eq!(bytes, original);
    if directory_mount {
        probe_mounted_name(&handle, original);
    }

    let outsider = Command::new(std::env::current_exe().unwrap())
        .args(["verify_winfsp_denies_unrelated_process", "--ignored"])
        .env("MEXASAFE_WINFSP_OUTSIDER_FILE", &path)
        .output()
        .unwrap();
    assert!(
        outsider.status.success(),
        "{}",
        String::from_utf8_lossy(&outsider.stdout)
    );

    let replacement = b"new encrypted version";
    handle.seek(SeekFrom::Start(0)).unwrap();
    handle.write_all(replacement).unwrap();
    handle.set_len(replacement.len() as u64).unwrap();
    handle.sync_all().unwrap();

    let read_head = || {
        let guard = mount.state.lock().unwrap();
        let worker = guard.workspace.worker.as_ref().unwrap();
        let head = worker.storage.head(&worker.key).unwrap().unwrap();
        let files = worker
            .storage
            .read_directory(&worker.key, head.root)
            .unwrap();
        let mut bytes = Vec::new();
        worker
            .storage
            .read_object(&worker.key, &files[0].target, &mut bytes)
            .unwrap();
        (head, bytes)
    };
    let (saved, bytes) = read_head();
    assert_ne!(saved, old_head);
    assert_eq!(bytes, replacement);
    drop(handle);

    let temporary = mount_path.join("temporary.bin");
    let mut draft = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temporary)
        .unwrap();
    let renamed = b"new encrypted draft via rename";
    draft.write_all(renamed).unwrap();
    draft.sync_all().unwrap();
    drop(draft);
    assert_eq!(read_head(), (saved, replacement.to_vec()));
    if native_replace {
        let target: Vec<_> = path.as_os_str().encode_wide().chain([0]).collect();
        let draft: Vec<_> = temporary.as_os_str().encode_wide().chain([0]).collect();
        // SAFETY: Both terminated paths refer to files in the disposable mount.
        let replaced =
            unsafe { ReplaceFileW(target.as_ptr(), draft.as_ptr(), null(), 0, null(), null()) };
        assert_ne!(replaced, 0, "{}", std::io::Error::last_os_error());
        let descriptor = Descriptor::parse("D:P(A;;FR;;;WD)").unwrap();
        // SAFETY: This requests a different DACL on the disposable mounted file.
        let changed = unsafe {
            SetFileSecurityW(
                target.as_ptr(),
                DACL_SECURITY_INFORMATION,
                descriptor.attributes().lpSecurityDescriptor,
            )
        };
        assert_eq!(changed, 0);
    } else {
        fs::rename(&temporary, &path).unwrap();
    }
    let (renamed_head, bytes) = read_head();
    assert_ne!(renamed_head, saved);
    assert_eq!(bytes, renamed);

    let mut handle = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .unwrap();
    handle.read_exact(&mut [0; 1]).unwrap();
    authenticator.disconnect(&authority);
    assert!(root.metadata().is_err());
    handle.seek(SeekFrom::Start(0)).unwrap();
    assert!(handle.read(&mut [0; 1]).is_err());
    assert!(handle.write_all(b"denied").is_err());
    assert!(handle.sync_all().is_err());
    assert!(fs::File::open(&path).is_err());
    assert_eq!(read_head(), (renamed_head, renamed.to_vec()));
    drop(handle);
    drop(root);
    drop(mount);
    if directory_mount {
        let attributes = fs::symlink_metadata(&mount_path).unwrap();
        assert!(attributes.is_dir());
        assert_eq!(
            attributes.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT,
            0
        );
        assert!(fs::read_dir(&mount_path).unwrap().next().is_none());
        assert!(!path.exists());
    }
}

fn probe_mounted_name(handle: &fs::File, expected: &[u8]) {
    use std::{ffi::OsString, os::windows::ffi::OsStringExt};
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_NAME_OPENED, GetFinalPathNameByHandleW, VOLUME_NAME_DOS, VOLUME_NAME_NT,
    };

    for (kind, flags) in [
        ("normalized DOS", VOLUME_NAME_DOS),
        ("opened DOS", FILE_NAME_OPENED | VOLUME_NAME_DOS),
        ("normalized NT", VOLUME_NAME_NT),
    ] {
        let mut name = [0; 1024];
        // SAFETY: The fixture retains the handle and the output buffer is writable.
        let count = unsafe {
            GetFinalPathNameByHandleW(
                handle.as_raw_handle(),
                name.as_mut_ptr(),
                name.len() as u32,
                flags,
            )
        } as usize;
        if count == 0 {
            let error = std::io::Error::last_os_error();
            eprintln!("Mounted name probe {kind}: {error}");
        } else if count >= name.len() {
            eprintln!("Mounted name probe {kind}: path exceeded the probe buffer");
        } else if flags & VOLUME_NAME_NT == 0 {
            let name = PathBuf::from(OsString::from_wide(&name[..count]));
            let reopened = fs::read(name).is_ok_and(|bytes| bytes == expected);
            eprintln!("Mounted name probe {kind}: resolved; matching bytes on reopen={reopened}");
        } else {
            eprintln!("Mounted name probe {kind}: resolved");
        }
    }
}

impl Scratch {
    fn create() -> Self {
        let mut nonce = [0; 16];
        getrandom::fill(&mut nonce).unwrap();
        let scratch = Self(
            std::env::temp_dir().join(format!("mx-winfsp-{:032x}", u128::from_le_bytes(nonce))),
        );
        fs::create_dir(&scratch.0).unwrap();
        scratch
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn native_create_keeps_the_exclusive_access_guard_when_read_sharing_is_absent() {
    use windows_sys::{
        Wdk::Storage::FileSystem::{
            FILE_DISALLOW_EXCLUSIVE, FILE_OPEN_NO_RECALL, FILE_OPEN_REQUIRING_OPLOCK,
        },
        Win32::Storage::FileSystem::{FILE_SHARE_READ, FILE_SHARE_WRITE},
    };
    let flags = FILE_DISALLOW_EXCLUSIVE | FILE_OPEN_NO_RECALL | FILE_OPEN_REQUIRING_OPLOCK;
    assert_eq!(
        winfsp_create_options(flags, FILE_SHARE_READ),
        FILE_OPEN_REQUIRING_OPLOCK
    );
    assert_eq!(
        winfsp_create_options(flags, FILE_SHARE_WRITE),
        FILE_DISALLOW_EXCLUSIVE | FILE_OPEN_REQUIRING_OPLOCK
    );
}

struct OfficeProbe(OwnedHandle);

impl Drop for OfficeProbe {
    fn drop(&mut self) {
        // SAFETY: Only the original disposable Office process is terminated.
        unsafe {
            TerminateProcess(self.0.as_raw_handle(), 1);
            WaitForSingleObject(self.0.as_raw_handle(), 5_000);
        }
    }
}

fn office_executable(image: &str) -> PathBuf {
    let program_files = std::env::var_os("ProgramFiles").expect("64-bit Program Files");
    PathBuf::from(program_files)
        .join("Microsoft Office/root/Office16")
        .join(image)
}

fn synthetic_office_file(env_name: &str) -> Vec<u8> {
    let workbook = fs::read(
        std::env::var_os(env_name)
            .unwrap_or_else(|| panic!("provide a disposable Office file in {env_name}")),
    )
    .unwrap();
    assert!(workbook.starts_with(b"PK\x03\x04") && workbook.len() <= 1_048_576);
    workbook
}

fn office_probe(
    image: &str,
    launch_switch: &str,
    path: &Path,
    workspace_temp: Option<&Path>,
) -> (OfficeProbe, OwnedHandle) {
    let image = office_executable(image);
    let program: Vec<_> = image.as_os_str().encode_wide().chain([0]).collect();
    let mut command: Vec<_> = format!(
        "\"{}\" {launch_switch} \"{}\"",
        image.display(),
        path.display()
    )
    .encode_utf16()
    .chain([0])
    .collect();
    // ADR 0776: keep the redirection local to the suspended test child.
    let environment = workspace_temp.map(|temp| {
        let mut vars: BTreeMap<_, _> = std::env::vars_os()
            .filter(|(name, _)| {
                !name.eq_ignore_ascii_case("TEMP") && !name.eq_ignore_ascii_case("TMP")
            })
            .map(|(name, value)| (name.to_ascii_uppercase(), (name, value)))
            .collect();
        for name in ["TEMP", "TMP"] {
            vars.insert(name.into(), (name.into(), temp.as_os_str().to_owned()));
        }
        let mut block = Vec::new();
        for (name, value) in vars.into_values() {
            block.extend(name.encode_wide());
            block.push(b'=' as u16);
            block.extend(value.encode_wide());
            block.push(0);
        }
        block.push(0);
        block
    });
    let startup = STARTUPINFOW {
        cb: std::mem::size_of::<STARTUPINFOW>() as u32,
        ..STARTUPINFOW::default()
    };
    let mut child = PROCESS_INFORMATION::default();
    // SAFETY: The strings and Windows structures live through the call.
    let created = unsafe {
        CreateProcessW(
            program.as_ptr(),
            command.as_mut_ptr(),
            null(),
            null(),
            0,
            CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT,
            environment
                .as_ref()
                .map_or(null(), |block| block.as_ptr().cast()),
            null(),
            &startup,
            &mut child,
        )
    };
    assert_ne!(created, 0, "{}", std::io::Error::last_os_error());
    // SAFETY: Windows transferred both process handles on success.
    unsafe {
        (
            OfficeProbe(OwnedHandle::from_raw_handle(child.hProcess)),
            OwnedHandle::from_raw_handle(child.hThread),
        )
    }
}

#[test]
#[ignore = "requires Excel, a synthetic workbook, and a signed WinFsp driver"]
fn ordinary_excel_reads_synthetic_workspace() {
    ordinary_office_workspace(
        "EXCEL.EXE",
        "/x",
        "Sample workbook.xlsx",
        &synthetic_office_file("MEXASAFE_WINFSP_SYNTHETIC_WORKBOOK"),
        false,
        false,
    );
}

#[test]
#[ignore = "interactive Windows Excel save fixture"]
fn ordinary_excel_saves_synthetic_workspace() {
    ordinary_office_workspace(
        "EXCEL.EXE",
        "/x",
        "Sample workbook.xlsx",
        &synthetic_office_file("MEXASAFE_WINFSP_SYNTHETIC_WORKBOOK"),
        true,
        false,
    );
}

#[test]
#[ignore = "requires Word, a synthetic document, and a signed WinFsp driver"]
fn ordinary_word_reads_synthetic_workspace() {
    ordinary_office_workspace(
        "WINWORD.EXE",
        "/n",
        "Sample document.docx",
        &synthetic_office_file("MEXASAFE_WINFSP_SYNTHETIC_DOCUMENT"),
        false,
        false,
    );
}

#[test]
#[ignore = "interactive Windows Word save fixture"]
fn ordinary_word_saves_synthetic_workspace() {
    ordinary_office_workspace(
        "WINWORD.EXE",
        "/n",
        "Sample document.docx",
        &synthetic_office_file("MEXASAFE_WINFSP_SYNTHETIC_DOCUMENT"),
        true,
        false,
    );
}

#[test]
#[ignore = "ADR 0776: requires Word, signed WinFsp, and a disposable protected input"]
fn ordinary_word_opens_with_local_workspace_temp() {
    ordinary_office_workspace(
        "WINWORD.EXE",
        "/n",
        "Sample report.docx",
        &synthetic_office_file("MEXASAFE_WINFSP_SYNTHETIC_DOCUMENT"),
        false,
        true,
    );
}

#[test]
#[ignore = "ADR 0776: requires Excel, signed WinFsp, and a disposable protected input"]
fn ordinary_excel_opens_with_local_workspace_temp() {
    ordinary_office_workspace(
        "EXCEL.EXE",
        "/x",
        "Sample workbook.xlsx",
        &synthetic_office_file("MEXASAFE_WINFSP_SYNTHETIC_WORKBOOK"),
        false,
        true,
    );
}

#[test]
#[ignore = "ADR 0776: requires a disposable interactive Word edit on the local WinFsp workspace"]
fn ordinary_word_saves_with_local_workspace_temp() {
    ordinary_office_workspace(
        "WINWORD.EXE",
        "/n",
        "Temp policy report.docx",
        &synthetic_office_file("MEXASAFE_WINFSP_SYNTHETIC_DOCUMENT"),
        true,
        true,
    );
}

#[test]
#[ignore = "ADR 0776: requires a disposable interactive Excel edit on the local WinFsp workspace"]
fn ordinary_excel_saves_with_local_workspace_temp() {
    ordinary_office_workspace(
        "EXCEL.EXE",
        "/x",
        "Temp policy workbook.xlsx",
        &synthetic_office_file("MEXASAFE_WINFSP_SYNTHETIC_WORKBOOK"),
        true,
        true,
    );
}

fn ordinary_office_workspace(
    image: &str,
    launch_switch: &str,
    name: &str,
    source: &[u8],
    require_save: bool,
    local_workspace_temp: bool,
) {
    let stream_limit = if local_workspace_temp {
        vault_protocol::document::DEFAULT_LOCAL_TRANSFER_BYTES
    } else {
        1_048_576
    };
    let scratch = Scratch::create();
    let user = service_user_sid().unwrap();
    let path = if local_workspace_temp {
        scratch.0.join("office-workspace")
    } else {
        PathBuf::from(super::new_local_unc_root().unwrap())
    };
    let security = format!("O:{user}G:SYD:P(A;;FA;;;{user})");
    let location = if local_workspace_temp {
        MountLocation::Disk(&path, Some(&security))
    } else {
        MountLocation::LocalUnc(path.to_str().unwrap(), &scratch.0)
    };
    let mount;
    let (probe, thread) = office_probe(
        image,
        launch_switch,
        &path.join(name),
        local_workspace_temp.then_some(path.as_path()),
    );
    let peer = BoundPeer::winfsp_fixture_process(
        probe.0.try_clone().unwrap(),
        ExecutionIdentity {
            principal: PrincipalId([1; 16]),
            logon: 0,
            windows_session: 0,
            process_instance: [6; 16],
            profile: ProfileId([7; 16]),
        },
    )
    .unwrap();
    let (authority, target) = fixture_authority(peer.live_execution().unwrap(), true);
    let (document, original) = fixture_document(&scratch, target, name, source);
    let workspace = WindowsWorkspace::new(
        WorkspacePeer::winfsp_fixture(target.session, peer),
        document,
        INITIAL,
        u64::from(stream_limit),
        if local_workspace_temp {
            local_edit_workspace_budget(stream_limit, true, true)
        } else {
            edit_workspace_budget(stream_limit, true)
        },
    )
    .unwrap();
    mount = Mount::start(
        location,
        &security,
        WinFspWorkspace::new(Arc::clone(&authority), workspace),
    )
    .unwrap();
    // SAFETY: The owned thread is the only suspended thread of the probe.
    assert_eq!(unsafe { ResumeThread(thread.as_raw_handle()) }, 1);
    let deadline = Instant::now() + Duration::from_secs(if local_workspace_temp { 75 } else { 20 });
    loop {
        let state = authority.observed_open_state(target.session).unwrap();
        if state == OpenState::Active {
            break;
        }
        // SAFETY: The process remains owned while it is polled.
        let exited = unsafe { WaitForSingleObject(probe.0.as_raw_handle(), 100) } == WAIT_OBJECT_0;
        assert!(
            !exited && Instant::now() < deadline,
            "{image} did not read the synthetic file ({state:?})"
        );
    }
    if require_save {
        eprintln!("{image} read the synthetic file. Waiting for an edited save.");
        let deadline =
            Instant::now() + Duration::from_secs(if local_workspace_temp { 150 } else { 55 });
        loop {
            let observed = authority.observed_open(target.session).unwrap();
            if let Some(saved_version) = observed.last_save {
                assert_ne!(saved_version, INITIAL);
                let state = mount._state.lock().unwrap();
                let worker = state.workspace.worker.as_ref().unwrap();
                let head = worker.storage.head(&worker.key).unwrap().unwrap();
                assert_ne!(head, original);
                let files = worker
                    .storage
                    .read_directory(&worker.key, head.root)
                    .unwrap();
                let mut saved = Vec::new();
                worker
                    .storage
                    .read_object(&worker.key, &files[0].target, &mut saved)
                    .unwrap();
                assert_ne!(saved, source);
                assert!(saved.starts_with(b"PK\x03\x04"));
                if local_workspace_temp
                    && let Some(directory) = std::env::var_os("MEXASAFE_OFFICE_TEMP_SAVE_ARTIFACTS")
                {
                    // ADR 0776: this optional output is synthetic fixture data.
                    OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .open(PathBuf::from(directory).join(name))
                        .unwrap()
                        .write_all(&saved)
                        .unwrap();
                }
                break;
            }
            // SAFETY: The process remains owned while it is polled.
            let exited =
                unsafe { WaitForSingleObject(probe.0.as_raw_handle(), 100) } == WAIT_OBJECT_0;
            assert!(
                !exited && Instant::now() < deadline,
                "{image} did not publish an edited save ({:?})",
                observed.state
            );
        }
    } else if std::env::var_os("MEXASAFE_WINFSP_TEST_CALLBACKS").is_some() {
        // Wait for Excel's follow-up metadata probes when capturing diagnostics.
        // SAFETY: The probe owns the process handle throughout the wait.
        unsafe { WaitForSingleObject(probe.0.as_raw_handle(), 2_000) };
    }
}

#[test]
#[ignore = "requires the signed WinFsp driver and its x64 runtime DLL"]
fn mounted_workspace_persists_save_and_denies_revoked_handles() {
    verify_mounted_workspace(false, Removal::Explicit);
}

#[test]
#[ignore = "requires the signed WinFsp driver and its x64 runtime DLL"]
fn local_unc_workspace_persists_save_and_denies_revoked_handles() {
    verify_mounted_workspace(true, Removal::Explicit);
}

#[test]
#[ignore = "requires the signed WinFsp driver and its x64 runtime DLL"]
fn software_key_folder_open_saves_and_revokes_winfsp_access() {
    verify_mounted_workspace(true, Removal::SoftwareKey);
}

#[test]
#[ignore = "requires the signed WinFsp driver and its x64 runtime DLL"]
fn software_key_folder_open_saves_and_revokes_local_winfsp_access() {
    // ADR 0776: retain the authorized handle across removal on the same mount type as Office.
    verify_mounted_workspace(false, Removal::SoftwareKey);
}

#[test]
#[ignore = "requires the installed signed WinFsp x64 runtime and a local mount"]
fn mounted_collection_distinguishes_traverse_and_exclusive_create() {
    let scratch = Scratch::create();
    let (workspace, initial) = collection_open_fixture(&scratch);
    let user = service_user_sid().unwrap();
    let mount_parent = scratch.0.join("workspaces");
    drop(create_service_directory(&mount_parent, &user).unwrap());
    let directory = pin_service_directory(&mount_parent, &user).unwrap();
    let mount_path = directory.volume_guid_path().unwrap().join("mount");
    let mount_security = format!("O:{user}D:P(A;;FA;;;{user})");
    let mount = Mount::start(
        MountLocation::Disk(&mount_path, Some(&mount_security)),
        "O:SYG:SYD:P(A;;FA;;;WD)",
        workspace,
    )
    .unwrap();
    verify_collection_open(&mount_path, &mount._state, initial);
    drop(mount);
    assert!(!mount_path.exists());
}

#[cfg(feature = "dokany-pilot")]
#[test]
#[ignore = "requires the installed signed Dokany x64 runtime and a directory mount"]
fn dokany_collection_distinguishes_traverse_and_exclusive_create() {
    let scratch = Scratch::create();
    let (workspace, initial) = collection_open_fixture(&scratch);
    let user = service_user_sid().unwrap();
    let mount_path = scratch.0.join("mount");
    fs::create_dir(&mount_path).unwrap();
    let descriptor = format!("O:{user}G:SYD:P(A;;GA;;;SY)(A;;GA;;;{user})");
    let mount = super::dokany::Mount::start(&mount_path, &descriptor, workspace).unwrap();
    verify_collection_open(&mount_path, &mount.state, initial);
    drop(mount);
    fs::remove_dir(&mount_path).expect("Dokany restored the empty mount directory");
}

fn collection_open_fixture(scratch: &Scratch) -> (WinFspWorkspace, Head) {
    let peer = BoundPeer::winfsp_fixture(ExecutionIdentity {
        principal: PrincipalId([1; 16]),
        logon: 0,
        windows_session: 0,
        process_instance: [6; 16],
        profile: ProfileId([7; 16]),
    })
    .unwrap();
    let caller = peer.live_execution().unwrap();
    let (authority, target) = fixture_authority_for(caller, false, &[Operation::View]);
    let (mut document, initial) = fixture_document(scratch, target, "Primary", b"original");
    document.bind_collection_workspace(INITIAL).unwrap();
    let mut workspace = WindowsWorkspace::new(
        WorkspacePeer::winfsp_fixture(target.session, peer),
        document,
        INITIAL,
        8192,
        edit_workspace_budget(8192, true),
    )
    .unwrap();
    workspace.enable_view_scratch();
    (WinFspWorkspace::new(authority, workspace), initial)
}

fn verify_collection_open(
    mount_path: &Path,
    state: &std::sync::Mutex<WinFspWorkspace>,
    initial: Head,
) {
    use windows_sys::Win32::{
        Foundation::{ERROR_FILE_EXISTS, GENERIC_EXECUTE},
        Storage::FileSystem::{FILE_FLAG_BACKUP_SEMANTICS, FILE_TRAVERSE},
    };

    assert_eq!(fs::read(mount_path.join("Primary")).unwrap(), b"original");
    let cache = mount_path.join("Cache");
    fs::create_dir(&cache).expect("create a session-local directory");
    for access in [FILE_TRAVERSE, GENERIC_EXECUTE] {
        OpenOptions::new()
            .access_mode(access)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(&cache)
            .unwrap_or_else(|error| panic!("open directory for {access:#010x}: {error}"));
    }
    let primary = mount_path.join("Primary");
    let collision = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&primary)
        .expect_err("exclusive create must refuse an existing entry");
    assert_eq!(collision.raw_os_error(), Some(ERROR_FILE_EXISTS as i32));
    assert_eq!(fs::read(&primary).unwrap(), b"original");
    let locked = state.lock().unwrap();
    let worker = locked.workspace.worker.as_ref().unwrap();
    assert_eq!(worker.storage.head(&worker.key).unwrap(), Some(initial));
}

#[test]
#[ignore = "requires the installed signed WinFsp x64 runtime and a local mount"]
fn mounted_collection_holds_a_rewrite_and_publishes_after_software_key_review() {
    const CAPACITY: u32 = 8192;
    let scratch = Scratch::create();
    let peer = BoundPeer::winfsp_fixture(ExecutionIdentity {
        principal: PrincipalId([1; 16]),
        logon: 0,
        windows_session: 0,
        process_instance: [6; 16],
        profile: ProfileId([7; 16]),
    })
    .unwrap();
    let caller = peer.live_execution().unwrap();
    let name = "disposable.bin";
    let original = b"plain synthetic ledger\n".repeat(256);
    let (authority, mut document, initial, mut authenticator) =
        software_approved_workspace(&scratch, caller, name, &original);
    document.bind_collection_workspace(INITIAL).unwrap();
    let target = document.target();
    let workspace = WindowsWorkspace::new(
        WorkspacePeer::winfsp_fixture(target.session, peer),
        document,
        INITIAL,
        u64::from(CAPACITY),
        edit_workspace_budget(CAPACITY, true),
    )
    .unwrap();
    let user = service_user_sid().unwrap();
    let mount_parent = scratch.0.join("workspaces");
    drop(create_service_directory(&mount_parent, &user).unwrap());
    let directory = pin_service_directory(&mount_parent, &user).unwrap();
    let mount_path = directory.volume_guid_path().unwrap().join("mount");
    let mount_security = format!("O:{user}D:P(A;;FA;;;{user})");
    let mount = Mount::start(
        MountLocation::Disk(&mount_path, Some(&mount_security)),
        "O:SYG:SYD:P(A;;FA;;;WD)",
        WinFspWorkspace::new(Arc::clone(&authority), workspace),
    )
    .unwrap();

    let path = mount_path.join(name);
    let mut handle = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .unwrap();
    let mut observed = Vec::new();
    handle.read_to_end(&mut observed).unwrap();
    assert_eq!(observed, original);
    let candidate: Vec<_> = (0..=u8::MAX).cycle().take(4096).collect();
    handle.rewind().unwrap();
    handle.write_all(&candidate).unwrap();
    handle.set_len(candidate.len() as u64).unwrap();
    let error = handle.sync_all().expect_err("bulk rewrite must be held");
    assert_eq!(error.raw_os_error(), Some(5), "mounted flush: {error}");

    let read_head = || {
        let state = mount._state.lock().unwrap();
        let worker = state.workspace.worker.as_ref().unwrap();
        let head = worker.storage.head(&worker.key).unwrap().unwrap();
        let entries = worker
            .storage
            .read_directory(&worker.key, head.root)
            .unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name.as_str(), name);
        let mut bytes = Vec::new();
        worker
            .storage
            .read_object(&worker.key, &entries[0].target, &mut bytes)
            .unwrap();
        (head, bytes)
    };
    assert_eq!(read_head(), (initial, original));
    let attempt = authority
        .begin_collection_review(target.session, caller, 5000)
        .unwrap()
        .unwrap();
    assert_eq!(attempt.candidate.summary.rewritten, 1);
    assert_eq!(attempt.candidate.summary.newly_encrypted, 1);
    let mut ledger = Ledger::open(
        &scratch.0.join("approval.db"),
        LedgerKey::from_protected_storage(target.vault, zeroize::Zeroizing::new([18; 32])),
    )
    .unwrap();
    let enrollment = ledger.current(attempt.intent.credential).unwrap();
    let request = enrollment.request(attempt.challenge).unwrap();
    let proof = authenticator
        .verify_fixture_approval(&authority, &enrollment, attempt.challenge, &request)
        .unwrap();
    let durable = ledger.accept(attempt.challenge, proof).unwrap();
    let presence = authenticator.observe(&authority, target.session);
    authority
        .approve_collection_save(&attempt, &durable, &presence)
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    super::retry_held_collection_save(&mount._state, caller, &|| {
        if Instant::now() >= deadline {
            return Err(std::io::ErrorKind::TimedOut.into());
        }
        Ok(())
    })
    .unwrap();
    let (published, bytes) = read_head();
    assert_eq!(published.sequence, initial.sequence + 1);
    assert_eq!(bytes, candidate);
    assert!(
        authority
            .approve_collection_save(&attempt, &durable, &presence)
            .is_err()
    );
}

#[test]
#[ignore = "ADR 0776: requires signed WinFsp and an attended FIDO key unplug"]
fn physical_unplug_revokes_retained_local_winfsp_access() {
    let instance = std::env::var("MEXASAFE_WINFSP_FIDO_INSTANCE")
        .expect("set MEXASAFE_WINFSP_FIDO_INSTANCE to the exact disposable FIDO interface");
    let device = FidoRemovalFixture::watch(&instance, Instant::now() + Duration::from_secs(10))
        .expect("watch the connected FIDO interface");
    verify_mounted_workspace(false, Removal::Fido(device));
}

#[test]
#[ignore = "ADR 0776: requires the signed WinFsp driver and its x64 runtime DLL"]
fn local_winfsp_retained_handles_revoke_on_windows_lock_and_sleep() {
    verify_mounted_workspace(false, Removal::WorkstationLock);
    verify_mounted_workspace(false, Removal::Sleep);
}

#[test]
#[ignore = "requires signed WinFsp and a separate administrator to probe the disposable backing root"]
fn bind_link_disposable_backing_root() {
    const STREAM_LIMIT: u32 = 1_048_576;
    let rendezvous = PathBuf::from(
        std::env::var_os("MEXASAFE_BIND_FIXTURE_RENDEZVOUS")
            .expect("disposable fixture rendezvous"),
    );
    let original = synthetic_office_file("MEXASAFE_WINFSP_SYNTHETIC_WORKBOOK");
    let scratch = Scratch::create();
    let peer = BoundPeer::winfsp_fixture(ExecutionIdentity {
        principal: PrincipalId([1; 16]),
        logon: 0,
        windows_session: 0,
        process_instance: [6; 16],
        profile: ProfileId([7; 16]),
    })
    .unwrap();
    let (authority, target) = fixture_authority(peer.live_execution().unwrap(), false);
    let name = "Sample workbook.xlsx";
    let (document, _) = fixture_document(&scratch, target, name, &original);
    let workspace = WindowsWorkspace::new(
        WorkspacePeer::winfsp_fixture(target.session, peer),
        document,
        INITIAL,
        u64::from(STREAM_LIMIT),
        edit_workspace_budget(STREAM_LIMIT, true),
    )
    .unwrap();
    let root = super::new_local_unc_root().unwrap();
    let user = service_user_sid().unwrap();
    let descriptor = format!("O:{user}G:SYD:P(A;;FA;;;{user})");
    let mount = Mount::start(
        MountLocation::LocalUnc(&root, &scratch.0),
        &descriptor,
        WinFspWorkspace::new(authority, workspace),
    )
    .unwrap();
    let source = Path::new(&root).join(name);
    assert_eq!(fs::read(&source).unwrap(), original);
    fs::write(rendezvous.join("backing.txt"), root).unwrap();

    let deadline = Instant::now() + Duration::from_secs(80);
    let result = loop {
        match fs::read_to_string(rendezvous.join("bind-result.txt")) {
            Ok(result) => break result,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                assert!(Instant::now() < deadline, "bind setup did not report");
                std::thread::sleep(Duration::from_millis(100));
            }
            Err(error) => panic!("reading bind setup outcome: {error}"),
        }
    };
    if let Some(alias) = result.strip_prefix("Linked\n") {
        assert_eq!(
            fs::read(Path::new(alias.trim_end()).join(name)).unwrap(),
            original
        );
    } else {
        assert!(
            result.starts_with("Rejected: "),
            "invalid bind probe outcome"
        );
    }
    drop(mount);
}

enum Removal {
    Explicit,
    SoftwareKey,
    Fido(FidoRemovalFixture),
    WorkstationLock,
    Sleep,
}

fn verify_mounted_workspace(local_unc: bool, removal: Removal) {
    let software_key = !matches!(&removal, Removal::Explicit);
    const STREAM_LIMIT: u32 = 8192;
    let scratch = Scratch::create();
    let peer = BoundPeer::winfsp_fixture(ExecutionIdentity {
        principal: PrincipalId([1; 16]),
        logon: 0,
        windows_session: 0,
        process_instance: [6; 16],
        profile: ProfileId([7; 16]),
    })
    .unwrap();
    let name = "disposable.bin";
    let original = b"original synthetic content";
    let execution = peer.live_execution().unwrap();
    let (authority, document, old_head, authenticator) = if software_key {
        let (authority, document, old_head, authenticator) =
            software_approved_workspace(&scratch, execution, name, original);
        (authority, document, old_head, Some(authenticator))
    } else {
        let (authority, target) = fixture_authority(execution, false);
        let (document, old_head) = fixture_document(&scratch, target, name, original);
        (authority, document, old_head, None)
    };
    let session = document.target().session;
    let workspace = WindowsWorkspace::new(
        WorkspacePeer::winfsp_fixture(session, peer),
        document,
        INITIAL,
        u64::from(STREAM_LIMIT),
        edit_workspace_budget(STREAM_LIMIT, true),
    )
    .unwrap();
    let user = service_user_sid().unwrap();
    let mount_security = format!("O:{user}D:P(A;;FA;;;{user})");
    let pinned;
    let mount_path;
    let location = if local_unc {
        mount_path = PathBuf::from(super::new_local_unc_root().unwrap());
        assert!(super::local_unc_available(mount_path.to_str().unwrap()));
        MountLocation::LocalUnc(mount_path.to_str().unwrap(), &scratch.0)
    } else {
        let mounts = scratch.0.join("workspaces");
        drop(create_service_directory(&mounts, &user).unwrap());
        pinned = pin_service_directory(&mounts, &user).unwrap();
        mount_path = pinned.volume_guid_path().unwrap().join("mount");
        MountLocation::Disk(&mount_path, Some(&mount_security))
    };
    let file_security = "O:SYG:SYD:P(A;;FA;;;WD)";
    let mount = Mount::start(
        location,
        file_security,
        WinFspWorkspace::new(Arc::clone(&authority), workspace),
    )
    .unwrap();

    let path = mount_path.join(name);

    if !local_unc {
        // ADR 0776: the mounted query must report actual backing-volume capacity.
        use windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;

        let disk_space = |path: &Path| {
            let path: Vec<_> = path.as_os_str().encode_wide().chain([0]).collect();
            let (mut available, mut total) = (0, 0);
            // SAFETY: the path is terminated and both outputs are writable.
            let result = unsafe {
                GetDiskFreeSpaceExW(
                    path.as_ptr(),
                    &mut available,
                    &mut total,
                    std::ptr::null_mut(),
                )
            };
            assert_ne!(result, 0, "{}", std::io::Error::last_os_error());
            (available, total)
        };
        let (_, backing_total) = disk_space(mount_path.parent().unwrap());
        let (available, total) = disk_space(&mount_path);
        assert_eq!(total, backing_total / 4096 * 4096);
        assert!((u64::from(STREAM_LIMIT)..=total).contains(&available));
    }

    let entries: Vec<_> = fs::read_dir(&mount_path)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    assert_eq!(entries, [std::ffi::OsString::from(name)]);

    let deny_write = OpenOptions::new()
        .read(true)
        .share_mode(windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ)
        .open(&path)
        .unwrap();
    if local_unc {
        use windows_sys::Win32::Storage::FileSystem::{
            BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle,
        };

        let mut information = BY_HANDLE_FILE_INFORMATION::default();
        // SAFETY: the file handle and information buffer remain valid for the query.
        let status =
            unsafe { GetFileInformationByHandle(deny_write.as_raw_handle(), &mut information) };
        assert_ne!(
            status,
            0,
            "UNC file metadata query: {}",
            std::io::Error::last_os_error()
        );
        assert_eq!(
            (u64::from(information.nFileSizeHigh) << 32) | u64::from(information.nFileSizeLow),
            fs::metadata(&path).unwrap().len()
        );
    }
    if !local_unc {
        use windows_sys::Win32::{
            Foundation::{ERROR_INVALID_FUNCTION, ERROR_NOT_SUPPORTED},
            Storage::FileSystem::{
                FILE_REMOTE_PROTOCOL_INFO, FileRemoteProtocolInfo, GetFileInformationByHandleEx,
            },
            System::IO::DeviceIoControl,
        };

        const FSCTL_CREATE_OR_GET_OBJECT_ID: u32 = 0x0009_00c0;
        let mut object_id = [0u8; 64];
        let mut returned = 0;
        // ADR 0776: WinFsp must report an unsupported operation for object IDs.
        // SAFETY: the file and both output buffers remain valid for the call.
        let result = unsafe {
            DeviceIoControl(
                deny_write.as_raw_handle(),
                FSCTL_CREATE_OR_GET_OBJECT_ID,
                null(),
                0,
                object_id.as_mut_ptr().cast(),
                object_id.len() as u32,
                &mut returned,
                std::ptr::null_mut(),
            )
        };
        assert_eq!(result, 0);
        let status = std::io::Error::last_os_error().raw_os_error().unwrap() as u32;
        assert!(
            matches!(status, ERROR_INVALID_FUNCTION | ERROR_NOT_SUPPORTED),
            "{status}"
        );
        assert_eq!(returned, 0);

        // ADR 0776: a local mount must reject remote protocol information like NTFS.
        let local = scratch.0.join("local-info-control.bin");
        fs::write(&local, original).unwrap();
        let local = std::fs::File::open(local).unwrap();
        let remote_info_error = |file: &std::fs::File| {
            let mut info = FILE_REMOTE_PROTOCOL_INFO::default();
            // SAFETY: The live handle and correctly sized output are valid for this call.
            let result = unsafe {
                GetFileInformationByHandleEx(
                    file.as_raw_handle(),
                    FileRemoteProtocolInfo,
                    (&raw mut info).cast(),
                    size_of::<FILE_REMOTE_PROTOCOL_INFO>() as u32,
                )
            };
            assert_eq!(result, 0);
            std::io::Error::last_os_error().raw_os_error().unwrap()
        };
        assert_eq!(remote_info_error(&deny_write), remote_info_error(&local));
    }
    assert!(OpenOptions::new().write(true).open(&path).is_err());
    // SAFETY: The file is live and we create an unnamed read-only mapping.
    let section = unsafe {
        CreateFileMappingW(
            deny_write.as_raw_handle(),
            null(),
            PAGE_READONLY,
            0,
            0,
            null(),
        )
    };
    assert!(!section.is_null(), "{}", std::io::Error::last_os_error());
    // SAFETY: Windows transferred a valid section handle.
    let section = unsafe { OwnedHandle::from_raw_handle(section) };
    drop(deny_write);
    let write_after_cleanup = OpenOptions::new().write(true).open(&path).unwrap();
    drop(write_after_cleanup);
    drop(section);

    let mut handle = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_NO_RECALL)
        .open(&path)
        .unwrap();
    let mut bytes = vec![0; original.len()];
    handle.read_exact(&mut bytes).unwrap();
    assert_eq!(bytes, original);
    probe_mounted_name(&handle, original);
    if !local_unc && software_key {
        assert_local_winfsp_denies_executable_access(&scratch.0, &path, original);
    }
    let outsider = Command::new(std::env::current_exe().unwrap())
        .args(["verify_winfsp_denies_unrelated_process", "--ignored"])
        .env("MEXASAFE_WINFSP_OUTSIDER_FILE", &path)
        .output()
        .unwrap();
    assert!(
        outsider.status.success(),
        "{}",
        String::from_utf8_lossy(&outsider.stdout)
    );
    let replacement = b"new synthetic version";
    handle.seek(SeekFrom::Start(0)).unwrap();
    handle.write_all(replacement).unwrap();
    handle.set_len(replacement.len() as u64).unwrap();
    handle.sync_all().unwrap();

    let read_head = || {
        let guard = mount._state.lock().unwrap();
        let worker = guard.workspace.worker.as_ref().unwrap();
        let head = worker.storage.head(&worker.key).unwrap().unwrap();
        let files = worker
            .storage
            .read_directory(&worker.key, head.root)
            .unwrap();
        let mut bytes = Vec::new();
        worker
            .storage
            .read_object(&worker.key, &files[0].target, &mut bytes)
            .unwrap();
        (head, bytes)
    };
    let (first_save, bytes) = read_head();
    assert_ne!(first_save, old_head);
    assert_eq!(bytes, replacement);

    drop(handle);
    let temporary = mount_path.join("temporary.bin");
    let atomic_replacement = b"replacement written to a separate file";
    let mut scratch_file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temporary)
        .unwrap();
    scratch_file.write_all(atomic_replacement).unwrap();
    scratch_file.sync_all().unwrap();
    drop(scratch_file);
    assert_eq!(read_head(), (first_save, replacement.to_vec()));
    fs::rename(&temporary, &path).unwrap();
    let (saved, bytes) = read_head();
    assert_ne!(saved, first_save);
    assert_eq!(bytes, atomic_replacement);

    let path_wide: Vec<_> = path.as_os_str().encode_wide().chain([0]).collect();
    let descriptor = Descriptor::parse(file_security).unwrap();
    // SAFETY: The synthetic file path and descriptor remain live.
    let preserved = unsafe {
        SetFileSecurityW(
            path_wide.as_ptr(),
            DACL_SECURITY_INFORMATION,
            descriptor.attributes().lpSecurityDescriptor,
        )
    };
    assert_ne!(preserved, 0, "{}", std::io::Error::last_os_error());
    let changed = Descriptor::parse("D:P(A;;FR;;;WD)").unwrap();
    // SAFETY: This probes a DACL change on the disposable mounted file.
    let rejected = unsafe {
        SetFileSecurityW(
            path_wide.as_ptr(),
            DACL_SECURITY_INFORMATION,
            changed.attributes().lpSecurityDescriptor,
        )
    };
    assert_eq!(rejected, 0);
    assert_eq!(
        std::io::Error::last_os_error().kind(),
        std::io::ErrorKind::PermissionDenied
    );

    let replace_file_bytes = b"replacement published through ReplaceFile";
    {
        use windows_sys::Win32::Storage::FileSystem::{FILE_GENERIC_WRITE, WRITE_DAC};

        let mut draft = OpenOptions::new()
            .access_mode(FILE_GENERIC_WRITE | WRITE_DAC)
            .write(true)
            .create_new(true)
            .open(&temporary)
            .unwrap();
        draft.write_all(replace_file_bytes).unwrap();
        draft.sync_all().unwrap();
    }
    let temporary_wide: Vec<_> = temporary.as_os_str().encode_wide().chain([0]).collect();
    // SAFETY: Both terminated paths refer to files on the disposable mount.
    let replaced = unsafe {
        ReplaceFileW(
            path_wide.as_ptr(),
            temporary_wide.as_ptr(),
            null(),
            0,
            null(),
            null(),
        )
    };
    assert_ne!(replaced, 0, "{}", std::io::Error::last_os_error());
    let (replace_file_head, bytes) = read_head();
    assert_ne!(replace_file_head, saved);
    assert_eq!(bytes, replace_file_bytes);

    let mut handle = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .unwrap();
    let abandoned_backup = mount_path.join("abandoned-save");
    fs::rename(&path, &abandoned_backup).unwrap();
    assert!(fs::File::open(&path).is_err());
    assert_eq!(fs::read(&abandoned_backup).unwrap(), replace_file_bytes);
    assert_eq!(
        read_head(),
        (replace_file_head, replace_file_bytes.to_vec())
    );
    // ADR 0776: touch a file-backed page before revocation. The test never
    // transfers this unnamed, non-inheritable section to another process.
    let mapped = (!local_unc && software_key).then(|| HeldPage::map(&handle));
    if let Some(view) = &mapped {
        assert_eq!(view.read_byte(), Some(replace_file_bytes[0]));
    }
    match removal {
        Removal::Explicit => authority.revoke(session, RevokeReason::KeyRemoved).unwrap(),
        Removal::SoftwareKey => authenticator.unwrap().disconnect(&authority),
        Removal::Fido(device) => {
            let mut authenticator = authenticator.unwrap();
            assert!(
                !device.removed().unwrap(),
                "key was unplugged before the retained handle was ready"
            );
            println!("Retained handle ready. Unplug the physical FIDO key.");
            let deadline = Instant::now() + Duration::from_secs(180);
            while !device
                .removed()
                .expect("physical FIDO removal notification")
            {
                assert!(
                    Instant::now() < deadline,
                    "no physical FIDO removal notification"
                );
                authenticator.confirm_present(&authority);
                std::thread::sleep(Duration::from_millis(100));
            }
            println!("Received physical FIDO interface removal notification.");
            authenticator.disconnect(&authority);
        }
        Removal::WorkstationLock => {
            let windows_session = execution.windows_session;
            authority
                .revoke_for_lifecycle(
                    Some(windows_session.wrapping_add(1)),
                    RevokeReason::WorkstationLocked,
                )
                .unwrap();
            let mut byte = [0];
            handle.read_exact(&mut byte).unwrap();
            assert_eq!(byte, [replace_file_bytes[0]]);
            authority
                .revoke_for_lifecycle(Some(windows_session), RevokeReason::WorkstationLocked)
                .unwrap();
        }
        Removal::Sleep => authority
            .revoke_for_lifecycle(None, RevokeReason::Sleep)
            .unwrap(),
    }
    if let Some(view) = &mapped {
        let observed = view.read_byte();
        assert!(observed.is_none() || observed == Some(replace_file_bytes[0]));
        println!(
            "Cached mapped byte readable before holder exit: {}",
            observed.is_some()
        );
    }
    handle.seek(SeekFrom::Start(0)).unwrap();
    assert!(handle.read(&mut [0]).is_err());
    assert!(handle.write_all(b"denied").is_err());
    assert!(handle.sync_all().is_err());
    assert!(fs::File::open(abandoned_backup).is_err());
    assert!(OpenOptions::new().read(true).open(path).is_err());
    assert_eq!(
        read_head(),
        (replace_file_head, replace_file_bytes.to_vec())
    );
    drop(mapped);
    drop(handle);
    drop(mount);
    if local_unc {
        assert!(super::local_unc_available(mount_path.to_str().unwrap()));
    }
}

fn assert_local_winfsp_denies_executable_access(scratch: &Path, mounted: &Path, bytes: &[u8]) {
    use windows_sys::Win32::{
        Foundation::{ERROR_ACCESS_DENIED, ERROR_NOT_SUPPORTED, GENERIC_EXECUTE, GENERIC_READ},
        System::Memory::PAGE_EXECUTE_READ,
    };

    let execute_open = |path: &Path| {
        OpenOptions::new()
            .access_mode(GENERIC_READ | GENERIC_EXECUTE)
            .open(path)
    };
    let execute_mapping = |file: &fs::File| {
        // SAFETY: The file remains live during creation. No view is mapped or executed.
        let section = unsafe {
            CreateFileMappingW(
                file.as_raw_handle(),
                null(),
                PAGE_EXECUTE_READ,
                0,
                0,
                null(),
            )
        };
        if section.is_null() {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: The successful call transferred the section handle.
        Ok(unsafe { OwnedHandle::from_raw_handle(section) })
    };

    let control = scratch.join("execute-control.bin");
    fs::write(&control, bytes).unwrap();
    drop(execute_mapping(&execute_open(&control).unwrap()).unwrap());
    let execute_error = execute_open(mounted).unwrap_err().raw_os_error().unwrap() as u32;
    let data = fs::File::open(mounted).unwrap();
    let mapping_error = execute_mapping(&data).unwrap_err().raw_os_error().unwrap() as u32;
    eprintln!(
        "Executable access: NTFS open and section succeeded; WinFsp open {execute_error}, section {mapping_error}"
    );
    assert!(matches!(
        execute_error,
        ERROR_ACCESS_DENIED | ERROR_NOT_SUPPORTED
    ));
    assert_eq!(mapping_error, ERROR_ACCESS_DENIED);
}

struct HeldPage {
    view: MEMORY_MAPPED_VIEW_ADDRESS,
    _section: OwnedHandle,
}

impl HeldPage {
    fn map(file: &fs::File) -> Self {
        // SAFETY: The fixture owns a live file and requests a read-only,
        // unnamed mapping with default non-inheritable security attributes.
        let section = unsafe {
            CreateFileMappingW(file.as_raw_handle(), null(), PAGE_READONLY, 0, 0, null())
        };
        assert!(!section.is_null(), "{}", std::io::Error::last_os_error());
        // SAFETY: The successful call transferred a new handle.
        let section = unsafe { OwnedHandle::from_raw_handle(section) };
        let mut flags = 0;
        // SAFETY: The handle and output storage are live.
        assert_ne!(
            unsafe { GetHandleInformation(section.as_raw_handle(), &mut flags) },
            0
        );
        assert_eq!(flags & HANDLE_FLAG_INHERIT, 0);
        // SAFETY: The read-only section covers at least the first byte of the fixture.
        let view = unsafe { MapViewOfFile(section.as_raw_handle(), FILE_MAP_READ, 0, 0, 1) };
        assert!(!view.Value.is_null(), "{}", std::io::Error::last_os_error());
        Self {
            view,
            _section: section,
        }
    }

    fn read_byte(&self) -> Option<u8> {
        // Read through Windows so a revoked or unfaultable page is reported as
        // a failed read instead of raising an in-page exception in the test.
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn ReadProcessMemory(
                process: windows_sys::Win32::Foundation::HANDLE,
                address: *const std::ffi::c_void,
                output: *mut std::ffi::c_void,
                length: usize,
                read: *mut usize,
            ) -> i32;
        }
        let mut byte = 0u8;
        let mut read = 0usize;
        // SAFETY: The address is from this process's owned view and the outputs are live.
        let ok = unsafe {
            ReadProcessMemory(
                GetCurrentProcess(),
                self.view.Value,
                (&mut byte as *mut u8).cast(),
                1,
                &mut read,
            )
        };
        (ok != 0 && read == 1).then_some(byte)
    }
}

impl Drop for HeldPage {
    fn drop(&mut self) {
        // SAFETY: This object exclusively owns the mapped view.
        unsafe { UnmapViewOfFile(self.view) };
    }
}

const INITIAL: VersionId = VersionId([4; 16]);

fn fixture_authority(
    execution: ExecutionIdentity,
    wait_for_delivery: bool,
) -> (Arc<Coordinator>, DocumentTarget) {
    fixture_authority_for(
        execution,
        wait_for_delivery,
        &[Operation::View, Operation::Edit],
    )
}

fn fixture_authority_for(
    execution: ExecutionIdentity,
    wait_for_delivery: bool,
    operations: &[Operation],
) -> (Arc<Coordinator>, DocumentTarget) {
    fixture_authority_for_epoch(execution, wait_for_delivery, operations, [8; 8])
}

fn fixture_authority_for_epoch(
    execution: ExecutionIdentity,
    wait_for_delivery: bool,
    operations: &[Operation],
    epoch: [u8; 8],
) -> (Arc<Coordinator>, DocumentTarget) {
    let vault = VaultId([2; 16]);
    let resource = ResourceId([3; 16]);
    let credential = [5; 16];
    let authority = Arc::new(Coordinator::new(
        epoch,
        1,
        vec![Grant {
            principal: execution.principal,
            vault,
            resources: vec![resource],
            operations: operations.to_vec(),
        }],
    ));
    let attempt = authority
        .begin_authentication(
            u64::MAX,
            ApprovalIntent {
                execution,
                vault,
                resources: vec![resource],
                operations: operations.to_vec(),
                credential,
                presence_profile: PresenceProfile::ConnectionMonitored,
                expires_at: u64::MAX,
            },
        )
        .unwrap();
    let session = attempt.session;
    let evidence = AuthenticationEvidence {
        challenge: attempt.challenge,
        credential,
        execution,
        presence_profile: PresenceProfile::ConnectionMonitored,
        presence_valid_until: u64::MAX,
    };
    if wait_for_delivery {
        authority.activate_reader(session, evidence).unwrap();
    } else {
        authority.activate(session, evidence).unwrap();
    }
    (
        authority,
        DocumentTarget {
            session,
            vault,
            resource,
        },
    )
}

#[test]
fn view_scratch_can_write_but_cannot_replace_the_protected_document() {
    use crate::documents::endpoint::workspace::{
        Mutation,
        windows::{Data, NativeOpen, Reply, Request},
    };
    use windows_sys::{
        Wdk::Storage::FileSystem::{FILE_CREATE, FILE_NON_DIRECTORY_FILE, FILE_OPEN},
        Win32::{
            Foundation::{GENERIC_READ, GENERIC_WRITE},
            Storage::FileSystem::{DELETE, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE},
        },
    };

    let execution = ExecutionIdentity {
        principal: PrincipalId([1; 16]),
        logon: 2,
        windows_session: 3,
        process_instance: [4; 16],
        profile: ProfileId([5; 16]),
    };
    let (authority, target) = fixture_authority_for(execution, false, &[Operation::View]);
    let scratch = Scratch::create();
    let (mut document, _) = fixture_document(&scratch, target, "Original", b"vault data");
    assert!(matches!(
        document.bind_collection_workspace(VersionId([0xff; 16])),
        Err(crate::documents::DocumentError::StaleVersion)
    ));
    assert!(document.collection_workspace_root.is_none());
    document.bind_collection_workspace(INITIAL).unwrap();
    assert!(document.collection_workspace_root.is_some());
    let peer = BoundPeer::winfsp_fixture(execution).unwrap();
    let mut workspace = WindowsWorkspace::new(
        WorkspacePeer::winfsp_fixture(target.session, peer),
        document,
        INITIAL,
        32,
        edit_workspace_budget(32, true),
    )
    .unwrap();
    workspace.enable_view_scratch();
    workspace
        .dispatch_bound(
            &authority,
            execution,
            Request::ListRootPage {
                offset: 0,
                limit: 1,
            },
            &|| Ok(()),
            |data| {
                let Data::Root([primary]) = data else {
                    panic!("listing did not return the primary metadata");
                };
                assert_eq!((primary.name, primary.length), ("Original", 10));
                Ok(())
            },
        )
        .unwrap();
    assert!(workspace.workspace.is_none());
    let open = |path, desired_access, disposition| {
        Request::Open(NativeOpen {
            path,
            desired_access,
            share_access: FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            disposition,
            create_options: FILE_NON_DIRECTORY_FILE,
            custom_security: false,
        })
    };
    let mut dispatch =
        |request| workspace.dispatch_bound(&authority, execution, request, &|| Ok(()), |_| Ok(()));
    let Reply::Opened {
        file: temporary, ..
    } = dispatch(open(
        r"\Scratch",
        GENERIC_READ | GENERIC_WRITE | DELETE,
        FILE_CREATE,
    ))
    .unwrap()
    else {
        panic!("temporary open did not return a handle");
    };
    dispatch(Request::Write {
        file: temporary,
        offset: 0,
        bytes: b"ephemeral",
        return_position: false,
    })
    .unwrap();
    assert!(matches!(
        dispatch(Request::Flush { file: temporary }).unwrap(),
        Reply::Flushed(None)
    ));
    assert!(dispatch(open(r"\Original", GENERIC_WRITE, FILE_OPEN)).is_err());
    assert!(
        dispatch(Request::Mutate(Mutation::RenameTemporary {
            handle: temporary,
            destination: "ORIGINAL",
            replace_existing: true,
        }))
        .is_err()
    );
    let Reply::Opened { file: original, .. } =
        dispatch(open(r"\Original", GENERIC_READ, FILE_OPEN)).unwrap()
    else {
        panic!("read-only document open did not return a handle");
    };
    assert!(
        dispatch(Request::Write {
            file: original,
            offset: 0,
            bytes: b"replacement",
            return_position: false,
        })
        .is_err()
    );
    for (file, expected) in [
        (original, b"vault data".as_slice()),
        (temporary, b"ephemeral"),
    ] {
        workspace
            .dispatch_bound(
                &authority,
                execution,
                Request::Read {
                    file,
                    offset: 0,
                    length: 32,
                },
                &|| Ok(()),
                |data| {
                    let Data::Bytes(bytes) = data else {
                        panic!("read did not return bytes");
                    };
                    assert_eq!(bytes, expected);
                    Ok(())
                },
            )
            .unwrap();
    }
    authority
        .revoke(target.session, RevokeReason::IsolationFailed)
        .unwrap();
    assert!(
        workspace
            .dispatch_bound(
                &authority,
                execution,
                Request::Write {
                    file: temporary,
                    offset: 0,
                    bytes: b"revoked",
                    return_position: false,
                },
                &|| Ok(()),
                |_| Ok(()),
            )
            .is_err()
    );
}

#[test]
fn view_scratch_directories_are_visible_without_publishing() {
    use super::{
        DirectoryEntry, NativeOpen, ResultData, collection, status, write_collection_page,
    };
    use crate::documents::endpoint::workspace::windows::{Reply, Request};
    use windows_sys::{
        Wdk::Storage::FileSystem::{
            FILE_CREATE, FILE_DIRECTORY_FILE, FILE_NON_DIRECTORY_FILE, FILE_OPEN,
        },
        Win32::{
            Foundation::{
                GENERIC_READ, GENERIC_WRITE, STATUS_NOT_A_DIRECTORY, STATUS_OBJECT_NAME_NOT_FOUND,
                STATUS_OBJECT_PATH_NOT_FOUND,
            },
            Storage::FileSystem::{FILE_SHARE_READ, FILE_SHARE_WRITE},
        },
    };

    let caller = ExecutionIdentity {
        principal: PrincipalId([1; 16]),
        logon: 2,
        windows_session: 3,
        process_instance: [4; 16],
        profile: ProfileId([5; 16]),
    };
    let (authority, target) = fixture_authority_for(caller, false, &[Operation::View]);
    let scratch = Scratch::create();
    let (document, original) = fixture_document(&scratch, target, "Primary", b"old");
    assert!(document.collection_workspace_root.is_none());
    let peer = BoundPeer::winfsp_fixture(caller).unwrap();
    let mut controller = WindowsWorkspace::new(
        WorkspacePeer::winfsp_fixture(target.session, peer),
        document,
        INITIAL,
        32,
        edit_workspace_budget(32, true),
    )
    .unwrap();
    controller.enable_view_scratch();
    let mut workspace = WinFspWorkspace::new(Arc::clone(&authority), controller);
    let mut response = ResultData {
        handle: 0,
        id: 0,
        length: 0,
        transferred: 0,
        directory: 0,
    };
    let request = |path| NativeOpen {
        path,
        desired_access: GENERIC_READ | GENERIC_WRITE,
        share_access: FILE_SHARE_READ,
        disposition: FILE_CREATE,
        create_options: FILE_DIRECTORY_FILE,
        custom_security: false,
    };
    let check = || Ok(());
    assert_eq!(
        collection::create_directory(
            &mut workspace,
            caller,
            request(r"\Missing\Cache"),
            &mut response,
            &check,
        ),
        Err(STATUS_OBJECT_PATH_NOT_FOUND)
    );
    for path in [r"\Scratch", r"\Scratch\Σ"] {
        collection::create_directory(&mut workspace, caller, request(path), &mut response, &check)
            .unwrap();
        assert_eq!((response.transferred, response.directory), (1, 1));
    }
    let cache = response.handle;
    for (path, expected_status) in [
        (r"\Scratch\ς\Absent", STATUS_OBJECT_NAME_NOT_FOUND),
        (r"\Scratch\Absent\File", STATUS_OBJECT_PATH_NOT_FOUND),
    ] {
        let directory = collection::create_directory(
            &mut workspace,
            caller,
            NativeOpen {
                desired_access: GENERIC_READ,
                disposition: FILE_OPEN,
                ..request(path)
            },
            &mut response,
            &check,
        );
        assert_eq!(directory, Err(expected_status), "directory open for {path}");
        let result = workspace.workspace.dispatch_bound(
            &authority,
            caller,
            Request::Open(NativeOpen {
                desired_access: GENERIC_READ,
                disposition: FILE_OPEN,
                create_options: FILE_NON_DIRECTORY_FILE,
                ..request(path)
            }),
            &check,
            |_| Ok(()),
        );
        assert_eq!(result.err().map(status), Some(expected_status));
    }
    let Reply::Opened { file, .. } = workspace
        .workspace
        .dispatch_bound(
            &authority,
            caller,
            Request::Open(NativeOpen {
                create_options: FILE_NON_DIRECTORY_FILE,
                ..request(r"\Scratch\ς\Working")
            }),
            &check,
            |_| Ok(()),
        )
        .unwrap()
    else {
        panic!("nested scratch file did not open");
    };
    assert_eq!(
        collection::create_directory(
            &mut workspace,
            caller,
            NativeOpen {
                desired_access: GENERIC_READ,
                disposition: FILE_OPEN,
                ..request(r"\Scratch\Σ\Working")
            },
            &mut response,
            &check,
        ),
        Err(STATUS_NOT_A_DIRECTORY)
    );
    let mut page = [DirectoryEntry {
        id: 0,
        directory: 0,
        length: 0,
        revision_time: 0,
        name: [0; 256],
    }];
    write_collection_page(&mut workspace, caller, cache, 0, &mut page, &mut response).unwrap();
    assert_eq!(response.transferred, 1);
    assert_eq!(String::from_utf16(&page[0].name[..7]).unwrap(), "Working");
    assert!(matches!(
        workspace.workspace.dispatch_bound(
            &authority,
            caller,
            Request::Open(NativeOpen {
                desired_access: GENERIC_READ,
                disposition: FILE_OPEN,
                create_options: FILE_NON_DIRECTORY_FILE,
                share_access: FILE_SHARE_READ | FILE_SHARE_WRITE,
                ..request(r"\Scratch\Σ\Working")
            }),
            &check,
            |_| Ok(()),
        ),
        Ok(Reply::Opened { .. })
    ));
    workspace
        .workspace
        .dispatch_bound(
            &authority,
            caller,
            Request::Write {
                file,
                offset: 0,
                bytes: b"private scratch",
                return_position: false,
            },
            &check,
            |_| Ok(()),
        )
        .unwrap();
    let flushed = workspace
        .workspace
        .dispatch_bound(&authority, caller, Request::Flush { file }, &check, |_| {
            Ok(())
        })
        .unwrap();
    assert!(matches!(flushed, Reply::Flushed(None)));
    workspace
        .workspace
        .settle_collection(&authority, caller, &check)
        .unwrap();
    let worker = workspace.workspace.worker.as_ref().unwrap();
    let retained = worker.storage.head(&worker.key).unwrap().unwrap();
    assert_eq!(retained.root, original.root);
    assert_eq!(retained.sequence, original.sequence);
}

fn fixture_document(
    scratch: &Scratch,
    target: DocumentTarget,
    name: &str,
    original: &[u8],
) -> (SessionDocument, Head) {
    let scope = CollectionIdentity {
        vault: target.vault,
        collection: [9; 16],
        key_id: [10; 16],
    };
    let key = CollectionKey::generate(scope).unwrap();
    let mut storage = Store::create(&scratch.0.join("sealed.db"), scope).unwrap();
    let old_head = stage_workspace_document(&mut storage, &key, target.resource, name, original);
    (
        SessionDocument::new(target, Vec::new(), storage, key),
        old_head,
    )
}

#[test]
fn protected_companion_save_retires_only_the_exact_workspace_checkpoint() {
    use crate::documents::{
        DocumentError, EditRequest, SaveInputs, SaveScope, WorkspaceCompanion,
        commit_gate::CommitGate, save_existing_for,
    };
    use vault_core::storage::sqlite::{EditCheckpointScope, Error as StorageError};

    let caller = ExecutionIdentity {
        principal: PrincipalId([1; 16]),
        logon: 2,
        windows_session: 3,
        process_instance: [4; 16],
        profile: ProfileId([5; 16]),
    };
    let (authority, target) =
        fixture_authority_for(caller, false, &[Operation::View, Operation::Edit]);
    let scratch = Scratch::create();
    let (mut document, original) = fixture_document(&scratch, target, "Primary", b"old");
    let scope = EditCheckpointScope {
        principal: caller.principal,
        resource: target.resource,
    };
    let checkpoint = document
        .storage
        .begin_version_write()
        .unwrap()
        .stage_workspace_checkpoint(&document.key, scope, None, INITIAL, 4, &b"note"[..])
        .unwrap()
        .publish()
        .unwrap();
    let mut gate = CommitGate::default();
    let mut save = |workspace_checkpoint| {
        let mut bytes = &b"note"[..];
        save_existing_for(
            &authority,
            &mut document.storage,
            &document.key,
            caller,
            EditRequest {
                target,
                directories: &[],
                expected_version: INITIAL,
                length: 0,
            },
            SaveInputs {
                primary: None,
                primary_last_write_time: None,
                additions: &mut [WorkspaceCompanion {
                    version: None,
                    name: "Notes",
                    previous_parent: "",
                    expected_directory: Some(original.root.directory),
                    length: 4,
                    source: Some(&mut bytes),
                    last_write_time: None,
                }],
                directories: &[],
                gate: Some(&mut gate),
                workspace_checkpoint: Some(workspace_checkpoint),
            },
            &|| Ok(()),
            SaveScope::Local,
        )
    };
    let mut stale = checkpoint;
    stale.id = VersionId([0xff; 16]);
    assert!(matches!(
        save(stale),
        Err(DocumentError::Storage(StorageError::Conflict))
    ));
    let saved = save(checkpoint).unwrap();
    assert_eq!(saved.head.sequence, original.sequence + 1);
    assert_eq!(saved.version, INITIAL);
    assert_eq!(
        document
            .storage
            .workspace_checkpoint(&document.key, scope)
            .unwrap(),
        None
    );
}

#[test]
fn authenticated_collection_checkpoint_restores_changes_for_protected_save() {
    use std::io::{Read, Write};

    use vault_core::storage::{
        sqlite::EditCheckpointScope,
        workspace_checkpoint::{
            CompanionChange, DraftPath, NewDirectory, PrimaryChange, WorkspaceCheckpoint,
        },
    };

    let caller = ExecutionIdentity {
        principal: PrincipalId([1; 16]),
        logon: 2,
        windows_session: 3,
        process_instance: [4; 16],
        profile: ProfileId([5; 16]),
    };
    let (authority, target) =
        fixture_authority_for(caller, false, &[Operation::View, Operation::Edit]);
    let scratch = Scratch::create();
    let (mut document, original) = fixture_document(&scratch, target, "Primary", b"old");
    let scope = EditCheckpointScope {
        principal: caller.principal,
        resource: target.resource,
    };
    let directory = [24; 16];
    let mut index = WorkspaceCheckpoint {
        approved_root: original.root,
        primary: Some(PrimaryChange {
            content_length: Some(3),
            last_write_time: None,
        }),
        directories: vec![NewDirectory {
            path: DraftPath::new("Notes").unwrap(),
            parent: original.root.directory,
            directory,
        }],
        companions: vec![CompanionChange::Write {
            path: DraftPath::new(r"Notes\Summary").unwrap(),
            directory,
            previous: None,
            length: 5,
            last_write_time: None,
        }],
    };
    let stage = |document: &mut SessionDocument, index: &WorkspaceCheckpoint, previous| {
        let (length, reader) = index.encode([&b"new"[..], &b"draft"[..]]).unwrap();
        document
            .storage
            .begin_version_write()
            .unwrap()
            .stage_workspace_checkpoint(&document.key, scope, previous, INITIAL, length, reader)
            .unwrap()
            .publish()
            .unwrap()
    };
    let good = stage(&mut document, &index, None);
    index.approved_root.revision = [63; 16];
    let wrong_root = stage(&mut document, &index, Some(good));
    assert!(matches!(
        document.select_edit_checkpoint(caller, INITIAL, false),
        Err(crate::documents::DocumentError::CheckpointUnavailable)
    ));
    assert!(document.collection_workspace_root.is_none());
    document
        .select_edit_checkpoint(caller, INITIAL, true)
        .unwrap();
    document.enable_folder_wide_edit(true);
    assert!(matches!(
        document.prepare_named_workspace(&authority, caller, INITIAL, 32, 96),
        Err(crate::documents::endpoint::OpenError::Document(
            crate::documents::DocumentError::CheckpointUnavailable
        ))
    ));
    index.approved_root = original.root;
    let before = stage(&mut document, &index, Some(wrong_root));
    document
        .select_edit_checkpoint(caller, INITIAL, true)
        .unwrap();
    let mut recovered = document
        .prepare_named_workspace(&authority, caller, INITIAL, 32, 96)
        .unwrap();
    let edit = recovered.edit.as_mut().unwrap();
    let id = edit.stream_id(r"Notes\Summary").unwrap();
    edit.stream_mut(id).unwrap().write_all(b"final").unwrap();
    document
        .checkpoint_named_workspace(&authority, caller, &mut recovered, &|| Ok(()))
        .unwrap();
    assert_ne!(
        document
            .storage
            .workspace_checkpoint(&document.key, scope)
            .unwrap(),
        Some(before)
    );
    document
        .select_edit_checkpoint(caller, INITIAL, true)
        .unwrap();
    let mut recovered = document
        .prepare_named_workspace(&authority, caller, INITIAL, 32, 96)
        .unwrap();
    let edit = recovered.edit.as_ref().unwrap();
    for (name, expected) in [("Primary", &b"new"[..]), (r"Notes\Summary", &b"final"[..])] {
        let id = edit.stream_id(name).unwrap();
        let (_, buffer) = edit.buffers().find(|(info, _)| info.id == id).unwrap();
        let mut bytes = Vec::new();
        buffer.reader().read_to_end(&mut bytes).unwrap();
        assert_eq!(bytes, expected);
    }
    assert_eq!(
        document.storage.head(&document.key).unwrap(),
        Some(original)
    );
    let saved = document
        .publish_workspace_primary(&authority, caller, &mut recovered, &|| Ok(()))
        .unwrap()
        .unwrap();
    assert_eq!(saved.head.sequence, original.sequence + 1);
    assert_eq!(
        document
            .storage
            .workspace_checkpoint(&document.key, scope)
            .unwrap(),
        None
    );
}

#[test]
fn configured_folder_write_stages_an_existing_sibling_and_commits_its_exact_bytes() {
    use super::{DirectoryEntry, ResultData, write_root_page};
    use crate::documents::endpoint::workspace::windows::{NativeOpen, Reply, Request};
    use windows_sys::Wdk::Storage::FileSystem::{FILE_NON_DIRECTORY_FILE, FILE_OPEN};
    use windows_sys::Win32::{
        Foundation::{GENERIC_READ, GENERIC_WRITE},
        Storage::FileSystem::FILE_SHARE_READ,
    };

    let caller = ExecutionIdentity {
        principal: PrincipalId([1; 16]),
        logon: 2,
        windows_session: 3,
        process_instance: [4; 16],
        profile: ProfileId([5; 16]),
    };
    let (authority, target) =
        fixture_authority_for(caller, false, &[Operation::View, Operation::Edit]);
    let scratch = Scratch::create();
    let identity = CollectionIdentity {
        vault: target.vault,
        collection: [9; 16],
        key_id: [10; 16],
    };
    let key = CollectionKey::generate(identity).unwrap();
    let mut store = Store::create(&scratch.0.join("folder-write.db"), identity).unwrap();
    let sibling = ResourceId([33; 16]);
    let initial = stage_workspace_documents(
        &mut store,
        &key,
        &[
            (target.resource, "Original", b"primary"),
            (sibling, "Companion", b"old"),
        ],
    );
    let mut document = SessionDocument::new(target, Vec::new(), store, key);
    document.bind_collection_workspace(INITIAL).unwrap();
    let entry = document
        .workspace_collection_named_entry(&authority, caller, "Companion")
        .unwrap()
        .unwrap();
    let peer = BoundPeer::winfsp_fixture(caller).unwrap();
    let mut workspace = WindowsWorkspace::new(
        WorkspacePeer::winfsp_fixture(target.session, peer),
        document,
        INITIAL,
        32,
        edit_workspace_budget(32, true),
    )
    .unwrap();
    assert!(
        workspace
            .stage_folder_file(&authority, caller, "Companion", &entry)
            .is_err()
    );
    workspace
        .worker
        .as_mut()
        .unwrap()
        .enable_folder_wide_edit(true);
    let mut provider = WinFspWorkspace::new(Arc::clone(&authority), workspace);
    let mut page = [const {
        DirectoryEntry {
            id: 0,
            directory: 0,
            length: 0,
            revision_time: 0,
            name: [0; 256],
        }
    }; 4];
    let mut info = ResultData {
        handle: 0,
        id: 0,
        length: 0,
        transferred: 0,
        directory: 0,
    };
    let sibling_metadata = |page: &[DirectoryEntry]| {
        let entry = page
            .iter()
            .find(|row| {
                row.name[..10]
                    .iter()
                    .copied()
                    .eq("Companion\0".encode_utf16())
            })
            .unwrap();
        (entry.id, entry.revision_time)
    };
    write_root_page(&mut provider, caller, 0, &mut page, &mut info).unwrap();
    let listed = sibling_metadata(&page[..info.transferred as usize]);
    assert_ne!(listed.1, 0, "the vault fixture supplied a dated version");
    provider
        .workspace
        .stage_folder_file(&authority, caller, "Companion", &entry)
        .unwrap();
    let Reply::Opened { file, .. } = provider
        .workspace
        .dispatch_bound(
            &authority,
            caller,
            Request::Open(NativeOpen {
                path: r"\Companion",
                desired_access: GENERIC_READ | GENERIC_WRITE,
                share_access: FILE_SHARE_READ,
                disposition: FILE_OPEN,
                create_options: FILE_NON_DIRECTORY_FILE,
                custom_security: false,
            }),
            &|| Ok(()),
            |_| Ok(()),
        )
        .unwrap()
    else {
        panic!("the existing sibling did not open");
    };
    write_root_page(&mut provider, caller, 0, &mut page, &mut info).unwrap();
    assert_eq!(
        sibling_metadata(&page[..info.transferred as usize]),
        listed,
        "staging changed an existing file's native metadata"
    );
    let workspace = &mut provider.workspace;
    assert!(matches!(
        workspace
            .dispatch_bound(
                &authority,
                caller,
                Request::Flush { file },
                &|| Ok(()),
                |_| Ok(())
            )
            .unwrap(),
        Reply::Flushed(None)
    ));
    workspace
        .dispatch_bound(
            &authority,
            caller,
            Request::Write {
                file,
                offset: 0,
                bytes: b"new",
                return_position: false,
            },
            &|| Ok(()),
            |_| Ok(()),
        )
        .unwrap();
    workspace
        .dispatch_bound(
            &authority,
            caller,
            Request::Flush { file },
            &|| Ok(()),
            |_| Ok(()),
        )
        .unwrap();
    let worker = workspace.worker.as_ref().unwrap();
    let saved = worker.storage.head(&worker.key).unwrap().unwrap();
    assert_ne!(saved, initial);
    let entries = worker
        .storage
        .read_directory(&worker.key, saved.root)
        .unwrap();
    let entry = entries
        .iter()
        .find(|entry| entry.name.as_str() == "Companion")
        .unwrap();
    let mut contents = Vec::new();
    worker
        .storage
        .read_object(&worker.key, &entry.target, &mut contents)
        .unwrap();
    assert_eq!(contents, b"new");
    let vault_core::storage::manifest::Target::File {
        created_at,
        last_write_time: None,
        ..
    } = entry.target
    else {
        panic!("the revision time fallback was persisted as an application timestamp");
    };
    let primary = entries
        .iter()
        .find(|entry| entry.name.as_str() == "Original")
        .unwrap();
    assert!(matches!(
        primary.target,
        vault_core::storage::manifest::Target::File {
            version: INITIAL,
            ..
        }
    ));
    write_root_page(&mut provider, caller, 0, &mut page, &mut info).unwrap();
    assert_eq!(
        sibling_metadata(&page[..info.transferred as usize]),
        (listed.0, super::revision_file_time(created_at))
    );
}

#[test]
fn collection_sibling_opens_read_only_without_loading_the_primary() {
    use super::{
        DirectoryEntry, NativeOpen, Request, ResultData, STATUS_ACCESS_DENIED, collection,
        null_mut, write_collection_page, write_root_page,
    };
    use windows_sys::{
        Wdk::Storage::FileSystem::{
            FILE_CREATE, FILE_DIRECTORY_FILE, FILE_NON_DIRECTORY_FILE, FILE_OPEN, FILE_OPEN_IF,
        },
        Win32::{
            Foundation::{GENERIC_READ, GENERIC_WRITE, STATUS_OBJECT_NAME_COLLISION},
            Storage::FileSystem::FILE_SHARE_READ,
        },
    };

    let caller = ExecutionIdentity {
        principal: PrincipalId([1; 16]),
        logon: 2,
        windows_session: 3,
        process_instance: [4; 16],
        profile: ProfileId([5; 16]),
    };
    let (authority, target) = fixture_authority_for(caller, false, &[Operation::View]);
    let scratch = Scratch::create();
    let identity = CollectionIdentity {
        vault: target.vault,
        collection: [9; 16],
        key_id: [10; 16],
    };
    let key = CollectionKey::generate(identity).unwrap();
    let mut store = Store::create(&scratch.0.join("sealed.db"), identity).unwrap();
    let initial = stage_workspace_documents(
        &mut store,
        &key,
        &[
            (target.resource, "Original", b"vault data"),
            (ResourceId([33; 16]), "Companion", b"sibling data"),
        ],
    );
    let folder = ManifestId {
        directory: [13; 16],
        revision: [14; 16],
    };
    let nested = store
        .stage_object(&key, ResourceId([34; 16]), INITIAL, 6, &b"nested"[..])
        .unwrap();
    let vault_core::storage::manifest::Target::File { created_at, .. } = nested else {
        panic!("staged a file");
    };
    let nested_revision_time = super::revision_file_time(created_at);
    assert!(nested_revision_time > 0);
    store
        .stage_directory(
            &key,
            folder,
            &[Entry {
                name: Name::new("Leaf").unwrap(),
                target: nested,
            }],
        )
        .unwrap();
    let mut root_entries = store.read_directory(&key, initial.root).unwrap();
    root_entries.push(Entry {
        name: Name::new("Subfolder").unwrap(),
        target: vault_core::storage::manifest::Target::Directory(folder),
    });
    let root = ManifestId {
        revision: [15; 16],
        ..initial.root
    };
    store.stage_directory(&key, root, &root_entries).unwrap();
    let prepared = store.prepare(&key, Some(initial), root).unwrap();
    store.publish(prepared).unwrap();
    let mut document = SessionDocument::new(target, Vec::new(), store, key);
    let peer = BoundPeer::winfsp_fixture(caller).unwrap();
    document.bind_collection_workspace(INITIAL).unwrap();
    let mut workspace = WinFspWorkspace::new(
        Arc::clone(&authority),
        WindowsWorkspace::new(
            WorkspacePeer::winfsp_fixture(target.session, peer),
            document,
            INITIAL,
            32,
            edit_workspace_budget(32, false),
        )
        .unwrap(),
    );
    let open = |desired_access| NativeOpen {
        path: r"\Companion",
        desired_access,
        share_access: FILE_SHARE_READ,
        disposition: FILE_OPEN,
        create_options: FILE_NON_DIRECTORY_FILE,
        custom_security: false,
    };
    let mut result = ResultData {
        handle: 0,
        id: 0,
        length: 0,
        transferred: 0,
        directory: 0,
    };
    let mut page = [DirectoryEntry {
        id: 0,
        directory: 0,
        length: 0,
        revision_time: 0,
        name: [0; 256],
    }];
    write_root_page(&mut workspace, caller, 0, &mut page, &mut result).unwrap();
    assert_eq!(result.transferred, 1);
    assert_eq!(String::from_utf16(&page[0].name[..8]).unwrap(), "Original");
    write_root_page(&mut workspace, caller, 1, &mut page, &mut result).unwrap();
    assert_eq!(result.transferred, 1);
    assert_eq!(String::from_utf16(&page[0].name[..9]).unwrap(), "Companion");
    assert_eq!(page[0].length, 12);
    assert!(page[0].revision_time > 0);
    write_root_page(&mut workspace, caller, 2, &mut page, &mut result).unwrap();
    assert_eq!(result.transferred, 1);
    assert_eq!(String::from_utf16(&page[0].name[..9]).unwrap(), "Subfolder");
    assert_eq!(page[0].directory, 1);
    assert_eq!(page[0].revision_time, 0);
    write_root_page(&mut workspace, caller, 3, &mut page, &mut result).unwrap();
    assert_eq!(result.transferred, 0);
    assert!(workspace.workspace.workspace.is_none());
    let existing = collection::entry(&workspace, caller, "companion")
        .unwrap()
        .unwrap();
    assert_eq!(
        collection::open(
            &mut workspace,
            caller,
            NativeOpen {
                disposition: FILE_CREATE,
                ..open(GENERIC_WRITE)
            },
            existing,
            &mut result,
        ),
        Err(STATUS_OBJECT_NAME_COLLISION)
    );
    assert_eq!(result.handle, 0);
    assert!(workspace.workspace.workspace.is_none());
    let dir = collection::entry(&workspace, caller, "subfolder")
        .unwrap()
        .unwrap();
    collection::open(
        &mut workspace,
        caller,
        NativeOpen {
            path: r"\Subfolder",
            create_options: FILE_DIRECTORY_FILE,
            ..open(GENERIC_READ)
        },
        dir,
        &mut result,
    )
    .unwrap();
    assert_eq!(result.directory, 1);
    let directory_handle = result.handle;
    write_collection_page(
        &mut workspace,
        caller,
        directory_handle,
        0,
        &mut page,
        &mut result,
    )
    .unwrap();
    assert_eq!(result.transferred, 1);
    assert_eq!(String::from_utf16(&page[0].name[..4]).unwrap(), "Leaf");
    assert_eq!(page[0].revision_time, nested_revision_time);
    assert_eq!((page[0].directory, page[0].length), (0, 6));
    let leaf = collection::entry(&workspace, caller, r"subfolder\leaf")
        .unwrap()
        .unwrap();
    collection::open(
        &mut workspace,
        caller,
        NativeOpen {
            path: r"\Subfolder\Leaf",
            ..open(GENERIC_READ)
        },
        leaf,
        &mut result,
    )
    .unwrap();
    assert_eq!(
        (result.id, result.directory, result.length),
        (page[0].id, 0, 6)
    );
    let mut nested_bytes = [0; 6];
    collection::operate(
        &mut workspace,
        caller,
        &Request {
            operation: 3,
            pid: 0,
            token: null_mut(),
            name: std::ptr::null(),
            handle: result.handle,
            offset: 0,
            access: 0,
            share: 0,
            options: 0,
            length: nested_bytes.len() as u32,
            buffer: nested_bytes.as_mut_ptr(),
        },
        &mut result,
    )
    .unwrap();
    assert_eq!(&nested_bytes, b"nested");
    let entry = collection::entry(&workspace, caller, "companion")
        .unwrap()
        .unwrap();
    assert_eq!(
        collection::open(
            &mut workspace,
            caller,
            open(GENERIC_WRITE),
            entry,
            &mut result
        ),
        Err(STATUS_ACCESS_DENIED)
    );
    let entry = collection::entry(&workspace, caller, "COMPANION")
        .unwrap()
        .unwrap();
    result.transferred = 0;
    collection::open(
        &mut workspace,
        caller,
        NativeOpen {
            disposition: FILE_OPEN_IF,
            ..open(GENERIC_READ)
        },
        entry,
        &mut result,
    )
    .unwrap();
    assert!(collection::is_handle(result.handle));
    assert_eq!(result.transferred, 0);
    assert!(workspace.workspace.workspace.is_none());
    assert_eq!(result.length, 12);
    let mut output = vec![0; vault_protocol::document::MAX_CONTENT_BYTES + 1];
    let read = Request {
        operation: 3,
        pid: 0,
        token: null_mut(),
        name: std::ptr::null(),
        handle: result.handle,
        offset: 0,
        access: 0,
        share: 0,
        options: 0,
        length: output.len() as u32,
        buffer: output.as_mut_ptr(),
    };
    collection::operate(&mut workspace, caller, &read, &mut result).unwrap();
    assert_eq!(&output[..result.transferred as usize], b"sibling data");
    assert_eq!(output[12], 0);
    assert_eq!(result.transferred, 12);
    let write = Request {
        operation: 4,
        ..read
    };
    assert_eq!(
        collection::operate(&mut workspace, caller, &write, &mut result),
        Err(STATUS_ACCESS_DENIED)
    );
    authority
        .revoke(target.session, RevokeReason::KeyRemoved)
        .unwrap();
    output.fill(0x7b);
    assert!(collection::deliver_metadata(&workspace, caller, || Ok(())).is_err());
    assert!(
        collection::operate(
            &mut workspace,
            caller,
            &Request {
                operation: 3,
                ..write
            },
            &mut result
        )
        .is_err()
    );
    assert!(output.iter().all(|&byte| byte == 0x7b));
}

fn stage_workspace_document(
    storage: &mut Store,
    key: &CollectionKey,
    resource: ResourceId,
    name: &str,
    original: &[u8],
) -> Head {
    stage_workspace_documents(storage, key, &[(resource, name, original)])
}

#[test]
fn collection_rollback_approval_binds_both_heads_and_is_consumed() {
    use crate::coordinator::{
        CollectionRestoreScope, HistoryMaintenanceScope, HistoryMaintenanceSource, PublishError,
    };
    use vault_protocol::document::HistoryPermissions;

    let execution = ExecutionIdentity {
        principal: PrincipalId([1; 16]),
        logon: 2,
        windows_session: 3,
        process_instance: [4; 16],
        profile: ProfileId([5; 16]),
    };
    let collection = CollectionIdentity {
        vault: VaultId([2; 16]),
        collection: [8; 16],
        key_id: [9; 16],
    };
    let resource = ResourceId([3; 16]);
    let credential = [5; 16];
    let authority = Coordinator::new(
        [10; 8],
        1,
        vec![Grant {
            principal: execution.principal,
            vault: collection.vault,
            resources: vec![resource],
            operations: vec![Operation::BrowseMetadata],
        }],
    )
    .with_history_grants(BTreeMap::from([(
        (
            execution.principal,
            collection.vault,
            collection.collection,
            collection.key_id,
        ),
        HistoryPermissions {
            restore_collection: true,
            ..Default::default()
        },
    )]));
    let deadline = authority.now().saturating_add(5000);
    let opened = authority
        .begin_metadata_authentication(
            deadline,
            ApprovalIntent {
                execution,
                vault: collection.vault,
                resources: vec![resource],
                operations: vec![Operation::BrowseMetadata],
                credential,
                presence_profile: PresenceProfile::ConnectionMonitored,
                expires_at: deadline,
            },
        )
        .unwrap();
    authority
        .activate(
            opened.session,
            AuthenticationEvidence {
                challenge: opened.challenge,
                credential,
                execution,
                presence_profile: PresenceProfile::ConnectionMonitored,
                presence_valid_until: deadline,
            },
        )
        .unwrap();

    let scratch = Scratch::create();
    let mut store = Store::create(&scratch.0.join("rollback.db"), collection).unwrap();
    let key = CollectionKey::generate(collection).unwrap();
    let retained = stage_workspace_document(&mut store, &key, resource, "Original", b"old");
    let entries = store.read_directory(&key, retained.root).unwrap();
    let mut publish = |base, revision| {
        let root = ManifestId {
            revision,
            ..retained.root
        };
        store.stage_directory(&key, root, &entries).unwrap();
        let next = store.prepare(&key, Some(base), root).unwrap();
        store.publish(next).unwrap()
    };
    let other = publish(retained, [0x41; 16]);
    let current = publish(other, [0x42; 16]);
    let scope = CollectionRestoreScope {
        binding: HistoryMaintenanceSource {
            source: DocumentTarget {
                session: opened.session,
                vault: collection.vault,
                resource,
            },
            source_execution: execution,
            collection,
            credential,
        },
        current,
        retained,
    };
    let (attempt, _cancellation) = authority
        .begin_history_maintenance(deadline, execution, HistoryMaintenanceScope::Restore(scope))
        .unwrap();
    let mut authenticator = SoftwareAuthenticator::new(
        RecipientIdentity {
            vault: collection.vault,
            principal: execution.principal,
            kind: RecipientKind::Credential,
            record_id: credential,
            key_id: [6; 16],
        },
        "mexasafe.test",
    );
    let mut ledger = Ledger::create(
        &scratch.0.join("rollback-review.db"),
        LedgerKey::from_protected_storage(collection.vault, zeroize::Zeroizing::new([18; 32])),
    )
    .unwrap();
    ledger.insert(authenticator.enrollment([7; 32])).unwrap();
    let enrollment = ledger.current(credential).unwrap();
    let request = enrollment.request(attempt.challenge()).unwrap();
    let proof = authenticator
        .verify_fixture_approval(&authority, &enrollment, attempt.challenge(), &request)
        .unwrap();
    let proof = ledger.accept(attempt.challenge(), proof).unwrap();
    let presence = authenticator.observe(&authority, attempt.session());
    let review = || authority.verify_history_maintenance(attempt, execution, &proof, &presence);
    let incorrect = crate::documents::restore::prepare_collection_restore(
        &mut store,
        &key,
        CollectionRestoreScope {
            retained: other,
            ..scope
        },
        || true,
    )
    .unwrap();
    assert!(matches!(
        authority.commit_collection_restore(review().unwrap(), incorrect, &presence),
        Err(PublishError::Authority(_))
    ));
    assert_eq!(store.head(&key).unwrap(), Some(current));

    let correct =
        crate::documents::restore::prepare_collection_restore(&mut store, &key, scope, || true)
            .unwrap();
    let restored = authority
        .commit_collection_restore(review().unwrap(), correct, &presence)
        .unwrap();
    assert_eq!(restored.sequence, current.sequence + 1);
    assert_eq!(restored.root, retained.root);
    assert!(review().is_err());
}

#[test]
fn collection_workspace_holds_one_encryption_like_rewrite() {
    verify_held_collection_save(false, false);
}

#[test]
fn collection_workspace_retries_the_approved_safe_save_replacement() {
    verify_held_collection_save(true, false);
}

#[test]
fn collection_workspace_retries_replacement_with_the_old_primary_handle() {
    verify_held_collection_save(true, true);
}

fn verify_held_collection_save(replace_primary: bool, retain_target: bool) {
    use crate::documents::{
        DocumentError, OpenError,
        endpoint::workspace::{FileOpen, FileRights, Mutation, MutationEffect, WriteOffset},
    };
    use vault_core::storage::manifest::Target;

    let caller = ExecutionIdentity {
        principal: PrincipalId([1; 16]),
        logon: 2,
        windows_session: 3,
        process_instance: [4; 16],
        profile: ProfileId([5; 16]),
    };
    let (authority, target) =
        fixture_authority_for(caller, false, &[Operation::View, Operation::Edit]);
    let scratch = Scratch::create();
    let original = b"plain ledger\n".repeat(256);
    let changed: Vec<_> = (0..=u8::MAX).cycle().take(4096).collect();
    let (mut document, initial) = fixture_document(&scratch, target, "Original", &original);
    document.bind_collection_workspace(INITIAL).unwrap();
    let mut workspace = document
        .prepare_named_workspace(&authority, caller, INITIAL, 4096, 8192)
        .unwrap();
    let options = FileOpen {
        access: FileRights::ALL,
        share: FileRights::ALL,
        append_only: false,
        delete_on_close: false,
    };
    let file = workspace
        .open_file(&authority, caller, "Original", options)
        .unwrap();
    let previous_stream = workspace
        .edit
        .as_ref()
        .unwrap()
        .primary_stream_id()
        .unwrap();
    let write = if replace_primary {
        workspace
            .create_file(&authority, caller, "Candidate.tmp", 4096, options)
            .unwrap()
    } else {
        file
    };
    workspace
        .mutate_operation(
            &authority,
            caller,
            Mutation::Write {
                handle: write,
                offset: WriteOffset::At(0),
                bytes: &changed,
            },
        )
        .unwrap();
    let outcome = if replace_primary {
        let operation = if retain_target {
            Mutation::ReplaceRetainingTarget {
                handle: write,
                destination: "Original",
                expected_target: previous_stream,
            }
        } else {
            Mutation::RenameTemporary {
                handle: write,
                destination: "Original",
                replace_existing: true,
            }
        };
        let MutationEffect::ReplacePrimary(source) = workspace
            .mutate_operation(&authority, caller, operation)
            .unwrap()
        else {
            panic!("expected a prepared primary replacement");
        };
        document
            .publish_workspace_replacement(&authority, caller, &mut workspace, source, &|| Ok(()))
            .map(Some)
    } else {
        document.save_named_workspace(&authority, caller, &mut workspace, file)
    };
    let Err(OpenError::Document(DocumentError::BulkReviewRequired(held))) = outcome else {
        panic!("expected the first save to be held");
    };
    assert_eq!(held.summary.newly_encrypted, 1);
    assert_eq!(held.summary.rewritten, 1);
    assert_eq!(held.summary.signature_changes, 0);
    assert_eq!(document.storage.head(&document.key).unwrap(), Some(initial));
    assert!(matches!(
        document.save_named_workspace(&authority, caller, &mut workspace, file),
        Err(OpenError::Document(DocumentError::BulkReviewRequired(repeated))) if repeated == held
    ));

    let mut authenticator = SoftwareAuthenticator::new(
        RecipientIdentity {
            vault: target.vault,
            principal: caller.principal,
            kind: RecipientKind::Credential,
            record_id: [5; 16],
            key_id: [6; 16],
        },
        "mexasafe.test",
    );
    let mut ledger = Ledger::create(
        &scratch.0.join("collection-review.db"),
        LedgerKey::from_protected_storage(target.vault, zeroize::Zeroizing::new([18; 32])),
    )
    .unwrap();
    ledger.insert(authenticator.enrollment([7; 32])).unwrap();
    let attempt = authority
        .begin_collection_review(target.session, caller, 5000)
        .unwrap()
        .unwrap();
    assert_eq!(attempt.candidate, *held);
    let enrollment = ledger.current(attempt.intent.credential).unwrap();
    let request = enrollment.request(attempt.challenge).unwrap();
    let proof = authenticator
        .verify_fixture_approval(&authority, &enrollment, attempt.challenge, &request)
        .unwrap();
    let durable = ledger.accept(attempt.challenge, proof).unwrap();
    let presence = authenticator.observe(&authority, target.session);
    let mut wrong_candidate = attempt.clone();
    wrong_candidate.candidate.fingerprint[0] ^= 1;
    assert!(
        authority
            .approve_collection_save(&wrong_candidate, &durable, &presence)
            .is_err()
    );
    authority
        .approve_collection_save(&attempt, &durable, &presence)
        .unwrap();
    assert!(
        authority
            .publish_edit(caller, target, |_| -> Result<(), ()> {
                panic!("ordinary publication must not bypass the reviewed candidate")
            })
            .is_err()
    );

    document
        .retry_held_collection_save(&authority, caller, &mut workspace, &|| Ok(()))
        .unwrap();
    let saved = document.storage.head(&document.key).unwrap().unwrap();
    assert_eq!(saved.sequence, initial.sequence + 1);
    let entries = document
        .storage
        .read_directory(&document.key, saved.root)
        .unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].name.as_str(), "Original");
    let Target::File { version, .. } = entries[0].target else {
        panic!("expected the reviewed file");
    };
    let mut published = Vec::new();
    document
        .storage
        .read_object(&document.key, &entries[0].target, &mut published)
        .unwrap();
    assert_eq!(published, changed);
    if retain_target {
        let reopened = workspace
            .open_file(&authority, caller, "Original", options)
            .unwrap();
        for (handle, expected) in [(file, &original), (reopened, &changed)] {
            let mut observed = Vec::new();
            workspace
                .read_range(&authority, caller, handle, 0, 4096, |bytes| {
                    observed.extend_from_slice(bytes);
                    Ok(())
                })
                .unwrap();
            assert_eq!(&observed, expected);
        }
        workspace
            .mutate(
                &authority,
                caller,
                Mutation::Write {
                    handle: file,
                    offset: WriteOffset::At(0),
                    bytes: b"private",
                },
            )
            .unwrap();
        assert!(
            document
                .save_named_workspace(&authority, caller, &mut workspace, file)
                .unwrap()
                .is_none()
        );
        assert_eq!(document.storage.head(&document.key).unwrap(), Some(saved));
        workspace.close_file(caller, file).unwrap();
        assert!(
            workspace
                .edit
                .as_ref()
                .unwrap()
                .stream_info(previous_stream)
                .is_err()
        );
    }
    assert!(
        authority
            .approve_collection_save(&attempt, &durable, &presence)
            .is_err()
    );
    assert!(
        authority
            .publish_reviewed_collection_save(
                caller,
                target,
                (version, version),
                *held,
                |_| -> Result<(), vault_core::storage::sqlite::Error> {
                    panic!("consumed approval must not publish a second time")
                }
            )
            .is_err()
    );
}

#[test]
fn collection_workspace_holds_bulk_updates_across_flushes() {
    use crate::documents::{
        DocumentError, OpenError,
        endpoint::workspace::{FileOpen, FileRights, Mutation, WriteOffset},
    };
    use vault_protocol::prompt::document_change::CollectionChangeSummary;

    let caller = ExecutionIdentity {
        principal: PrincipalId([1; 16]),
        logon: 2,
        windows_session: 3,
        process_instance: [4; 16],
        profile: ProfileId([5; 16]),
    };
    let (authority, target) =
        fixture_authority_for(caller, false, &[Operation::View, Operation::Edit]);
    let scratch = Scratch::create();
    let (mut document, _) = fixture_document(&scratch, target, "Primary", b"old");
    document.bind_collection_workspace(INITIAL).unwrap();
    let mut workspace = document
        .prepare_named_workspace(&authority, caller, INITIAL, 32, 64)
        .unwrap();
    let options = FileOpen {
        access: FileRights::ALL,
        share: FileRights::ALL,
        append_only: false,
        delete_on_close: false,
    };
    let mut files = Vec::new();
    let write = |handle, bytes| Mutation::Write {
        handle,
        offset: WriteOffset::At(0),
        bytes,
    };
    for name in ["One", "Two", "Three", "Four", "Five"] {
        let file = workspace
            .create_file(&authority, caller, name, 4, options)
            .unwrap();
        workspace
            .mutate_operation(&authority, caller, write(file, b"data"))
            .unwrap();
        files.push(file);
    }
    document
        .save_named_workspace(&authority, caller, &mut workspace, files[0])
        .unwrap()
        .unwrap();
    for &file in &files[..2] {
        workspace
            .mutate_operation(&authority, caller, write(file, b"next"))
            .unwrap();
    }
    let accepted = document
        .save_named_workspace(&authority, caller, &mut workspace, files[0])
        .unwrap()
        .unwrap();
    let quota = document.storage.quota_usage().unwrap();
    for &file in &files[2..] {
        workspace
            .mutate_operation(&authority, caller, write(file, b"next"))
            .unwrap();
    }
    workspace
        .mutate_operation(
            &authority,
            caller,
            Mutation::RenameTemporary {
                handle: files[4],
                destination: "Renamed",
                replace_existing: false,
            },
        )
        .unwrap();
    let expected = CollectionChangeSummary {
        rewritten: 5,
        renamed: 1,
        removed: 0,
        ..Default::default()
    };
    assert!(
        matches!(document.save_named_workspace(&authority, caller, &mut workspace, files[4]),
        Err(OpenError::Document(DocumentError::BulkReviewRequired(held))) if held.summary == expected)
    );
    assert_eq!(
        document.storage.head(&document.key).unwrap(),
        Some(accepted.head)
    );
    assert_eq!(document.storage.quota_usage().unwrap(), quota);
    assert!(matches!(
        workspace.mutate_operation(&authority, caller, write(files[0], b"late")),
        Err(OpenError::Document(DocumentError::BulkReviewRequired(_)))
    ));
    assert!(matches!(
        workspace.create_file(&authority, caller, "Blocked", 4, options),
        Err(OpenError::Document(DocumentError::BulkReviewRequired(_)))
    ));
    workspace
        .read_range(&authority, caller, files[4], 0, 4, |bytes| {
            assert_eq!(bytes, b"next");
            Ok(())
        })
        .unwrap();
}

#[test]
fn collection_workspace_flush_publishes_primary_and_created_file_together() {
    use crate::documents::endpoint::workspace::{
        FileOpen, FileRights, Mutation, MutationEffect, WriteOffset,
    };

    let caller = ExecutionIdentity {
        principal: PrincipalId([1; 16]),
        logon: 2,
        windows_session: 3,
        process_instance: [4; 16],
        profile: ProfileId([5; 16]),
    };
    let (authority, target) =
        fixture_authority_for(caller, false, &[Operation::View, Operation::Edit]);
    let scratch = Scratch::create();
    let (mut document, original) = fixture_document(&scratch, target, "Original", b"old");
    document.bind_collection_workspace(INITIAL).unwrap();
    let mut workspace = document
        .prepare_named_workspace(&authority, caller, INITIAL, 32, 64)
        .unwrap();
    let options = FileOpen {
        access: FileRights::ALL,
        share: FileRights::ALL,
        append_only: false,
        delete_on_close: false,
    };
    let primary = workspace
        .open_file(&authority, caller, "Original", options)
        .unwrap();
    let companion = workspace
        .create_file(&authority, caller, "Companion", 16, options)
        .unwrap();
    let write = |handle, bytes| Mutation::Write {
        handle,
        offset: WriteOffset::At(0),
        bytes,
    };
    workspace
        .mutate_operation(&authority, caller, write(primary, &b"new"[..]))
        .unwrap();
    workspace
        .mutate_operation(&authority, caller, write(companion, &b"first"[..]))
        .unwrap();
    let first = document
        .save_named_workspace(&authority, caller, &mut workspace, companion)
        .unwrap()
        .unwrap();
    assert_eq!(first.head.sequence, original.sequence + 1);
    let entries = document
        .storage
        .read_directory(&document.key, first.head.root)
        .unwrap();
    assert_eq!(entries.len(), 2);
    for (entry, expected) in entries.iter().zip([&b"first"[..], &b"new"[..]]) {
        let mut bytes = Vec::new();
        document
            .storage
            .read_object(&document.key, &entry.target, &mut bytes)
            .unwrap();
        assert_eq!(bytes, expected);
    }
    workspace
        .mutate_operation(
            &authority,
            caller,
            Mutation::RenameTemporary {
                handle: companion,
                destination: "Renamed",
                replace_existing: false,
            },
        )
        .unwrap();
    workspace
        .mutate_operation(&authority, caller, write(companion, &b"again"[..]))
        .unwrap();
    let second = document
        .save_named_workspace(&authority, caller, &mut workspace, primary)
        .unwrap()
        .unwrap();
    assert_eq!(second.head.sequence, first.head.sequence + 1);
    assert_eq!(second.version, first.version);
    let renamed = document
        .storage
        .read_directory(&document.key, second.head.root)
        .unwrap();
    assert_eq!(renamed[1].name.as_str(), "Renamed");
    let mut bytes = Vec::new();
    document
        .storage
        .read_object(&document.key, &renamed[1].target, &mut bytes)
        .unwrap();
    assert_eq!(bytes, b"again");
    assert!(
        document
            .save_named_workspace(&authority, caller, &mut workspace, companion)
            .unwrap()
            .is_none()
    );
    let side = workspace
        .create_file(&authority, caller, "Side", 16, options)
        .unwrap();
    workspace
        .mutate_operation(&authority, caller, write(side, &b"side"[..]))
        .unwrap();
    let MutationEffect::ReplacePrimary(source) = workspace
        .mutate_operation(
            &authority,
            caller,
            Mutation::RenameTemporary {
                handle: companion,
                destination: "Original",
                replace_existing: true,
            },
        )
        .unwrap()
    else {
        panic!("rename did not prepare a primary replacement");
    };
    let replaced = document
        .publish_workspace_replacement(&authority, caller, &mut workspace, source, &|| Ok(()))
        .unwrap();
    assert_eq!(replaced.head.sequence, second.head.sequence + 1);
    let entries = document
        .storage
        .read_directory(&document.key, replaced.head.root)
        .unwrap();
    assert_eq!(
        entries
            .iter()
            .map(|entry| entry.name.as_str())
            .collect::<Vec<_>>(),
        ["Original", "Side"]
    );
    for (entry, expected) in entries.iter().zip([&b"again"[..], &b"side"[..]]) {
        let mut bytes = Vec::new();
        document
            .storage
            .read_object(&document.key, &entry.target, &mut bytes)
            .unwrap();
        assert_eq!(bytes, expected);
    }

    workspace
        .mutate_operation(&authority, caller, write(side, &b"done"[..]))
        .unwrap();
    let peer = BoundPeer::winfsp_fixture(caller).unwrap();
    let mut controller = WindowsWorkspace::new(
        WorkspacePeer::winfsp_fixture(target.session, peer),
        document,
        replaced.version,
        32,
        64,
    )
    .unwrap();
    controller.workspace = Some(workspace);
    controller.delivered = true;
    let state = std::sync::Mutex::new(WinFspWorkspace::new(Arc::clone(&authority), controller));
    let deadline = Instant::now() + Duration::from_secs(2);
    {
        let _busy = state.lock().unwrap();
        assert!(!super::settle_collection(&state, caller, deadline).unwrap());
    }
    assert!(super::settle_collection(&state, caller, deadline).unwrap());
    let settled = {
        let mut context = state.lock().unwrap();
        let worker = context.workspace.worker.as_ref().unwrap();
        let settled = worker.storage.head(&worker.key).unwrap().unwrap();
        assert_eq!(settled.sequence, replaced.head.sequence + 1);
        let entries = worker
            .storage
            .read_directory(&worker.key, settled.root)
            .unwrap();
        let mut bytes = Vec::new();
        worker
            .storage
            .read_object(&worker.key, &entries[1].target, &mut bytes)
            .unwrap();
        assert_eq!(bytes, b"done");
        context
            .workspace
            .workspace
            .as_mut()
            .unwrap()
            .mutate_operation(&authority, caller, write(side, &b"late"[..]))
            .unwrap();
        settled
    };
    authority
        .revoke(target.session, RevokeReason::KeyRemoved)
        .unwrap();
    assert!(super::settle_collection(&state, caller, deadline).is_err());
    let context = state.lock().unwrap();
    let worker = context.workspace.worker.as_ref().unwrap();
    assert_eq!(worker.storage.head(&worker.key).unwrap(), Some(settled));
}

#[test]
fn native_workspace_creates_and_moves_a_file_in_bound_subfolders() {
    use super::{DirectoryEntry, NativeOpen, ResultData, collection, write_collection_page};
    use crate::documents::endpoint::workspace::{
        Mutation,
        windows::{Reply, Request},
    };
    use vault_core::storage::manifest::Target;
    use windows_sys::{
        Wdk::Storage::FileSystem::{
            FILE_CREATE, FILE_DIRECTORY_FILE, FILE_NON_DIRECTORY_FILE, FILE_OPEN,
        },
        Win32::{
            Foundation::{GENERIC_READ, GENERIC_WRITE},
            Storage::FileSystem::{DELETE, FILE_SHARE_READ},
        },
    };

    let caller = ExecutionIdentity {
        principal: PrincipalId([1; 16]),
        logon: 2,
        windows_session: 3,
        process_instance: [4; 16],
        profile: ProfileId([5; 16]),
    };
    let (authority, target) =
        fixture_authority_for(caller, false, &[Operation::View, Operation::Edit]);
    let scratch = Scratch::create();
    let (mut document, root) = fixture_document(&scratch, target, "Primary", b"old");
    let mut entries = document
        .storage
        .read_directory(&document.key, root.root)
        .unwrap();
    for (name, id) in [("Logs", 14), ("Data", 13)] {
        let child = ManifestId {
            directory: [id; 16],
            revision: [15; 16],
        };
        document
            .storage
            .stage_directory(&document.key, child, &[])
            .unwrap();
        entries.insert(
            0,
            Entry {
                name: Name::new(name).unwrap(),
                target: Target::Directory(child),
            },
        );
    }
    let next = ManifestId {
        revision: [16; 16],
        ..root.root
    };
    document
        .storage
        .stage_directory(&document.key, next, &entries)
        .unwrap();
    let prepared = document
        .storage
        .prepare(&document.key, Some(root), next)
        .unwrap();
    let initial = document.storage.publish(prepared).unwrap();
    document.bind_collection_workspace(INITIAL).unwrap();
    let peer = BoundPeer::winfsp_fixture(caller).unwrap();
    let controller = WindowsWorkspace::new(
        WorkspacePeer::winfsp_fixture(target.session, peer),
        document,
        INITIAL,
        32,
        64,
    )
    .unwrap();
    let mut workspace = WinFspWorkspace::new(Arc::clone(&authority), controller);
    let create = |path| {
        Request::Open(NativeOpen {
            path,
            desired_access: GENERIC_READ | GENERIC_WRITE | DELETE,
            share_access: FILE_SHARE_READ,
            disposition: FILE_CREATE,
            create_options: FILE_NON_DIRECTORY_FILE,
            custom_security: false,
        })
    };
    assert!(
        workspace
            .workspace
            .dispatch_bound(
                &authority,
                caller,
                create(r"\Missing\Note"),
                &|| Ok(()),
                |_| Ok(())
            )
            .is_err()
    );
    assert!(workspace.workspace.workspace.is_none());
    let Reply::Opened { file, .. } = workspace
        .workspace
        .dispatch_bound(
            &authority,
            caller,
            create(r"\Data\Note"),
            &|| Ok(()),
            |_| Ok(()),
        )
        .unwrap()
    else {
        panic!("nested create did not open a file");
    };
    let dir = collection::entry(&workspace, caller, "Data")
        .unwrap()
        .unwrap();
    let mut result = ResultData {
        handle: 0,
        id: 0,
        length: 0,
        transferred: 0,
        directory: 0,
    };
    collection::open(
        &mut workspace,
        caller,
        NativeOpen {
            path: r"\Data",
            desired_access: GENERIC_READ,
            share_access: FILE_SHARE_READ,
            disposition: FILE_OPEN,
            create_options: FILE_DIRECTORY_FILE,
            custom_security: false,
        },
        dir,
        &mut result,
    )
    .unwrap();
    let handle = result.handle;
    let mut page = [DirectoryEntry {
        id: 0,
        directory: 0,
        length: 0,
        revision_time: 0,
        name: [0; 256],
    }];
    write_collection_page(&mut workspace, caller, handle, 0, &mut page, &mut result).unwrap();
    assert_eq!(result.transferred, 1);
    assert_eq!(String::from_utf16(&page[0].name[..4]).unwrap(), "Note");
    let mut dispatch = |request| {
        workspace
            .workspace
            .dispatch_bound(&authority, caller, request, &|| Ok(()), |_| Ok(()))
    };
    dispatch(Request::Write {
        file,
        offset: 0,
        bytes: b"nested",
        return_position: false,
    })
    .unwrap();
    assert!(matches!(
        dispatch(Request::Flush { file }).unwrap(),
        Reply::Flushed(Some(INITIAL))
    ));
    dispatch(Request::Mutate(Mutation::RenameTemporary {
        handle: file,
        destination: r"Logs\Moved",
        replace_existing: false,
    }))
    .unwrap();
    assert!(matches!(
        dispatch(Request::Flush { file }).unwrap(),
        Reply::Flushed(Some(INITIAL))
    ));
    let worker = workspace.workspace.worker.as_ref().unwrap();
    let head = worker.storage.head(&worker.key).unwrap().unwrap();
    assert_eq!(head.sequence, initial.sequence + 2);
    assert!(
        worker
            .storage
            .read_directory_path(&worker.key, head.root, &["Data"])
            .unwrap()
            .unwrap()
            .1
            .is_empty()
    );
    let (_, entries) = worker
        .storage
        .read_directory_path(&worker.key, head.root, &["Logs"])
        .unwrap()
        .unwrap();
    assert_eq!(entries[0].name.as_str(), "Moved");
    let mut bytes = Vec::new();
    worker
        .storage
        .read_object(&worker.key, &entries[0].target, &mut bytes)
        .unwrap();
    assert_eq!(bytes, b"nested");
}

#[test]
fn native_write_through_syncs_mutations_without_publishing_the_collection() {
    use std::{io, sync::Mutex};

    use crate::documents::endpoint::workspace::{
        Mutation,
        windows::{NativeOpen, Reply, Request, frames::status},
    };
    use vault_protocol::document::{
        edit_buffer::{EditBuffer, EditStorage},
        edit_workspace::EditWorkspace,
    };
    use windows_sys::{
        Wdk::Storage::FileSystem::{FILE_CREATE, FILE_OPEN, FILE_WRITE_THROUGH},
        Win32::{
            Foundation::{GENERIC_WRITE, STATUS_NOT_SUPPORTED},
            Storage::FileSystem::FILE_SHARE_READ,
        },
    };

    struct SyncProbe {
        bytes: Vec<u8>,
        synced: Arc<Mutex<Vec<Vec<u8>>>>,
    }

    impl EditStorage for SyncProbe {
        fn read_exact_at(&self, offset: u64, output: &mut [u8]) -> io::Result<()> {
            let offset = offset as usize;
            output.copy_from_slice(&self.bytes[offset..offset + output.len()]);
            Ok(())
        }

        fn write_all_at(&mut self, offset: u64, input: &[u8]) -> io::Result<()> {
            let offset = offset as usize;
            let end = offset + input.len();
            self.bytes.resize(self.bytes.len().max(end), 0);
            self.bytes[offset..end].copy_from_slice(input);
            Ok(())
        }

        fn set_len(&mut self, length: u64) -> io::Result<()> {
            self.bytes.resize(length as usize, 0);
            Ok(())
        }

        fn sync_staging(&self) -> io::Result<()> {
            self.synced.lock().unwrap().push(self.bytes.clone());
            Ok(())
        }
    }

    let caller = ExecutionIdentity {
        principal: PrincipalId([1; 16]),
        logon: 2,
        windows_session: 3,
        process_instance: [4; 16],
        profile: ProfileId([5; 16]),
    };
    let (authority, target) =
        fixture_authority_for(caller, false, &[Operation::View, Operation::Edit]);
    let scratch = Scratch::create();
    let (document, original) = fixture_document(&scratch, target, "Primary", b"old");
    let peer = BoundPeer::winfsp_fixture(caller).unwrap();
    let mut workspace = WindowsWorkspace::new(
        WorkspacePeer::winfsp_fixture(target.session, peer),
        document,
        INITIAL,
        32,
        64,
    )
    .unwrap();
    let check = || Ok(());
    let open = |path, disposition| {
        Request::Open(NativeOpen {
            path,
            desired_access: GENERIC_WRITE,
            share_access: FILE_SHARE_READ,
            disposition,
            create_options: FILE_WRITE_THROUGH,
            custom_security: false,
        })
    };
    let failure = workspace.dispatch_bound(
        &authority,
        caller,
        open(r"\Temp", FILE_CREATE),
        &check,
        |_| Ok(()),
    );
    assert_eq!(failure.err().map(status), Some(STATUS_NOT_SUPPORTED));
    let named = workspace.workspace.as_mut().unwrap();
    assert!(named.edit.as_ref().unwrap().stream_id("Temp").is_err());

    let synced = Arc::new(Mutex::new(Vec::new()));
    let observer = Arc::clone(&synced);
    let mut working =
        EditWorkspace::with_buffers(target.session, INITIAL, "Primary", 64, move |limit| {
            EditBuffer::with_storage(
                limit,
                SyncProbe {
                    bytes: Vec::new(),
                    synced: Arc::clone(&observer),
                },
            )
        })
        .unwrap();
    working.stage_primary(3, 32, &b"old"[..]).unwrap();
    named.edit = Some(working);
    let mut dispatch =
        |request| workspace.dispatch_bound(&authority, caller, request, &check, |_| Ok(()));
    let Reply::Opened { file, .. } = dispatch(open(r"\Primary", FILE_OPEN)).unwrap() else {
        panic!("primary open");
    };
    dispatch(Request::Write {
        file,
        offset: 0,
        bytes: b"write",
        return_position: false,
    })
    .unwrap();
    dispatch(Request::Mutate(Mutation::Resize {
        handle: file,
        length: 2,
    }))
    .unwrap();
    assert_eq!(
        *synced.lock().unwrap(),
        [b"old".to_vec(), b"write".to_vec(), b"wr".to_vec()]
    );
    let worker = workspace.worker.as_ref().unwrap();
    assert_eq!(worker.storage.head(&worker.key).unwrap(), Some(original));
}

#[test]
fn native_memory_companion_write_through_persists_each_success() {
    use crate::documents::endpoint::{
        OpenError,
        workspace::{
            Mutation,
            windows::{Data, Error, NativeOpen, Reply, Request},
        },
    };
    use vault_core::storage::{
        sqlite::EditCheckpointScope,
        workspace_checkpoint::{CompanionChange, WorkspaceCheckpoint},
    };
    use windows_sys::{
        Wdk::Storage::FileSystem::{FILE_CREATE, FILE_OPEN, FILE_OVERWRITE, FILE_WRITE_THROUGH},
        Win32::{
            Foundation::{GENERIC_READ, GENERIC_WRITE},
            Storage::FileSystem::FILE_SHARE_READ,
        },
    };

    let caller = ExecutionIdentity {
        principal: PrincipalId([1; 16]),
        logon: 2,
        windows_session: 3,
        process_instance: [4; 16],
        profile: ProfileId([5; 16]),
    };
    let (authority, target) =
        fixture_authority_for(caller, false, &[Operation::View, Operation::Edit]);
    let scratch = Scratch::create();
    let (mut document, original) = fixture_document(&scratch, target, "Primary", b"old");
    document.bind_collection_workspace(INITIAL).unwrap();
    document.enable_folder_wide_edit(true);
    let peer = BoundPeer::winfsp_fixture(caller).unwrap();
    let mut workspace = WindowsWorkspace::new(
        WorkspacePeer::winfsp_fixture(target.session, peer),
        document,
        INITIAL,
        32,
        96,
    )
    .unwrap();
    let dispatch = |workspace: &mut WindowsWorkspace, request| {
        workspace.dispatch_bound(&authority, caller, request, &|| Ok(()), |_| Ok(()))
    };
    let Reply::Opened { file, .. } = dispatch(
        &mut workspace,
        Request::Open(NativeOpen {
            path: r"\Notes",
            desired_access: GENERIC_WRITE,
            share_access: FILE_SHARE_READ,
            disposition: FILE_CREATE,
            create_options: FILE_WRITE_THROUGH,
            custom_security: false,
        }),
    )
    .unwrap() else {
        panic!("companion create did not open");
    };
    let scope = EditCheckpointScope {
        principal: caller.principal,
        resource: target.resource,
    };
    let inspect = |workspace: &WindowsWorkspace, expected: &[u8]| {
        let worker = workspace.worker.as_ref().unwrap();
        let checkpoint = worker
            .storage
            .workspace_checkpoint(&worker.key, scope)
            .unwrap()
            .unwrap();
        let mut bytes = Vec::new();
        worker
            .storage
            .read_workspace_checkpoint(&worker.key, scope, checkpoint, &mut bytes)
            .unwrap();
        let mut bytes = bytes.as_slice();
        let index = WorkspaceCheckpoint::read_index(&mut bytes, checkpoint.length).unwrap();
        assert_eq!(worker.storage.head(&worker.key).unwrap(), Some(original));
        assert!(index.primary.is_none());
        assert!(
            matches!(&index.companions[..], [CompanionChange::Write { path, length, .. }]
            if path.as_str() == "Notes" && *length as usize == expected.len())
        );
        assert_eq!(bytes, expected);
    };
    inspect(&workspace, b"");
    dispatch(
        &mut workspace,
        Request::Write {
            file,
            offset: 0,
            bytes: b"memo",
            return_position: false,
        },
    )
    .unwrap();
    inspect(&workspace, b"memo");
    dispatch(
        &mut workspace,
        Request::Mutate(Mutation::Resize {
            handle: file,
            length: 2,
        }),
    )
    .unwrap();
    inspect(&workspace, b"me");
    let mut worker = workspace.worker.take().unwrap();
    worker
        .select_edit_checkpoint(caller, INITIAL, true)
        .unwrap();
    let peer = BoundPeer::winfsp_fixture(caller).unwrap();
    let mut recovered = WindowsWorkspace::new(
        WorkspacePeer::winfsp_fixture(target.session, peer),
        worker,
        INITIAL,
        32,
        96,
    )
    .unwrap();
    let open = |path, disposition| {
        Request::Open(NativeOpen {
            path,
            desired_access: GENERIC_READ | GENERIC_WRITE,
            share_access: FILE_SHARE_READ,
            disposition,
            create_options: FILE_WRITE_THROUGH,
            custom_security: false,
        })
    };
    let Reply::Opened { file, .. } = dispatch(&mut recovered, open(r"\Notes", FILE_OPEN)).unwrap()
    else {
        panic!("recovered companion did not open");
    };
    let denied = |result| {
        matches!(result, Err(Error::Workspace(OpenError::Delivery(error)))
        if error.kind() == std::io::ErrorKind::PermissionDenied)
    };
    assert!(denied(dispatch(
        &mut recovered,
        open(r"\Notes", FILE_OVERWRITE)
    )));
    let write = || Request::Write {
        file,
        offset: 0,
        bytes: b"at",
        return_position: false,
    };
    assert!(denied(dispatch(&mut recovered, write())));
    let read = |file| Request::Read {
        file,
        offset: 0,
        length: 8,
    };
    recovered
        .dispatch_bound(&authority, caller, read(file), &|| Ok(()), |data| {
            assert!(matches!(data, Data::Bytes(b"me")));
            Ok(())
        })
        .unwrap();
    let Reply::Opened { file: primary, .. } =
        dispatch(&mut recovered, open(r"\Primary", FILE_OPEN)).unwrap()
    else {
        panic!("recovered primary did not open");
    };
    let mut native_buffer =
        vec![std::mem::MaybeUninit::uninit(); vault_protocol::document::MAX_CONTENT_BYTES + 1];
    native_buffer[3].write(0x7b);
    let mut initialized = 0;
    recovered
        .dispatch_bound(
            &authority,
            caller,
            Request::ReadNative {
                file: primary,
                offset: 0,
                buffer: super::ProviderReadBuffer {
                    storage: &mut native_buffer,
                    initialized: &mut initialized,
                },
            },
            &|| Ok(()),
            |data| {
                assert!(matches!(data, Data::Bytes(b"old")));
                Ok(())
            },
        )
        .unwrap();
    assert_eq!(initialized, 3);
    // SAFETY: the sentinel was initialized before dispatch.
    assert_eq!(unsafe { native_buffer[3].assume_init() }, 0x7b);
    let (caller, version) = recovered.acknowledged_version.take().unwrap();
    recovered
        .acknowledge_delivery(&authority, caller, version)
        .unwrap();
    recovered.delivered = true;
    dispatch(&mut recovered, write()).unwrap();
    inspect(&recovered, b"at");
}

#[test]
fn native_write_through_checkpoints_memory_primary_before_acknowledgment() {
    use std::io;

    use crate::documents::endpoint::workspace::{
        Mutation,
        windows::{NativeOpen, Reply, Request},
    };
    use vault_core::storage::sqlite::EditCheckpointScope;
    use windows_sys::{
        Wdk::Storage::FileSystem::{FILE_OVERWRITE, FILE_WRITE_THROUGH},
        Win32::{Foundation::GENERIC_WRITE, Storage::FileSystem::FILE_SHARE_READ},
    };

    let caller = ExecutionIdentity {
        principal: PrincipalId([1; 16]),
        logon: 2,
        windows_session: 3,
        process_instance: [4; 16],
        profile: ProfileId([5; 16]),
    };
    let (authority, target) =
        fixture_authority_for(caller, false, &[Operation::View, Operation::Edit]);
    let scratch = Scratch::create();
    let (document, original) = fixture_document(&scratch, target, "Primary", b"old");
    let peer = BoundPeer::winfsp_fixture(caller).unwrap();
    let mut workspace = WindowsWorkspace::new(
        WorkspacePeer::winfsp_fixture(target.session, peer),
        document,
        INITIAL,
        32,
        64,
    )
    .unwrap();
    let dispatch = |workspace: &mut WindowsWorkspace, request| {
        workspace.dispatch_bound(&authority, caller, request, &|| Ok(()), |_| Ok(()))
    };
    let open = |disposition| {
        Request::Open(NativeOpen {
            path: r"\Primary",
            desired_access: GENERIC_WRITE,
            share_access: FILE_SHARE_READ,
            disposition,
            create_options: FILE_WRITE_THROUGH,
            custom_security: false,
        })
    };
    let Reply::Opened { file, .. } = dispatch(&mut workspace, open(FILE_OVERWRITE)).unwrap() else {
        panic!("overwrite did not open");
    };
    let inspect = |workspace: &WindowsWorkspace, expected: &[u8]| {
        let worker = workspace.worker.as_ref().unwrap();
        let scope = EditCheckpointScope {
            principal: caller.principal,
            resource: target.resource,
        };
        let checkpoint = worker
            .storage
            .edit_checkpoint(&worker.key, scope)
            .unwrap()
            .unwrap();
        let mut bytes = Vec::new();
        worker
            .storage
            .read_edit_checkpoint(&worker.key, scope, checkpoint, &mut bytes)
            .unwrap();
        assert_eq!(bytes, expected);
        assert_eq!(worker.storage.head(&worker.key).unwrap(), Some(original));
    };
    inspect(&workspace, b"");
    let write = |bytes| Request::Write {
        file,
        offset: 0,
        bytes,
        return_position: false,
    };
    dispatch(&mut workspace, write(&b"updated"[..])).unwrap();
    inspect(&workspace, b"updated");
    dispatch(
        &mut workspace,
        Request::Mutate(Mutation::Resize {
            handle: file,
            length: 3,
        }),
    )
    .unwrap();
    inspect(&workspace, b"upd");
    assert!(
        workspace
            .dispatch_bound(
                &authority,
                caller,
                write(b"unacknowledged"),
                &|| Err(io::ErrorKind::TimedOut.into()),
                |_| Ok(())
            )
            .is_err()
    );
    assert!(workspace.workspace.as_ref().unwrap().edit.is_none());
    inspect(&workspace, b"upd");
}

#[test]
fn native_created_folders_are_visible_and_publish_with_working_files() {
    use super::{DirectoryEntry, NativeOpen, ResultData, collection, write_collection_page};
    use crate::documents::endpoint::workspace::windows::{Reply, Request};
    use windows_sys::{
        Wdk::Storage::FileSystem::{FILE_CREATE, FILE_DIRECTORY_FILE, FILE_NON_DIRECTORY_FILE},
        Win32::{
            Foundation::{
                GENERIC_READ, GENERIC_WRITE, STATUS_OBJECT_NAME_COLLISION,
                STATUS_OBJECT_PATH_NOT_FOUND,
            },
            Storage::FileSystem::FILE_SHARE_READ,
        },
    };

    let caller = ExecutionIdentity {
        principal: PrincipalId([1; 16]),
        logon: 2,
        windows_session: 3,
        process_instance: [4; 16],
        profile: ProfileId([5; 16]),
    };
    let (authority, target) =
        fixture_authority_for(caller, false, &[Operation::View, Operation::Edit]);
    let scratch = Scratch::create();
    let (mut document, original) = fixture_document(&scratch, target, "Primary", b"old");
    document.bind_collection_workspace(INITIAL).unwrap();
    let peer = BoundPeer::winfsp_fixture(caller).unwrap();
    let controller = WindowsWorkspace::new(
        WorkspacePeer::winfsp_fixture(target.session, peer),
        document,
        INITIAL,
        32,
        96,
    )
    .unwrap();
    let mut workspace = WinFspWorkspace::new(Arc::clone(&authority), controller);
    let mut result = ResultData {
        handle: 0,
        id: 0,
        length: 0,
        transferred: 0,
        directory: 0,
    };
    let create = |path| NativeOpen {
        path,
        desired_access: GENERIC_READ | GENERIC_WRITE,
        share_access: FILE_SHARE_READ,
        disposition: FILE_CREATE,
        create_options: FILE_DIRECTORY_FILE,
        custom_security: false,
    };
    let check = || Ok(());
    assert_eq!(
        collection::create_directory(
            &mut workspace,
            caller,
            create(r"\Missing\Child"),
            &mut result,
            &check
        ),
        Err(STATUS_OBJECT_PATH_NOT_FOUND)
    );
    collection::create_directory(
        &mut workspace,
        caller,
        create(r"\Work"),
        &mut result,
        &check,
    )
    .unwrap();
    assert!(collection::is_handle(result.handle));
    assert_eq!((result.transferred, result.directory), (1, 1));
    let work = result.handle;
    assert_eq!(
        collection::create_directory(
            &mut workspace,
            caller,
            create(r"\wOrK"),
            &mut result,
            &check
        ),
        Err(STATUS_OBJECT_NAME_COLLISION)
    );
    collection::create_directory(
        &mut workspace,
        caller,
        create(r"\work\Nested"),
        &mut result,
        &check,
    )
    .unwrap();
    assert!(
        collection::entry(&workspace, caller, r"WORK\nested")
            .unwrap()
            .is_some()
    );
    let mut page = [DirectoryEntry {
        id: 0,
        directory: 0,
        length: 0,
        revision_time: 0,
        name: [0; 256],
    }];
    write_collection_page(&mut workspace, caller, work, 0, &mut page, &mut result).unwrap();
    assert_eq!((result.transferred, page[0].directory), (1, 1));
    assert_eq!(String::from_utf16(&page[0].name[..6]).unwrap(), "Nested");

    let mut dispatch = |request| {
        workspace
            .workspace
            .dispatch_bound(&authority, caller, request, &check, |_| Ok(()))
    };
    let Reply::Opened { file, .. } = dispatch(Request::Open(NativeOpen {
        create_options: FILE_NON_DIRECTORY_FILE,
        ..create(r"\Work\Nested\Note")
    }))
    .unwrap() else {
        panic!("nested file did not open");
    };
    dispatch(Request::Write {
        file,
        offset: 0,
        bytes: b"nested",
        return_position: false,
    })
    .unwrap();
    assert!(matches!(
        dispatch(Request::Flush { file }).unwrap(),
        Reply::Flushed(Some(INITIAL))
    ));
    assert!(matches!(
        dispatch(Request::Flush { file }).unwrap(),
        Reply::Flushed(None)
    ));
    let worker = workspace.workspace.worker.as_ref().unwrap();
    let published = worker.storage.head(&worker.key).unwrap().unwrap();
    assert_eq!(published.sequence, original.sequence + 1);
    let (_, entries) = worker
        .storage
        .read_directory_path(&worker.key, published.root, &["Work", "Nested"])
        .unwrap()
        .unwrap();
    let mut observed = Vec::new();
    worker
        .storage
        .read_object(&worker.key, &entries[0].target, &mut observed)
        .unwrap();
    assert_eq!(observed, b"nested");
    assert!(
        collection::entry(&workspace, caller, r"Work\Nested")
            .unwrap()
            .is_some()
    );
    collection::create_directory(
        &mut workspace,
        caller,
        create(r"\Empty"),
        &mut result,
        &check,
    )
    .unwrap();
    workspace
        .workspace
        .settle_collection(&authority, caller, &check)
        .unwrap();
    let worker = workspace.workspace.worker.as_ref().unwrap();
    let settled = worker.storage.head(&worker.key).unwrap().unwrap();
    assert_eq!(settled.sequence, published.sequence + 1);
    let (_, entries) = worker
        .storage
        .read_directory_path(&worker.key, settled.root, &["Empty"])
        .unwrap()
        .unwrap();
    assert!(entries.is_empty());
}

#[test]
fn app_temp_folder_is_usable_but_never_committed_or_listed() {
    use super::{NativeOpen, ResultData, collection};
    use crate::documents::endpoint::workspace::Mutation;
    use crate::documents::endpoint::workspace::windows::{Reply, Request};
    use windows_sys::{
        Wdk::Storage::FileSystem::{FILE_CREATE, FILE_DIRECTORY_FILE, FILE_NON_DIRECTORY_FILE},
        Win32::{
            Foundation::{GENERIC_READ, GENERIC_WRITE, STATUS_OBJECT_NAME_COLLISION},
            Storage::FileSystem::{DELETE, FILE_SHARE_DELETE, FILE_SHARE_READ},
        },
    };

    let caller = ExecutionIdentity {
        principal: PrincipalId([1; 16]),
        logon: 2,
        windows_session: 3,
        process_instance: [4; 16],
        profile: ProfileId([5; 16]),
    };
    let (authority, target) =
        fixture_authority_for(caller, false, &[Operation::View, Operation::Edit]);
    let scratch = Scratch::create();
    let (mut document, original) = fixture_document(&scratch, target, "Primary", b"old");
    document.bind_collection_workspace(INITIAL).unwrap();
    let peer = BoundPeer::winfsp_fixture(caller).unwrap();
    let controller = WindowsWorkspace::new(
        WorkspacePeer::winfsp_fixture(target.session, peer),
        document,
        INITIAL,
        32,
        96,
    )
    .unwrap();
    let mut workspace = WinFspWorkspace::new(Arc::clone(&authority), controller);
    let mut result = ResultData {
        handle: 0,
        id: 0,
        length: 0,
        transferred: 0,
        directory: 0,
    };
    let create = |path| NativeOpen {
        path,
        desired_access: GENERIC_READ | GENERIC_WRITE | DELETE,
        share_access: FILE_SHARE_READ | FILE_SHARE_DELETE,
        disposition: FILE_CREATE,
        create_options: FILE_DIRECTORY_FILE,
        custom_security: false,
    };
    let check = || Ok(());

    // Classification folds case exactly like directory lookup does.
    use crate::documents::endpoint::workspace::{is_collection_temp_path, is_collection_temp_root};
    assert!(is_collection_temp_path(
        "~MEXA\u{17f}AFE TEMP\\{GUID}\\x.tmp"
    ));
    assert!(is_collection_temp_root("~mexasafe temp"));
    assert!(!is_collection_temp_root("~Mexasafe temp\\x"));
    assert!(!is_collection_temp_path("~Mexasafe temporary\\x"));
    assert!(!is_collection_temp_path("Work\\~Mexasafe temp"));

    // The temp folder exists before the app starts, cannot be recreated and is not listed.
    assert!(
        collection::entry(&workspace, caller, "~MEXASAFE TEMP")
            .unwrap()
            .is_some()
    );
    assert_eq!(
        collection::create_directory(
            &mut workspace,
            caller,
            create(r"\~Mexasafe temp"),
            &mut result,
            &check
        ),
        Err(STATUS_OBJECT_NAME_COLLISION)
    );
    collection::create_directory(
        &mut workspace,
        caller,
        create(r"\~Mexasafe temp\{GUID}"),
        &mut result,
        &check,
    )
    .unwrap();
    assert!(
        collection::entries(&workspace, caller, "")
            .unwrap()
            .iter()
            .all(|entry| {
                let name = entry.name.as_str();
                !name.eq_ignore_ascii_case("~Mexasafe temp") && name != "{GUID}"
            })
    );
    assert_eq!(
        collection::entries(&workspace, caller, "~Mexasafe temp")
            .unwrap()
            .len(),
        1
    );

    let mut dispatch = |request| {
        workspace
            .workspace
            .dispatch_bound(&authority, caller, request, &check, |_| Ok(()))
    };
    let Reply::Opened { file, .. } = dispatch(Request::Open(NativeOpen {
        create_options: FILE_NON_DIRECTORY_FILE,
        ..create(r"\~Mexasafe temp\{GUID}\TCD1.tmp")
    }))
    .unwrap() else {
        panic!("temp file did not open");
    };
    dispatch(Request::Write {
        file,
        offset: 0,
        bytes: b"temp",
        return_position: false,
    })
    .unwrap();
    assert!(matches!(
        dispatch(Request::Flush { file }).unwrap(),
        Reply::Flushed(None)
    ));
    // A temp file cannot be renamed into the protected folder.
    assert!(
        dispatch(Request::Mutate(Mutation::RenameTemporary {
            handle: file,
            destination: "Leaked.tmp",
            replace_existing: false,
        }))
        .is_err()
    );

    workspace
        .workspace
        .settle_collection(&authority, caller, &check)
        .unwrap();
    let worker = workspace.workspace.worker.as_ref().unwrap();
    let head = worker.storage.head(&worker.key).unwrap().unwrap();
    assert_eq!(head.sequence, original.sequence);
    assert!(
        worker
            .storage
            .read_directory_path(&worker.key, head.root, &["~Mexasafe temp"])
            .unwrap()
            .is_none()
    );
}

#[test]
fn collection_publication_commits_two_subfolders_and_keeps_the_old_root() {
    use crate::documents::{
        DocumentError, EditRequest, SaveInputs, SaveScope, WorkspaceCompanion, save_existing_for,
    };
    use vault_core::storage::manifest::Target;

    let caller = ExecutionIdentity {
        principal: PrincipalId([1; 16]),
        logon: 2,
        windows_session: 3,
        process_instance: [4; 16],
        profile: ProfileId([5; 16]),
    };
    let (authority, target) =
        fixture_authority_for(caller, false, &[Operation::View, Operation::Edit]);
    let scratch = Scratch::create();
    let identity = CollectionIdentity {
        vault: target.vault,
        collection: [9; 16],
        key_id: [10; 16],
    };
    let key = CollectionKey::generate(identity).unwrap();
    let mut store = Store::create(&scratch.0.join("nested.db"), identity).unwrap();
    let initial = stage_workspace_document(&mut store, &key, target.resource, "Primary", b"old");
    let data = ManifestId {
        directory: [13; 16],
        revision: [15; 16],
    };
    let logs = ManifestId {
        directory: [14; 16],
        revision: [15; 16],
    };
    store.stage_directory(&key, data, &[]).unwrap();
    store.stage_directory(&key, logs, &[]).unwrap();
    let mut entries = store.read_directory(&key, initial.root).unwrap();
    entries.insert(
        0,
        Entry {
            name: Name::new("Logs").unwrap(),
            target: Target::Directory(logs),
        },
    );
    entries.insert(
        0,
        Entry {
            name: Name::new("Data").unwrap(),
            target: Target::Directory(data),
        },
    );
    let root = ManifestId {
        revision: [16; 16],
        ..initial.root
    };
    store.stage_directory(&key, root, &entries).unwrap();
    let prepared = store.prepare(&key, Some(initial), root).unwrap();
    let unchanged = store.publish(prepared).unwrap();
    let request = EditRequest {
        target,
        directories: &[],
        expected_version: INITIAL,
        length: 0,
    };
    let mut config = &b"config"[..];
    let mut journal = &b"journal"[..];
    let mut additions = [
        WorkspaceCompanion {
            version: None,
            name: r"Data\Settings",
            previous_parent: "",
            expected_directory: Some(data.directory),
            length: 6,
            source: Some(&mut config),
            last_write_time: None,
        },
        WorkspaceCompanion {
            version: None,
            name: r"Logs\Ledger",
            previous_parent: "",
            expected_directory: Some(logs.directory),
            length: 7,
            source: Some(&mut journal),
            last_write_time: None,
        },
    ];
    let saved = save_existing_for(
        &authority,
        &mut store,
        &key,
        caller,
        request,
        SaveInputs {
            primary: None,
            primary_last_write_time: None,
            additions: &mut additions,
            directories: &[],
            gate: None,
            workspace_checkpoint: None,
        },
        &|| Ok(()),
        SaveScope::Local,
    )
    .unwrap();
    assert_eq!(saved.head.sequence, unchanged.sequence + 1);
    let original_journal = additions[1].version.unwrap();
    assert_eq!(original_journal.directory, logs.directory);
    for (parent, name, bytes) in [
        ("Data", "Settings", &b"config"[..]),
        ("Logs", "Ledger", &b"journal"[..]),
    ] {
        assert!(
            store
                .read_directory_path(&key, unchanged.root, &[parent])
                .unwrap()
                .unwrap()
                .1
                .is_empty()
        );
        let (_, entries) = store
            .read_directory_path(&key, saved.head.root, &[parent])
            .unwrap()
            .unwrap();
        assert_eq!(entries[0].name.as_str(), name);
        let mut output = Vec::new();
        store
            .read_object(&key, &entries[0].target, &mut output)
            .unwrap();
        assert_eq!(output.as_slice(), bytes);
    }
    let mut journal = &b"moved"[..];
    let mut changes = [WorkspaceCompanion {
        version: Some(original_journal),
        name: r"Data\Ledger",
        previous_parent: "Logs",
        expected_directory: Some(logs.directory),
        length: 5,
        source: Some(&mut journal),
        last_write_time: None,
    }];
    let moved = || EditRequest {
        target,
        directories: &[],
        expected_version: INITIAL,
        length: 0,
    };
    assert!(matches!(
        save_existing_for(
            &authority,
            &mut store,
            &key,
            caller,
            moved(),
            SaveInputs {
                primary: None,
                primary_last_write_time: None,
                additions: &mut changes,
                directories: &[],
                gate: None,
                workspace_checkpoint: None,
            },
            &|| Ok(()),
            SaveScope::Local
        ),
        Err(DocumentError::StaleVersion)
    ));
    assert_eq!(store.head(&key).unwrap(), Some(saved.head));
    changes[0].expected_directory = Some(data.directory);
    let next = save_existing_for(
        &authority,
        &mut store,
        &key,
        caller,
        moved(),
        SaveInputs {
            primary: None,
            primary_last_write_time: None,
            additions: &mut changes,
            directories: &[],
            gate: None,
            workspace_checkpoint: None,
        },
        &|| Ok(()),
        SaveScope::Local,
    )
    .unwrap();
    assert_eq!(next.head.sequence, saved.head.sequence + 1);
    let journal = changes[0].version.unwrap();
    assert_eq!(journal.resource, original_journal.resource);
    assert_eq!(journal.directory, data.directory);
    assert!(
        store
            .read_directory_path(&key, next.head.root, &["Logs"])
            .unwrap()
            .unwrap()
            .1
            .is_empty()
    );
    let entries = store
        .read_directory_path(&key, next.head.root, &["Data"])
        .unwrap()
        .unwrap()
        .1;
    assert_eq!(
        entries
            .iter()
            .map(|entry| entry.name.as_str())
            .collect::<Vec<_>>(),
        ["Ledger", "Settings"]
    );
}

#[test]
fn collection_publication_stages_all_files_in_one_revision() {
    use crate::documents::{
        EditRequest, SaveInputs, SaveScope, WorkspaceCompanion, save_existing_for,
    };

    let caller = ExecutionIdentity {
        principal: PrincipalId([1; 16]),
        logon: 2,
        windows_session: 3,
        process_instance: [4; 16],
        profile: ProfileId([5; 16]),
    };
    let (authority, target) =
        fixture_authority_for(caller, false, &[Operation::View, Operation::Edit]);
    let scratch = Scratch::create();
    let identity = CollectionIdentity {
        vault: target.vault,
        collection: [9; 16],
        key_id: [10; 16],
    };
    let key = CollectionKey::generate(identity).unwrap();
    let mut store = Store::create(&scratch.0.join("batch.db"), identity).unwrap();
    let initial = stage_workspace_document(&mut store, &key, target.resource, "Original", b"old");
    let quota = store.quota_usage().unwrap();
    let request = |expected_version| EditRequest {
        target,
        directories: &[],
        expected_version,
        length: 3,
    };
    let mut primary = &b"new"[..];
    let mut first = &b"first"[..];
    let mut short = &b"bad"[..];
    let mut additions = [
        WorkspaceCompanion {
            previous_parent: "",
            expected_directory: None,
            version: None,
            name: "Companion-A",
            length: 5,
            source: Some(&mut first),
            last_write_time: None,
        },
        WorkspaceCompanion {
            previous_parent: "",
            expected_directory: None,
            version: None,
            name: "Companion-B",
            length: 6,
            source: Some(&mut short),
            last_write_time: None,
        },
    ];
    assert!(
        save_existing_for(
            &authority,
            &mut store,
            &key,
            caller,
            request(INITIAL),
            SaveInputs {
                primary: Some(&mut primary),
                primary_last_write_time: None,
                additions: &mut additions,
                directories: &[],
                gate: None,
                workspace_checkpoint: None,
            },
            &|| Ok(()),
            SaveScope::Local
        )
        .is_err()
    );
    assert_eq!(store.head(&key).unwrap(), Some(initial));
    assert_eq!(store.quota_usage().unwrap(), quota);
    assert!(additions.iter().all(|change| change.version.is_none()));

    let mut primary = &b"new"[..];
    let mut first = &b"first"[..];
    let mut second = &b"second"[..];
    let mut additions = [
        WorkspaceCompanion {
            previous_parent: "",
            expected_directory: None,
            version: None,
            name: "Companion-A",
            length: 5,
            source: Some(&mut first),
            last_write_time: None,
        },
        WorkspaceCompanion {
            previous_parent: "",
            expected_directory: None,
            version: None,
            name: "Companion-B",
            length: 6,
            source: Some(&mut second),
            last_write_time: None,
        },
    ];
    let saved = save_existing_for(
        &authority,
        &mut store,
        &key,
        caller,
        request(INITIAL),
        SaveInputs {
            primary: Some(&mut primary),
            primary_last_write_time: None,
            additions: &mut additions,
            directories: &[],
            gate: None,
            workspace_checkpoint: None,
        },
        &|| Ok(()),
        SaveScope::Local,
    )
    .unwrap();
    assert_eq!(saved.head.sequence, initial.sequence + 1);
    let entries = store.read_directory(&key, saved.head.root).unwrap();
    assert_eq!(entries.len(), 3);
    for (entry, (name, bytes)) in entries.iter().zip([
        ("Companion-A", &b"first"[..]),
        ("Companion-B", &b"second"[..]),
        ("Original", &b"new"[..]),
    ]) {
        let mut opened = Vec::new();
        store.read_object(&key, &entry.target, &mut opened).unwrap();
        assert_eq!((entry.name.as_str(), opened.as_slice()), (name, bytes));
    }
    let original = additions[0].version.unwrap();
    let removed = additions[1].version.unwrap();
    let mut note = &b"note"[..];
    let mut additions = [
        WorkspaceCompanion {
            previous_parent: "",
            expected_directory: None,
            version: Some(original),
            name: "Note",
            length: 4,
            source: Some(&mut note),
            last_write_time: None,
        },
        WorkspaceCompanion {
            previous_parent: "",
            expected_directory: None,
            version: Some(removed),
            name: "",
            length: 0,
            source: None,
            last_write_time: None,
        },
    ];
    let next = save_existing_for(
        &authority,
        &mut store,
        &key,
        caller,
        request(saved.version),
        SaveInputs {
            primary: None,
            primary_last_write_time: None,
            additions: &mut additions,
            directories: &[],
            gate: None,
            workspace_checkpoint: None,
        },
        &|| Ok(()),
        SaveScope::Local,
    )
    .unwrap();
    assert_eq!(next.head.sequence, saved.head.sequence + 1);
    assert_eq!(next.version, saved.version);
    let revision = additions[0].version.unwrap();
    assert_eq!(revision.resource, original.resource);
    assert_ne!(revision.version, original.version);
    assert!(additions[1].version.is_none());
    let entries = store.read_directory(&key, next.head.root).unwrap();
    assert_eq!(
        entries
            .iter()
            .map(|entry| entry.name.as_str())
            .collect::<Vec<_>>(),
        ["Note", "Original"]
    );
    let mut note = Vec::new();
    store
        .read_object(&key, &entries[0].target, &mut note)
        .unwrap();
    assert_eq!(note, b"note");
    let mut additions = [WorkspaceCompanion {
        previous_parent: "",
        expected_directory: None,
        version: Some(original),
        name: "",
        length: 0,
        source: None,
        last_write_time: None,
    }];
    assert!(matches!(
        save_existing_for(
            &authority,
            &mut store,
            &key,
            caller,
            request(next.version),
            SaveInputs {
                primary: None,
                primary_last_write_time: None,
                additions: &mut additions,
                directories: &[],
                gate: None,
                workspace_checkpoint: None,
            },
            &|| Ok(()),
            SaveScope::Local,
        ),
        Err(crate::documents::DocumentError::StaleVersion)
    ));
    assert_eq!(store.head(&key).unwrap(), Some(next.head));
    assert_eq!(additions[0].version, Some(original));
}

#[test]
fn collection_publication_creates_nested_folders_and_their_files_atomically() {
    use crate::documents::{
        DocumentError, EditRequest, SaveInputs, SaveScope, WorkspaceCompanion, WorkspaceDirectory,
        commit_gate::CommitGate, save_existing_for,
    };

    let caller = ExecutionIdentity {
        principal: PrincipalId([1; 16]),
        logon: 2,
        windows_session: 3,
        process_instance: [4; 16],
        profile: ProfileId([5; 16]),
    };
    let (authority, target) =
        fixture_authority_for(caller, false, &[Operation::View, Operation::Edit]);
    let scratch = Scratch::create();
    let identity = CollectionIdentity {
        vault: target.vault,
        collection: [9; 16],
        key_id: [10; 16],
    };
    let key = CollectionKey::generate(identity).unwrap();
    let mut store = Store::create(&scratch.0.join("folders.db"), identity).unwrap();
    let original = stage_workspace_document(&mut store, &key, target.resource, "Primary", b"old");
    let mut folders = [
        WorkspaceDirectory {
            path: "Work",
            parent: original.root.directory,
            directory: [21; 16],
            remove: false,
        },
        WorkspaceDirectory {
            path: r"Work\Nested",
            parent: [23; 16],
            directory: [22; 16],
            remove: false,
        },
    ];
    let mut gate = CommitGate::default();
    let mut save = |store: &mut Store, folders: &[WorkspaceDirectory<'_>]| {
        let mut content = &b"new"[..];
        save_existing_for(
            &authority,
            store,
            &key,
            caller,
            EditRequest {
                target,
                directories: &[],
                expected_version: INITIAL,
                length: 0,
            },
            SaveInputs {
                primary: None,
                primary_last_write_time: None,
                additions: &mut [WorkspaceCompanion {
                    version: None,
                    name: r"Work\Nested\Note",
                    previous_parent: "",
                    expected_directory: Some([22; 16]),
                    length: 3,
                    source: Some(&mut content),
                    last_write_time: None,
                }],
                directories: folders,
                gate: Some(&mut gate),
                workspace_checkpoint: None,
            },
            &|| Ok(()),
            SaveScope::Local,
        )
    };
    assert!(matches!(
        save(&mut store, &folders),
        Err(DocumentError::StaleVersion)
    ));
    assert_eq!(store.head(&key).unwrap(), Some(original));
    folders[1].parent = folders[0].directory;
    let saved = save(&mut store, &folders).unwrap();
    assert_eq!(saved.head.sequence, original.sequence + 1);
    assert_eq!(saved.version, INITIAL);
    assert!(
        store
            .read_directory_path(&key, original.root, &["Work"])
            .unwrap()
            .is_none()
    );
    let (id, entries) = store
        .read_directory_path(&key, saved.head.root, &["Work", "Nested"])
        .unwrap()
        .unwrap();
    assert_eq!(id.directory, folders[1].directory);
    assert_eq!(entries[0].name.as_str(), "Note");
    let mut observed = Vec::new();
    store
        .read_object(&key, &entries[0].target, &mut observed)
        .unwrap();
    assert_eq!(observed, b"new");
    folders[0].path = "wOrK";
    assert!(matches!(
        save(&mut store, &folders),
        Err(DocumentError::NameOccupied)
    ));
    assert_eq!(store.head(&key).unwrap(), Some(saved.head));
}

#[test]
fn collection_publication_preserves_content_versions_on_timestamp_only_edits() {
    use crate::documents::{
        EditRequest, SaveInputs, SaveScope, WorkspaceCompanion, commit_gate::CommitGate,
        save_existing_for,
    };
    use vault_core::storage::manifest::{LastWriteTime, Target};

    let caller = ExecutionIdentity {
        principal: PrincipalId([1; 16]),
        logon: 2,
        windows_session: 3,
        process_instance: [4; 16],
        profile: ProfileId([5; 16]),
    };
    let (authority, target) =
        fixture_authority_for(caller, false, &[Operation::View, Operation::Edit]);
    let scratch = Scratch::create();
    let (mut worker, original) = fixture_document(&scratch, target, "Primary", b"old");
    let mut gate = CommitGate::default();
    let mut save =
        |worker: &mut SessionDocument, primary_time, changes: &mut [WorkspaceCompanion<'_>]| {
            save_existing_for(
                &authority,
                &mut worker.storage,
                &worker.key,
                caller,
                EditRequest {
                    target,
                    directories: &[],
                    expected_version: INITIAL,
                    length: 0,
                },
                SaveInputs {
                    primary: None,
                    primary_last_write_time: primary_time,
                    additions: changes,
                    directories: &[],
                    gate: Some(&mut gate),
                    workspace_checkpoint: None,
                },
                &|| Ok(()),
                SaveScope::Local,
            )
        };
    let time = |ticks| LastWriteTime::from_ticks(ticks);
    let mut bytes = &b"note"[..];
    let mut changes = [WorkspaceCompanion {
        version: None,
        name: "Note",
        previous_parent: "",
        expected_directory: Some(original.root.directory),
        length: 4,
        source: Some(&mut bytes),
        last_write_time: time(10),
    }];
    let first = save(&mut worker, None, &mut changes).unwrap();
    let original_note = changes[0].version.unwrap();
    let first_entries = worker
        .storage
        .read_directory(&worker.key, first.head.root)
        .unwrap();
    assert!(
        matches!(first_entries[0].target, Target::File { last_write_time, .. } if last_write_time == time(10))
    );
    changes[0].source = None;
    changes[0].length = 0;
    changes[0].last_write_time = time(20);
    changes[0].name = "Moved";
    assert!(matches!(
        save(&mut worker, time(30), &mut changes),
        Err(crate::documents::DocumentError::InvalidLocation)
    ));
    assert_eq!(worker.storage.head(&worker.key).unwrap(), Some(first.head));
    changes[0].name = "nOtE";
    let second = save(&mut worker, time(30), &mut changes).unwrap();
    assert_eq!(second.version, INITIAL);
    assert_eq!(changes[0].version, Some(original_note));
    assert_eq!(second.head.sequence, first.head.sequence + 1);
    let entries = worker
        .storage
        .read_directory(&worker.key, second.head.root)
        .unwrap();
    for ((entry, old), (expected_time, expected_bytes)) in entries
        .iter()
        .zip(first_entries.iter())
        .zip([(20, &b"note"[..]), (30, &b"old"[..])])
    {
        let Target::File {
            object,
            version,
            created_at,
            last_write_time,
            ..
        } = entry.target
        else {
            panic!("expected file")
        };
        assert!(
            matches!(old.target, Target::File { object: prior_object, version: prior_version, created_at: prior_date, .. }
            if (object, version, created_at) == (prior_object, prior_version, prior_date))
        );
        assert_eq!(entry.name.as_str(), old.name.as_str());
        assert_eq!(last_write_time, time(expected_time));
        let mut observed = Vec::new();
        worker
            .storage
            .read_object(&worker.key, &entry.target, &mut observed)
            .unwrap();
        assert_eq!(observed, expected_bytes);
    }
}

#[test]
fn native_last_write_time_requires_attributes_and_reaches_working_and_published_metadata() {
    use super::{DirectoryEntry, ResultData, run, write_root_page};
    use crate::documents::endpoint::workspace::windows::{
        NativeOpen, Reply, Request as WorkspaceRequest,
    };
    use vault_core::storage::manifest::Target;
    use windows_sys::{
        Wdk::Storage::FileSystem::FILE_OPEN,
        Win32::{
            Foundation::{GENERIC_READ, STATUS_ACCESS_DENIED},
            Storage::FileSystem::{FILE_SHARE_READ, FILE_WRITE_ATTRIBUTES},
        },
    };

    let caller = ExecutionIdentity {
        principal: PrincipalId([1; 16]),
        logon: 2,
        windows_session: 3,
        process_instance: [4; 16],
        profile: ProfileId([5; 16]),
    };
    let peer = BoundPeer::winfsp_fixture(caller).unwrap();
    let caller = peer.live_execution().unwrap();
    let (authority, target) =
        fixture_authority_for(caller, false, &[Operation::View, Operation::Edit]);
    let scratch = Scratch::create();
    let (mut worker, original) = fixture_document(&scratch, target, "Primary", b"old");
    worker.bind_collection_workspace(INITIAL).unwrap();
    let controller = WindowsWorkspace::new(
        WorkspacePeer::winfsp_fixture(target.session, peer),
        worker,
        INITIAL,
        32,
        64,
    )
    .unwrap();
    let mut workspace = WinFspWorkspace::new(Arc::clone(&authority), controller);
    let open = |workspace: &mut WinFspWorkspace, desired_access| {
        let reply = workspace
            .workspace
            .dispatch_bound(
                &authority,
                caller,
                WorkspaceRequest::Open(NativeOpen {
                    path: r"\Primary",
                    desired_access,
                    share_access: FILE_SHARE_READ,
                    disposition: FILE_OPEN,
                    create_options: 0,
                    custom_security: false,
                }),
                &|| Ok(()),
                |_| Ok(()),
            )
            .unwrap();
        let Reply::Opened { file, .. } = reply else {
            panic!("primary did not open")
        };
        file
    };
    let metadata = open(&mut workspace, FILE_WRITE_ATTRIBUTES);
    let read_only = open(&mut workspace, GENERIC_READ);
    let mut date = 0_u64;
    let ticks = 133_800_000_000_000_007;
    let mut request = super::Request {
        operation: 15,
        pid: 0,
        token: std::ptr::null_mut(),
        name: std::ptr::null(),
        handle: read_only.number,
        offset: ticks,
        access: 0,
        share: 0,
        options: 0,
        length: size_of::<u64>() as u32,
        buffer: (&mut date as *mut u64).cast(),
    };
    let mut result = ResultData {
        handle: 0,
        id: 0,
        length: 0,
        transferred: 0,
        directory: 0,
    };
    assert_eq!(
        run(&mut workspace, &request, &mut result, false, 0),
        Err(STATUS_ACCESS_DENIED)
    );
    request.handle = metadata.number;
    run(&mut workspace, &request, &mut result, false, 0).unwrap();
    assert_eq!(date, ticks);
    let mut page = [DirectoryEntry {
        id: 0,
        directory: 0,
        length: 0,
        revision_time: 0,
        name: [0; 256],
    }];
    write_root_page(&mut workspace, caller, 0, &mut page, &mut result).unwrap();
    assert_eq!(page[0].revision_time, ticks);
    assert!(matches!(
        workspace
            .workspace
            .dispatch_bound(
                &authority,
                caller,
                WorkspaceRequest::Flush { file: metadata },
                &|| Ok(()),
                |_| Ok(())
            )
            .unwrap(),
        Reply::Flushed(Some(INITIAL))
    ));
    let worker = workspace.workspace.worker.as_ref().unwrap();
    let head = worker.storage.head(&worker.key).unwrap().unwrap();
    assert_eq!(head.sequence, original.sequence + 1);
    let entries = worker
        .storage
        .read_directory(&worker.key, head.root)
        .unwrap();
    assert!(
        matches!(entries[0].target, Target::File { last_write_time: Some(time), version, .. } if time.ticks() == ticks && version == INITIAL)
    );
}

#[test]
fn broker_replacement_keeps_old_handles_private_until_the_last_close() {
    use crate::documents::endpoint::workspace::{FileOpen, FileRights, Mutation, WriteOffset};

    let caller = ExecutionIdentity {
        principal: PrincipalId([1; 16]),
        logon: 2,
        windows_session: 3,
        process_instance: [4; 16],
        profile: ProfileId([5; 16]),
    };
    let (authority, target) =
        fixture_authority_for(caller, false, &[Operation::View, Operation::Edit]);
    let scratch = Scratch::create();
    let (mut worker, _) = fixture_document(&scratch, target, "Primary", b"primary");
    worker.bind_collection_workspace(INITIAL).unwrap();
    let mut workspace = worker
        .prepare_named_workspace(&authority, caller, INITIAL, 32, 96)
        .unwrap();
    let options = FileOpen {
        access: FileRights::ALL,
        share: FileRights::ALL,
        append_only: false,
        delete_on_close: false,
    };
    let old = workspace
        .create_file(&authority, caller, "Companion", 32, options)
        .unwrap();
    let second_old = workspace
        .open_file(&authority, caller, "Companion", options)
        .unwrap();
    let write = |workspace: &mut crate::documents::endpoint::workspace::NamedWorkspace,
                 handle,
                 bytes: &[u8]| {
        workspace
            .mutate(
                &authority,
                caller,
                Mutation::Write {
                    handle,
                    offset: WriteOffset::End,
                    bytes,
                },
            )
            .unwrap();
    };
    write(&mut workspace, old, b"old");
    let previous = worker
        .save_named_workspace(&authority, caller, &mut workspace, old)
        .unwrap()
        .unwrap();
    let candidate = workspace
        .create_file(&authority, caller, "Candidate", 32, options)
        .unwrap();
    write(&mut workspace, candidate, b"new");
    let old_stream = workspace
        .edit
        .as_ref()
        .unwrap()
        .stream_id("Companion")
        .unwrap();
    workspace
        .mutate(
            &authority,
            caller,
            Mutation::ReplaceRetainingTarget {
                handle: candidate,
                destination: "Companion",
                expected_target: old_stream,
            },
        )
        .unwrap();
    assert!(workspace.edit.as_ref().unwrap().is_displaced(old_stream));
    let reopened = workspace
        .open_file(&authority, caller, "Companion", options)
        .unwrap();
    write(&mut workspace, old, b"!");
    assert!(
        worker
            .save_named_workspace(&authority, caller, &mut workspace, old)
            .unwrap()
            .is_none()
    );
    assert_eq!(
        worker.storage.head(&worker.key).unwrap(),
        Some(previous.head)
    );
    let replacement = worker
        .save_named_workspace(&authority, caller, &mut workspace, candidate)
        .unwrap()
        .unwrap();
    let mut observed = Vec::new();
    workspace
        .read_range(&authority, caller, second_old, 0, 32, |bytes| {
            observed.extend_from_slice(bytes);
            Ok(())
        })
        .unwrap();
    assert_eq!(observed, b"old!");
    observed.clear();
    workspace
        .read_range(&authority, caller, reopened, 0, 32, |bytes| {
            observed.extend_from_slice(bytes);
            Ok(())
        })
        .unwrap();
    assert_eq!(observed, b"new");
    observed.clear();
    let entries = worker
        .storage
        .read_directory(&worker.key, replacement.head.root)
        .unwrap();
    let companion = entries
        .iter()
        .find(|entry| entry.name.as_str() == "Companion")
        .unwrap();
    worker
        .storage
        .read_object(&worker.key, &companion.target, &mut observed)
        .unwrap();
    assert_eq!(observed, b"new");
    workspace.close_file(caller, old).unwrap();
    assert!(workspace.edit.as_ref().unwrap().is_displaced(old_stream));
    workspace.close_file(caller, second_old).unwrap();
    assert!(
        workspace
            .edit
            .as_ref()
            .unwrap()
            .stream_info(old_stream)
            .is_err()
    );
    assert!(
        worker
            .save_named_workspace(&authority, caller, &mut workspace, candidate)
            .unwrap()
            .is_none()
    );
}

#[test]
fn native_posix_replacement_requires_winfsp_flags_and_verified_origin() {
    use super::{Request, ResultData, run};
    use crate::documents::endpoint::workspace::{FileOpen, FileRights};
    use windows_sys::Win32::{
        Foundation::{STATUS_ACCESS_DENIED, STATUS_NOT_SUPPORTED, STATUS_SHARING_VIOLATION},
        Security::TOKEN_QUERY,
        System::Threading::{GetCurrentProcess, GetCurrentProcessId, OpenProcessToken},
    };

    let peer = BoundPeer::winfsp_fixture(ExecutionIdentity {
        principal: PrincipalId([1; 16]),
        logon: 0,
        windows_session: 0,
        process_instance: [4; 16],
        profile: ProfileId([5; 16]),
    })
    .unwrap();
    let caller = peer.live_execution().unwrap();
    let (authority, target) =
        fixture_authority_for(caller, false, &[Operation::View, Operation::Edit]);
    let scratch = Scratch::create();
    let (mut document, _) = fixture_document(&scratch, target, "Primary", b"old");
    document.bind_collection_workspace(INITIAL).unwrap();
    let mut controller = WindowsWorkspace::new(
        WorkspacePeer::winfsp_fixture(target.session, peer),
        document,
        INITIAL,
        32,
        96,
    )
    .unwrap();
    let named = controller
        .prepare_if_needed(&authority, caller, &|| Ok(()))
        .unwrap();
    let options = FileOpen {
        access: FileRights::ALL,
        share: FileRights::ALL,
        append_only: false,
        delete_on_close: false,
    };
    let old = named
        .create_file(&authority, caller, "Companion", 32, options)
        .unwrap();
    let candidate = named
        .create_file(&authority, caller, "Candidate", 32, options)
        .unwrap();
    let old_stream = named.edit.as_ref().unwrap().stream_id("Companion").unwrap();
    let candidate_stream = named.edit.as_ref().unwrap().stream_id("Candidate").unwrap();
    let mut workspace = WinFspWorkspace::new(Arc::clone(&authority), controller);
    let mut handle = std::ptr::null_mut();
    // SAFETY: query the current test process and receive one owned token handle.
    assert_ne!(
        unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut handle) },
        0
    );
    // SAFETY: OpenProcessToken succeeded and returned a handle owned by the fixture.
    let token = unsafe { OwnedHandle::from_raw_handle(handle) };
    // SAFETY: querying the current process ID takes no input.
    let pid = unsafe { GetCurrentProcessId() };
    let name: Vec<u16> = r"\Companion".encode_utf16().chain([0]).collect();
    let mut request = Request {
        operation: 6,
        pid,
        token: token.as_raw_handle(),
        name: name.as_ptr(),
        handle: candidate.number,
        offset: 0,
        access: 0,
        share: 0,
        options: 1,
        length: 0,
        buffer: std::ptr::null_mut(),
    };
    let mut result = ResultData {
        handle: 0,
        id: 0,
        length: 0,
        transferred: 0,
        directory: 0,
    };
    assert_eq!(
        run(&mut workspace, &request, &mut result, false, 0),
        Err(STATUS_SHARING_VIOLATION)
    );
    request.options = 3;
    assert_eq!(
        run(&mut workspace, &request, &mut result, true, 0),
        Err(STATUS_NOT_SUPPORTED)
    );
    request.pid = 0;
    assert_eq!(
        run(&mut workspace, &request, &mut result, false, 0),
        Err(STATUS_ACCESS_DENIED)
    );
    request.pid = pid;
    run(&mut workspace, &request, &mut result, false, 0).unwrap();
    let edit = workspace
        .workspace
        .workspace
        .as_ref()
        .unwrap()
        .edit
        .as_ref()
        .unwrap();
    assert!(edit.is_displaced(old_stream));
    assert_eq!(edit.stream_id("Companion").unwrap(), candidate_stream);
    workspace.workspace.release_file(old).unwrap();
}

#[test]
fn native_posix_unlink_hides_snapshot_name_at_marked_cleanup_and_retains_old_bytes() {
    use super::{Request, ResultData, collection, run};
    use crate::documents::endpoint::workspace::{FileOpen, FileRights};
    use windows_sys::Win32::Foundation::STATUS_NOT_SUPPORTED;

    let peer = BoundPeer::winfsp_fixture(ExecutionIdentity {
        principal: PrincipalId([1; 16]),
        logon: 0,
        windows_session: 0,
        process_instance: [4; 16],
        profile: ProfileId([5; 16]),
    })
    .unwrap();
    let caller = peer.live_execution().unwrap();
    let (authority, target) =
        fixture_authority_for(caller, false, &[Operation::View, Operation::Edit]);
    let scratch = Scratch::create();
    let identity = CollectionIdentity {
        vault: target.vault,
        collection: [9; 16],
        key_id: [10; 16],
    };
    let key = CollectionKey::generate(identity).unwrap();
    let mut store = Store::create(&scratch.0.join("unlink.db"), identity).unwrap();
    let initial = stage_workspace_documents(
        &mut store,
        &key,
        &[
            (target.resource, "Primary", b"primary"),
            (ResourceId([33; 16]), "Companion", b"old"),
        ],
    );
    let mut worker = SessionDocument::new(target, Vec::new(), store, key);
    worker.bind_collection_workspace(INITIAL).unwrap();
    worker.enable_folder_wide_edit(true);
    let entry = worker
        .workspace_collection_named_entry(&authority, caller, "Companion")
        .unwrap()
        .unwrap();
    let mut controller = WindowsWorkspace::new(
        WorkspacePeer::winfsp_fixture(target.session, peer),
        worker,
        INITIAL,
        32,
        128,
    )
    .unwrap();
    controller
        .stage_folder_file(&authority, caller, "Companion", &entry)
        .unwrap();
    let named = controller.workspace.as_mut().unwrap();
    let options = FileOpen {
        access: FileRights::ALL,
        share: FileRights::ALL,
        append_only: false,
        delete_on_close: false,
    };
    let deleting = named
        .open_file(&authority, caller, "Companion", options)
        .unwrap();
    let reader = named
        .open_file(&authority, caller, "Companion", options)
        .unwrap();
    let old = named.edit.as_ref().unwrap().stream_id("Companion").unwrap();
    let pid = controller.peer.winfsp_diagnostic_pid();
    let mut workspace = WinFspWorkspace::new(Arc::clone(&authority), controller);
    let mut request = Request {
        operation: 7,
        pid,
        token: std::ptr::null_mut(),
        name: std::ptr::null(),
        handle: deleting.number,
        offset: 0,
        access: 0,
        share: 0,
        options: 3,
        length: 0,
        buffer: std::ptr::null_mut(),
    };
    let mut result = ResultData {
        handle: 0,
        id: 0,
        length: 0,
        transferred: 0,
        directory: 0,
    };
    assert_eq!(
        run(&mut workspace, &request, &mut result, true, 0),
        Err(STATUS_NOT_SUPPORTED)
    );
    run(&mut workspace, &request, &mut result, false, 0).unwrap();
    assert!(
        collection::entry(&workspace, caller, "Companion")
            .unwrap()
            .is_some()
    );
    request.operation = 11;
    request.options = 0;
    run(&mut workspace, &request, &mut result, false, 0).unwrap();
    assert!(
        collection::entry(&workspace, caller, "Companion")
            .unwrap()
            .is_some()
    );
    request.options = 1;
    run(&mut workspace, &request, &mut result, false, 0).unwrap();
    assert!(
        collection::entry(&workspace, caller, "Companion")
            .unwrap()
            .is_none()
    );
    let named = workspace.workspace.workspace.as_mut().unwrap();
    let edit = named.edit.as_ref().unwrap();
    assert!(edit.is_displaced(old));
    assert!(edit.stream_id("Companion").is_err());
    let mut bytes = Vec::new();
    named
        .read_range(&authority, caller, reader, 0, 32, |data| {
            bytes.extend_from_slice(data);
            Ok(())
        })
        .unwrap();
    assert_eq!(bytes, b"old");
    workspace
        .workspace
        .settle_collection(&authority, caller, &|| Ok(()))
        .unwrap();
    let worker = workspace.workspace.worker.as_ref().unwrap();
    let saved = worker.storage.head(&worker.key).unwrap().unwrap();
    assert_eq!(saved.sequence, initial.sequence + 1);
    let entries = worker
        .storage
        .read_directory(&worker.key, saved.root)
        .unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].name.as_str(), "Primary");
    workspace.workspace.release_file(deleting).unwrap();
    assert!(
        workspace
            .workspace
            .workspace
            .as_ref()
            .unwrap()
            .edit
            .as_ref()
            .unwrap()
            .is_displaced(old)
    );
    workspace.workspace.release_file(reader).unwrap();
    assert!(
        workspace
            .workspace
            .workspace
            .as_ref()
            .unwrap()
            .edit
            .as_ref()
            .unwrap()
            .stream_info(old)
            .is_err()
    );
}

fn stage_workspace_documents(
    storage: &mut Store,
    key: &CollectionKey,
    documents: &[(ResourceId, &str, &[u8])],
) -> Head {
    let mut entries: Vec<_> = documents
        .iter()
        .map(|&(resource, name, original)| Entry {
            name: Name::new(name).unwrap(),
            target: storage
                .stage_object(key, resource, INITIAL, original.len() as u64, original)
                .unwrap(),
        })
        .collect();
    entries.sort_by(|first, second| first.name.as_str().cmp(second.name.as_str()));
    let root = ManifestId {
        directory: [11; 16],
        revision: [12; 16],
    };
    storage.stage_directory(key, root, &entries).unwrap();
    let staged = storage.prepare(key, None, root).unwrap();
    storage.publish(staged).unwrap()
}

fn software_approved_workspace(
    scratch: &Scratch,
    editor: ExecutionIdentity,
    filename: &str,
    original: &[u8],
) -> (
    Arc<Coordinator>,
    SessionDocument,
    Head,
    SoftwareAuthenticator,
) {
    let (authority, head, authenticator, mut open) =
        software_approved_folder(scratch, &[(editor, filename, original)], None);
    (authority, open(editor, filename), head, authenticator)
}

fn software_approved_folder(
    scratch: &Scratch,
    documents: &[(ExecutionIdentity, &str, &[u8])],
    delegated_scope: Option<&[u8; 64]>,
) -> (
    Arc<Coordinator>,
    Head,
    SoftwareAuthenticator,
    impl FnMut(ExecutionIdentity, &str) -> SessionDocument + use<>,
) {
    if let Some(scope) = delegated_scope {
        use sha2::{Digest, Sha256};
        let [word, excel] = documents else {
            panic!("expected the paired Office fixtures")
        };
        assert_eq!(
            (word.0.profile, word.1),
            (ProfileId([7; 16]), "Disposable report.docx")
        );
        assert_eq!(
            (excel.0.profile, excel.1),
            (ProfileId([9; 16]), "Disposable workbook.xlsx")
        );
        assert_eq!(
            Sha256::digest(word.2).as_slice(),
            &scope[..32],
            "host scope must bind the exact Word input"
        );
        assert_eq!(
            Sha256::digest(excel.2).as_slice(),
            &scope[32..],
            "host scope must bind the exact Excel input"
        );
    }
    let vault = VaultId([2; 16]);
    let primary_editor = documents.first().unwrap().0;
    let resources: Vec<_> = (0..documents.len())
        .map(|index| ResourceId([3 + u8::try_from(index).unwrap(); 16]))
        .collect();
    let recipient = RecipientIdentity {
        vault,
        principal: primary_editor.principal,
        kind: RecipientKind::Credential,
        record_id: [5; 16],
        key_id: [6; 16],
    };
    let collection = CollectionIdentity {
        vault,
        collection: [9; 16],
        key_id: [10; 16],
    };
    let folder_execution = ExecutionIdentity {
        profile: ProfileId([43; 16]),
        process_instance: [44; 16],
        ..primary_editor
    };
    let prf_input = [7; 32];
    let mut authenticator = SoftwareAuthenticator::new(recipient, "mexasafe.test");
    let mut ledger = Ledger::create(
        &scratch.0.join("approval.db"),
        LedgerKey::from_protected_storage(vault, zeroize::Zeroizing::new([18; 32])),
    )
    .unwrap();
    ledger.insert(authenticator.enrollment(prf_input)).unwrap();
    let database = scratch.0.join("sealed.db");
    let mut store = Store::create(&database, collection).unwrap();
    let key = CollectionKey::generate(collection).unwrap();
    let staged: Vec<_> = documents
        .iter()
        .zip(&resources)
        .map(|(&(_, name, original), &resource)| (resource, name, original))
        .collect();
    let old_head = stage_workspace_documents(&mut store, &key, &staged);
    let envelope = authenticator
        .recipient_key(prf_input)
        .wrap_collection(&key)
        .unwrap();
    for &(resource, name, _) in &staged {
        ledger
            .set_resource(
                resource,
                recipient.record_id,
                catalog::Resource {
                    name: Name::new(name).unwrap(),
                    collection,
                    directories: Vec::new(),
                    envelope,
                },
            )
            .unwrap();
    }
    let authority = Arc::new(Coordinator::new(
        [8; 8],
        1 + documents.len(),
        vec![Grant {
            principal: recipient.principal,
            vault,
            resources: resources.clone(),
            operations: vec![Operation::BrowseMetadata, Operation::View, Operation::Edit],
        }],
    ));
    let intent = move |execution, resources, operations| ApprovalIntent {
        execution,
        vault,
        resources,
        operations,
        credential: recipient.record_id,
        presence_profile: PresenceProfile::ConnectionMonitored,
        expires_at: u64::MAX,
    };
    let approval = authority
        .begin_folder_metadata_authentication(
            u64::MAX,
            intent(
                folder_execution,
                resources.clone(),
                vec![Operation::BrowseMetadata],
            ),
        )
        .unwrap();
    authenticator.connect(&authority);
    let apps: BTreeMap<_, _> = documents
        .iter()
        .map(|(editor, _, _)| (editor.profile, Mode::Edit))
        .collect();
    let presence = authenticator.observe(&authority, approval.session);
    let guest_assertion_count = u32::from(delegated_scope.is_none());
    let mut folder = if delegated_scope.is_some() {
        // This ignored fixture receives the authenticated scope from an admin-owned guest gate.
        // It authorizes only this disposable store and never receives a host vault key.
        authority
            .activate_folder_with_apps(
                approval.session,
                AuthenticationEvidence {
                    challenge: approval.challenge,
                    credential: recipient.record_id,
                    execution: folder_execution,
                    presence_profile: presence.profile,
                    presence_valid_until: presence.valid_until,
                },
                Arc::new(apps.clone()),
            )
            .unwrap();
        let mut folder = crate::documents::folder::SessionFolder::new(
            approval.session,
            vault,
            resources.clone(),
            Vec::new(),
            store,
            key,
        );
        folder.allow_approved_apps(apps);
        folder
    } else {
        drop(key);
        let enrollment = ledger.current(recipient.record_id).unwrap();
        let request = enrollment.request(approval.challenge).unwrap();
        let assertion = enrollment
            .credential
            .verify(
                approval.challenge,
                enrollment.counter,
                &request,
                authenticator.assertion(&request).unwrap(),
            )
            .unwrap();
        let binding = FolderBinding {
            session: approval.session,
            vault,
            resources: ledger
                .folder_resources(&resources, recipient.record_id, recipient.principal)
                .unwrap(),
            migrated_path: None,
            navigation_only: false,
            mapped_children: BTreeMap::new(),
            store,
        };
        PreparedFolder::verify(
            &authority,
            folder_execution,
            binding,
            &mut ledger,
            assertion,
            presence,
        )
        .unwrap()
        .with_approved_apps(apps)
        .activate(&authority)
        .unwrap()
    };
    let authority_for_open = Arc::clone(&authority);
    let folder_session = approval.session;
    let file_count = documents.len();
    let mut request_id = 0u8;
    let open = move |editor: ExecutionIdentity, filename: &str| {
        let authority = &authority_for_open;
        request_id += 1;
        let browse = folder::Request {
            id: RequestId([request_id; 16]),
            session: folder_session,
            after: None,
            include_navigation: false,
            include_child_request: false,
            include_children: false,
            include_dates: false,
        };
        let mut page = Vec::new();
        folder
            .dispatch(
                authority,
                folder_execution,
                &browse.encode().unwrap(),
                |frame| {
                    page.extend_from_slice(frame);
                    Ok::<_, ()>(())
                },
            )
            .unwrap();
        let listed = folder::decode_reply(browse, &page).unwrap().unwrap();
        assert_eq!(listed.files.len(), file_count);
        let file = listed
            .files
            .iter()
            .find(|file| file.name == filename)
            .unwrap();
        assert_eq!(file.version, INITIAL);
        request_id += 1;
        let selection = folder::selection::Request {
            id: RequestId([request_id; 16]),
            session: folder_session,
            snapshot: listed.snapshot,
            resource: file.resource,
            version: file.version,
            profile: editor.profile,
            mode: Mode::Edit,
            resume_checkpoint: false,
        };
        let filename = Name::new(filename).unwrap();
        let mut document = None;
        let mut response = Vec::new();
        folder
            .dispatch_selection(
                authority,
                folder_execution,
                &selection.encode_for_approved_folder().unwrap(),
                |submission| {
                    let key = submission
                        .unlocked_key
                        .expect("folder approval releases the key");
                    let opened = authority
                        .begin_document_authentication_from_folder(
                            u64::MAX,
                            intent(
                                editor,
                                vec![selection.resource],
                                vec![Operation::View, Operation::Edit],
                            ),
                            Some(FolderSource {
                                target: submission.source,
                                execution: submission.caller,
                                version: Some(selection.version),
                            }),
                        )
                        .unwrap();
                    let binding = Binding {
                        target: DocumentTarget {
                            session: opened.session,
                            vault,
                            resource: selection.resource,
                        },
                        directories: Vec::new(),
                        collection,
                        envelope: &envelope,
                        store: Store::open(&database, collection).unwrap(),
                    };
                    document = Some(
                        Prepared::from_unlocked_folder(
                            binding,
                            key,
                            editor,
                            recipient.record_id,
                            &filename,
                            selection.version,
                        )
                        .unwrap()
                        .activate_reader(authority)
                        .unwrap(),
                    );
                    Ok(opened.session)
                },
                |frame| {
                    response.extend_from_slice(frame);
                    Ok::<_, ()>(())
                },
            )
            .unwrap();
        folder::selection::decode_reply(selection, &response)
            .unwrap()
            .unwrap();
        assert_eq!(
            ledger.current(recipient.record_id).unwrap().counter,
            guest_assertion_count
        );
        document.unwrap()
    };
    (authority, old_head, authenticator, open)
}

#[test]
#[ignore = "requires an active disposable Windows console, installed Excel, WinFsp, and the pinned runtime helper"]
fn isolated_excel_reads_synthetic_workbook() {
    isolated_office_workspace(
        "EXCEL.EXE",
        "/x",
        "Sample workbook.xlsx",
        "MEXASAFE_WINFSP_SYNTHETIC_WORKBOOK",
    );
}

#[test]
#[ignore = "requires a disposable Windows console, installed Word, WinFsp, and the pinned runtime helper"]
fn isolated_word_reads_synthetic_document() {
    isolated_office_workspace(
        "WINWORD.EXE",
        "/n",
        "Sample report.docx",
        "MEXASAFE_WINFSP_SYNTHETIC_DOCUMENT",
    );
}

fn isolated_office_workspace(image: &str, launch_switch: &str, name: &str, sample: &str) {
    let safe_mode = std::env::var_os("MEXASAFE_OFFICE_FIXTURE_SAFE_MODE").is_some();
    isolated_app_workspace(
        &office_executable(image),
        if safe_mode { "/safe" } else { launch_switch },
        name,
        &synthetic_office_file(sample),
        std::env::var_os("MEXASAFE_WINFSP_FIXTURE_SAVE").is_some(),
        crate::installed_policy::AppIsolation::Strict,
        false,
    );
}

// ADR 0776: repeat the protected reads using the activated user's normal token.
#[cfg(feature = "dokany-pilot")]
#[test]
#[ignore = "requires the activated Office VM, a separate broker identity, and signed Dokany"]
fn contained_word_reads_synthetic_document() {
    contained_office_workspace(
        "WINWORD.EXE",
        "/n",
        "Sample report.docx",
        "MEXASAFE_WINFSP_SYNTHETIC_DOCUMENT",
    );
}

#[cfg(feature = "dokany-pilot")]
#[test]
#[ignore = "requires the activated Office VM, a separate broker identity, and signed Dokany"]
fn contained_excel_reads_synthetic_workbook() {
    contained_office_workspace(
        "EXCEL.EXE",
        "/x",
        "Sample workbook.xlsx",
        "MEXASAFE_WINFSP_SYNTHETIC_WORKBOOK",
    );
}

#[cfg(feature = "dokany-pilot")]
fn contained_office_workspace(image: &str, switch: &str, name: &str, sample: &str) {
    // ADR 0776: only compare the two local mounting paths.
    assert!(
        std::env::var_os("MEXASAFE_TEST_DOKANY_DIRECTORY").is_some()
            || std::env::var_os("MEXASAFE_WINFSP_TEST_MOUNT_MANAGER").is_some()
    );
    isolated_app_workspace(
        &office_executable(image),
        switch,
        name,
        &synthetic_office_file(sample),
        false,
        crate::installed_policy::AppIsolation::Contained,
        false,
    );
}

#[test]
#[ignore = "requires a signed provider driver, a LocalSystem fixture, and the disposable reader"]
fn isolated_reader_reopens_directory_workspace_by_final_name() {
    isolated_workspace_reader(
        "--read-by-final-name",
        crate::installed_policy::AppIsolation::Strict,
    );
}

#[test]
#[ignore = "requires a signed provider driver, a LocalSystem fixture, and the disposable reader"]
fn contained_reader_reopens_directory_workspace_by_final_name() {
    isolated_workspace_reader(
        "--read-by-final-name",
        crate::installed_policy::AppIsolation::Contained,
    );
}

#[test]
#[ignore = "requires the signed provider driver, a LocalSystem fixture, and the disposable reader"]
fn isolated_reader_reads_directory_workspace_directly() {
    isolated_workspace_reader(
        "--read-direct",
        crate::installed_policy::AppIsolation::Strict,
    );
}

#[test]
#[ignore = "requires the signed provider driver, a LocalSystem fixture, and the disposable reader"]
fn isolated_reader_maps_directory_workspace() {
    isolated_workspace_reader("--map-read", crate::installed_policy::AppIsolation::Strict);
}

#[cfg(feature = "dokany-pilot")]
#[test]
#[ignore = "requires signed Dokany, a disposable SYSTEM runner, and the pinned reader"]
fn contained_reader_compares_ntfs_and_protected_storage() {
    let reader = std::env::current_exe()
        .unwrap()
        .with_file_name("workspace-reader.exe");
    isolated_app_workspace(
        &reader,
        "--read-by-final-name",
        "disposable.bin",
        b"original synthetic content",
        false,
        crate::installed_policy::AppIsolation::Contained,
        true,
    );
}

fn isolated_workspace_reader(switch: &str, isolation: crate::installed_policy::AppIsolation) {
    let reader = std::env::current_exe()
        .unwrap()
        .with_file_name("workspace-reader.exe");
    isolated_app_workspace(
        &reader,
        switch,
        "disposable.bin",
        b"original synthetic content",
        false,
        isolation,
        false,
    );
}

fn isolated_app_workspace(
    executable: &Path,
    switch: &str,
    name: &str,
    original: &[u8],
    require_save: bool,
    isolation: crate::installed_policy::AppIsolation,
    compare_ntfs: bool,
) {
    const STREAM_LIMIT: u32 = 1_048_576;
    if isolation == crate::installed_policy::AppIsolation::Strict {
        assert!(option_env!("MEXASAFE_WINFSP_PROFILE_HELPER_SHA256").is_some());
    }
    let image = executable.file_name().unwrap().to_string_lossy();

    let scratch = Scratch::create();
    let owner = service_user_sid().unwrap();
    let launch = office_fixture_launch();
    assert_ne!(
        owner,
        launch.user_sid(),
        "run the fixture from a separate broker identity, such as LocalSystem"
    );
    let runtime = scratch.0.join("runtime");
    drop(create_service_directory(&runtime, &owner).unwrap());
    let mount_parent = std::env::var_os("MEXASAFE_WINFSP_FIXTURE_MOUNT_PARENT")
        .map_or_else(|| scratch.0.join("mounts"), PathBuf::from);
    if mount_parent.starts_with(&scratch.0) {
        drop(create_service_directory(&mount_parent, &owner).unwrap());
    }
    drop(
        pin_workspace_mount_directory(&mount_parent, &owner)
            .expect("verify the disposable mount parent"),
    );
    let leaf = scratch.0.file_name().unwrap();
    let mount = mount_parent.join(leaf);
    use crate::installed_policy::WorkspaceBackend;

    let registered = std::env::var_os("MEXASAFE_WINFSP_TEST_MOUNT_MANAGER").is_some();
    let dokany = std::env::var_os("MEXASAFE_TEST_DOKANY_DIRECTORY").is_some();
    assert!(!(registered && dokany));
    let backend = if dokany {
        #[cfg(feature = "dokany-pilot")]
        {
            drop(create_service_directory(&mount, &owner).unwrap());
            WorkspaceBackend::Dokany
        }
        #[cfg(not(feature = "dokany-pilot"))]
        panic!("the test must be built with Dokany support");
    } else if registered {
        // ADR 0776: use the installed local backend when qualifying its mount path.
        WorkspaceBackend::WinFspLocal
    } else {
        WorkspaceBackend::WinFsp
    };
    let pool = WorkspacePool::from_installed([(mount.to_str().unwrap().to_owned(), backend)]);
    let volume = pool
        .acquire_with_scratch(&runtime, 0, None)
        .expect("lease a disposable mount");

    let path = volume.document_path(name).unwrap();
    // ADR 0776: isolate mount-backed TEMP from the document mount in this synthetic control.
    let native_temp_control = isolation == crate::installed_policy::AppIsolation::Contained
        && std::env::var_os("MEXASAFE_CONTAINED_OFFICE_NATIVE_TEMP_CONTROL").is_some();
    let warm_target = std::env::var_os("MEXASAFE_OFFICE_WARM_OPEN_TARGET");
    if compare_ntfs {
        assert!(dokany && mount.starts_with(&scratch.0) && warm_target.is_none());
    }
    let mut arguments = vec![switch.into()];
    if warm_target.is_none() {
        arguments.push(path.to_str().unwrap().to_owned());
    }
    let policy = LaunchPolicy {
        isolation,
        use_interactive_launch_context: true,
        windows_system_environment: true,
        workspace_temp_root: (!native_temp_control).then(|| volume.workspace_root().to_owned()),
        arguments,
        ..LaunchPolicy::default()
    };
    let child = SuspendedProcess::start_with_policy(launch, executable, &runtime, policy.clone())
        .expect("start the isolated process");
    let ntfs_exit = compare_ntfs.then(|| {
        let launch = crate::ipc::windows::LaunchIdentity::active_console_fixture().unwrap();
        let actual = child.launch_identity();
        assert_eq!(launch.user_sid(), actual.user_sid());
        assert_eq!(launch.execution().logon, actual.execution().logon);
        assert_eq!(
            launch.execution().windows_session,
            actual.execution().windows_session
        );
        let control = SuspendedProcess::start_with_policy(launch, executable, &runtime, policy)
            .expect("start the matched NTFS process");
        run_ntfs_storage_control(control, &path, original, &owner, &actual.user_sid())
    });

    let execution = child.launch_identity().execution();
    let (authority, document, mut authenticator) = if registered || dokany {
        let (authority, document, _, authenticator) =
            software_approved_workspace(&scratch, execution, name, original);
        (authority, document, Some(authenticator))
    } else {
        let (authority, target) = fixture_authority(execution, true);
        let (document, _) = fixture_document(&scratch, target, name, original);
        (authority, document, None)
    };
    let target = document.target();
    let saved_output = require_save
        .then(|| std::env::var_os("MEXASAFE_DOKANY_SYNTHETIC_SAVED_OUTPUT"))
        .flatten()
        .map(|path| (path, document.storage.scope(), Arc::clone(&document.key)));
    let mut running = child
        .start_brokered_workspace(
            Arc::clone(&authority),
            document,
            WorkspaceLaunch {
                version: INITIAL,
                workspace_name: None,
                stream_capacity: u64::from(STREAM_LIMIT),
                workspace_budget: edit_workspace_budget(STREAM_LIMIT, true),
                view_scratch: false,
                request_timeout_ms: 5_000,
                volume,
                launch_observation: None,
            },
        )
        .expect("attach the workspace and resume the app");
    eprintln!("{image} workspace attached");
    if let Some(target) = warm_target {
        fs::write(target, path.to_str().unwrap()).unwrap();
    }
    if let Some(path) = std::env::var_os("MEXASAFE_DOKANY_OFFICE_FIXTURE_PID") {
        fs::write(path, running.fixture_pid().to_string()).unwrap();
    }
    let mut next_presence_sample = Instant::now();
    let mut sample_presence = || {
        if Instant::now() >= next_presence_sample {
            if let Some(authenticator) = &mut authenticator {
                authenticator.confirm_present(&authority);
            }
            next_presence_sample = Instant::now() + Duration::from_secs(5);
        }
    };
    let deadline = Instant::now() + Duration::from_secs(if switch == "/safe" { 50 } else { 25 });
    let delivered = loop {
        sample_presence();
        let state = authority.observed_open_state(target.session).unwrap();
        if state == OpenState::Active {
            break true;
        }
        if running.has_stopped().unwrap() || Instant::now() >= deadline {
            eprintln!(
                "{image} ended or did not read synthetic file data (broker state: {state:?})"
            );
            break false;
        }
        std::thread::sleep(Duration::from_millis(100));
    };
    let published = if delivered && require_save {
        eprintln!("{image} read its disposable file. Waiting for an edited save.");
        let seconds = std::env::var("MEXASAFE_OFFICE_FIXTURE_SAVE_WAIT_SECONDS")
            .ok()
            .map_or(90, |value| value.parse::<u64>().unwrap().clamp(5, 90));
        let deadline = Instant::now() + Duration::from_secs(seconds);
        loop {
            sample_presence();
            let observation = authority.observed_open(target.session).unwrap();
            if let Some(saved) = observation.last_save {
                break saved != INITIAL;
            }
            if running.has_stopped().unwrap() || Instant::now() >= deadline {
                eprintln!(
                    "{image} did not publish an edited save ({:?})",
                    observation.state
                );
                break false;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    } else {
        !require_save
    };
    // ADR 0776: initial data reads can precede either edit mode or an Office dialog.
    if delivered
        && isolation == crate::installed_policy::AppIsolation::Contained
        && let Some(seconds) = std::env::var("MEXASAFE_CONTAINED_OFFICE_OBSERVE_SECONDS")
            .ok()
            .and_then(|value| value.parse::<u64>().ok())
    {
        eprintln!("{image} delivered data. Waiting for the edit-mode observation.");
        let deadline = Instant::now() + Duration::from_secs(seconds.min(20));
        while Instant::now() < deadline && !running.has_stopped().unwrap() {
            sample_presence();
            std::thread::sleep(Duration::from_millis(100));
        }
    }
    let reader_exit = matches!(
        switch,
        "--read-by-final-name" | "--read-direct" | "--map-read"
    )
    .then(|| running.fixture_exit_code(Duration::from_secs(2)));
    if let Some(mut authenticator) = authenticator {
        authenticator.disconnect(&authority);
    }
    let deadline = Instant::now() + Duration::from_secs(10);
    while !running.poll_shutdown(RevokeReason::KeyRemoved).unwrap() {
        assert!(
            Instant::now() < deadline,
            "the isolated job and mount must close"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    drop(running);
    if published && let Some((path, scope, key)) = saved_output {
        let store = Store::open(&scratch.0.join("sealed.db"), scope).unwrap();
        let head = store.head(&key).unwrap().unwrap();
        let files = store.read_directory(&key, head.root).unwrap();
        let mut bytes = Vec::new();
        store
            .read_object(&key, &files[0].target, &mut bytes)
            .unwrap();
        assert_ne!(bytes, original);
        fs::write(path, bytes).unwrap();
    }
    if registered {
        assert!(super::slot_available(mount.to_str().unwrap()));
        eprintln!("{image} job closed and registered mount removed");
    }
    if dokany {
        drop(
            pool.acquire_with_scratch(&runtime, 0, None)
                .expect("the clean Dokany slot can be leased again"),
        );
        fs::remove_dir(&mount).expect("the Dokany lease restored its empty directory");
        eprintln!("{image} job closed and Dokany restored its empty directory");
    }
    if let Some(exit) = reader_exit {
        assert_eq!(
            exit,
            Some(0),
            "the worker must read the path and compare the exact synthetic bytes ({switch})"
        );
    }
    if let Some(exit) = ntfs_exit {
        assert_eq!(
            exit,
            Some(0),
            "the matched NTFS reader must compare the same bytes"
        );
    }
    assert!(delivered, "{image} must read the encrypted synthetic file");
    assert!(published, "{image} must publish a new encrypted version");
}

fn run_ntfs_storage_control(
    process: SuspendedProcess,
    path: &Path,
    bytes: &[u8],
    owner: &str,
    reader: &str,
) -> Option<u32> {
    fs::write(path, bytes).expect("write the disposable NTFS fixture");
    let wide = crate::windows_security::wide_local_path(path).unwrap();
    let descriptor = Descriptor::parse(&format!("D:P(A;;FA;;;{owner})(A;;FR;;;{reader})")).unwrap();
    // SAFETY: The terminated path and descriptor refer to the synthetic file in this fixture slot.
    let changed = unsafe {
        SetFileSecurityW(
            wide.as_ptr(),
            DACL_SECURITY_INFORMATION,
            descriptor.attributes().lpSecurityDescriptor,
        )
    };
    assert_ne!(
        changed,
        0,
        "set the NTFS fixture file access: {}",
        std::io::Error::last_os_error()
    );
    let process = process
        .resume_storage_control()
        .expect("resume the NTFS control");
    let exit = if process.wait_for_exit(Duration::from_secs(15)).unwrap() {
        process.exit_code().unwrap()
    } else {
        process.request_termination().unwrap();
        assert!(process.wait_for_exit(Duration::from_secs(5)).unwrap());
        None
    };
    eprintln!("NTFS control reader exit: {exit:?}");
    drop(process);
    fs::remove_file(path).expect("remove the NTFS fixture before mounting the protected volume");
    exit
}

#[test]
#[ignore = "child check for the mounted WinFsp workspace fixture"]
fn verify_winfsp_denies_unrelated_process() {
    let path = std::env::var_os("MEXASAFE_WINFSP_OUTSIDER_FILE").unwrap();
    let error = fs::File::open(path).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
}

mod metadata_opens;

#[test]
fn local_slot_requires_an_absent_mount_leaf() {
    // L4: a provisioned (existing) leaf must make the WinFsp-local slot unavailable,
    // unlike Dokany, which mounts over an existing empty directory.
    let root = std::env::temp_dir().join(format!("mexasafe-winfsp-slot-{}", std::process::id()));
    let _ = fs::remove_dir(&root);
    assert!(super::slot_available(root.to_str().unwrap()));
    fs::create_dir(&root).unwrap();
    assert!(!super::slot_available(root.to_str().unwrap()));
    fs::remove_dir(&root).unwrap();
}
