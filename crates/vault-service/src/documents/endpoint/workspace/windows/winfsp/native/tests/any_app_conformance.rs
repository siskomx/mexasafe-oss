//! Ordinary Win32 calls that third-party apps make, issued against a real mount.
//! Each probe gets a fresh disposable mount so one failure cannot affect the next.

use std::{io, os::windows::io::FromRawHandle, sync::Mutex, time::SystemTime};

use vault_core::storage::manifest::Target;
use vault_protocol::document::edit_workspace::EditWorkspace;
use windows_sys::Win32::{
    Storage::FileSystem::{
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_WRITE_THROUGH, FILE_SHARE_DELETE, FILE_SHARE_READ,
        FILE_SHARE_WRITE, LOCKFILE_EXCLUSIVE_LOCK, LOCKFILE_FAIL_IMMEDIATELY, LockFileEx,
        UnlockFileEx,
    },
    System::{
        IO::OVERLAPPED,
        Memory::{FILE_MAP_READ, FILE_MAP_WRITE, FlushViewOfFile, PAGE_READONLY, PAGE_READWRITE},
    },
};

use super::*;

const CAPACITY: u64 = 65536;
const PRIMARY: &[u8] = b"primary synthetic content";

#[test]
#[ignore = "requires the installed signed WinFsp x64 runtime and a local mount"]
fn ordinary_win32_calls_on_a_local_collection_mount() {
    complete_conformance(false);
}

#[cfg(feature = "dokany-pilot")]
#[test]
#[ignore = "requires the signed Dokany 2.3.1 driver on an interactive Windows VM"]
fn ordinary_win32_calls_on_a_dokany_collection_mount() {
    complete_conformance(true);
}

fn complete_conformance(dokany: bool) {
    let run: fn(Probe) -> io::Result<()> = run_winfsp;
    #[cfg(feature = "dokany-pilot")]
    let run = if dokany { run_dokany } else { run };
    report(run);
    println!("RUN  WOW64 root query and relative reads");
    process_family_reads(dokany, false);
    println!("PASS WOW64 root query and relative reads");
    println!("RUN  admitted child and exclusion controls");
    process_family_reads(dokany, true);
    println!("PASS admitted child and exclusion controls");
    println!("RUN  generic original-size and disk-share encrypted staging");
    generic_staging_budget(dokany);
    println!("PASS generic original-size and disk-share encrypted staging");
    println!("RUN  independent next-session provenance");
    next_session_provenance(dokany);
    println!("PASS independent next-session provenance");
    println!("RESULT 25/25 conformance cases passed");
}

fn report(run: fn(Probe) -> io::Result<()>) {
    let probes: [(&str, Probe); 21] = [
        ("control: read, write, flush primary", control),
        ("list existing subfolder", list_subfolder),
        ("create folder", create_folder),
        ("open with FILE_FLAG_WRITE_THROUGH", write_through),
        ("open with FILE_FLAG_BACKUP_SEMANTICS", backup_semantics),
        ("set modification time", set_time),
        ("report modification time", report_time),
        ("rename temporary over existing sibling", replace_sibling),
        ("delete existing sibling", delete_sibling),
        ("writable mapping, flushed", mapped_write),
        ("create 12 new files", many_files),
        ("share-mode exclusion and release", share_modes),
        ("byte-range exclusion and release", byte_range_locks),
        ("nested folder create, move, reopen", nested_folders),
        ("reject nonempty directory deletion", nonempty_directory),
        ("directory delete-on-close", directory_delete_on_close),
        (
            "cancel directory delete disposition",
            cancel_directory_delete,
        ),
        (
            "directory deletion after shared handles close",
            shared_directory_delete,
        ),
        (
            "existing directory add-child access",
            directory_child_access,
        ),
        (
            "paging read after original handle close",
            paging_after_close,
        ),
        (
            "mapped write flushed after original handle close",
            mapped_write_after_close,
        ),
    ];
    let mut failed = Vec::new();
    for (label, probe) in probes {
        // Names the probe if a driver request never returns.
        println!("RUN  {label}");
        match run(probe) {
            Ok(()) => println!("PASS {label}"),
            Err(error) => {
                println!("FAIL {label}: {error} (os {:?})", error.raw_os_error());
                failed.push(label);
            }
        }
    }
    assert!(failed.is_empty(), "failed probes: {failed:#?}");
}

type Probe = fn(&Path, &dyn Fn(&str) -> Vec<u8>) -> io::Result<()>;

/// Builds `Companion`, `Data\Nested` and `Primary` with folder-wide edit.
fn collection() -> (Scratch, WinFspWorkspace) {
    collection_for(&[Operation::View, Operation::Edit])
}

fn collection_for(operations: &[Operation]) -> (Scratch, WinFspWorkspace) {
    let peer = BoundPeer::winfsp_fixture(ExecutionIdentity {
        principal: PrincipalId([1; 16]),
        logon: 0,
        windows_session: 0,
        process_instance: [6; 16],
        profile: ProfileId([7; 16]),
    })
    .unwrap();
    collection_for_peer(operations, peer)
}

fn collection_for_peer(operations: &[Operation], peer: BoundPeer) -> (Scratch, WinFspWorkspace) {
    collection_for_limits(
        operations,
        peer,
        CAPACITY,
        EditWorkspace::collection_temporary_budget(CAPACITY),
    )
}

fn collection_for_limits(
    operations: &[Operation],
    peer: BoundPeer,
    capacity: u64,
    budget: u64,
) -> (Scratch, WinFspWorkspace) {
    let scratch = Scratch::create();
    let caller = peer.live_execution().unwrap();
    let (authority, target) = fixture_authority_for(caller, false, operations);
    let identity = CollectionIdentity {
        vault: target.vault,
        collection: [9; 16],
        key_id: [10; 16],
    };
    let key = CollectionKey::generate(identity).unwrap();
    let mut store = Store::create(&scratch.0.join("sealed.db"), identity).unwrap();
    let mut file = |name: &str, id: u8, bytes: &[u8]| Entry {
        name: Name::new(name).unwrap(),
        target: store
            .stage_object(
                &key,
                ResourceId([id; 16]),
                INITIAL,
                bytes.len() as u64,
                bytes,
            )
            .unwrap(),
    };
    let companion = file("Companion", 33, b"companion");
    let nested = file("Nested", 34, b"nested");
    let primary = file("Primary", 3, PRIMARY);
    let data = ManifestId {
        directory: [13; 16],
        revision: [15; 16],
    };
    store.stage_directory(&key, data, &[nested]).unwrap();
    let root = ManifestId {
        directory: [11; 16],
        revision: [12; 16],
    };
    let entries = [
        companion,
        Entry {
            name: Name::new("Data").unwrap(),
            target: Target::Directory(data),
        },
        primary,
    ];
    store.stage_directory(&key, root, &entries).unwrap();
    let staged = store.prepare(&key, None, root).unwrap();
    store.publish(staged).unwrap();
    let mut document = SessionDocument::new(target, Vec::new(), store, key);
    document.set_transfer_limit(capacity);
    let stage = scratch.0.join("staging");
    drop(create_service_directory(&stage, &service_user_sid().unwrap()).unwrap());
    document.set_transfer_directory(stage);
    document.bind_collection_workspace(INITIAL).unwrap();
    let mut workspace = WindowsWorkspace::new(
        WorkspacePeer::winfsp_fixture(target.session, peer),
        document,
        INITIAL,
        capacity,
        budget,
    )
    .unwrap();
    workspace
        .worker
        .as_mut()
        .unwrap()
        .enable_folder_wide_edit(true);
    (scratch, WinFspWorkspace::new(authority, workspace))
}

#[test]
#[ignore = "requires signed WinFsp and Windows WOW64 PowerShell"]
fn wow64_root_relative_reads_on_winfsp() {
    process_family_reads(false, false);
}

#[cfg(feature = "dokany-pilot")]
#[test]
#[ignore = "requires signed Dokany and Windows WOW64 PowerShell"]
fn wow64_root_relative_reads_on_dokany() {
    process_family_reads(true, false);
}

#[test]
#[ignore = "requires signed WinFsp"]
fn admitted_child_reads_on_winfsp() {
    process_family_reads(false, true);
}

#[cfg(feature = "dokany-pilot")]
#[test]
#[ignore = "requires signed Dokany"]
fn admitted_child_reads_on_dokany() {
    process_family_reads(true, true);
}

fn process_family_reads(dokany: bool, children: bool) {
    use std::{
        os::windows::{io::AsHandle, process::CommandExt},
        process::Stdio,
    };
    let scripts = Scratch::create();
    let script = scripts.0.join("wow64.ps1");
    fs::write(&script, include_str!("wow64.ps1")).unwrap();
    let program = PathBuf::from(std::env::var_os("SystemRoot").unwrap())
        .join(r"SysWOW64\WindowsPowerShell\v1.0\powershell.exe");
    let mut command = Command::new(&program);
    command
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
        ])
        .arg(&script);
    if children {
        command.arg("-LaunchChild");
    }
    let mut child = command
        .creation_flags(0x08000000)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let handle = child.as_handle().try_clone_to_owned().unwrap();
    let peer = BoundPeer::winfsp_fixture_process(
        handle.try_clone().unwrap(),
        ExecutionIdentity {
            principal: PrincipalId([1; 16]),
            logon: 0,
            windows_session: 0,
            process_instance: [6; 16],
            profile: ProfileId([7; 16]),
        },
    )
    .unwrap();
    let (scratch, mut workspace) = collection_for_peer(&[Operation::View, Operation::Edit], peer);
    let _job = children.then(|| {
        Arc::get_mut(&mut workspace.workspace.peer)
            .unwrap()
            .fixture_job(handle.as_handle(), &program)
            .unwrap()
    });
    let user = service_user_sid().unwrap();
    let mount_path = scratch.0.join("mount");
    let run = |path: &Path| {
        if children {
            let mut outsider = Command::new(&program)
                .args([
                    "-NoProfile",
                    "-NonInteractive",
                    "-ExecutionPolicy",
                    "Bypass",
                    "-File",
                ])
                .arg(&script)
                .arg("-ExpectDenied")
                .creation_flags(0x08000000)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            writeln!(outsider.stdin.take().unwrap(), "{}", path.display()).unwrap();
            let output = outsider.wait_with_output().unwrap();
            assert!(
                output.status.success(),
                "outside-job matching image: {:?} {}{}",
                output.status,
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
        }
        writeln!(child.stdin.take().unwrap(), "{}", path.display()).unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(
            output.status.success(),
            "WOW64 {:?}: {}{}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    };
    if dokany {
        #[cfg(feature = "dokany-pilot")]
        {
            fs::create_dir(&mount_path).unwrap();
            let _mount = super::super::dokany::Mount::start(
                &mount_path,
                &format!("O:{user}G:SYD:P(A;;GA;;;SY)(A;;GA;;;{user})"),
                workspace,
            )
            .unwrap();
            run(&mount_path);
        }
    } else {
        let _mount = Mount::start(
            MountLocation::Disk(&mount_path, None),
            "O:SYG:SYD:P(A;;FA;;;WD)",
            workspace,
        )
        .unwrap();
        run(&mount_path);
    }
}

/// The probe receives the mount root and a reader of committed root files.
fn run_winfsp(probe: Probe) -> io::Result<()> {
    let (scratch, workspace) = collection();
    run_winfsp_workspace(scratch, workspace, probe)
}

fn run_winfsp_workspace(
    scratch: Scratch,
    workspace: WinFspWorkspace,
    probe: Probe,
) -> io::Result<()> {
    with_winfsp(&scratch, workspace, |path, state| {
        probe(path, &|name| committed(state, name))
    })
}

fn with_winfsp(
    scratch: &Scratch,
    workspace: WinFspWorkspace,
    probe: impl FnOnce(&Path, &Mutex<WinFspWorkspace>) -> io::Result<()>,
) -> io::Result<()> {
    let user = service_user_sid().unwrap();
    let parent = scratch.0.join("workspaces");
    drop(create_service_directory(&parent, &user).unwrap());
    let pinned = pin_service_directory(&parent, &user).unwrap();
    let mount_path = pinned.volume_guid_path().unwrap().join("mount");
    let mount_security = format!("O:{user}D:P(A;;FA;;;{user})");
    let mount = Mount::start(
        MountLocation::Disk(&mount_path, Some(&mount_security)),
        "O:SYG:SYD:P(A;;FA;;;WD)",
        workspace,
    )
    .unwrap();
    probe(&mount_path, &mount._state)
}

#[cfg(feature = "dokany-pilot")]
fn run_dokany(probe: Probe) -> io::Result<()> {
    let (scratch, workspace) = collection();
    run_dokany_workspace(scratch, workspace, probe)
}

#[cfg(feature = "dokany-pilot")]
fn run_dokany_workspace(
    scratch: Scratch,
    workspace: WinFspWorkspace,
    probe: Probe,
) -> io::Result<()> {
    with_dokany(&scratch, workspace, |path, state| {
        probe(path, &|name| committed(state, name))
    })
}

#[cfg(feature = "dokany-pilot")]
fn with_dokany(
    scratch: &Scratch,
    workspace: WinFspWorkspace,
    probe: impl FnOnce(&Path, &Mutex<WinFspWorkspace>) -> io::Result<()>,
) -> io::Result<()> {
    let user = service_user_sid().unwrap();
    let mount_path = scratch.0.join("mount");
    fs::create_dir(&mount_path).unwrap();
    let mount = super::super::dokany::Mount::start(
        &mount_path,
        &format!("O:{user}G:SYD:P(A;;GA;;;SY)(A;;GA;;;{user})"),
        workspace,
    )
    .unwrap();
    // The driver can complete opens before its event wait is registered.
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match fs::metadata(mount_path.join("Primary")) {
            // Probes check sizes themselves; a reopened session may not hold the seed.
            Ok(metadata) if metadata.is_file() => break,
            result if Instant::now() >= deadline => {
                panic!("Dokany never served metadata: {result:?}")
            }
            _ => std::thread::sleep(Duration::from_millis(25)),
        }
    }
    probe(&mount_path, &mount.state)
}

fn with_provider(
    scratch: &Scratch,
    workspace: WinFspWorkspace,
    dokany: bool,
    probe: impl FnOnce(&Path, &Mutex<WinFspWorkspace>) -> io::Result<()>,
) -> io::Result<()> {
    if dokany {
        #[cfg(feature = "dokany-pilot")]
        {
            return with_dokany(scratch, workspace, probe);
        }
        #[cfg(not(feature = "dokany-pilot"))]
        {
            unreachable!("Dokany feature required");
        }
    }
    with_winfsp(scratch, workspace, probe)
}

#[test]
#[ignore = "requires signed WinFsp"]
fn next_session_provenance_on_winfsp() {
    next_session_provenance(false);
}

#[cfg(feature = "dokany-pilot")]
#[test]
#[ignore = "requires signed Dokany"]
fn next_session_provenance_on_dokany() {
    next_session_provenance(true);
}

fn next_session_provenance(dokany: bool) {
    let (scratch, first) = collection();
    let worker = first.workspace.worker.as_ref().unwrap();
    let key = worker.key.clone();
    let old_session = worker.target().session;
    let old_authority = first.authority.clone();
    let mut saved_hash = String::new();
    with_provider(&Scratch::create(), first, dokany, |path, state| {
        let mut file = read_write(&path.join("Companion"))?;
        file.write_all(b"saved by first session")?;
        file.set_len(22)?;
        file.sync_all()?;
        drop(file);
        expect(
            committed(state, "Companion") == b"saved by first session",
            "saved companion mismatch",
        )?;
        expect(
            committed(state, "Primary") == PRIMARY,
            "unrelated primary changed",
        )?;
        let state = state.lock().unwrap();
        let worker = state.workspace.worker.as_ref().unwrap();
        let head = worker.storage.head(&key).unwrap().unwrap();
        let entries = worker.storage.read_directory(&key, head.root).unwrap();
        let Target::File {
            object, version, ..
        } = entries
            .iter()
            .find(|entry| entry.name.as_str() == "Companion")
            .unwrap()
            .target
        else {
            panic!("companion missing")
        };
        assert_ne!(version, INITIAL);
        saved_hash = worker
            .resource_revision_fingerprint(object, version)
            .unwrap()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        assert!(
            worker
                .resource_provenance_report("fixture")
                .unwrap()
                .contains(&format!(" changed_versions={saved_hash} "))
        );
        Ok(())
    })
    .unwrap();
    old_authority
        .revoke(old_session, RevokeReason::KeyRemoved)
        .unwrap();
    let peer = BoundPeer::winfsp_fixture(ExecutionIdentity {
        principal: PrincipalId([1; 16]),
        logon: 0,
        windows_session: 0,
        process_instance: [19; 16],
        profile: ProfileId([7; 16]),
    })
    .unwrap();
    let caller = peer.live_execution().unwrap();
    let (authority, target) =
        fixture_authority_for_epoch(caller, false, &[Operation::View], [19; 8]);
    assert_ne!(old_session, target.session);
    let store = Store::open(&scratch.0.join("sealed.db"), key.identity()).unwrap();
    let mut document = SessionDocument::new(target, Vec::new(), store, key);
    document.bind_collection_workspace(INITIAL).unwrap();
    let workspace = WindowsWorkspace::new(
        WorkspacePeer::winfsp_fixture(target.session, peer),
        document,
        INITIAL,
        CAPACITY,
        EditWorkspace::startup_temporary_budget(CAPACITY),
    )
    .unwrap();
    let second = WinFspWorkspace::new(authority, workspace);
    with_provider(&Scratch::create(), second, dokany, |path, state| {
        {
            let state = state.lock().unwrap();
            let report = state
                .workspace
                .worker
                .as_ref()
                .unwrap()
                .resource_provenance_report("fixture")
                .unwrap();
            assert!(report.contains(" read_versions= changed_versions= created_versions="));
        }
        expect(
            fs::read(path.join("Companion"))? == b"saved by first session",
            "independent reopen lost saved bytes",
        )?;
        let state = state.lock().unwrap();
        let report = state
            .workspace
            .worker
            .as_ref()
            .unwrap()
            .resource_provenance_report("fixture")
            .unwrap();
        assert!(
            report.contains(&format!(" read_versions={saved_hash} ")),
            "{report}"
        );
        assert!(
            report.contains(" changed_versions= created_versions="),
            "fresh read inherited save attribution"
        );
        Ok(())
    })
    .unwrap();
}

#[test]
#[ignore = "requires signed WinFsp"]
fn large_dynamic_staging_on_winfsp() {
    let (scratch, workspace) = large_collection();
    run_winfsp_workspace(scratch, workspace, large_dynamic_staging).unwrap();
}

#[cfg(feature = "dokany-pilot")]
#[test]
#[ignore = "requires signed Dokany"]
fn large_dynamic_staging_on_dokany() {
    let (scratch, workspace) = large_collection();
    run_dokany_workspace(scratch, workspace, large_dynamic_staging).unwrap();
}

fn large_collection() -> (Scratch, WinFspWorkspace) {
    let peer = BoundPeer::winfsp_fixture(ExecutionIdentity {
        principal: PrincipalId([1; 16]),
        logon: 0,
        windows_session: 0,
        process_instance: [6; 16],
        profile: ProfileId([7; 16]),
    })
    .unwrap();
    collection_for_limits(
        &[Operation::View, Operation::Edit],
        peer,
        40 * 1024 * 1024,
        45 * 1024 * 1024,
    )
}

#[test]
#[ignore = "requires signed WinFsp and encrypted synthetic staging"]
fn generic_staging_budget_on_winfsp() {
    generic_staging_budget(false);
}

#[cfg(feature = "dokany-pilot")]
#[test]
#[ignore = "requires signed Dokany and encrypted synthetic staging"]
fn generic_staging_budget_on_dokany() {
    generic_staging_budget(true);
}

fn generic_staging_budget(dokany: bool) {
    let limits = crate::documents::endpoint::workspace::windows::pool::generic_staging_limits(
        PRIMARY.len() as u64,
        384 * 1024 * 1024,
        0,
        1,
    )
    .unwrap();
    let peer = BoundPeer::winfsp_fixture(ExecutionIdentity {
        principal: PrincipalId([1; 16]),
        logon: 0,
        windows_session: 0,
        process_instance: [6; 16],
        profile: ProfileId([7; 16]),
    })
    .unwrap();
    let (scratch, workspace) = collection_for_limits(
        &[Operation::View, Operation::Edit],
        peer,
        limits.file_bytes,
        limits.aggregate_bytes,
    );
    with_provider(&scratch, workspace, dokany, |root, state| {
        large_dynamic_staging(root, &|name| committed(state, name))?;
        let primary = read_write(&root.join("Primary"))?;
        expect(
            primary.set_len(limits.file_bytes + 1).is_err(),
            "per-file growth boundary was not enforced",
        )?;
        let reserve = OpenOptions::new()
            .create_new(true)
            .read(true)
            .write(true)
            .open(root.join("Reserve"))?;
        reserve.set_len(40 * 1024 * 1024)?;
        let excess = OpenOptions::new()
            .create_new(true)
            .read(true)
            .write(true)
            .open(root.join("Excess"))?;
        expect(
            excess.set_len(20 * 1024 * 1024).is_err(),
            "aggregate disk share was not enforced",
        )?;
        reserve.set_len(0)?;
        expect(
            excess.set_len(20 * 1024 * 1024).is_err(),
            "truncate released retained backing charge",
        )?;
        expect(
            committed(state, "Primary").len() == 36 * 1024 * 1024,
            "denied growth changed encrypted primary",
        )
    })
    .unwrap();
    // A companion's original length, rather than the primary's old policy cap,
    // controls its stream and commit limit.
    let (scratch, mut workspace) = collection();
    workspace.workspace.worker.as_mut().unwrap().generic_staging = true;
    with_provider(&scratch, workspace, dokany, |root, state| {
        let mut companion = read_write(&root.join("Companion"))?;
        companion.set_len(CAPACITY + 1)?;
        companion.seek(SeekFrom::Start(CAPACITY))?;
        companion.write_all(b"x")?;
        companion.sync_all()?;
        let saved = committed(state, "Companion");
        expect(
            saved.len() == CAPACITY as usize + 1 && saved[CAPACITY as usize] == b'x',
            "companion retained the primary's byte cap",
        )
    })
    .unwrap();
}

#[test]
#[ignore = "requires signed WinFsp and about 12 GiB of free disk"]
fn large_original_above_four_gib_on_winfsp() {
    large_original_above_four_gib(false);
}

#[cfg(feature = "dokany-pilot")]
#[test]
#[ignore = "requires signed Dokany and about 12 GiB of free disk"]
fn large_original_above_four_gib_on_dokany() {
    large_original_above_four_gib(true);
}

/// G3c: a stream grows past 4 GiB, saves, and reopens in a new session as an
/// original above the former 32-bit interface limit.
fn large_original_above_four_gib(dokany: bool) {
    const SIZE: u64 = (1 << 32) + 64 * 1024;
    const CAPACITY_5G: u64 = 5 << 30;
    let stored_length = |state: &Mutex<WinFspWorkspace>| {
        let state = state.lock().unwrap();
        let worker = state.workspace.worker.as_ref().unwrap();
        let head = worker.storage.head(&worker.key).unwrap().unwrap();
        let entries = worker
            .storage
            .read_directory(&worker.key, head.root)
            .unwrap();
        match entries
            .iter()
            .find(|e| e.name.as_str() == "Primary")
            .unwrap()
            .target
        {
            Target::File {
                length, version, ..
            } => (length, version),
            Target::Directory(_) => panic!("primary is a directory"),
        }
    };
    let identity = |instance| {
        BoundPeer::winfsp_fixture(ExecutionIdentity {
            principal: PrincipalId([1; 16]),
            logon: 0,
            windows_session: 0,
            process_instance: [instance; 16],
            profile: ProfileId([7; 16]),
        })
        .unwrap()
    };
    let (scratch, mut first) = collection_for_limits(
        &[Operation::View, Operation::Edit],
        identity(6),
        CAPACITY_5G,
        CAPACITY_5G + (1 << 30),
    );
    first.workspace.worker.as_mut().unwrap().generic_staging = true;
    let worker = first.workspace.worker.as_ref().unwrap();
    let key = worker.key.clone();
    let old_session = worker.target().session;
    let old_authority = first.authority.clone();
    let mut saved = INITIAL;
    with_provider(&Scratch::create(), first, dokany, |root, state| {
        let mut primary = read_write(&root.join("Primary"))?;
        primary.set_len(SIZE)?;
        primary.seek(SeekFrom::Start(SIZE - 4))?;
        primary.write_all(b"tail")?;
        expect(
            fs::metadata(root.join("Primary"))?.len() == SIZE,
            "mounted size lost its high 32 bits",
        )?;
        primary.sync_all()?;
        drop(primary);
        let (length, version) = stored_length(state);
        saved = version;
        expect(length == SIZE && version != INITIAL, "saved length mismatch")
    })
    .unwrap();
    old_authority
        .revoke(old_session, RevokeReason::KeyRemoved)
        .unwrap();

    let peer = identity(19);
    let caller = peer.live_execution().unwrap();
    let (authority, target) =
        fixture_authority_for_epoch(caller, false, &[Operation::View], [19; 8]);
    let store = Store::open(&scratch.0.join("sealed.db"), key.identity()).unwrap();
    let mut document = SessionDocument::new(target, Vec::new(), store, key);
    document.set_transfer_limit(CAPACITY_5G);
    let stage = scratch.0.join("staging-reopen");
    drop(create_service_directory(&stage, &service_user_sid().unwrap()).unwrap());
    document.set_transfer_directory(stage);
    document.bind_collection_workspace(saved).unwrap();
    let workspace = WindowsWorkspace::new(
        WorkspacePeer::winfsp_fixture(target.session, peer),
        document,
        saved,
        CAPACITY_5G,
        CAPACITY_5G + (1 << 30),
    )
    .unwrap();
    let second = WinFspWorkspace::new(authority, workspace);
    with_provider(&Scratch::create(), second, dokany, |root, _| {
        let path = root.join("Primary");
        expect(
            fs::metadata(&path)?.len() == SIZE,
            "reopened original reports a truncated size",
        )?;
        let mut file = fs::File::open(&path)?;
        let mut tail = [0; 4];
        file.seek(SeekFrom::Start(SIZE - 4))?;
        file.read_exact(&mut tail)?;
        expect(&tail == b"tail", "bytes above 4 GiB were not preserved")?;
        let mut middle = [0xff; 1];
        file.seek(SeekFrom::Start(1 << 31))?;
        file.read_exact(&mut middle)?;
        expect(middle == [0], "sparse growth was not zero-filled")
    })
    .unwrap();
}

fn large_dynamic_staging(root: &Path, committed: &dyn Fn(&str) -> Vec<u8>) -> io::Result<()> {
    for index in 0..4 {
        println!("create small companion {index}");
        fs::write(root.join(format!("Small{index}")), b"small")?;
    }
    let mut primary = read_write(&root.join("Primary"))?;
    let chunk = vec![0x5a; 64 * 1024];
    let write_started = Instant::now();
    for index in 0..576 {
        primary.write_all(&chunk).inspect_err(|error| {
            eprintln!(
                "large WriteFile chunk={index} elapsed={:?}: {error}",
                write_started.elapsed()
            )
        })?;
    }
    println!(
        "large writes completed in {:?}; begin FlushFileBuffers",
        write_started.elapsed()
    );
    let flush_started = Instant::now();
    let stop = std::sync::atomic::AtomicBool::new(false);
    let queries = std::sync::atomic::AtomicU32::new(0);
    std::thread::scope(|scope| {
        use std::sync::atomic::Ordering;
        let observer = scope.spawn(|| -> io::Result<()> {
            while !stop.load(Ordering::Acquire) {
                let metadata = fs::metadata(root.join("Companion"))
                    .inspect_err(|error| eprintln!("concurrent GetFileInformation: {error}"))?;
                expect(
                    metadata.is_file() && metadata.len() == 9,
                    "concurrent metadata mismatch",
                )?;
                queries.fetch_add(1, Ordering::Relaxed);
                std::thread::sleep(Duration::from_millis(2));
            }
            Ok(())
        });
        let flushed = primary.sync_all().inspect_err(|error| {
            eprintln!(
                "large FlushFileBuffers elapsed={:?}: {error}",
                flush_started.elapsed()
            )
        });
        stop.store(true, Ordering::Release);
        let observed = observer.join().expect("metadata observer panicked");
        flushed?;
        observed
    })?;
    expect(
        queries.load(std::sync::atomic::Ordering::Relaxed) > 0,
        "concurrent query never ran",
    )?;
    println!("large flush completed in {:?}", flush_started.elapsed());
    let saved = committed("Primary");
    expect(
        saved.len() == 36 * 1024 * 1024 && saved.iter().all(|byte| *byte == 0x5a),
        "large stream encrypted revision mismatch",
    )
}

fn committed(state: &Mutex<WinFspWorkspace>, name: &str) -> Vec<u8> {
    let state = state.lock().unwrap();
    let worker = state.workspace.worker.as_ref().unwrap();
    let head = worker.storage.head(&worker.key).unwrap().unwrap();
    let entries = worker
        .storage
        .read_directory(&worker.key, head.root)
        .unwrap();
    let entry = entries
        .iter()
        .find(|entry| entry.name.as_str() == name)
        .unwrap();
    let mut bytes = Vec::new();
    worker
        .storage
        .read_object(&worker.key, &entry.target, &mut bytes)
        .unwrap();
    bytes
}

fn expect(condition: bool, message: &str) -> io::Result<()> {
    condition
        .then_some(())
        .ok_or_else(|| io::Error::other(message.to_owned()))
}

fn read_write(path: &Path) -> io::Result<fs::File> {
    OpenOptions::new().read(true).write(true).open(path)
}

fn control(root: &Path, committed: &dyn Fn(&str) -> Vec<u8>) -> io::Result<()> {
    let path = root.join("Primary");
    expect(fs::read(&path)? == PRIMARY, "unexpected primary bytes")?;
    let mut file = read_write(&path)?;
    file.write_all(b"PRIMARY")?;
    file.sync_all()?;
    expect(
        committed("Primary").starts_with(b"PRIMARY"),
        "flush did not commit",
    )
}

fn list_subfolder(root: &Path, _: &dyn Fn(&str) -> Vec<u8>) -> io::Result<()> {
    let names = fs::read_dir(root.join("Data"))?
        .map(|entry| entry.map(|entry| entry.file_name()))
        .collect::<io::Result<Vec<_>>>()?;
    expect(
        names == ["Nested"],
        &format!("unexpected listing {names:?}"),
    )
}

fn create_folder(root: &Path, _: &dyn Fn(&str) -> Vec<u8>) -> io::Result<()> {
    fs::create_dir(root.join("Created"))
}

fn write_through(root: &Path, _: &dyn Fn(&str) -> Vec<u8>) -> io::Result<()> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(FILE_FLAG_WRITE_THROUGH)
        .open(root.join("Primary"))
        .map(drop)
}

fn backup_semantics(root: &Path, _: &dyn Fn(&str) -> Vec<u8>) -> io::Result<()> {
    OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(root.join("Primary"))
        .map(drop)
}

fn set_time(root: &Path, _: &dyn Fn(&str) -> Vec<u8>) -> io::Result<()> {
    read_write(&root.join("Primary"))?.set_modified(SystemTime::now())
}

fn report_time(root: &Path, _: &dyn Fn(&str) -> Vec<u8>) -> io::Result<()> {
    let modified = fs::metadata(root.join("Primary"))?.modified()?;
    expect(
        modified > SystemTime::UNIX_EPOCH,
        &format!("modification time predates 1970: {modified:?}"),
    )
}

fn replace_sibling(root: &Path, committed: &dyn Fn(&str) -> Vec<u8>) -> io::Result<()> {
    let temporary = root.join("Companion.tmp");
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temporary)?;
    file.write_all(b"replaced")?;
    file.sync_all()?;
    drop(file);
    fs::rename(&temporary, root.join("Companion"))?;
    expect(
        fs::read(root.join("Companion"))? == b"replaced",
        "mount still shows the old bytes",
    )?;
    // The workspace publishes a rename at the next flush or at settlement.
    read_write(&root.join("Companion"))?.sync_all()?;
    expect(
        committed("Companion") == b"replaced",
        "replacement did not commit",
    )
}

fn delete_sibling(root: &Path, _: &dyn Fn(&str) -> Vec<u8>) -> io::Result<()> {
    fs::remove_file(root.join("Companion"))
}

fn mapped_write(root: &Path, committed: &dyn Fn(&str) -> Vec<u8>) -> io::Result<()> {
    mapped_write_lifetime(root, committed, false)
}

fn mapped_write_after_close(root: &Path, committed: &dyn Fn(&str) -> Vec<u8>) -> io::Result<()> {
    mapped_write_lifetime(root, committed, true)
}

fn mapped_write_lifetime(
    root: &Path,
    committed: &dyn Fn(&str) -> Vec<u8>,
    close_first: bool,
) -> io::Result<()> {
    let mut file = Some(read_write(&root.join("Primary"))?);
    // SAFETY: the file is live and the unnamed section covers its existing length.
    let section = unsafe {
        CreateFileMappingW(
            file.as_ref().unwrap().as_raw_handle(),
            null(),
            PAGE_READWRITE,
            0,
            0,
            null(),
        )
    };
    if section.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: Windows transferred a valid section handle.
    let section = unsafe { OwnedHandle::from_raw_handle(section) };
    // SAFETY: the section is live; a zero length maps the whole section.
    let view = unsafe { MapViewOfFile(section.as_raw_handle(), FILE_MAP_WRITE, 0, 0, 0) };
    if view.Value.is_null() {
        return Err(io::Error::last_os_error());
    }
    if close_first {
        drop(file.take());
    }
    // SAFETY: the view is writable and at least PRIMARY.len() bytes long.
    unsafe { std::ptr::copy_nonoverlapping(b"MAPPED".as_ptr(), view.Value.cast::<u8>(), 6) };
    // SAFETY: the view is live; zero flushes the whole view.
    let flushed = unsafe { FlushViewOfFile(view.Value, 0) };
    let flush_error = io::Error::last_os_error();
    // SAFETY: the view was mapped above and is not used again.
    unsafe { UnmapViewOfFile(view) };
    if flushed == 0 {
        return Err(flush_error);
    }
    if let Some(file) = file {
        file.sync_all()?;
    } else {
        read_write(&root.join("Primary"))?.sync_all()?;
    }
    expect(
        committed("Primary").starts_with(b"MAPPED"),
        "mapped write did not commit",
    )
}

fn share_modes(root: &Path, _: &dyn Fn(&str) -> Vec<u8>) -> io::Result<()> {
    let path = root.join("Primary");
    let held = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .open(&path)?;
    let denied = OpenOptions::new()
        .write(true)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .open(&path);
    expect(
        matches!(&denied, Err(error) if error.raw_os_error() == Some(32)),
        &format!("incompatible share mode returned {denied:?}; expected Win32 32"),
    )?;
    drop(held);
    read_write(&path).map(drop)
}

fn byte_range_locks(root: &Path, _: &dyn Fn(&str) -> Vec<u8>) -> io::Result<()> {
    let path = root.join("Primary");
    let held = read_write(&path)?;
    let mut other = read_write(&path)?;
    // SAFETY: zero initializes a synchronous lock request at offset zero.
    let mut offset: OVERLAPPED = unsafe { std::mem::zeroed() };
    // SAFETY: the file and writable OVERLAPPED remain live through this call.
    if unsafe {
        LockFileEx(
            held.as_raw_handle(),
            LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY,
            0,
            4,
            0,
            &mut offset,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let mut bytes = [0u8; 4];
    let denied = other.read_exact(&mut bytes);
    expect(
        matches!(&denied, Err(error) if error.raw_os_error() == Some(33)),
        &format!("locked read returned {denied:?}; expected Win32 33"),
    )?;
    other.seek(SeekFrom::Start(4))?;
    other.read_exact(&mut bytes)?;
    // SAFETY: the same live handle and byte range own the lock.
    if unsafe { UnlockFileEx(held.as_raw_handle(), 0, 4, 0, &mut offset) } == 0 {
        return Err(io::Error::last_os_error());
    }
    other.seek(SeekFrom::Start(0))?;
    other.read_exact(&mut bytes)?;
    expect(
        bytes == PRIMARY[..4],
        "unlock did not restore the original bytes",
    )
}

fn nested_folders(root: &Path, _: &dyn Fn(&str) -> Vec<u8>) -> io::Result<()> {
    let nested = root.join("Data").join("More").join("Deep");
    println!("     create nested directories");
    fs::create_dir_all(&nested)?;
    let source = nested.join("working");
    let destination = root.join("Data").join("moved");
    println!("     create and close nested file");
    fs::write(&source, b"nested saved bytes")?;
    println!("     rename nested file into ancestor");
    fs::rename(&source, &destination)?;
    println!("     reopen moved file and flush");
    read_write(&destination)?.sync_all()?;
    expect(
        fs::read(&destination)? == b"nested saved bytes",
        "nested move lost bytes",
    )?;
    println!("     remove empty nested directory");
    fs::remove_dir(&nested)?;
    println!("     remove empty parent directory");
    fs::remove_dir(nested.parent().unwrap())
}

fn nonempty_directory(root: &Path, _: &dyn Fn(&str) -> Vec<u8>) -> io::Result<()> {
    let result = fs::remove_dir(root.join("Data"));
    expect(
        matches!(&result, Err(error) if error.raw_os_error() == Some(145)),
        &format!("nonempty directory deletion returned {result:?}; expected Win32 145"),
    )?;
    expect(
        fs::read(root.join("Data").join("Nested"))? == b"nested",
        "rejected deletion changed a child",
    )
}

fn directory_delete_on_close(root: &Path, _: &dyn Fn(&str) -> Vec<u8>) -> io::Result<()> {
    use windows_sys::Win32::Storage::FileSystem::{
        DELETE, FILE_FLAG_DELETE_ON_CLOSE, FILE_READ_ATTRIBUTES,
    };
    let path = root.join(r"Data\DeleteOnClose");
    fs::create_dir(&path)?;
    let open = |path: &Path| {
        OpenOptions::new()
            .read(true)
            .access_mode(DELETE | FILE_READ_ATTRIBUTES | 0x00100000)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_DELETE_ON_CLOSE)
            .open(path)
    };
    println!("open existing empty directory delete-on-close");
    drop(open(&path)?);
    expect_directory_missing(&path)?;
    let created = root.join(r"Data\CreatedDeleteOnClose");
    println!("NtCreateFile new empty directory delete-on-close");
    drop(create_delete_on_close_directory(&created)?);
    expect_directory_missing(&created)?;
    let nonempty = open(&root.join("Data"))?;
    expect(
        fs::read(root.join(r"Data\Nested"))? == b"nested",
        "delete-on-close hid a live nonempty directory",
    )?;
    drop(nonempty);
    expect(
        fs::read(root.join(r"Data\Nested"))? == b"nested",
        "nonempty directory lost content",
    )
}

fn create_delete_on_close_directory(path: &Path) -> io::Result<fs::File> {
    use std::{
        ffi::c_void,
        mem::size_of,
        ptr::{null, null_mut},
    };
    #[repr(C)]
    struct UnicodeString {
        length: u16,
        maximum_length: u16,
        buffer: *const u16,
    }
    #[repr(C)]
    struct Attributes {
        length: u32,
        root: *mut c_void,
        name: *const UnicodeString,
        attributes: u32,
        security: *mut c_void,
        quality: *mut c_void,
    }
    #[repr(C)]
    struct IoStatus {
        status: isize,
        information: usize,
    }
    #[link(name = "ntdll")]
    unsafe extern "system" {
        fn NtCreateFile(
            file: *mut *mut c_void,
            access: u32,
            attributes: *const Attributes,
            status: *mut IoStatus,
            allocation: *const i64,
            file_attributes: u32,
            share: u32,
            disposition: u32,
            options: u32,
            ea: *const c_void,
            ea_length: u32,
        ) -> i32;
    }
    let path = path.to_str().unwrap();
    let path = format!(r"\??\{}", path.strip_prefix(r"\\?\").unwrap_or(path));
    let wide: Vec<u16> = path.encode_utf16().collect();
    let name = UnicodeString {
        length: (wide.len() * 2).try_into().unwrap(),
        maximum_length: (wide.len() * 2).try_into().unwrap(),
        buffer: wide.as_ptr(),
    };
    let attributes = Attributes {
        length: size_of::<Attributes>() as u32,
        root: null_mut(),
        name: &name,
        attributes: 0x40,
        security: null_mut(),
        quality: null_mut(),
    };
    let mut file = null_mut();
    let mut io = IoStatus {
        status: 0,
        information: 0,
    };
    // SAFETY: all native structures and name storage remain valid for this
    // synchronous create. Success transfers one owned directory handle.
    let status = unsafe {
        NtCreateFile(
            &mut file,
            0x00110080,
            &attributes,
            &mut io,
            null(),
            0x10,
            7,
            2,
            0x1021,
            null(),
            0,
        )
    };
    if status < 0 {
        // SAFETY: converts the returned NTSTATUS without dereferencing data.
        return Err(io::Error::from_raw_os_error(unsafe {
            windows_sys::Win32::Foundation::RtlNtStatusToDosError(status)
        } as i32));
    }
    // SAFETY: successful NtCreateFile returned a new owned handle.
    Ok(unsafe { fs::File::from_raw_handle(file) })
}

#[test]
fn directory_delete_on_close_on_plain_ntfs() {
    let scratch = Scratch::create();
    fs::create_dir(scratch.0.join("Data")).unwrap();
    fs::write(scratch.0.join(r"Data\Nested"), b"nested").unwrap();
    directory_delete_on_close(&scratch.0, &|_| Vec::new()).unwrap();
}

#[test]
fn canceled_provider_progress_cannot_publish_or_override_revocation() {
    use std::cell::Cell;
    use windows_sys::Win32::{
        Foundation::{GENERIC_READ, GENERIC_WRITE},
        Security::TOKEN_QUERY,
        System::Threading::{GetCurrentProcess, OpenProcessToken},
    };
    let mut raw = std::ptr::null_mut();
    // SAFETY: this process is live and the output receives an owned query token.
    assert_ne!(
        unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw) },
        0
    );
    // SAFETY: successful OpenProcessToken transferred ownership.
    let token = unsafe { OwnedHandle::from_raw_handle(raw) };
    for dokany in [false, true] {
        for name in ["Primary", "Companion"] {
            let (_scratch, mut provider) = collection();
            let before = {
                let worker = provider.workspace.worker.as_ref().unwrap();
                worker.storage.head(&worker.key).unwrap()
            };
            let name: Vec<u16> = format!(r"\{name}").encode_utf16().chain([0]).collect();
            let mut request = super::super::Request {
                operation: 1,
                pid: provider.workspace.peer.winfsp_diagnostic_pid(),
                token: token.as_raw_handle(),
                name: name.as_ptr(),
                handle: 0,
                offset: 0,
                access: GENERIC_READ | GENERIC_WRITE,
                share: FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                options: 1 << 24,
                length: 0,
                buffer: std::ptr::null_mut(),
            };
            let mut response = super::super::ResultData {
                handle: 0,
                id: 0,
                length: 0,
                transferred: 0,
                directory: 0,
            };
            let arrival = || crate::documents::endpoint::workspace::admission::request_arrival();
            super::super::run(&mut provider, &request, &mut response, dokany, arrival()).unwrap();
            request.handle = response.handle;
            request.operation = 4;
            request.options = 0;
            request.length = 8;
            request.buffer = b"progress".as_ptr().cast_mut().cast();
            super::super::run(&mut provider, &request, &mut response, dokany, arrival()).unwrap();
            request.operation = 8;
            request.length = 0;
            request.buffer = std::ptr::null_mut();
            let checks = Cell::new(0);
            let canceled = || {
                checks.set(checks.get() + 1);
                if checks.get() >= 3 {
                    Err(io::ErrorKind::Interrupted.into())
                } else {
                    Ok(())
                }
            };
            assert!(
                super::super::run_with_check(
                    &mut provider,
                    &request,
                    &mut response,
                    dokany,
                    arrival(),
                    &canceled
                )
                .is_err()
            );
            assert!(
                checks.get() >= 3,
                "did not reach the cancellation checkpoint"
            );
            let worker = provider.workspace.worker.as_ref().unwrap();
            assert_eq!(worker.storage.head(&worker.key).unwrap(), before);
            provider
                .authority
                .revoke(
                    provider.workspace.target().session,
                    RevokeReason::KeyRemoved,
                )
                .unwrap();
            assert!(
                super::super::run_with_check(
                    &mut provider,
                    &request,
                    &mut response,
                    dokany,
                    arrival(),
                    &|| Ok(())
                )
                .is_err()
            );
            let worker = provider.workspace.worker.as_ref().unwrap();
            assert_eq!(worker.storage.head(&worker.key).unwrap(), before);
        }
    }
}

fn directory_delete_disposition(file: &fs::File, delete: bool) -> io::Result<()> {
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_DISPOSITION_INFO, FileDispositionInfo, SetFileInformationByHandle,
    };
    let info = FILE_DISPOSITION_INFO { DeleteFile: delete };
    // SAFETY: the live directory handle has DELETE access; the structure is valid for this class.
    if unsafe {
        SetFileInformationByHandle(
            file.as_raw_handle(),
            FileDispositionInfo,
            (&info as *const FILE_DISPOSITION_INFO).cast(),
            std::mem::size_of_val(&info) as u32,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn expect_directory_missing(path: &Path) -> io::Result<()> {
    let result = fs::metadata(path);
    expect(
        matches!(&result, Err(error) if error.kind() == io::ErrorKind::NotFound),
        &format!("deleted directory metadata returned {result:?}"),
    )
}

fn cancel_directory_delete(root: &Path, _: &dyn Fn(&str) -> Vec<u8>) -> io::Result<()> {
    use windows_sys::Win32::Storage::FileSystem::DELETE;
    let path = root.join("CancelDelete");
    fs::create_dir(&path)?;
    let file = OpenOptions::new()
        .access_mode(DELETE)
        .share_mode(0)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(&path)?;
    directory_delete_disposition(&file, true)?;
    directory_delete_disposition(&file, false)?;
    drop(file);
    expect(
        fs::metadata(&path)?.is_dir(),
        "cancelled directory deletion removed the name",
    )?;
    fs::remove_dir(&path)?;
    expect_directory_missing(&path)
}

fn shared_directory_delete(root: &Path, _: &dyn Fn(&str) -> Vec<u8>) -> io::Result<()> {
    use windows_sys::Win32::Storage::FileSystem::DELETE;
    let path = root.join("SharedDelete");
    fs::create_dir(&path)?;
    let read = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(&path)?;
    let delete = OpenOptions::new()
        .access_mode(DELETE)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(&path)?;
    directory_delete_disposition(&delete, true)?;
    drop(delete);
    drop(read);
    expect_directory_missing(&path)
}

fn directory_child_access(root: &Path, _: &dyn Fn(&str) -> Vec<u8>) -> io::Result<()> {
    use windows_sys::Win32::Storage::FileSystem::FILE_ADD_FILE;
    OpenOptions::new()
        .access_mode(FILE_ADD_FILE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(root.join("Data"))
        .map(drop)
}

#[test]
fn existing_directory_mutation_access_requires_folder_and_live_edit_authority() {
    use windows_sys::{
        Wdk::Storage::FileSystem::{FILE_DELETE_ON_CLOSE, FILE_DIRECTORY_FILE, FILE_OPEN},
        Win32::{
            Foundation::STATUS_ACCESS_DENIED,
            Storage::FileSystem::{DELETE, FILE_ADD_FILE},
        },
    };
    for (operations, folder_edit, allowed) in [
        (&[Operation::View][..], true, false),
        (&[Operation::View, Operation::Edit][..], false, false),
        (&[Operation::View, Operation::Edit][..], true, true),
    ] {
        let (_scratch, mut workspace) = collection_for(operations);
        let caller = workspace.workspace.peer.live_execution().unwrap();
        let worker = workspace.workspace.worker.as_mut().unwrap();
        worker.enable_folder_wide_edit(folder_edit);
        let entry = worker
            .workspace_collection_named_entry(&workspace.authority, caller, "Data")
            .unwrap()
            .unwrap();
        for (desired_access, create_options) in [
            (FILE_ADD_FILE, FILE_DIRECTORY_FILE),
            (DELETE, FILE_DIRECTORY_FILE),
            (DELETE, FILE_DIRECTORY_FILE | FILE_DELETE_ON_CLOSE),
        ] {
            let request = crate::documents::endpoint::workspace::windows::open::NativeOpen {
                path: r"\Data",
                desired_access,
                share_access: FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                disposition: FILE_OPEN,
                create_options,
                custom_security: false,
            };
            let mut response = super::super::ResultData {
                handle: 0,
                id: 0,
                length: 0,
                transferred: 0,
                directory: 0,
            };
            let result = super::super::collection::open(
                &mut workspace,
                caller,
                request,
                entry.clone(),
                &mut response,
            );
            if allowed {
                assert!(result.is_ok(), "approved directory open failed: {result:?}");
            } else {
                assert_eq!(result, Err(STATUS_ACCESS_DENIED));
            }
        }
    }
}

#[test]
fn nested_folder_workflow_on_plain_ntfs() {
    let scratch = Scratch::create();
    fs::create_dir(scratch.0.join("Data")).unwrap();
    nested_folders(&scratch.0, &|_| Vec::new()).unwrap();
    directory_child_access(&scratch.0, &|_| Vec::new()).unwrap();
}

#[test]
fn directory_delete_lifecycle_on_plain_ntfs() {
    let scratch = Scratch::create();
    fs::create_dir(scratch.0.join("Data")).unwrap();
    fs::write(scratch.0.join("Data").join("Nested"), b"nested").unwrap();
    nonempty_directory(&scratch.0, &|_| Vec::new()).unwrap();
    cancel_directory_delete(&scratch.0, &|_| Vec::new()).unwrap();
    shared_directory_delete(&scratch.0, &|_| Vec::new()).unwrap();
}

fn prepare_directory_delete(
    provider: &mut WinFspWorkspace,
    path: &str,
) -> (ExecutionIdentity, super::super::Request) {
    prepare_directory_open(provider, path, false)
}

fn prepare_directory_open(
    provider: &mut WinFspWorkspace,
    path: &str,
    delete_on_close: bool,
) -> (ExecutionIdentity, super::super::Request) {
    use windows_sys::{
        Wdk::Storage::FileSystem::{FILE_DIRECTORY_FILE, FILE_OPEN},
        Win32::Storage::FileSystem::DELETE,
    };
    let caller = provider.workspace.peer.live_execution().unwrap();
    provider
        .workspace
        .stage_directory(&provider.authority, caller, path, &|| Ok(()))
        .unwrap();
    let entry = super::super::collection::entry(provider, caller, path)
        .unwrap()
        .unwrap();
    let name = format!("\\{path}");
    let open = crate::documents::endpoint::workspace::windows::open::NativeOpen {
        path: &name,
        desired_access: DELETE,
        share_access: FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        disposition: FILE_OPEN,
        create_options: FILE_DIRECTORY_FILE
            | if delete_on_close {
                windows_sys::Wdk::Storage::FileSystem::FILE_DELETE_ON_CLOSE
            } else {
                0
            },
        custom_security: false,
    };
    let mut response = super::super::ResultData {
        handle: 0,
        id: 0,
        length: 0,
        transferred: 0,
        directory: 0,
    };
    super::super::collection::open(provider, caller, open, entry, &mut response).unwrap();
    let handle = response.handle;
    (
        caller,
        super::super::Request {
            operation: 7,
            pid: provider.workspace.peer.winfsp_diagnostic_pid(),
            token: std::ptr::null_mut(),
            name: std::ptr::null(),
            handle,
            offset: 0,
            access: 0,
            share: 0,
            options: 1,
            length: 0,
            buffer: std::ptr::null_mut(),
        },
    )
}

#[test]
fn directory_cleanup_settles_protected_checkpoint_before_removal() {
    use crate::documents::endpoint::workspace::{FileOpen, FileRights, Mutation, WriteOffset};
    let (_scratch, mut provider) = collection();
    let (caller, request) = prepare_directory_delete(&mut provider, "CheckpointDelete");
    {
        let local = &mut provider.workspace;
        let working = local.workspace.as_mut().unwrap();
        let file = working
            .open_file(
                &provider.authority,
                caller,
                "Primary",
                FileOpen {
                    access: FileRights::ALL,
                    share: FileRights::ALL,
                    append_only: false,
                    delete_on_close: false,
                },
            )
            .unwrap();
        working
            .mutate_operation(
                &provider.authority,
                caller,
                Mutation::Write {
                    handle: file,
                    offset: WriteOffset::At(0),
                    bytes: b"checkpoint",
                },
            )
            .unwrap();
        let worker = local.worker.as_mut().unwrap();
        worker
            .checkpoint_named_workspace(&provider.authority, caller, working, &|| Ok(()))
            .unwrap();
        assert!(
            worker
                .storage
                .workspace_checkpoint(&worker.key, worker.checkpoint_scope(caller))
                .unwrap()
                .is_some()
        );
    }
    let mut response = super::super::ResultData {
        handle: 0,
        id: 0,
        length: 0,
        transferred: 0,
        directory: 0,
    };
    super::super::collection::operate(&mut provider, caller, &request, &mut response).unwrap();
    super::super::collection::release(&mut provider, request.handle, false, true).unwrap();
    let worker = provider.workspace.worker.as_ref().unwrap();
    let head = worker.storage.head(&worker.key).unwrap().unwrap();
    assert_eq!(
        head.sequence, 3,
        "file settlement and directory removal were not separately committed"
    );
    assert!(
        worker
            .storage
            .workspace_checkpoint(&worker.key, worker.checkpoint_scope(caller))
            .unwrap()
            .is_none()
    );
    assert!(
        worker
            .storage
            .read_directory_path(&worker.key, head.root, &["CheckpointDelete"])
            .unwrap()
            .is_none()
    );
    let rows = worker
        .storage
        .read_directory(&worker.key, head.root)
        .unwrap();
    let primary = rows
        .iter()
        .find(|entry| entry.name.as_str() == "Primary")
        .unwrap();
    let mut bytes = Vec::new();
    worker
        .storage
        .read_object(&worker.key, &primary.target, &mut bytes)
        .unwrap();
    assert!(bytes.starts_with(b"checkpoint"));
}

#[test]
fn directory_cleanup_after_revocation_does_not_publish() {
    for delete_on_close in [false, true] {
        let (_scratch, mut provider) = collection();
        let (caller, request) =
            prepare_directory_open(&mut provider, "RevokedDelete", delete_on_close);
        {
            let local = &mut provider.workspace;
            local
                .worker
                .as_mut()
                .unwrap()
                .publish_workspace_primary(
                    &provider.authority,
                    caller,
                    local.workspace.as_mut().unwrap(),
                    &|| Ok(()),
                )
                .unwrap();
        }
        let worker = provider.workspace.worker.as_ref().unwrap();
        let before = worker.storage.head(&worker.key).unwrap().unwrap();
        let mut response = super::super::ResultData {
            handle: 0,
            id: 0,
            length: 0,
            transferred: 0,
            directory: 0,
        };
        if !delete_on_close {
            super::super::collection::operate(&mut provider, caller, &request, &mut response)
                .unwrap();
        }
        provider
            .authority
            .revoke(
                provider.workspace.target().session,
                RevokeReason::KeyRemoved,
            )
            .unwrap();
        assert!(
            super::super::collection::release(&mut provider, request.handle, false, true).is_err()
        );
        let worker = provider.workspace.worker.as_ref().unwrap();
        assert_eq!(worker.storage.head(&worker.key).unwrap(), Some(before));
        assert!(
            worker
                .storage
                .read_directory_path(&worker.key, before.root, &["RevokedDelete"])
                .unwrap()
                .is_some()
        );
    }
}

#[test]
fn encrypted_empty_directory_removal_is_atomic_and_preserves_history() {
    use crate::documents::{
        DocumentError, EditRequest, SaveInputs, SaveScope, WorkspaceDirectory,
        commit_gate::CommitGate, save_existing_for,
    };
    let (_scratch, mut provider) = collection();
    let caller = provider.workspace.peer.live_execution().unwrap();
    let authority = Arc::clone(&provider.authority);
    let worker = provider.workspace.worker.as_mut().unwrap();
    let target = worker.target();
    let root = worker.collection_workspace_root.unwrap();
    let mut gate = CommitGate::default();
    let mut commit = |worker: &mut SessionDocument, directories: &[WorkspaceDirectory<'_>]| {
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
                primary_last_write_time: None,
                additions: &mut [],
                directories,
                gate: Some(&mut gate),
                workspace_checkpoint: None,
            },
            &|| Ok(()),
            SaveScope::Local,
        )
    };
    let created = commit(
        worker,
        &[
            WorkspaceDirectory {
                path: "Empty",
                parent: root.directory,
                directory: [41; 16],
                remove: false,
            },
            WorkspaceDirectory {
                path: r"Empty\Child",
                parent: [41; 16],
                directory: [42; 16],
                remove: false,
            },
        ],
    )
    .unwrap();
    for (path, parent, directory, not_empty) in [
        ("Empty", root.directory, [41; 16], true),
        ("Data", root.directory, [13; 16], true),
        (r"Empty\Child", [41; 16], [99; 16], false),
        (r"Empty\Child", [99; 16], [42; 16], false),
    ] {
        let result = commit(
            worker,
            &[WorkspaceDirectory {
                path,
                parent,
                directory,
                remove: true,
            }],
        );
        if not_empty {
            assert!(matches!(result, Err(DocumentError::DirectoryNotEmpty)));
        } else {
            assert!(matches!(result, Err(DocumentError::StaleVersion)));
        }
        assert_eq!(
            worker.storage.head(&worker.key).unwrap(),
            Some(created.head)
        );
    }
    let removed = commit(
        worker,
        &[
            WorkspaceDirectory {
                path: r"Empty\Child",
                parent: [41; 16],
                directory: [42; 16],
                remove: true,
            },
            WorkspaceDirectory {
                path: "Empty",
                parent: root.directory,
                directory: [41; 16],
                remove: true,
            },
        ],
    )
    .unwrap();
    assert_eq!(removed.version, INITIAL);
    assert_eq!(removed.head.sequence, created.head.sequence + 1);
    assert!(
        worker
            .storage
            .read_directory_path(&worker.key, removed.head.root, &["Empty"])
            .unwrap()
            .is_none()
    );
    assert!(
        worker
            .storage
            .read_directory_path(&worker.key, created.head.root, &["Empty", "Child"])
            .unwrap()
            .is_some()
    );
    assert!(
        worker
            .storage
            .read_directory_path(&worker.key, removed.head.root, &["Data"])
            .unwrap()
            .unwrap()
            .1
            .iter()
            .any(|entry| entry.name.as_str() == "Nested")
    );
    let recreated = commit(
        worker,
        &[
            WorkspaceDirectory {
                path: "Reused",
                parent: root.directory,
                directory: [51; 16],
                remove: false,
            },
            WorkspaceDirectory {
                path: "Reused",
                parent: root.directory,
                directory: [51; 16],
                remove: true,
            },
            WorkspaceDirectory {
                path: "Reused",
                parent: root.directory,
                directory: [52; 16],
                remove: false,
            },
        ],
    )
    .unwrap();
    let entries = worker
        .storage
        .read_directory(&worker.key, recreated.head.root)
        .unwrap();
    assert!(entries.iter().any(|entry| entry.name.as_str() == "Reused"
        && matches!(entry.target, Target::Directory(id) if id.directory == [52;16])));
    assert!(matches!(
        commit(
            worker,
            &[WorkspaceDirectory {
                path: "Reused",
                parent: root.directory,
                directory: [51; 16],
                remove: true,
            }]
        ),
        Err(DocumentError::StaleVersion)
    ));
    authority
        .revoke(target.session, RevokeReason::KeyRemoved)
        .unwrap();
    assert!(matches!(
        commit(
            worker,
            &[WorkspaceDirectory {
                path: "Data",
                parent: root.directory,
                directory: [13; 16],
                remove: true,
            }]
        ),
        Err(DocumentError::Authority(_))
    ));
    assert_eq!(
        worker.storage.head(&worker.key).unwrap(),
        Some(recreated.head)
    );
}

fn paging_after_close(root: &Path, _: &dyn Fn(&str) -> Vec<u8>) -> io::Result<()> {
    let file = fs::File::open(root.join("Primary"))?;
    // SAFETY: the live file backs an unnamed read-only section.
    let section =
        unsafe { CreateFileMappingW(file.as_raw_handle(), null(), PAGE_READONLY, 0, 0, null()) };
    if section.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: Windows transferred one owned section handle.
    let section = unsafe { OwnedHandle::from_raw_handle(section) };
    // SAFETY: the section remains live through mapping and all reads.
    let view = unsafe { MapViewOfFile(section.as_raw_handle(), FILE_MAP_READ, 0, 0, 0) };
    if view.Value.is_null() {
        return Err(io::Error::last_os_error());
    }
    drop(file);
    // SAFETY: the mapped section retains the file object and covers PRIMARY's length.
    let matches =
        unsafe { std::slice::from_raw_parts(view.Value.cast::<u8>(), PRIMARY.len()) } == PRIMARY;
    // SAFETY: no mapped reference survives this statement.
    unsafe { UnmapViewOfFile(view) };
    expect(matches, "paging read after handle close changed bytes")
}

fn many_files(root: &Path, _: &dyn Fn(&str) -> Vec<u8>) -> io::Result<()> {
    for index in 0..12 {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(root.join(format!("new-{index:02}")))
            .inspect_err(|_| println!("     create number {} failed", index + 1))?;
        file.write_all(b"x")?;
        file.sync_all()?;
    }
    Ok(())
}
