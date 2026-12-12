use super::super::{Request as NativeRequest, ResultData, run};
use super::*;
use windows_sys::Wdk::Storage::FileSystem::FILE_OPEN;

#[test]
fn resource_provenance_follows_durable_companion_versions_and_successful_reads() {
    use crate::documents::endpoint::workspace::{
        FileOpen, FileRights, Mutation, ReadTarget, WriteOffset,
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
    let (mut document, _) = fixture_document(&scratch, target, "Primary", b"primary");
    document.bind_collection_workspace(INITIAL).unwrap();
    document.enable_folder_wide_edit(true);
    let mut workspace = document
        .prepare_named_workspace(&authority, caller, INITIAL, 32, 96)
        .unwrap();
    let file = workspace
        .create_file(
            &authority,
            caller,
            "Companion",
            16,
            FileOpen {
                access: FileRights::ALL,
                share: FileRights::ALL,
                append_only: false,
                delete_on_close: false,
            },
        )
        .unwrap();
    let write = |bytes| Mutation::Write {
        handle: file,
        offset: WriteOffset::At(0),
        bytes,
    };
    workspace
        .mutate_operation(&authority, caller, write(&b"first"[..]))
        .unwrap();
    assert!(workspace.durable_resource_revision(file).is_none());
    let first = document
        .save_named_workspace(&authority, caller, &mut workspace, file)
        .unwrap()
        .unwrap();
    assert_eq!(
        first.version, INITIAL,
        "a companion edit changed the primary revision"
    );
    let created = workspace.durable_resource_revision(file).unwrap();
    let hash = |value: [u8; 32]| {
        value
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    };
    let created_hash = hash(
        document
            .resource_revision_fingerprint(created.0, created.1)
            .unwrap(),
    );
    assert!(
        document
            .resource_provenance_report("dokany")
            .unwrap()
            .contains(&format!(" created_versions={created_hash} "))
    );
    workspace
        .mutate_operation(&authority, caller, write(&b"second"[..]))
        .unwrap();
    assert!(workspace.durable_resource_revision(file).is_none());
    let second = document
        .save_named_workspace(&authority, caller, &mut workspace, file)
        .unwrap()
        .unwrap();
    assert_eq!(second.version, INITIAL);
    let current = workspace.durable_resource_revision(file).unwrap();
    assert_eq!(created.0, current.0);
    assert_ne!(created.1, current.1);
    let stored = document
        .storage
        .read_directory(&document.key, second.head.root)
        .unwrap();
    assert!(stored.iter().any(|entry| matches!(entry.target, vault_core::storage::manifest::Target::File {object, version, ..} if (object, version) == current)));
    let changed_hash = hash(
        document
            .resource_revision_fingerprint(current.0, current.1)
            .unwrap(),
    );
    assert!(
        document
            .resource_provenance_report("dokany")
            .unwrap()
            .contains(&format!(" changed_versions={changed_hash} "))
    );
    workspace.initial_checkpoint_delivery = true;
    assert!(workspace.durable_resource_revision(file).is_none());
    workspace.initial_checkpoint_delivery = false;
    let replacement = workspace
        .create_file(
            &authority,
            caller,
            "Temporary",
            16,
            FileOpen {
                access: FileRights::ALL,
                share: FileRights::ALL,
                append_only: false,
                delete_on_close: false,
            },
        )
        .unwrap();
    workspace
        .mutate_operation(
            &authority,
            caller,
            Mutation::Write {
                handle: replacement,
                offset: WriteOffset::At(0),
                bytes: b"third!",
            },
        )
        .unwrap();
    workspace
        .mutate_operation(
            &authority,
            caller,
            Mutation::RenameTemporary {
                handle: replacement,
                destination: "COMPANION",
                replace_existing: true,
            },
        )
        .unwrap();
    assert!(workspace.durable_resource_revision(replacement).is_none());
    let unrelated = workspace
        .create_file(
            &authority,
            caller,
            "Unrelated",
            16,
            FileOpen {
                access: FileRights::ALL,
                share: FileRights::ALL,
                append_only: false,
                delete_on_close: false,
            },
        )
        .unwrap();
    workspace
        .mutate_operation(
            &authority,
            caller,
            Mutation::Write {
                handle: unrelated,
                offset: WriteOffset::At(0),
                bytes: b"new",
            },
        )
        .unwrap();
    document
        .save_named_workspace(&authority, caller, &mut workspace, replacement)
        .unwrap()
        .unwrap();
    let replaced = workspace.durable_resource_revision(replacement).unwrap();
    assert_ne!(
        replaced.0, current.0,
        "replacement retained the displaced identity"
    );
    let replacement_hash = hash(
        document
            .resource_revision_fingerprint(replaced.0, replaced.1)
            .unwrap(),
    );
    let report = document.resource_provenance_report("dokany").unwrap();
    let new = workspace.durable_resource_revision(unrelated).unwrap();
    let unrelated_hash = hash(
        document
            .resource_revision_fingerprint(new.0, new.1)
            .unwrap(),
    );
    assert!(report.contains(&format!(
        " changed_versions={changed_hash},{replacement_hash} "
    )));
    assert!(
        report.contains(&format!(
            " created_versions={created_hash},{unrelated_hash} "
        )),
        "replacement and unrelated creation were not distinguished"
    );
    let file = replacement;
    let changed_hash = replacement_hash;
    let mut controller = WindowsWorkspace::new(
        WorkspacePeer::winfsp_fixture(target.session, peer),
        document,
        INITIAL,
        32,
        96,
    )
    .unwrap();
    controller.workspace = Some(workspace);
    let read = || ReadTarget {
        length: 32,
        provider_buffer: None,
    };
    assert!(
        controller
            .read(&authority, caller, file, 0, read(), |_| Err(
                std::io::Error::other("synthetic rejected delivery")
            ))
            .is_err()
    );
    assert!(
        controller
            .worker
            .as_ref()
            .unwrap()
            .resource_provenance_report("dokany")
            .unwrap()
            .contains(" read_versions= changed_versions=")
    );
    controller
        .read(&authority, caller, file, 0, read(), |data| {
            let crate::documents::endpoint::workspace::windows::Data::Bytes(bytes) = data else {
                panic!("not a content read")
            };
            assert_eq!(bytes, b"third!");
            Ok(())
        })
        .unwrap();
    assert!(
        controller
            .worker
            .as_ref()
            .unwrap()
            .resource_provenance_report("dokany")
            .unwrap()
            .contains(&format!(" read_versions={changed_hash} "))
    );
    let before = controller
        .worker
        .as_ref()
        .unwrap()
        .resource_provenance_report("dokany")
        .unwrap();
    authority
        .revoke(target.session, RevokeReason::KeyRemoved)
        .unwrap();
    assert!(
        controller
            .read(&authority, caller, file, 0, read(), |_| Ok(()))
            .is_err()
    );
    assert_eq!(
        controller
            .worker
            .as_ref()
            .unwrap()
            .resource_provenance_report("dokany")
            .unwrap(),
        before
    );
}

#[test]
fn collection_directory_cache_rechecks_authority_and_rebinding() {
    let scratch = Scratch::create();
    let (mut provider, _) = collection_open_fixture(&scratch);
    let caller = provider.workspace.peer.live_execution().unwrap();
    let authority = Arc::clone(&provider.authority);
    let mut worker = provider.workspace.worker.take().unwrap();
    let first = worker
        .workspace_collection_rows(&authority, caller, "")
        .unwrap();
    let second = worker
        .workspace_collection_rows(&authority, caller, "")
        .unwrap();
    let largest = first
        .iter()
        .filter_map(|entry| match entry.target {
            vault_core::storage::manifest::Target::File { length, .. } => Some(length),
            _ => None,
        })
        .max()
        .unwrap_or(0);
    assert!(
        worker
            .resource_requirements_report("dokany", 32)
            .unwrap()
            .ends_with(&format!(" stream_limit=32 observed_file_bytes={largest}"))
    );
    assert!(
        Arc::ptr_eq(&first, &second),
        "directory metadata was loaded again"
    );
    assert_eq!(first[0].name.as_str(), "Primary");
    assert!(
        worker
            .workspace_collection_named_entry(&authority, caller, "Primary")
            .unwrap()
            .is_none()
    );
    let other = ExecutionIdentity {
        logon: caller.logon.wrapping_add(1),
        ..caller
    };
    assert!(
        worker
            .workspace_collection_rows(&authority, other, "")
            .is_err(),
        "cached metadata bypassed caller authorization"
    );
    worker.bind_collection_workspace(INITIAL).unwrap();
    assert!(
        worker
            .resource_requirements_report("dokany", 32)
            .unwrap()
            .ends_with(" observed_file_bytes=0"),
        "rebinding retained old resource requirements"
    );
    let rebound = worker
        .workspace_collection_rows(&authority, caller, "")
        .unwrap();
    assert!(
        !Arc::ptr_eq(&first, &rebound),
        "binding retained the old directory cache"
    );
    authority
        .revoke(worker.target().session, RevokeReason::KeyRemoved)
        .unwrap();
    assert!(
        worker
            .workspace_collection_rows(&authority, caller, "")
            .is_err(),
        "revoked cache lookup returned metadata"
    );
}

#[test]
fn dokany_paging_requires_live_admitted_context_and_original_rights() {
    use windows_sys::Win32::{
        Foundation::STATUS_ACCESS_DENIED,
        Storage::FileSystem::{FILE_READ_DATA, FILE_SHARE_READ},
    };
    let scratch = Scratch::create();
    let (mut provider, _) = collection_open_fixture(&scratch);
    let mut handle = std::ptr::null_mut();
    // SAFETY: the current process is live and the output receives one owned token.
    assert_ne!(
        unsafe {
            windows_sys::Win32::System::Threading::OpenProcessToken(
                windows_sys::Win32::System::Threading::GetCurrentProcess(),
                windows_sys::Win32::Security::TOKEN_QUERY,
                &mut handle,
            )
        },
        0
    );
    // SAFETY: OpenProcessToken transferred ownership of this handle.
    let token = unsafe { OwnedHandle::from_raw_handle(handle) };
    let name: Vec<u16> = r"\Primary".encode_utf16().chain([0]).collect();
    let mut request = NativeRequest {
        operation: 1,
        pid: provider.workspace.peer.winfsp_diagnostic_pid(),
        token: token.as_raw_handle(),
        name: name.as_ptr(),
        handle: 0,
        offset: 0,
        access: FILE_READ_DATA,
        share: FILE_SHARE_READ,
        options: FILE_OPEN << 24,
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
    let execute =
        |provider: &mut WinFspWorkspace, request: &NativeRequest, result: &mut ResultData| {
            run(
                provider,
                request,
                result,
                true,
                crate::documents::endpoint::workspace::admission::request_arrival(),
            )
        };
    execute(&mut provider, &request, &mut result).unwrap();
    let opened = result.handle;
    let mut bytes = [0u8; 8];
    request.operation = 3;
    request.pid = 0;
    request.handle = opened;
    request.length = bytes.len() as u32;
    request.buffer = bytes.as_mut_ptr();
    request.options = 1;
    execute(&mut provider, &request, &mut result).expect("kernel paging of an admitted read");
    assert_eq!(&bytes, b"original");
    for options in [0, 2, 3] {
        request.options = options;
        assert_eq!(
            execute(&mut provider, &request, &mut result),
            Err(STATUS_ACCESS_DENIED)
        );
    }
    request.options = 1;
    for operation in [1, 2, 4, 5, 6, 8] {
        request.operation = operation;
        assert!(
            execute(&mut provider, &request, &mut result).is_err(),
            "unadmitted operation {operation}"
        );
    }
    request.operation = 3;
    for invalid in [0, u64::MAX] {
        request.handle = invalid;
        assert!(execute(&mut provider, &request, &mut result).is_err());
    }
    request.handle = opened;
    request.operation = 11;
    execute(&mut provider, &request, &mut result).unwrap();
    request.operation = 3;
    execute(&mut provider, &request, &mut result).expect("mapping keeps its context past cleanup");
    let session = provider.workspace.target().session;
    provider
        .authority
        .revoke(session, RevokeReason::KeyRemoved)
        .unwrap();
    for operation in [3, 4] {
        request.operation = operation;
        assert!(
            execute(&mut provider, &request, &mut result).is_err(),
            "revoked paging {operation}"
        );
    }
    request.operation = 9;
    execute(&mut provider, &request, &mut result).unwrap();
    request.operation = 3;
    assert!(
        execute(&mut provider, &request, &mut result).is_err(),
        "closed context read"
    );
}

#[test]
fn folder_metadata_open_avoids_staging_and_preserves_staged_length() {
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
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
    let identity = CollectionIdentity {
        vault: target.vault,
        collection: [9; 16],
        key_id: [10; 16],
    };
    let key = CollectionKey::generate(identity).unwrap();
    let mut store = Store::create(&scratch.0.join("metadata.db"), identity).unwrap();
    stage_workspace_documents(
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
    let controller = WindowsWorkspace::new(
        WorkspacePeer::winfsp_fixture(target.session, peer),
        worker,
        INITIAL,
        32,
        edit_workspace_budget(32, true),
    )
    .unwrap();
    let pid = controller.peer.winfsp_diagnostic_pid();
    let mut provider = WinFspWorkspace::new(Arc::clone(&authority), controller);
    let mut handle = std::ptr::null_mut();
    // SAFETY: the current process is live and the output receives one owned token.
    assert_ne!(
        unsafe {
            windows_sys::Win32::System::Threading::OpenProcessToken(
                windows_sys::Win32::System::Threading::GetCurrentProcess(),
                windows_sys::Win32::Security::TOKEN_QUERY,
                &mut handle,
            )
        },
        0
    );
    // SAFETY: OpenProcessToken transferred ownership of this handle.
    let token = unsafe { OwnedHandle::from_raw_handle(handle) };
    let name: Vec<u16> = r"\Companion".encode_utf16().chain([0]).collect();
    let mut request = NativeRequest {
        operation: 1,
        pid,
        token: token.as_raw_handle(),
        name: name.as_ptr(),
        handle: 0,
        offset: 0,
        access: FILE_READ_ATTRIBUTES,
        share: FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        options: FILE_OPEN << 24,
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
    run(&mut provider, &request, &mut result, false, 0).unwrap();
    assert_eq!(result.length, 3);
    assert!(
        provider.workspace.workspace.is_none(),
        "metadata initialized editable storage"
    );
    request.operation = 2;
    request.handle = result.handle;
    run(&mut provider, &request, &mut result, false, 0).unwrap();
    let entry = provider
        .workspace
        .worker
        .as_ref()
        .unwrap()
        .workspace_collection_named_entry(&authority, caller, "Companion")
        .unwrap()
        .unwrap();
    provider
        .workspace
        .stage_folder_file(&authority, caller, "Companion", &entry)
        .unwrap();
    let edit = provider
        .workspace
        .workspace
        .as_mut()
        .unwrap()
        .edit
        .as_mut()
        .unwrap();
    let stream = edit.stream_id("Companion").unwrap();
    edit.stream_mut(stream).unwrap().set_len(9).unwrap();
    request.operation = 1;
    request.handle = 0;
    run(&mut provider, &request, &mut result, false, 0).unwrap();
    assert_eq!(
        result.length, 9,
        "metadata returned the old snapshot length"
    );
}

#[test]
fn folder_read_only_opens_do_not_consume_temporary_stream_slots() {
    use windows_sys::Win32::Storage::FileSystem::{
        DELETE, FILE_READ_DATA, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
        FILE_WRITE_DATA,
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
    let identity = CollectionIdentity {
        vault: target.vault,
        collection: [9; 16],
        key_id: [10; 16],
    };
    let key = CollectionKey::generate(identity).unwrap();
    let mut store = Store::create(&scratch.0.join("metadata.db"), identity).unwrap();
    let names: Vec<String> = (0..32).map(|index| format!("Read{index}")).collect();
    let mut documents: Vec<(ResourceId, &str, &[u8])> =
        vec![(target.resource, "Primary", b"primary")];
    documents.extend(names.iter().enumerate().map(|(index, name)| {
        (
            ResourceId([index as u8 + 33; 16]),
            name.as_str(),
            b"original".as_slice(),
        )
    }));
    stage_workspace_documents(&mut store, &key, &documents);
    let mut worker = SessionDocument::new(target, Vec::new(), store, key);
    worker.bind_collection_workspace(INITIAL).unwrap();
    worker.enable_folder_wide_edit(true);
    let controller = WindowsWorkspace::new(
        WorkspacePeer::winfsp_fixture(target.session, peer),
        worker,
        INITIAL,
        32,
        edit_workspace_budget(32, true),
    )
    .unwrap();
    let pid = controller.peer.winfsp_diagnostic_pid();
    let mut provider = WinFspWorkspace::new(Arc::clone(&authority), controller);
    let mut handle = std::ptr::null_mut();
    // SAFETY: the current process is live and the output receives one owned token.
    assert_ne!(
        unsafe {
            windows_sys::Win32::System::Threading::OpenProcessToken(
                windows_sys::Win32::System::Threading::GetCurrentProcess(),
                windows_sys::Win32::Security::TOKEN_QUERY,
                &mut handle,
            )
        },
        0
    );
    // SAFETY: OpenProcessToken transferred ownership of this handle.
    let token = unsafe { OwnedHandle::from_raw_handle(handle) };
    let name: Vec<u16> = r"\Companion".encode_utf16().chain([0]).collect();
    let mut request = NativeRequest {
        operation: 1,
        pid,
        token: token.as_raw_handle(),
        name: name.as_ptr(),
        handle: 0,
        offset: 0,
        access: FILE_READ_DATA,
        share: FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        options: FILE_OPEN << 24,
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
    let mut handles = Vec::new();
    for name in &names {
        request.share = FILE_SHARE_READ | FILE_SHARE_DELETE;
        if name != "Read1" {
            request.share |= FILE_SHARE_WRITE;
        }
        if name == "Read2" {
            request.share &= !FILE_SHARE_DELETE;
        }
        let name: Vec<u16> = format!("\\{name}").encode_utf16().chain([0]).collect();
        request.name = name.as_ptr();
        request.handle = 0;
        let outcome = run(&mut provider, &request, &mut result, false, 0);
        assert_eq!(outcome, Ok(()), "read-only open {} failed", handles.len());
        handles.push(result.handle);
    }
    assert!(
        provider.workspace.workspace.is_none(),
        "read-only files initialized edit staging"
    );
    let worker = provider.workspace.worker.as_ref().unwrap();
    assert!(
        worker
            .resource_provenance_report("dokany")
            .unwrap()
            .contains(" read_versions= changed_versions="),
        "opening files counted as content delivery"
    );
    let expected = worker
        .resource_revision_fingerprint(ResourceId([33; 16]), INITIAL)
        .unwrap()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    let mut paged = *b"........";
    request.operation = 3;
    request.handle = handles[0];
    request.pid = 0;
    request.options = 1;
    request.length = paged.len() as u32;
    request.buffer = paged.as_mut_ptr();
    run(&mut provider, &request, &mut result, true, 0).unwrap();
    assert_eq!(
        &paged, b"original",
        "snapshot paging lost its admitted context"
    );
    assert!(
        provider
            .workspace
            .worker
            .as_ref()
            .unwrap()
            .resource_provenance_report("dokany")
            .unwrap()
            .contains(&format!(" read_versions={expected} "))
    );
    request.operation = 1;
    request.pid = pid;
    request.options = FILE_OPEN << 24;
    request.share = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
    request.access = FILE_READ_DATA | FILE_WRITE_DATA | DELETE;
    let blocked: Vec<u16> = r"\Read1".encode_utf16().chain([0]).collect();
    request.name = blocked.as_ptr();
    assert_eq!(
        run(&mut provider, &request, &mut result, false, 0),
        Err(windows_sys::Win32::Foundation::STATUS_SHARING_VIOLATION),
        "promoting an existing reader lost its sharing restriction"
    );
    request.operation = 9;
    request.handle = handles[1];
    run(&mut provider, &request, &mut result, false, 0).unwrap();
    handles[1] = 0;
    request.operation = 1;
    request.handle = 0;
    let writable: Vec<u16> = r"\Read0".encode_utf16().chain([0]).collect();
    request.name = writable.as_ptr();
    run(&mut provider, &request, &mut result, false, 0).unwrap();
    let writer = result.handle;
    request.operation = 4;
    request.options = 0;
    request.handle = writer;
    let mut changed = *b"modified";
    request.buffer = changed.as_mut_ptr();
    request.length = changed.len() as u32;
    request.handle = handles[0];
    assert_eq!(
        run(&mut provider, &request, &mut result, false, 0),
        Err(windows_sys::Win32::Foundation::STATUS_ACCESS_DENIED),
        "promotion gave a read-only handle the writer's access"
    );
    request.handle = writer;
    request.pid = 0;
    request.options = 1;
    run(&mut provider, &request, &mut result, true, 0).unwrap();
    assert_eq!(result.transferred, changed.len() as u32);
    request.offset = changed.len() as u64;
    result.transferred = 0;
    run(&mut provider, &request, &mut result, true, 0).unwrap();
    assert_eq!(result.transferred, 0, "paging write grew past EOF");
    assert_eq!(result.length, changed.len() as u64);
    request.offset = 0;
    request.pid = pid;
    request.options = 0;
    run(&mut provider, &request, &mut result, false, 0).unwrap();
    request.operation = 5;
    request.offset = 12;
    run(&mut provider, &request, &mut result, false, 0).unwrap();
    request.operation = 2;
    request.handle = handles[0];
    run(&mut provider, &request, &mut result, false, 0).unwrap();
    assert_eq!(result.length, 12, "old reader retained the snapshot length");
    assert_eq!(
        result.handle, handles[0],
        "promotion changed the public handle"
    );
    let denied_destination: Vec<u16> = r"\Read2".encode_utf16().chain([0]).collect();
    request.operation = 6;
    request.handle = writer;
    request.name = denied_destination.as_ptr();
    request.options = 3;
    assert_eq!(
        run(&mut provider, &request, &mut result, false, 0),
        Err(windows_sys::Win32::Foundation::STATUS_SHARING_VIOLATION),
        "replacement ignored an existing reader's delete-sharing restriction"
    );
    request.operation = 9;
    request.handle = handles[2];
    run(&mut provider, &request, &mut result, false, 0).unwrap();
    handles[2] = 0;
    let retained_destination: Vec<u16> = r"\Read3".encode_utf16().chain([0]).collect();
    request.operation = 6;
    request.handle = writer;
    request.name = retained_destination.as_ptr();
    run(&mut provider, &request, &mut result, false, 0).unwrap();
    request.operation = 9;
    request.handle = writer;
    run(&mut provider, &request, &mut result, false, 0).unwrap();
    request.offset = 0;
    let mut bytes = [0u8; 8];
    for (index, handle) in handles.into_iter().enumerate() {
        if handle == 0 {
            continue;
        }
        request.operation = 3;
        request.handle = handle;
        request.length = bytes.len() as u32;
        request.buffer = bytes.as_mut_ptr();
        run(&mut provider, &request, &mut result, false, 0).unwrap();
        assert_eq!(
            bytes,
            if index == 0 {
                *b"modified"
            } else {
                *b"original"
            }
        );
        request.operation = 9;
        run(&mut provider, &request, &mut result, false, 0).unwrap();
    }
}
