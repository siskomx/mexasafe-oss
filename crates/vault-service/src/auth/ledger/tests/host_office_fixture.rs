use super::*;

/// The VM runner owns the inherited pipes and verifies the guest transport.
/// This fixture accepts bounded synthetic saves through the normal broker save path.
#[cfg(windows)]
#[test]
#[ignore = "requires the disposable Hyper-V Office runner and its anonymous control pipes"]
fn host_software_key_controls_office_gate() {
    use std::io::{self, BufRead, Write};

    use crate::{
        auth::software_authenticator::SoftwareAuthenticator,
        coordinator::{self, ApprovalIntent, DocumentTarget, FolderSource},
        documents::{
            DocumentError,
            approval::{Binding, FolderBinding, Prepared, PreparedFolder},
        },
        sessions::{ExecutionIdentity, PresenceProfile},
    };
    use sha2::{Digest, Sha256};
    use vault_core::{
        policy::Grant,
        storage::{
            manifest::{Entry, ManifestId, Name, Target},
            sqlite::Store,
        },
    };
    use vault_protocol::{
        Operation, ProfileId, RequestId, ResourceId, VersionId, broker::Mode, folder,
    };
    use zeroize::Zeroizing;

    const MAX_SYNTHETIC_BYTES: usize = 1_048_576;
    const BASE: VersionId = VersionId([35; 16]);

    assert_eq!(
        std::env::var("MEXASAFE_HOST_OFFICE_APPROVAL_FIXTURE").as_deref(),
        Ok("1")
    );
    let dir = Scratch::new();
    let mut authenticator = SoftwareAuthenticator::new(READER, RP);
    let mut ledger = Ledger::create(&dir.path(), ledger_key()).unwrap();
    ledger.insert(authenticator.enrollment(PRF_INPUT)).unwrap();
    let collection = CollectionIdentity {
        vault: VAULT,
        collection: [31; 16],
        key_id: [32; 16],
    };
    let key = CollectionKey::generate(collection).unwrap();
    let envelope = authenticator
        .recipient_key(PRF_INPUT)
        .wrap_collection(&key)
        .unwrap();
    let store_path = dir.0.join("host-gate.db");
    let mut store = Store::create(&store_path, collection).unwrap();
    let report = ResourceId([33; 16]);
    let workbook = ResourceId([34; 16]);
    let mut entries = Vec::new();
    let mut document_scope = String::with_capacity(128);
    for (resource, label, fixture) in [
        (report, "report.docx", "MEXASAFE_HOST_OFFICE_REPORT"),
        (workbook, "workbook.xlsx", "MEXASAFE_HOST_OFFICE_WORKBOOK"),
    ] {
        use std::fmt::Write as _;
        let file = std::fs::read(std::env::var_os(fixture).unwrap()).unwrap();
        assert!(file.starts_with(b"PK\x03\x04") && file.len() <= MAX_SYNTHETIC_BYTES);
        for byte in Sha256::digest(&file) {
            write!(&mut document_scope, "{byte:02x}").unwrap();
        }
        let name = Name::new(label).unwrap();
        ledger
            .set_resource(
                resource,
                READER.record_id,
                catalog::Resource {
                    name: Name::new(label).unwrap(),
                    directories: Vec::new(),
                    collection,
                    envelope,
                },
            )
            .unwrap();
        let target = store
            .stage_object(&key, resource, BASE, file.len() as u64, file.as_slice())
            .unwrap();
        entries.push(Entry { name, target });
    }
    let root = ManifestId {
        directory: [36; 16],
        revision: [37; 16],
    };
    store.stage_directory(&key, root, &entries).unwrap();
    let commit = store.prepare(&key, None, root).unwrap();
    store.publish(commit).unwrap();
    drop(key);
    let execution = ExecutionIdentity {
        principal: READER.principal,
        logon: 1,
        windows_session: 1,
        process_instance: [38; 16],
        profile: ProfileId([39; 16]),
    };
    let resources = vec![report, workbook];
    let authority = Coordinator::new(
        [40; 8],
        3,
        vec![Grant {
            principal: execution.principal,
            vault: VAULT,
            resources: resources.clone(),
            operations: vec![Operation::BrowseMetadata, Operation::View, Operation::Edit],
        }],
    );
    let attempt = authority
        .begin_folder_metadata_authentication(
            u64::MAX,
            ApprovalIntent {
                execution,
                vault: VAULT,
                resources: resources.clone(),
                operations: vec![Operation::BrowseMetadata],
                credential: READER.record_id,
                presence_profile: PresenceProfile::ConnectionMonitored,
                expires_at: u64::MAX,
            },
        )
        .unwrap();
    let enrollment = ledger.current(READER.record_id).unwrap();
    let request = enrollment.request(attempt.challenge).unwrap();
    assert!(authenticator.assertion(&request).is_none());
    authenticator.connect(&authority);
    let assertion = enrollment
        .credential
        .verify(
            attempt.challenge,
            enrollment.counter,
            &request,
            authenticator.assertion(&request).unwrap(),
        )
        .unwrap();
    let resolved = ledger
        .folder_resources(&resources, READER.record_id, execution.principal)
        .unwrap();
    let mut folder = PreparedFolder::verify(
        &authority,
        execution,
        FolderBinding {
            session: attempt.session,
            vault: VAULT,
            resources: resolved,
            migrated_path: None,
            navigation_only: false,
            mapped_children: Default::default(),
            store,
        },
        &mut ledger,
        assertion,
        authenticator.observe(&authority, attempt.session),
    )
    .unwrap()
    .with_approved_apps(
        [
            (ProfileId([7; 16]), Mode::Edit),
            (ProfileId([9; 16]), Mode::Edit),
        ]
        .into(),
    )
    .activate(&authority)
    .unwrap();
    assert_eq!(ledger.current(READER.record_id).unwrap().counter, 1);
    let target = |resource| DocumentTarget {
        session: attempt.session,
        vault: VAULT,
        resource,
    };
    let authorized = || {
        resources.iter().all(|&resource| {
            authority
                .authorize_folder_selection(execution, target(resource))
                .is_ok()
        })
    };
    let validate_revocation = || {
        assert!(resources.iter().all(|&resource| {
            authority
                .authorize_folder_selection(execution, target(resource))
                .is_err()
        }));
    };
    assert!(
        authority
            .authorize_folder_selection(execution, target(ResourceId([41; 16])))
            .is_err()
    );
    assert!(authorized());
    let browse = folder::Request {
        id: RequestId([42; 16]),
        session: attempt.session,
        after: None,
        include_navigation: false,
        include_child_request: false,
        include_children: false,
        include_dates: false,
    };
    let mut browse_reply = Vec::new();
    folder
        .dispatch(&authority, execution, &browse.encode().unwrap(), |frame| {
            browse_reply.extend_from_slice(frame);
            Ok::<_, ()>(())
        })
        .unwrap();
    let page = folder::decode_reply(browse, &browse_reply)
        .unwrap()
        .unwrap();
    let mut documents = [(report, 7, "report.docx"), (workbook, 9, "workbook.xlsx")].map(
        |(resource, app, label)| {
            let caller = ExecutionIdentity {
                profile: ProfileId([app; 16]),
                process_instance: [app; 16],
                ..execution
            };
            let entry = page
                .files
                .iter()
                .find(|file| file.resource == resource)
                .unwrap();
            assert_eq!((entry.name, entry.version), (label, BASE));
            let request = folder::selection::Request {
                id: RequestId([app; 16]),
                session: attempt.session,
                snapshot: page.snapshot,
                resource,
                version: BASE,
                profile: caller.profile,
                mode: Mode::Edit,
                resume_checkpoint: false,
            };
            let mut selected = None;
            folder
                .dispatch_selection(
                    &authority,
                    execution,
                    &request.encode_for_approved_folder().unwrap(),
                    |selection| {
                        let child = authority
                            .begin_document_authentication_from_folder(
                                u64::MAX,
                                ApprovalIntent {
                                    execution: caller,
                                    vault: VAULT,
                                    resources: vec![resource],
                                    operations: vec![Operation::View, Operation::Edit],
                                    credential: READER.record_id,
                                    presence_profile: PresenceProfile::ConnectionMonitored,
                                    expires_at: u64::MAX,
                                },
                                Some(FolderSource {
                                    target: selection.source,
                                    execution: selection.caller,
                                    version: Some(BASE),
                                }),
                            )
                            .unwrap();
                        let target = DocumentTarget {
                            session: child.session,
                            vault: VAULT,
                            resource,
                        };
                        let key = selection.unlocked_key.unwrap();
                        let document = Prepared::from_unlocked_folder(
                            Binding {
                                target,
                                directories: Vec::new(),
                                collection,
                                envelope: &[],
                                store: Store::open(&store_path, collection).unwrap(),
                            },
                            key.clone(),
                            caller,
                            READER.record_id,
                            &Name::new(label).unwrap(),
                            BASE,
                        )
                        .unwrap()
                        .activate_reader(&authority)
                        .unwrap();
                        authority
                            .deliver_document(caller, target, BASE, true, || Ok::<_, ()>(()))
                            .unwrap()
                            .unwrap();
                        selected = Some((document, Some(key)));
                        Ok(child.session)
                    },
                    |reply| {
                        assert!(
                            folder::selection::decode_reply(request, reply)
                                .unwrap()
                                .is_ok()
                        );
                        Ok::<_, ()>(())
                    },
                )
                .unwrap();
            let (document, verification_key) = selected.unwrap();
            (caller, document, verification_key)
        },
    );
    println!("MEXASAFE_HOST_APPROVED");
    io::stdout().flush().unwrap();
    let mut input = io::stdin().lock();
    let mut command = String::new();
    let mut revoked = false;
    loop {
        command.clear();
        if input.read_line(&mut command).unwrap() == 0 {
            break;
        }
        match command.trim_end_matches(['\r', '\n']) {
            "CHECK" => {
                if !authorized() {
                    break;
                }
                authenticator.confirm_present(&authority);
                println!("MEXASAFE_HOST_LIVE");
                io::stdout().flush().unwrap();
            }
            "SCOPE" => {
                if !authorized() {
                    break;
                }
                println!("MEXASAFE_HOST_SCOPE={document_scope}");
                io::stdout().flush().unwrap();
            }
            "SAVE WORD" | "SAVE EXCEL" => {
                use std::io::Read as _;
                let mut length = [0; 4];
                input.read_exact(&mut length).unwrap();
                let length = u32::from_le_bytes(length) as usize;
                assert!((4..=MAX_SYNTHETIC_BYTES).contains(&length));
                let mut bytes = Zeroizing::new(vec![0; length]);
                input.read_exact(&mut bytes).unwrap();
                assert!(bytes.starts_with(b"PK\x03\x04"));
                let (caller, document, verification_key) =
                    &mut documents[usize::from(command.starts_with("SAVE EXCEL"))];
                let result = document.receive_write_back(
                    &authority,
                    *caller,
                    BASE,
                    length as u64,
                    bytes.as_slice(),
                );
                match result {
                    Ok(saved) => {
                        assert!(!revoked);
                        assert_ne!(saved.version, BASE);
                        assert_eq!(
                            authority.last_open_save(document.target().session),
                            Ok(Some(saved.version))
                        );
                        let store = Store::open(&store_path, collection).unwrap();
                        let key = verification_key.as_ref().unwrap();
                        let head = store.head(key).unwrap().unwrap();
                        assert_eq!(head, saved.head);
                        let entries = store.read_directory(key, head.root).unwrap();
                        let entry = entries.iter().find(|entry| matches!(entry.target, Target::File { object, version, .. } if object == document.target().resource && version == saved.version)).unwrap();
                        let mut read_back = Zeroizing::new(Vec::new());
                        store
                            .read_object(key, &entry.target, &mut *read_back)
                            .unwrap();
                        assert!(read_back.as_slice() == bytes.as_slice());
                        println!("MEXASAFE_HOST_SAVED");
                    }
                    Err(DocumentError::Authority(coordinator::Error::Denied(_))) => {
                        println!("MEXASAFE_HOST_SAVE_DENIED")
                    }
                    Err(error) => panic!("unexpected fixture save failure: {error:?}"),
                }
                io::stdout().flush().unwrap();
            }
            "REMOVE" | "REVOKE" => {
                if !revoked {
                    authenticator.disconnect(&authority);
                    revoked = true;
                    for (_, _, key) in &mut documents {
                        *key = None;
                    }
                }
                validate_revocation();
                println!("MEXASAFE_HOST_REVOKED");
                io::stdout().flush().unwrap();
                if command.starts_with("REMOVE") {
                    return;
                }
            }
            _ => panic!("unexpected host fixture command"),
        }
    }
    if !revoked {
        authenticator.disconnect(&authority);
    }
    validate_revocation();
}
