use super::*;
use crate::{
    auth::software_authenticator::SoftwareAuthenticator,
    coordinator::{ApprovalIntent, DocumentTarget, FolderSource},
    documents::{
        DocumentError,
        approval::{Binding, FolderBinding, Prepared, PreparedFolder},
        endpoint::{AdapterStage, SessionDocument},
        folder::SessionFolder,
        migration::FolderGrantScope,
    },
    sessions::{ExecutionIdentity, PresenceProfile},
};
use std::io::{self, Write};
use vault_core::{
    policy::{Grant, PrincipalId},
    storage::{
        manifest::{Entry, ManifestId, Name, Target},
        sqlite::Store,
    },
};
use vault_protocol::{
    Operation, ProfileId, RequestId, ResourceId, VersionId, broker::Mode, folder,
};

const TEXT: ResourceId = ResourceId([33; 16]);
const EXTENSIONLESS: ResourceId = ResourceId([34; 16]);
const BINARY: ResourceId = ResourceId([35; 16]);
const DIRECTORY: [u8; 16] = [36; 16];
const FIRST: VersionId = VersionId([37; 16]);
const APP_ONE: ProfileId = ProfileId([38; 16]);
const APP_TWO: ProfileId = ProfileId([39; 16]);
const ITEMS: [(ResourceId, &str); 3] = [
    (TEXT, "draft.txt"),
    (EXTENSIONLESS, "readme"),
    (BINARY, "payload.bin"),
];
const SCOPE: CollectionIdentity = CollectionIdentity {
    vault: VAULT,
    collection: [40; 16],
    key_id: [41; 16],
};

#[derive(Default)]
struct TestAppInput(Vec<u8>);

impl Write for TestAppInput {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl AdapterStage for TestAppInput {
    type Ready = Vec<u8>;

    fn finish(self) -> io::Result<Self::Ready> {
        Ok(self.0)
    }
}

fn intent(
    execution: ExecutionIdentity,
    credential: [u8; 16],
    resources: Vec<ResourceId>,
    operations: Vec<Operation>,
) -> ApprovalIntent {
    ApprovalIntent {
        execution,
        vault: VAULT,
        resources,
        operations,
        credential,
        presence_profile: PresenceProfile::ConnectionMonitored,
        expires_at: u64::MAX,
    }
}

#[test]
fn explorer_mixed_folder_saves_and_revokes_two_independent_software_keys() {
    let scratch = Scratch::new();
    let path = scratch.0.join("explorer-mixed.db");
    let key = CollectionKey::generate(SCOPE).unwrap();
    let mut store = Store::create(&path, SCOPE).unwrap();
    let initial_binary = vec![0x96; 1_300_000];
    let mut entry = |(id, name), bytes: &[u8]| Entry {
        name: Name::new(name).unwrap(),
        target: store
            .stage_object(&key, id, FIRST, bytes.len() as u64, bytes)
            .unwrap(),
    };
    let draft = entry(ITEMS[0], b"initial text");
    let notes = entry(ITEMS[1], b"initial notes");
    let binary_file = entry(ITEMS[2], &initial_binary);
    let child = ManifestId {
        directory: DIRECTORY,
        revision: [42; 16],
    };
    let root = ManifestId {
        directory: [43; 16],
        revision: [44; 16],
    };
    store.stage_directory(&key, child, &[binary_file]).unwrap();
    store
        .stage_directory(
            &key,
            root,
            &[
                Entry {
                    name: Name::new("Nested").unwrap(),
                    target: Target::Directory(child),
                },
                draft,
                notes,
            ],
        )
        .unwrap();
    let setup = store.prepare(&key, None, root).unwrap();
    store.publish(setup).unwrap();

    let identities = [50, 60].map(|id| ExecutionIdentity {
        principal: PrincipalId([id; 16]),
        logon: id.into(),
        windows_session: id.into(),
        process_instance: [id; 16],
        profile: ProfileId([id; 16]),
    });
    let grants = identities
        .iter()
        .map(|owner| Grant {
            principal: owner.principal,
            vault: VAULT,
            resources: vec![TEXT, EXTENSIONLESS, BINARY],
            operations: vec![Operation::BrowseMetadata, Operation::View, Operation::Edit],
        })
        .collect::<Vec<_>>();
    let authority = Coordinator::new([45; 8], 12, grants.clone());

    let mut users = identities.map(|owner| {
        let credential = owner.principal.0;
        let recipient = RecipientIdentity {
            principal: owner.principal,
            record_id: credential,
            ..READER
        };
        let mut authenticator = SoftwareAuthenticator::new(recipient, RP);
        let mut ledger = Ledger::create(
            &scratch.0.join(format!("ledger-{}.db", owner.logon)),
            ledger_key(),
        )
        .unwrap();
        ledger.insert(authenticator.enrollment(PRF_INPUT)).unwrap();
        let envelope = authenticator
            .recipient_key(PRF_INPUT)
            .wrap_collection(&key)
            .unwrap();
        for (id, name) in ITEMS {
            ledger
                .set_resource(
                    id,
                    credential,
                    catalog::Resource {
                        name: Name::new(name).unwrap(),
                        directories: if id == BINARY {
                            vec![DIRECTORY]
                        } else {
                            vec![]
                        },
                        collection: SCOPE,
                        envelope,
                    },
                )
                .unwrap();
        }
        let attempt = authority
            .begin_folder_metadata_authentication(
                u64::MAX,
                intent(
                    owner,
                    credential,
                    vec![TEXT, EXTENSIONLESS],
                    vec![Operation::BrowseMetadata],
                ),
            )
            .unwrap();
        authenticator.connect(&authority);
        let enrollment = ledger.current(credential).unwrap();
        let request = enrollment.request(attempt.challenge).unwrap();
        let assertion = enrollment
            .credential
            .verify(
                attempt.challenge,
                enrollment.counter,
                &request,
                authenticator.assertion(&request).unwrap(),
            )
            .unwrap();
        let folder = PreparedFolder::verify(
            &authority,
            owner,
            FolderBinding {
                session: attempt.session,
                vault: VAULT,
                resources: ledger
                    .folder_resources(&[TEXT, EXTENSIONLESS], credential, owner.principal)
                    .unwrap(),
                migrated_path: Some(String::new()),
                navigation_only: false,
                mapped_children: [("Nested".into(), FolderGrantScope::Direct(vec![BINARY.0]))]
                    .into(),
                store: Store::open(&path, SCOPE).unwrap(),
            },
            &mut ledger,
            assertion,
            authenticator.observe(&authority, attempt.session),
        )
        .unwrap()
        .with_approved_apps([(APP_ONE, Mode::Edit), (APP_TWO, Mode::Edit)].into())
        .for_explorer(true)
        .activate(&authority)
        .unwrap();
        (owner, credential, authenticator, ledger, folder)
    });

    let list = |owner, folder: &mut SessionFolder, include_children| {
        let request = folder::Request {
            id: RequestId([47; 16]),
            session: folder.session(),
            after: None,
            include_navigation: true,
            include_child_request: include_children,
            include_children,
            include_dates: false,
        };
        let frame = request.encode().unwrap();
        assert!(matches!(
            folder::explorer::request_kind(&frame, folder.session()),
            Ok(folder::explorer::RequestKind::List)
        ));
        let mut reply = Vec::new();
        folder
            .dispatch(&authority, owner, &frame, |frame| {
                reply.extend_from_slice(frame);
                Ok::<_, ()>(())
            })
            .unwrap();
        if let Ok(page) = folder::decode_reply(request, &reply).unwrap() {
            let presented = folder::selection::Presentation {
                id: RequestId([46; 16]),
                session: request.session,
                snapshot: page.snapshot,
            };
            assert!(matches!(
                folder::explorer::request_kind(&presented.encode().unwrap(), request.session),
                Ok(folder::explorer::RequestKind::Presented(_))
            ));
            folder
                .dispatch_presentation(&authority, owner, presented, |frame| {
                    assert_eq!(
                        folder::selection::decode_command_reply(presented.id, frame).unwrap(),
                        Ok(())
                    );
                    Ok::<_, ()>(())
                })
                .unwrap();
        }
        (request, reply)
    };
    let [
        (a, credential_a, auth_a, ledger_a, folder_a),
        (b, credential_b, auth_b, ledger_b, folder_b),
    ] = &mut users;
    let (denied, reply) = list(*b, folder_a, true);
    assert_eq!(
        folder::decode_reply(denied, &reply).unwrap(),
        Err(folder::Failure::AccessDenied)
    );
    let (request, reply) = list(*a, folder_a, true);
    let page = folder::decode_reply(request, &reply).unwrap().unwrap();
    assert_eq!(page.children, ["Nested"]);
    assert_eq!(
        page.files.iter().map(|file| file.name).collect::<Vec<_>>(),
        ["draft.txt", "readme"]
    );
    let mut nested = None;
    let mut navigation_reply = Vec::new();
    let nav_id = RequestId([48; 16]);
    let nested_owner = ExecutionIdentity {
        profile: ProfileId([49; 16]),
        process_instance: [49; 16],
        ..*a
    };
    let navigate = folder::selection::encode_navigation(
        nav_id,
        folder_a.session(),
        page.snapshot,
        Some("Nested"),
    )
    .unwrap();
    assert!(matches!(
        folder::explorer::request_kind(&navigate, folder_a.session()),
        Ok(folder::explorer::RequestKind::NavigateChild)
    ));
    folder_a
        .dispatch_selection(
            &authority,
            *a,
            &navigate,
            |selection| {
                assert!(selection.explorer_navigation);
                let navigation = authority
                    .begin_folder_metadata_with_source(
                        u64::MAX,
                        intent(
                            nested_owner,
                            *credential_a,
                            vec![BINARY],
                            vec![Operation::BrowseMetadata],
                        ),
                        Some(FolderSource {
                            target: selection.source,
                            execution: selection.caller,
                            version: None,
                        }),
                    )
                    .unwrap();
                nested = Some(
                    PreparedFolder::from_unlocked_navigation(
                        &authority,
                        nested_owner,
                        *credential_a,
                        FolderBinding {
                            session: navigation.session,
                            vault: VAULT,
                            resources: ledger_a
                                .folder_resources(&[BINARY], *credential_a, a.principal)
                                .unwrap(),
                            migrated_path: Some("Nested".into()),
                            navigation_only: false,
                            mapped_children: Default::default(),
                            store: Store::open(&path, SCOPE).unwrap(),
                        },
                        selection.unlocked_key.unwrap(),
                        selection.unlocked_apps.unwrap(),
                    )
                    .unwrap()
                    .for_explorer(true)
                    .activate(&authority)
                    .unwrap(),
                );
                Ok(navigation.session)
            },
            |reply| {
                navigation_reply.extend_from_slice(reply);
                Ok::<_, ()>(())
            },
        )
        .unwrap();
    let mut nested = nested.unwrap();
    assert_eq!(
        navigation_reply,
        folder::explorer::child_open_reply(nav_id, Ok(nested.session()))
    );

    let open = |owner: ExecutionIdentity,
                credential,
                folder: &mut SessionFolder,
                resource,
                app: ProfileId,
                directories: Vec<[u8; 16]>| {
        let (request, reply) = list(owner, folder, false);
        let page = folder::decode_reply(request, &reply).unwrap().unwrap();
        let file = page
            .files
            .iter()
            .find(|file| file.resource == resource)
            .unwrap();
        let request = folder::selection::Request {
            id: RequestId(app.0),
            session: request.session,
            snapshot: page.snapshot,
            resource,
            version: file.version,
            profile: app,
            mode: Mode::Edit,
            resume_checkpoint: false,
        };
        // Explorer can refresh the tree after Open fetches a files-only list.
        let (refresh, reply) = list(owner, folder, true);
        assert!(folder::decode_reply(refresh, &reply).unwrap().is_ok());
        let apps = folder::applications::Request {
            id: RequestId([54; 16]),
            row: request.row(),
            after: None,
        };
        folder
            .dispatch_applications(
                &authority,
                owner,
                &apps.encode_for_approved_folder().unwrap(),
                |request| {
                    assert_eq!(request.approved_apps.unwrap().get(&app), Some(&Mode::Edit));
                    Ok(vault_protocol::broker::profiles::Page {
                        entries: Vec::new(),
                        more: false,
                    })
                },
                |frame| {
                    assert!(
                        folder::applications::decode_reply(apps, frame)
                            .unwrap()
                            .is_ok()
                    );
                    Ok::<_, ()>(())
                },
            )
            .unwrap();
        assert_eq!(
            folder.dispatch_app_requirements(&authority, owner, apps.id, apps.row, |reply| {
                assert_eq!(
                    reply,
                    folder::explorer::app_requirements_reply(apps.id, VAULT, SCOPE.collection),
                );
                Ok::<_, ()>(())
            }),
            Ok(Ok(())),
        );
        let stale = folder::Row {
            version: VersionId([99; 16]),
            ..apps.row
        };
        assert_eq!(
            folder.dispatch_app_requirements(
                &authority,
                owner,
                apps.id,
                stale,
                |_| -> Result<(), ()> { panic!("stale row received a collection scope") }
            ),
            Err(folder::Failure::StaleSnapshot),
        );
        let frame = request.encode_for_approved_folder().unwrap();
        assert!(matches!(
            folder::explorer::request_kind(&frame, folder.session()),
            Ok(folder::explorer::RequestKind::Open)
        ));
        let caller = ExecutionIdentity {
            profile: app,
            process_instance: app.0,
            ..owner
        };
        let mut document = None;
        folder
            .dispatch_selection(
                &authority,
                owner,
                &frame,
                |selection| {
                    let pending = authority
                        .begin_document_authentication_from_folder(
                            u64::MAX,
                            intent(
                                caller,
                                credential,
                                vec![resource],
                                vec![Operation::View, Operation::Edit],
                            ),
                            Some(FolderSource {
                                target: selection.source,
                                execution: selection.caller,
                                version: Some(file.version),
                            }),
                        )
                        .unwrap();
                    let target = DocumentTarget {
                        session: pending.session,
                        vault: VAULT,
                        resource,
                    };
                    let opened = Prepared::from_unlocked_folder(
                        Binding {
                            target,
                            directories,
                            collection: SCOPE,
                            envelope: &[],
                            store: Store::open(&path, SCOPE).unwrap(),
                        },
                        selection.unlocked_key.unwrap(),
                        caller,
                        credential,
                        &Name::new(file.name).unwrap(),
                        file.version,
                    )
                    .unwrap()
                    .activate_reader(&authority)
                    .unwrap();
                    let expected: &[u8] = match resource {
                        TEXT => b"initial text",
                        EXTENSIONLESS => b"initial notes",
                        BINARY => &initial_binary,
                        _ => unreachable!(),
                    };
                    opened
                        .open_for_adapter(
                            &authority,
                            caller,
                            file.version,
                            2_000_000,
                            |_| Ok(TestAppInput::default()),
                            |metadata, bytes| {
                                assert_eq!(metadata.name, file.name);
                                assert_eq!(metadata.length, expected.len() as u64);
                                assert!(bytes == expected);
                                Ok(())
                            },
                        )
                        .unwrap();
                    document = Some(opened);
                    Ok(pending.session)
                },
                |frame| {
                    let result = folder::selection::decode_reply(request, frame).unwrap();
                    assert_eq!(result, Ok(()), "Explorer open for {}", file.name);
                    Ok::<_, ()>(())
                },
            )
            .unwrap();
        (caller, document.unwrap())
    };
    let (binary_writer, mut binary) = open(
        nested_owner,
        *credential_a,
        &mut nested,
        BINARY,
        APP_TWO,
        vec![DIRECTORY],
    );
    let (writer_a, mut text_a) = open(*a, *credential_a, folder_a, TEXT, APP_ONE, vec![]);
    let (writer_b, mut text_b) = open(*b, *credential_b, folder_b, TEXT, APP_ONE, vec![]);
    let (notes_writer, mut notes) =
        open(*b, *credential_b, folder_b, EXTENSIONLESS, APP_TWO, vec![]);
    let save = |document: &mut SessionDocument, caller, base, bytes: &[u8]| {
        document.receive_write_back(&authority, caller, base, bytes.len() as u64, bytes)
    };
    let text_v2 = save(&mut text_a, writer_a, FIRST, b"first save").unwrap();
    assert!(matches!(
        save(&mut text_b, writer_b, FIRST, b"stale edit"),
        Err(DocumentError::StaleVersion)
    ));
    let text_v3 = save(&mut text_a, writer_a, text_v2.version, b"second save").unwrap();
    let changed_binary = vec![0xe4; initial_binary.len()];
    let binary_v2 = save(&mut binary, binary_writer, FIRST, &changed_binary).unwrap();
    auth_a.disconnect(&authority);
    let (denied, reply) = list(*a, folder_a, true);
    assert_eq!(
        folder::decode_reply(denied, &reply).unwrap(),
        Err(folder::Failure::AccessDenied)
    );
    assert!(matches!(
        save(&mut text_a, writer_a, text_v3.version, b"late save"),
        Err(DocumentError::Authority(_))
    ));
    assert!(matches!(
        save(&mut binary, binary_writer, binary_v2.version, b"late save"),
        Err(DocumentError::Authority(_))
    ));
    let notes_v2 = save(&mut notes, notes_writer, FIRST, b"other user stays live").unwrap();
    assert_eq!(ledger_a.current(*credential_a).unwrap().counter, 1);
    assert_eq!(ledger_b.current(*credential_b).unwrap().counter, 1);
    auth_b.disconnect(&authority);
    let restarted = Coordinator::new([46; 8], 12, grants);
    assert!(
        restarted
            .authorize_edit(notes_writer, notes.target())
            .is_err()
    );
    let store = Store::open(&path, SCOPE).unwrap();
    let persisted = store.head(&key).unwrap().unwrap();
    assert_eq!(persisted, notes_v2.head);
    let entries = store.read_directory(&key, persisted.root).unwrap();
    let child = entries
        .iter()
        .find_map(|entry| match entry.target {
            Target::Directory(child) => Some(child),
            _ => None,
        })
        .unwrap();
    let binaries = store.read_directory(&key, child).unwrap();
    for (directory, resource, version, expected) in [
        (
            entries.as_slice(),
            TEXT,
            text_v3.version,
            b"second save".as_slice(),
        ),
        (
            entries.as_slice(),
            EXTENSIONLESS,
            notes_v2.version,
            b"other user stays live".as_slice(),
        ),
        (
            binaries.as_slice(),
            BINARY,
            binary_v2.version,
            changed_binary.as_slice(),
        ),
    ] {
        let entry = directory.iter().find(|entry| matches!(entry.target, Target::File {object, version: saved, ..} if object == resource && saved == version)).unwrap();
        let mut bytes = Vec::new();
        store.read_object(&key, &entry.target, &mut bytes).unwrap();
        assert!(bytes == expected);
    }
}
