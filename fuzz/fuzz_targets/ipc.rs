#![no_main]

use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use vault_protocol::{
    Command, PROTOCOL_VERSION, ProfileId, Request, RequestId, ResourceId, SessionId, VaultId,
    VersionId, broker, database, document, folder, prompt, sharing, wire,
};

const ID: RequestId = RequestId([1; 16]);
const SESSION: SessionId = SessionId([2; 16]);
const VAULT: VaultId = VaultId([3; 16]);
const RESOURCE: ResourceId = ResourceId([4; 16]);
const VERSION: VersionId = VersionId([5; 16]);
const RECEIPT: broker::OpenReceipt = broker::OpenReceipt {
    request: ID,
    session: SESSION,
};
const BINDING: prompt::Binding = prompt::Binding {
    id: ID,
    session: SESSION,
    challenge: [6; 32],
};
const READ_OPEN: document::Request<'_> = document::Request {
    id: ID,
    session: SESSION,
    command: document::Command::ReadOpen {
        version: VERSION,
        offset: 0,
        length: 4,
    },
};
const READ_HANDLE: document::reader::Request = document::reader::Request {
    id: ID,
    session: SESSION,
    limit: document::MAX_SNAPSHOT_BYTES,
    report_access: false,
};
const READ_HANDLE_WITH_ACCESS: document::reader::Request = document::reader::Request {
    report_access: true,
    ..READ_HANDLE
};
const BEGIN_LARGE_OPEN: document::Request<'_> = document::Request {
    command: document::Command::BeginOpen {
        limit: document::MAX_SNAPSHOT_BYTES,
    },
    ..READ_OPEN
};
const READ_LARGE_OPEN: document::Request<'_> = document::Request {
    command: document::Command::ReadOpen {
        version: VERSION,
        offset: document::MAX_SNAPSHOT_BYTES - 4,
        length: 4,
    },
    ..READ_OPEN
};
const HISTORY: document::Request<'_> = document::Request {
    id: ID,
    session: SESSION,
    command: document::Command::History {
        after: None,
        include_restore: true,
        include_dates: true,
    },
};
const HISTORY_RESTORE: document::history_restore::Request = document::history_restore::Request {
    id: ID,
    session: SESSION,
    action: document::history_restore::Action::Start {
        retained: VersionId([6; 16]),
        current: VERSION,
    },
};
const HISTORY_PREVIEW: document::history_preview::Request = document::history_preview::Request {
    id: ID,
    session: SESSION,
    retained: VersionId([6; 16]),
    current: VERSION,
    profile: ProfileId([7; 16]),
};
const DELETE_FILE: document::history_restore::Request = document::history_restore::Request {
    action: document::history_restore::Action::Delete { current: VERSION },
    ..HISTORY_RESTORE
};
const DETAILS_ACTIONS: document::Request<'_> = document::Request {
    id: ID,
    session: SESSION,
    command: document::Command::DetailsActions,
};
const REMOVED_HISTORY: document::Request<'_> = document::Request {
    id: ID,
    session: SESSION,
    command: document::Command::RemovedHistory {
        after: None,
        include_restore: true,
        include_dates: true,
    },
};
const BEGIN_SAVE: document::Request<'_> = document::Request {
    id: ID,
    session: SESSION,
    command: document::Command::BeginSave {
        expected: VERSION,
        length: 4,
    },
};
const BEGIN_LARGE_SAVE: document::Request<'_> = document::Request {
    command: document::Command::BeginSave {
        expected: VERSION,
        length: document::MAX_SAVE_UPLOAD_BYTES,
    },
    ..BEGIN_SAVE
};
const LARGE_SAVE_CHUNK: document::Request<'_> = document::Request {
    command: document::Command::SaveChunk {
        transfer: RequestId([7; 16]),
        offset: document::MAX_SAVE_UPLOAD_BYTES - 4,
        bytes: b"data",
    },
    ..BEGIN_SAVE
};
const FOLDER_LIST: folder::Request = folder::Request {
    id: ID,
    session: SESSION,
    after: None,
    include_navigation: true,
    include_child_request: false,
    include_children: false,
    include_dates: false,
};
const FOLDER_CHILDREN: folder::Request = folder::Request {
    include_child_request: true,
    include_children: true,
    ..FOLDER_LIST
};
const FOLDER_SELECTION: folder::selection::Request = folder::selection::Request {
    id: ID,
    session: SESSION,
    snapshot: [11; 16],
    resource: RESOURCE,
    version: VERSION,
    profile: ProfileId([7; 16]),
    mode: broker::Mode::View,
    resume_checkpoint: false,
};
const FOLDER_STATUS_WITH_SAVE: folder::selection::StatusRequest =
    folder::selection::StatusRequest {
        id: ID,
        session: SESSION,
        navigation: RequestId([18; 16]),
        kind: folder::selection::StatusKind::ObserveWithSave,
    };
const MAX_INPUT: usize = 72 * 1024;

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_INPUT {
        return;
    }
    exercise(data);

    // Mutate frames produced by the real encoders so the corpus can reach
    // payload validation without rediscovering the headers and bindings.
    let Some((&selector, edits)) = data.split_first() else {
        return;
    };
    static SEEDS: OnceLock<Vec<Vec<u8>>> = OnceLock::new();
    let seeds = SEEDS.get_or_init(seeds);
    let mut frame = seeds[usize::from(selector) % seeds.len()].clone();
    match selector / seeds.len() as u8 % 3 {
        0 => {
            for &[a, b, c, mask] in edits.as_chunks::<4>().0 {
                let offset = u32::from_le_bytes([a, b, c, 0]) as usize % frame.len();
                frame[offset] ^= mask;
            }
        }
        1 => {
            if let Some(&[a, b, c]) = edits.first_chunk::<3>() {
                let length = u32::from_le_bytes([a, b, c, 0]) as usize;
                frame.truncate(length % (frame.len() + 1));
            }
        }
        _ => frame.extend_from_slice(edits),
    }
    exercise(&frame);
});

fn exercise(frame: &[u8]) {
    let _ = document::initial_request(SESSION, frame);
    let _ = sharing::check_hello(frame);
    let _ = sharing::account::decode_vault_selection(frame);
    if let Ok((vault, purpose)) = sharing::account::decode_vault_request(frame) {
        assert_eq!(
            sharing::account::select_vault_for(vault, purpose).unwrap(),
            frame
        );
    }
    if let Ok(challenge) = sharing::enrollment::StatusChallenge::decode(frame) {
        assert_eq!(challenge.encode().as_slice(), frame);
    }
    if let Ok(offer) = sharing::enrollment::decode_offer(frame) {
        assert_eq!(offer.encode().unwrap(), frame);
    }
    if let Ok(challenge) = sharing::broker_proof::decode_challenge(frame) {
        assert_eq!(sharing::broker_proof::encode_challenge(challenge), frame);
    }
    if let Ok(signature) = sharing::broker_proof::decode_proof(frame) {
        assert_eq!(sharing::broker_proof::encode_proof(signature), frame);
    }
    if let Ok(nonce) = sharing::reader_evidence::decode_challenge(frame) {
        assert_eq!(
            sharing::reader_evidence::encode_challenge(nonce).unwrap(),
            frame
        );
    }
    if let Ok(proof) = sharing::reader_evidence::Proof::decode(frame) {
        assert_eq!(proof.encode().unwrap(), frame);
    }
    let _ = sharing::document::Open::decode(frame);
    if let Ok(snapshot) = sharing::snapshot::Metadata::decode(frame) {
        assert_eq!(snapshot.encode().unwrap(), frame);
    }
    if let Some((header, _)) =
        frame.split_first_chunk::<{ sharing::document::REQUEST_HEADER_BYTES }>()
    {
        let _ = sharing::document::RequestKind::from_header(header);
    }
    let _ = broker::resources::decode_shared_request(frame);
    let _ = sharing::check_reply(frame);
    let _ = sharing::lease::check_request(frame);
    if let Ok(status) = sharing::lease::Status::decode(frame) {
        assert_eq!(status.encode(), frame);
    }
    for message in [
        sharing::account::Message::Initiate,
        sharing::account::Message::Response,
    ] {
        if let Ok(token) = sharing::account::decode(message, frame) {
            assert_eq!(sharing::account::encode(message, token).unwrap(), frame);
        }
    }
    if let Ok(challenge) = sharing::recipient::decode_challenge(frame) {
        assert_eq!(challenge.encode().unwrap(), frame);
    }
    if let Ok(assertion) = sharing::recipient::decode_assertion(frame) {
        assert_eq!(assertion.encode().unwrap(), frame);
    }
    if let Ok(challenge) = sharing::recipient::decode_verified(frame) {
        assert_eq!(sharing::recipient::encode_verified(challenge), frame);
    }
    let _ = folder::decode_request(frame);
    let _ = folder::decode_reply(FOLDER_LIST, frame);
    let _ = folder::decode_reply(FOLDER_CHILDREN, frame);
    let _ = folder::selection::decode_command(frame);
    let _ = folder::selection::decode_status_request(frame);
    if let Ok(reply) = FOLDER_STATUS_WITH_SAVE.decode_reply(frame) {
        let (encoded, used) = FOLDER_STATUS_WITH_SAVE.encode_reply(reply);
        assert_eq!(&encoded[..used], frame);
    }
    let _ = folder::selection::decode_reply(FOLDER_SELECTION, frame);
    let _ = folder::applications::decode_request(frame);
    let _ = folder::applications::decode_reply(
        folder::applications::Request {
            id: ID,
            row: FOLDER_SELECTION.row(),
            after: None,
        },
        frame,
    );
    if let Ok(request) = wire::decode_request(frame) {
        assert_eq!(wire::encode_request(&request).unwrap(), frame);
    }
    if let Ok(request) = database::decode_request(frame) {
        let mut canonical = [0; database::MAX_REQUEST_BYTES];
        let used = database::encode_request(request, &mut canonical).unwrap();
        assert_eq!(&canonical[..used], frame);
    }
    if let Ok(request) = document::decode_request(frame) {
        let mut canonical = vec![0; document::MAX_REQUEST_BYTES];
        let used = document::encode_request(&request, &mut canonical).unwrap();
        assert_eq!(&canonical[..used], frame);
    }
    if let Ok(request) = document::history_restore::decode_request(frame) {
        let mut canonical = [0; document::history_restore::REQUEST_BYTES];
        let used = request.encode(&mut canonical).unwrap();
        assert_eq!(&canonical[..used], frame);
    }
    if let Ok(request) = document::history_preview::decode_request(frame) {
        let mut canonical = [0; document::history_preview::REQUEST_BYTES];
        let used = request.encode(&mut canonical).unwrap();
        assert_eq!(&canonical[..used], frame);
    }
    if let Ok(reply) = document::history_preview::decode_reply(HISTORY_PREVIEW, frame) {
        assert_eq!(
            document::history_preview::encode_reply(reply).as_slice(),
            frame
        );
    }
    let restore_reply = document::history_restore::decode_reply(HISTORY_RESTORE, frame);
    let delete_reply = document::history_restore::decode_reply(DELETE_FILE, frame);
    if let Ok(Ok(broker::restore::State::Committed(version))) = restore_reply {
        assert_eq!(delete_reply.is_ok(), version == VERSION);
    }
    if let Ok(broker::Command::Export { id, command }) = broker::decode_command(frame) {
        assert_eq!(broker::export::encode_request(id, command).unwrap(), frame);
    }
    if let Ok(broker::Command::FileCopy { id, command }) = broker::decode_command(frame) {
        assert_eq!(
            broker::file_copy::encode_request(id, command).unwrap(),
            frame
        );
    }
    if let Ok(reply) = broker::file_copy::decode_reply(ID, frame) {
        assert_eq!(broker::file_copy::encode_reply(ID, reply).as_slice(), frame);
    }
    if let Ok(broker::Command::Recovery { id, command }) = broker::decode_command(frame) {
        let mut canonical = [0; broker::recovery::MAX_REQUEST_BYTES];
        let used = broker::recovery::encode_request(id, command, &mut canonical).unwrap();
        assert_eq!(&canonical[..used], frame);
    }
    let _ = broker::recovery::decode_reply(ID, frame);
    if let Ok(broker::Command::Restore { id, command }) = broker::decode_command(frame) {
        assert_eq!(broker::restore::encode_request(id, command).unwrap(), frame);
    }
    if let Ok(broker::Command::Delete { id, command }) = broker::decode_command(frame) {
        assert_eq!(broker::delete::encode_request(id, command).unwrap(), frame);
    }
    let _ = broker::delete::decode_reply(ID, broker::delete::Request::Status(ID), frame);
    let _ = broker::restore::decode_reply(ID, broker::restore::Request::Status(ID), frame);
    let _ = broker::export::decode_reply(ID, broker::export::Request::Status(ID), frame);
    if let Ok(request) = document::export_request::decode_request(frame) {
        let mut canonical = [0; document::export_request::REQUEST_BYTES];
        let used = request.encode(&mut canonical).unwrap();
        assert_eq!(&canonical[..used], frame);
    }
    let _ = document::export_request::decode_reply(
        document::export_request::Request {
            id: ID,
            session: SESSION,
            action: document::export_request::Action::Status(ID),
        },
        frame,
    );
    let _ = broker::decode_application_open_reply(ID, frame);
    let _ = broker::decode_shared_view_reply(ID, frame);
    let _ = broker::decode_open_status_reply(ID, frame);
    if let Ok(observation) = broker::decode_open_observation(ID, frame) {
        assert_eq!(
            broker::encode_open_observation(ID, observation).as_slice(),
            frame
        );
    }
    let _ = broker::decode_folder_open_reply(ID, frame);
    let _ = broker::decode_migrated_folder_open_reply(ID, frame);
    let _ = broker::decode_migrated_folder_check_reply(ID, frame);
    let _ = broker::import::decode_setup_reply(broker::import::Kind::Folder, ID, frame);
    let _ = broker::decode_cancel_open_reply(ID, frame);
    let _ = broker::profiles::decode_reply(
        ID,
        broker::profiles::Request {
            vault: VAULT,
            resource: RESOURCE,
            after: None,
        },
        frame,
    );
    let _ = broker::resources::decode_reply(
        ID,
        broker::resources::Request {
            vault: VAULT,
            after: None,
        },
        frame,
    );
    let _ = broker::resources::decode_database_reply(
        ID,
        broker::resources::Request {
            vault: VAULT,
            after: None,
        },
        frame,
    );
    let _ = broker::resources::decode_shared_reply(
        ID,
        broker::resources::Request {
            vault: VAULT,
            after: None,
        },
        frame,
    );
    let _ = wire::decode_response(frame);
    let _ = database::decode_reply(ID, frame);
    let _ = document::decode_response(&READ_OPEN, frame);
    let _ = document::reader::decode_request(frame);
    let _ = document::reader::decode_reply(READ_HANDLE, frame);
    let _ = document::reader::decode_reply(READ_HANDLE_WITH_ACCESS, frame);
    let _ = document::decode_response(&BEGIN_LARGE_OPEN, frame);
    let _ = document::decode_response(&READ_LARGE_OPEN, frame);
    let _ = document::decode_response(&HISTORY, frame);
    let _ = document::decode_response(&REMOVED_HISTORY, frame);
    let _ = document::decode_response(&DETAILS_ACTIONS, frame);
    let _ = document::decode_response(&BEGIN_SAVE, frame);
    let _ = document::decode_response(&BEGIN_LARGE_SAVE, frame);
    let _ = document::decode_response(&LARGE_SAVE_CHUNK, frame);
    let _ = prompt::decode_initial_offer(frame);
    let _ = prompt::decode_reply(BINDING, frame);
}

fn seeds() -> Vec<Vec<u8>> {
    let open = broker::Open {
        id: ID,
        vault: VAULT,
        resource: RESOURCE,
        mode: broker::Mode::Edit,
    };
    let mut seeds = vec![
        wire::encode_request(&Request {
            version: PROTOCOL_VERSION,
            id: ID,
            command: Command::SessionStatus { session: SESSION },
        })
        .unwrap(),
        sharing::HELLO.to_vec(),
        sharing::ACCEPTED.to_vec(),
        sharing::UNSUPPORTED.to_vec(),
        sharing::broker_proof::encode_challenge([6; 32]).to_vec(),
        sharing::broker_proof::encode_proof([7; 64]).to_vec(),
        sharing::reader_evidence::encode_challenge([6; 32])
            .unwrap()
            .to_vec(),
        sharing::reader_evidence::Proof {
            claims: sharing::reader_evidence::Claims {
                pins: sharing::reader_evidence::ReaderPins {
                    broker_image: [1; 32],
                    reader_image: [2; 32],
                    publisher: [3; 32],
                },
                presence_ms: 500,
            },
            signature: [7; 64],
        }
        .encode()
        .unwrap()
        .to_vec(),
        sharing::lease::STATUS_REQUEST.to_vec(),
        sharing::lease::Status::Active.encode().to_vec(),
        sharing::lease::Status::Locked.encode().to_vec(),
        sharing::snapshot::REQUEST.to_vec(),
        sharing::snapshot::Metadata {
            version: VERSION,
            length: document::MAX_OPEN_BYTES,
        }
        .encode()
        .unwrap()
        .to_vec(),
        sharing::account::encode(sharing::account::Message::Initiate, b"synthetic request")
            .unwrap(),
        sharing::account::encode(sharing::account::Message::Response, b"synthetic reply").unwrap(),
        sharing::account::select_vault_for(
            VAULT,
            sharing::account::VaultPurpose::InitialEnrollment,
        )
        .unwrap()
        .to_vec(),
        sharing::enrollment::Offer {
            identity: sharing::enrollment::Identity {
                record_id: [1; 16],
                key_id: [2; 16],
            },
            creation: prompt::enrollment::Creation {
                binding: prompt::Binding {
                    id: ID,
                    session: SESSION,
                    challenge: [6; 32],
                },
                vault: VAULT,
                principal: [3; 16],
                purpose: prompt::enrollment::Purpose::Initial,
                verify_for_ms: 60_000,
                user_label: "Recipient",
                vault_label: "Example vault",
                rp_id: "vault.example.invalid",
            },
        }
        .encode()
        .unwrap(),
        sharing::enrollment::StatusChallenge {
            nonce: [1; 32],
            fingerprint: [2; 32],
        }
        .encode()
        .to_vec(),
        sharing::recipient::encode_verified([6; 32]),
        sharing::recipient::Challenge {
            challenge: [6; 32],
            rp_id: "vault.example.invalid",
            credential: &[8; 32],
        }
        .encode()
        .unwrap(),
        sharing::recipient::Assertion {
            credential: &[8; 32],
            authenticator_data: &[9; prompt::MIN_AUTH_DATA_BYTES],
            signature: &[10; 64],
        }
        .encode()
        .unwrap(),
        broker::delete::encode_request(
            ID,
            broker::delete::Request::Start(broker::delete::Start {
                vault: VAULT,
                resource: RESOURCE,
                current: VERSION,
            }),
        )
        .unwrap(),
        broker::restore::encode_request(
            ID,
            broker::restore::Request::Start(broker::restore::Start {
                vault: VAULT,
                resource: RESOURCE,
                retained: VERSION,
                current: vault_protocol::VersionId([20; 16]),
            }),
        )
        .unwrap(),
        broker::restore::encode_reply(ID, Ok(broker::restore::State::Committed(VERSION))).to_vec(),
        broker::restore::encode_reply(
            ID,
            Ok(broker::restore::State::Committed(VersionId([6; 16]))),
        )
        .to_vec(),
        broker::restore::encode_request(
            ID,
            broker::restore::Request::StartDeleted(broker::restore::DeletedStart {
                vault: VAULT,
                resource: RESOURCE,
                retained: VERSION,
                removed: VERSION,
            }),
        )
        .unwrap(),
        broker::recovery::encode_reply(ID, Ok(broker::recovery::State::MaterialRejected)).to_vec(),
        broker::recovery::encode_reply(ID, Ok(broker::recovery::State::ReplacementInterrupted))
            .to_vec(),
        broker::export::encode_request(
            ID,
            broker::export::Request::Start(broker::export::Start {
                vault: VAULT,
                resource: RESOURCE,
                version: VersionId([17; 16]),
                destination: r"D:\Synthetic Workspace\extensionless",
            }),
        )
        .unwrap(),
        broker::export::encode_request(
            ID,
            broker::export::Request::VaultStatus {
                vault: VAULT,
                ticket: ID,
            },
        )
        .unwrap(),
        broker::export::encode_reply(
            ID,
            Ok(broker::export::Receipt {
                ticket: ID,
                state: broker::export::State::Unconfirmed,
            }),
        )
        .to_vec(),
        wire::encode_request(&Request {
            version: PROTOCOL_VERSION,
            id: ID,
            command: Command::SessionStatus { session: SESSION },
        })
        .unwrap(),
        broker::encode_shared_view(broker::SharedView {
            id: ID,
            vault: VAULT,
            resource: RESOURCE,
            profile: ProfileId([5; 16]),
            mode: broker::Mode::View,
        })
        .to_vec(),
        broker::encode_shared_view_reply(broker::Reply {
            id: ID,
            outcome: Ok(SESSION),
        })
        .to_vec(),
        broker::encode_application_open(broker::ApplicationOpen {
            open,
            profile: Some(ProfileId([7; 16])),
            resume_checkpoint: false,
        })
        .to_vec(),
        broker::encode_open_status(ID, RECEIPT).to_vec(),
        broker::encode_observe_open(ID, RECEIPT).to_vec(),
        broker::encode_open_observation(
            ID,
            Ok(broker::OpenObservation {
                state: broker::OpenState::Active,
                last_save: Some(VERSION),
                handoff_resource: None,
                reduced_desktop_protection: false,
                unencrypted_companion_profile: false,
            }),
        )
        .to_vec(),
        broker::encode_cancel_open(ID, RECEIPT).to_vec(),
        broker::encode_open_status_reply(ID, Ok(broker::OpenState::Pending)).to_vec(),
        broker::encode_open_status_reply(ID, Ok(broker::OpenState::CheckingDirectory)).to_vec(),
        broker::encode_cancel_open_reply(ID, Ok(broker::OpenCancellation::Canceled)).to_vec(),
        broker::encode_migrated_folder_check_reply(ID, Ok(())).to_vec(),
        broker::import::encode_setup_reply(
            broker::import::Kind::Folder,
            ID,
            Ok(broker::import::State::FolderStagedVerified),
        )
        .to_vec(),
        FOLDER_LIST.encode().unwrap().to_vec(),
        FOLDER_CHILDREN.encode().unwrap().to_vec(),
        FOLDER_SELECTION.encode().unwrap().to_vec(),
        FOLDER_STATUS_WITH_SAVE.encode().unwrap().to_vec(),
        FOLDER_STATUS_WITH_SAVE
            .encode_reply(Ok(folder::selection::Status {
                state: broker::OpenState::Active,
                last_save: Some(VERSION),
                handoff_resource: None,
                reduced_desktop_protection: false,
                unencrypted_companion_profile: false,
            }))
            .0
            .to_vec(),
        folder::selection::encode_parent(ID, FOLDER_SELECTION.row())
            .unwrap()
            .to_vec(),
        folder::selection::encode_child(ID, FOLDER_SELECTION.row(), "Schedules").unwrap(),
        folder::applications::Request {
            id: ID,
            row: FOLDER_SELECTION.row(),
            after: None,
        }
        .encode()
        .unwrap()
        .to_vec(),
        broker::encode_folder_open(broker::FolderOpen {
            id: ID,
            vault: VAULT,
            profile: Some(ProfileId([7; 16])),
            resources: &[RESOURCE.0, [15; 16]],
        })
        .unwrap(),
        broker::encode_migrated_folder_open(broker::MigratedFolderOpen {
            id: ID,
            vault: VAULT,
            collection: [12; 16],
            profile: None,
            anchor: Some(RESOURCE),
        }),
        broker::profiles::Request {
            vault: VAULT,
            resource: RESOURCE,
            after: None,
        }
        .encode(ID)
        .to_vec(),
        broker::profiles::encode_reply(
            ID,
            Ok(broker::profiles::Page {
                entries: vec![broker::profiles::Entry {
                    profile: ProfileId([7; 16]),
                    label: "Review tool".into(),
                    edit_granted: true,
                    checkpoint_resume: false,
                }],
                more: false,
            }),
        )
        .to_vec(),
        broker::resources::encode_reply(
            ID,
            Ok(broker::resources::Page {
                entries: vec![broker::resources::Entry {
                    resource: RESOURCE,
                    edit_granted: true,
                }],
                more: false,
            }),
        )
        .to_vec(),
    ];
    let mut recovery_status = [0; broker::recovery::MAX_REQUEST_BYTES];
    let used = broker::recovery::encode_request(
        ID,
        broker::recovery::Request::DetailedStatus(ID),
        &mut recovery_status,
    )
    .unwrap();
    seeds.push(recovery_status[..used].to_vec());
    for request in [FOLDER_LIST, FOLDER_CHILDREN] {
        let mut folder_frame = vec![0; folder::MAX_REPLY_BYTES];
        let length = folder::encode_reply(
            request,
            Ok(&folder::Page {
                snapshot: [11; 16],
                more: false,
                can_request_parent: true,
                can_request_child: request.include_child_request,
                children: if request.include_children {
                    vec!["Schedules"]
                } else {
                    Vec::new()
                },
                parents: vec!["Planning"],
                files: vec![
                    folder::File {
                        resource: RESOURCE,
                        version: VERSION,
                        name: "notes",
                        length: 14,
                        created_at: None,
                    },
                    folder::File {
                        resource: ResourceId([15; 16]),
                        version: VERSION,
                        name: "report",
                        length: 60,
                        created_at: None,
                    },
                ],
            }),
            &mut folder_frame,
        )
        .unwrap();
        folder_frame.truncate(length);
        seeds.push(folder_frame);
    }
    let mut folder_offer = vec![0; prompt::folder::MAX_OFFER_BYTES];
    let used = prompt::folder::encode_offer(
        &prompt::folder::Offer {
            binding: BINDING,
            vault: VAULT,
            profile: ProfileId([7; 16]),
            user_label: "Synthetic user",
            application_label: "Protected folder",
            navigation_only: false,
            app_access: false,
            files: [(RESOURCE, "notes"), (ResourceId([15; 16]), "report")]
                .into_iter()
                .map(|(resource, name)| prompt::folder::File { resource, name })
                .collect(),
            verify_for_ms: 1000,
            access_for_ms: 2000,
            rp_id: "vault.example.invalid",
            credential: &[8; 32],
            prf_input: [9; 32],
        },
        &mut folder_offer,
    )
    .unwrap();
    folder_offer.truncate(used);
    seeds.push(folder_offer);
    let mut empty_folder = vec![0; folder::MAX_REPLY_BYTES];
    let used = folder::encode_reply(
        FOLDER_LIST,
        Ok(&folder::Page::empty([20; 16])),
        &mut empty_folder,
    )
    .unwrap();
    seeds.push(empty_folder[..used].to_vec());
    let mut connector = [0; database::MAX_REQUEST_BYTES];
    let length = database::encode_request(
        database::Request {
            id: ID,
            session: SESSION,
            command: database::Command::Put {
                record: database::RecordId(RESOURCE.0),
                expected_revision: 1,
                value: b"test",
            },
        },
        &mut connector,
    )
    .unwrap();
    seeds.push(connector[..length].to_vec());
    let mut docs = vec![0; document::MAX_RESPONSE_BYTES];
    for request in [READ_HANDLE, READ_HANDLE_WITH_ACCESS] {
        let used = request.encode(&mut docs).unwrap();
        seeds.push(docs[..used].to_vec());
        let used = document::reader::encode_reply(
            request,
            Ok(document::reader::Ready {
                version: VERSION,
                length: 32,
                handle: 24,
                name: "sample",
                access: request.report_access.then_some(broker::Mode::Edit),
            }),
            &mut docs,
        )
        .unwrap();
        seeds.push(docs[..used].to_vec());
    }
    for request in [
        READ_OPEN,
        BEGIN_LARGE_OPEN,
        READ_LARGE_OPEN,
        BEGIN_SAVE,
        BEGIN_LARGE_SAVE,
        LARGE_SAVE_CHUNK,
        HISTORY,
        REMOVED_HISTORY,
        DETAILS_ACTIONS,
    ] {
        let length = document::encode_request(&request, &mut docs).unwrap();
        seeds.push(docs[..length].to_vec());
    }
    let length = HISTORY_PREVIEW.encode(&mut docs).unwrap();
    seeds.push(docs[..length].to_vec());
    seeds.push(
        document::history_preview::encode_reply(broker::Reply {
            id: ID,
            outcome: Ok(SessionId([8; 16])),
        })
        .to_vec(),
    );
    for outcome in [
        document::Success::OpenSnapshot {
            version: VERSION,
            editable: false,
            name: "extensionless",
            length: document::MAX_SNAPSHOT_BYTES,
        },
        document::Success::OpenChunk {
            version: VERSION,
            offset: document::MAX_SNAPSHOT_BYTES - 4,
            bytes: b"test",
        },
        document::Success::SaveProgress {
            transfer: RequestId([7; 16]),
            received: document::MAX_SAVE_UPLOAD_BYTES,
        },
    ] {
        let used = document::encode_response(
            &document::Response {
                id: ID,
                outcome: Ok(outcome),
            },
            &mut docs,
        )
        .unwrap();
        seeds.push(docs[..used].to_vec());
    }
    for request in [
        HISTORY_RESTORE,
        document::history_restore::Request {
            action: document::history_restore::Action::StartDeleted {
                retained: VERSION,
                removed: VERSION,
            },
            ..HISTORY_RESTORE
        },
        DELETE_FILE,
    ] {
        let length = request.encode(&mut docs).unwrap();
        seeds.push(docs[..length].to_vec());
    }
    let used = document::encode_response(
        &document::Response {
            id: ID,
            outcome: Ok(document::Success::Described {
                version: VERSION,
                length: 12,
                components: vec!["Reports", "archive"],
                can_delete: true,
            }),
        },
        &mut docs,
    )
    .unwrap();
    seeds.push(docs[..used].to_vec());
    let used = document::encode_response(
        &document::Response {
            id: ID,
            outcome: Ok(document::Success::HistoryPage {
                current: VERSION,
                next: Some([21; 16]),
                can_restore: true,
                versions: vec![document::HistoryVersion {
                    version: vault_protocol::VersionId([22; 16]),
                    length: 12,
                }],
                dates: None,
            }),
        },
        &mut docs,
    )
    .unwrap();
    seeds.push(docs[..used].to_vec());
    let full_frame = vec![42; document::MAX_CONTENT_BYTES];
    let length = document::encode_request(
        &document::Request {
            id: ID,
            session: SESSION,
            command: document::Command::Save {
                expected: VERSION,
                bytes: &full_frame,
            },
        },
        &mut docs,
    )
    .unwrap();
    seeds.push(docs[..length].to_vec());
    let length = document::encode_response(
        &document::Response {
            id: ID,
            outcome: Ok(document::Success::OpenChunk {
                version: VERSION,
                offset: 0,
                bytes: b"test",
            }),
        },
        &mut docs,
    )
    .unwrap();
    seeds.push(docs[..length].to_vec());
    let length = document::encode_response(
        &document::Response {
            id: ID,
            outcome: Ok(document::Success::SaveProgress {
                transfer: RequestId([10; 16]),
                received: 4,
            }),
        },
        &mut docs,
    )
    .unwrap();
    seeds.push(docs[..length].to_vec());
    let mut prompt = [0; prompt::MAX_OFFER_BYTES];
    let length = prompt::encode_offer(
        &prompt::Offer {
            binding: BINDING,
            scope: prompt::Scope {
                vault: VAULT,
                resource: RESOURCE,
                profile: ProfileId([7; 16]),
                mode: broker::Mode::View,
                user_label: "Synthetic user",
                application_label: "Synthetic editor",
                resource_label: "Synthetic resource",
                workspace_name: Some("Synthetic app input"),
                verify_for_ms: 500,
                access_for_ms: 1_000,
            },
            rp_id: "vault.example.invalid",
            credential: &[8; 32],
            prf_input: [9; 32],
        },
        &mut prompt,
    )
    .unwrap();
    seeds.push(prompt[..length].to_vec());
    let mut export = [0; prompt::export::MAX_OFFER_BYTES];
    let length = prompt::export::encode_offer(
        &prompt::export::Offer {
            binding: BINDING,
            scope: prompt::export::Scope {
                vault: VAULT,
                resource: RESOURCE,
                version: VERSION,
                profile: ProfileId([7; 16]),
                destination: [8; 16],
                user_label: "Synthetic user",
                application_label: "Mexasafe",
                document_label: "Synthetic document",
                destination_label: r"C:\Synthetic Workspace\document",
                verify_for_ms: 500,
            },
            rp_id: "vault.example.invalid",
            credential: &[9; 32],
            prf_input: [10; 32],
        },
        &mut export,
    )
    .unwrap();
    seeds.push(export[..length].to_vec());
    use prompt::document_change::{self, Action};
    let base = VersionId([12; 16]);
    let mut change = [0; document_change::MAX_OFFER_BYTES];
    for action in [
        Action::Restore {
            retained: VERSION,
            current: base,
        },
        Action::Delete { current: base },
        Action::RestoreDeleted {
            retained: VERSION,
            removed: base,
        },
    ] {
        let length = document_change::encode_offer(
            &document_change::Offer {
                binding: BINDING,
                scope: document_change::Scope {
                    vault: VAULT,
                    resource: RESOURCE,
                    profile: ProfileId([7; 16]),
                    action,
                    user_label: "Synthetic user",
                    application_label: "Mexasafe",
                    document_label: "Synthetic document",
                    verify_for_ms: 500,
                },
                rp_id: "vault.example.invalid",
                credential: &[9; 32],
                prf_input: [10; 32],
            },
            &mut change,
        )
        .unwrap();
        seeds.push(change[..length].to_vec());
    }
    let mut reply = vec![0; prompt::MAX_REPLY_BYTES];
    let length = prompt::encode_reply(
        BINDING,
        prompt::Reply::Assertion(prompt::Assertion {
            credential: &[8; 32],
            authenticator_data: &[9; prompt::MIN_AUTH_DATA_BYTES],
            signature: &[10; 64],
            prf: &[11; 32],
        }),
        &mut reply,
    )
    .unwrap();
    seeds.push(reply[..length].to_vec());
    seeds
}
