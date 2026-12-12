use std::{sync::mpsc, thread, time::Duration};

use vault_core::policy::{Grant, PrincipalId};
use vault_protocol::{
    Command, ErrorCode, Operation, PROTOCOL_VERSION, ProfileId, Request, RequestId, ResourceId,
    SessionId, VaultId, broker, wire,
};

#[test]
fn resource_grants_page_is_scoped_and_uses_current_policy() {
    use vault_protocol::broker::resources::{PAGE_LIMIT, Request};

    let principal = PrincipalId([21; 16]);
    let vault = VaultId([22; 16]);
    let resource = |n| ResourceId([n; 16]);
    let view = Grant {
        principal,
        vault,
        resources: (1..=19).rev().map(resource).chain([resource(4)]).collect(),
        operations: vec![Operation::View],
    };
    let grants = vec![
        view.clone(),
        Grant {
            resources: vec![resource(9), resource(24)],
            operations: vec![Operation::Edit],
            ..view.clone()
        },
        Grant {
            principal: PrincipalId([23; 16]),
            resources: vec![resource(25)],
            ..view.clone()
        },
        Grant {
            vault: VaultId([24; 16]),
            resources: vec![resource(26)],
            ..view
        },
    ];
    let authority = Coordinator::new([1; 8], 1, grants);
    let request = Request { vault, after: None };
    let first = authority.resource_grants(principal, request).unwrap();
    assert!(first.more);
    assert_eq!(first.entries.len(), PAGE_LIMIT);
    assert_eq!(
        first
            .entries
            .iter()
            .filter(|record| record.edit_granted)
            .map(|record| record.resource)
            .collect::<Vec<_>>(),
        [resource(9)]
    );
    let tail = authority
        .resource_grants(
            principal,
            Request {
                after: first.entries.last().map(|entry| entry.resource),
                ..request
            },
        )
        .unwrap();
    assert!(!tail.more);
    assert_eq!(
        tail.entries
            .iter()
            .map(|entry| entry.resource)
            .collect::<Vec<_>>(),
        [resource(17), resource(18), resource(19)]
    );
    authority.replace_policy(Vec::new()).unwrap();
    assert!(
        authority
            .resource_grants(principal, request)
            .unwrap()
            .entries
            .is_empty()
    );
    authority.shutdown().unwrap();
    assert!(matches!(
        authority.resource_grants(principal, request),
        Err(Error::Unavailable)
    ));
}

#[test]
fn metadata_resource_discovery_is_independent_and_never_advertises_edit_access() {
    use vault_protocol::broker::resources::{PAGE_LIMIT, Request};
    let principal = PrincipalId([4; 16]);
    let vault = VaultId([5; 16]);
    let resource = |n| ResourceId([n; 16]);
    let metadata = Grant {
        principal,
        vault,
        resources: (1..=17).rev().map(resource).chain([resource(4)]).collect(),
        operations: vec![Operation::BrowseMetadata],
    };
    let view = Grant {
        resources: vec![resource(1), resource(23)],
        operations: vec![Operation::View, Operation::Edit],
        ..metadata.clone()
    };
    let authority = Coordinator::new(
        [3; 8],
        1,
        vec![
            metadata.clone(),
            view.clone(),
            Grant {
                principal: PrincipalId([6; 16]),
                resources: vec![resource(24)],
                ..metadata.clone()
            },
            Grant {
                vault: VaultId([7; 16]),
                resources: vec![resource(25)],
                ..metadata
            },
        ],
    );
    let request = Request { vault, after: None };
    let first = authority
        .metadata_resource_grants(principal, request)
        .unwrap();
    assert!(first.more);
    assert_eq!(first.entries.len(), PAGE_LIMIT);
    assert_eq!(first.entries[0].resource, resource(1));
    assert!(first.entries.iter().all(|entry| !entry.edit_granted));
    let tail = authority
        .metadata_resource_grants(
            principal,
            Request {
                after: first.entries.last().map(|entry| entry.resource),
                ..request
            },
        )
        .unwrap();
    assert!(!tail.more);
    assert_eq!(
        tail.entries,
        [broker::resources::Entry {
            resource: resource(17),
            edit_granted: false
        }]
    );
    authority.replace_policy(vec![view]).unwrap();
    assert!(
        authority
            .metadata_resource_grants(principal, request)
            .unwrap()
            .entries
            .is_empty()
    );
    assert_eq!(
        authority
            .resource_grants(principal, request)
            .unwrap()
            .entries
            .len(),
        2
    );
}
use vault_service::{
    coordinator::{
        ApprovalIntent, AuthenticationAttempt, AuthenticationEvidence, Coordinator, EditTarget,
        Error, PublishError,
    },
    sessions::{Denied, ExecutionIdentity, PresenceProfile, RevokeReason},
};

fn fixture() -> (Coordinator, ApprovalIntent) {
    let principal = PrincipalId([1; 16]);
    let vault = VaultId([2; 16]);
    let resource = ResourceId([3; 16]);
    let grants = vec![Grant {
        principal,
        vault,
        resources: vec![resource],
        operations: vec![Operation::Edit],
    }];
    let coordinator = Coordinator::new([4; 8], 2, grants);
    let approval = ApprovalIntent {
        execution: ExecutionIdentity {
            principal,
            logon: 5,
            windows_session: 12,
            process_instance: [6; 16],
            profile: ProfileId([7; 16]),
        },
        vault,
        resources: vec![resource],
        operations: vec![Operation::Edit],
        credential: [8; 16],
        presence_profile: PresenceProfile::ConnectionMonitored,
        expires_at: u64::MAX,
    };
    (coordinator, approval)
}

fn begin(coordinator: &Coordinator, intent: &ApprovalIntent) -> AuthenticationAttempt {
    coordinator
        .begin_authentication(u64::MAX, intent.clone())
        .unwrap()
}

fn evidence(attempt: AuthenticationAttempt, intent: &ApprovalIntent) -> AuthenticationEvidence {
    AuthenticationEvidence {
        challenge: attempt.challenge,
        credential: intent.credential,
        execution: intent.execution,
        presence_profile: intent.presence_profile,
        presence_valid_until: u64::MAX,
    }
}

fn activate(coordinator: &Coordinator, a: &ApprovalIntent) -> EditTarget {
    let attempt = begin(coordinator, a);
    let session = attempt.session;
    coordinator.activate(session, evidence(attempt, a)).unwrap();
    EditTarget {
        session,
        vault: a.vault,
        resource: a.resources[0],
    }
}

#[test]
fn managed_local_open_keeps_directory_grants_bound_to_its_execution_and_lifetime() {
    let (_, mut intent) = fixture();
    let resource = intent.resources[0];
    let direct_grant = Grant {
        principal: intent.execution.principal,
        vault: intent.vault,
        resources: vec![resource],
        operations: vec![Operation::Edit],
    };
    let direct_authority = Coordinator::new([4; 8], 4, vec![direct_grant.clone()]);
    let direct = activate(&direct_authority, &intent);
    intent.operations = vec![Operation::View];
    let deadline = direct_authority.now() + 60_000;
    let observed = direct_authority
        .begin_managed_document_observation(intent.execution, deadline)
        .unwrap()
        .complete(vec![Grant {
            operations: vec![Operation::View],
            ..direct_grant
        }])
        .unwrap();
    let mut wrong = intent.clone();
    wrong.execution.process_instance = [90; 16];
    assert!(matches!(
        direct_authority.begin_managed_document_authentication(deadline, wrong, &observed),
        Err(Error::Denied(Denied::WrongCaller))
    ));
    let mut edit = intent.clone();
    edit.operations.push(Operation::Edit);
    assert!(matches!(
        direct_authority.begin_managed_document_authentication(deadline, edit, &observed),
        Err(Error::Denied(Denied::PolicyDenied))
    ));
    let active = direct_authority
        .begin_managed_document_authentication(deadline, intent.clone(), &observed)
        .unwrap();
    direct_authority
        .activate(active.session, evidence(active, &intent))
        .unwrap();
    let target = EditTarget {
        session: active.session,
        ..direct
    };
    let reply = || {
        wire::decode_response(
            &direct_authority
                .dispatch_frame(
                    intent.execution,
                    &wire::encode_request(&Request {
                        version: PROTOCOL_VERSION,
                        id: RequestId([92; 16]),
                        command: Command::CheckAccess {
                            session: active.session,
                            vault: intent.vault,
                            resource,
                            operation: Operation::View,
                        },
                    })
                    .unwrap(),
                )
                .unwrap(),
        )
        .unwrap()
        .outcome
    };
    assert!(reply().is_ok());
    assert!(
        direct_authority
            .authorize_view(intent.execution, target)
            .is_ok()
    );
    let pending = direct_authority
        .begin_managed_document_authentication(deadline, intent.clone(), &observed)
        .unwrap();
    let canceled = direct_authority
        .watch_approval(pending, intent.execution)
        .unwrap();

    let _refresh = direct_authority
        .begin_managed_document_observation(intent.execution, deadline)
        .unwrap();
    assert!(
        direct_authority
            .authorize_view(intent.execution, target)
            .is_err()
    );
    assert!(reply().is_err());
    assert!(
        direct_authority
            .activate(pending.session, evidence(pending, &intent))
            .is_err()
    );
    assert!(
        direct_authority
            .validate_worker_attachment(pending.session, intent.execution)
            .is_err()
    );
    assert!(
        direct_authority
            .authorize_edit(intent.execution, direct)
            .is_ok()
    );
    assert!(
        direct_authority
            .pending_cleanup()
            .unwrap()
            .contains(&(active.session, RevokeReason::PolicyChanged))
    );
    assert_eq!(
        canceled.wait_timeout(Duration::ZERO),
        Ok(RevokeReason::PolicyChanged)
    );
}

#[test]
fn broker_open_keeps_the_requested_file_and_requires_both_edit_permissions() {
    let (authority, original) = fixture();
    let resource = original.resources[0];
    let request = broker::Open {
        id: RequestId([9; 16]),
        vault: original.vault,
        resource,
        mode: broker::Mode::Edit,
    };
    let intent = |request| {
        ApprovalIntent::for_editor(
            broker::decode_open(&broker::encode_open(request)).unwrap(),
            original.execution,
            original.credential,
            original.presence_profile,
            original.expires_at,
        )
    };
    assert_eq!(
        authority.begin_authentication(u64::MAX, intent(request)),
        Err(Error::Denied(Denied::PolicyDenied))
    );
    authority
        .replace_policy(vec![Grant {
            principal: original.execution.principal,
            vault: original.vault,
            resources: vec![resource],
            operations: vec![Operation::View],
        }])
        .unwrap();
    assert_eq!(
        authority.begin_authentication(u64::MAX, intent(request)),
        Err(Error::Denied(Denied::PolicyDenied))
    );
    let view = broker::Open {
        mode: broker::Mode::View,
        ..request
    };
    let wrong = broker::Open {
        resource: ResourceId([10; 16]),
        ..view
    };
    assert_eq!(
        authority.begin_authentication(u64::MAX, intent(wrong)),
        Err(Error::Denied(Denied::PolicyDenied))
    );
    let attempt = authority
        .begin_authentication(u64::MAX, intent(view))
        .unwrap();
    assert!(
        authority
            .authorize_view(
                original.execution,
                EditTarget {
                    session: attempt.session,
                    resource,
                    vault: original.vault,
                }
            )
            .is_err()
    );
}

#[test]
fn approval_cancellation_is_scoped_and_survives_session_cleanup() {
    let (authority, approval) = fixture();
    let first = begin(&authority, &approval);
    let mut unrelated = approval.clone();
    unrelated.execution.windows_session += 1;
    let second = begin(&authority, &unrelated);
    assert!(matches!(
        authority.watch_approval(first, unrelated.execution),
        Err(Error::Denied(Denied::WrongCaller))
    ));
    let mut wrong_challenge = first;
    wrong_challenge.challenge[0] ^= 1;
    assert!(matches!(
        authority.watch_approval(wrong_challenge, approval.execution),
        Err(Error::Denied(Denied::InvalidApproval))
    ));
    let observer = authority.watch_approval(first, approval.execution).unwrap();
    let other = authority
        .watch_approval(second, unrelated.execution)
        .unwrap();
    assert!(matches!(
        authority.watch_approval(first, approval.execution),
        Err(Error::Denied(Denied::InvalidTransition))
    ));

    authority
        .revoke_for_lifecycle(
            Some(approval.execution.windows_session),
            RevokeReason::WorkstationLocked,
        )
        .unwrap();
    authority.finish_cleanup(first.session).unwrap();
    assert_eq!(
        observer.wait_timeout(Duration::ZERO),
        Ok(RevokeReason::WorkstationLocked)
    );
    assert_eq!(
        other.wait_timeout(Duration::ZERO),
        Err(mpsc::RecvTimeoutError::Timeout)
    );
    authority.shutdown().unwrap();
    assert_eq!(
        other.wait_timeout(Duration::ZERO),
        Ok(RevokeReason::ServiceStopped)
    );
}

#[test]
fn activation_closes_approval_observers_and_reports_verification_failure() {
    let (authority, approval) = fixture();
    let first = begin(&authority, &approval);
    let second = begin(&authority, &approval);
    let finished = authority.watch_approval(first, approval.execution).unwrap();
    let failed = authority
        .watch_approval(second, approval.execution)
        .unwrap();
    authority
        .activate(first.session, evidence(first, &approval))
        .unwrap();
    assert_eq!(
        finished.wait_timeout(Duration::ZERO),
        Err(mpsc::RecvTimeoutError::Disconnected)
    );
    let mut stale = evidence(second, &approval);
    stale.challenge = first.challenge;
    assert!(authority.activate(second.session, stale).is_err());
    assert_eq!(
        failed.wait_timeout(Duration::ZERO),
        Ok(RevokeReason::VerificationFailed)
    );
}

#[test]
fn canceled_approval_cannot_activate_and_cleanup_releases_capacity() {
    let (coordinator, approval) = fixture();
    let pending = begin(&coordinator, &approval);
    let second = begin(&coordinator, &approval);
    assert_eq!(
        coordinator.begin_authentication(u64::MAX, approval.clone()),
        Err(Error::Capacity)
    );
    coordinator
        .revoke(pending.session, RevokeReason::KeyRemoved)
        .unwrap();
    assert_eq!(
        coordinator.activate(pending.session, evidence(pending, &approval)),
        Err(Error::Denied(Denied::InvalidTransition))
    );
    assert_eq!(
        coordinator.pending_cleanup().unwrap(),
        vec![(pending.session, RevokeReason::KeyRemoved)]
    );
    coordinator.finish_cleanup(pending.session).unwrap();
    let third = begin(&coordinator, &approval);
    assert_ne!(third.session, pending.session);
    assert_ne!(third.session, second.session);
    assert_eq!(
        coordinator.activate(pending.session, evidence(pending, &approval)),
        Err(Error::UnknownSession)
    );
}

#[test]
fn revocation_before_publication_cancels_only_the_affected_session() {
    let (coordinator, approval) = fixture();
    let first = activate(&coordinator, &approval);
    let second = activate(&coordinator, &approval);
    assert_ne!(first.session, second.session);
    let access = |session: SessionId| {
        let frame = wire::encode_request(&Request {
            version: PROTOCOL_VERSION,
            id: RequestId([9; 16]),
            command: Command::CheckAccess {
                session,
                vault: first.vault,
                resource: first.resource,
                operation: Operation::Edit,
            },
        })
        .unwrap();
        let response = coordinator
            .dispatch_frame(approval.execution, &frame)
            .unwrap();
        wire::decode_response(&response).unwrap().outcome
    };
    assert!(access(first.session).is_ok());
    coordinator
        .revoke(first.session, RevokeReason::KeyRemoved)
        .unwrap();
    assert_eq!(access(first.session), Err(ErrorCode::AccessDenied));
    assert_eq!(
        coordinator
            .publish_edit::<(), ()>(approval.execution, first, |_| panic!("revoked commit ran")),
        Err(PublishError::Authority(Error::Denied(Denied::Inactive)))
    );
    assert_eq!(
        coordinator.publish_edit(approval.execution, second, |_| Ok::<_, ()>(42)),
        Ok(42)
    );
}

#[test]
fn concurrent_revocation_cannot_return_before_in_progress_publication_finishes() {
    let (coordinator, approval) = fixture();
    let target = activate(&coordinator, &approval);
    let (entered_tx, entered_rx) = mpsc::channel();
    let (attempted_tx, attempted_rx) = mpsc::channel();
    let (events_tx, events_rx) = mpsc::channel();

    thread::scope(|scope| {
        let publication_events = events_tx.clone();
        let coordinator = &coordinator;
        scope.spawn(move || {
            coordinator
                .publish_edit(approval.execution, target, |_| {
                    entered_tx.send(()).unwrap();
                    attempted_rx.recv().unwrap();
                    publication_events.send("published").unwrap();
                    Ok::<_, ()>(())
                })
                .unwrap();
        });
        scope.spawn(move || {
            entered_rx.recv().unwrap();
            attempted_tx.send(()).unwrap();
            coordinator
                .revoke(target.session, RevokeReason::KeyRemoved)
                .unwrap();
            events_tx.send("revoked").unwrap();
        });
    });
    assert_eq!(
        events_rx.into_iter().collect::<Vec<_>>(),
        ["published", "revoked"]
    );
    assert_eq!(
        coordinator
            .publish_edit::<(), ()>(approval.execution, target, |_| panic!("revoked commit ran")),
        Err(PublishError::Authority(Error::Denied(Denied::Inactive)))
    );
}

#[test]
fn policy_replacement_revokes_active_and_pending_authority() {
    let (coordinator, approval) = fixture();
    let active = activate(&coordinator, &approval);
    let pending = begin(&coordinator, &approval);
    coordinator.replace_policy(vec![]).unwrap();
    assert_eq!(
        coordinator.activate(pending.session, evidence(pending, &approval)),
        Err(Error::Denied(Denied::InvalidTransition))
    );
    assert_eq!(
        coordinator.pending_cleanup().unwrap(),
        vec![
            (active.session, RevokeReason::PolicyChanged),
            (pending.session, RevokeReason::PolicyChanged)
        ]
    );
    assert_eq!(
        coordinator.publish_edit::<(), ()>(approval.execution, active, |_| panic!(
            "stale policy commit ran"
        )),
        Err(PublishError::Authority(Error::Denied(Denied::Inactive)))
    );
}

#[test]
fn revocation_discards_a_prepared_root_without_publishing_it() {
    use std::fs;
    use vault_core::storage::{
        envelope::{CollectionIdentity, CollectionKey},
        manifest::{Entry, ManifestId, Name},
        object::VersionId,
        sqlite::Store,
    };

    struct Scratch(std::path::PathBuf);
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    let (coordinator, approval) = fixture();
    let target = activate(&coordinator, &approval);
    let key = CollectionKey::generate(CollectionIdentity {
        vault: target.vault,
        collection: [21; 16],
        key_id: [22; 16],
    })
    .unwrap();
    let path = std::env::temp_dir().join(format!("mexasafe-coordinator-{}", std::process::id()));
    fs::create_dir(&path).unwrap();
    let root = Scratch(path);
    let db = root.0.join("vault.db");
    let mut store = Store::create(&db, key.identity()).unwrap();
    let initial = ManifestId {
        directory: [23; 16],
        revision: [1; 16],
    };
    let next = ManifestId {
        revision: [2; 16],
        ..initial
    };
    store.stage_directory(&key, initial, &[]).unwrap();
    let prepared = store.prepare(&key, None, initial).unwrap();
    let first = store.publish(prepared).unwrap();
    let file = store
        .stage_object(
            &key,
            target.resource,
            VersionId([24; 16]),
            4,
            b"edit".as_slice(),
        )
        .unwrap();
    store
        .stage_directory(
            &key,
            next,
            &[Entry {
                name: Name::new("synthetic.txt").unwrap(),
                target: file,
            }],
        )
        .unwrap();
    let pending = store.prepare(&key, Some(first), next).unwrap();

    coordinator
        .revoke(target.session, RevokeReason::KeyRemoved)
        .unwrap();
    let result =
        coordinator.publish_edit(approval.execution, target, move |_| store.publish(pending));
    assert!(matches!(
        result,
        Err(PublishError::Authority(Error::Denied(Denied::Inactive)))
    ));
    assert_eq!(
        Store::open(&db, key.identity())
            .unwrap()
            .head(&key)
            .unwrap(),
        Some(first)
    );
}

#[test]
fn initial_challenge_is_bound_to_one_approved_attempt() {
    let (coordinator, intent) = fixture();
    let first = begin(&coordinator, &intent);
    let second = begin(&coordinator, &intent);
    assert_ne!(first.challenge, second.challenge);
    coordinator
        .activate(first.session, evidence(first, &intent))
        .unwrap();
    assert_eq!(
        coordinator.activate(first.session, evidence(first, &intent)),
        Err(Error::Denied(Denied::InvalidTransition))
    );
    assert_eq!(
        coordinator.activate(second.session, evidence(first, &intent)),
        Err(Error::Denied(Denied::InvalidApproval))
    );
    assert_eq!(
        coordinator.activate(second.session, evidence(second, &intent)),
        Err(Error::Denied(Denied::InvalidTransition))
    );
    assert_eq!(
        coordinator.pending_cleanup().unwrap(),
        vec![(second.session, RevokeReason::VerificationFailed)]
    );
}

#[test]
fn retained_restore_requires_exact_single_use_authority_and_keeps_prior_versions() {
    use std::{fs, io};
    use vault_core::storage::{
        envelope::{CollectionIdentity, CollectionKey},
        manifest::{Entry, ManifestId, Name},
        object::VersionId,
        sqlite::Store,
    };
    use vault_service::{
        coordinator::RestoreScope,
        documents::{
            DocumentError,
            restore::{Request, restore_existing},
        },
    };

    struct Scratch(std::path::PathBuf);
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    let (_, mut intent) = fixture();
    let scope = RestoreScope {
        vault: intent.vault,
        resource: intent.resources[0],
        retained: VersionId([32; 16]),
        current: VersionId([33; 16]),
    };
    let grant = Grant {
        principal: intent.execution.principal,
        vault: scope.vault,
        resources: intent.resources.clone(),
        operations: vec![Operation::Edit],
    };
    let edit_only = Coordinator::new([20; 8], 1, vec![grant.clone()]);
    let authority = Coordinator::new(
        [21; 8],
        8,
        vec![Grant {
            operations: vec![Operation::Edit, Operation::Restore],
            ..grant
        }],
    );
    let editor = activate(&authority, &intent);
    intent.operations = vec![Operation::Restore];
    assert!(
        edit_only
            .begin_restore_authentication(u64::MAX, intent.clone(), scope)
            .is_err()
    );
    let start = |scope| {
        let attempt = authority
            .begin_restore_authentication(u64::MAX, intent.clone(), scope)
            .unwrap();
        authority
            .activate(attempt.session, evidence(attempt, &intent))
            .unwrap();
        attempt.session
    };

    let mut nonce = [0; 16];
    getrandom::fill(&mut nonce).unwrap();
    let scratch = Scratch(std::env::temp_dir().join(format!(
        "mexasafe-restore-{:032x}",
        u128::from_le_bytes(nonce)
    )));
    fs::create_dir(&scratch.0).unwrap();
    let path = scratch.0.join("vault.db");
    let key = CollectionKey::generate(CollectionIdentity {
        vault: scope.vault,
        collection: [22; 16],
        key_id: [23; 16],
    })
    .unwrap();
    let mut store = Store::create(&path, key.identity()).unwrap();
    let earlier = vec![0xc1; vault_core::storage::object::CHUNK_BYTES + 37];
    for (index, (version, bytes)) in [
        (scope.retained, earlier.as_slice()),
        (scope.current, b"current".as_slice()),
    ]
    .into_iter()
    .enumerate()
    {
        let root = ManifestId {
            directory: [24; 16],
            revision: [index as u8 + 1; 16],
        };
        let file = store
            .stage_object(&key, scope.resource, version, bytes.len() as u64, bytes)
            .unwrap();
        store
            .stage_directory(
                &key,
                root,
                &[Entry {
                    name: Name::new("opaque").unwrap(),
                    target: file,
                }],
            )
            .unwrap();
        let prepared = store
            .prepare(&key, store.head(&key).unwrap(), root)
            .unwrap();
        store.publish(prepared).unwrap();
    }
    let base = store.head(&key).unwrap();
    let request = Request {
        session: editor.session,
        scope,
        directories: &[],
    };
    assert!(matches!(
        restore_existing(
            &authority,
            &mut store,
            &key,
            intent.execution,
            request,
            || Ok(())
        ),
        Err(DocumentError::Authority(_))
    ));
    let stale = RestoreScope {
        current: VersionId([34; 16]),
        ..scope
    };
    let request = Request {
        session: start(stale),
        scope: stale,
        directories: &[],
    };
    assert!(matches!(
        restore_existing(
            &authority,
            &mut store,
            &key,
            intent.execution,
            request,
            || Ok(())
        ),
        Err(DocumentError::StaleVersion)
    ));

    let session = start(scope);
    assert!(authority.begin_renewal(session, u64::MAX).is_err());
    let request = Request {
        session,
        scope: RestoreScope {
            retained: VersionId([35; 16]),
            ..scope
        },
        directories: &[],
    };
    assert!(matches!(
        restore_existing(
            &authority,
            &mut store,
            &key,
            intent.execution,
            request,
            || Ok(())
        ),
        Err(DocumentError::Authority(_))
    ));
    let request = || Request {
        session,
        scope,
        directories: &[],
    };
    let mut checks = 0;
    assert!(
        restore_existing(
            &authority,
            &mut store,
            &key,
            intent.execution,
            request(),
            || {
                checks += 1;
                if checks == 4 {
                    return Err(io::ErrorKind::Interrupted.into());
                }
                Ok(())
            }
        )
        .is_err()
    );
    assert_eq!(store.head(&key).unwrap(), base);
    assert!(matches!(
        restore_existing(
            &authority,
            &mut store,
            &key,
            intent.execution,
            request(),
            || Ok(())
        ),
        Err(DocumentError::Authority(_))
    ));

    let session = start(scope);
    let request = || Request {
        session,
        scope,
        directories: &[],
    };
    let mut checks = 0;
    assert!(matches!(
        restore_existing(
            &authority,
            &mut store,
            &key,
            intent.execution,
            request(),
            || {
                checks += 1;
                if checks == 6 {
                    authority.revoke(session, RevokeReason::KeyRemoved).unwrap();
                }
                Ok(())
            }
        ),
        Err(DocumentError::Authority(_))
    ));
    assert!(checks >= 6, "restore ended before revocation was exercised");
    assert_eq!(store.head(&key).unwrap(), base);

    let session = start(scope);
    let request = || Request {
        session,
        scope,
        directories: &[],
    };
    let saved = restore_existing(
        &authority,
        &mut store,
        &key,
        intent.execution,
        request(),
        || Ok(()),
    )
    .unwrap();
    assert_ne!(saved.version, scope.current);
    assert_ne!(saved.version, scope.retained);
    assert!(matches!(
        restore_existing(
            &authority,
            &mut store,
            &key,
            intent.execution,
            request(),
            || Ok(())
        ),
        Err(DocumentError::Authority(_))
    ));
    for (sequence, bytes) in [
        (1, earlier.as_slice()),
        (2, b"current".as_slice()),
        (3, earlier.as_slice()),
    ] {
        let head = store.head_at(&key, sequence).unwrap();
        let entries = store.read_directory(&key, head.root).unwrap();
        let mut opened = Vec::new();
        store
            .read_object(&key, &entries[0].target, &mut opened)
            .unwrap();
        assert_eq!(opened, bytes);
    }
}

#[test]
fn deleted_file_can_be_restored_only_under_exact_authority() {
    use std::fs;
    use vault_core::storage::{
        envelope::{CollectionIdentity, CollectionKey},
        manifest::{Entry, ManifestId, Name, Target},
        sqlite::Store,
    };
    use vault_protocol::VersionId;
    use vault_service::{
        coordinator::{DeleteScope, DeletedRestoreScope},
        documents::{
            DocumentError,
            delete::{Request, delete_current},
            restore::{DeletedRequest, restore_deleted},
        },
    };

    struct Scratch(std::path::PathBuf);
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    let (edit_only, edit) = fixture();
    let caller = edit.execution;
    let scope = DeleteScope {
        vault: edit.vault,
        resource: edit.resources[0],
        current: VersionId([54; 16]),
    };
    let neighbor = ResourceId([55; 16]);
    let delete = ApprovalIntent {
        operations: vec![Operation::Delete],
        ..edit.clone()
    };
    assert!(
        edit_only
            .begin_delete_authentication(u64::MAX, delete.clone(), scope)
            .is_err()
    );
    let authority = Coordinator::new(
        [56; 8],
        16,
        vec![
            Grant {
                principal: caller.principal,
                vault: edit.vault,
                resources: vec![scope.resource],
                operations: vec![Operation::Edit, Operation::Delete, Operation::Restore],
            },
            Grant {
                principal: caller.principal,
                vault: edit.vault,
                resources: vec![neighbor],
                operations: vec![Operation::Edit],
            },
        ],
    );
    assert!(
        authority
            .begin_authentication(u64::MAX, delete.clone())
            .is_err()
    );
    let editor = activate(&authority, &edit);
    let pending = begin(&authority, &edit);
    let unrelated = activate(
        &authority,
        &ApprovalIntent {
            resources: vec![neighbor],
            ..edit
        },
    );
    let start = |scope| {
        let attempt = authority
            .begin_delete_authentication(u64::MAX, delete.clone(), scope)
            .unwrap();
        authority
            .activate(attempt.session, evidence(attempt, &delete))
            .unwrap();
        attempt.session
    };

    let mut nonce = [0; 16];
    getrandom::fill(&mut nonce).unwrap();
    let scratch = Scratch(std::env::temp_dir().join(format!(
        "mexasafe-delete-{:032x}",
        u128::from_le_bytes(nonce)
    )));
    fs::create_dir(&scratch.0).unwrap();
    let path = scratch.0.join("vault.db");
    let key = CollectionKey::generate(CollectionIdentity {
        vault: scope.vault,
        collection: [57; 16],
        key_id: [58; 16],
    })
    .unwrap();
    let mut store = Store::create(&path, key.identity()).unwrap();
    let original_file = store
        .stage_object(&key, scope.resource, scope.current, 4, &b"file"[..])
        .unwrap();
    let neighbor_file = store
        .stage_object(&key, neighbor, VersionId([59; 16]), 4, &b"stay"[..])
        .unwrap();
    let root = ManifestId {
        directory: [60; 16],
        revision: [61; 16],
    };
    let earlier_version = VersionId([69; 16]);
    let earlier_root = ManifestId {
        revision: [70; 16],
        ..root
    };
    let earlier_file = store
        .stage_object(&key, scope.resource, earlier_version, 4, &b"past"[..])
        .unwrap();
    store
        .stage_directory(
            &key,
            earlier_root,
            &[Entry {
                name: Name::new("earlier-name").unwrap(),
                target: earlier_file,
            }],
        )
        .unwrap();
    let prepared = store.prepare(&key, None, earlier_root).unwrap();
    let earlier_head = store.publish(prepared).unwrap();
    store
        .stage_directory(
            &key,
            root,
            &[
                Entry {
                    name: Name::new("file").unwrap(),
                    target: original_file,
                },
                Entry {
                    name: Name::new("neighbor").unwrap(),
                    target: neighbor_file,
                },
            ],
        )
        .unwrap();
    let prepared = store.prepare(&key, Some(earlier_head), root).unwrap();
    let before = store.publish(prepared).unwrap();

    let request = |session, scope| Request {
        session,
        scope,
        directories: &[],
    };
    let stale = DeleteScope {
        current: VersionId([62; 16]),
        ..scope
    };
    assert!(matches!(
        delete_current(
            &authority,
            &mut store,
            &key,
            caller,
            request(editor.session, scope),
            || Ok(())
        ),
        Err(DocumentError::Authority(_))
    ));
    assert!(matches!(
        delete_current(
            &authority,
            &mut store,
            &key,
            caller,
            request(start(stale), stale),
            || Ok(())
        ),
        Err(DocumentError::StaleVersion)
    ));
    let session = start(scope);
    assert!(authority.begin_renewal(session, u64::MAX).is_err());
    assert!(matches!(
        delete_current(
            &authority,
            &mut store,
            &key,
            caller,
            request(session, stale),
            || Ok(())
        ),
        Err(DocumentError::Authority(_))
    ));
    let mut checks = 0;
    assert!(matches!(
        delete_current(
            &authority,
            &mut store,
            &key,
            caller,
            request(session, scope),
            || {
                checks += 1;
                if checks == 2 {
                    authority.revoke(session, RevokeReason::KeyRemoved).unwrap();
                }
                Ok(())
            }
        ),
        Err(DocumentError::Authority(_))
    ));
    assert_eq!(store.head(&key).unwrap(), Some(before));
    assert!(
        authority
            .pending_cleanup()
            .unwrap()
            .iter()
            .all(|(id, _)| *id != editor.session)
    );

    let session = start(scope);
    let after = delete_current(
        &authority,
        &mut store,
        &key,
        caller,
        request(session, scope),
        || Ok(()),
    )
    .unwrap();
    let remaining = store.read_directory(&key, after.root).unwrap();
    assert!(
        matches!(remaining.as_slice(), [Entry { target: Target::File { object, .. }, .. }] if *object == neighbor)
    );
    assert_eq!(store.previous_head(&key, after).unwrap(), Some(before));
    let retained = store.read_directory(&key, before.root).unwrap();
    let mut opened = Vec::new();
    store
        .read_object(&key, &retained[0].target, &mut opened)
        .unwrap();
    assert_eq!(opened, b"file");
    assert!(matches!(
        delete_current(
            &authority,
            &mut store,
            &key,
            caller,
            request(session, scope),
            || Ok(())
        ),
        Err(DocumentError::Authority(_))
    ));
    let cleanup = authority.pending_cleanup().unwrap();
    assert!(cleanup.contains(&(session, RevokeReason::DeleteConsumed)));
    assert!(cleanup.contains(&(editor.session, RevokeReason::DocumentRemoved)));
    assert!(cleanup.contains(&(pending.session, RevokeReason::DocumentRemoved)));
    assert!(cleanup.iter().all(|(id, _)| *id != unrelated.session));

    let restore = ApprovalIntent {
        operations: vec![Operation::Restore],
        ..delete
    };
    let recovery = DeletedRestoreScope {
        vault: scope.vault,
        resource: scope.resource,
        removed: scope.current,
        retained: earlier_version,
    };
    let start_restore = |scope| {
        let attempt = authority
            .begin_deleted_restore_authentication(u64::MAX, restore.clone(), scope)
            .unwrap();
        authority
            .activate(attempt.session, evidence(attempt, &restore))
            .unwrap();
        attempt.session
    };
    let name = Name::new("file").unwrap();
    let restore_file = |store: &mut Store, session, scope| {
        restore_deleted(
            &authority,
            store,
            &key,
            caller,
            DeletedRequest {
                session,
                scope,
                directories: &[],
                name: &name,
            },
            || Ok(()),
        )
    };
    let stale = DeletedRestoreScope {
        removed: VersionId([63; 16]),
        ..recovery
    };
    assert!(matches!(
        restore_file(&mut store, start_restore(stale), stale),
        Err(DocumentError::StaleVersion)
    ));
    let session = start_restore(recovery);
    let other = DeletedRestoreScope {
        retained: VersionId([64; 16]),
        ..recovery
    };
    assert!(matches!(
        restore_file(&mut store, session, other),
        Err(DocumentError::Authority(_))
    ));
    assert_eq!(store.head(&key).unwrap(), Some(after));

    let mut occupied = remaining;
    occupied.insert(
        0,
        Entry {
            name: Name::new("FILE").unwrap(),
            target: store
                .stage_object(
                    &key,
                    ResourceId([65; 16]),
                    VersionId([66; 16]),
                    5,
                    &b"other"[..],
                )
                .unwrap(),
        },
    );
    let occupied_root = ManifestId {
        revision: [67; 16],
        ..root
    };
    store
        .stage_directory(&key, occupied_root, &occupied)
        .unwrap();
    let prepared = store.prepare(&key, Some(after), occupied_root).unwrap();
    let occupied_head = store.publish(prepared).unwrap();
    assert!(matches!(
        restore_file(&mut store, session, recovery),
        Err(DocumentError::InvalidLocation)
    ));
    assert_eq!(store.head(&key).unwrap(), Some(occupied_head));
    let cleared_root = ManifestId {
        revision: [68; 16],
        ..root
    };
    store
        .stage_directory(&key, cleared_root, &occupied[1..])
        .unwrap();
    let prepared = store
        .prepare(&key, Some(occupied_head), cleared_root)
        .unwrap();
    let cleared_head = store.publish(prepared).unwrap();
    let session = start_restore(recovery);
    let restored = restore_file(&mut store, session, recovery).unwrap();
    assert_ne!(restored.version, recovery.removed);
    assert_ne!(restored.version, recovery.retained);
    assert_eq!(
        store.previous_head(&key, restored.head).unwrap(),
        Some(cleared_head)
    );
    let entries = store.read_directory(&key, restored.head.root).unwrap();
    assert_eq!(entries[0].name.as_str(), "file");
    assert!(
        matches!(entries[0].target, Target::File { object, version, .. }
        if object == scope.resource && version == restored.version)
    );
    let mut opened = Vec::new();
    store
        .read_object(&key, &entries[0].target, &mut opened)
        .unwrap();
    assert_eq!(opened, b"past");
    assert!(matches!(
        restore_file(&mut store, session, recovery),
        Err(DocumentError::Authority(_))
    ));
    assert!(matches!(
        restore_file(&mut store, start_restore(recovery), recovery),
        Err(DocumentError::StaleVersion)
    ));
    assert_eq!(store.head(&key).unwrap(), Some(restored.head));
}

#[test]
fn initial_approval_requires_the_intended_restricted_execution_and_current_scope() {
    let (coordinator, intent) = fixture();
    let mut denied = intent.clone();
    denied.resources.push(ResourceId([89; 16]));
    assert_eq!(
        coordinator.begin_authentication(u64::MAX, denied),
        Err(Error::Denied(Denied::PolicyDenied))
    );
    let mut sensitive = intent.clone();
    sensitive.operations = vec![Operation::Export];
    assert_eq!(
        coordinator.begin_authentication(u64::MAX, sensitive),
        Err(Error::Denied(Denied::InvalidApproval))
    );
    let attempt = begin(&coordinator, &intent);
    let mut wrong = evidence(attempt, &intent);
    wrong.execution.process_instance = [90; 16];
    assert_eq!(
        coordinator.activate(attempt.session, wrong),
        Err(Error::Denied(Denied::InvalidApproval))
    );
}

#[test]
fn renewed_authority_requires_a_fresh_hardware_challenge() {
    use vault_service::coordinator::RenewalEvidence;

    let (coordinator, intent) = fixture();
    let target = activate(&coordinator, &intent);
    let id = target.session;
    let first = coordinator.begin_renewal(id, u64::MAX).unwrap();
    let verified = |challenge| RenewalEvidence {
        challenge,
        credential: intent.credential,
        execution: intent.execution,
        expires_at: u64::MAX,
        presence_valid_until: u64::MAX,
    };
    coordinator
        .complete_renewal(id, first, verified(first.challenge))
        .unwrap();
    let second = coordinator.begin_renewal(id, u64::MAX).unwrap();
    assert_ne!(first.challenge, second.challenge);
    assert_eq!(
        coordinator.complete_renewal(id, first, verified(first.challenge)),
        Err(Error::Denied(Denied::InvalidTransition))
    );
    assert_eq!(
        coordinator.complete_renewal(id, second, verified(first.challenge)),
        Err(Error::Denied(Denied::InvalidApproval))
    );
    assert_eq!(
        coordinator.pending_cleanup().unwrap(),
        vec![(id, RevokeReason::VerificationFailed)]
    );
}

#[test]
fn service_stop_revokes_live_and_pending_sessions_and_blocks_new_work() {
    let (coordinator, intent) = fixture();
    let active = activate(&coordinator, &intent);
    let pending = begin(&coordinator, &intent);
    coordinator.shutdown().unwrap();
    coordinator.shutdown().unwrap();

    assert_eq!(
        coordinator.begin_authentication(u64::MAX, intent.clone()),
        Err(Error::Unavailable)
    );
    assert_eq!(
        coordinator.activate(pending.session, evidence(pending, &intent)),
        Err(Error::Denied(Denied::InvalidTransition))
    );
    let status = wire::encode_request(&Request {
        version: PROTOCOL_VERSION,
        id: RequestId([79; 16]),
        command: Command::Status,
    })
    .unwrap();
    assert_eq!(
        coordinator.dispatch_frame(intent.execution, &status),
        Err(Error::Unavailable)
    );
    assert_eq!(
        coordinator.publish_edit::<(), ()>(intent.execution, active, |_| panic!(
            "stopped service published"
        )),
        Err(PublishError::Authority(Error::Denied(Denied::Inactive)))
    );
    assert_eq!(
        coordinator.pending_cleanup().unwrap(),
        vec![
            (active.session, RevokeReason::ServiceStopped),
            (pending.session, RevokeReason::ServiceStopped),
        ]
    );
}

#[test]
fn windows_lifecycle_event_revokes_only_its_session_until_a_global_event() {
    let (coordinator, intent) = fixture();
    let mut other = intent.clone();
    // Deliberately use the same synthetic logon LUID. Session routing uses
    // the separate Windows session ID supplied by the native token.
    other.execution.windows_session += 1;
    let pending = begin(&coordinator, &intent);
    let active = activate(&coordinator, &other);

    coordinator
        .revoke_for_lifecycle(
            Some(intent.execution.windows_session),
            RevokeReason::WorkstationLocked,
        )
        .unwrap();
    assert_eq!(
        coordinator.activate(pending.session, evidence(pending, &intent)),
        Err(Error::Denied(Denied::InvalidTransition))
    );
    assert_eq!(
        coordinator.publish_edit(other.execution, active, |_| Ok::<_, ()>(())),
        Ok(())
    );
    assert_eq!(
        coordinator.pending_cleanup().unwrap(),
        vec![(pending.session, RevokeReason::WorkstationLocked)]
    );

    coordinator
        .revoke_for_lifecycle(None, RevokeReason::Sleep)
        .unwrap();
    assert_eq!(
        coordinator.publish_edit::<(), ()>(other.execution, active, |_| panic!(
            "suspended service published"
        )),
        Err(PublishError::Authority(Error::Denied(Denied::Inactive)))
    );
    assert_eq!(
        coordinator.pending_cleanup().unwrap(),
        vec![
            (pending.session, RevokeReason::WorkstationLocked),
            (active.session, RevokeReason::Sleep),
        ]
    );
}

#[test]
fn worker_attachment_requires_a_current_pending_execution() {
    let (coordinator, intent) = fixture();
    let attempt = begin(&coordinator, &intent);
    let mut other = intent.execution;
    other.process_instance = [80; 16];
    assert_eq!(
        coordinator.validate_worker_attachment(attempt.session, other),
        Err(Error::Denied(Denied::WrongCaller))
    );
    assert_eq!(
        coordinator.validate_worker_attachment(attempt.session, intent.execution),
        Ok(())
    );
    coordinator
        .activate(attempt.session, evidence(attempt, &intent))
        .unwrap();
    assert_eq!(
        coordinator.validate_worker_attachment(attempt.session, intent.execution),
        Err(Error::Denied(Denied::InvalidTransition))
    );

    let another = begin(&coordinator, &intent);
    coordinator
        .revoke(another.session, RevokeReason::KeyRemoved)
        .unwrap();
    assert_eq!(
        coordinator.validate_worker_attachment(another.session, intent.execution),
        Err(Error::Denied(Denied::InvalidTransition))
    );
}

#[test]
fn editor_status_reports_only_its_bound_current_session() {
    let (coordinator, intent) = fixture();
    let attempt = begin(&coordinator, &intent);
    let status = |identity, session| {
        let id = RequestId([99; 16]);
        let frame = wire::encode_request(&Request {
            version: PROTOCOL_VERSION,
            id,
            command: Command::SessionStatus { session },
        })
        .unwrap();
        let message = coordinator.dispatch_frame(identity, &frame).unwrap();
        let response = wire::decode_response(&message).unwrap();
        assert_eq!(response.id, id);
        response.outcome
    };
    let mut other = intent.execution;
    other.process_instance = [23; 16];
    assert_eq!(
        status(intent.execution, attempt.session),
        Ok(vault_protocol::Success::AwaitingApproval)
    );
    assert_eq!(status(other, attempt.session), Err(ErrorCode::AccessDenied));
    coordinator
        .activate(attempt.session, evidence(attempt, &intent))
        .unwrap();
    assert_eq!(
        status(intent.execution, attempt.session),
        Ok(vault_protocol::Success::SessionActive)
    );
    assert_eq!(status(other, attempt.session), Err(ErrorCode::AccessDenied));
    coordinator
        .revoke(attempt.session, RevokeReason::KeyRemoved)
        .unwrap();
    assert_eq!(
        status(intent.execution, attempt.session),
        Err(ErrorCode::AccessDenied)
    );
    assert_eq!(
        status(intent.execution, SessionId([89; 16])),
        Err(ErrorCode::AccessDenied)
    );
}

mod document_saves {
    use super::*;
    use std::{
        fs,
        io::{self, Read, Write},
        path::PathBuf,
    };
    use vault_core::storage::{
        envelope::{CollectionIdentity, CollectionKey},
        manifest::{Entry, ManifestId, Name, Target},
        object::VersionId,
        sqlite::{Head, Store},
    };
    use vault_service::documents::{
        DocumentError, EditRequest, OpenError, SaveError, ViewRequest,
        endpoint::{AdapterStage, SessionDocument},
        open_current, save_existing,
    };

    #[derive(Default)]
    struct MemoryAdapterStage(Vec<u8>);

    impl Write for MemoryAdapterStage {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0.write(bytes)
        }

        fn flush(&mut self) -> io::Result<()> {
            self.0.flush()
        }
    }

    impl AdapterStage for MemoryAdapterStage {
        type Ready = Vec<u8>;

        fn finish(self) -> io::Result<Self::Ready> {
            Ok(self.0)
        }
    }

    #[test]
    fn explicit_export_checks_version_and_destination_and_delivers_once() {
        use vault_service::{
            coordinator::ExportScope,
            documents::{ExportRequest, endpoint::SessionDocument, export_current},
        };

        let (authority, mut intent) = fixture();
        let caller = intent.execution;
        let scope = ExportScope {
            vault: intent.vault,
            resource: intent.resources[0],
            version: OLD,
            destination: [7; 16],
        };
        intent.operations = vec![Operation::Export];
        assert!(matches!(
            authority.begin_export_authentication(u64::MAX, intent.clone(), scope),
            Err(Error::Denied(Denied::PolicyDenied))
        ));
        authority
            .replace_policy(vec![Grant {
                principal: caller.principal,
                vault: intent.vault,
                resources: intent.resources.clone(),
                operations: vec![Operation::View, Operation::Edit, Operation::Export],
            }])
            .unwrap();
        assert!(
            authority
                .begin_authentication(u64::MAX, intent.clone())
                .is_err()
        );
        let activate_export = |scope| {
            let attempt = authority
                .begin_export_authentication(u64::MAX, intent.clone(), scope)
                .unwrap();
            authority
                .activate(attempt.session, evidence(attempt, &intent))
                .unwrap();
            attempt.session
        };
        let session = activate_export(scope);
        let target = EditTarget {
            session,
            vault: scope.vault,
            resource: scope.resource,
        };
        assert!(authority.authorize_view(caller, target).is_err());
        assert!(authority.authorize_edit(caller, target).is_err());
        assert!(authority.begin_renewal(session, u64::MAX).is_err());
        let bytes = b"\xff\0\xfe\x80";
        let (_temp, store, key, _) = seed_with_content(target, "extensionless", bytes);
        let directories = [FOLDER.directory];
        let request = |session, scope| ExportRequest {
            session,
            scope,
            directories: &directories,
            byte_limit: bytes.len(),
        };
        let denied = |caller, session, scope| {
            assert!(matches!(
                export_current::<(), ()>(
                    &authority,
                    &store,
                    &key,
                    caller,
                    request(session, scope),
                    |_| panic!("unauthorized delivery")
                ),
                Err(OpenError::Document(DocumentError::Authority(_)))
            ));
        };
        let wrong = ExecutionIdentity {
            process_instance: [99; 16],
            ..caller
        };
        denied(wrong, session, scope);
        denied(
            caller,
            session,
            ExportScope {
                destination: [8; 16],
                ..scope
            },
        );
        let stale = ExportScope {
            version: VersionId([9; 16]),
            ..scope
        };
        let stale_session = activate_export(stale);
        assert!(matches!(
            export_current::<(), ()>(
                &authority,
                &store,
                &key,
                caller,
                request(stale_session, stale),
                |_| panic!("stale delivery")
            ),
            Err(OpenError::Document(DocumentError::StaleVersion))
        ));
        authority
            .revoke(stale_session, RevokeReason::KeyRemoved)
            .unwrap();
        denied(caller, stale_session, stale);

        export_current(
            &authority,
            &store,
            &key,
            caller,
            request(session, scope),
            |data| {
                assert_eq!(data, bytes);
                Ok::<_, ()>(())
            },
        )
        .unwrap();
        denied(caller, session, scope);
        assert!(
            authority
                .pending_cleanup()
                .unwrap()
                .contains(&(session, RevokeReason::ExportConsumed))
        );
        authority.finish_cleanup(stale_session).unwrap();
        let failed = activate_export(scope);
        assert!(matches!(
            export_current(
                &authority,
                &store,
                &key,
                caller,
                request(failed, scope),
                |_| Err::<(), _>("destination error")
            ),
            Err(OpenError::Delivery("destination error"))
        ));
        denied(caller, failed, scope);
        authority.finish_cleanup(failed).unwrap();

        struct Stage<'a>(&'a std::cell::Cell<bool>, Vec<u8>);
        impl std::io::Write for Stage<'_> {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.1.write(bytes)
            }
            fn flush(&mut self) -> std::io::Result<()> {
                self.1.flush()
            }
        }
        impl Drop for Stage<'_> {
            fn drop(&mut self) {
                self.0.set(true);
            }
        }
        let staged = activate_export(scope);
        let dropped = std::cell::Cell::new(false);
        let document = SessionDocument::new(
            EditTarget {
                session: staged,
                ..target
            },
            directories.to_vec(),
            store,
            key,
        );
        assert!(matches!(
            document.export::<_, (), ()>(
                &authority,
                caller,
                scope,
                || Ok(Stage(&dropped, Vec::new())),
                |stage| {
                    assert_eq!(stage.1, bytes);
                    authority.revoke(staged, RevokeReason::KeyRemoved).unwrap();
                    Ok(())
                },
                |_| panic!("revoked stage must not be published"),
            ),
            Err(OpenError::Document(DocumentError::Authority(_)))
        ));
        assert!(dropped.get());
        authority.finish_cleanup(staged).unwrap();

        let large_session = activate_export(scope);
        let large_target = EditTarget {
            session: large_session,
            ..target
        };
        let large = vec![0xff; vault_protocol::document::MAX_OPEN_BYTES as usize + 1];
        let (_temp, store, key, _) = seed_with_content(large_target, "extensionless", &large);
        let document = SessionDocument::new(large_target, directories.to_vec(), store, key);
        document
            .export(
                &authority,
                caller,
                scope,
                || Ok::<_, ()>(Vec::new()),
                |_| Ok(()),
                |stage| {
                    assert_eq!(stage, &large);
                    Ok(())
                },
            )
            .unwrap();

        authority.finish_cleanup(large_session).unwrap();
        let damaged_session = activate_export(scope);
        let damaged_target = EditTarget {
            session: damaged_session,
            ..target
        };
        let (temp, store, key, _) = seed_with_content(damaged_target, "extensionless", &large);
        let raw = rusqlite::Connection::open(temp.0.join("vault.db")).unwrap();
        assert_eq!(raw.execute(
            "UPDATE object_parts SET body=zeroblob(16) WHERE pos=(SELECT max(pos) FROM object_parts)",
            [],
        ).unwrap(), 1);
        dropped.set(false);
        let document = SessionDocument::new(damaged_target, directories.to_vec(), store, key);
        assert!(matches!(
            document.export::<_, (), ()>(
                &authority,
                caller,
                scope,
                || Ok(Stage(&dropped, Vec::new())),
                |_| panic!("damaged stage must not be finalized"),
                |_| panic!("damaged stage must not be published"),
            ),
            Err(OpenError::Document(DocumentError::Storage(_)))
        ));
        assert!(dropped.get());
    }

    const OLD: VersionId = VersionId([41; 16]);
    const FOLDER: ManifestId = ManifestId {
        directory: [42; 16],
        revision: [43; 16],
    };
    const SIBLING: ManifestId = ManifestId {
        directory: [44; 16],
        revision: [45; 16],
    };

    struct Scratch(PathBuf);

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn seed(target: EditTarget) -> (Scratch, Store, CollectionKey, Head) {
        seed_with_content(target, "document", b"old")
    }

    fn seed_with_content(
        target: EditTarget,
        name: &str,
        content: &[u8],
    ) -> (Scratch, Store, CollectionKey, Head) {
        let mut nonce = [0; 16];
        getrandom::fill(&mut nonce).unwrap();
        let path =
            std::env::temp_dir().join(format!("mexasafe-save-{:032x}", u128::from_le_bytes(nonce)));
        fs::create_dir(&path).unwrap();
        let temp = Scratch(path);
        let identity = CollectionIdentity {
            vault: target.vault,
            collection: [46; 16],
            key_id: [47; 16],
        };
        let key = CollectionKey::generate(identity).unwrap();
        let mut store = Store::create(&temp.0.join("vault.db"), identity).unwrap();
        let file = store
            .stage_object(&key, target.resource, OLD, content.len() as u64, content)
            .unwrap();
        store
            .stage_directory(
                &key,
                FOLDER,
                &[Entry {
                    name: Name::new(name).unwrap(),
                    target: file,
                }],
            )
            .unwrap();
        store.stage_directory(&key, SIBLING, &[]).unwrap();
        let root = ManifestId {
            directory: [48; 16],
            revision: [49; 16],
        };
        store
            .stage_directory(
                &key,
                root,
                &[
                    Entry {
                        name: Name::new("folder").unwrap(),
                        target: Target::Directory(FOLDER),
                    },
                    Entry {
                        name: Name::new("sibling").unwrap(),
                        target: Target::Directory(SIBLING),
                    },
                ],
            )
            .unwrap();
        let prepared = store.prepare(&key, None, root).unwrap();
        let head = store.publish(prepared).unwrap();
        (temp, store, key, head)
    }

    fn read_version(store: &Store, key: &CollectionKey, head: Head) -> (VersionId, Vec<u8>) {
        let root = store.read_directory(key, head.root).unwrap();
        assert_eq!(root[1].name.as_str(), "sibling");
        assert!(matches!(root[1].target, Target::Directory(id) if id == SIBLING));
        let Target::Directory(directory) = root[0].target else {
            panic!("missing directory")
        };
        assert_eq!(directory.directory, FOLDER.directory);
        let leaf = store.read_directory(key, directory).unwrap();
        assert_eq!(leaf[0].name.as_str(), "document");
        let Target::File { version, .. } = leaf[0].target else {
            panic!("missing file")
        };
        let mut bytes = Vec::new();
        store.read_object(key, &leaf[0].target, &mut bytes).unwrap();
        (version, bytes)
    }

    #[test]
    fn folder_metadata_delivers_only_the_approved_rows_from_one_manifest() {
        use vault_service::{coordinator::FolderMetadataTarget, documents::browse_folder};

        let (authority, mut intent) = fixture();
        let first = intent.resources[0];
        let second = ResourceId([4; 16]);
        let hidden = ResourceId([5; 16]);
        intent.resources.push(second);
        intent.operations = vec![Operation::BrowseMetadata];
        authority
            .replace_policy(vec![Grant {
                principal: intent.execution.principal,
                vault: intent.vault,
                resources: vec![first, second, hidden],
                operations: intent.operations.clone(),
            }])
            .unwrap();
        let attempt = authority
            .begin_folder_metadata_authentication(u64::MAX, intent.clone())
            .unwrap();
        authority
            .activate(attempt.session, evidence(attempt, &intent))
            .unwrap();
        let (_scratch, mut store, key, old) = seed(EditTarget {
            session: attempt.session,
            vault: intent.vault,
            resource: first,
        });
        let mut entries = store.read_directory(&key, FOLDER).unwrap();
        for (name, object, contents) in [
            ("alternate", second, &b"test"[..]),
            ("hidden", hidden, &b"x"[..]),
        ] {
            entries.push(Entry {
                name: Name::new(name).unwrap(),
                target: store
                    .stage_object(&key, object, OLD, contents.len() as u64, contents)
                    .unwrap(),
            });
        }
        entries.sort_by(|left, right| left.name.as_str().cmp(right.name.as_str()));
        let folder = ManifestId {
            revision: [51; 16],
            ..FOLDER
        };
        store.stage_directory(&key, folder, &entries).unwrap();
        let mut root_entries = store.read_directory(&key, old.root).unwrap();
        root_entries[0].target = Target::Directory(folder);
        let root = ManifestId {
            revision: [52; 16],
            ..old.root
        };
        store.stage_directory(&key, root, &root_entries).unwrap();
        let prepared = store.prepare(&key, Some(old), root).unwrap();
        store.publish(prepared).unwrap();

        let target = FolderMetadataTarget {
            session: attempt.session,
            vault: intent.vault,
            resources: &intent.resources,
        };
        let call = |target, path: &[[u8; 16]]| {
            browse_folder(
                &authority,
                &store,
                &key,
                intent.execution,
                target,
                path,
                |details| {
                    assert_eq!(details.components, ["folder"]);
                    let rows: Vec<_> = details
                        .files
                        .iter()
                        .map(|file| (file.name, file.resource, file.length, file.version))
                        .collect();
                    assert_eq!(
                        rows,
                        [("alternate", second, 4, OLD), ("document", first, 3, OLD)]
                    );
                },
            )
        };
        call(target, &[FOLDER.directory]).unwrap();
        assert!(matches!(
            call(target, &[SIBLING.directory]),
            Err(DocumentError::MissingDocument)
        ));
        let substituted = [first, hidden];
        assert!(matches!(
            call(
                FolderMetadataTarget {
                    resources: &substituted,
                    ..target
                },
                &[FOLDER.directory]
            ),
            Err(DocumentError::Authority(_))
        ));
        authority
            .revoke(attempt.session, RevokeReason::KeyRemoved)
            .unwrap();
        assert!(matches!(
            call(target, &[FOLDER.directory]),
            Err(DocumentError::Authority(_))
        ));
    }

    #[test]
    fn metadata_lock_requires_the_bound_process_and_ends_the_session() {
        let (authority, mut intent) = fixture();
        intent.operations = vec![Operation::BrowseMetadata];
        authority
            .replace_policy(vec![Grant {
                principal: intent.execution.principal,
                vault: intent.vault,
                resources: intent.resources.clone(),
                operations: intent.operations.clone(),
            }])
            .unwrap();
        let attempt = authority
            .begin_folder_metadata_authentication(u64::MAX, intent.clone())
            .unwrap();
        authority
            .activate(attempt.session, evidence(attempt, &intent))
            .unwrap();
        let call = |caller, id, command| {
            let frame = wire::encode_request(&Request {
                version: PROTOCOL_VERSION,
                id: RequestId([id; 16]),
                command,
            })
            .unwrap();
            let reply = authority.dispatch_frame(caller, &frame).unwrap();
            wire::decode_response(&reply).unwrap().outcome
        };
        let status = Command::SessionStatus {
            session: attempt.session,
        };
        let lock = Command::Lock {
            session: attempt.session,
        };
        assert_eq!(
            call(intent.execution, 1, status.clone()),
            Ok(vault_protocol::Success::SessionActive)
        );
        let outsider = ExecutionIdentity {
            process_instance: [99; 16],
            ..intent.execution
        };
        assert_eq!(
            call(outsider, 2, lock.clone()),
            Err(ErrorCode::AccessDenied)
        );
        assert_eq!(
            call(intent.execution, 3, lock),
            Ok(vault_protocol::Success::RevocationStarted)
        );
        assert_eq!(
            call(intent.execution, 4, status),
            Err(ErrorCode::AccessDenied)
        );
        assert_eq!(
            authority.pending_cleanup().unwrap(),
            [(attempt.session, RevokeReason::UserLocked)]
        );
    }

    #[test]
    fn folder_launcher_handoff_revalidates_the_selected_row_and_revokes_metadata() {
        use vault_protocol::folder::selection::Handoff;
        check_folder_launcher_handoff(Handoff::Import, RevokeReason::FolderImportRequested);
        check_folder_launcher_handoff(Handoff::AppReview, RevokeReason::FolderAppReviewRequested);
        check_folder_launcher_handoff(
            Handoff::ManageVault,
            RevokeReason::FolderManagementRequested,
        );
    }

    fn check_folder_launcher_handoff(
        kind: vault_protocol::folder::selection::Handoff,
        reason: RevokeReason,
    ) {
        use vault_protocol::folder as protocol;
        use vault_service::documents::folder::SessionFolder;

        let (authority, mut intent) = fixture();
        let resource = intent.resources[0];
        intent.operations = vec![Operation::BrowseMetadata];
        authority
            .replace_policy(vec![Grant {
                principal: intent.execution.principal,
                vault: intent.vault,
                resources: intent.resources.clone(),
                operations: intent.operations.clone(),
            }])
            .unwrap();
        let attempt = authority
            .begin_folder_metadata_authentication(u64::MAX, intent.clone())
            .unwrap();
        authority
            .activate(attempt.session, evidence(attempt, &intent))
            .unwrap();
        let (_scratch, store, key, _) = seed(EditTarget {
            session: attempt.session,
            vault: intent.vault,
            resource,
        });
        let mut worker = SessionFolder::new(
            attempt.session,
            intent.vault,
            vec![resource],
            vec![FOLDER.directory],
            store,
            key,
        );
        let list = protocol::Request {
            id: RequestId([1; 16]),
            session: attempt.session,
            after: None,
            include_navigation: true,
            include_child_request: false,
            include_children: false,
            include_dates: false,
        };
        let mut reply = Vec::new();
        worker
            .dispatch(
                &authority,
                intent.execution,
                &list.encode().unwrap(),
                |bytes| {
                    reply.extend_from_slice(bytes);
                    Ok::<_, ()>(())
                },
            )
            .unwrap();
        let page = protocol::decode_reply(list, &reply).unwrap().unwrap();
        let row = protocol::Row {
            session: attempt.session,
            snapshot: page.snapshot,
            resource,
            version: page.files[0].version,
        };
        let mut request = |caller, row| {
            let id = RequestId([2; 16]);
            let mut reply = Vec::new();
            worker
                .dispatch_selection(
                    &authority,
                    caller,
                    &protocol::selection::encode_handoff(id, row, kind).unwrap(),
                    |_| panic!("handoff must not submit content access"),
                    |bytes| {
                        reply.extend_from_slice(bytes);
                        Ok::<_, ()>(())
                    },
                )
                .unwrap();
            protocol::selection::decode_command_reply(id, &reply).unwrap()
        };
        let stranger = ExecutionIdentity {
            process_instance: [99; 16],
            ..intent.execution
        };
        assert_eq!(request(stranger, row), Err(protocol::Failure::AccessDenied));
        assert_eq!(
            request(
                intent.execution,
                protocol::Row {
                    version: VersionId([88; 16]),
                    ..row
                }
            ),
            Err(protocol::Failure::StaleSnapshot)
        );
        assert_eq!(request(intent.execution, row), Ok(()));
        assert_eq!(
            request(intent.execution, row),
            Err(protocol::Failure::AccessDenied)
        );
        assert_eq!(
            authority.pending_cleanup().unwrap(),
            [(attempt.session, reason)]
        );
    }

    #[test]
    fn folder_worker_pages_one_version_of_the_manifest() {
        use vault_protocol::folder as protocol;
        use vault_service::documents::folder::SessionFolder;

        let (authority, mut intent) = fixture();
        let first = intent.resources[0];
        intent
            .resources
            .extend((1..=protocol::PAGE_FILES).map(|n| ResourceId([first.0[0] + n as u8; 16])));
        intent.operations = vec![Operation::BrowseMetadata];
        authority
            .replace_policy(vec![Grant {
                principal: intent.execution.principal,
                vault: intent.vault,
                resources: intent.resources.clone(),
                operations: intent.operations.clone(),
            }])
            .unwrap();
        let attempt = authority
            .begin_folder_metadata_authentication(u64::MAX, intent.clone())
            .unwrap();
        authority
            .activate(attempt.session, evidence(attempt, &intent))
            .unwrap();
        let (scratch, mut store, key, old) = seed(EditTarget {
            session: attempt.session,
            vault: intent.vault,
            resource: first,
        });
        let mut entries = store.read_directory(&key, FOLDER).unwrap();
        for (index, &object) in intent.resources[1..].iter().enumerate() {
            entries.push(Entry {
                name: Name::new(&format!("row {index:02}")).unwrap(),
                target: store.stage_object(&key, object, OLD, 1, &b"x"[..]).unwrap(),
            });
        }
        let folder = ManifestId {
            revision: [53; 16],
            ..FOLDER
        };
        store.stage_directory(&key, folder, &entries).unwrap();
        let mut root_entries = store.read_directory(&key, old.root).unwrap();
        root_entries[0].target = Target::Directory(folder);
        let root = ManifestId {
            revision: [54; 16],
            ..old.root
        };
        store.stage_directory(&key, root, &root_entries).unwrap();
        let prepared = store.prepare(&key, Some(old), root).unwrap();
        let head = store.publish(prepared).unwrap();
        let saved_version = VersionId([57; 16]);
        let saved_resource = *intent.resources.last().unwrap();
        entries.retain(
            |entry| !matches!(entry.target, Target::File { object, .. } if object == first),
        );
        entries.last_mut().unwrap().target = store
            .stage_object(&key, saved_resource, saved_version, 3, &b"new"[..])
            .unwrap();
        let saved_folder = ManifestId {
            revision: [56; 16],
            ..folder
        };
        store.stage_directory(&key, saved_folder, &entries).unwrap();
        root_entries[0].target = Target::Directory(saved_folder);
        let next = ManifestId {
            revision: [55; 16],
            ..root
        };
        store.stage_directory(&key, next, &root_entries).unwrap();
        let prepared = store.prepare(&key, Some(head), next).unwrap();
        let reader = Store::open(&scratch.0.join("vault.db"), key.identity()).unwrap();
        let mut folder = SessionFolder::new(
            attempt.session,
            intent.vault,
            intent.resources.clone(),
            vec![FOLDER.directory],
            reader,
            key,
        );
        let call = |folder: &mut SessionFolder, request: protocol::Request| {
            let mut response = Vec::new();
            folder
                .dispatch(
                    &authority,
                    intent.execution,
                    &request.encode().unwrap(),
                    |frame| {
                        response.extend_from_slice(frame);
                        Ok::<_, ()>(())
                    },
                )
                .unwrap();
            response
        };
        let request = protocol::Request {
            id: RequestId([1; 16]),
            session: attempt.session,
            after: None,
            include_navigation: true,
            include_child_request: false,
            include_children: false,
            include_dates: false,
        };
        let response = call(&mut folder, request);
        let page = protocol::decode_reply(request, &response).unwrap().unwrap();
        assert_eq!(page.parents, ["folder"]);
        assert!(!page.can_request_parent);
        assert_eq!(page.files.len(), protocol::PAGE_FILES);
        let continuation = protocol::Request {
            id: RequestId([2; 16]),
            after: request.next(&page),
            ..request
        };
        let response = call(&mut folder, continuation);
        let page = protocol::decode_reply(continuation, &response)
            .unwrap()
            .unwrap();
        assert_eq!(page.files[0].name, "row 15");
        assert!(continuation.next(&page).is_none());

        let row = page.files[0];
        let selection = protocol::selection::Request {
            id: RequestId([3; 16]),
            session: attempt.session,
            resource: row.resource,
            snapshot: page.snapshot,
            version: row.version,
            profile: ProfileId([23; 16]),
            mode: broker::Mode::View,
            resume_checkpoint: false,
        };
        let applications = protocol::applications::Request {
            id: RequestId([26; 16]),
            row: selection.row(),
            after: None,
        };
        let lookups = std::cell::Cell::new(0);
        let discover = |folder: &SessionFolder, request: protocol::applications::Request| {
            let mut response = Vec::new();
            folder
                .dispatch_applications(
                    &authority,
                    intent.execution,
                    &request.encode().unwrap(),
                    |lookup| {
                        assert_eq!(lookup.source.resource, row.resource);
                        assert_eq!(lookup.source.vault, intent.vault);
                        assert_eq!(lookup.caller, intent.execution);
                        assert_eq!(lookup.length, row.length);
                        lookups.set(lookups.get() + 1);
                        Ok(broker::profiles::Page {
                            entries: Vec::new(),
                            more: false,
                        })
                    },
                    |frame| {
                        response.extend_from_slice(frame);
                        Ok::<_, ()>(())
                    },
                )
                .unwrap();
            protocol::applications::decode_reply(request, &response).unwrap()
        };
        assert!(discover(&folder, applications).unwrap().entries.is_empty());
        let mut approved_apps_reply = Vec::new();
        folder
            .dispatch_applications(
                &authority,
                intent.execution,
                &applications.encode_for_approved_folder().unwrap(),
                |_| panic!("metadata-only sessions have no approved apps to discover"),
                |frame| {
                    approved_apps_reply.extend_from_slice(frame);
                    Ok::<_, ()>(())
                },
            )
            .unwrap();
        let approved_page =
            protocol::applications::decode_reply(applications, &approved_apps_reply)
                .unwrap()
                .unwrap();
        assert!(approved_page.entries.is_empty());
        assert!(!approved_page.more);
        let mut retained_reply = Vec::new();
        folder
            .dispatch_selection(
                &authority,
                intent.execution,
                &selection.encode_for_approved_folder().unwrap(),
                |_| panic!("metadata-only approval must not submit a file open"),
                |frame| {
                    retained_reply.extend_from_slice(frame);
                    Ok::<_, ()>(())
                },
            )
            .unwrap();
        assert_eq!(
            protocol::selection::decode_reply(selection, &retained_reply).unwrap(),
            Err(protocol::Failure::AccessDenied)
        );
        let submissions = std::cell::Cell::new(0);
        let select = |folder: &mut SessionFolder, request: protocol::selection::Request| {
            let mut response = Vec::new();
            folder
                .dispatch_selection(
                    &authority,
                    intent.execution,
                    &request.encode().unwrap(),
                    |submission| {
                        assert!(matches!(
                            submission.action,
                            vault_service::documents::folder::FolderAction::Open(actual)
                                if actual == request
                        ));
                        assert_eq!(submission.source.session, attempt.session);
                        let expected_length = if request.version == row.version {
                            row.length
                        } else {
                            3
                        };
                        assert_eq!(submission.length, Some(expected_length));
                        assert_eq!(submission.source.resource, row.resource);
                        submissions.set(submissions.get() + 1);
                        Ok(attempt.session)
                    },
                    |frame| {
                        response.extend_from_slice(frame);
                        Ok::<_, ()>(())
                    },
                )
                .unwrap();
            protocol::selection::decode_reply(request, &response).unwrap()
        };
        assert_eq!(select(&mut folder, selection), Ok(()));
        assert_eq!(
            select(
                &mut folder,
                protocol::selection::Request {
                    version: VersionId([24; 16]),
                    ..selection
                }
            ),
            Err(protocol::Failure::StaleSnapshot)
        );
        assert_eq!(
            select(
                &mut folder,
                protocol::selection::Request {
                    resource: ResourceId([25; 16]),
                    ..selection
                }
            ),
            Err(protocol::Failure::AccessDenied)
        );

        store.publish(prepared).unwrap();
        assert_eq!(
            protocol::decode_reply(continuation, &call(&mut folder, continuation)).unwrap(),
            Err(protocol::Failure::StaleSnapshot)
        );
        assert_eq!(
            select(&mut folder, selection),
            Err(protocol::Failure::StaleSnapshot)
        );
        assert_eq!(
            discover(&folder, applications),
            Err(broker::Refusal::Denied)
        );
        let updated = call(&mut folder, request);
        let updated = protocol::decode_reply(request, &updated).unwrap().unwrap();
        assert_ne!(updated.snapshot, selection.snapshot);
        assert!(request.next(&updated).is_none());
        assert!(updated.files.iter().all(|file| file.resource != first));
        let last = updated.files.last().unwrap();
        assert_eq!(last.resource, row.resource);
        assert_eq!(last.version, saved_version);
        assert_eq!(last.length, 3);
        let updated_selection = protocol::selection::Request {
            id: RequestId([27; 16]),
            snapshot: updated.snapshot,
            version: saved_version,
            ..selection
        };
        assert_eq!(select(&mut folder, updated_selection), Ok(()));
        assert_eq!(
            select(
                &mut folder,
                protocol::selection::Request {
                    resource: first,
                    version: OLD,
                    ..updated_selection
                },
            ),
            Err(protocol::Failure::StaleSnapshot),
        );
        authority
            .revoke(attempt.session, RevokeReason::KeyRemoved)
            .unwrap();
        assert_eq!(
            protocol::decode_reply(continuation, &call(&mut folder, continuation)).unwrap(),
            Err(protocol::Failure::AccessDenied)
        );
        assert_eq!(
            select(&mut folder, selection),
            Err(protocol::Failure::AccessDenied)
        );
        assert_eq!(submissions.get(), 2);
        assert_eq!(lookups.get(), 1);
    }

    #[test]
    fn folder_worker_reports_no_current_files_without_delivering_other_metadata() {
        use vault_protocol::folder as protocol;
        use vault_service::documents::folder::SessionFolder;

        let (authority, mut intent) = fixture();
        let removed = intent.resources[0];
        intent.operations = vec![Operation::BrowseMetadata];
        authority
            .replace_policy(vec![Grant {
                principal: intent.execution.principal,
                vault: intent.vault,
                resources: intent.resources.clone(),
                operations: intent.operations.clone(),
            }])
            .unwrap();
        let attempt = authority
            .begin_folder_metadata_authentication(u64::MAX, intent.clone())
            .unwrap();
        authority
            .activate(attempt.session, evidence(attempt, &intent))
            .unwrap();
        let (_scratch, mut store, key, before) = seed(EditTarget {
            session: attempt.session,
            vault: intent.vault,
            resource: removed,
        });
        let hidden = ResourceId([76; 16]);
        let data = store
            .stage_object(&key, hidden, OLD, 4, &b"data"[..])
            .unwrap();
        let folder = ManifestId {
            revision: [77; 16],
            ..FOLDER
        };
        store
            .stage_directory(
                &key,
                folder,
                &[Entry {
                    name: Name::new("hidden").unwrap(),
                    target: data,
                }],
            )
            .unwrap();
        let mut entries = store.read_directory(&key, before.root).unwrap();
        entries[0].target = Target::Directory(folder);
        let root = ManifestId {
            revision: [78; 16],
            ..before.root
        };
        store.stage_directory(&key, root, &entries).unwrap();
        let prepared = store.prepare(&key, Some(before), root).unwrap();
        store.publish(prepared).unwrap();

        let mut worker = SessionFolder::new(
            attempt.session,
            intent.vault,
            intent.resources,
            vec![FOLDER.directory],
            store,
            key,
        );
        let request = protocol::Request {
            id: RequestId([79; 16]),
            session: attempt.session,
            after: None,
            include_navigation: true,
            include_child_request: true,
            include_children: true,
            include_dates: false,
        };
        let mut list = |request: protocol::Request| {
            let mut response = Vec::new();
            worker
                .dispatch(
                    &authority,
                    intent.execution,
                    &request.encode().unwrap(),
                    |bytes| {
                        response.extend_from_slice(bytes);
                        Ok::<_, ()>(())
                    },
                )
                .unwrap();
            response
        };
        let frame = list(request);
        let page = protocol::decode_reply(request, &frame).unwrap().unwrap();
        assert_eq!(page, protocol::Page::empty(page.snapshot));
        assert!(request.next(&page).is_none());
        let continuation = protocol::Request {
            after: Some(protocol::Cursor {
                snapshot: page.snapshot,
                offset: protocol::PAGE_FILES as u16,
            }),
            ..request
        };
        assert_eq!(
            protocol::decode_reply(continuation, &list(continuation)).unwrap(),
            Err(protocol::Failure::StaleSnapshot),
        );
        authority
            .revoke(attempt.session, RevokeReason::KeyRemoved)
            .unwrap();
        assert_eq!(
            protocol::decode_reply(request, &list(request)).unwrap(),
            Err(protocol::Failure::AccessDenied),
        );
    }

    #[test]
    fn edit_updates_nested_document_and_preserves_history_and_siblings() {
        let (authority, intent) = fixture();
        let target = activate(&authority, &intent);
        let (_scratch, mut store, key, original) = seed(target);
        let request = || EditRequest {
            target,
            directories: &[FOLDER.directory],
            expected_version: OLD,
            length: 3,
        };
        let saved = save_existing(
            &authority,
            &mut store,
            &key,
            intent.execution,
            request(),
            b"new".as_slice(),
        )
        .unwrap();
        assert_eq!(store.head(&key).unwrap(), Some(saved.head));
        assert_ne!(saved.head.root, original.root);
        assert_eq!(saved.head.root.directory, original.root.directory);
        assert_eq!(
            read_version(&store, &key, saved.head),
            (saved.version, b"new".to_vec())
        );
        assert_eq!(read_version(&store, &key, original), (OLD, b"old".to_vec()));

        let usage = store.quota_usage().unwrap();
        assert!(matches!(
            save_existing(
                &authority,
                &mut store,
                &key,
                intent.execution,
                request(),
                b"bad".as_slice()
            ),
            Err(SaveError::StaleVersion)
        ));
        assert_eq!(store.quota_usage().unwrap(), usage);
        assert_eq!(store.head(&key).unwrap(), Some(saved.head));
    }

    #[test]
    fn a_busy_vault_save_can_be_retried_from_the_same_base() {
        let (authority, intent) = fixture();
        let target = activate(&authority, &intent);
        let (scratch, store, key, initial) = seed(target);
        let mut concurrent = Store::open(&scratch.0.join("vault.db"), key.identity()).unwrap();
        let held = concurrent.begin_version_write().unwrap();
        let mut document = SessionDocument::new(target, vec![FOLDER.directory], store, key);
        assert!(matches!(
            document.receive_write_back(&authority, intent.execution, OLD, 3, b"new".as_slice()),
            Err(DocumentError::SaveBusy)
        ));
        authority.authorize_edit(intent.execution, target).unwrap();
        drop(held);
        let saved = document
            .receive_write_back(&authority, intent.execution, OLD, 3, b"new".as_slice())
            .unwrap();
        assert_eq!(saved.head.sequence, initial.sequence + 1);
    }

    #[test]
    fn a_second_editor_cannot_save_over_a_newer_file_version() {
        let (_, mut first) = fixture();
        first.operations = vec![Operation::View, Operation::Edit];
        let authority = Coordinator::new(
            [14; 8],
            2,
            vec![Grant {
                principal: first.execution.principal,
                vault: first.vault,
                resources: first.resources.clone(),
                operations: first.operations.clone(),
            }],
        );
        let second = ApprovalIntent {
            execution: ExecutionIdentity {
                process_instance: [15; 16],
                ..first.execution
            },
            ..first.clone()
        };
        let first_target = activate(&authority, &first);
        let second_target = activate(&authority, &second);
        let (_scratch, mut store, key, _) = seed(first_target);
        open_current(
            &authority,
            &store,
            &key,
            second.execution,
            ViewRequest {
                target: second_target,
                directories: &[FOLDER.directory],
                byte_limit: 16,
            },
            |file| {
                assert_eq!(file.version, OLD);
                Ok::<_, ()>(())
            },
        )
        .unwrap();
        let save = |store: &mut Store, target, caller, expected_version| {
            save_existing(
                &authority,
                store,
                &key,
                caller,
                EditRequest {
                    target,
                    directories: &[FOLDER.directory],
                    expected_version,
                    length: 3,
                },
                b"new".as_slice(),
            )
        };
        let confirmed = save(&mut store, first_target, first.execution, OLD).unwrap();
        assert!(matches!(
            save(
                &mut store,
                second_target,
                second.execution,
                VersionId([16; 16])
            ),
            Err(SaveError::StaleVersion)
        ));
        assert!(authority.pending_cleanup().unwrap().is_empty());
        assert!(matches!(
            save(&mut store, second_target, second.execution, OLD),
            Err(SaveError::StaleVersion)
        ));
        assert_eq!(
            authority.pending_cleanup().unwrap(),
            [(second_target.session, RevokeReason::DocumentVersionChanged)]
        );
        authority
            .authorize_edit(first.execution, first_target)
            .unwrap();
        assert_eq!(store.head(&key).unwrap(), Some(confirmed.head));
    }

    #[test]
    fn adapter_open_streams_an_exact_large_version_and_stops_on_revocation() {
        use std::cell::Cell;

        struct RevokingStage<'a> {
            authority: &'a Coordinator,
            session: SessionId,
            written: &'a Cell<usize>,
            discarded: &'a Cell<bool>,
        }

        impl Write for RevokingStage<'_> {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                assert_eq!(self.written.get(), 0);
                self.written.set(bytes.len());
                self.authority
                    .revoke(self.session, RevokeReason::KeyRemoved)
                    .unwrap();
                Ok(bytes.len())
            }

            fn flush(&mut self) -> io::Result<()> {
                panic!("revoked adapter staging cannot flush")
            }
        }

        impl Drop for RevokingStage<'_> {
            fn drop(&mut self) {
                self.discarded.set(true);
            }
        }

        impl AdapterStage for RevokingStage<'_> {
            type Ready = ();

            fn finish(mut self) -> io::Result<()> {
                self.flush()
            }
        }

        let (authority, intent) = view_fixture();
        let caller = intent.execution;
        let target = activate(&authority, &intent);
        let bytes = vec![0xff; vault_protocol::document::MAX_OPEN_BYTES as usize + 1];
        let limit = bytes.len() as u64;
        let (_scratch, store, key, _) = seed_with_content(target, "draft.unknownfmt", &bytes);
        let mut worker = SessionDocument::new(target, vec![FOLDER.directory], store, key);
        let request = vault_protocol::document::Request {
            id: RequestId([45; 16]),
            session: target.session,
            command: vault_protocol::document::Command::BeginOpen {
                limit: vault_protocol::document::MAX_SNAPSHOT_BYTES,
            },
        };
        let mut frame = [0; 128];
        let length = vault_protocol::document::encode_request(&request, &mut frame).unwrap();
        worker
            .dispatch(&authority, caller, &frame[..length], |response| {
                assert!(matches!(
                    vault_protocol::document::decode_response(&request, response)
                        .unwrap()
                        .outcome,
                    Err(vault_protocol::document::Failure::TooLarge)
                ));
                Ok::<_, ()>(())
            })
            .unwrap();
        for (version, bound) in [(VersionId([99; 16]), limit), (OLD, limit - 1)] {
            let result = worker.open_for_adapter::<MemoryAdapterStage, ()>(
                &authority,
                caller,
                version,
                bound,
                |_| panic!("invalid scope must not prepare output"),
                |_, _| panic!("invalid scope must not activate output"),
            );
            assert!(matches!(
                result,
                Err(OpenError::Document(
                    DocumentError::StaleVersion | DocumentError::TooLarge
                ))
            ));
        }
        let received = worker
            .open_for_adapter(
                &authority,
                caller,
                OLD,
                limit,
                |metadata| {
                    assert_eq!(metadata.name, "draft.unknownfmt");
                    assert_eq!(metadata.length, limit);
                    assert_eq!(metadata.version, OLD);
                    Ok(MemoryAdapterStage::default())
                },
                |metadata, received| {
                    assert_eq!(metadata.version, OLD);
                    Ok(received)
                },
            )
            .unwrap();
        assert_eq!(received, bytes);

        let written = Cell::new(0);
        let discarded = Cell::new(false);
        let result = worker.open_for_adapter(
            &authority,
            caller,
            OLD,
            limit,
            |_| {
                Ok(RevokingStage {
                    authority: &authority,
                    session: target.session,
                    written: &written,
                    discarded: &discarded,
                })
            },
            |_, _| panic!("revoked adapter stage cannot activate"),
        );
        assert!(matches!(
            result,
            Err::<(), _>(OpenError::Document(DocumentError::Authority(
                Error::Denied(Denied::Inactive)
            )))
        ));
        assert!((1..bytes.len()).contains(&written.get()));
        assert!(discarded.get());
    }

    #[test]
    fn adapter_open_withholds_ready_stage_on_finish_failure_or_revocation() {
        struct FinishingStage<F>(F);

        impl<F> Write for FinishingStage<F> {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                Ok(bytes.len())
            }

            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        impl<F: FnOnce() -> io::Result<()>> AdapterStage for FinishingStage<F> {
            type Ready = ();

            fn finish(self) -> io::Result<()> {
                self.0()
            }
        }

        let (authority, intent) = view_fixture();
        let target = activate(&authority, &intent);
        let bytes = b"opaque";
        let (_scratch, store, key, _) = seed_with_content(target, "extensionless", bytes);
        let worker = SessionDocument::new(target, vec![FOLDER.directory], store, key);
        let open = |finish: &dyn Fn() -> io::Result<()>| {
            worker.open_for_adapter(
                &authority,
                intent.execution,
                OLD,
                bytes.len() as u64,
                |_| Ok(FinishingStage(finish)),
                |_, ()| panic!("withheld stage cannot activate"),
            )
        };
        assert!(matches!(
            open(&|| Err(io::Error::other("stage flush failed"))),
            Err::<(), _>(OpenError::Delivery(_))
        ));
        assert!(matches!(
            open(&|| {
                authority
                    .revoke(target.session, RevokeReason::KeyRemoved)
                    .unwrap();
                Ok(())
            }),
            Err::<(), _>(OpenError::Document(DocumentError::Authority(
                Error::Denied(Denied::Inactive)
            )))
        ));
    }

    #[test]
    fn adapter_open_discards_a_version_with_a_corrupt_final_chunk() {
        let (authority, intent) = view_fixture();
        let target = activate(&authority, &intent);
        let bytes = vec![0x91; vault_core::storage::object::CHUNK_BYTES + 1];
        let (temp, store, key, _) = seed_with_content(target, "extensionless", &bytes);
        let backing = rusqlite::Connection::open(temp.0.join("vault.db")).unwrap();
        assert_eq!(backing.execute(
            "UPDATE object_parts SET body=zeroblob(16) WHERE pos=(SELECT max(pos) FROM object_parts)",
            [],
        ).unwrap(), 1);
        let worker = SessionDocument::new(target, vec![FOLDER.directory], store, key);
        let result = worker.open_for_adapter::<MemoryAdapterStage, ()>(
            &authority,
            intent.execution,
            OLD,
            bytes.len() as u64,
            |_| Ok(MemoryAdapterStage::default()),
            |_, _| panic!("corrupt adapter input cannot activate"),
        );
        assert!(matches!(
            result,
            Err(OpenError::Document(DocumentError::Storage(_)))
        ));
    }

    #[test]
    fn large_encrypted_upload_uses_the_same_durable_save_and_history_path() {
        use vault_core::storage::object::{ObjectIdentity, SealedUpload};
        use vault_protocol::document::{MAX_CONTENT_BYTES, MAX_TRANSFER_BYTES};

        let (authority, intent) = fixture();
        let target = activate(&authority, &intent);
        let (scratch, mut store, key, original) = seed(target);
        let content: Vec<_> = (0..MAX_TRANSFER_BYTES as usize + 1)
            .map(|index| (index % 251) as u8)
            .collect();
        let backing = fs::OpenOptions::new()
            .create_new(true)
            .read(true)
            .write(true)
            .open(scratch.0.join("synthetic-upload"))
            .unwrap();
        let identity = ObjectIdentity {
            vault: target.vault,
            object: target.resource,
            version: VersionId([73; 16]),
        };
        let mut stage = SealedUpload::begin(identity, content.len() as u64, backing).unwrap();
        for chunk in content.chunks(MAX_CONTENT_BYTES) {
            stage.append(chunk).unwrap();
        }
        let saved = save_existing(
            &authority,
            &mut store,
            &key,
            intent.execution,
            EditRequest {
                target,
                directories: &[FOLDER.directory],
                expected_version: OLD,
                length: content.len() as u64,
            },
            stage.finish().unwrap(),
        )
        .unwrap();
        assert_eq!(store.head(&key).unwrap(), Some(saved.head));
        assert_eq!(
            read_version(&store, &key, saved.head),
            (saved.version, content)
        );
        assert_eq!(read_version(&store, &key, original), (OLD, b"old".to_vec()));
    }

    #[test]
    fn named_workspace_keeps_rename_private_until_a_bound_save() {
        use vault_service::documents::endpoint::workspace::{
            FileOpen, FileRights, Mutation, WriteOffset,
        };

        let (authority, mut intent) = fixture();
        intent.operations.push(Operation::View);
        let caller = intent.execution;
        authority
            .replace_policy(vec![Grant {
                principal: caller.principal,
                vault: intent.vault,
                resources: intent.resources.clone(),
                operations: intent.operations.clone(),
            }])
            .unwrap();
        let target = activate(&authority, &intent);
        let (_scratch, store, key, _) = seed_with_content(target, "Extensionless", b"old");
        let mut worker = SessionDocument::new(target, vec![FOLDER.directory], store, key);
        let mut workspace = worker
            .prepare_named_workspace(&authority, caller, OLD, 8, 16)
            .unwrap();
        let other = ExecutionIdentity {
            process_instance: [80; 16],
            ..caller
        };
        let edit_open = FileOpen {
            access: FileRights {
                delete: false,
                ..FileRights::ALL
            },
            share: FileRights::ALL,
            append_only: false,
            delete_on_close: false,
        };
        let read_open = FileOpen {
            access: FileRights {
                read: true,
                ..Default::default()
            },
            share: FileRights::ALL,
            append_only: false,
            delete_on_close: false,
        };
        let primary = workspace
            .open_file(&authority, caller, "extensionless", edit_open)
            .unwrap();
        workspace
            .list_files(&authority, caller, |files| {
                assert_eq!(files.len(), 1);
                assert_eq!((files[0].name, files[0].length), ("Extensionless", 3));
                Ok(())
            })
            .unwrap();
        assert!(
            worker
                .save_named_workspace(&authority, caller, &mut workspace, primary)
                .unwrap()
                .is_none()
        );
        let read_only = workspace
            .open_file(&authority, caller, "extensionless", read_open)
            .unwrap();
        let lock_open = FileOpen {
            access: FileRights::ALL,
            delete_on_close: true,
            ..edit_open
        };
        assert!(matches!(
            workspace.open_file(&authority, caller, "extensionless", lock_open),
            Err(OpenError::Delivery(error)) if error.kind() == io::ErrorKind::PermissionDenied
        ));
        let lock_file = workspace
            .create_file(&authority, caller, "lock", 1, lock_open)
            .unwrap();
        for (offset, expected) in [(0, Some("Extensionless")), (1, Some("lock")), (2, None)] {
            workspace
                .list_files_page(&authority, caller, offset, 1, |files| {
                    assert_eq!(files.len(), usize::from(expected.is_some()));
                    assert_eq!(files.first().map(|file| file.name), expected);
                    Ok(())
                })
                .unwrap();
        }
        let observer = workspace
            .open_file(&authority, caller, "lock", read_open)
            .unwrap();
        let without_delete_sharing = FileOpen {
            share: FileRights {
                delete: false,
                ..FileRights::ALL
            },
            ..read_open
        };
        assert!(matches!(
            workspace.open_file(&authority, caller, "lock", without_delete_sharing),
            Err(OpenError::Delivery(error)) if error.kind() == io::ErrorKind::ResourceBusy
        ));
        let attributes = workspace
            .open_file(
                &authority,
                caller,
                "lock",
                FileOpen {
                    access: FileRights::default(),
                    ..without_delete_sharing
                },
            )
            .unwrap();
        workspace.close_file(caller, attributes).unwrap();
        assert!(matches!(
            workspace.mutate(&authority, caller, Mutation::RenameTemporary {
                handle: lock_file, destination: "extensionless", replace_existing: true,
            }),
            Err(OpenError::Delivery(error)) if error.kind() == io::ErrorKind::PermissionDenied
        ));
        workspace
            .mutate(
                &authority,
                caller,
                Mutation::RenameTemporary {
                    handle: lock_file,
                    destination: "renamed-lock",
                    replace_existing: false,
                },
            )
            .unwrap();
        workspace.close_file(caller, lock_file).unwrap();
        assert!(matches!(
            workspace.open_file(&authority, caller, "renamed-lock", read_open),
            Err(OpenError::Delivery(error)) if error.kind() == io::ErrorKind::ResourceBusy
        ));
        workspace.close_file(caller, observer).unwrap();
        assert!(matches!(
            workspace.open_file(&authority, caller, "renamed-lock", read_open),
            Err(OpenError::Delivery(error)) if error.kind() == io::ErrorKind::NotFound
        ));
        let explicit_delete = workspace
            .create_file(
                &authority,
                caller,
                "explicit-delete",
                1,
                FileOpen {
                    delete_on_close: false,
                    ..lock_open
                },
            )
            .unwrap();
        workspace
            .mutate(
                &authority,
                caller,
                Mutation::SetTemporaryDisposition {
                    handle: explicit_delete,
                    delete: true,
                },
            )
            .unwrap();
        assert!(matches!(
            workspace.open_file(&authority, caller, "explicit-delete", read_open),
            Err(OpenError::Delivery(error)) if error.kind() == io::ErrorKind::ResourceBusy
        ));
        workspace.close_file(caller, explicit_delete).unwrap();
        let deny_sharing = FileOpen {
            share: FileRights::default(),
            ..read_open
        };
        assert!(matches!(
            workspace.open_file(&authority, caller, "extensionless", deny_sharing),
            Err(OpenError::Delivery(error)) if error.kind() == io::ErrorKind::ResourceBusy
        ));
        let handles: Vec<_> = (0..62)
            .map(|_| {
                workspace
                    .open_file(&authority, caller, "extensionless", read_open)
                    .unwrap()
            })
            .collect();
        assert!(matches!(
            workspace.create_file(&authority, caller, "stage", 8, edit_open),
            Err(OpenError::Delivery(error)) if error.kind() == io::ErrorKind::StorageFull
        ));
        for handle in handles {
            workspace.close_file(caller, handle).unwrap();
        }
        assert!(matches!(
            workspace.mutate(&authority, caller, Mutation::Resize { handle: read_only, length: 0 }),
            Err(OpenError::Delivery(error)) if error.kind() == io::ErrorKind::PermissionDenied
        ));
        assert!(
            workspace
                .read_range(&authority, other, primary, 0, 8, |_| {
                    panic!("the wrong process received protected bytes")
                })
                .is_err()
        );
        workspace
            .read_range(&authority, caller, primary, 1, 8, |output| {
                assert_eq!(output, b"ld");
                Ok(())
            })
            .unwrap();
        let updated = b"\0\xffwork";
        let replace_open = FileOpen {
            access: FileRights::ALL,
            share: FileRights::ALL,
            append_only: false,
            delete_on_close: false,
        };
        let staged = workspace
            .create_file(&authority, caller, "stage", 8, replace_open)
            .unwrap();
        workspace
            .mutate(
                &authority,
                caller,
                Mutation::RenameTemporary {
                    handle: staged,
                    destination: "Stage",
                    replace_existing: false,
                },
            )
            .unwrap();
        let mut stage_id = None;
        workspace
            .inspect_file(&authority, caller, staged, |info| {
                assert_eq!((info.name, info.length), ("Stage", 0));
                stage_id = Some(info.id);
                Ok(())
            })
            .unwrap();
        assert!(matches!(
            worker.save_named_workspace(&authority, caller, &mut workspace, staged),
            Err(OpenError::Document(DocumentError::InvalidLocation))
        ));
        let block_delete = FileOpen {
            share: FileRights {
                delete: false,
                ..FileRights::ALL
            },
            ..read_open
        };
        let reader = workspace
            .open_file(&authority, caller, "extensionless", block_delete)
            .unwrap();
        assert!(matches!(
            workspace.mutate(&authority, caller, Mutation::RenameTemporary {
                handle: staged, destination: "EXTENSIONLESS", replace_existing: true,
            }),
            Err(OpenError::Delivery(error)) if error.kind() == io::ErrorKind::ResourceBusy
        ));
        workspace.close_file(caller, reader).unwrap();
        let append = workspace
            .open_file(
                &authority,
                caller,
                "stage",
                FileOpen {
                    access: FileRights {
                        write: true,
                        ..Default::default()
                    },
                    share: FileRights::ALL,
                    append_only: true,
                    delete_on_close: false,
                },
            )
            .unwrap();
        for denied in [
            Mutation::Write {
                handle: append,
                offset: WriteOffset::At(0),
                bytes: b"bad",
            },
            Mutation::Resize {
                handle: append,
                length: 0,
            },
        ] {
            assert!(matches!(
                workspace.mutate(&authority, caller, denied),
                Err(OpenError::Delivery(error)) if error.kind() == io::ErrorKind::PermissionDenied
            ));
        }
        assert!(matches!(
            workspace.read_range(&authority, caller, append, 0, 8, |_| panic!("append-only handle read data")),
            Err(OpenError::Delivery(error)) if error.kind() == io::ErrorKind::PermissionDenied
        ));
        for action in [
            Mutation::Write {
                handle: staged,
                offset: WriteOffset::At(0),
                bytes: &updated[..2],
            },
            Mutation::Write {
                handle: append,
                offset: WriteOffset::End,
                bytes: &updated[2..],
            },
            Mutation::RenameTemporary {
                handle: staged,
                destination: "EXTENSIONLESS",
                replace_existing: true,
            },
        ] {
            workspace.mutate(&authority, caller, action).unwrap();
        }
        workspace
            .inspect_file(&authority, caller, staged, |info| {
                assert_eq!(
                    (info.name, info.length),
                    ("Extensionless", updated.len() as u64)
                );
                assert_eq!(Some(info.id), stage_id);
                Ok(())
            })
            .unwrap();
        assert!(matches!(
            workspace.inspect_file(&authority, caller, primary, |_| {
                panic!("the replaced handle returned metadata")
            }),
            Err(OpenError::Delivery(error)) if error.kind() == io::ErrorKind::NotFound
        ));
        assert!(matches!(
            workspace.mutate(&authority, caller, Mutation::Resize { handle: primary, length: 0 }),
            Err(OpenError::Delivery(error)) if error.kind() == io::ErrorKind::NotFound
        ));
        workspace.close_file(caller, primary).unwrap();
        workspace
            .read_range(&authority, caller, staged, 0, 8, |output| {
                assert_eq!(output, updated);
                Ok(())
            })
            .unwrap();
        let before = worker
            .open_for_adapter(
                &authority,
                caller,
                OLD,
                8,
                |_| Ok(MemoryAdapterStage::default()),
                |_, data| Ok(data),
            )
            .unwrap();
        assert_eq!(before.as_slice(), b"old");

        let saved = worker
            .save_named_workspace(&authority, caller, &mut workspace, staged)
            .unwrap()
            .unwrap();
        assert!(
            worker
                .save_named_workspace(&authority, caller, &mut workspace, staged)
                .unwrap()
                .is_none()
        );
        let after = worker
            .open_for_adapter(
                &authority,
                caller,
                saved.version,
                8,
                |_| Ok(MemoryAdapterStage::default()),
                |_, data| Ok(data),
            )
            .unwrap();
        assert_eq!(after.as_slice(), updated);
        authority
            .revoke(target.session, RevokeReason::KeyRemoved)
            .unwrap();
        assert!(
            workspace
                .list_files_page(&authority, caller, 0, 1, |_| {
                    panic!("the revoked process received workspace names")
                })
                .is_err()
        );
        assert!(
            worker
                .save_named_workspace(&authority, caller, &mut workspace, staged)
                .is_err()
        );
        assert!(
            workspace
                .read_range(&authority, caller, staged, 0, 8, |_| {
                    panic!("a revoked process received protected bytes")
                })
                .is_err()
        );
    }

    #[test]
    fn adapter_write_back_saves_exact_extensionless_binary_bytes() {
        verify_adapter_write_back(
            "extensionless",
            b"old",
            b"\x00\xff\x80binary adapter output\x00",
        );
    }

    #[test]
    #[ignore = "requires two Word-saved revisions of a disposable document"]
    fn adapter_write_back_preserves_a_word_document() {
        let root = std::path::PathBuf::from(std::env::var_os("MEXASAFE_TEST_DOCX_DIR").unwrap());
        let original = std::fs::read(root.join("before.docx")).unwrap();
        let edited = std::fs::read(root.join("after.docx")).unwrap();
        assert_ne!(original, edited);
        verify_adapter_write_back("Pilot report.docx", &original, &edited);
    }

    fn verify_adapter_write_back(name: &str, original: &[u8], bytes: &[u8]) {
        use vault_protocol::document::{self, Command, Request, Success};
        use vault_service::documents::endpoint::SessionDocument;

        let (authority, mut intent) = fixture();
        intent.operations.push(Operation::View);
        authority
            .replace_policy(vec![Grant {
                principal: intent.execution.principal,
                vault: intent.vault,
                resources: intent.resources.clone(),
                operations: intent.operations.clone(),
            }])
            .unwrap();
        let target = activate(&authority, &intent);
        let (_scratch, store, key, _) = seed_with_content(target, name, original);
        let caller = intent.execution;
        let mut worker = SessionDocument::new(target, vec![FOLDER.directory], store, key);
        for incorrect in [bytes.len() - 1, bytes.len() + 1] {
            assert!(matches!(
                worker.receive_write_back(&authority, caller, OLD, incorrect as u64, bytes),
                Err(DocumentError::Storage(
                    vault_core::storage::sqlite::Error::Object(
                        vault_core::storage::object::Error::InvalidLength
                    )
                ))
            ));
        }
        let saved = worker
            .receive_write_back(&authority, caller, OLD, bytes.len() as u64, bytes)
            .unwrap();
        let request = Request {
            id: RequestId([1; 16]),
            session: target.session,
            command: Command::Open {
                limit: bytes.len().try_into().unwrap(),
            },
        };
        let mut frame = [0; 128];
        let used = document::encode_request(&request, &mut frame).unwrap();
        let mut result = Vec::new();
        worker
            .dispatch(&authority, caller, &frame[..used], |reply| {
                result.extend_from_slice(reply);
                Ok::<_, ()>(())
            })
            .unwrap();
        assert!(matches!(
            document::decode_response(&request, &result).unwrap().outcome,
            Ok(Success::Opened { version, name: saved_name, bytes: output, .. })
                if version == saved.version && saved_name == name && output == bytes
        ));
    }

    #[test]
    fn revocation_during_staging_prevents_save_publication() {
        struct OnRead<'a> {
            authority: &'a Coordinator,
            session: SessionId,
            bytes: &'a [u8],
            started: bool,
        }

        impl Read for OnRead<'_> {
            fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
                assert!(!self.started, "a revoked stream must not be read again");
                self.authority
                    .revoke(self.session, RevokeReason::KeyRemoved)
                    .unwrap();
                self.started = true;
                self.bytes.read(output)
            }
        }

        let (authority, intent) = fixture();
        let target = activate(&authority, &intent);
        let (_scratch, mut store, key, original) = seed(target);
        let request = EditRequest {
            target,
            directories: &[FOLDER.directory],
            expected_version: OLD,
            length: 3,
        };
        let before = store.quota_usage().unwrap();
        let source = OnRead {
            authority: &authority,
            session: target.session,
            bytes: b"new",
            started: false,
        };
        assert!(matches!(
            save_existing(
                &authority,
                &mut store,
                &key,
                intent.execution,
                request,
                source
            ),
            Err(SaveError::Authority(Error::Denied(Denied::Inactive)))
        ));
        assert_eq!(store.head(&key).unwrap(), Some(original));
        assert_eq!(store.quota_usage().unwrap(), before);
        assert_eq!(read_version(&store, &key, original), (OLD, b"old".to_vec()));
    }

    fn view_fixture() -> (Coordinator, ApprovalIntent) {
        let (authority, mut intent) = fixture();
        intent.operations = vec![Operation::View];
        authority
            .replace_policy(vec![Grant {
                principal: intent.execution.principal,
                vault: intent.vault,
                resources: intent.resources.clone(),
                operations: intent.operations.clone(),
            }])
            .unwrap();
        (authority, intent)
    }

    #[test]
    fn view_delivers_only_to_the_approved_caller_within_the_requested_bound() {
        let (authority, intent) = view_fixture();
        let target = activate(&authority, &intent);
        let (_scratch, store, key, head) = seed(target);
        let request = |byte_limit| ViewRequest {
            target,
            directories: &[FOLDER.directory],
            byte_limit,
        };
        let mut same_user = intent.execution;
        same_user.process_instance = [99; 16];
        assert!(matches!(
            open_current::<(), ()>(&authority, &store, &key, same_user, request(3), |_| panic!(
                "unapproved delivery"
            )),
            Err(OpenError::Document(DocumentError::Authority(
                Error::Denied(Denied::WrongCaller)
            )))
        ));
        assert!(matches!(
            open_current::<(), ()>(
                &authority,
                &store,
                &key,
                intent.execution,
                request(2),
                |_| panic!("over-budget delivery")
            ),
            Err(OpenError::Document(DocumentError::TooLarge))
        ));
        open_current(
            &authority,
            &store,
            &key,
            intent.execution,
            request(3),
            |view| {
                assert_eq!(view.head, head);
                assert_eq!(view.version, OLD);
                assert_eq!(view.name, "document");
                assert_eq!(view.bytes, b"old");
                Ok::<_, ()>(())
            },
        )
        .unwrap();
        authority
            .revoke(target.session, RevokeReason::KeyRemoved)
            .unwrap();
        assert!(matches!(
            open_current::<(), ()>(
                &authority,
                &store,
                &key,
                intent.execution,
                request(3),
                |_| panic!("revoked delivery")
            ),
            Err(OpenError::Document(DocumentError::Authority(
                Error::Denied(Denied::Inactive)
            )))
        ));
    }

    #[test]
    fn last_chunk_corruption_never_delivers_an_authenticated_prefix() {
        use vault_core::storage::object::CHUNK_BYTES;
        use vault_protocol::document::{self, Command, Failure, Request};
        use vault_service::documents::endpoint::SessionDocument;

        let (authority, intent) = view_fixture();
        let target = activate(&authority, &intent);
        let content = vec![64; CHUNK_BYTES + 1];
        let (temp, store, key, _) = seed_with_content(target, "document", &content);
        let raw = rusqlite::Connection::open(temp.0.join("vault.db")).unwrap();
        assert_eq!(
            raw.execute("UPDATE object_parts SET body=zeroblob(16) WHERE pos=4", [])
                .unwrap(),
            1
        );
        let request = ViewRequest {
            target,
            directories: &[FOLDER.directory],
            byte_limit: content.len(),
        };
        assert!(matches!(
            open_current::<(), ()>(
                &authority,
                &store,
                &key,
                intent.execution,
                request,
                |_| panic!("partial plaintext delivery")
            ),
            Err(OpenError::Document(DocumentError::Storage(
                vault_core::storage::sqlite::Error::Object(_)
            )))
        ));

        let mut worker = SessionDocument::new(target, vec![FOLDER.directory], store, key);
        let request = Request {
            id: RequestId([1; 16]),
            session: target.session,
            command: Command::BeginOpen {
                limit: document::MAX_OPEN_BYTES,
            },
        };
        let mut frame = vec![0; document::MAX_REQUEST_BYTES];
        let length = document::encode_request(&request, &mut frame).unwrap();
        worker
            .dispatch(&authority, intent.execution, &frame[..length], |reply| {
                assert!(matches!(
                    document::decode_response(&request, reply).unwrap().outcome,
                    Err(Failure::Unavailable)
                ));
                Ok::<_, ()>(())
            })
            .unwrap();
    }

    #[test]
    fn document_endpoint_round_trips_open_save_and_rejects_stale_or_foreign_requests() {
        use vault_protocol::document::{
            self, Command as DocCommand, Failure, Request as DocRequest, Success,
        };
        use vault_service::documents::endpoint::Endpoint;

        let (authority, mut intent) = fixture();
        intent.operations.push(Operation::View);
        authority
            .replace_policy(vec![Grant {
                principal: intent.execution.principal,
                vault: intent.vault,
                resources: intent.resources.clone(),
                operations: intent.operations.clone(),
            }])
            .unwrap();
        let target = activate(&authority, &intent);
        let (_temp, mut store, key, original) = seed(target);
        let endpoint = Endpoint::new(target, vec![FOLDER.directory]);
        let mut call = |caller, request: &DocRequest<'_>| {
            let mut frame = vec![0; document::MAX_REQUEST_BYTES];
            let length = document::encode_request(request, &mut frame).unwrap();
            let mut response = Vec::new();
            endpoint
                .dispatch(
                    &authority,
                    &mut store,
                    &key,
                    caller,
                    &frame[..length],
                    |frame| {
                        response.extend_from_slice(frame);
                        Ok::<_, ()>(())
                    },
                )
                .unwrap();
            response
        };
        let open = DocRequest {
            id: RequestId([98; 16]),
            session: target.session,
            command: DocCommand::Open { limit: 7 },
        };
        let initial = call(intent.execution, &open);
        assert!(matches!(
            document::decode_response(&open, &initial).unwrap().outcome,
            Ok(Success::Opened {
                version: OLD,
                editable: true,
                bytes: b"old",
                ..
            })
        ));
        let write = DocRequest {
            id: RequestId([99; 16]),
            session: target.session,
            command: DocCommand::Save {
                expected: OLD,
                bytes: b"updated",
            },
        };
        let saved = call(intent.execution, &write);
        let Ok(Success::Saved { version }) =
            document::decode_response(&write, &saved).unwrap().outcome
        else {
            panic!("save did not return its version");
        };
        let read = call(intent.execution, &open);
        assert!(
            matches!(document::decode_response(&open, &read).unwrap().outcome,
            Ok(Success::Opened { version: current, bytes: b"updated", .. }) if current == version)
        );
        let stale = call(intent.execution, &write);
        assert!(matches!(
            document::decode_response(&write, &stale).unwrap().outcome,
            Err(Failure::StaleVersion)
        ));

        let mut wrong = intent.execution;
        wrong.process_instance = [1; 16];
        let denied = call(wrong, &open);
        assert!(matches!(
            document::decode_response(&open, &denied).unwrap().outcome,
            Err(Failure::AccessDenied)
        ));
        let foreign_session = DocRequest {
            session: SessionId([1; 16]),
            ..open
        };
        let denied = call(intent.execution, &foreign_session);
        assert!(matches!(
            document::decode_response(&foreign_session, &denied)
                .unwrap()
                .outcome,
            Err(Failure::AccessDenied)
        ));
        assert_eq!(read_version(&store, &key, original), (OLD, b"old".to_vec()));
    }
    #[test]
    fn chunked_open_pins_verified_version_and_rechecks_each_delivery() {
        use vault_protocol::document::{self, Command, Failure, Request, Success};
        use vault_service::documents::endpoint::SessionDocument;

        let (authority, mut intent) = fixture();
        intent.operations.push(Operation::View);
        authority
            .replace_policy(vec![Grant {
                principal: intent.execution.principal,
                vault: intent.vault,
                resources: intent.resources.clone(),
                operations: intent.operations.clone(),
            }])
            .unwrap();
        let target = activate(&authority, &intent);
        let chunk = document::MAX_CONTENT_BYTES as u32;
        let mut content = vec![255; chunk as usize + 1];
        content[chunk as usize] = 127;
        let (_temp, store, key, _) = seed_with_content(target, "document.customformat", &content);
        let mut worker = SessionDocument::new(target, vec![FOLDER.directory], store, key);
        let mut call = |caller, command| {
            let request = Request {
                id: RequestId([1; 16]),
                session: target.session,
                command,
            };
            let mut frame = vec![0; document::MAX_REQUEST_BYTES];
            let length = document::encode_request(&request, &mut frame).unwrap();
            let mut reply = Vec::new();
            worker
                .dispatch(&authority, caller, &frame[..length], |frame| {
                    reply.extend_from_slice(frame);
                    Ok::<_, ()>(())
                })
                .unwrap();
            (request, reply)
        };
        let caller = intent.execution;
        let (request, reply) = call(caller, Command::Location);
        assert!(matches!(
            document::decode_response(&request, &reply).unwrap().outcome,
            Ok(Success::Located { version: OLD, components }) if components == ["folder", "document.customformat"]
        ));
        let begin = || Command::BeginOpen {
            limit: document::MAX_OPEN_BYTES,
        };
        let read = |offset, length| Command::ReadOpen {
            version: OLD,
            offset,
            length,
        };
        let (request, reply) = call(caller, Command::BeginOpen { limit: chunk });
        assert!(matches!(
            document::decode_response(&request, &reply).unwrap().outcome,
            Err(Failure::TooLarge)
        ));
        let (request, reply) = call(caller, begin());
        assert!(
            matches!(document::decode_response(&request, &reply).unwrap().outcome,
            Ok(Success::OpenSnapshot { version: OLD, editable: true, name: "document.customformat", length })
                if length == chunk + 1)
        );
        let (request, reply) = call(caller, read(chunk, 1));
        assert!(matches!(
            document::decode_response(&request, &reply).unwrap().outcome,
            Err(Failure::InvalidTransfer)
        ));

        let mut other = caller;
        other.process_instance = [99; 16];
        let (request, reply) = call(other, Command::Location);
        assert!(matches!(
            document::decode_response(&request, &reply).unwrap().outcome,
            Err(Failure::AccessDenied)
        ));
        let (request, reply) = call(other, read(0, chunk));
        assert!(matches!(
            document::decode_response(&request, &reply).unwrap().outcome,
            Err(Failure::AccessDenied)
        ));
        let (request, reply) = call(caller, read(0, chunk - 1));
        assert!(
            matches!(document::decode_response(&request, &reply).unwrap().outcome,
            Ok(Success::OpenChunk { version: OLD, offset: 0, bytes }) if bytes == &content[..chunk as usize - 1])
        );

        let (request, reply) = call(
            caller,
            Command::Save {
                expected: OLD,
                bytes: b"updated",
            },
        );
        let Ok(Success::Saved { version: updated }) =
            document::decode_response(&request, &reply).unwrap().outcome
        else {
            panic!("save did not return its version");
        };
        let (request, reply) = call(caller, read(chunk - 1, 2));
        assert!(
            matches!(document::decode_response(&request, &reply).unwrap().outcome,
            Ok(Success::OpenChunk { version: OLD, offset, bytes: &[255, 127] }) if offset == chunk - 1)
        );
        let (request, reply) = call(caller, read(0, 1));
        assert!(matches!(
            document::decode_response(&request, &reply).unwrap().outcome,
            Err(Failure::InvalidTransfer)
        ));
        let (request, reply) = call(caller, begin());
        assert!(
            matches!(document::decode_response(&request, &reply).unwrap().outcome,
            Ok(Success::OpenSnapshot { version, length: 7, .. }) if version == updated)
        );
        authority
            .revoke(target.session, RevokeReason::KeyRemoved)
            .unwrap();
        let (request, reply) = call(caller, Command::Location);
        assert!(matches!(
            document::decode_response(&request, &reply).unwrap().outcome,
            Err(Failure::AccessDenied)
        ));
        let (request, reply) = call(
            caller,
            Command::ReadOpen {
                version: updated,
                offset: 0,
                length: 7,
            },
        );
        assert!(matches!(
            document::decode_response(&request, &reply).unwrap().outcome,
            Err(Failure::AccessDenied)
        ));
    }

    #[test]
    fn session_document_commits_complete_chunked_edits_once() {
        verify_chunked_commit_revocation(|authority, _, target| {
            authority
                .revoke(target.session, RevokeReason::KeyRemoved)
                .unwrap();
        });
    }

    #[test]
    fn editor_lock_prevents_pending_chunked_commit() {
        verify_chunked_commit_revocation(|authority, caller, target| {
            let frame = wire::encode_request(&Request {
                version: PROTOCOL_VERSION,
                id: RequestId([38; 16]),
                command: Command::Lock {
                    session: target.session,
                },
            })
            .unwrap();
            let outsider = ExecutionIdentity {
                process_instance: [99; 16],
                ..caller
            };
            let reply = authority.dispatch_frame(outsider, &frame).unwrap();
            assert_eq!(
                wire::decode_response(&reply).unwrap().outcome,
                Err(ErrorCode::AccessDenied)
            );
            assert!(authority.pending_cleanup().unwrap().is_empty());
            let reply = authority.dispatch_frame(caller, &frame).unwrap();
            assert_eq!(
                wire::decode_response(&reply).unwrap().outcome,
                Ok(vault_protocol::Success::RevocationStarted)
            );
            assert_eq!(
                authority.pending_cleanup().unwrap(),
                [(target.session, RevokeReason::UserLocked)]
            );
        });
    }

    fn verify_chunked_commit_revocation(
        revoke: impl FnOnce(&Coordinator, ExecutionIdentity, EditTarget),
    ) {
        use vault_core::storage::envelope::{RecipientIdentity, RecipientKind, RecoverySecret};
        use vault_protocol::document::{self, Command, Failure, Request, Success};
        use vault_service::documents::endpoint::SessionDocument;

        #[derive(Debug, PartialEq)]
        enum Reply {
            Progress(RequestId, u32),
            Saved(VersionId),
            Discarded,
        }

        let (authority, intent) = fixture();
        let target = activate(&authority, &intent);
        let (temp, store, key, original) = seed(target);
        let scope = key.identity();
        let recovery = RecoverySecret::generate()
            .unwrap()
            .recipient_key(RecipientIdentity {
                kind: RecipientKind::Recovery,
                vault: target.vault,
                principal: intent.execution.principal,
                record_id: [92; 16],
                key_id: [93; 16],
            })
            .unwrap();
        let wrapped = recovery.wrap_collection(&key).unwrap();
        let mut worker = SessionDocument::new(target, vec![FOLDER.directory], store, key);
        let caller = intent.execution;
        let wrong = ExecutionIdentity {
            process_instance: [1; 16],
            ..caller
        };
        let mut call = |execution, id: u8, command| {
            let request = Request {
                id: RequestId([id; 16]),
                session: target.session,
                command,
            };
            let mut frame = vec![0; document::MAX_REQUEST_BYTES];
            let length = document::encode_request(&request, &mut frame).unwrap();
            let mut reply = Vec::new();
            worker
                .dispatch(&authority, execution, &frame[..length], |bytes| {
                    reply.extend_from_slice(bytes);
                    Ok::<_, ()>(())
                })
                .unwrap();
            match document::decode_response(&request, &reply).unwrap().outcome {
                Ok(Success::SaveProgress { transfer, received }) => {
                    Ok(Reply::Progress(transfer, received))
                }
                Ok(Success::Saved { version }) => Ok(Reply::Saved(version)),
                Ok(Success::SaveDiscarded) => Ok(Reply::Discarded),
                Ok(_) => panic!("unexpected document reply"),
                Err(error) => Err(error),
            }
        };
        let bytes = vec![0x91; document::MAX_CONTENT_BYTES + 144];
        let (first, rest) = bytes.split_at(document::MAX_CONTENT_BYTES);
        let begin = || Command::BeginSave {
            expected: OLD,
            length: bytes.len() as u32,
        };
        assert_eq!(
            call(
                caller,
                19,
                Command::BeginSave {
                    expected: OLD,
                    length: document::MAX_TRANSFER_BYTES + 1,
                }
            ),
            Err(Failure::TooLarge),
        );
        assert_eq!(call(wrong, 20, begin()), Err(Failure::AccessDenied));
        let Reply::Progress(transfer, 0) = call(caller, 20, begin()).unwrap() else {
            panic!("missing transfer token");
        };
        let chunk = |offset, bytes| Command::SaveChunk {
            transfer,
            offset,
            bytes,
        };
        assert_eq!(
            call(caller, 21, chunk(1, rest)),
            Err(Failure::InvalidTransfer)
        );
        assert_eq!(
            call(caller, 22, chunk(0, first)),
            Ok(Reply::Progress(transfer, first.len() as u32))
        );
        assert_eq!(
            call(caller, 23, chunk(0, first)),
            Ok(Reply::Progress(transfer, first.len() as u32))
        );
        assert_eq!(
            call(caller, 24, Command::CommitSave { transfer }),
            Err(Failure::InvalidTransfer)
        );
        assert_eq!(
            call(caller, 25, chunk(first.len() as u32, rest)),
            Ok(Reply::Progress(transfer, bytes.len() as u32))
        );
        let Reply::Saved(saved) = call(caller, 26, Command::CommitSave { transfer }).unwrap()
        else {
            panic!("missing committed version");
        };
        assert_eq!(
            call(caller, 27, Command::CommitSave { transfer }),
            Ok(Reply::Saved(saved))
        );

        let begin = || Command::BeginSave {
            expected: saved,
            length: 4,
        };
        let Reply::Progress(cancelled, 0) = call(caller, 28, begin()).unwrap() else {
            panic!("missing transfer token");
        };
        assert_eq!(
            call(
                caller,
                29,
                Command::CancelSave {
                    transfer: cancelled
                }
            ),
            Ok(Reply::Discarded)
        );
        assert_eq!(
            call(
                caller,
                30,
                Command::CommitSave {
                    transfer: cancelled
                }
            ),
            Err(Failure::InvalidTransfer)
        );
        let Reply::Progress(transfer, 0) = call(caller, 28, begin()).unwrap() else {
            panic!("missing replacement token");
        };
        assert_ne!(transfer, cancelled);
        assert_eq!(
            call(
                caller,
                31,
                Command::SaveChunk {
                    transfer,
                    offset: 0,
                    bytes: b"lost"
                }
            ),
            Ok(Reply::Progress(transfer, 4))
        );
        revoke(&authority, caller, target);
        assert_eq!(
            call(caller, 32, Command::CommitSave { transfer }),
            Err(Failure::AccessDenied)
        );
        drop(worker);

        let store = Store::open(&temp.0.join("vault.db"), scope).unwrap();
        let key = recovery.unwrap_collection(scope, &wrapped).unwrap();
        let head = store.head(&key).unwrap().unwrap();
        assert_eq!(head.sequence, original.sequence + 1);
        assert_eq!(read_version(&store, &key, head), (saved, bytes));
        assert_eq!(read_version(&store, &key, original), (OLD, b"old".to_vec()));
    }

    #[test]
    fn document_endpoint_reports_view_only_and_enforces_it_on_save() {
        use vault_protocol::document::{
            self, Command as DocCommand, Failure, Request as DocRequest, Success,
        };
        use vault_service::documents::endpoint::Endpoint;

        let (authority, intent) = view_fixture();
        let target = activate(&authority, &intent);
        let (_temp, mut store, key, original) = seed(target);
        let endpoint = Endpoint::new(target, vec![FOLDER.directory]);
        let mut open = DocRequest {
            id: RequestId([98; 16]),
            session: target.session,
            command: DocCommand::Open { limit: 7 },
        };
        let mut frame = vec![0; document::MAX_REQUEST_BYTES];
        let size = document::encode_request(&open, &mut frame).unwrap();
        endpoint
            .dispatch(
                &authority,
                &mut store,
                &key,
                intent.execution,
                &frame[..size],
                |reply| {
                    assert!(matches!(
                        document::decode_response(&open, reply).unwrap().outcome,
                        Ok(Success::Opened {
                            editable: false,
                            ..
                        })
                    ));
                    Ok::<_, ()>(())
                },
            )
            .unwrap();

        open.id = RequestId([99; 16]);
        open.command = DocCommand::Save {
            expected: OLD,
            bytes: b"updated",
        };
        let size = document::encode_request(&open, &mut frame).unwrap();
        endpoint
            .dispatch(
                &authority,
                &mut store,
                &key,
                intent.execution,
                &frame[..size],
                |reply| {
                    assert!(matches!(
                        document::decode_response(&open, reply).unwrap().outcome,
                        Err(Failure::AccessDenied)
                    ));
                    Ok::<_, ()>(())
                },
            )
            .unwrap();
        assert_eq!(read_version(&store, &key, original), (OLD, b"old".to_vec()));
    }
}
