use std::{convert::Infallible, fs, path::PathBuf};

use vault_core::{policy::Grant, storage::envelope::CollectionIdentity};
use vault_protocol::{
    Operation, ProfileId, RequestId, SessionId, VaultId,
    database::{self, Command, Reply, Request},
};

use super::*;
use crate::{
    auth::ledger::{Ledger, LedgerKey},
    coordinator::{ApprovalIntent, AuthenticationEvidence},
    sessions::{PresenceProfile, RevokeReason},
};

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn framed_sqlite_calls_preserve_scoped_access_and_encrypted_history() {
    use vault_core::{
        policy::PrincipalId,
        storage::{
            envelope::{RecipientIdentity, RecipientKind, RecoverySecret},
            sqlite_backup,
        },
    };

    let scratch = Scratch(std::env::temp_dir().join(format!(
        "mexasafe-adapter-{:032x}",
        u128::from_be_bytes(fresh_id().unwrap()),
    )));
    fs::create_dir(&scratch.0).unwrap();
    let path = scratch.0.join("database.db");
    let scope = CollectionIdentity {
        vault: VaultId([1; 16]),
        collection: [2; 16],
        key_id: [3; 16],
    };
    let key = CollectionKey::generate(scope).unwrap();
    let resource = ResourceId([4; 16]);
    let mut store = Store::create(&path, scope).unwrap();
    let initial = provision_empty(&mut store, &key, resource).unwrap();
    let actor = ExecutionIdentity {
        principal: PrincipalId([5; 16]),
        logon: 1,
        windows_session: 2,
        process_instance: [6; 16],
        profile: ProfileId([7; 16]),
    };
    let second = ExecutionIdentity {
        principal: PrincipalId([8; 16]),
        process_instance: [9; 16],
        ..actor
    };
    let authority = Coordinator::new(
        [9; 8],
        5,
        vec![
            Grant {
                principal: actor.principal,
                vault: scope.vault,
                resources: vec![resource],
                operations: vec![
                    Operation::DatabaseWrite,
                    Operation::DatabaseRead,
                    Operation::View,
                    Operation::Edit,
                ],
            },
            Grant {
                principal: second.principal,
                vault: scope.vault,
                resources: vec![resource],
                operations: vec![Operation::DatabaseRead],
            },
        ],
    );
    let intent = |caller: ExecutionIdentity, operations| ApprovalIntent {
        execution: caller,
        vault: scope.vault,
        resources: vec![resource],
        operations,
        credential: caller.principal.0,
        presence_profile: PresenceProfile::ConnectionMonitored,
        expires_at: u64::MAX,
    };
    assert!(
        authority
            .begin_database_authentication(
                u64::MAX,
                intent(actor, vec![Operation::View, Operation::DatabaseRead]),
            )
            .is_err()
    );
    assert!(authority.begin_database_authentication(
        u64::MAX, intent(second, vec![Operation::DatabaseWrite]),
    ).is_err());
    assert!(
        authority
            .begin_database_authentication(u64::MAX, intent(actor, vec![Operation::DatabaseAdmin]),)
            .is_err()
    );
    let activate = |caller, operations, database| {
        let intent = intent(caller, operations);
        let attempt = if database {
            authority.begin_database_authentication(u64::MAX, intent)
        } else {
            authority.begin_authentication(u64::MAX, intent)
        }
        .unwrap();
        authority
            .activate(
                attempt.session,
                AuthenticationEvidence {
                    challenge: attempt.challenge,
                    credential: caller.principal.0,
                    execution: caller,
                    presence_profile: PresenceProfile::ConnectionMonitored,
                    presence_valid_until: u64::MAX,
                },
            )
            .unwrap();
        DocumentTarget {
            session: attempt.session,
            vault: scope.vault,
            resource,
        }
    };
    let document = activate(actor, vec![Operation::View, Operation::Edit], false);
    let write = activate(actor, vec![Operation::DatabaseWrite], true);
    let read = activate(second, vec![Operation::DatabaseRead], true);

    let record = RecordId([11; 16]);
    let journal = scratch.0.join("ledger.sqlite");
    let audit = Ledger::create(
        &journal,
        LedgerKey::from_protected_storage(scope.vault, zeroize::Zeroizing::new([21; 32])),
    )
    .unwrap();
    let value = b"synthetic relational value that must never appear unencrypted on disk";
    let create = Command::Put {
        record,
        expected_revision: 0,
        value,
    };
    let lookup = Command::Read(record);
    let label = "Synthetic database";
    let exchange = |store: &mut Store, target, caller, session: SessionId, command, expected| {
        let mut gateway = Gateway::bind(&authority, target, caller, store, &key)
            .unwrap()
            .with_audit(Some(&audit));
        let id = RequestId([12; 16]);
        let mut frame = [0; database::MAX_REQUEST_BYTES];
        let used = database::encode_request(
            Request {
                id,
                session,
                command,
            },
            &mut frame,
        )
        .unwrap();
        if matches!(command, Command::Describe) {
            gateway
                .dispatch_frame(&frame[..used], |response| {
                    assert!(database::decode_reply(id, response).unwrap() == Reply::Denied);
                    Ok::<_, Infallible>(())
                })
                .unwrap();
        }
        gateway
            .dispatch_with_label(&frame[..used], Some(label), |response| {
                assert!(database::decode_reply(RequestId([13; 16]), response).is_err());
                assert!(database::decode_reply(id, response).unwrap() == expected);
                Ok::<_, Infallible>(())
            })
            .unwrap();
    };
    for (target, caller, session, expected) in [
        (
            write,
            actor,
            write.session,
            Reply::Described {
                access: database::Access::Write,
                resource,
                label,
            },
        ),
        (
            read,
            second,
            read.session,
            Reply::Described {
                access: database::Access::Read,
                resource,
                label,
            },
        ),
        (document, actor, document.session, Reply::Denied),
        (write, second, write.session, Reply::Denied),
        (write, actor, read.session, Reply::Denied),
    ] {
        exchange(
            &mut store,
            target,
            caller,
            session,
            Command::Describe,
            expected,
        );
    }
    exchange(
        &mut store,
        document,
        actor,
        document.session,
        create,
        Reply::Denied,
    );
    exchange(
        &mut store,
        write,
        actor,
        write.session,
        lookup,
        Reply::Denied,
    );
    exchange(
        &mut store,
        read,
        second,
        read.session,
        create,
        Reply::Denied,
    );
    exchange(
        &mut store,
        write,
        second,
        write.session,
        create,
        Reply::Denied,
    );
    exchange(
        &mut store,
        write,
        actor,
        document.session,
        create,
        Reply::Denied,
    );
    assert_eq!(audit.verify_database_audit().unwrap().sequence, 0);
    exchange(
        &mut store,
        read,
        second,
        read.session,
        lookup,
        Reply::Missing,
    );
    assert!(authority.authorize_view(actor, write).is_err());
    assert_eq!(store.head(&key).unwrap(), Some(initial));

    for _ in 0..65 {
        exchange(
            &mut store,
            write,
            actor,
            write.session,
            Command::Status,
            Reply::Active(database::Access::Write),
        );
    }
    exchange(
        &mut store,
        read,
        second,
        read.session,
        Command::Status,
        Reply::Active(database::Access::Read),
    );
    exchange(
        &mut store,
        write,
        second,
        write.session,
        Command::Status,
        Reply::Denied,
    );
    let held = rusqlite::Connection::open(&journal).unwrap();
    held.execute_batch("BEGIN IMMEDIATE").unwrap();
    exchange(
        &mut store,
        write,
        actor,
        write.session,
        create,
        Reply::Failed,
    );
    held.execute_batch("ROLLBACK").unwrap();
    assert_eq!(store.head(&key).unwrap(), Some(initial));
    assert_eq!(audit.verify_database_audit().unwrap().sequence, 1);
    exchange(
        &mut store,
        write,
        actor,
        write.session,
        create,
        Reply::Written(1),
    );
    exchange(
        &mut store,
        write,
        actor,
        write.session,
        create,
        Reply::Conflict,
    );
    let created = store.head(&key).unwrap().unwrap();
    assert_eq!(created.sequence, 2);
    drop(store);
    let bytes = fs::read(&path).unwrap();
    assert!(!bytes.windows(value.len()).any(|window| window == value));
    let mut store = Store::open(&path, scope).unwrap();
    exchange(
        &mut store,
        read,
        second,
        read.session,
        lookup,
        Reply::Found { revision: 1, value },
    );
    let next = b"updated";
    exchange(
        &mut store,
        write,
        actor,
        write.session,
        Command::Put {
            record,
            expected_revision: 1,
            value: next,
        },
        Reply::Written(2),
    );
    assert_eq!(store.head_at(&key, created.sequence).unwrap(), created);

    exchange(
        &mut store,
        write,
        second,
        write.session,
        Command::Lock,
        Reply::Denied,
    );
    exchange(
        &mut store,
        write,
        actor,
        read.session,
        Command::Lock,
        Reply::Denied,
    );
    assert!(authority.pending_cleanup().unwrap().is_empty());
    exchange(
        &mut store,
        write,
        actor,
        write.session,
        Command::Lock,
        Reply::Locked,
    );
    assert_eq!(
        authority.pending_cleanup().unwrap(),
        [(write.session, RevokeReason::UserLocked)]
    );
    exchange(
        &mut store,
        write,
        actor,
        write.session,
        Command::Describe,
        Reply::Denied,
    );
    exchange(
        &mut store,
        write,
        actor,
        write.session,
        Command::Status,
        Reply::Denied,
    );
    let before = store.head(&key).unwrap();
    exchange(
        &mut store,
        write,
        actor,
        write.session,
        create,
        Reply::Denied,
    );
    assert!(matches!(
        authority.publish_database(actor, write, || -> Result<(), ()> {
            panic!("revoked writes must not publish");
        }),
        Err(PublishError::Authority(_))
    ));
    assert_eq!(store.head(&key).unwrap(), before);
    exchange(
        &mut store,
        read,
        second,
        read.session,
        lookup,
        Reply::Found {
            revision: 2,
            value: next,
        },
    );

    let recovery = RecoverySecret::generate()
        .unwrap()
        .recipient_key(RecipientIdentity {
            kind: RecipientKind::Recovery,
            vault: scope.vault,
            principal: PrincipalId([14; 16]),
            record_id: [15; 16],
            key_id: [16; 16],
        })
        .unwrap();
    let checkpoint = before.unwrap();
    let backup = scratch.0.join("backup");
    let restored = scratch.0.join("restored");
    store
        .backup_to(
            &backup,
            &key,
            checkpoint,
            &recovery.wrap_collection(&key).unwrap(),
        )
        .unwrap();
    let digest = sqlite_backup::verify(&backup, scope, &recovery, checkpoint, None).unwrap();
    sqlite_backup::restore_verified_into(&backup, &restored, scope, &recovery, checkpoint, digest)
        .unwrap();
    let sealed = scratch.0.join("sealed");
    std::fs::create_dir(&sealed).unwrap();
    let (length, sealed_digest) = store
        .pin_backup_source()
        .unwrap()
        .copy_sealed_to(&sealed.join("vault.db"))
        .unwrap();
    let create = |path: &std::path::Path| std::fs::create_dir(path);
    assert!(
        sqlite_backup::restore_sealed(
            &sealed,
            &scratch.0.join("bad"),
            &key,
            length,
            [0; 32],
            create
        )
        .is_err()
    );
    assert!(!scratch.0.join("bad").exists());
    let head = sqlite_backup::restore_sealed(
        &sealed,
        &scratch.0.join("sealed-restored"),
        &key,
        length,
        sealed_digest,
        create,
    )
    .unwrap();
    assert_eq!(Some(head), store.head(&key).unwrap());
    let mut restored = Store::open(&restored.join("vault.db"), scope).unwrap();
    exchange(
        &mut restored,
        read,
        second,
        read.session,
        lookup,
        Reply::Found {
            revision: 2,
            value: next,
        },
    );

    // Four successful reads have consumed four calls, including the request
    // for an absent row. Reading a restored container uses the same budget.
    for _ in 4..64 {
        exchange(
            &mut store,
            read,
            second,
            read.session,
            lookup,
            Reply::Found {
                revision: 2,
                value: next,
            },
        );
    }
    exchange(
        &mut store,
        read,
        second,
        read.session,
        lookup,
        Reply::Capacity,
    );
    use crate::auth::ledger::DatabaseWriteOutcome::{Committed, Rejected};
    assert_eq!(audit.verify_database_audit().unwrap().sequence, 70);
    assert_eq!(
        audit.database_outcomes().unwrap(),
        [(2, Committed), (4, Rejected), (7, Committed)],
    );
}
