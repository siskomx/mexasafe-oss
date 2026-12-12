use std::{env, fs, time::Instant};

use vault_core::{
    policy::{Grant, PrincipalId},
    storage::envelope::CollectionIdentity,
};
use vault_protocol::{
    Operation, ProfileId, RequestId, ResourceId, SessionId, VaultId,
    database::{self, Access, Command, Reply, Request},
};

use crate::{
    auth::ledger::{Ledger, LedgerKey},
    coordinator::{ApprovalIntent, AuthenticationEvidence},
    sessions::{PresenceProfile, RevokeReason},
};

use super::*;

#[test]
fn server_host_rejects_local_socket_paths_and_connection_parameters() {
    assert!(valid_host("database-01.example.invalid"));
    for invalid in [
        "",
        "/var/run/postgresql",
        "localhost dbname=other",
        "-host",
        "host..local",
    ] {
        assert!(!valid_host(invalid));
    }
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "requires the disposable PostgreSQL TLS fixture"]
async fn postgres_audit_delivery_commits_verified_segments_and_scopes_uploaders() {
    let ca_path = std::path::PathBuf::from(env::var_os("MEXASAFE_TEST_PG_CA").unwrap());
    let directory = ca_path.parent().unwrap();
    let ca = fs::read(&ca_path).unwrap();
    let uploader = Endpoint {
        host: "localhost",
        port: env::var("MEXASAFE_TEST_PG_PORT").unwrap().parse().unwrap(),
        database: "mexasafe_audit_fixture",
        user: "fixture_audit_uploader",
        password: b"synthetic-audit-uploader-password",
        trusted_ca_der: &ca,
    };
    let auditor = Endpoint {
        user: "fixture_audit_reader",
        password: b"synthetic-audit-reader-password",
        ..uploader
    };
    let other = Endpoint {
        user: "fixture_audit_other",
        password: b"synthetic-audit-other-password",
        ..uploader
    };
    let vault = VaultId([0x24; 16]);
    let key = || LedgerKey::from_protected_storage(vault, zeroize::Zeroizing::new([0x29; 32]));
    let ledger_path = directory.join("audit-ledger.sqlite");
    let ledger = Ledger::create(&ledger_path, key()).unwrap();
    let target = DocumentTarget {
        session: SessionId([0x26; 16]),
        resource: ResourceId([0x27; 16]),
        vault,
    };
    let caller = ExecutionIdentity {
        principal: PrincipalId([0x28; 16]),
        logon: 1,
        windows_session: 2,
        process_instance: [0x2a; 16],
        profile: ProfileId([0x2b; 16]),
    };
    let append = |ledger: &Ledger| {
        ledger
            .record_database_admission(target, caller, DatabaseAccess::Read)
            .unwrap();
    };
    append(&ledger);
    append(&ledger);
    let archive = directory.join("first.mxda");
    let receipt = ledger.export_database_audit(&archive).unwrap();
    for endpoint in [other, auditor] {
        assert!(matches!(
            audit_archive::deliver(endpoint, vault, &ledger, &archive, receipt).await,
            Err(Error::Engine(error))
                if error.code() == Some(&tokio_postgres::error::SqlState::INSUFFICIENT_PRIVILEGE)
        ));
    }
    let still_active = ledger
        .export_database_audit(&directory.join("before-ack.mxda"))
        .unwrap();
    assert_eq!(still_active, receipt);
    append(&ledger);
    audit_archive::deliver(uploader, vault, &ledger, &archive, receipt)
        .await
        .unwrap();
    audit_archive::deliver(uploader, vault, &ledger, &archive, receipt)
        .await
        .unwrap();

    let fork = Ledger::create(&directory.join("audit-fork.sqlite"), key()).unwrap();
    append(&fork);
    let fork_path = directory.join("fork.mxda");
    let fork_receipt = fork.export_database_audit(&fork_path).unwrap();
    assert!(matches!(
        audit_archive::deliver(uploader, vault, &fork, &fork_path, fork_receipt).await,
        Err(Error::Engine(error))
            if error.code() == Some(&tokio_postgres::error::SqlState::INVALID_PARAMETER_VALUE)
    ));

    let next = directory.join("next.mxda");
    let continuation = ledger.export_database_audit(&next).unwrap();
    assert_eq!(continuation.previous, receipt.through);
    assert_eq!(continuation.through.sequence, 3);
    audit_archive::deliver(uploader, vault, &ledger, &next, continuation)
        .await
        .unwrap();
    assert_eq!(
        ledger.verify_database_audit().unwrap(),
        continuation.through
    );

    for _ in 0..257 {
        append(&ledger);
    }
    let receiver = destination_binding(
        uploader.host,
        uploader.port,
        uploader.database,
        uploader.trusted_ca_der,
    );
    let pinned = ledger.prepare_managed_audit(receiver).unwrap().unwrap();
    assert_eq!(pinned.receipt.previous, continuation.through);
    assert_eq!(pinned.receipt.through.sequence, 259);
    let manual = directory.join("manual-during-pending.mxda");
    let manual_receipt = ledger.export_database_audit(&manual).unwrap();
    assert!(
        ledger
            .acknowledge_database_audit_archive(&manual, manual_receipt)
            .is_err()
    );
    audit_archive::upload(uploader, vault, &pinned.body, pinned.receipt)
        .await
        .unwrap();
    drop(ledger);
    let ledger = Ledger::open(&ledger_path, key()).unwrap();
    append(&ledger);
    assert!(ledger.prepare_managed_audit([0x77; 32]).is_err());
    let retry = ledger.prepare_managed_audit(receiver).unwrap().unwrap();
    assert_eq!(retry.receipt, pinned.receipt);
    assert_eq!(retry.body, pinned.body);
    assert!(
        audit_archive::deliver_pending(uploader, vault, &ledger)
            .await
            .unwrap()
    );
    let tail = ledger.prepare_managed_audit(receiver).unwrap().unwrap();
    assert_eq!(tail.receipt.previous, pinned.receipt.through);
    assert_eq!(tail.receipt.through.sequence, 261);
    assert!(
        audit_archive::deliver_pending(uploader, vault, &ledger)
            .await
            .unwrap()
    );
    assert!(
        !audit_archive::deliver_pending(uploader, vault, &ledger)
            .await
            .unwrap()
    );
    let admission = ledger
        .record_database_admission(target, caller, DatabaseAccess::Write)
        .unwrap();
    ledger
        .record_database_outcome(admission, ledger::DatabaseWriteOutcome::Unconfirmed)
        .unwrap();
    assert_eq!(
        ledger.database_outcomes().unwrap(),
        [(262, ledger::DatabaseWriteOutcome::Unconfirmed)],
    );
    let uncertain = ledger.prepare_managed_audit(receiver).unwrap().unwrap();
    assert!(
        audit_archive::deliver_pending(uploader, vault, &ledger)
            .await
            .unwrap()
    );

    let sql = "SELECT checksum, archive FROM mexasafe_audit.segments ORDER BY received_at";
    let (config, tls) = connection_config(uploader).unwrap();
    let (client, connection) = config.connect(tls).await.unwrap();
    let driver = tokio::spawn(connection);
    for statement in [sql, "DELETE FROM mexasafe_audit.segments"] {
        let denied = client.query(statement, &[]).await.unwrap_err();
        assert_eq!(
            denied.code(),
            Some(&tokio_postgres::error::SqlState::INSUFFICIENT_PRIVILEGE)
        );
    }
    driver.abort();

    let (config, tls) = connection_config(auditor).unwrap();
    let (client, connection) = config.connect(tls).await.unwrap();
    let driver = tokio::spawn(connection);
    let rows = client.query(sql, &[]).await.unwrap();
    let retained = [
        (fs::read(archive).unwrap(), receipt),
        (fs::read(next).unwrap(), continuation),
        (pinned.body, pinned.receipt),
        (tail.body, tail.receipt),
        (uncertain.body, uncertain.receipt),
    ];
    assert_eq!(rows.len(), retained.len());
    for (row, (body, expected)) in rows.iter().zip(retained) {
        assert_eq!(row.get::<_, Vec<u8>>(0), expected.sha256);
        assert_eq!(row.get::<_, Vec<u8>>(1), body);
    }
    driver.abort();
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "requires the disposable PostgreSQL TLS fixture"]
async fn postgres_tls_roles_ciphertext_and_session_cancellation() {
    let port = env::var("MEXASAFE_TEST_PG_PORT").unwrap().parse().unwrap();
    let ca = fs::read(env::var_os("MEXASAFE_TEST_PG_CA").unwrap()).unwrap();
    let vault = VaultId([1; 16]);
    let resource = ResourceId([7; 16]);
    let other_resource = ResourceId([6; 16]);
    let writer = ExecutionIdentity {
        principal: PrincipalId([2; 16]),
        logon: 1,
        windows_session: 2,
        process_instance: [3; 16],
        profile: ProfileId([4; 16]),
    };
    let reader = ExecutionIdentity {
        principal: PrincipalId([5; 16]),
        process_instance: [8; 16],
        ..writer
    };
    let authority = Arc::new(Coordinator::new(
        [1; 8],
        8,
        vec![
            Grant {
                principal: writer.principal,
                vault,
                resources: vec![resource, other_resource],
                operations: vec![Operation::DatabaseWrite],
            },
            Grant {
                principal: reader.principal,
                vault,
                resources: vec![resource],
                operations: vec![Operation::DatabaseRead],
            },
        ],
    ));
    let key = CollectionKey::generate(CollectionIdentity {
        vault,
        collection: [9; 16],
        key_id: [10; 16],
    })
    .unwrap();
    let session = |execution: ExecutionIdentity, resource, operation| {
        let intent = ApprovalIntent {
            execution,
            vault,
            resources: vec![resource],
            operations: vec![operation],
            credential: execution.principal.0,
            presence_profile: PresenceProfile::ConnectionMonitored,
            expires_at: u64::MAX,
        };
        let attempt = authority
            .begin_database_authentication(u64::MAX, intent)
            .unwrap();
        authority
            .activate(
                attempt.session,
                AuthenticationEvidence {
                    challenge: attempt.challenge,
                    credential: execution.principal.0,
                    execution,
                    presence_profile: PresenceProfile::ConnectionMonitored,
                    presence_valid_until: u64::MAX,
                },
            )
            .unwrap();
        DocumentTarget {
            session: attempt.session,
            vault,
            resource,
        }
    };
    let read_target = session(reader, resource, Operation::DatabaseRead);
    let write_target = session(writer, resource, Operation::DatabaseWrite);
    let lock_target = session(writer, resource, Operation::DatabaseWrite);
    let wrong_target = session(writer, other_resource, Operation::DatabaseWrite);
    let endpoint = Endpoint {
        host: "localhost",
        port,
        database: "mexasafe_fixture",
        user: "fixture_reader",
        password: b"synthetic-reader-password",
        trusted_ca_der: &ca,
    };
    let writer_endpoint = || Endpoint {
        user: "fixture_writer",
        password: b"synthetic-writer-password",
        ..endpoint
    };
    let limited = Endpoint {
        database: "mexasafe_capacity",
        ..writer_endpoint()
    };
    let mut first = Gateway::connect(Arc::clone(&authority), write_target, writer, &key, limited)
        .await
        .unwrap();
    let mut second = Gateway::connect(Arc::clone(&authority), lock_target, writer, &key, limited)
        .await
        .unwrap();
    let a = RecordId([1; 16]);
    let b = RecordId([2; 16]);
    let put = |id| Put {
        id,
        expected_revision: 0,
        value: b"synthetic quota record",
    };
    let (first_result, second_result) = tokio::join!(first.put(put(a)), second.put(put(b)));
    let (winner, denied) = match (first_result, second_result) {
        (Ok(1), Err(Error::Capacity)) => (a, b),
        (Err(Error::Capacity), Ok(1)) => (b, a),
        result => panic!("expected one insertion and one quota rejection, got {result:?}"),
    };
    assert_frame(
        &mut first,
        writer,
        write_target.session,
        Command::Put {
            record: denied,
            expected_revision: 0,
            value: b"rejected synthetic record",
        },
        Reply::Capacity,
    )
    .await;
    assert_eq!(
        first
            .put(Put {
                id: winner,
                expected_revision: 1,
                value: b"updated synthetic record"
            })
            .await
            .unwrap(),
        2
    );
    assert_frame(
        &mut first,
        writer,
        write_target.session,
        Command::Put {
            record: winner,
            expected_revision: 2,
            value: b"rejected at history capacity",
        },
        Reply::Capacity,
    )
    .await;
    assert_frame(
        &mut first,
        writer,
        write_target.session,
        Command::Put {
            record: winner,
            expected_revision: 1,
            value: b"stale revision",
        },
        Reply::Conflict,
    )
    .await;
    drop((first, second));
    assert!(
        Gateway::connect(
            Arc::clone(&authority),
            read_target,
            reader,
            &key,
            Endpoint {
                host: "127.0.0.1",
                ..endpoint
            },
        )
        .await
        .is_err()
    );
    assert!(matches!(
        Gateway::connect(
            Arc::clone(&authority),
            wrong_target,
            writer,
            &key,
            writer_endpoint(),
        )
        .await,
        Err(Error::WrongBinding)
    ));
    let audit_path = std::path::PathBuf::from(env::var_os("MEXASAFE_TEST_PG_SNAPSHOT").unwrap())
        .with_file_name("admission.db");
    let audit = Ledger::create(
        &audit_path,
        LedgerKey::from_protected_storage(vault, zeroize::Zeroizing::new([91; 32])),
    )
    .unwrap();
    let mut read = Gateway::connect(Arc::clone(&authority), read_target, reader, &key, endpoint)
        .await
        .unwrap()
        .with_audit(&audit);
    let mut write = Gateway::connect(
        Arc::clone(&authority),
        write_target,
        writer,
        &key,
        writer_endpoint(),
    )
    .await
    .unwrap()
    .with_audit(&audit);
    let mut blocker = Gateway::connect(
        Arc::clone(&authority),
        lock_target,
        writer,
        &key,
        writer_endpoint(),
    )
    .await
    .unwrap();
    assert!(
        write
            .client
            .query("SELECT body FROM mexasafe.records", &[])
            .await
            .is_err()
    );
    assert!(
        read.client
            .execute("DELETE FROM mexasafe.records", &[])
            .await
            .is_err()
    );
    assert!(
        read.client
            .query("SELECT body FROM mexasafe.record_history", &[])
            .await
            .is_err()
    );
    assert!(
        read.client
            .query("SELECT mexasafe.put_record(NULL,NULL,NULL,NULL)", &[])
            .await
            .is_err()
    );
    assert!(
        write
            .client
            .query("SELECT mexasafe.begin_restore(NULL)", &[])
            .await
            .is_err()
    );

    let mut id = [0; 16];
    getrandom::fill(&mut id).unwrap();
    let record = RecordId(id);
    let value = b"synthetic protected PostgreSQL record";
    assert!(read.read(record, |row| row.is_none()).await.unwrap());
    assert!(matches!(
        write.read(record, |_| ()).await,
        Err(Error::Authority(_))
    ));
    let write_command = Command::Put {
        record,
        expected_revision: 0,
        value,
    };
    assert_frame(
        &mut write,
        writer,
        write_target.session,
        Command::Describe,
        Reply::Described {
            access: Access::Write,
            resource,
            label: "Synthetic PostgreSQL database",
        },
    )
    .await;
    assert_frame(
        &mut write,
        reader,
        write_target.session,
        Command::Describe,
        Reply::Denied,
    )
    .await;
    assert_frame(
        &mut write,
        writer,
        write_target.session,
        Command::Status,
        Reply::Active(Access::Write),
    )
    .await;
    assert_frame(
        &mut write,
        reader,
        write_target.session,
        write_command,
        Reply::Denied,
    )
    .await;
    assert_frame(
        &mut write,
        writer,
        read_target.session,
        write_command,
        Reply::Denied,
    )
    .await;
    assert_frame(
        &mut read,
        reader,
        read_target.session,
        write_command,
        Reply::Denied,
    )
    .await;
    assert_frame(
        &mut write,
        writer,
        write_target.session,
        write_command,
        Reply::Written(1),
    )
    .await;
    assert_frame(
        &mut write,
        writer,
        write_target.session,
        write_command,
        Reply::Conflict,
    )
    .await;
    assert_frame(
        &mut read,
        reader,
        read_target.session,
        Command::Read(record),
        Reply::Found { revision: 1, value },
    )
    .await;
    assert!(
        read.read(record, |row| row
            .is_some_and(|row| row.value == value && row.revision == 1))
            .await
            .unwrap()
    );
    let raw = read
        .client
        .query_one(
            "SELECT body FROM mexasafe.records WHERE id=$1",
            &[&record.0.as_slice()],
        )
        .await
        .unwrap();
    let stored: &[u8] = raw.get(0);
    assert!(!stored.windows(value.len()).any(|window| window == value));
    let before = audit.verify_database_audit().unwrap();
    assert!(before.sequence > 0);
    let held = rusqlite::Connection::open(&audit_path).unwrap();
    held.execute_batch("BEGIN IMMEDIATE").unwrap();
    assert!(matches!(
        read.read(record, |_| panic!("audit failure must not deliver a row"))
            .await,
        Err(Error::Audit(_)),
    ));
    held.execute_batch("ROLLBACK").unwrap();
    assert_eq!(audit.verify_database_audit().unwrap(), before);
    assert!(read.read(record, |row| row.is_some()).await.unwrap());
    assert_eq!(
        audit.verify_database_audit().unwrap().sequence,
        before.sequence + 1
    );

    let tx = blocker.client.transaction().await.unwrap();
    let lock = tx
        .query_one(
            "SELECT mexasafe.put_record($1,$2,$3,$4)",
            &[&resource.0.as_slice(), &record.0.as_slice(), &1i64, &stored],
        )
        .await
        .unwrap();
    assert_eq!(lock.get::<_, Option<i64>>(0), Some(2));
    let started = Instant::now();
    let (result, _) = tokio::join!(
        write.put(Put {
            id: record,
            expected_revision: 1,
            value: b"staged"
        }),
        async {
            sleep(Duration::from_millis(120)).await;
            authority
                .revoke(write_target.session, RevokeReason::KeyRemoved)
                .unwrap();
        },
    );
    assert!(matches!(
        result,
        Err(Error::Authority(_) | Error::Engine(_))
    ));
    assert!(started.elapsed() < Duration::from_millis(900));
    assert_frame(
        &mut write,
        writer,
        write_target.session,
        Command::Describe,
        Reply::Denied,
    )
    .await;
    assert_frame(
        &mut write,
        writer,
        write_target.session,
        Command::Status,
        Reply::Denied,
    )
    .await;
    tx.rollback().await.unwrap();
    assert!(
        read.read(record, |row| row
            .is_some_and(|row| row.revision == 1 && row.value == value))
            .await
            .unwrap()
    );

    // The independently approved session still works after this session is revoked.
    assert_eq!(
        blocker
            .put(Put {
                id: record,
                expected_revision: 1,
                value: b"last committed synthetic value"
            })
            .await
            .unwrap(),
        2
    );
    assert!(
        read.read(record, |row| row.is_some_and(
            |row| row.revision == 2 && row.value == b"last committed synthetic value"
        ))
        .await
        .unwrap()
    );
    use ledger::DatabaseWriteOutcome::{Committed, Rejected};
    assert_eq!(
        audit.database_outcomes().unwrap(),
        [(2, Committed), (4, Rejected), (9, Rejected)],
    );
    assert_frame(
        &mut blocker,
        reader,
        lock_target.session,
        Command::Lock,
        Reply::Denied,
    )
    .await;
    assert_frame(
        &mut blocker,
        writer,
        lock_target.session,
        Command::Lock,
        Reply::Locked,
    )
    .await;
    assert_frame(
        &mut blocker,
        writer,
        lock_target.session,
        Command::Status,
        Reply::Denied,
    )
    .await;
    assert_frame(
        &mut read,
        reader,
        read_target.session,
        Command::Status,
        Reply::Active(Access::Read),
    )
    .await;
    snapshot_roundtrip(endpoint, &key, resource, record).await;
}

async fn snapshot_roundtrip(
    endpoint: Endpoint<'_>,
    key: &CollectionKey,
    resource: ResourceId,
    record: RecordId,
) {
    let source = Endpoint {
        user: "fixture_backup",
        password: b"synthetic-backup-password",
        ..endpoint
    };
    let destination = Endpoint {
        database: "mexasafe_stage",
        user: "fixture_restore",
        password: b"synthetic-restore-password",
        ..endpoint
    };
    let binding = backup::Binding::for_endpoint(key.identity(), resource, source);
    let path = std::path::PathBuf::from(env::var_os("MEXASAFE_TEST_PG_SNAPSHOT").unwrap());
    let checkpoint = backup::capture(source, binding, key, &path).await.unwrap();
    assert!(backup::capture(source, binding, key, &path).await.is_err());
    let snapshot = fs::read(path).unwrap();
    backup::verify(snapshot.as_slice(), binding, key, checkpoint).unwrap();
    let value = b"last committed synthetic value";
    assert!(!snapshot.windows(value.len()).any(|bytes| bytes == value));
    assert!(matches!(
        backup::restore(
            Endpoint {
                database: "mexasafe_wrong_stage",
                ..destination
            },
            snapshot.as_slice(),
            binding,
            key,
            checkpoint,
        )
        .await,
        Err(backup::Error::DestinationUnavailable),
    ));
    let wrong = backup::Checkpoint([0; 32]);
    assert!(matches!(
        backup::restore(destination, snapshot.as_slice(), binding, key, wrong).await,
        Err(backup::Error::WrongCheckpoint),
    ));
    backup::restore(destination, snapshot.as_slice(), binding, key, checkpoint)
        .await
        .unwrap();
    assert!(matches!(
        backup::restore(destination, snapshot.as_slice(), binding, key, checkpoint).await,
        Err(backup::Error::DestinationUnavailable),
    ));

    let (config, tls) = connection_config(destination).unwrap();
    let (client, connection) = config.connect(tls).await.unwrap();
    let driver = tokio::spawn(connection);
    let restored = client
        .query_one("SELECT id, revision, body FROM mexasafe.records", &[])
        .await
        .unwrap();
    let id: &[u8] = restored.get(0);
    let revision: i64 = restored.get(1);
    let body: &[u8] = restored.get(2);
    assert_eq!(id, record.0);
    assert_eq!(revision, 2);
    let context = sealed::Context {
        resource,
        record,
        revision: 2,
    };
    assert_eq!(sealed::open(key, context, body).unwrap().as_slice(), value);
    let historical = client
        .query_one(
            "SELECT id, revision, body FROM mexasafe.record_history",
            &[],
        )
        .await
        .unwrap();
    let old_id: &[u8] = historical.get(0);
    let old_revision: i64 = historical.get(1);
    let old_body: &[u8] = historical.get(2);
    assert_eq!(old_id, record.0);
    assert_eq!(old_revision, 1);
    assert_eq!(
        sealed::open(
            key,
            sealed::Context {
                revision: 1,
                ..context
            },
            old_body
        )
        .unwrap()
        .as_slice(),
        b"synthetic protected PostgreSQL record"
    );
    driver.abort();
}

async fn assert_frame(
    gateway: &mut Gateway<'_>,
    caller: ExecutionIdentity,
    session: SessionId,
    command: Command<'_>,
    expected: Reply<'_>,
) {
    let mut frame = [0; database::MAX_REQUEST_BYTES];
    let id = RequestId([12; 16]);
    let used = database::encode_request(
        Request {
            id,
            session,
            command,
        },
        &mut frame,
    )
    .unwrap();
    gateway
        .dispatch_with_label(
            caller,
            &frame[..used],
            Some("Synthetic PostgreSQL database"),
            |reply| {
                assert!(database::decode_reply(id, reply).unwrap() == expected);
                Ok::<(), std::convert::Infallible>(())
            },
        )
        .await
        .unwrap();
}
