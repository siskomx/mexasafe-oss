use std::{fs, path::PathBuf};

use rusqlite::Connection;
use vault_core::storage::{
    envelope::{CollectionIdentity, CollectionKey},
    manifest::{Entry, ManifestId, Name, Target},
    object::{CHUNK_BYTES, VersionId},
    sqlite::{Error, Store},
};
use vault_protocol::{ResourceId, VaultId};

#[path = "sqlite_store/history_properties.rs"]
mod history_properties;
#[path = "sqlite_store/performance.rs"]
mod performance;

const SCOPE: CollectionIdentity = CollectionIdentity {
    vault: VaultId([1; 16]),
    collection: [2; 16],
    key_id: [3; 16],
};

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        let mut nonce = [0; 16];
        getrandom::fill(&mut nonce).unwrap();
        let path = std::env::temp_dir().join(format!(
            "mexasafe-sqlite-{:032x}",
            u128::from_le_bytes(nonce)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }

    fn db(&self) -> PathBuf {
        self.0.join("vault.mexa")
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn root(revision: u8) -> ManifestId {
    ManifestId {
        directory: [4; 16],
        revision: [revision; 16],
    }
}

#[test]
fn directory_paths_stay_within_the_authenticated_snapshot() {
    let temp = Scratch::new();
    let key = CollectionKey::generate(SCOPE).unwrap();
    let mut store = Store::create(&temp.db(), SCOPE).unwrap();
    let accounts = ManifestId {
        directory: [5; 16],
        revision: [1; 16],
    };
    let month = ManifestId {
        directory: [6; 16],
        revision: [1; 16],
    };
    let file = store
        .stage_object(
            &key,
            ResourceId([7; 16]),
            VersionId([8; 16]),
            4,
            &b"test"[..],
        )
        .unwrap();
    let directory = |name, id| Entry {
        name: Name::new(name).unwrap(),
        target: Target::Directory(id),
    };
    store
        .stage_directory(
            &key,
            month,
            &[Entry {
                name: Name::new("Ledger.qbw").unwrap(),
                target: file,
            }],
        )
        .unwrap();
    store
        .stage_directory(&key, accounts, &[directory("December", month)])
        .unwrap();
    store
        .stage_directory(&key, root(1), &[directory("Accounts", accounts)])
        .unwrap();
    let first = store.prepare(&key, None, root(1)).unwrap();
    let first = store.publish(first).unwrap();
    store
        .stage_directory(&key, root(2), &[directory("Reports", accounts)])
        .unwrap();
    let next = store.prepare(&key, Some(first), root(2)).unwrap();
    let next = store.publish(next).unwrap();

    let (found, entries) = store
        .read_directory_path(&key, first.root, &["accounts", "DECEMBER"])
        .unwrap()
        .unwrap();
    assert_eq!(found, month);
    assert_eq!(entries[0].name.as_str(), "Ledger.qbw");
    assert!(
        store
            .read_directory_path(&key, next.root, &["Accounts"])
            .unwrap()
            .is_none()
    );
    assert!(
        store
            .read_directory_path(&key, next.root, &["Reports", "December", "Ledger.qbw"])
            .unwrap()
            .is_none()
    );
    assert!(matches!(
        store.read_directory_path(&key, first.root, &[".."]),
        Err(Error::InvalidRecord)
    ));

    let same_case = [
        directory("ACCOUNTS", accounts),
        directory("Accounts", month),
    ];
    store.stage_directory(&key, root(3), &same_case).unwrap();
    assert!(matches!(
        store.read_directory_path(&key, root(3), &["accounts"]),
        Err(Error::InvalidRecord)
    ));

    store
        .stage_directory(&key, root(4), &[directory("Old", first.root)])
        .unwrap();
    assert!(matches!(
        store.read_directory_path(&key, root(4), &["Old"]),
        Err(Error::InvalidRecord)
    ));
}

#[test]
fn published_snapshots_reopen_current_and_retained_encrypted_objects() {
    let temp = Scratch::new();
    let key = CollectionKey::generate(SCOPE).unwrap();
    let mut store = Store::create(&temp.db(), SCOPE).unwrap();
    let name = "private-synthetic-filename.txt";
    let values = [
        b"first-synthetic-plaintext".repeat(CHUNK_BYTES / 4),
        b"second-synthetic-plaintext".to_vec(),
    ];
    let mut expected = None;
    let mut creation_times = Vec::new();
    for (n, bytes) in values.iter().enumerate() {
        let revision = n as u8 + 1;
        let target = store
            .stage_object(
                &key,
                ResourceId([7; 16]),
                VersionId([revision; 16]),
                bytes.len() as u64,
                bytes.as_slice(),
            )
            .unwrap();
        let Target::File {
            created_at: Some(created_at),
            ..
        } = target
        else {
            panic!("new file version should carry its creation time");
        };
        creation_times.push(created_at);
        store
            .stage_directory(
                &key,
                root(revision),
                &[Entry {
                    name: Name::new(name).unwrap(),
                    target,
                }],
            )
            .unwrap();
        let prepared = store.prepare(&key, expected, root(revision)).unwrap();
        expected = Some(store.publish(prepared).unwrap());
    }
    drop(store);

    let store = Store::open(&temp.db(), SCOPE).unwrap();
    assert_eq!(store.head(&key).unwrap(), expected);
    let last = expected.unwrap();
    let first = store.previous_head(&key, last).unwrap().unwrap();
    assert_eq!(first, store.head_at(&key, 1).unwrap());
    assert_eq!(store.previous_head(&key, first).unwrap(), None);
    assert!(matches!(
        store.previous_head(
            &key,
            vault_core::storage::sqlite::Head {
                root: first.root,
                ..last
            }
        ),
        Err(Error::InvalidRecord)
    ));
    for (n, bytes) in values.iter().enumerate() {
        let head = store.head_at(&key, (n + 1) as u64).unwrap();
        let entries = store.read_directory(&key, head.root).unwrap();
        assert_eq!(entries[0].name.as_str(), name);
        assert!(matches!(
            entries[0].target,
            Target::File { created_at: Some(created_at), .. } if created_at == creation_times[n]
        ));
        let mut plaintext = Vec::new();
        store
            .read_object(&key, &entries[0].target, &mut plaintext)
            .unwrap();
        assert_eq!(&plaintext, bytes);
    }
    let database = fs::read(temp.db()).unwrap();
    for plaintext in [
        name.as_bytes(),
        b"first-synthetic-plaintext",
        b"second-synthetic-plaintext",
    ] {
        assert!(
            !database
                .windows(plaintext.len())
                .any(|window| window == plaintext)
        );
    }
}

#[test]
fn failed_object_staging_rolls_back_and_abandoned_root_stays_unpublished() {
    let temp = Scratch::new();
    let key = CollectionKey::generate(SCOPE).unwrap();
    let mut store = Store::create(&temp.db(), SCOPE).unwrap();
    let missing = Entry {
        name: Name::new("missing").unwrap(),
        target: Target::Directory(root(8)),
    };
    assert!(matches!(
        store.stage_directory(&key, root(1), &[missing]),
        Err(Error::MissingDependency)
    ));
    store.stage_directory(&key, root(1), &[]).unwrap();
    let initial = store.prepare(&key, None, root(1)).unwrap();
    let initial = store.publish(initial).unwrap();
    let object = ResourceId([7; 16]);
    let version = VersionId([8; 16]);
    assert!(matches!(
        store.stage_object(&key, object, version, 9, b"short".as_slice()),
        Err(Error::Object(_))
    ));
    let target = store
        .stage_object(&key, object, version, 5, b"short".as_slice())
        .unwrap();
    store
        .stage_directory(
            &key,
            root(2),
            &[Entry {
                name: Name::new("private").unwrap(),
                target,
            }],
        )
        .unwrap();
    let _abandoned = store.prepare(&key, Some(initial), root(2)).unwrap();
    drop(store);

    let reopened = Store::open(&temp.db(), SCOPE).unwrap();
    assert_eq!(reopened.head(&key).unwrap(), Some(initial));
}

#[test]
fn encrypted_snapshot_authenticates_the_full_object_and_serves_an_exact_range() {
    let temp = Scratch::new();
    let path = temp.db();
    let key = CollectionKey::generate(SCOPE).unwrap();
    let mut store = Store::create(&path, SCOPE).unwrap();
    let mut data = vec![0x17; CHUNK_BYTES + 1];
    data[CHUNK_BYTES] = 0x83;
    let target = store
        .stage_object(
            &key,
            ResourceId([7; 16]),
            VersionId([1; 16]),
            data.len() as u64,
            data.as_slice(),
        )
        .unwrap();
    assert!(
        store
            .snapshot_object(&key, &target, CHUNK_BYTES, || Ok(()))
            .is_err()
    );
    let mut snapshot = store
        .snapshot_object(&key, &target, data.len(), || Ok(()))
        .unwrap();
    let raw = Connection::open(&path).unwrap();
    raw.execute(
        "UPDATE object_parts SET body=zeroblob(length(body)) WHERE pos=4",
        [],
    )
    .unwrap();
    assert!(matches!(
        store.snapshot_object(&key, &target, data.len(), || Ok(())),
        Err(Error::Object(
            vault_core::storage::object::Error::Authentication
        ))
    ));
    let mut range = [0; 2];
    snapshot
        .read_range((CHUNK_BYTES - 1) as u64, &mut range)
        .unwrap();
    assert_eq!(range, [0x17, 0x83]);
    assert!(snapshot.read_range(CHUNK_BYTES as u64, &mut range).is_err());
}

#[test]
fn encrypted_file_backing_keeps_only_ciphertext_for_bounded_reads() {
    use std::io::{Seek, SeekFrom, Write};

    let temp = Scratch::new();
    let key = CollectionKey::generate(SCOPE).unwrap();
    let mut store = Store::create(&temp.db(), SCOPE).unwrap();
    let backing = temp.0.join("synthetic-snapshot");
    let mut data = vec![0xb5; 1024 * 1024 + CHUNK_BYTES + 1];
    data[CHUNK_BYTES] = 0x51;
    let target = store
        .stage_object(
            &key,
            ResourceId([7; 16]),
            VersionId([1; 16]),
            data.len() as u64,
            data.as_slice(),
        )
        .unwrap();
    let stage = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(&backing)
        .unwrap();
    let mut snapshot = store
        .snapshot_object_to(&key, &target, data.len(), stage, || Ok(()))
        .unwrap();
    let sealed = fs::read(&backing).unwrap();
    assert_eq!(
        sealed.len() as u64,
        vault_core::storage::object::sealed_length(data.len() as u64).unwrap()
    );
    assert!(!sealed.windows(64).any(|bytes| bytes == [0xb5; 64]));
    let mut output = [0; 2];
    snapshot
        .read_range((CHUNK_BYTES - 1) as u64, &mut output)
        .unwrap();
    assert_eq!(output, [0xb5, 0x51]);

    let mut redirected = fs::OpenOptions::new().write(true).open(backing).unwrap();
    redirected.seek(SeekFrom::Start(16)).unwrap();
    redirected.write_all(&[sealed[16] ^ 1]).unwrap();
    assert!(matches!(
        snapshot.read_range(0, &mut output),
        Err(vault_core::storage::object::Error::Authentication)
    ));
}

#[test]
fn encrypted_upload_replays_across_sealed_and_unfinished_chunks() {
    use std::io::{Read, Seek, SeekFrom, Write};
    use vault_core::storage::object::{ObjectIdentity, SealedUpload};

    let temp = Scratch::new();
    let path = temp.0.join("synthetic-upload");
    let identity = ObjectIdentity {
        vault: SCOPE.vault,
        object: ResourceId([7; 16]),
        version: VersionId([8; 16]),
    };
    let mut content = vec![0xab; CHUNK_BYTES * 2 + 3];
    content[CHUNK_BYTES..].fill(0x42);
    let backing = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(&path)
        .unwrap();
    let mut stage = SealedUpload::begin(identity, content.len() as u64, backing).unwrap();
    let split = CHUNK_BYTES + 1;
    stage.append(&content[..split]).unwrap();
    assert_eq!(stage.received(), split as u64);
    let replay = CHUNK_BYTES - 2;
    assert!(
        stage
            .matches(replay as u64, &content[replay..split])
            .unwrap()
    );
    assert!(!stage.matches(replay as u64, &[0xab, 0xab, 0x41]).unwrap());
    assert!(
        stage
            .matches(replay as u64, &content[replay..split + 1])
            .is_err()
    );
    let sealed = fs::read(&path).unwrap();
    assert_eq!(sealed.len(), 16 + CHUNK_BYTES + 16);
    assert!(!sealed.windows(64).any(|bytes| bytes == [0xab; 64]));
    stage.append(&content[split..]).unwrap();
    let mut reader = stage.finish().unwrap();
    let mut first = vec![0; CHUNK_BYTES];
    reader.read_exact(&mut first).unwrap();
    assert_eq!(first, content[..CHUNK_BYTES]);

    let mut corrupt = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .unwrap();
    let start = 16 + CHUNK_BYTES + 16;
    corrupt.seek(SeekFrom::Start(start as u64)).unwrap();
    let mut byte = [0];
    corrupt.read_exact(&mut byte).unwrap();
    corrupt.seek(SeekFrom::Start(start as u64)).unwrap();
    corrupt.write_all(&[byte[0] ^ 1]).unwrap();
    assert_eq!(
        reader.read(&mut first).unwrap_err().kind(),
        std::io::ErrorKind::InvalidData
    );
}

#[test]
fn copying_a_corrupt_retained_object_rolls_back_all_staged_parts_and_quota() {
    let temp = Scratch::new();
    let path = temp.db();
    let key = CollectionKey::generate(SCOPE).unwrap();
    let mut store = Store::create(&path, SCOPE).unwrap();
    let data = vec![0x17; CHUNK_BYTES + 1];
    let object = ResourceId([7; 16]);
    let version = VersionId([1; 16]);
    let source = store
        .stage_object(&key, object, version, data.len() as u64, data.as_slice())
        .unwrap();
    let before = store.quota_usage().unwrap();
    let raw = Connection::open(&path).unwrap();
    raw.execute("UPDATE object_parts SET body=zeroblob(length(body)) WHERE object=?1 AND version=?2 AND pos=4", rusqlite::params![&object.0[..], &version.0[..]]).unwrap();
    let next = VersionId([2; 16]);
    assert!(matches!(
        store.stage_copy(&key, &source, next, || Ok(())),
        Err(Error::Object(_))
    ));
    assert_eq!(store.quota_usage().unwrap(), before);
    let count: i64 = raw
        .query_row(
            "SELECT count(*) FROM objects WHERE object=?1 AND version=?2",
            rusqlite::params![&object.0[..], &next.0[..]],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(count, 0);
}

#[test]
fn competing_publication_is_compare_and_append_and_corrupt_head_fails_closed() {
    let temp = Scratch::new();
    let key = CollectionKey::generate(SCOPE).unwrap();
    let mut first = Store::create(&temp.db(), SCOPE).unwrap();
    let mut second = Store::open(&temp.db(), SCOPE).unwrap();
    first.stage_directory(&key, root(1), &[]).unwrap();
    second.stage_directory(&key, root(2), &[]).unwrap();
    let winner = first.prepare(&key, None, root(1)).unwrap();
    let contender = second.prepare(&key, None, root(2)).unwrap();
    let head = first.publish(winner).unwrap();
    assert!(matches!(second.publish(contender), Err(Error::Conflict)));
    assert_eq!(second.head(&key).unwrap(), Some(head));

    let next = second.prepare(&key, Some(head), root(2)).unwrap();
    let next = second.publish(next).unwrap();
    let raw = Connection::open(temp.db()).unwrap();
    raw.execute("UPDATE commits SET body=zeroblob(112) WHERE sequence=2", [])
        .unwrap();
    assert!(matches!(first.head(&key), Err(Error::InvalidRecord)));
    assert!(matches!(
        first.previous_head(&key, next),
        Err(Error::InvalidRecord)
    ));
    assert_eq!(first.head_at(&key, 1).unwrap(), head);
}

#[test]
fn opening_a_foreign_database_or_collection_fails_closed() {
    let temp = Scratch::new();
    let other = temp.0.join("foreign.db");
    let raw = Connection::open(&other).unwrap();
    raw.execute("CREATE TABLE unrelated(value TEXT)", [])
        .unwrap();
    assert!(matches!(
        Store::open(&other, SCOPE),
        Err(Error::UnsupportedDatabase)
    ));
    assert!(Store::open(&temp.db(), SCOPE).is_err());
    assert!(!temp.db().exists());
    let _: Store = Store::create(&temp.db(), SCOPE).unwrap();
    assert!(matches!(
        Store::create(&temp.db(), SCOPE),
        Err(Error::Io(_))
    ));
    let wrong = CollectionIdentity {
        collection: [99; 16],
        ..SCOPE
    };
    assert!(matches!(
        Store::open(&temp.db(), wrong),
        Err(Error::WrongCollection)
    ));
}

#[test]
fn exhausting_one_budget_preserves_reserved_metadata_and_retained_data() {
    use vault_core::storage::sqlite::{QuotaKind, QuotaLimits};

    let temp = Scratch::new();
    let key = CollectionKey::generate(SCOPE).unwrap();
    let path = temp.db();
    let limits = QuotaLimits {
        object_bytes: 37,
        manifest_bytes: 512,
        commit_bytes: vault_core::storage::sqlite::ROOT_COMMIT_BYTES,
    };
    let mut store = Store::create_with_limits(&path, SCOPE, limits).unwrap();
    let object = ResourceId([7; 16]);
    let first = store
        .stage_object(&key, object, VersionId([1; 16]), 5, b"first".as_slice())
        .unwrap();
    assert!(matches!(
        store.stage_object(&key, object, VersionId([2; 16]), 0, std::io::empty()),
        Err(Error::QuotaExceeded(QuotaKind::Object))
    ));
    store
        .stage_directory(
            &key,
            root(1),
            &[Entry {
                name: Name::new("retained.txt").unwrap(),
                target: first,
            }],
        )
        .unwrap();
    let prepared = store.prepare(&key, None, root(1)).unwrap();
    let head = store.publish(prepared).unwrap();

    store.stage_directory(&key, root(2), &[]).unwrap();
    let rejected = store.prepare(&key, Some(head), root(2)).unwrap();
    assert!(matches!(
        store.publish(rejected),
        Err(Error::QuotaExceeded(QuotaKind::Commit))
    ));
    assert_eq!(store.head(&key).unwrap(), Some(head));
    drop(store);

    let store = Store::open(&path, SCOPE).unwrap();
    let usage = store.quota_usage().unwrap();
    assert_eq!(usage.objects.used, usage.objects.limit);
    assert_eq!(usage.commits.used, usage.commits.limit);
    assert!(usage.manifests.used < usage.manifests.limit);
    let entries = store.read_directory(&key, head.root).unwrap();
    let mut output = Vec::new();
    store
        .read_object(&key, &entries[0].target, &mut output)
        .unwrap();
    assert_eq!(output, b"first");
}

#[test]
fn revision_flood_stops_at_quota_without_purging_history() {
    use vault_core::storage::sqlite::{QuotaKind, QuotaLimits, ROOT_COMMIT_BYTES};

    const RETAINED: u8 = 16;
    let temp = Scratch::new();
    let key = CollectionKey::generate(SCOPE).unwrap();
    let limits = QuotaLimits {
        commit_bytes: u64::from(RETAINED) * ROOT_COMMIT_BYTES,
        ..QuotaLimits::default()
    };
    let path = temp.db();
    let mut store = Store::create_with_limits(&path, SCOPE, limits).unwrap();
    let object = ResourceId([9; 16]);
    let first = store
        .stage_object(&key, object, VersionId([1; 16]), 1, &[1][..])
        .unwrap();
    store
        .stage_directory(
            &key,
            root(1),
            &[Entry {
                name: Name::new("Revision").unwrap(),
                target: first,
            }],
        )
        .unwrap();
    let prepared = store.prepare(&key, None, root(1)).unwrap();
    let mut heads = vec![store.publish(prepared).unwrap()];
    for revision in 2..=RETAINED * 2 {
        let head = *heads.last().unwrap();
        let before = store.quota_usage().unwrap();
        let write = store.begin_version_write().unwrap();
        let next = write
            .stage_object(&key, object, VersionId([revision; 16]), 1, &[revision][..])
            .unwrap();
        write
            .stage_directory(
                &key,
                root(revision),
                &[Entry {
                    name: Name::new("Revision").unwrap(),
                    target: next,
                }],
            )
            .unwrap();
        let prepared = write.prepare(&key, head, root(revision)).unwrap();
        let result = write.publish(prepared);
        if revision <= RETAINED {
            heads.push(result.unwrap());
        } else {
            assert!(matches!(
                result,
                Err(Error::QuotaExceeded(QuotaKind::Commit))
            ));
            assert_eq!(store.head(&key).unwrap(), Some(head));
            assert_eq!(store.quota_usage().unwrap(), before);
        }
    }
    drop(store);

    let store = Store::open(&path, SCOPE).unwrap();
    assert_eq!(store.head(&key).unwrap(), heads.last().copied());
    assert_eq!(
        store.quota_usage().unwrap().commits.used,
        limits.commit_bytes
    );
    for (index, expected) in heads.iter().enumerate() {
        let revision = index as u8 + 1;
        let retained = store.head_at(&key, u64::from(revision)).unwrap();
        assert_eq!(retained, *expected);
        let entries = store.read_directory(&key, retained.root).unwrap();
        let mut output = Vec::new();
        store
            .read_object(&key, &entries[0].target, &mut output)
            .unwrap();
        assert_eq!(output, [revision]);
    }
}

#[test]
fn quota_charges_roll_back_and_v1_migration_accounts_for_retained_history() {
    let temp = Scratch::new();
    let key = CollectionKey::generate(SCOPE).unwrap();
    let path = temp.db();
    let mut store = Store::create(&path, SCOPE).unwrap();
    let object = ResourceId([7; 16]);
    let version = VersionId([2; 16]);
    let empty = store.quota_usage().unwrap();
    assert!(matches!(
        store.stage_object(&key, object, version, 7, b"short".as_slice()),
        Err(Error::Object(_))
    ));
    assert_eq!(store.quota_usage().unwrap(), empty);
    let mut target = store
        .stage_object(&key, object, version, 5, b"short".as_slice())
        .unwrap();
    if let Target::File { created_at, .. } = &mut target {
        *created_at = None;
    }
    store
        .stage_directory(
            &key,
            root(1),
            &[Entry {
                name: Name::new("retained").unwrap(),
                target,
            }],
        )
        .unwrap();
    let commit = store.prepare(&key, None, root(1)).unwrap();
    let head = store.publish(commit).unwrap();
    let mut before = store.quota_usage().unwrap();
    assert!(store.checkpoint_time(&key, head).unwrap().is_some());
    let raw = Connection::open(&path).unwrap();
    raw.execute("UPDATE commits SET sealed_time=zeroblob(48)", [])
        .unwrap();
    assert!(matches!(
        store.checkpoint_time(&key, head),
        Err(Error::InvalidRecord)
    ));
    drop(raw);
    drop(store);

    // Rebuild the two-column commit table and the original quota charge.
    before.commits.used = 112;
    for prior_schema in [8, 5, 6, 7] {
        let prior = Connection::open(&path).unwrap();
        prior
            .execute_batch(
                "ALTER TABLE commits DROP COLUMN sealed_time;
            UPDATE quota SET used=112 WHERE kind=3;",
            )
            .unwrap();
        if prior_schema != 8 {
            prior
                .execute("DROP TABLE workspace_checkpoints", [])
                .unwrap();
        }
        prior
            .pragma_update(None, "user_version", prior_schema)
            .unwrap();
        drop(prior);
        let migrated = Store::open(&path, SCOPE).unwrap();
        assert_eq!(migrated.checkpoint_time(&key, head).unwrap(), None);
        let entries = migrated.read_directory(&key, head.root).unwrap();
        assert!(matches!(
            entries[0].target,
            Target::File {
                created_at: None,
                last_write_time: None,
                ..
            }
        ));
        assert_eq!(migrated.quota_usage().unwrap(), before);
    }

    // Remove only the new metadata to reproduce the v1 layout with real
    // encrypted objects, directory snapshots and a selected root.
    let legacy = Connection::open(&path).unwrap();
    legacy
        .execute_batch(
            "ALTER TABLE commits DROP COLUMN sealed_time;
             DROP TABLE quota; DROP TABLE edit_checkpoints; DROP TABLE workspace_checkpoints;
             DROP TABLE history_retention; DROP TABLE history_rule; PRAGMA user_version=1;",
        )
        .unwrap();
    drop(legacy);
    let migrated = Store::open(&path, SCOPE).unwrap();
    assert_eq!(migrated.quota_usage().unwrap(), before);
    assert_eq!(migrated.head(&key).unwrap(), Some(head));
    let legacy = Connection::open(&path).unwrap();
    let schema: i64 = legacy
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .unwrap();
    assert_eq!(schema, 10);
    let entries = migrated.read_directory(&key, head.root).unwrap();
    assert!(matches!(
        entries[0].target,
        Target::File {
            created_at: None,
            ..
        }
    ));
}

#[test]
fn reclamation_retains_old_nested_objects_and_returns_abandoned_capacity() {
    let temp = Scratch::new();
    let key = CollectionKey::generate(SCOPE).unwrap();
    let path = temp.db();
    let mut store = Store::create(&path, SCOPE).unwrap();
    let retained = ResourceId([7; 16]);
    let stale = ResourceId([9; 16]);
    let version = VersionId([1; 16]);
    let old = store
        .stage_object(&key, retained, version, 3, b"old".as_slice())
        .unwrap();
    let child = ManifestId {
        directory: [8; 16],
        revision: [1; 16],
    };
    store
        .stage_directory(
            &key,
            child,
            &[Entry {
                name: Name::new("historic").unwrap(),
                target: old,
            }],
        )
        .unwrap();
    store
        .stage_directory(
            &key,
            root(1),
            &[Entry {
                name: Name::new("archive").unwrap(),
                target: Target::Directory(child),
            }],
        )
        .unwrap();
    let first = store.prepare(&key, None, root(1)).unwrap();
    let first = store.publish(first).unwrap();
    store.stage_directory(&key, root(2), &[]).unwrap();
    let second = store.prepare(&key, Some(first), root(2)).unwrap();
    let second = store.publish(second).unwrap();

    let uncommitted = store
        .stage_object(&key, stale, version, 4, b"lost".as_slice())
        .unwrap();
    store
        .stage_directory(
            &key,
            root(3),
            &[Entry {
                name: Name::new("abandoned").unwrap(),
                target: uncommitted,
            }],
        )
        .unwrap();
    let prepared = store.prepare(&key, Some(second), root(3)).unwrap();
    let before = store.quota_usage().unwrap();
    assert!(matches!(
        store.reclaim_unpublished(&key, first),
        Err(Error::Conflict)
    ));
    assert_eq!(store.quota_usage().unwrap(), before);
    let reclaimed = store.reclaim_unpublished(&key, second).unwrap();
    assert_eq!(reclaimed.objects, 1);
    assert_eq!(reclaimed.manifests, 1);
    let after = store.quota_usage().unwrap();
    assert_eq!(
        before.objects.used - after.objects.used,
        reclaimed.object_bytes
    );
    assert_eq!(
        before.manifests.used - after.manifests.used,
        reclaimed.manifest_bytes
    );
    assert_eq!(before.commits, after.commits);
    assert!(matches!(store.publish(prepared), Err(Error::Conflict)));
    assert!(matches!(
        store.read_directory(&key, root(3)),
        Err(Error::MissingDependency)
    ));
    assert_eq!(store.head(&key).unwrap(), Some(second));
    assert_eq!(store.head_at(&key, 1).unwrap(), first);
    let old_dir = store.read_directory(&key, child).unwrap();
    let mut output = Vec::new();
    store
        .read_object(&key, &old_dir[0].target, &mut output)
        .unwrap();
    assert_eq!(output, b"old");
    assert_eq!(store.reclaim_unpublished(&key, second).unwrap().objects, 0);
}

#[test]
fn malformed_retained_data_aborts_reclamation_and_preserves_staging() {
    let temp = Scratch::new();
    let key = CollectionKey::generate(SCOPE).unwrap();
    let path = temp.db();
    let mut store = Store::create(&path, SCOPE).unwrap();
    let target = store
        .stage_object(
            &key,
            ResourceId([7; 16]),
            VersionId([1; 16]),
            3,
            b"old".as_slice(),
        )
        .unwrap();
    store
        .stage_directory(
            &key,
            root(1),
            &[Entry {
                name: Name::new("historic").unwrap(),
                target,
            }],
        )
        .unwrap();
    let first = store.prepare(&key, None, root(1)).unwrap();
    let first = store.publish(first).unwrap();
    store.stage_directory(&key, root(2), &[]).unwrap();
    let second = store.prepare(&key, Some(first), root(2)).unwrap();
    let second = store.publish(second).unwrap();
    store.stage_directory(&key, root(3), &[]).unwrap();
    let before = store.quota_usage().unwrap();

    let raw = Connection::open(&path).unwrap();
    raw.execute(
        "UPDATE object_parts SET body=zeroblob(length(body)) WHERE pos=1",
        [],
    )
    .unwrap();
    assert!(matches!(
        store.reclaim_unpublished(&key, second),
        Err(Error::Object(_))
    ));
    assert_eq!(store.quota_usage().unwrap(), before);
    assert!(store.read_directory(&key, root(3)).unwrap().is_empty());
    assert!(matches!(
        store.reclaim_unpublished(&key, second),
        Err(Error::Object(_))
    ));

    raw.execute(
        "UPDATE commits SET body=zeroblob(length(body)) WHERE sequence=1",
        [],
    )
    .unwrap();
    assert!(matches!(
        store.reclaim_unpublished(&key, second),
        Err(Error::InvalidRecord)
    ));
    assert_eq!(store.quota_usage().unwrap(), before);
}

#[test]
fn recovery_backup_restores_current_and_historic_data_in_a_new_location() {
    use vault_core::{
        policy::PrincipalId,
        storage::{
            envelope::{RecipientIdentity, RecipientKind, recovery::PackageKey},
            sqlite_backup::restore_into,
        },
    };

    let temp = Scratch::new();
    let identity = RecipientIdentity {
        vault: SCOPE.vault,
        kind: RecipientKind::Recovery,
        principal: PrincipalId([11; 16]),
        record_id: [12; 16],
        key_id: [13; 16],
    };
    let unlock = PackageKey::generate().unwrap();
    let package = unlock.create(identity).unwrap();
    let recipient = unlock.unlock(identity, &package).unwrap();
    let key = CollectionKey::generate(SCOPE).unwrap();
    let recovery_envelope = recipient.recipient_key().wrap_collection(&key).unwrap();
    let mut store = Store::create(&temp.db(), SCOPE).unwrap();
    let content = [
        b"first retained data".as_slice(),
        b"current retained data".as_slice(),
    ];
    let mut expected = None;
    for (index, bytes) in content.iter().enumerate() {
        let revision = index as u8 + 1;
        let target = store
            .stage_object(
                &key,
                ResourceId([12; 16]),
                VersionId([revision; 16]),
                bytes.len() as u64,
                *bytes,
            )
            .unwrap();
        store
            .stage_directory(
                &key,
                root(revision),
                &[Entry {
                    name: Name::new("protected.txt").unwrap(),
                    target,
                }],
            )
            .unwrap();
        let prepared = store.prepare(&key, expected, root(revision)).unwrap();
        expected = Some(store.publish(prepared).unwrap());
    }
    let expected = expected.unwrap();
    let backup = temp.0.join("offline-backup");
    store
        .backup_to(&backup, &key, expected, &recovery_envelope)
        .unwrap();

    drop(store);
    drop(key);
    drop(recipient);
    let offline_key = zeroize::Zeroizing::new(*unlock.material_for_offline_custody());
    drop(unlock);
    fs::remove_file(temp.db()).unwrap();

    let recovery = PackageKey::from_offline_material(offline_key)
        .unlock(identity, &package)
        .unwrap();
    let recovery = recovery.recipient_key();
    let new_vault = temp.0.join("recovered");
    assert_eq!(
        restore_into(&backup, &new_vault, SCOPE, recovery, expected).unwrap(),
        expected
    );
    let key = recovery
        .unwrap_collection(SCOPE, &recovery_envelope)
        .unwrap();
    let restored = Store::open(&new_vault.join("vault.db"), SCOPE).unwrap();
    assert_eq!(restored.head(&key).unwrap(), Some(expected));
    for (index, bytes) in content.iter().enumerate() {
        let head = restored.head_at(&key, index as u64 + 1).unwrap();
        let directory = restored.read_directory(&key, head.root).unwrap();
        let mut plaintext = Vec::new();
        restored
            .read_object(&key, &directory[0].target, &mut plaintext)
            .unwrap();
        assert_eq!(&plaintext, bytes);
    }
}

#[test]
fn backup_restore_refuses_tampering_stale_checkpoints_and_existing_targets() {
    use vault_core::{
        policy::PrincipalId,
        storage::{
            envelope::{RecipientIdentity, RecipientKind, RecoverySecret},
            sqlite_backup::{Error as BackupError, restore_into},
        },
    };

    let temp = Scratch::new();
    let key = CollectionKey::generate(SCOPE).unwrap();
    let secret = RecoverySecret::generate().unwrap();
    let identity = RecipientIdentity {
        vault: SCOPE.vault,
        kind: RecipientKind::Recovery,
        principal: PrincipalId([11; 16]),
        record_id: [12; 16],
        key_id: [13; 16],
    };
    let recipient = secret.recipient_key(identity).unwrap();
    let envelope = recipient.wrap_collection(&key).unwrap();
    let mut store = Store::create(&temp.db(), SCOPE).unwrap();
    store.stage_directory(&key, root(1), &[]).unwrap();
    let prepared = store.prepare(&key, None, root(1)).unwrap();
    let head = store.publish(prepared).unwrap();
    let backup = temp.0.join("backup");
    store.backup_to(&backup, &key, head, &envelope).unwrap();
    assert!(matches!(
        store.backup_to(&backup, &key, head, &envelope),
        Err(BackupError::Io(_))
    ));

    let restored = temp.0.join("restore");
    let stale = vault_core::storage::sqlite::Head {
        root: root(2),
        ..head
    };
    assert!(matches!(
        restore_into(&backup, &restored, SCOPE, &recipient, stale),
        Err(BackupError::WrongCheckpoint)
    ));
    assert!(!restored.exists());
    let other = RecoverySecret::generate()
        .unwrap()
        .recipient_key(identity)
        .unwrap();
    assert!(matches!(
        restore_into(&backup, &restored, SCOPE, &other, head),
        Err(BackupError::Envelope(_))
    ));
    fs::create_dir(&restored).unwrap();
    fs::write(restored.join("keep"), b"existing").unwrap();
    assert!(matches!(
        restore_into(&backup, &restored, SCOPE, &recipient, head),
        Err(BackupError::Io(_))
    ));
    assert_eq!(fs::read(restored.join("keep")).unwrap(), b"existing");

    let damaged = temp.0.join("damaged");
    let manifest_path = backup.join("backup.manifest");
    #[cfg(unix)]
    {
        let snapshot = backup.join("vault.db");
        let moved = temp.0.join("linked-snapshot");
        fs::rename(&snapshot, &moved).unwrap();
        std::os::unix::fs::symlink(&moved, &snapshot).unwrap();
        assert!(matches!(
            restore_into(&backup, &damaged, SCOPE, &recipient, head),
            Err(BackupError::Io(_))
        ));
        assert!(!damaged.exists());
        fs::remove_file(&snapshot).unwrap();
        fs::rename(moved, snapshot).unwrap();
    }
    let mut manifest = fs::read(&manifest_path).unwrap();
    let offset = manifest.len() - 1;
    manifest[offset] ^= 1;
    fs::write(&manifest_path, &manifest).unwrap();
    assert!(matches!(
        restore_into(&backup, &damaged, SCOPE, &recipient, head),
        Err(BackupError::InvalidManifest)
    ));
    assert!(!damaged.exists());
    manifest[offset] ^= 1;
    fs::write(manifest_path, manifest).unwrap();
    let db_path = backup.join("vault.db");
    let mut db = fs::read(&db_path).unwrap();
    db[0] ^= 1;
    fs::write(db_path, db).unwrap();
    assert!(matches!(
        restore_into(&backup, &damaged, SCOPE, &recipient, head),
        Err(BackupError::DatabaseMismatch)
    ));
    assert!(!damaged.exists());
}
