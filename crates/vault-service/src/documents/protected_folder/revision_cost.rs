use std::{
    fs::{self, File, OpenOptions},
    io::{Seek, SeekFrom, Write},
    path::Path,
    time::Instant,
};

use rusqlite::Connection;
use vault_core::storage::envelope::CollectionIdentity;
use vault_protocol::VaultId;

use super::*;

#[test]
#[ignore = "measures retained storage and publication time for large saves"]
fn measure_protected_folder_revision_cost() {
    let scratch = std::env::temp_dir().join(format!(
        "mexasafe-revision-cost-{:032x}",
        u128::from_le_bytes(new_id().unwrap()),
    ));
    fs::create_dir(&scratch).unwrap();

    let identity = CollectionIdentity {
        vault: VaultId([1; 16]),
        collection: [2; 16],
        key_id: [3; 16],
    };
    let key = CollectionKey::generate(identity).unwrap();
    let store_path = scratch.join("sealed.sqlite");
    let mut store = Store::create(&store_path, identity).unwrap();
    let root = ManifestId {
        directory: [4; 16],
        revision: [5; 16],
    };
    store.stage_directory(&key, root, &[]).unwrap();
    let first = store.prepare(&key, None, root).unwrap();
    store.publish(first).unwrap();
    let mut folder = ProtectedStore {
        store: &mut store,
        key: &key,
        route: &[],
    };

    const MIB: u64 = 1024 * 1024;
    println!("file,save,source_bytes,object_bytes,manifest_and_commit_bytes,elapsed_ms");
    for mib in [64, 256] {
        let name = format!("binary-{mib}.bin");
        let source_path = scratch.join(&name);
        let mut source = File::create(&source_path).unwrap();
        let mut block = vec![0; MIB as usize];
        getrandom::fill(&mut block).unwrap();
        for _ in 0..mib {
            source.write_all(&block).unwrap();
        }
        drop(source);
        let mut target = new_file(&mut folder, &name);
        for save in 0..3u8 {
            if save != 0 {
                let mut source = OpenOptions::new().write(true).open(&source_path).unwrap();
                source.seek(SeekFrom::Start(mib * MIB / 2)).unwrap();
                source.write_all(&[save]).unwrap();
            }
            target = measure_save(&mut folder, &name, &source_path, &target, save);
        }
    }

    let name = "live.sqlite";
    let source_path = scratch.join(name);
    let live = Connection::open(&source_path).unwrap();
    live.execute_batch(
        "PRAGMA journal_mode=DELETE;
         CREATE TABLE payload (id INTEGER PRIMARY KEY, value BLOB);
         INSERT INTO payload VALUES (1, zeroblob(32 * 1024 * 1024));
         CREATE TABLE ledger (balance INTEGER);
         INSERT INTO ledger VALUES (0);",
    )
    .unwrap();
    let mut target = new_file(&mut folder, name);
    for save in 0..3u8 {
        if save != 0 {
            live.execute("UPDATE ledger SET balance = ?1", [save])
                .unwrap();
        }
        target = measure_save(&mut folder, name, &source_path, &target, save);
    }
    drop(live);
    drop(store);
    println!(
        "sealed_store_file_bytes={}",
        fs::metadata(store_path).unwrap().len()
    );
    fs::remove_dir_all(scratch).unwrap();
}

fn publish(write: VersionWrite<'_>, prepared: PreparedCommit) -> Result<Head, DocumentError> {
    Ok(write.publish(prepared)?)
}

fn new_file(folder: &mut ProtectedStore<'_>, name: &str) -> Target {
    folder
        .change(Change::NewFile(name), publish)
        .unwrap()
        .unwrap()
}

fn measure_save(
    folder: &mut ProtectedStore<'_>,
    name: &str,
    path: &Path,
    expected: &Target,
    save: u8,
) -> Target {
    let before = folder.store.quota_usage().unwrap();
    let mut plaintext = File::open(path).unwrap();
    let length = plaintext.metadata().unwrap().len();
    let start = Instant::now();
    let saved = folder
        .change(
            Change::Save {
                path: name,
                expected,
                length,
                plaintext: &mut plaintext,
                last_write_time: None,
            },
            publish,
        )
        .unwrap()
        .unwrap();
    let elapsed = start.elapsed().as_millis();
    let after = folder.store.quota_usage().unwrap();
    println!(
        "{name},{save},{length},{},{},{elapsed}",
        after.objects.used - before.objects.used,
        after.manifests.used - before.manifests.used + after.commits.used - before.commits.used,
    );
    saved
}
