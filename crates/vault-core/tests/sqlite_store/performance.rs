//! Opt-in measurements using synthetic data and the normal SQLite store.

use std::{
    fs,
    time::{Duration, Instant},
};

use vault_core::{
    policy::PrincipalId,
    storage::{
        envelope::{RecipientIdentity, RecipientKind, RecoverySecret},
        sqlite_backup::restore_into,
    },
};

use super::{CollectionKey, Entry, Name, ResourceId, SCOPE, Scratch, Store, VersionId, root};

const KIB: usize = 1024;
const MIB: usize = KIB * KIB;
const FILES: usize = 1024;
const EDITED: usize = 896;
const EDITS: u8 = 32;

fn file_size(index: usize) -> usize {
    match index {
        0..896 => 32 * KIB,
        896..1016 => 256 * KIB,
        _ => 8 * MIB,
    }
}

fn resource(index: usize) -> ResourceId {
    ResourceId((index as u128 + 1).to_le_bytes())
}

#[test]
#[ignore = "performance measurement with 1024 synthetic files"]
fn sqlite_performance_baseline() {
    let scratch = Scratch::new();
    let path = scratch.db();
    let key = CollectionKey::generate(SCOPE).unwrap();
    let mut store = Store::create(&path, SCOPE).unwrap();
    let mut entries = Vec::with_capacity(FILES);
    let initial_bytes: usize = (0..FILES).map(file_size).sum();

    let start = Instant::now();
    for index in 0..FILES {
        let bytes = vec![index as u8; file_size(index)];
        let target = store
            .stage_object(
                &key,
                resource(index),
                VersionId([1; 16]),
                bytes.len() as u64,
                bytes.as_slice(),
            )
            .unwrap();
        entries.push(Entry {
            name: Name::new(&format!("file-{index:04}.bin")).unwrap(),
            target,
        });
    }
    store.stage_directory(&key, root(1), &entries).unwrap();
    let prepared = store.prepare(&key, None, root(1)).unwrap();
    let initial = store.publish(prepared).unwrap();
    let import = start.elapsed();
    drop(entries);

    let mut head = initial;
    let mut save = Vec::with_capacity(usize::from(EDITS));
    let mut data = vec![0; file_size(EDITED)];
    for revision in 2..=EDITS + 1 {
        data.fill(revision);
        let start = Instant::now();
        let mut entries = store.read_directory(&key, head.root).unwrap();
        entries[EDITED].target = store
            .stage_object(
                &key,
                resource(EDITED),
                VersionId([revision; 16]),
                data.len() as u64,
                data.as_slice(),
            )
            .unwrap();
        store
            .stage_directory(&key, root(revision), &entries)
            .unwrap();
        let prepared = store.prepare(&key, Some(head), root(revision)).unwrap();
        head = store.publish(prepared).unwrap();
        save.push(start.elapsed());
    }
    assert_eq!(head.sequence, u64::from(EDITS) + 1);
    let sqlite_bytes = fs::metadata(&path).unwrap().len();

    drop(store);
    let start = Instant::now();
    let store = Store::open(&path, SCOPE).unwrap();
    assert_eq!(store.head(&key).unwrap(), Some(head));
    let reopen = start.elapsed();
    let mut reads = Vec::with_capacity(usize::from(EDITS));
    let mut output = Vec::with_capacity(data.len());
    for _ in 0..EDITS {
        output.clear();
        let start = Instant::now();
        let entries = store.read_directory(&key, head.root).unwrap();
        store
            .read_object(&key, &entries[EDITED].target, &mut output)
            .unwrap();
        reads.push(start.elapsed());
        assert_eq!(output, data);
    }

    let recovery = RecoverySecret::generate()
        .unwrap()
        .recipient_key(RecipientIdentity {
            vault: SCOPE.vault,
            kind: RecipientKind::Recovery,
            principal: PrincipalId([5; 16]),
            record_id: [6; 16],
            key_id: [7; 16],
        })
        .unwrap();
    let envelope = recovery.wrap_collection(&key).unwrap();
    let backup_dir = scratch.0.join("backup");
    let restore_dir = scratch.0.join("restore");
    let start = Instant::now();
    store.backup_to(&backup_dir, &key, head, &envelope).unwrap();
    let backup = start.elapsed();
    let start = Instant::now();
    assert_eq!(
        restore_into(&backup_dir, &restore_dir, SCOPE, &recovery, head).unwrap(),
        head
    );
    let restore = start.elapsed();

    let restored = Store::open(&restore_dir.join("vault.db"), SCOPE).unwrap();
    assert_eq!(restored.head(&key).unwrap(), Some(head));
    let entries = restored.read_directory(&key, initial.root).unwrap();
    assert_eq!(entries.len(), FILES);
    let large_index = FILES - 1;
    let mut large = Vec::with_capacity(file_size(large_index));
    restored
        .read_object(&key, &entries[large_index].target, &mut large)
        .unwrap();
    assert_eq!(large.len(), file_size(large_index));
    assert!(large.iter().all(|&byte| byte == large_index as u8));
    output.clear();
    restored
        .read_object(&key, &entries[EDITED].target, &mut output)
        .unwrap();
    assert_eq!(output.len(), file_size(EDITED));
    assert!(output.iter().all(|&byte| byte == EDITED as u8));
    let entries = restored.read_directory(&key, head.root).unwrap();
    output.clear();
    restored
        .read_object(&key, &entries[EDITED].target, &mut output)
        .unwrap();
    assert_eq!(output, data);

    println!(
        "files={FILES} initial_bytes={initial_bytes} retained_roots={} sqlite_bytes={sqlite_bytes}",
        head.sequence
    );
    println!("operation,samples,p50_ms,p95_ms");
    report("stage_and_publish", &mut [import]);
    report("save_256_kib", &mut save);
    report("reopen_and_read_head", &mut [reopen]);
    report("read_256_kib", &mut reads);
    report("backup", &mut [backup]);
    report("verify_and_restore", &mut [restore]);
}

fn report(operation: &str, samples: &mut [Duration]) {
    samples.sort_unstable();
    let percentile = |percent: usize| {
        samples[(samples.len() * percent).div_ceil(100) - 1].as_secs_f64() * 1_000.0
    };
    println!(
        "{operation},{},{:.3},{:.3}",
        samples.len(),
        percentile(50),
        percentile(95)
    );
}
