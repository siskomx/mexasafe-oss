#![cfg(target_os = "linux")]

use std::{fs, path::PathBuf};

use vault_core::storage::{
    commit::{Error, Store},
    envelope::{CollectionIdentity, CollectionKey},
    manifest::{Entry, ManifestId, Name, Target},
    object::VersionId,
};
use vault_protocol::{ResourceId, VaultId};

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        let mut random = [0; 16];
        getrandom::fill(&mut random).unwrap();
        let path = std::env::temp_dir().join(format!(
            "mexasafe-commit-{:032x}",
            u128::from_le_bytes(random)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn key() -> CollectionKey {
    CollectionKey::generate(CollectionIdentity {
        vault: VaultId([1; 16]),
        collection: [2; 16],
        key_id: [3; 16],
    })
    .unwrap()
}

fn root(revision: u8) -> ManifestId {
    ManifestId {
        directory: [4; 16],
        revision: [revision; 16],
    }
}

#[test]
fn reopened_store_reads_current_and_retained_encrypted_versions() {
    let dir = Scratch::new();
    let key = key();
    let store = Store::open(&dir.0).unwrap();
    let object = ResourceId([8; 16]);
    let versions = [b"first contents".as_slice(), b"second contents".as_slice()];
    let mut expected = None;
    for (index, contents) in versions.into_iter().enumerate() {
        let revision = index as u8 + 1;
        let target = store
            .stage_object(
                &key,
                object,
                VersionId([revision; 16]),
                contents.len() as u64,
                contents,
            )
            .unwrap();
        let entry = Entry {
            name: Name::new("private.txt").unwrap(),
            target,
        };
        store
            .stage_directory(&key, root(revision), &[entry])
            .unwrap();
        expected = Some(
            store
                .prepare(&key, expected, root(revision))
                .unwrap()
                .publish()
                .unwrap(),
        );
    }
    drop(store);

    let store = Store::open(&dir.0).unwrap();
    assert_eq!(store.head(&key).unwrap(), expected);
    for (index, contents) in versions.into_iter().enumerate() {
        let head = store.head_at(&key, index as u64 + 1).unwrap();
        let directory = store.read_directory(&key, head.root).unwrap();
        assert_eq!(directory[0].name.as_str(), "private.txt");
        let mut opened = Vec::new();
        store
            .read_object(&key, &directory[0].target, &mut opened)
            .unwrap();
        assert_eq!(opened, contents);
    }
}

#[test]
fn unpublished_staging_and_failed_writers_leave_the_previous_root_selected() {
    let dir = Scratch::new();
    let key = key();
    let store = Store::open(&dir.0).unwrap();
    let missing = Entry {
        name: Name::new("missing").unwrap(),
        target: Target::Directory(root(99)),
    };
    assert!(matches!(
        store.stage_directory(&key, root(1), &[missing]),
        Err(Error::MissingDependency)
    ));
    store.stage_directory(&key, root(1), &[]).unwrap();
    let first = store
        .prepare(&key, None, root(1))
        .unwrap()
        .publish()
        .unwrap();

    assert!(matches!(
        store.stage_object(
            &key,
            ResourceId([11; 16]),
            VersionId([1; 16]),
            100,
            b"short".as_slice()
        ),
        Err(Error::Object(_))
    ));
    store.stage_directory(&key, root(2), &[]).unwrap();
    let interrupted = store.prepare(&key, Some(first), root(2)).unwrap();
    let reopened = Store::open(&dir.0).unwrap();
    assert_eq!(reopened.head(&key).unwrap(), Some(first));
    drop(interrupted);
    assert_eq!(reopened.head(&key).unwrap(), Some(first));
}

#[test]
fn competing_commits_cannot_replace_the_winner_or_reuse_blob_names() {
    let dir = Scratch::new();
    let key = key();
    let writer = Store::open(&dir.0).unwrap();
    let competitor = Store::open(&dir.0).unwrap();
    writer.stage_directory(&key, root(1), &[]).unwrap();
    competitor.stage_directory(&key, root(2), &[]).unwrap();
    assert!(matches!(
        writer.stage_directory(&key, root(1), &[]),
        Err(Error::Conflict)
    ));
    let first = writer.prepare(&key, None, root(1)).unwrap();
    let second = competitor.prepare(&key, None, root(2)).unwrap();
    let winner = first.publish().unwrap();
    assert!(matches!(second.publish(), Err(Error::Conflict)));
    assert_eq!(competitor.head(&key).unwrap(), Some(winner));
    assert!(matches!(
        competitor.prepare(&key, None, root(2)),
        Err(Error::Conflict)
    ));
}

#[test]
fn corrupt_latest_commit_is_rejected_instead_of_falling_back() {
    let dir = Scratch::new();
    let key = key();
    let store = Store::open(&dir.0).unwrap();
    store.stage_directory(&key, root(1), &[]).unwrap();
    let first = store
        .prepare(&key, None, root(1))
        .unwrap()
        .publish()
        .unwrap();
    store.stage_directory(&key, root(2), &[]).unwrap();
    store
        .prepare(&key, Some(first), root(2))
        .unwrap()
        .publish()
        .unwrap();
    fs::write(dir.0.join("c-0000000000000002"), b"corrupt").unwrap();
    let reopened = Store::open(&dir.0).unwrap();
    assert!(matches!(reopened.head(&key), Err(Error::InvalidRecord)));
    assert_eq!(reopened.head_at(&key, 1).unwrap(), first);
}
