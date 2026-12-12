use vault_core::storage::{
    envelope::{CollectionIdentity, CollectionKey},
    manifest::{Entry, Error, MAX_MANIFEST_BYTES, ManifestId, Name, Target, open, seal},
    object::{self, ObjectIdentity, VersionId},
};
use vault_protocol::{ResourceId, VaultId};

const COLLECTION: CollectionIdentity = CollectionIdentity {
    vault: VaultId([1; 16]),
    collection: [2; 16],
    key_id: [3; 16],
};

const ROOT: ManifestId = ManifestId {
    directory: [4; 16],
    revision: [5; 16],
};
const CHILD: ManifestId = ManifestId {
    directory: [6; 16],
    revision: [7; 16],
};
const OBJECT: ObjectIdentity = ObjectIdentity {
    vault: COLLECTION.vault,
    object: ResourceId([8; 16]),
    version: VersionId([9; 16]),
};

fn child(name: &str) -> Entry {
    Entry {
        name: Name::new(name).unwrap(),
        target: Target::Directory(CHILD),
    }
}

#[test]
fn encrypted_manifest_resolves_an_object_and_child_snapshot() {
    let key = CollectionKey::generate(COLLECTION).unwrap();
    let contents = b"synthetic file";
    let mut ciphertext = Vec::new();
    let length = contents.len() as u64;
    let version_key = object::seal(OBJECT, length, contents.as_slice(), &mut ciphertext).unwrap();
    let entries = [
        child("Archive"),
        Entry {
            name: Name::new("Réunion privée.txt").unwrap(),
            target: Target::File {
                object: OBJECT.object,
                version: OBJECT.version,
                length,
                key_envelope: key.wrap_version(OBJECT, &version_key).unwrap(),
                created_at: None,
                last_write_time: None,
            },
        },
    ];
    let blob = seal(&key, ROOT, &entries).unwrap();
    let child_blob = seal(&key, CHILD, &[]).unwrap();
    let read = open(&key, ROOT, &blob).unwrap();
    assert!(read == entries);
    let Target::Directory(id) = read[0].target else {
        panic!("expected directory")
    };
    assert!(open(&key, id, &child_blob).unwrap().is_empty());

    let Target::File {
        object,
        version,
        length,
        key_envelope,
        ..
    } = &read[1].target
    else {
        panic!("expected file");
    };
    let identity = ObjectIdentity {
        vault: COLLECTION.vault,
        object: *object,
        version: *version,
    };
    let recovered_key = key.unwrap_version(identity, key_envelope).unwrap();
    let mut output = Vec::new();
    object::open(
        identity,
        *length,
        &recovered_key,
        ciphertext.as_slice(),
        &mut output,
    )
    .unwrap();
    assert_eq!(output, contents);
}

#[test]
fn wrong_snapshots_corruption_and_oversized_blobs_are_rejected() {
    let key = CollectionKey::generate(COLLECTION).unwrap();
    let blob = seal(&key, ROOT, &[child("Private Folder")]).unwrap();
    for wrong in [
        ManifestId {
            directory: CHILD.directory,
            ..ROOT
        },
        ManifestId {
            revision: CHILD.revision,
            ..ROOT
        },
    ] {
        assert!(matches!(
            open(&key, wrong, &blob),
            Err(Error::Authentication)
        ));
    }
    let wrong_key = CollectionKey::generate(COLLECTION).unwrap();
    assert!(matches!(
        open(&wrong_key, ROOT, &blob),
        Err(Error::Authentication)
    ));
    for offset in [8, 32, blob.len() - 1] {
        let mut corrupted = blob.clone();
        corrupted[offset] ^= 1;
        assert!(matches!(
            open(&key, ROOT, &corrupted),
            Err(Error::Authentication)
        ));
    }
    assert!(matches!(
        open(&key, ROOT, &blob[..blob.len() - 1]),
        Err(Error::Authentication)
    ));
    assert!(matches!(
        open(&key, ROOT, &vec![0; MAX_MANIFEST_BYTES + 1]),
        Err(Error::LimitExceeded)
    ));
}

#[test]
fn names_and_entry_order_must_be_canonical() {
    let key = CollectionKey::generate(COLLECTION).unwrap();
    assert!(matches!(
        seal(&key, ROOT, &[child("A"), child("A")]),
        Err(Error::InvalidOrder)
    ));
    assert!(matches!(
        seal(&key, ROOT, &[child("B"), child("A")]),
        Err(Error::InvalidOrder)
    ));
    for label in [
        "",
        ".",
        "..",
        "dir/entry",
        "dir\\entry",
        "a:b",
        "one\0two",
        "trailing ",
    ] {
        assert!(matches!(Name::new(label), Err(Error::InvalidName)));
    }
}
