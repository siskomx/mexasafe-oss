#![no_main]

use std::{io, sync::OnceLock};

use libfuzzer_sys::fuzz_target;
use vault_core::storage::{
    envelope::{CollectionIdentity, CollectionKey, ENVELOPE_BYTES},
    manifest::{self, Entry, ManifestId, Name, Target},
    object::{self, ObjectIdentity, VersionKey},
};
use vault_protocol::{ResourceId, VaultId, VersionId};

const COLLECTION: CollectionIdentity = CollectionIdentity {
    vault: VaultId([1; 16]),
    collection: [2; 16],
    key_id: [3; 16],
};
const OBJECT: ObjectIdentity = ObjectIdentity {
    vault: COLLECTION.vault,
    object: ResourceId([4; 16]),
    version: VersionId([5; 16]),
};
const MANIFEST: ManifestId = ManifestId {
    directory: [6; 16],
    revision: [7; 16],
};
const LENGTH: usize = object::CHUNK_BYTES + 1;
const MAX_INPUT: usize = 128 * 1024;

struct Fixture {
    collection: CollectionKey,
    version: VersionKey,
    object: Vec<u8>,
    manifest: Vec<u8>,
    envelope: [u8; ENVELOPE_BYTES],
}

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_INPUT {
        return;
    }
    static FIXTURE: OnceLock<Fixture> = OnceLock::new();
    let fixture = FIXTURE.get_or_init(Fixture::new);
    let _ = object::open(OBJECT, LENGTH as u64, &fixture.version, data, io::sink());
    let _ = manifest::open(&fixture.collection, MANIFEST, data);
    let _ = fixture.collection.unwrap_version(OBJECT, data);

    let Some((&selector, rest)) = data.split_first() else {
        return;
    };
    match selector % 4 {
        0 => {
            let corrupted = damage(&fixture.object, rest);
            assert!(
                object::open(
                    OBJECT,
                    LENGTH as u64,
                    &fixture.version,
                    corrupted.as_slice(),
                    io::sink()
                )
                .is_err()
            );
        }
        1 => {
            let corrupted = damage(&fixture.manifest, rest);
            assert!(manifest::open(&fixture.collection, MANIFEST, &corrupted).is_err());
        }
        2 => {
            let corrupted = damage(&fixture.envelope, rest);
            assert!(
                fixture
                    .collection
                    .unwrap_version(OBJECT, &corrupted)
                    .is_err()
            );
        }
        _ => verify_manifest_round_trip(&fixture.collection, rest),
    }
});

impl Fixture {
    fn new() -> Self {
        let collection = CollectionKey::generate(COLLECTION).unwrap();
        let mut object = Vec::new();
        let plaintext = vec![8; LENGTH];
        let version =
            object::seal(OBJECT, LENGTH as u64, plaintext.as_slice(), &mut object).unwrap();
        let mut opened = Vec::new();
        object::open(
            OBJECT,
            LENGTH as u64,
            &version,
            object.as_slice(),
            &mut opened,
        )
        .unwrap();
        assert_eq!(opened, plaintext);
        let envelope = collection.wrap_version(OBJECT, &version).unwrap();
        let manifest = manifest::seal(&collection, MANIFEST, &[]).unwrap();
        Self {
            collection,
            version,
            object,
            manifest,
            envelope,
        }
    }
}

fn damage(seed: &[u8], input: &[u8]) -> Vec<u8> {
    let mut damaged = seed.to_vec();
    let [a, b, c, d, mode] = input.first_chunk::<5>().copied().unwrap_or([0; 5]);
    let offset = u32::from_le_bytes([a, b, c, d]) as usize % damaged.len();
    match mode % 3 {
        0 => damaged[offset] ^= mode | 1,
        1 => damaged.truncate(offset),
        _ => damaged.push(mode),
    }
    damaged
}

fn verify_manifest_round_trip(key: &CollectionKey, input: &[u8]) {
    let Ok(name) = std::str::from_utf8(input) else {
        return;
    };
    let Ok(name) = Name::new(name) else { return };
    let entries = [Entry {
        name,
        target: Target::Directory(ManifestId {
            directory: [9; 16],
            revision: [10; 16],
        }),
    }];
    let sealed = manifest::seal(key, MANIFEST, &entries).unwrap();
    let opened = manifest::open(key, MANIFEST, &sealed).unwrap();
    assert!(opened == entries);
}
