use proptest::{
    prelude::*,
    test_runner::{Config, RngSeed, TestCaseError, TestCaseResult},
};
use vault_core::storage::{
    manifest::{self, EntryKind},
    object,
    sqlite::{Head, ROOT_COMMIT_BYTES},
};

use super::{
    CollectionKey, Entry, Error, Name, ResourceId, SCOPE, Scratch, Store, Target, VersionId, root,
};

const OBJECT: ResourceId = ResourceId([7; 16]);
const FILE: &str = "synthetic.txt";

#[derive(Clone, Debug)]
enum Step {
    Publish(Vec<u8>),
    Abandon(Vec<u8>),
    Compete(Vec<u8>, Vec<u8>),
    Reclaim,
    Reopen,
}

fn steps() -> impl Strategy<Value = Vec<Step>> {
    fn bytes() -> impl Strategy<Value = Vec<u8>> {
        prop::collection::vec(any::<u8>(), 0..96)
    }

    prop::collection::vec(
        prop_oneof![
            3 => bytes().prop_map(Step::Publish),
            2 => bytes().prop_map(Step::Abandon),
            2 => (bytes(), bytes()).prop_map(|(winner, loser)| Step::Compete(winner, loser)),
            1 => Just(Step::Reclaim),
            1 => Just(Step::Reopen),
        ],
        1..20,
    )
}

struct Revision {
    id: u8,
    bytes: Vec<u8>,
}

#[derive(Default)]
struct History {
    committed: Vec<Revision>,
    abandoned: Vec<Revision>,
}

impl History {
    fn head(&self) -> Option<Head> {
        self.committed.last().map(|revision| Head {
            sequence: self.committed.len() as u64,
            root: root(revision.id),
        })
    }

    fn verify(&self, store: &Store, key: &CollectionKey, manifest_charge: u64) -> TestCaseResult {
        prop_assert_eq!(store.head(key).unwrap(), self.head());
        for (index, revision) in self.committed.iter().enumerate() {
            let head = store.head_at(key, index as u64 + 1).unwrap();
            prop_assert_eq!(head.root, root(revision.id));
            let entries = store.read_directory(key, head.root).unwrap();
            let [entry] = entries.as_slice() else {
                return Err(TestCaseError::fail("expected one file"));
            };
            prop_assert_eq!(entry.name.as_str(), FILE);
            prop_assert!(
                matches!(entry.target, Target::File { object: OBJECT, version, length, .. }
                    if version == VersionId([revision.id; 16]) && length == revision.bytes.len() as u64),
                "retained file reference differs from the model"
            );
            let mut restored = Vec::new();
            store
                .read_object(key, &entry.target, &mut restored)
                .unwrap();
            prop_assert_eq!(&restored, &revision.bytes);
        }
        let objects = self.committed.iter().chain(&self.abandoned);
        let object_charge: u64 = objects
            .map(|revision| object::sealed_length(revision.bytes.len() as u64).unwrap())
            .sum();
        let usage = store.quota_usage().unwrap();
        prop_assert_eq!(usage.objects.used, object_charge);
        prop_assert_eq!(
            usage.manifests.used,
            (self.committed.len() + self.abandoned.len()) as u64 * manifest_charge
        );
        prop_assert_eq!(
            usage.commits.used,
            self.committed.len() as u64 * ROOT_COMMIT_BYTES
        );
        Ok(())
    }
}

fn stage(store: &mut Store, key: &CollectionKey, id: u8, bytes: Vec<u8>) -> Revision {
    let target = store
        .stage_object(
            key,
            OBJECT,
            VersionId([id; 16]),
            bytes.len() as u64,
            bytes.as_slice(),
        )
        .unwrap();
    store
        .stage_directory(
            key,
            root(id),
            &[Entry {
                name: Name::new(FILE).unwrap(),
                target,
            }],
        )
        .unwrap();
    Revision { id, bytes }
}

fn check_history(steps: Vec<Step>) -> TestCaseResult {
    let scratch = Scratch::new();
    let path = scratch.db();
    let key = CollectionKey::generate(SCOPE).unwrap();
    let mut store = Store::create(&path, SCOPE).unwrap();
    let name = Name::new(FILE).unwrap();
    let manifest_charge = manifest::sealed_length([(&name, EntryKind::DatedFile)]).unwrap();
    let mut history = History::default();

    let first = stage(&mut store, &key, 1, b"initial".to_vec());
    let prepared = store.prepare(&key, history.head(), root(first.id)).unwrap();
    store.publish(prepared).unwrap();
    history.committed.push(first);

    for (index, step) in steps.into_iter().enumerate() {
        // Each step may stage two versions. Never reuse either identifier.
        let id = (2 + index * 2) as u8;
        let expected = history.head();
        match step {
            Step::Publish(bytes) => {
                let revision = stage(&mut store, &key, id, bytes);
                let prepared = store.prepare(&key, expected, root(id)).unwrap();
                store.publish(prepared).unwrap();
                history.committed.push(revision);
            }
            Step::Abandon(bytes) => {
                let revision = stage(&mut store, &key, id, bytes);
                let _abandoned = store.prepare(&key, expected, root(id)).unwrap();
                history.abandoned.push(revision);
            }
            Step::Compete(winner, loser) => {
                let winner = stage(&mut store, &key, id, winner);
                let loser = stage(&mut store, &key, id + 1, loser);
                let winning = store.prepare(&key, expected, root(winner.id)).unwrap();
                let stale = store.prepare(&key, expected, root(loser.id)).unwrap();
                store.publish(winning).unwrap();
                prop_assert!(matches!(store.publish(stale), Err(Error::Conflict)));
                history.committed.push(winner);
                history.abandoned.push(loser);
            }
            Step::Reclaim => {
                let reclaimed = store.reclaim_unpublished(&key, expected.unwrap()).unwrap();
                prop_assert_eq!(reclaimed.objects, history.abandoned.len());
                prop_assert_eq!(reclaimed.manifests, history.abandoned.len());
                for revision in history.abandoned.drain(..) {
                    prop_assert!(matches!(
                        store.read_directory(&key, root(revision.id)),
                        Err(Error::MissingDependency)
                    ));
                }
            }
            Step::Reopen => {
                drop(store);
                store = Store::open(&path, SCOPE).unwrap();
            }
        }
        history.verify(&store, &key, manifest_charge)?;
    }
    drop(store);
    history.verify(&Store::open(&path, SCOPE).unwrap(), &key, manifest_charge)
}

proptest! {
    #![proptest_config(Config {
        cases: 64,
        rng_seed: RngSeed::Fixed(0x4d58_5354),
        failure_persistence: None,
        ..Config::default()
    })]

    #[test]
    fn sqlite_history_matches_the_model(steps in steps()) {
        check_history(steps)?;
    }
}
