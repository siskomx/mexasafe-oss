//! Exercise commit failures without introducing hooks in release code.

use std::{
    fs, io,
    num::NonZeroU64,
    path::{Path, PathBuf},
    process,
    sync::Arc,
};

use vault_protocol::{ResourceId, VaultId};
use zeroize::Zeroizing;

use crate::{
    policy::PrincipalId,
    storage::envelope::{RecipientIdentity, RecipientKey, RecipientKind, RecoverySecret},
};

use super::{
    CollectionIdentity, CollectionKey, CommitReplicator, EditCheckpointScope, Entry, Error, Head,
    ManifestId, ROOT_COMMIT_BYTES, ReplicaBinding, ReplicaError, Store, VersionId,
};

const SCOPE: CollectionIdentity = CollectionIdentity {
    vault: VaultId([1; 16]),
    collection: [2; 16],
    key_id: [3; 16],
};
const NAME: &str = "synthetic.txt";
const OLD: &[u8] = b"retained synthetic version";
const NEW: &[u8] = b"candidate synthetic version";
const CHILD_DIRECTORY: &str = "MEXASAFE_TEST_SQLITE_PUBLICATION_DIRECTORY";
const CHILD_BOUNDARY: &str = "MEXASAFE_TEST_SQLITE_PUBLICATION_BOUNDARY";
const BEFORE_COMMIT: i32 = 43;
const AFTER_COMMIT: i32 = 44;

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        let mut nonce = [0; 16];
        getrandom::fill(&mut nonce).unwrap();
        let path = std::env::temp_dir().join(format!(
            "mexasafe-publication-{:032x}",
            u128::from_le_bytes(nonce)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }

    fn db(&self) -> PathBuf {
        self.0.join("vault.db")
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

fn staged_store(scratch: &Scratch) -> (Store, CollectionKey, Head) {
    let key = CollectionKey::generate(SCOPE).unwrap();
    let mut store = Store::create(&scratch.db(), SCOPE).unwrap();
    for (revision, bytes) in [(1, OLD), (2, NEW)] {
        let target = store
            .stage_object(
                &key,
                ResourceId([5; 16]),
                VersionId([revision; 16]),
                bytes.len() as u64,
                bytes,
            )
            .unwrap();
        store
            .stage_directory(
                &key,
                root(revision),
                &[Entry {
                    name: crate::storage::manifest::Name::new(NAME).unwrap(),
                    target,
                }],
            )
            .unwrap();
    }
    let prepared = store.prepare(&key, None, root(1)).unwrap();
    let initial = store.publish(prepared).unwrap();
    (store, key, initial)
}

#[test]
fn replica_contains_the_exact_prepared_head_without_publishing_the_source() {
    let scratch = Scratch::new();
    let (mut store, key, initial) = staged_store(&scratch);
    let path = scratch.0.join("sealed-replica.db");
    let prepared = store.prepare(&key, Some(initial), root(2)).unwrap();
    let binding = store.stage_commit_replica(&key, &prepared, &path).unwrap();
    assert_eq!(store.head(&key).unwrap(), Some(initial));
    assert_eq!(binding.scope, SCOPE);
    assert_eq!(
        super::ReplicaBinding::from_receipt_message(&binding.receipt_message()),
        Some(binding)
    );
    assert_eq!((binding.head.sequence, binding.head.root), (2, root(2)));
    let mut detached = Store::open(&path, SCOPE).unwrap();
    detached.verify_checkpoint(&key, binding.head).unwrap();
    let entries = detached.read_directory(&key, binding.head.root).unwrap();
    let mut content = Vec::new();
    detached
        .read_object(&key, &entries[0].target, &mut content)
        .unwrap();
    assert_eq!(content, NEW);
    assert_ne!(
        binding.receipt_message(),
        super::ReplicaBinding {
            head: initial,
            ..binding
        }
        .receipt_message()
    );
    assert!(store.stage_commit_replica(&key, &prepared, &path).is_err());
    assert_eq!(store.publish(prepared).unwrap(), binding.head);
}

#[test]
fn replica_captures_uncommitted_encrypted_streams_in_a_version_write() {
    let scratch = Scratch::new();
    let (mut store, key, initial) = staged_store(&scratch);
    let write = store.begin_version_write().unwrap();
    let target = write
        .stage_object(
            &key,
            ResourceId([5; 16]),
            VersionId([3; 16]),
            NEW.len() as u64,
            NEW,
        )
        .unwrap();
    write
        .stage_directory(
            &key,
            root(3),
            &[Entry {
                name: crate::storage::manifest::Name::new(NAME).unwrap(),
                target,
            }],
        )
        .unwrap();
    let candidate = write.prepare(&key, initial, root(3)).unwrap();
    let path = scratch.0.join("version-write-replica.db");
    let binding = write.stage_commit_replica(&key, &candidate, &path).unwrap();
    assert_eq!(write.head(&key).unwrap(), Some(initial));
    let replica = Store::open(&path, SCOPE).unwrap();
    let entries = replica.read_directory(&key, binding.head.root).unwrap();
    let mut content = Vec::new();
    replica
        .read_object(&key, &entries[0].target, &mut content)
        .unwrap();
    assert_eq!(content, NEW);
    drop(write);
    assert_eq!(store.head(&key).unwrap(), Some(initial));
    assert_eq!(replica.head(&key).unwrap(), Some(binding.head));
}

struct ReplicaFixture {
    path: PathBuf,
    wrong_digest: bool,
}

impl CommitReplicator for ReplicaFixture {
    fn confirm(
        &self,
        capture: &mut dyn FnMut(&Path) -> Result<ReplicaBinding, ReplicaError>,
    ) -> io::Result<ReplicaBinding> {
        let mut binding =
            capture(&self.path).map_err(|error| io::Error::other(format!("{error:?}")))?;
        if self.wrong_digest {
            binding.sha256[0] ^= 1;
        }
        Ok(binding)
    }
}

#[test]
fn replicated_publication_rejects_an_unacknowledged_candidate_and_wrong_snapshot() {
    let scratch = Scratch::new();
    let (store, key, initial) = staged_store(&scratch);
    let unacknowledged = store.prepare(&key, Some(initial), root(2)).unwrap();
    let mut store = store.with_replication(Arc::new(ReplicaFixture {
        path: scratch.0.join("wrong-digest.db"),
        wrong_digest: true,
    }));
    assert!(matches!(store.publish(unacknowledged), Err(Error::Io(_))));
    let write = store.begin_version_write().unwrap();
    assert!(matches!(
        write.prepare(&key, initial, root(2)),
        Err(Error::Io(_))
    ));
    drop(write);
    assert_eq!(store.head(&key).unwrap(), Some(initial));
    let path = scratch.0.join("confirmed.db");
    let mut store = store.with_replication(Arc::new(ReplicaFixture {
        path: path.clone(),
        wrong_digest: false,
    }));
    let write = store.begin_version_write().unwrap();
    let candidate = write.prepare(&key, initial, root(2)).unwrap();
    assert_eq!(write.head(&key).unwrap(), Some(initial));
    let published = write.publish(candidate).unwrap();
    let mut detached = Store::open(&path, SCOPE).unwrap();
    detached.verify_checkpoint(&key, published).unwrap();
    assert_eq!(store.head(&key).unwrap(), Some(published));
}

#[test]
fn folder_publication_retires_only_private_markers_and_rolls_back_with_the_root() {
    let scratch = Scratch::new();
    let key = CollectionKey::generate(SCOPE).unwrap();
    let mut store = Store::create(&scratch.db(), SCOPE).unwrap();
    let marker = key.migration_file_stage_id([7; 32], 1, [8; 16]).unwrap();
    let entry = Entry {
        name: crate::storage::manifest::Name::new(NAME).unwrap(),
        target: store
            .stage_object(
                &key,
                ResourceId([5; 16]),
                VersionId([1; 16]),
                OLD.len() as u64,
                OLD,
            )
            .unwrap(),
    };
    for id in [root(1), marker] {
        store
            .stage_directory(&key, id, std::slice::from_ref(&entry))
            .unwrap();
    }
    let staged_quota = store.quota_usage().unwrap();
    assert!(matches!(
        store.prepare_folder_publication(&key, root(1), &[marker, root(1)], &|| true),
        Err(Error::InvalidRecord)
    ));
    assert_eq!(store.quota_usage().unwrap(), staged_quota);

    let pending = store
        .prepare_folder_publication(&key, root(1), &[marker], &|| true)
        .unwrap();
    drop(pending);
    assert_eq!(store.head(&key).unwrap(), None);
    assert!(store.read_directory(&key, marker).is_ok());
    assert_eq!(store.quota_usage().unwrap(), staged_quota);

    let head = store
        .prepare_folder_publication(&key, root(1), &[marker], &|| true)
        .unwrap()
        .publish()
        .unwrap();
    assert_eq!(store.head(&key).unwrap(), Some(head));
    assert!(matches!(
        store.read_directory(&key, marker),
        Err(Error::MissingDependency)
    ));
    let quota = store.quota_usage().unwrap();
    assert_eq!(quota.objects, staged_quota.objects);
    assert!(quota.manifests.used < staged_quota.manifests.used);
    let mut bytes = Vec::new();
    store.read_object(&key, &entry.target, &mut bytes).unwrap();
    assert_eq!(bytes, OLD);
}

#[test]
fn an_edit_checkpoint_survives_reclamation_and_canceled_replacement() {
    let scratch = Scratch::new();
    let (mut store, key, head) = staged_store(&scratch);
    let scope = EditCheckpointScope {
        principal: PrincipalId([7; 16]),
        resource: ResourceId([5; 16]),
    };
    let base = VersionId([1; 16]);
    let checkpoint = store
        .begin_version_write()
        .unwrap()
        .stage_edit_checkpoint(&key, scope, base, NEW.len() as u64, NEW)
        .unwrap()
        .publish()
        .unwrap();
    let replacement = store
        .begin_version_write()
        .unwrap()
        .stage_edit_checkpoint(&key, scope, base, OLD.len() as u64, OLD)
        .unwrap();
    drop(replacement);
    assert_eq!(
        store.edit_checkpoint(&key, scope).unwrap(),
        Some(checkpoint)
    );
    assert_eq!(
        store
            .edit_checkpoint(
                &key,
                EditCheckpointScope {
                    principal: PrincipalId([8; 16]),
                    ..scope
                }
            )
            .unwrap(),
        None
    );
    assert_eq!(store.head(&key).unwrap(), Some(head));

    store.reclaim_unpublished(&key, head).unwrap();
    let mut saved = Vec::new();
    store
        .read_edit_checkpoint(&key, scope, checkpoint, &mut saved)
        .unwrap();
    assert_eq!(saved, NEW);
    verify_version(&store, &key, head.sequence, OLD);

    let write = store.begin_version_write().unwrap();
    write.clear_edit_checkpoint(&key, scope, base).unwrap();
    drop(write);
    assert_eq!(
        store.edit_checkpoint(&key, scope).unwrap(),
        Some(checkpoint)
    );
}

#[test]
fn workspace_checkpoint_is_independent_and_requires_the_exact_prior_draft() {
    let scratch = Scratch::new();
    let (mut store, key, head) = staged_store(&scratch);
    let scope = EditCheckpointScope {
        principal: PrincipalId([7; 16]),
        resource: ResourceId([5; 16]),
    };
    let base = VersionId([1; 16]);
    let document = store
        .begin_version_write()
        .unwrap()
        .stage_edit_checkpoint(&key, scope, base, OLD.len() as u64, OLD)
        .unwrap()
        .publish()
        .unwrap();
    let draft = store
        .begin_version_write()
        .unwrap()
        .stage_workspace_checkpoint(&key, scope, None, base, NEW.len() as u64, NEW)
        .unwrap()
        .publish()
        .unwrap();
    assert_eq!(store.edit_checkpoint(&key, scope).unwrap(), Some(document));
    assert_eq!(
        store.workspace_checkpoint(&key, scope).unwrap(),
        Some(draft)
    );
    assert!(matches!(
        store
            .begin_version_write()
            .unwrap()
            .stage_workspace_checkpoint(&key, scope, None, base, OLD.len() as u64, OLD),
        Err(Error::Conflict)
    ));
    assert!(matches!(
        store
            .begin_version_write()
            .unwrap()
            .clear_workspace_checkpoint(&key, scope, document),
        Err(Error::Conflict)
    ));
    let replacement = store
        .begin_version_write()
        .unwrap()
        .stage_workspace_checkpoint(&key, scope, Some(draft), base, OLD.len() as u64, OLD)
        .unwrap();
    drop(replacement);
    drop(store);

    let mut store = Store::open(&scratch.db(), SCOPE).unwrap();
    assert_eq!(store.head(&key).unwrap(), Some(head));
    store.reclaim_unpublished(&key, head).unwrap();
    let mut observed = Vec::new();
    store
        .read_workspace_checkpoint(&key, scope, draft, &mut observed)
        .unwrap();
    assert_eq!(observed, NEW);
    assert!(matches!(
        store.read_edit_checkpoint(&key, scope, draft, &mut observed),
        Err(Error::Conflict)
    ));
    let write = store.begin_version_write().unwrap();
    write
        .clear_workspace_checkpoint(&key, scope, draft)
        .unwrap();
    drop(write);
    assert_eq!(
        store.workspace_checkpoint(&key, scope).unwrap(),
        Some(draft)
    );
    store
        .connection
        .execute(
            "UPDATE workspace_checkpoints SET body=(SELECT body FROM edit_checkpoints)",
            [],
        )
        .unwrap();
    assert!(matches!(
        store.workspace_checkpoint(&key, scope),
        Err(Error::InvalidRecord)
    ));
}

fn retirement_store(source: &mut Store, scratch: &Scratch) -> Store {
    let lease = source.reserve_history_retirement().unwrap();
    Store::open_for_history_retirement(&scratch.db(), SCOPE, lease).unwrap()
}

#[test]
fn retirement_blocks_other_connections_and_pauses_the_source() {
    let scratch = Scratch::new();
    let (mut source, key, first) = staged_store(&scratch);
    let earlier_preparation = source.prepare(&key, Some(first), root(2)).unwrap();
    let reader = Store::open(&scratch.db(), SCOPE).unwrap();
    assert!(matches!(
        source.reserve_history_retirement(),
        Err(Error::CollectionBusy)
    ));
    assert_eq!(reader.head(&key).unwrap(), Some(first));
    drop(reader);

    let reservation = source.reserve_history_retirement().unwrap();
    assert!(matches!(source.head(&key), Err(Error::CollectionBusy)));
    assert!(matches!(
        Store::open(&scratch.db(), SCOPE),
        Err(Error::CollectionBusy)
    ));
    assert!(matches!(
        Store::contains_commit(&scratch.db(), earlier_preparation.fingerprint()),
        Err(Error::CollectionBusy)
    ));
    drop(reservation);
    assert_eq!(source.head(&key).unwrap(), Some(first));
    assert!(Store::open(&scratch.db(), SCOPE).is_ok());

    let other = Scratch::new();
    let _other_store = Store::create(&other.db(), SCOPE).unwrap();
    let reservation = source.reserve_history_retirement().unwrap();
    assert!(matches!(
        Store::open_for_history_retirement(&other.db(), SCOPE, reservation),
        Err(Error::WrongCollection)
    ));
    let exclusive = retirement_store(&mut source, &scratch);
    assert_eq!(exclusive.head(&key).unwrap(), Some(first));
    assert!(matches!(source.quota_usage(), Err(Error::CollectionBusy)));
    assert!(matches!(
        Store::open(&scratch.db(), SCOPE),
        Err(Error::CollectionBusy)
    ));
    drop(exclusive);
    assert!(matches!(
        source.publish(earlier_preparation),
        Err(Error::Conflict)
    ));
    assert_eq!(source.head(&key).unwrap(), Some(first));

    let exclusive = retirement_store(&mut source, &scratch);
    drop(source);
    assert!(matches!(
        Store::open(&scratch.db(), SCOPE),
        Err(Error::CollectionBusy)
    ));
    drop(exclusive);
    assert!(Store::open(&scratch.db(), SCOPE).is_ok());
}

#[test]
fn retiring_history_preserves_the_reviewed_head_and_private_checkpoint() {
    let scratch = Scratch::new();
    let (mut store, key, first) = staged_store(&scratch);
    let prepared = store.prepare(&key, Some(first), root(2)).unwrap();
    let current = store.publish(prepared).unwrap();
    let scope = EditCheckpointScope {
        principal: PrincipalId([7; 16]),
        resource: ResourceId([5; 16]),
    };
    let version = VersionId([2; 16]);
    let checkpoint = store
        .begin_version_write()
        .unwrap()
        .stage_edit_checkpoint(&key, scope, version, OLD.len() as u64, OLD)
        .unwrap()
        .publish()
        .unwrap();

    let initial = store.review_history(&key).unwrap().unwrap();
    assert_eq!(initial.rule.minimum_revisions, None);
    assert!(matches!(
        store.stage_history_retirement(&key, initial, current, || true),
        Err(Error::CollectionBusy)
    ));
    assert!(matches!(
        retirement_store(&mut store, &scratch).stage_history_retirement(
            &key,
            initial,
            current,
            || true
        ),
        Err(Error::RetentionRequired)
    ));
    let pending_rule = store
        .stage_retention_change(&key, initial.rule, NonZeroU64::new(2))
        .unwrap();
    drop(pending_rule);
    assert_eq!(store.review_history(&key).unwrap(), Some(initial));

    let rule = store
        .stage_retention_change(&key, initial.rule, NonZeroU64::new(2))
        .unwrap()
        .publish()
        .unwrap();
    let review = store.review_history(&key).unwrap().unwrap();
    assert_eq!(review.rule, rule);
    assert!(matches!(
        retirement_store(&mut store, &scratch).stage_history_retirement(
            &key,
            initial,
            current,
            || true
        ),
        Err(Error::Conflict)
    ));
    assert!(matches!(
        retirement_store(&mut store, &scratch).stage_history_retirement(
            &key,
            review,
            current,
            || true
        ),
        Err(Error::RetentionRequired)
    ));
    store
        .stage_retention_change(&key, rule, NonZeroU64::new(1))
        .unwrap()
        .publish()
        .unwrap();
    let review = store.review_history(&key).unwrap().unwrap();
    let mut exclusive = retirement_store(&mut store, &scratch);
    let checks = std::sync::atomic::AtomicUsize::new(0);
    assert!(matches!(
        exclusive.stage_history_retirement(&key, review, current, || {
            checks.fetch_add(1, std::sync::atomic::Ordering::Relaxed) == 0
        }),
        Err(Error::MaintenanceCancelled)
    ));
    assert_eq!(exclusive.review_history(&key).unwrap(), Some(review));
    let retirement = exclusive
        .stage_history_retirement(&key, review, current, || true)
        .unwrap();
    assert_eq!(retirement.scope(), (key.identity(), review, current));
    drop(retirement);
    drop(exclusive);
    assert_eq!(store.oldest_retained_head(&key).unwrap(), Some(first));
    verify_version(&store, &key, first.sequence, OLD);

    let reclaimed = retirement_store(&mut store, &scratch)
        .stage_history_retirement(&key, review, current, || true)
        .unwrap()
        .publish()
        .unwrap();
    assert_eq!(reclaimed.objects, 1);
    assert_eq!(reclaimed.manifests, 1);
    assert_eq!(store.oldest_retained_head(&key).unwrap(), Some(current));
    assert!(matches!(
        store.head_at(&key, first.sequence),
        Err(Error::HistoryRetired)
    ));
    assert_eq!(store.previous_head(&key, current).unwrap(), None);
    assert!(matches!(
        store
            .begin_version_write()
            .unwrap()
            .prepare_collection_restore(&key, current, first, || true),
        Err(Error::HistoryRetired)
    ));
    assert!(matches!(
        retirement_store(&mut store, &scratch).stage_history_retirement(
            &key,
            review,
            current,
            || true
        ),
        Err(Error::Conflict)
    ));
    store.verify_checkpoint(&key, current).unwrap();
    verify_version(&store, &key, current.sequence, NEW);
    let mut plaintext = Vec::new();
    store
        .read_edit_checkpoint(&key, scope, checkpoint, &mut plaintext)
        .unwrap();
    assert_eq!(plaintext, OLD);
}

#[test]
fn collection_restore_appends_a_retained_root_without_discarding_a_later_tree() {
    use crate::storage::manifest::{Name, Target};

    let scratch = Scratch::new();
    let (mut store, key, retained) = staged_store(&scratch);
    let child = ManifestId {
        directory: [6; 16],
        revision: [7; 16],
    };
    let newer = store.read_directory(&key, root(2)).unwrap();
    store.stage_directory(&key, child, &newer).unwrap();
    store
        .stage_directory(
            &key,
            root(3),
            &[Entry {
                name: Name::new("Later folder").unwrap(),
                target: Target::Directory(child),
            }],
        )
        .unwrap();
    let prepared = store.prepare(&key, Some(retained), root(3)).unwrap();
    let current = store.publish(prepared).unwrap();
    let usage = store.quota_usage().unwrap();

    assert!(matches!(
        store
            .begin_version_write()
            .unwrap()
            .prepare_collection_restore(
                &key,
                current,
                Head {
                    root: root(8),
                    ..retained
                },
                || true
            ),
        Err(Error::Conflict)
    ));
    assert!(matches!(
        store
            .begin_version_write()
            .unwrap()
            .prepare_collection_restore(&key, current, retained, || false),
        Err(Error::MaintenanceCancelled)
    ));
    let change = store
        .begin_version_write()
        .unwrap()
        .prepare_collection_restore(&key, current, retained, || true)
        .unwrap();
    assert_eq!(change.scope(), (SCOPE, current, retained));
    drop(change);
    assert_eq!(store.head(&key).unwrap(), Some(current));
    assert_eq!(store.quota_usage().unwrap(), usage);

    let restored = store
        .begin_version_write()
        .unwrap()
        .prepare_collection_restore(&key, current, retained, || true)
        .unwrap()
        .publish()
        .unwrap();
    assert_eq!(
        restored,
        Head {
            sequence: current.sequence + 1,
            root: retained.root
        }
    );
    assert_eq!(store.previous_head(&key, restored).unwrap(), Some(current));
    assert_eq!(store.previous_head(&key, current).unwrap(), Some(retained));
    let after = store.quota_usage().unwrap();
    assert_eq!(after.objects, usage.objects);
    assert_eq!(after.manifests, usage.manifests);
    assert_eq!(after.commits.used, usage.commits.used + ROOT_COMMIT_BYTES);
    drop(store);

    let mut reopened = Store::open(&scratch.db(), SCOPE).unwrap();
    reopened.verify_checkpoint(&key, restored).unwrap();
    let entries = reopened.read_directory(&key, restored.root).unwrap();
    assert_eq!(entries[0].name.as_str(), NAME);
    let mut plaintext = Vec::new();
    reopened
        .read_object(&key, &entries[0].target, &mut plaintext)
        .unwrap();
    assert_eq!(plaintext, OLD);
    let later = reopened.read_directory(&key, current.root).unwrap();
    assert_eq!(later[0].name.as_str(), "Later folder");
    assert!(matches!(later[0].target, Target::Directory(id) if id == child));
    let newer = reopened.read_directory(&key, child).unwrap();
    plaintext.clear();
    reopened
        .read_object(&key, &newer[0].target, &mut plaintext)
        .unwrap();
    assert_eq!(plaintext, NEW);
}

fn verify_version(store: &Store, key: &CollectionKey, sequence: u64, expected: &[u8]) {
    let head = store.head_at(key, sequence).unwrap();
    assert_eq!(head.root, root(sequence as u8));
    let directory = store.read_directory(key, head.root).unwrap();
    let [entry] = directory.as_slice() else {
        panic!("expected one file")
    };
    assert_eq!(entry.name.as_str(), NAME);
    let mut plaintext = Vec::new();
    store
        .read_object(key, &entry.target, &mut plaintext)
        .unwrap();
    assert_eq!(plaintext, expected);
}

fn recovery_key() -> RecipientKey {
    RecoverySecret::from_offline_package(Zeroizing::new([6; 32]))
        .recipient_key(RecipientIdentity {
            vault: SCOPE.vault,
            kind: RecipientKind::Recovery,
            principal: PrincipalId([7; 16]),
            record_id: [8; 16],
            key_id: [9; 16],
        })
        .unwrap()
}

#[test]
fn sqlite_commit_veto_preserves_head_and_quota() {
    let scratch = Scratch::new();
    let (mut store, key, old) = staged_store(&scratch);
    let quota = store.quota_usage().unwrap();
    let prepared = store.prepare(&key, Some(old), root(2)).unwrap();
    store.connection.commit_hook(Some(|| true)).unwrap();
    assert!(matches!(
        store.publish(prepared),
        Err(Error::DurabilityUnknown(_))
    ));
    drop(store);

    let mut store = Store::open(&scratch.db(), SCOPE).unwrap();
    assert_eq!(store.head(&key).unwrap(), Some(old));
    assert_eq!(store.quota_usage().unwrap(), quota);
    verify_version(&store, &key, 1, OLD);
    let prepared = store.prepare(&key, Some(old), root(2)).unwrap();
    let next = store.publish(prepared).unwrap();
    assert_eq!(next.sequence, 2);
    let mut expected_quota = quota;
    expected_quota.commits.used += ROOT_COMMIT_BYTES;
    assert_eq!(store.quota_usage().unwrap(), expected_quota);
    verify_version(&store, &key, 1, OLD);
    verify_version(&store, &key, 2, NEW);
}

#[test]
fn process_exit_at_publication_preserves_a_complete_checkpoint() {
    if let Some(directory) = std::env::var_os(CHILD_DIRECTORY) {
        publish_in_child(directory.into());
    }

    let test = format!(
        "{}::process_exit_at_publication_preserves_a_complete_checkpoint",
        module_path!().split_once("::").unwrap().1,
    );
    for (boundary, exit_code) in [("before", BEFORE_COMMIT), ("after", AFTER_COMMIT)] {
        let scratch = Scratch::new();
        let (store, key, old) = staged_store(&scratch);
        let quota = store.quota_usage().unwrap();
        fs::write(
            scratch.0.join("wrapped.fixture"),
            recovery_key().wrap_collection(&key).unwrap(),
        )
        .unwrap();
        drop(store);

        let output = process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", &test])
            .env(CHILD_DIRECTORY, &scratch.0)
            .env(CHILD_BOUNDARY, boundary)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(exit_code), "{output:?}");

        let mut reopened = Store::open(&scratch.db(), SCOPE).unwrap();
        verify_version(&reopened, &key, 1, OLD);
        let head = reopened.head(&key).unwrap().unwrap();
        if boundary == "before" {
            assert_eq!(head, old);
            assert_eq!(reopened.quota_usage().unwrap(), quota);
            let prepared = reopened.prepare(&key, Some(old), root(2)).unwrap();
            assert_eq!(reopened.publish(prepared).unwrap().sequence, 2);
        } else {
            assert_eq!(head.sequence, 2);
            assert!(matches!(
                reopened.prepare(&key, Some(old), root(2)),
                Err(Error::Conflict)
            ));
        }
        let mut expected_quota = quota;
        expected_quota.commits.used += ROOT_COMMIT_BYTES;
        assert_eq!(reopened.quota_usage().unwrap(), expected_quota);
        assert_eq!(reopened.head(&key).unwrap().unwrap().sequence, 2);
        verify_version(&reopened, &key, 2, NEW);
    }
}

fn publish_in_child(directory: PathBuf) -> ! {
    let wrapped = fs::read(directory.join("wrapped.fixture")).unwrap();
    let key = recovery_key().unwrap_collection(SCOPE, &wrapped).unwrap();
    let mut store = Store::open(&directory.join("vault.db"), SCOPE).unwrap();
    let old = store.head(&key).unwrap().unwrap();
    let prepared = store.prepare(&key, Some(old), root(2)).unwrap();
    let boundary = std::env::var(CHILD_BOUNDARY).unwrap();
    if boundary == "before" {
        store
            .connection
            .commit_hook(Some(|| -> bool { process::exit(BEFORE_COMMIT) }))
            .unwrap();
    }
    assert_eq!(store.publish(prepared).unwrap().sequence, 2);
    assert_eq!(boundary, "after");
    process::exit(AFTER_COMMIT)
}
