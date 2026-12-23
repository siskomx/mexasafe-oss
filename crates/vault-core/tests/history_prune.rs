//! Automatic pruning keeps recent roots whole and the newest versions of each
//! current file, and leaves a store that still verifies.
#![cfg(windows)]

use std::{fs, path::PathBuf, time::Duration};

use rusqlite::Connection;
use vault_core::storage::{
    envelope::{CollectionIdentity, CollectionKey},
    manifest::{Entry, ManifestId, Name, Target},
    object::VersionId,
    sqlite::{Error, Head, PruneGoal, PruneRule, Reclaimed, Store},
};
use vault_protocol::{ResourceId, VaultId};

const SCOPE: CollectionIdentity = CollectionIdentity {
    vault: VaultId([1; 16]),
    collection: [2; 16],
    key_id: [3; 16],
};
const EVERYTHING: PruneGoal = PruneGoal {
    object_bytes: u64::MAX,
    manifest_bytes: u64::MAX,
};

struct Fixture {
    store: Store,
    key: CollectionKey,
    next: u8,
    head: Option<Head>,
    /// Last, so that the store closes the file before it is deleted.
    path: Scratch,
}

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        fs::remove_file(&self.0).unwrap();
    }
}

impl Fixture {
    fn new(name: &str) -> Self {
        let path =
            std::env::temp_dir().join(format!("mexasafe-prune-{name}-{}.db", std::process::id()));
        let _ = fs::remove_file(&path);
        Self {
            store: Store::create(&path, SCOPE).unwrap(),
            path: Scratch(path),
            key: CollectionKey::generate(SCOPE).unwrap(),
            next: 0,
            head: None,
        }
    }

    fn id(&mut self) -> [u8; 16] {
        self.next += 1;
        [self.next; 16]
    }

    fn file(&mut self, object: u8, text: &str) -> Target {
        let version = VersionId(self.id());
        let object = ResourceId([object; 16]);
        self.store
            .stage_object(
                &self.key,
                object,
                version,
                text.len() as u64,
                text.as_bytes(),
            )
            .unwrap()
    }

    /// Publish a root with one nested file and any others.
    fn publish(&mut self, nested: &Target, others: &[(&str, &Target)]) -> Head {
        let entry = |name: &str, target: &Target| Entry {
            name: Name::new(name).unwrap(),
            target: target.clone(),
        };
        let child = ManifestId {
            directory: [0xd1; 16],
            revision: self.id(),
        };
        self.store
            .stage_directory(&self.key, child, &[entry("Report.docx", nested)])
            .unwrap();
        let mut entries = vec![entry("Folder", &Target::Directory(child))];
        entries.extend(others.iter().map(|(name, target)| entry(name, target)));
        entries.sort_by(|a, b| a.name.as_str().cmp(b.name.as_str()));
        let root = ManifestId {
            directory: [0xd0; 16],
            revision: self.id(),
        };
        self.store
            .stage_directory(&self.key, root, &entries)
            .unwrap();
        let commit = self.store.prepare(&self.key, self.head, root).unwrap();
        let head = self.store.publish(commit).unwrap();
        self.head = Some(head);
        head
    }

    fn prune(&mut self, keep_since: u64, keep_versions: usize, goal: PruneGoal) -> Reclaimed {
        let rule = PruneRule {
            keep_since,
            keep_versions,
        };
        let mut plan = self.store.start_prune(&self.key, rule).unwrap().unwrap();
        while !self
            .store
            .advance_prune(&self.key, &mut plan, Duration::from_micros(1))
            .unwrap()
        {}
        let reclaimed = self.store.finish_prune(&self.key, plan, goal).unwrap();
        self.empty_queue();
        self.check();
        reclaimed
    }

    /// Each batch leaves a store that verifies, as after a crash.
    fn empty_queue(&mut self) {
        while self.store.drop_retired(Duration::from_micros(1)).unwrap() {
            self.check();
        }
    }

    /// The store verifies, and its budgets match what it holds.
    fn check(&mut self) {
        self.store
            .verify_checkpoint(&self.key, self.head.unwrap())
            .unwrap();
        let usage = self.store.quota_usage().unwrap();
        let raw = Connection::open(&self.path.0).unwrap();
        let sum = |table: &str| {
            raw.query_row(
                &format!("SELECT coalesce(sum(length(body)),0) FROM {table}"),
                [],
                |row| row.get::<_, i64>(0),
            )
            .unwrap() as u64
        };
        assert_eq!(usage.objects.used, sum("object_parts"));
        assert_eq!(usage.manifests.used, sum("manifests"));
    }

    fn read(&self, target: &Target) -> String {
        let mut bytes = Vec::new();
        self.store
            .read_object(&self.key, target, &mut bytes)
            .unwrap();
        String::from_utf8(bytes).unwrap()
    }

    fn at(&self, head: Head, path: &[&str], name: &str) -> Option<Target> {
        let (_, entries) = self
            .store
            .read_directory_path(&self.key, head.root, path)
            .unwrap()?;
        entries
            .into_iter()
            .find(|entry| entry.name.as_str() == name)
            .map(|entry| entry.target)
    }

    /// Every distinct version of the nested file, newest first.
    fn versions(&self) -> Vec<String> {
        let mut found: Vec<String> = Vec::new();
        let mut head = self.head;
        while let Some(current) = head {
            if let Some(target) = self.at(current, &["Folder"], "Report.docx") {
                let text = self.read(&target);
                if found.last() != Some(&text) {
                    found.push(text);
                }
            }
            head = self.store.previous_file_head(&self.key, current).unwrap();
        }
        found
    }
}

#[test]
fn an_approved_keep_all_rule_stops_automatic_cleanup() {
    let mut fixture = Fixture::new("keep-all");
    for number in 0..4 {
        let report = fixture.file(0xa1, &format!("report {number}"));
        fixture.publish(&report, &[]);
    }
    let rule = PruneRule {
        keep_since: u64::MAX,
        keep_versions: 1,
    };
    let (store, key) = (&mut fixture.store, &fixture.key);
    let mut plan = store.start_prune(key, rule).unwrap().unwrap();
    while !store
        .advance_prune(key, &mut plan, Duration::from_secs(1))
        .unwrap()
    {}
    // The owner chooses Keep all while a plan is already prepared.
    let mut current = Default::default();
    for minimum in [std::num::NonZeroU64::new(2), None] {
        let change = store.stage_retention_change(key, current, minimum).unwrap();
        current = change.publish().unwrap();
    }
    let freed = store.finish_prune(key, plan, EVERYTHING).unwrap();
    assert_eq!((freed.objects, freed.manifests), (0, 0));
    assert!(store.start_prune(key, rule).unwrap().is_none());
    assert!(store.head_at(key, 1).is_ok());
}

/// Vaults from before schema 9 have commits without a time.
#[test]
fn untimed_history_goes_once_a_newer_root_is_old() {
    let mut fixture = Fixture::new("untimed");
    for number in 0..6 {
        let report = fixture.file(0xa1, &format!("report {number}"));
        fixture.publish(&report, &[]);
    }
    let raw = Connection::open(&fixture.path.0).unwrap();
    raw.execute("UPDATE commits SET sealed_time=NULL WHERE sequence<=4", [])
        .unwrap();
    drop(raw);
    // Every timed root is recent, so an untimed one might be too.
    assert_eq!(fixture.prune(0, 1, EVERYTHING).objects, 0);
    assert_eq!(fixture.versions().len(), 6);
    // The timed roots are old, so every older root is.
    assert!(fixture.prune(u64::MAX, 1, EVERYTHING).objects > 0);
    assert!(fixture.versions().len() < 6);
}

#[test]
fn old_history_goes_but_each_file_keeps_its_newest_versions() {
    let mut fixture = Fixture::new("versions");
    let untouched = fixture.file(0xa1, "never edited");
    let deleted = fixture.file(0xa2, "deleted long ago");
    for number in 0..15 {
        let report = fixture.file(0xa3, &format!("report {number}"));
        let mut others = vec![("Untouched.txt", &untouched)];
        if number < 3 {
            others.push(("Deleted.txt", &deleted));
        }
        fixture.publish(&report, &others);
    }
    let first = fixture.store.head_at(&fixture.key, 1).unwrap();
    // Staged by another operation and not published yet.
    let staged = fixture.file(0xa4, "in progress");

    let reclaimed = fixture.prune(u64::MAX, 10, EVERYTHING);
    // Versions 0 to 3 of the report, and the deleted file.
    assert_eq!(reclaimed.objects, 5);
    let expected: Vec<_> = (4..15).rev().map(|n| format!("report {n}")).collect();
    assert_eq!(fixture.versions(), expected);
    let head = fixture.head.unwrap();
    let current = fixture.at(head, &[], "Untouched.txt").unwrap();
    assert_eq!(fixture.read(&current), "never edited");
    assert_eq!(fixture.read(&staged), "in progress");

    // A kept tree is for single files. It never passes as a whole folder.
    let kept = fixture.store.file_head_at(&fixture.key, 5).unwrap();
    assert_eq!(kept.sequence, 5);
    assert_ne!(kept.root, first.root);
    assert!(fixture.at(kept, &[], "Untouched.txt").is_none());
    assert!(matches!(
        fixture.store.head_at(&fixture.key, 5),
        Err(Error::HistoryRetired)
    ));
    for removed in [1, 4] {
        assert!(matches!(
            fixture.store.file_head_at(&fixture.key, removed),
            Err(Error::HistoryRetired)
        ));
    }

    // Later saves push out the oldest kept versions, also after reopening.
    fixture.store = Store::open(&fixture.path.0, SCOPE).unwrap();
    for number in 15..18 {
        let report = fixture.file(0xa3, &format!("report {number}"));
        fixture.publish(&report, &[("Untouched.txt", &untouched)]);
    }
    assert_eq!(fixture.prune(u64::MAX, 10, EVERYTHING).objects, 3);
    let expected: Vec<_> = (7..18).rev().map(|n| format!("report {n}")).collect();
    assert_eq!(fixture.versions(), expected);
    assert_eq!(
        fixture.prune(u64::MAX, 10, EVERYTHING),
        Reclaimed::default()
    );

    let raw = Connection::open(&fixture.path.0).unwrap();
    raw.execute(
        "UPDATE history_kept SET body=zeroblob(length(body)) WHERE sequence=8",
        [],
    )
    .unwrap();
    assert!(matches!(
        fixture.store.file_head_at(&fixture.key, 8),
        Err(Error::InvalidRecord)
    ));
}

#[test]
fn recent_history_stays_whole_and_the_oldest_goes_first() {
    let mut fixture = Fixture::new("recent");
    for number in 0..4 {
        let report = fixture.file(0xa3, &format!("old {number}"));
        fixture.publish(&report, &[]);
    }
    std::thread::sleep(Duration::from_millis(2100));
    let recent = fixture.file(0xa3, "recent");
    let recent = fixture.publish(&recent, &[]);
    let since = fixture
        .store
        .checkpoint_time(&fixture.key, recent)
        .unwrap()
        .unwrap()
        .get();

    // Everything counts as recent, so nothing may go.
    assert_eq!(fixture.prune(0, 0, EVERYTHING), Reclaimed::default());
    // One byte is enough to retire only the oldest root.
    let one = PruneGoal {
        object_bytes: 1,
        manifest_bytes: 0,
    };
    assert_eq!(fixture.prune(since, 0, one).objects, 1);
    assert_eq!(fixture.versions(), ["recent", "old 3", "old 2", "old 1"]);
    // The root that was current at the cutoff stays, so a folder can still be
    // restored to that moment.
    fixture.prune(since, 0, EVERYTHING);
    assert_eq!(fixture.versions(), ["recent", "old 3"]);
}

#[test]
fn a_folder_restored_while_planning_keeps_its_contents() {
    let mut fixture = Fixture::new("restored");
    let report = fixture.file(0xa3, "oldest");
    fixture.publish(&report, &[]);
    let report = fixture.file(0xa3, "old");
    let only = fixture.file(0xa1, "only in the old folder");
    let old = fixture.publish(&report, &[("Only.txt", &only)]);
    let report = fixture.file(0xa3, "new");
    fixture.publish(&report, &[]);
    let rule = PruneRule {
        keep_since: u64::MAX,
        keep_versions: 0,
    };
    let start = |fixture: &Fixture| {
        let mut plan = fixture
            .store
            .start_prune(&fixture.key, rule)
            .unwrap()
            .unwrap();
        while !fixture
            .store
            .advance_prune(&fixture.key, &mut plan, Duration::from_secs(1))
            .unwrap()
        {}
        plan
    };
    let plan = start(&fixture);
    let stale = start(&fixture);
    // The same root comes back, as when the user restores the whole folder.
    let commit = fixture
        .store
        .prepare(&fixture.key, fixture.head, old.root)
        .unwrap();
    fixture.head = Some(fixture.store.publish(commit).unwrap());
    fixture
        .store
        .finish_prune(&fixture.key, plan, EVERYTHING)
        .unwrap();
    fixture.empty_queue();
    fixture.check();
    let head = fixture.head.unwrap();
    let restored = fixture.at(head, &[], "Only.txt").unwrap();
    assert_eq!(fixture.read(&restored), "only in the old folder");
    // Another prune moved the boundary, so this plan no longer applies.
    assert!(matches!(
        fixture.store.finish_prune(&fixture.key, stale, EVERYTHING),
        Err(Error::Conflict)
    ));
}

/// Saves wait during each step, so no step may take long.
#[test]
#[ignore = "measures time and writes about 1 GiB; run with --release"]
fn prune_cost() {
    let mut fixture = Fixture::new("cost");
    let text = "x".repeat(1024 * 1024);
    let mut others = Vec::new();
    for number in 0..1000u32 {
        let mut version = [0xee; 16];
        version[..4].copy_from_slice(&number.to_le_bytes());
        let object = ResourceId(version);
        let target = fixture
            .store
            .stage_object(&fixture.key, object, VersionId(version), 1, &b"x"[..])
            .unwrap();
        others.push((format!("Document number {number}.docx"), target));
    }
    let others: Vec<_> = others
        .iter()
        .map(|(name, target)| (name.as_str(), target))
        .collect();
    for number in 0..1000u32 {
        let mut id = [0xef; 16];
        id[..4].copy_from_slice(&number.to_le_bytes());
        let report = fixture
            .store
            .stage_object(
                &fixture.key,
                ResourceId([0xa3; 16]),
                VersionId(id),
                text.len() as u64,
                text.as_bytes(),
            )
            .unwrap();
        // Unique revisions beyond the small counter the other tests use.
        let child = ManifestId {
            directory: [0xd1; 16],
            revision: id,
        };
        let entry = |name: &str, target: &Target| Entry {
            name: Name::new(name).unwrap(),
            target: target.clone(),
        };
        fixture
            .store
            .stage_directory(&fixture.key, child, &[entry("Report.docx", &report)])
            .unwrap();
        let mut entries: Vec<_> = others
            .iter()
            .map(|(name, target)| entry(name, target))
            .collect();
        entries.push(entry("Folder", &Target::Directory(child)));
        entries.sort_by(|a, b| a.name.as_str().cmp(b.name.as_str()));
        let root = ManifestId {
            directory: [0xd0; 16],
            revision: id,
        };
        fixture
            .store
            .stage_directory(&fixture.key, root, &entries)
            .unwrap();
        let commit = fixture
            .store
            .prepare(&fixture.key, fixture.head, root)
            .unwrap();
        fixture.head = Some(fixture.store.publish(commit).unwrap());
    }
    let usage = fixture.store.quota_usage().unwrap();
    let rule = PruneRule {
        keep_since: u64::MAX,
        keep_versions: 10,
    };
    let budget = Duration::from_millis(20);
    // Report the longest time that a save would have to wait.
    let mut longest = [Duration::ZERO; 4];
    let started = std::time::Instant::now();
    let mut timed = |phase: usize, start: std::time::Instant| {
        longest[phase] = longest[phase].max(start.elapsed());
    };
    let start = std::time::Instant::now();
    let mut plan = fixture
        .store
        .start_prune(&fixture.key, rule)
        .unwrap()
        .unwrap();
    timed(0, start);
    loop {
        let start = std::time::Instant::now();
        let ready = fixture
            .store
            .advance_prune(&fixture.key, &mut plan, budget)
            .unwrap();
        timed(1, start);
        if ready {
            break;
        }
    }
    let start = std::time::Instant::now();
    let reclaimed = fixture
        .store
        .finish_prune(&fixture.key, plan, EVERYTHING)
        .unwrap();
    timed(2, start);
    loop {
        let start = std::time::Instant::now();
        let more = fixture.store.drop_retired(budget).unwrap();
        timed(3, start);
        if !more {
            break;
        }
    }
    println!(
        "{usage:?}\n{reclaimed:?}\ntotal {:?}\nlongest start, step, finish, delete: {longest:?}",
        started.elapsed()
    );
    assert!(reclaimed.objects >= 988);
}
