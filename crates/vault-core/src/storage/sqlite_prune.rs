//! Automatic history pruning (ADR 0822). Roots older than a boundary are
//! retired oldest first. The newest versions of files that still exist survive
//! in small "kept" trees, which stand in for the retired roots they came from.
//!
//! Reading all history and deleting gigabytes is slow, and saves share the
//! store. So a plan advances in short steps, one short transaction then moves
//! the boundary and queues what it retired, and small batches empty the queue.

use std::{
    collections::{BTreeMap, HashMap, HashSet},
    sync::Arc,
    time::{Duration, Instant},
};

use chacha20poly1305::AeadInOut;
use rusqlite::{Connection, OptionalExtension, Transaction, params};
use sha2::{Digest, Sha256};
use vault_protocol::ResourceId;

use super::{
    commit_record::{Head, id_bytes},
    envelope::{CollectionKey, collection_context},
    manifest::{self, Entry, EntryKind, ManifestId, Name, Target},
    object::{self, VersionId},
    sqlite::{Error, commit_time, load_directory, read_record, stage_directory},
    sqlite_edit_checkpoints as edit_checkpoints,
    sqlite_maintenance::Reclaimed,
    sqlite_quota::{self as quota, QuotaKind},
    sqlite_retention as retention,
};

const DOMAIN: &[u8; 8] = b"MXKEP\0\x01\0";
const PAYLOAD_BYTES: usize = 8 + 32;
const RECORD_BYTES: usize = 24 + PAYLOAD_BYTES + 16;

/// What automatic pruning must never remove.
#[derive(Clone, Copy, Debug)]
pub struct PruneRule {
    /// Unix time. Every root current at or after this moment is kept whole.
    pub keep_since: u64,
    /// Earlier versions kept for each file in the current tree, at any age.
    pub keep_versions: usize,
}

/// Encrypted bytes to free. Pruning stops at the first root that reaches both.
#[derive(Clone, Copy, Debug)]
pub struct PruneGoal {
    pub object_bytes: u64,
    pub manifest_bytes: u64,
}

pub(super) fn initialize(connection: &Connection) -> Result<(), Error> {
    connection.execute_batch(&format!(
        "CREATE TABLE IF NOT EXISTS history_kept (
            sequence INTEGER PRIMARY KEY CHECK(sequence > 0),
            body BLOB NOT NULL CHECK(length(body)={RECORD_BYTES})
        ) STRICT;
        CREATE TABLE IF NOT EXISTS history_retired (
            object BLOB NOT NULL CHECK(length(object)=16),
            version BLOB NOT NULL CHECK(length(version)=16),
            manifest INTEGER NOT NULL CHECK(manifest IN (0,1)),
            PRIMARY KEY(object, version, manifest)
        ) STRICT, WITHOUT ROWID;"
    ))?;
    Ok(())
}

/// The newest kept tree older than `before`.
pub(super) fn kept_before(
    connection: &Connection,
    key: &CollectionKey,
    before: u64,
) -> Result<Option<Head>, Error> {
    let before = i64::try_from(before).map_err(|_| Error::InvalidRecord)?;
    connection
        .query_row(
            "SELECT sequence, substr(body,1,?2) FROM history_kept
             WHERE sequence<?1 ORDER BY sequence DESC LIMIT 1",
            params![before, RECORD_BYTES as i64 + 1],
            |row| Ok((row.get::<_, i64>(0)?, row.get::<_, Vec<u8>>(1)?)),
        )
        .optional()?
        .map(|(sequence, body)| open(key, sequence as u64, &body))
        .transpose()
}

/// Every kept tree, newest first. Each must predate the retained roots.
pub(super) fn kept(
    connection: &Connection,
    key: &CollectionKey,
    first_retained: u64,
) -> Result<Vec<Head>, Error> {
    let mut heads = Vec::new();
    let mut before = i64::MAX as u64;
    while let Some(head) = kept_before(connection, key, before)? {
        if head.sequence >= first_retained {
            return Err(Error::InvalidRecord);
        }
        before = head.sequence;
        heads.push(head);
    }
    Ok(heads)
}

/// An approved purge removes everything before its boundary, kept trees too.
pub(super) fn forget_kept(connection: &Connection) -> Result<(), Error> {
    connection.execute("DELETE FROM history_kept", [])?;
    Ok(())
}

type Version = (ResourceId, VersionId);
/// The current version and the earlier ones counted so far.
type FileVersions = (Version, HashSet<(u128, u128)>);

struct Pin {
    directories: Vec<(Name, [u8; 16])>,
    entry: Entry,
}

struct Object {
    newest_use: u64,
    bytes: u64,
    pinned: bool,
}

/// Progress of one plan. It holds no lock, so saves continue between steps.
/// History it has read cannot change underneath: only another prune or an
/// approved purge removes records, and `finish` checks for both.
pub struct PrunePlan {
    rule: PruneRule,
    first: u64,
    latest: Head,
    next: Step,
    /// The oldest root seen so far that counts as recent.
    oldest_recent: Option<u64>,
    /// Whether the last root read with a time was within the recent period.
    recent: bool,
    cache: HashMap<[u8; 32], Arc<Vec<Entry>>>,
    /// Newest root that reaches each manifest or object, and its size. The
    /// walk runs from the newest root to the oldest, so the first visit decides.
    manifests: HashMap<[u8; 32], (u64, u64)>,
    objects: HashMap<(u128, u128), Object>,
    /// Current file version, then earlier versions, by hashed path. Hashing
    /// keeps file names out of this long-lived map.
    files: HashMap<[u8; 32], FileVersions>,
    pins: BTreeMap<u64, Vec<Pin>>,
}

#[derive(Clone, Copy)]
enum Step {
    /// Read this root. The second is its newer neighbor.
    Root(Head, Option<ManifestId>),
    /// Read the newest kept tree before this sequence.
    Kept(u64),
    Ready,
}

fn version_key((object, version): Version) -> (u128, u128) {
    (
        u128::from_be_bytes(object.0),
        u128::from_be_bytes(version.0),
    )
}

fn child_path(parent: &[u8; 32], name: &Name) -> [u8; 32] {
    let mut digest = Sha256::new();
    digest.update(parent);
    digest.update(name.as_str().to_lowercase().as_bytes());
    digest.finalize().into()
}

impl PrunePlan {
    /// Start from the current tree. Returns `None` for an empty store.
    pub(super) fn start(
        connection: &Connection,
        key: &CollectionKey,
        rule: PruneRule,
    ) -> Result<Option<Self>, Error> {
        if retention::rule(connection, key)?.keeps_all() {
            return Ok(None);
        }
        let first = retention::first_retained(connection, key)?;
        let Some(latest) = latest(connection, key)? else {
            return Ok(None);
        };
        let mut plan = Self {
            rule,
            first,
            latest,
            next: Step::Root(latest, None),
            oldest_recent: None,
            recent: true,
            cache: HashMap::new(),
            manifests: HashMap::new(),
            objects: HashMap::new(),
            files: HashMap::new(),
            pins: BTreeMap::new(),
        };
        plan.current_files(connection, key, latest.root, [0; 32], 0)?;
        Ok(Some(plan))
    }

    /// Read history for about `budget`. True once the plan is complete.
    pub(super) fn advance(
        &mut self,
        connection: &Connection,
        key: &CollectionKey,
        budget: Duration,
    ) -> Result<bool, Error> {
        let started = Instant::now();
        // Check the time last, so that every call makes progress.
        loop {
            match self.next {
                Step::Root(head, newer) => {
                    self.visit(
                        connection,
                        key,
                        head.sequence,
                        newer,
                        head.root,
                        &mut Place::root(),
                    )?;
                    // Vaults from before times were recorded have roots without
                    // one. Such a root is no newer than the next newer root.
                    if let Some(time) = commit_time(connection, key, head)? {
                        self.recent = time.get() >= self.rule.keep_since;
                    }
                    if self.recent {
                        self.oldest_recent = Some(head.sequence);
                    }
                    self.next = if head.sequence == self.first {
                        Step::Kept(self.first)
                    } else {
                        let sequence = head.sequence - 1;
                        let (_, recorded) = read_record(connection, key, head.sequence)?;
                        let (root, _) = read_record(connection, key, sequence)?;
                        if recorded != id_bytes(root) {
                            return Err(Error::InvalidRecord);
                        }
                        Step::Root(Head { sequence, root }, Some(head.root))
                    };
                }
                Step::Kept(before) => {
                    self.next = match kept_before(connection, key, before)? {
                        // A kept tree holds only some files, so it has no
                        // neighbor to compare with.
                        Some(head) => {
                            self.visit(
                                connection,
                                key,
                                head.sequence,
                                None,
                                head.root,
                                &mut Place::root(),
                            )?;
                            Step::Kept(head.sequence)
                        }
                        None => Step::Ready,
                    };
                }
                Step::Ready => return Ok(true),
            }
            if started.elapsed() >= budget {
                return Ok(matches!(self.next, Step::Ready));
            }
        }
    }

    fn load(
        &mut self,
        connection: &Connection,
        key: &CollectionKey,
        id: ManifestId,
    ) -> Result<Arc<Vec<Entry>>, Error> {
        if let Some(entries) = self.cache.get(&id_bytes(id)) {
            return Ok(Arc::clone(entries));
        }
        // Consecutive roots share most directories, so a small cache suffices.
        if self.cache.len() >= 256 {
            self.cache.clear();
        }
        let entries = Arc::new(load_directory(connection, key, id)?);
        self.cache.insert(id_bytes(id), Arc::clone(&entries));
        Ok(entries)
    }

    fn current_files(
        &mut self,
        connection: &Connection,
        key: &CollectionKey,
        id: ManifestId,
        path: [u8; 32],
        depth: usize,
    ) -> Result<(), Error> {
        check_depth(depth)?;
        for entry in self.load(connection, key, id)?.iter() {
            let path = child_path(&path, &entry.name);
            match entry.target {
                Target::Directory(child) => {
                    self.current_files(connection, key, child, path, depth + 1)?;
                }
                Target::File {
                    object, version, ..
                } => {
                    self.files.insert(path, ((object, version), HashSet::new()));
                }
            }
        }
        Ok(())
    }

    /// Visit what `older` holds that `newer` does not hold in the same place.
    fn visit(
        &mut self,
        connection: &Connection,
        key: &CollectionKey,
        sequence: u64,
        newer: Option<ManifestId>,
        older: ManifestId,
        place: &mut Place,
    ) -> Result<(), Error> {
        check_depth(place.directories.len())?;
        if newer == Some(older) {
            return Ok(());
        }
        let older_entries = self.load(connection, key, older)?;
        let bytes = sealed_size(&older_entries)?;
        let used = self
            .manifests
            .entry(id_bytes(older))
            .or_insert((sequence, bytes));
        // Roots saved after the plan began come last but are the newest.
        used.0 = sequence.max(used.0);
        let newer = newer.map(|id| self.load(connection, key, id)).transpose()?;
        let newer: HashMap<&str, &Target> = newer
            .iter()
            .flat_map(|entries| entries.iter())
            .map(|entry| (entry.name.as_str(), &entry.target))
            .collect();
        for entry in older_entries.iter() {
            let beside = newer.get(entry.name.as_str()).copied();
            if beside == Some(&entry.target) {
                continue;
            }
            let path = child_path(&place.path, &entry.name);
            match &entry.target {
                Target::Directory(child) => {
                    let beside = match beside {
                        Some(Target::Directory(id)) => Some(*id),
                        _ => None,
                    };
                    let parent = std::mem::replace(&mut place.path, path);
                    place
                        .directories
                        .push((entry.name.clone(), child.directory));
                    self.visit(connection, key, sequence, beside, *child, place)?;
                    place.directories.pop();
                    place.path = parent;
                }
                Target::File {
                    object,
                    version,
                    length,
                    ..
                } => {
                    let version = (*object, *version);
                    let bytes = object::sealed_length(*length).map_err(Error::Object)?;
                    let object = self.objects.entry(version_key(version)).or_insert(Object {
                        newest_use: sequence,
                        bytes,
                        pinned: false,
                    });
                    object.newest_use = sequence.max(object.newest_use);
                    // An empty version holds nothing worth restoring.
                    if *length != 0
                        && sequence <= self.latest.sequence
                        && let Some((current, earlier)) = self.files.get_mut(&path)
                        && *current != version
                        && earlier.len() < self.rule.keep_versions
                        && earlier.insert(version_key(version))
                    {
                        object.pinned = true;
                        self.pins.entry(sequence).or_default().push(Pin {
                            directories: place.directories.clone(),
                            entry: entry.clone(),
                        });
                    }
                }
            }
        }
        Ok(())
    }

    /// Retire the oldest roots until `goal` is met or the rule allows no more.
    /// Returns what the queue will free, which can be nothing.
    ///
    /// The plan authenticated every directory it read, but not file contents:
    /// decrypting a whole vault would take many minutes. It queues only what a
    /// retired root reached, never unpublished staging.
    pub(super) fn finish(
        mut self,
        tx: &Transaction<'_>,
        key: &CollectionKey,
        goal: PruneGoal,
    ) -> Result<Reclaimed, Error> {
        let first = self.first;
        if !matches!(self.next, Step::Ready) || retention::first_retained(tx, key)? != first {
            return Err(Error::Conflict);
        }
        // Later saves can bring back an old root, so mark what they use.
        let now = latest(tx, key)?.ok_or(Error::InvalidRecord)?;
        let mut before = self.latest;
        for sequence in self.latest.sequence + 1..=now.sequence {
            let (root, recorded) = read_record(tx, key, sequence)?;
            if recorded != id_bytes(before.root) {
                return Err(Error::InvalidRecord);
            }
            self.visit(
                tx,
                key,
                sequence,
                Some(before.root),
                root,
                &mut Place::root(),
            )?;
            before = Head { sequence, root };
        }
        // A draft may still need its object.
        edit_checkpoints::visit(tx, key, |target| {
            if let Target::File {
                object, version, ..
            } = target
                && let Some(object) = self.objects.get_mut(&version_key((*object, *version)))
            {
                object.newest_use = now.sequence;
            }
            Ok(())
        })?;

        // The root before the oldest recent one was still current at the cutoff.
        let mut limit = self
            .oldest_recent
            .map_or(self.latest.sequence, |sequence| sequence.saturating_sub(1));
        let approved = retention::rule(tx, key)?;
        if approved.keeps_all() {
            return Ok(Reclaimed::default());
        }
        if let Some(minimum) = approved.minimum_revisions {
            limit = limit.min((now.sequence + 1).saturating_sub(minimum.get()));
        }
        let limit = limit.max(first);

        // Sum what each retired root frees, then stop at the first that suffices.
        let mut freed: BTreeMap<u64, (u64, u64)> = BTreeMap::new();
        for object in self.objects.values().filter(|object| !object.pinned) {
            freed.entry(object.newest_use).or_default().0 += object.bytes;
        }
        for (newest_use, bytes) in self.manifests.values() {
            freed.entry(*newest_use).or_default().1 += bytes;
        }
        // Versions pushed out of the kept trees go whatever the goal is.
        let mut object_bytes: u64 = freed.range(..first).map(|(_, bytes)| bytes.0).sum();
        let mut manifest_bytes = 0;
        let mut boundary = first;
        while boundary < limit
            && (object_bytes < goal.object_bytes || manifest_bytes < goal.manifest_bytes)
        {
            if let Some((objects, manifests)) = freed.get(&boundary) {
                object_bytes += objects;
                manifest_bytes += manifests;
            }
            boundary += 1;
        }
        if object_bytes == 0 && manifest_bytes == 0 {
            return Ok(Reclaimed::default());
        }

        // The old kept trees are rebuilt below with the versions still pinned.
        forget_kept(tx)?;
        let mut queue =
            tx.prepare("INSERT INTO history_retired(object,version,manifest) VALUES(?1,?2,?3)")?;
        let mut reclaimed = Reclaimed {
            object_bytes,
            manifest_bytes,
            ..Reclaimed::default()
        };
        for (id, _) in self
            .manifests
            .iter()
            .filter(|(_, (newest, _))| *newest < boundary)
        {
            reclaimed.manifests += queue.execute(params![&id[..16], &id[16..], true])?;
        }
        for (&(object, version), _) in self
            .objects
            .iter()
            .filter(|(_, object)| !object.pinned && object.newest_use < boundary)
        {
            reclaimed.objects += queue.execute(params![
                &object.to_be_bytes()[..],
                &version.to_be_bytes()[..],
                false
            ])?;
        }

        // Roots from the boundary on still hold their own versions.
        self.pins.split_off(&boundary);
        for (sequence, pins) in self.pins {
            let mut tree = KeptDirectory::new(self.latest.root.directory);
            for pin in pins {
                tree.insert(&pin.directories, pin.entry);
            }
            let root = tree.seal(tx, key)?;
            let body = seal(key, Head { sequence, root })?;
            tx.execute(
                "INSERT INTO history_kept(sequence,body) VALUES(?1,?2)",
                params![sequence as i64, body],
            )?;
        }
        if boundary > first {
            let (root, _) = read_record(tx, key, boundary)?;
            let head = Head {
                sequence: boundary,
                root,
            };
            retention::record(tx, key, head, now)?;
        }
        Ok(reclaimed)
    }
}

struct Place {
    path: [u8; 32],
    directories: Vec<(Name, [u8; 16])>,
}

impl Place {
    fn root() -> Self {
        Self {
            path: [0; 32],
            directories: Vec::new(),
        }
    }
}

fn sealed_size(entries: &[Entry]) -> Result<u64, Error> {
    manifest::sealed_length(entries.iter().map(|entry| {
        let kind = match entry.target {
            Target::Directory(_) => EntryKind::Directory,
            Target::File {
                last_write_time: Some(_),
                ..
            } => EntryKind::FileWithLastWriteTime,
            Target::File {
                created_at: Some(_),
                ..
            } => EntryKind::DatedFile,
            Target::File { .. } => EntryKind::File,
        };
        (&entry.name, kind)
    }))
    .map_err(Error::Manifest)
}

fn check_depth(depth: usize) -> Result<(), Error> {
    if depth > vault_protocol::document::MAX_LOCATION_COMPONENTS {
        return Err(Error::InvalidRecord);
    }
    Ok(())
}

fn latest(connection: &Connection, key: &CollectionKey) -> Result<Option<Head>, Error> {
    let latest: Option<i64> =
        connection.query_row("SELECT max(sequence) FROM commits", [], |row| row.get(0))?;
    latest
        .map(|sequence| {
            let sequence = u64::try_from(sequence).map_err(|_| Error::InvalidRecord)?;
            let (root, _) = read_record(connection, key, sequence)?;
            Ok(Head { sequence, root })
        })
        .transpose()
}

/// Delete queued records for about `budget`. True while some remain.
pub(super) fn drop_retired(tx: &Transaction<'_>, budget: Duration) -> Result<bool, Error> {
    let started = Instant::now();
    let mut next = tx.prepare("SELECT object, version, manifest FROM history_retired LIMIT 1")?;
    let mut done =
        tx.prepare("DELETE FROM history_retired WHERE object=?1 AND version=?2 AND manifest=?3")?;
    // Large files leave in pieces, so that no single batch takes long.
    let mut parts = tx.prepare(
        "DELETE FROM object_parts WHERE object=?1 AND version=?2 AND pos IN (
            SELECT pos FROM object_parts WHERE object=?1 AND version=?2 LIMIT 64)
         RETURNING length(body)",
    )?;
    let mut object_row = tx.prepare("DELETE FROM objects WHERE object=?1 AND version=?2")?;
    let mut manifest_row =
        tx.prepare("DELETE FROM manifests WHERE id=?1 RETURNING length(body)")?;
    let (mut objects, mut manifests) = (0i64, 0i64);
    let mut more = true;
    let mut worked = false;
    // The first record always goes, so that every call makes progress.
    while !worked || started.elapsed() < budget {
        worked = true;
        let Some((object, version, manifest)) = next
            .query_row([], |row| {
                Ok((
                    row.get::<_, Vec<u8>>(0)?,
                    row.get::<_, Vec<u8>>(1)?,
                    row.get::<_, bool>(2)?,
                ))
            })
            .optional()?
        else {
            more = false;
            break;
        };
        if manifest {
            let id = [&object[..], &version[..]].concat();
            for bytes in manifest_row.query_map([&id], |row| row.get::<_, i64>(0))? {
                manifests += bytes?;
            }
        } else {
            let removed = parts
                .query_map([&object, &version], |row| row.get::<_, i64>(0))?
                .collect::<Result<Vec<_>, _>>()?;
            objects += removed.iter().sum::<i64>();
            if !removed.is_empty() {
                continue;
            }
            object_row.execute([&object, &version])?;
        }
        done.execute(params![object, version, manifest])?;
    }
    quota::subtract(tx, QuotaKind::Object, objects)?;
    quota::subtract(tx, QuotaKind::Manifest, manifests)?;
    Ok(more)
}

struct KeptDirectory {
    directory: [u8; 16],
    children: BTreeMap<String, KeptDirectory>,
    files: Vec<Entry>,
}

impl KeptDirectory {
    fn new(directory: [u8; 16]) -> Self {
        Self {
            directory,
            children: BTreeMap::new(),
            files: Vec::new(),
        }
    }

    fn insert(&mut self, directories: &[(Name, [u8; 16])], entry: Entry) {
        let mut node = self;
        for (name, directory) in directories {
            node = node
                .children
                .entry(name.as_str().to_owned())
                .or_insert_with(|| Self::new(*directory));
        }
        node.files.push(entry);
    }

    fn seal(self, connection: &Connection, key: &CollectionKey) -> Result<ManifestId, Error> {
        let mut entries = self.files;
        for (name, child) in self.children {
            entries.push(Entry {
                name: Name::new(&name).map_err(Error::Manifest)?,
                target: Target::Directory(child.seal(connection, key)?),
            });
        }
        entries.sort_by(|left, right| left.name.as_str().cmp(right.name.as_str()));
        let mut revision = [0; 16];
        getrandom::fill(&mut revision).map_err(Error::Entropy)?;
        let id = ManifestId {
            directory: self.directory,
            revision,
        };
        stage_directory(connection, key, id, &entries)?;
        Ok(id)
    }
}

fn aad(key: &CollectionKey) -> [u8; 56] {
    let mut aad = [0; 56];
    aad[..8].copy_from_slice(DOMAIN);
    aad[8..].copy_from_slice(&collection_context(key.identity()));
    aad
}

fn seal(key: &CollectionKey, head: Head) -> Result<Vec<u8>, Error> {
    let mut nonce = [0; 24];
    getrandom::fill(&mut nonce).map_err(Error::Entropy)?;
    let mut payload = [0; PAYLOAD_BYTES];
    payload[..8].copy_from_slice(&head.sequence.to_le_bytes());
    payload[8..].copy_from_slice(&id_bytes(head.root));
    let tag = key
        .cipher()
        .encrypt_inout_detached(&nonce.into(), &aad(key), payload.as_mut_slice().into())
        .map_err(|_| Error::InvalidRecord)?;
    Ok([&nonce[..], &payload[..], &tag[..]].concat())
}

fn open(key: &CollectionKey, sequence: u64, body: &[u8]) -> Result<Head, Error> {
    let body: &[u8; RECORD_BYTES] = body.try_into().map_err(|_| Error::InvalidRecord)?;
    let nonce: [u8; 24] = body[..24].try_into().map_err(|_| Error::InvalidRecord)?;
    let mut payload: [u8; PAYLOAD_BYTES] = body[24..24 + PAYLOAD_BYTES]
        .try_into()
        .map_err(|_| Error::InvalidRecord)?;
    let tag: [u8; 16] = body[24 + PAYLOAD_BYTES..]
        .try_into()
        .map_err(|_| Error::InvalidRecord)?;
    key.cipher()
        .decrypt_inout_detached(
            &nonce.into(),
            &aad(key),
            payload.as_mut_slice().into(),
            &tag.into(),
        )
        .map_err(|_| Error::InvalidRecord)?;
    if payload[..8] != sequence.to_le_bytes() {
        return Err(Error::InvalidRecord);
    }
    Ok(Head {
        sequence,
        root: ManifestId {
            directory: payload[8..24]
                .try_into()
                .map_err(|_| Error::InvalidRecord)?,
            revision: payload[24..].try_into().map_err(|_| Error::InvalidRecord)?,
        },
    })
}
