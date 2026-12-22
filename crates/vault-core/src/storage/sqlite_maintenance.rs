//! Reachability-based maintenance. The owning service quiesces writers first.

use std::{
    collections::BTreeSet,
    io,
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
    time::Duration,
};

use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};

use super::{
    commit_record::{Head, RECORD_BYTES, id_bytes, open_record},
    envelope::CollectionKey,
    manifest::{ManifestId, Target},
    sqlite::{Error, HistoryReview, load_directory, load_object, read_record},
    sqlite_edit_checkpoints as edit_checkpoints,
    sqlite_prune as prune,
    sqlite_quota::{self as quota, QuotaKind},
    sqlite_retention as retention,
};

const REACHABILITY: &str = "
    CREATE TEMP TABLE live_manifests(
        id BLOB PRIMARY KEY, visited INTEGER NOT NULL DEFAULT 0
    ) WITHOUT ROWID;
    CREATE INDEX temp.live_unvisited ON live_manifests(visited,id);
    CREATE TEMP TABLE live_objects(
        object BLOB NOT NULL, version BLOB NOT NULL, length INTEGER NOT NULL,
        envelope BLOB NOT NULL, PRIMARY KEY(object,version)
    ) WITHOUT ROWID;
";

const ORPHAN_OBJECT_PART: &str = "
    NOT EXISTS(SELECT 1 FROM temp.live_objects AS live
    WHERE live.object=object_parts.object AND live.version=object_parts.version)";
const ORPHAN_OBJECT: &str = "
    NOT EXISTS(SELECT 1 FROM temp.live_objects AS live
    WHERE live.object=objects.object AND live.version=objects.version)";
const ORPHAN_MANIFEST: &str = "
    NOT EXISTS(SELECT 1 FROM temp.live_manifests AS live WHERE live.id=manifests.id)";

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Reclaimed {
    pub objects: usize,
    pub manifests: usize,
    pub object_bytes: u64,
    pub manifest_bytes: u64,
}

pub(super) fn reclaim(
    connection: &mut Connection,
    key: &CollectionKey,
    expected: Head,
) -> Result<Reclaimed, Error> {
    let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let first = retention::first_retained(&tx, key)?;
    collect_checkpoint(&tx, key, expected, first, &|| true)?;
    let reclaimed = delete_unreachable(&tx)?;
    tx.commit().map_err(Error::DurabilityUnknown)?;
    Ok(reclaimed)
}

/// Remove only authenticated file markers outside the root being published.
pub(super) fn retire_migration_markers(
    connection: &Connection,
    key: &CollectionKey,
    root: ManifestId,
    markers: &[ManifestId],
    current: &dyn Fn() -> bool,
) -> Result<(), Error> {
    let mut reachable = BTreeSet::new();
    let mut pending = vec![root];
    while let Some(id) = pending.pop() {
        check_active(current)?;
        if !reachable.insert(id_bytes(id)) {
            continue;
        }
        for entry in load_directory(connection, key, id)? {
            if let Target::Directory(child) = entry.target {
                pending.push(child);
            }
        }
    }
    let mut charged = 0i64;
    let mut size = connection.prepare("SELECT length(body) FROM manifests WHERE id=?1")?;
    let mut delete = connection.prepare("DELETE FROM manifests WHERE id=?1")?;
    for &id in markers {
        check_active(current)?;
        let bytes = id_bytes(id);
        if reachable.contains(&bytes) {
            return Err(Error::InvalidRecord);
        }
        let Some(body_bytes) = size
            .query_row([bytes.as_slice()], |row| row.get::<_, i64>(0))
            .optional()?
        else {
            continue;
        };
        let entries = load_directory(connection, key, id)?;
        if !matches!(entries.as_slice(), [entry] if matches!(entry.target, Target::File { .. })) {
            return Err(Error::InvalidRecord);
        }
        if delete.execute([bytes.as_slice()])? != 1 {
            return Err(Error::InvalidRecord);
        }
        charged = charged.checked_add(body_bytes).ok_or(Error::InvalidQuota)?;
    }
    check_active(current)?;
    quota::subtract(connection, QuotaKind::Manifest, charged)
}

pub(super) fn stage_history_retirement(
    connection: &Connection,
    key: &CollectionKey,
    review: HistoryReview,
    retain_from: Head,
    still_authorized: impl Fn() -> bool + Sync,
) -> Result<Reclaimed, Error> {
    check_active(&still_authorized)?;
    let interrupt = connection.get_interrupt_handle();
    let cancelled = AtomicBool::new(false);
    let staged = thread::scope(|scope| {
        let (finish, completion) = mpsc::channel::<()>();
        let cancelled = &cancelled;
        let authorized = &still_authorized;
        let watch = thread::Builder::new()
            .name("mexasafe-purge-cancellation".into())
            .spawn_scoped(scope, move || {
                while completion.recv_timeout(Duration::from_millis(100))
                    == Err(mpsc::RecvTimeoutError::Timeout)
                {
                    if cancelled.load(Ordering::Acquire) || !authorized() {
                        cancelled.store(true, Ordering::Release);
                        interrupt.interrupt();
                    }
                }
            })
            .map_err(Error::Io)?;
        let active = || !cancelled.load(Ordering::Acquire);
        let staged = stage_retirement(connection, key, review, retain_from, &active);
        drop(finish);
        // The interrupt handle is idle before the transaction can commit or roll back.
        watch.join().map_err(|_| Error::MaintenanceCancelled)?;
        check_active(&active)?;
        staged
    })?;
    check_active(&still_authorized)?;
    Ok(staged)
}

fn check_active(active: &dyn Fn() -> bool) -> Result<(), Error> {
    if active() {
        Ok(())
    } else {
        Err(Error::MaintenanceCancelled)
    }
}

fn stage_retirement(
    connection: &Connection,
    key: &CollectionKey,
    review: HistoryReview,
    retain_from: Head,
    active: &dyn Fn() -> bool,
) -> Result<Reclaimed, Error> {
    let first = retention::first_retained(connection, key)?;
    let rule = retention::rule(connection, key)?;
    if rule != review.rule
        || review.oldest.sequence != first
        || retain_from.sequence <= first
        || retain_from.sequence > review.current.sequence
        || read_record(connection, key, first)?.0 != review.oldest.root
        || read_record(connection, key, retain_from.sequence)?.0 != retain_from.root
    {
        return Err(Error::Conflict);
    }
    let remaining = review.current.sequence - retain_from.sequence + 1;
    if rule
        .minimum_revisions
        .is_none_or(|minimum| remaining < minimum.get())
    {
        return Err(Error::RetentionRequired);
    }
    prune::forget_kept(connection)?;
    collect_checkpoint(
        connection,
        key,
        review.current,
        retain_from.sequence,
        active,
    )?;
    check_active(active)?;
    let reclaimed = delete_unreachable(connection)?;
    check_active(active)?;
    retention::record(connection, key, retain_from, review.current)?;
    Ok(reclaimed)
}

fn delete_unreachable(connection: &Connection) -> Result<Reclaimed, Error> {
    let object_bytes = reclaimable_bytes(connection, "object_parts", ORPHAN_OBJECT_PART)?;
    let manifest_bytes = reclaimable_bytes(connection, "manifests", ORPHAN_MANIFEST)?;
    quota::subtract(connection, QuotaKind::Object, object_bytes)?;
    quota::subtract(connection, QuotaKind::Manifest, manifest_bytes)?;

    connection.execute(
        &format!("DELETE FROM object_parts WHERE {ORPHAN_OBJECT_PART}"),
        [],
    )?;
    let objects = connection.execute(&format!("DELETE FROM objects WHERE {ORPHAN_OBJECT}"), [])?;
    let manifests = connection.execute(
        &format!("DELETE FROM manifests WHERE {ORPHAN_MANIFEST}"),
        [],
    )?;
    connection.execute_batch("DROP TABLE temp.live_objects; DROP TABLE temp.live_manifests;")?;

    Ok(Reclaimed {
        objects,
        manifests,
        object_bytes: object_bytes as u64,
        manifest_bytes: manifest_bytes as u64,
    })
}

pub(super) fn verify_checkpoint(
    connection: &mut Connection,
    key: &CollectionKey,
    expected: Head,
) -> Result<(), Error> {
    let tx = connection.transaction()?;
    retention::rule(&tx, key)?;
    let first = retention::first_retained(&tx, key)?;
    collect_checkpoint(&tx, key, expected, first, &|| true)?;
    tx.execute_batch("DROP TABLE temp.live_objects; DROP TABLE temp.live_manifests;")?;
    tx.commit().map_err(Error::DurabilityUnknown)
}

pub(super) fn verify_retained_tree(
    connection: &Connection,
    key: &CollectionKey,
    root: ManifestId,
    active: &dyn Fn() -> bool,
) -> Result<(), Error> {
    check_active(active)?;
    connection.execute_batch(REACHABILITY)?;
    enqueue(connection, root)?;
    collect_reachable(connection, key, active)?;
    connection.execute_batch("DROP TABLE temp.live_objects; DROP TABLE temp.live_manifests;")?;
    check_active(active)
}

fn collect_checkpoint(
    connection: &Connection,
    key: &CollectionKey,
    expected: Head,
    first_retained: u64,
    active: &dyn Fn() -> bool,
) -> Result<(), Error> {
    check_active(active)?;
    connection.execute_batch(REACHABILITY)?;
    if collect_roots(connection, key, first_retained, active)? != Some(expected) {
        return Err(Error::Conflict);
    }
    for head in prune::kept(connection, key, first_retained)? {
        enqueue(connection, head.root)?;
    }
    collect_reachable(connection, key, active)?;
    edit_checkpoints::visit(connection, key, |file| {
        validate_file(connection, key, file, active)
    })
}

fn collect_roots(
    connection: &Connection,
    key: &CollectionKey,
    first_retained: u64,
    active: &dyn Fn() -> bool,
) -> Result<Option<Head>, Error> {
    let mut statement =
        connection.prepare("SELECT sequence, substr(body,1,?1) FROM commits ORDER BY sequence")?;
    let mut rows = statement.query([RECORD_BYTES as i64 + 1])?;
    let mut expected = 1;
    let mut previous = [0; 32];
    let mut latest = None;
    while let Some(row) = rows.next()? {
        check_active(active)?;
        let sequence = u64::try_from(row.get::<_, i64>(0)?).map_err(|_| Error::InvalidRecord)?;
        if sequence != expected {
            return Err(Error::InvalidRecord);
        }
        let body: Vec<u8> = row.get(1)?;
        let (id, recorded_previous) = open_record(key, sequence, &body)?;
        if recorded_previous != previous {
            return Err(Error::InvalidRecord);
        }
        if sequence >= first_retained {
            enqueue(connection, id)?;
        }
        previous = id_bytes(id);
        expected += 1;
        latest = Some(Head { sequence, root: id });
    }
    Ok(latest)
}

fn collect_reachable(
    connection: &Connection,
    key: &CollectionKey,
    active: &dyn Fn() -> bool,
) -> Result<(), Error> {
    let mut next = connection
        .prepare("SELECT id FROM temp.live_manifests WHERE visited=0 ORDER BY id LIMIT 1")?;
    while let Some(raw) = next
        .query_row([], |row| row.get::<_, Vec<u8>>(0))
        .optional()?
    {
        check_active(active)?;
        if raw.len() != 32 {
            return Err(Error::InvalidRecord);
        }
        let id = ManifestId {
            directory: raw[..16].try_into().map_err(|_| Error::InvalidRecord)?,
            revision: raw[16..].try_into().map_err(|_| Error::InvalidRecord)?,
        };
        let entries = load_directory(connection, key, id)?;
        connection.execute(
            "UPDATE temp.live_manifests SET visited=1 WHERE id=?1",
            [&raw],
        )?;
        for entry in entries {
            check_active(active)?;
            match entry.target {
                Target::Directory(child) => enqueue(connection, child)?,
                file @ Target::File { .. } => validate_file(connection, key, &file, active)?,
            }
        }
    }
    Ok(())
}

fn validate_file(
    connection: &Connection,
    key: &CollectionKey,
    file: &Target,
    active: &dyn Fn() -> bool,
) -> Result<(), Error> {
    check_active(active)?;
    let Target::File {
        object,
        version,
        length,
        key_envelope,
        ..
    } = file
    else {
        return Err(Error::InvalidRecord);
    };
    let args = params![
        &object.0[..],
        &version.0[..],
        *length as i64,
        &key_envelope[..]
    ];
    let known: bool = connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM temp.live_objects
            WHERE object=?1 AND version=?2 AND length=?3 AND envelope=?4)",
        args,
        |row| row.get(0),
    )?;
    if known {
        return Ok(());
    }
    let exists: bool = connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM objects WHERE object=?1 AND version=?2)",
        params![&object.0[..], &version.0[..]],
        |row| row.get(0),
    )?;
    if !exists {
        return Err(Error::MissingDependency);
    }
    // Authenticate content and its envelope without exposing or retaining
    // plaintext. Other retained references may use an independently wrapped
    // envelope, so do not assume an already seen object ID proves this record.
    load_object(connection, key, file, DiscardVerified(active))?;
    connection.execute(
        "INSERT OR IGNORE INTO temp.live_objects(object,version,length,envelope) VALUES(?1,?2,?3,?4)",
        args,
    )?;
    Ok(())
}

struct DiscardVerified<'a>(&'a dyn Fn() -> bool);

impl io::Write for DiscardVerified<'_> {
    fn write(&mut self, chunk: &[u8]) -> io::Result<usize> {
        if (self.0)() {
            Ok(chunk.len())
        } else {
            Err(io::Error::other("history retirement cancelled"))
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn enqueue(connection: &Connection, id: ManifestId) -> Result<(), Error> {
    connection.execute(
        "INSERT OR IGNORE INTO temp.live_manifests(id) VALUES(?1)",
        [&id_bytes(id)[..]],
    )?;
    Ok(())
}

fn reclaimable_bytes(connection: &Connection, table: &str, predicate: &str) -> Result<i64, Error> {
    // Both fields originate in fixed maintenance SQL constants.
    let sql = format!("SELECT coalesce(sum(length(body)),0) FROM {table} WHERE {predicate}");
    Ok(connection.query_row(&sql, [], |row| row.get(0))?)
}
