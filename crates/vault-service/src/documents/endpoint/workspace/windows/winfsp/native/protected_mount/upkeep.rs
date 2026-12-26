//! Room for saves in a mounted folder (ADR 0822).
//!
//! Windows ignores errors when an app closes a file, and that is when a save
//! is sealed. So writes are refused while the app still listens, a save that
//! fails anyway stays in memory and is retried, and old history is deleted in
//! the background before space runs out.

use std::{
    sync::{
        Arc, Mutex, TryLockError,
        atomic::{AtomicBool, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use vault_core::storage::{
    object,
    sqlite::{Budget, PruneGoal, PrunePlan, PruneRule},
};
use windows_sys::Win32::Foundation::{NTSTATUS, STATUS_DISK_FULL};

use super::{MountedFolder, Node, ProtectedStore, document_status, flush};
use crate::{
    documents::{DocumentError, migration::available_space},
    host::publish_protected_storage,
};

/// The owner's rule from ADR 0822: history older than this can go, except the
/// newest earlier versions of files that still exist.
const KEEP_SECONDS: u64 = 30 * 24 * 60 * 60;
const KEEP_VERSIONS: usize = 10;

/// Left free on the drive for journals and temporary encrypted copies.
const DRIVE_RESERVE: u64 = 64 * 1024 * 1024;

const PASS: Duration = Duration::from_secs(5);
/// Work this long, then leave the folder to apps for much longer.
const STEP: Duration = Duration::from_millis(20);
const REST: Duration = Duration::from_millis(150);
/// Planning reads all history, so wait before repeating a plan.
const REPLAN: Duration = Duration::from_secs(60 * 60);

pub(super) fn sealed_bytes(length: u64) -> u64 {
    object::sealed_length(length).unwrap_or(u64::MAX)
}

/// Encrypted bytes that unsaved files other than `except` will need.
pub(super) fn unsaved_bytes<'a>(
    nodes: impl IntoIterator<Item = (&'a u32, &'a Node)>,
    except: Option<u32>,
) -> u64 {
    nodes
        .into_iter()
        .filter(|(id, node)| Some(**id) != except && node.modified && node.path.is_some())
        .fold(0, |total, (_, node)| {
            total.saturating_add(sealed_bytes(node.length()))
        })
}

fn remaining(budget: Budget) -> u64 {
    budget.limit.saturating_sub(budget.used)
}

/// Bytes to free so that a budget over 85% returns to 75%.
fn excess(budget: Budget) -> u64 {
    if remaining(budget) > budget.limit / 100 * 15 {
        return 0;
    }
    budget.used.saturating_sub(budget.limit / 4 * 3)
}

fn drive_room(store: &ProtectedStore<'_>) -> Result<u64, DocumentError> {
    let drive = available_space(store.store).map_err(vault_core::storage::sqlite::Error::Io)?;
    Ok(drive
        .saturating_add(store.store.reusable_bytes()?)
        .saturating_sub(DRIVE_RESERVE))
}

/// Room for new file contents, briefly remembered because apps write in many
/// small pieces.
#[derive(Default)]
pub(super) struct Room(Option<(Instant, u64)>);

impl Room {
    pub(super) fn forget(&mut self) {
        self.0 = None;
    }

    /// Refuse a change that could not be saved. Ordinary changes stop slightly
    /// before the listing budgets run out, so deletes still work after that.
    pub(super) fn require(
        &mut self,
        store: &ProtectedStore<'_>,
        bytes: u64,
    ) -> Result<(), NTSTATUS> {
        let room = match self.0 {
            Some((read, room)) if read.elapsed() < Duration::from_secs(1) => room,
            _ => {
                let usage = store
                    .store
                    .quota_usage()
                    .map_err(|error| document_status(error.into()))?;
                let listings = [usage.manifests, usage.commits]
                    .iter()
                    .all(|budget| remaining(*budget) > budget.limit / 64);
                let room = if listings {
                    remaining(usage.objects).min(drive_room(store).map_err(document_status)?)
                } else {
                    0
                };
                self.0 = Some((Instant::now(), room));
                room
            }
        };
        if bytes > room {
            return Err(STATUS_DISK_FULL);
        }
        Ok(())
    }
}

/// Wait out one background step instead of reporting a busy folder.
pub(super) fn lock_briefly<T>(state: &Mutex<T>) -> Option<std::sync::MutexGuard<'_, T>> {
    let started = Instant::now();
    loop {
        match state.try_lock() {
            Ok(guard) => return Some(guard),
            Err(TryLockError::Poisoned(_)) => return None,
            Err(TryLockError::WouldBlock) if started.elapsed() > Duration::from_millis(500) => {
                return None;
            }
            Err(TryLockError::WouldBlock) => thread::sleep(Duration::from_millis(5)),
        }
    }
}

impl MountedFolder {
    fn waiting(&self) -> Vec<u32> {
        self.nodes
            .iter()
            .filter(|(id, node)| {
                node.modified && !self.handles.values().any(|handle| handle.id == **id)
            })
            .map(|(id, _)| *id)
            .collect()
    }

    /// Record whether a closed file still has changes that are not sealed.
    pub(super) fn note_unsaved(&mut self, status: Option<NTSTATUS>) {
        let waiting = !self.waiting().is_empty();
        if waiting && !self.unsaved.swap(true, Ordering::AcqRel) {
            let status =
                status.map_or_else(|| "unavailable".into(), |code| format!("{code:#010x}"));
            publish_protected_storage(self.folder.session(), "save-waiting", &status);
        } else if !waiting && self.unsaved.swap(false, Ordering::AcqRel) {
            publish_protected_storage(self.folder.session(), "save-completed", "retried");
        }
    }

    /// Try again to seal files that apps closed but the vault could not save.
    pub(super) fn save_waiting(&mut self) {
        let mut failed = None;
        for id in self.waiting() {
            let (target, mut store) = self.folder.mounted_store();
            let Some(node) = self.nodes.get_mut(&id) else {
                continue;
            };
            match flush(node, &mut store, &self.authority, self.execution, target) {
                Ok(()) => {
                    self.nodes.remove(&id);
                    self.room.forget();
                }
                Err(status) => failed = Some(status),
            }
        }
        self.note_unsaved(failed);
    }

    fn require_current(&mut self) -> Result<(), DocumentError> {
        let (target, _) = self.folder.mounted_store();
        self.authority
            .deliver_folder_metadata(self.execution, target, || ())
            .map_err(DocumentError::Authority)
    }

    /// What to free, or `None` while there is enough room. Only the vault's own
    /// limits count: any program can fill the drive, and must not be able to
    /// make the service delete history.
    fn shortage(&mut self) -> Result<Option<PruneGoal>, DocumentError> {
        let (_, store) = self.folder.mounted_store();
        let usage = store.store.quota_usage()?;
        let goal = PruneGoal {
            object_bytes: excess(usage.objects),
            manifest_bytes: excess(usage.manifests),
        };
        Ok((goal.object_bytes != 0 || goal.manifest_bytes != 0).then_some(goal))
    }
}

/// One background thread for each mounted folder.
pub(super) struct Upkeep {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Upkeep {
    pub(super) fn start(state: Arc<Mutex<MountedFolder>>) -> std::io::Result<Self> {
        let stop = Arc::new(AtomicBool::new(false));
        let stopped = Arc::clone(&stop);
        let thread = thread::Builder::new()
            .name("mexasafe-folder-upkeep".into())
            .spawn(move || run(&state, &stopped))?;
        Ok(Self {
            stop,
            thread: Some(thread),
        })
    }
}

impl Upkeep {
    /// Retry waiting saves now instead of at the next pass.
    pub(super) fn wake(&self) {
        if let Some(thread) = &self.thread {
            thread.thread().unpark();
        }
    }
}

impl Drop for Upkeep {
    /// Wait for the thread, so that it never outlives the lock.
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(thread) = self.thread.take() {
            thread.thread().unpark();
            let _ = thread.join();
        }
    }
}

fn run(state: &Mutex<MountedFolder>, stop: &AtomicBool) {
    let mut plan: Option<PrunePlan> = None;
    let mut planned: Option<Instant> = None;
    let mut wait = PASS;
    loop {
        thread::park_timeout(wait);
        if stop.load(Ordering::Acquire) {
            return;
        }
        let Ok(mut folder) = state.lock() else {
            return;
        };
        folder.save_waiting();
        wait = match step(&mut folder, &mut plan, &mut planned) {
            Ok(true) => REST,
            Ok(false) => PASS,
            Err(error) => {
                plan = None;
                // Another connection can hold the store for a moment. Only a
                // failure that repeats after a full pause is worth a record.
                if folder.folder_current() {
                    publish_protected_storage(
                        folder.folder.session(),
                        "history-cleanup-failed",
                        &format!("{:#010x}", document_status(error)),
                    );
                }
                Duration::from_secs(60)
            }
        };
    }
}

impl MountedFolder {
    fn folder_current(&mut self) -> bool {
        self.require_current().is_ok()
    }
}

/// One short piece of history cleanup. True while there is more to do.
fn step(
    folder: &mut MountedFolder,
    plan: &mut Option<PrunePlan>,
    planned: &mut Option<Instant>,
) -> Result<bool, DocumentError> {
    if folder.stop_hold || !folder.folder_current() {
        *plan = None;
        return Ok(false);
    }
    // Space that is already released comes first, also after a restart.
    if folder.folder.mounted_store().1.store.drop_retired(STEP)? {
        folder.room.forget();
        return Ok(true);
    }
    let Some(mut current) = plan.take() else {
        if planned.is_some_and(|last| last.elapsed() < REPLAN) || folder.shortage()?.is_none() {
            return Ok(false);
        }
        *planned = Some(Instant::now());
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |now| now.as_secs());
        let rule = PruneRule {
            keep_since: now.saturating_sub(KEEP_SECONDS),
            keep_versions: KEEP_VERSIONS,
        };
        let (_, store) = folder.folder.mounted_store();
        *plan = store.store.start_prune(store.key, rule)?;
        return Ok(plan.is_some());
    };
    let (_, store) = folder.folder.mounted_store();
    if !store.store.advance_prune(store.key, &mut current, STEP)? {
        *plan = Some(current);
        return Ok(true);
    }
    let Some(goal) = folder.shortage()? else {
        return Ok(false);
    };
    let (_, store) = folder.folder.mounted_store();
    let freed = store.store.finish_prune(store.key, current, goal)?;
    folder.room.forget();
    let session = folder.folder.session();
    if freed.objects == 0 && freed.manifests == 0 {
        publish_protected_storage(session, "history-limit", "nothing-old-enough-to-delete");
        return Ok(false);
    }
    publish_protected_storage(
        session,
        "history-deleted",
        &format!(
            "versions={} bytes={}",
            freed.objects,
            freed.object_bytes.saturating_add(freed.manifest_bytes)
        ),
    );
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cleanup_starts_at_85_percent_and_returns_to_75() {
        let budget = |used| Budget { used, limit: 1000 };
        assert_eq!(excess(budget(840)), 0);
        assert_eq!(excess(budget(850)), 100);
        assert_eq!(excess(budget(1000)), 250);
        assert_eq!(excess(Budget { used: 0, limit: 0 }), 0);
    }
}
