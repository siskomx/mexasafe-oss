//! Nonblocking handoff of authoritative session transitions to the audit writer.

use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver, SyncSender},
    },
    time::{SystemTime, UNIX_EPOCH},
};

use vault_core::policy::PrincipalId;
use vault_protocol::{Operation, ResourceId, SessionId, VaultId, VersionId, broker::Mode};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Kind {
    SessionStarted,
    KeyRemoved,
    SharedSnapshot {
        resource: ResourceId,
        version: VersionId,
        mode: Mode,
    },
    SharedSave {
        resource: ResourceId,
        version: VersionId,
        confirmed: bool,
    },
}

pub(crate) struct Event {
    pub(crate) session: SessionId,
    pub(crate) vault: VaultId,
    pub(crate) principal: PrincipalId,
    pub(crate) kind: Kind,
    pub(crate) unix_seconds: u64,
}

pub(crate) struct Sink {
    queue: SyncSender<Event>,
    lost: Arc<AtomicBool>,
}

const MAX_QUEUED_EVENTS: usize = 128;

impl Sink {
    pub(crate) fn channel() -> (Self, Receiver<Event>, Arc<AtomicBool>) {
        let (queue, receiver) = mpsc::sync_channel(MAX_QUEUED_EVENTS);
        let lost = Arc::new(AtomicBool::new(false));
        let sink = Self {
            queue,
            lost: Arc::clone(&lost),
        };
        (sink, receiver, lost)
    }

    pub(crate) fn record(
        &self,
        session: SessionId,
        vault: VaultId,
        principal: PrincipalId,
        kind: Kind,
    ) {
        let Ok(now) = SystemTime::now().duration_since(UNIX_EPOCH) else {
            self.lost.store(true, Ordering::Release);
            return;
        };
        let event = Event {
            session,
            vault,
            principal,
            kind,
            unix_seconds: now.as_secs(),
        };
        if self.queue.try_send(event).is_err() {
            self.lost.store(true, Ordering::Release);
        }
    }
}

pub(crate) fn is_access_session(operations: &[Operation]) -> bool {
    operations.iter().any(|op| {
        matches!(
            op,
            Operation::View
                | Operation::Edit
                | Operation::BrowseMetadata
                | Operation::DatabaseRead
                | Operation::DatabaseWrite
                | Operation::DatabaseAdmin
        )
    })
}
