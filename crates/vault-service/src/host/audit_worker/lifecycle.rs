//! Persist session events without holding authority or blocking device removal.

use std::{
    io,
    sync::{Arc, atomic::Ordering},
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use vault_protocol::VaultId;

use crate::{
    audit_health::Notice,
    auth::ledger::{Error as LedgerError, windows_key},
    host::{broker::catalog::Catalog, publish_audit_notice},
    ipc::windows::service_user_sid,
    lifecycle_audit::{Event, Sink},
    windows_security::pin_service_directory,
};

pub(in crate::host) struct Worker(JoinHandle<()>);

impl Worker {
    pub(in crate::host) fn start(catalog: Arc<Catalog>) -> io::Result<(Sink, Self)> {
        let owner = service_user_sid().map_err(|_| io::ErrorKind::PermissionDenied)?;
        let (sink, receiver, lost) = Sink::channel();
        let task = thread::Builder::new()
            .name("mexasafe-lifecycle-audit".into())
            .spawn(move || {
                for event in receiver {
                    if lost.swap(false, Ordering::AcqRel) {
                        publish_audit_notice(VaultId([0; 16]), Notice::LifecycleMissing);
                    }
                    if persist(&catalog, &owner, &event).is_err() {
                        publish_audit_notice(event.vault, Notice::LifecycleMissing);
                    }
                }
                if lost.swap(false, Ordering::AcqRel) {
                    publish_audit_notice(VaultId([0; 16]), Notice::LifecycleMissing);
                }
            })?;
        Ok((sink, Self(task)))
    }

    pub(in crate::host) fn shutdown(self, deadline: Instant) -> io::Result<()> {
        while !self.0.is_finished() {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(io::ErrorKind::TimedOut.into());
            }
            thread::sleep(remaining.min(Duration::from_millis(10)));
        }
        self.0
            .join()
            .map_err(|_| io::Error::other("lifecycle audit worker failed"))
    }
}

fn persist(catalog: &Catalog, owner: &str, event: &Event) -> Result<(), ()> {
    let paths = catalog.vaults.get(&event.vault).ok_or(())?;
    let _directory = pin_service_directory(&paths.ledger_directory, owner).map_err(|_| ())?;
    let deadline = Instant::now() + Duration::from_secs(2);
    // Opening reads the ledger's schema and authentication record with the
    // same zero busy timeout as the append. An unlock can be committing its
    // credential assertion or folder checkpoint while either step runs.
    let ledger = retry_busy(deadline, || {
        windows_key::open(&paths.ledger_directory, event.vault).map_err(
            |error| matches!(error, windows_key::Error::Ledger(error) if ledger_busy(&error)),
        )
    })?;
    retry_busy(deadline, || {
        ledger
            .record_session_lifecycle(event)
            .map_err(|error| ledger_busy(&error))
    })
}

fn retry_busy<T>(
    deadline: Instant,
    mut operation: impl FnMut() -> Result<T, bool>,
) -> Result<T, ()> {
    loop {
        match operation() {
            Ok(value) => return Ok(value),
            Err(true) if Instant::now() < deadline => {
                thread::sleep(Duration::from_millis(20));
            }
            Err(_) => return Err(()),
        }
    }
}

fn ledger_busy(error: &LedgerError) -> bool {
    // A busy SQLite COMMIT leaves the transaction open. The failed
    // transaction rolls back on drop, so only this transient result is retried.
    let (LedgerError::Sqlite(error) | LedgerError::DurabilityUnknown(error)) = error else {
        return false;
    };
    matches!(
        error.sqlite_error_code(),
        Some(rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked)
    )
}
