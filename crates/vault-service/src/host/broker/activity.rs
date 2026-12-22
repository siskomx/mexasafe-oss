//! Bounded worker for a sign-in's own recent vault journal activity.

use std::{
    io,
    sync::Arc,
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use vault_protocol::{
    RequestId, VaultId,
    broker::{
        Refusal,
        activity::{Entry, Filter, Reply},
    },
};

use super::{
    Configuration, ExecutionIdentity, InteractiveSession, LaunchIdentity, catalog::Catalog,
};
use crate::{
    auth::ledger::windows_key, coordinator::Coordinator, ipc::windows::service_user_sid,
    windows_security::pin_service_directory,
};

const RECEIPT_LIFETIME: Duration = Duration::from_secs(10);

#[derive(Clone, Copy)]
struct Scope {
    owner: ExecutionIdentity,
    vault: VaultId,
    request: RequestId,
    filter: Filter,
}

impl Scope {
    fn matches(self, other: Self) -> bool {
        self.request == other.request
            && self.vault == other.vault
            && self.filter == other.filter
            && self.owner.same_sign_in(other.owner)
    }
}

type ResultPage = Result<Vec<Entry>, Refusal>;

#[derive(Default)]
pub(super) struct Tracker {
    pending: Option<(Scope, JoinHandle<ResultPage>)>,
    completed: Option<(Scope, Instant, ResultPage)>,
}

impl Tracker {
    pub(super) fn handle(
        &mut self,
        authority: &Coordinator,
        settings: &Configuration,
        caller: &LaunchIdentity,
        vault: VaultId,
        request: RequestId,
        filter: Filter,
    ) -> Result<Reply, Refusal> {
        let owner = caller.execution();
        if !settings.enrollments.contains_key(&(owner.principal, vault))
            && !authority
                .permits_activity_review(owner.principal, vault)
                .map_err(|_| Refusal::Unavailable)?
        {
            return Err(Refusal::Denied);
        }
        let session = if settings.managed_directory_reviews.contains_key(&vault) {
            InteractiveSession::observe_operator(caller)
        } else {
            InteractiveSession::observe(owner.windows_session)
        }
        .map_err(|_| Refusal::Denied)?;
        let catalog = settings.catalog.as_ref().ok_or(Refusal::Unavailable)?;
        let scope = Scope {
            owner,
            vault,
            request,
            filter,
        };
        self.collect();
        if let Some((previous, _, result)) = &self.completed
            && previous.matches(scope)
        {
            return result.clone().map(Reply::Page);
        }
        if let Some((pending, _)) = &self.pending {
            return if pending.matches(scope) {
                Ok(Reply::Pending)
            } else {
                Err(Refusal::Unavailable)
            };
        }
        let catalog = Arc::clone(catalog);
        let task = thread::Builder::new()
            .name("mexasafe-vault-activity".into())
            .spawn(move || {
                let page = read_page(&catalog, scope);
                session.require_current().map_err(|_| Refusal::Denied)?;
                page
            })
            .map_err(|_| Refusal::Unavailable)?;
        self.pending = Some((scope, task));
        Ok(Reply::Pending)
    }

    fn collect(&mut self) {
        let now = Instant::now();
        self.completed.take_if(|(_, expires, _)| now >= *expires);
        if let Some((scope, task)) = self.pending.take_if(|(_, task)| task.is_finished()) {
            let result = task.join().unwrap_or(Err(Refusal::Unavailable));
            self.completed = Some((scope, now + RECEIPT_LIFETIME, result));
        }
    }

    pub(super) fn shutdown(self, deadline: Instant) -> io::Result<()> {
        if let Some((_, task)) = self.pending {
            while !task.is_finished() {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Err(io::ErrorKind::TimedOut.into());
                }
                thread::sleep(remaining.min(Duration::from_millis(10)));
            }
            let _ = task.join();
        }
        Ok(())
    }
}

fn read_page(catalog: &Catalog, scope: Scope) -> ResultPage {
    let paths = catalog.vaults.get(&scope.vault).ok_or(Refusal::Denied)?;
    let service = service_user_sid().map_err(|_| Refusal::Unavailable)?;
    let _directory = pin_service_directory(&paths.ledger_directory, &service)
        .map_err(|_| Refusal::Unavailable)?;
    let ledger = windows_key::open(&paths.ledger_directory, scope.vault)
        .map_err(|_| Refusal::Unavailable)?;
    ledger
        .file_activity(scope.owner.principal, scope.filter)
        .map_err(|_| Refusal::Unavailable)
}
