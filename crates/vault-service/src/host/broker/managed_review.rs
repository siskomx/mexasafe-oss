//! Manage live directory reads and the protected policy observation history.

use std::{
    collections::BTreeSet,
    sync::Arc,
    thread::{self, JoinHandle},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use vault_protocol::{
    RequestId, VaultId,
    broker::{
        Refusal,
        managed_review::{Kind, PAGE_LIMIT, Page, Request, Row},
    },
};

use crate::{
    auth::ledger::{Ledger, windows_key},
    domain::directory,
    ipc::windows::service_user_sid,
    sessions::ExecutionIdentity,
    windows_security::pin_service_directory,
};

use super::{
    Configuration, Coordinator, InteractiveSession, LaunchIdentity, catalog::Catalog, domain_review,
};

const LOOKUP_LIMIT: Duration = Duration::from_secs(15);
const REVIEW_LIFETIME: Duration = Duration::from_secs(60);

struct ReviewKey {
    id: RequestId,
    owner: ExecutionIdentity,
    vault: VaultId,
}

impl ReviewKey {
    fn matches(&self, id: RequestId, owner: ExecutionIdentity, vault: VaultId) -> bool {
        self.id == id && self.owner.same_sign_in(owner) && self.vault == vault
    }
}

struct ReviewScope {
    key: ReviewKey,
    catalog: Arc<Catalog>,
    interactive: InteractiveSession,
}

impl ReviewScope {
    fn matches(
        &self,
        id: RequestId,
        owner: ExecutionIdentity,
        vault: VaultId,
        catalog: &Arc<Catalog>,
    ) -> bool {
        self.key.matches(id, owner, vault)
            && Arc::ptr_eq(&self.catalog, catalog)
            && self.interactive.require_current().is_ok()
    }
}

struct Lookup {
    scope: ReviewScope,
    deadline: Instant,
    canceled: bool,
    worker: JoinHandle<std::io::Result<Vec<Row>>>,
}

struct Snapshot {
    scope: ReviewScope,
    pages: AdministratorPages,
}

struct AdministratorPages {
    rows: Vec<Row>,
    deadline: Instant,
}

impl AdministratorPages {
    fn read(&self, offset: u16, now: Instant) -> Result<Page, Refusal> {
        if now >= self.deadline {
            return Err(Refusal::Unavailable);
        }
        Ok(page(&self.rows, offset))
    }
}

pub(super) struct Tracker {
    recorded: BTreeSet<VaultId>,
    directory: Option<Lookup>,
    snapshot: Option<Snapshot>,
}

impl Tracker {
    pub(super) fn new(authority: &Coordinator, settings: &Configuration) -> Self {
        let mut tracker = Self {
            recorded: BTreeSet::new(),
            directory: None,
            snapshot: None,
        };
        for &vault in settings.managed_directory_reviews.keys() {
            tracker.observe(authority, settings, vault);
        }
        tracker
    }

    pub(super) fn observe(
        &mut self,
        authority: &Coordinator,
        settings: &Configuration,
        vault: VaultId,
    ) {
        if !settings.managed_directory_reviews.contains_key(&vault) {
            return;
        }
        let result = (|| {
            let catalog = settings.catalog.as_ref().ok_or(Refusal::Unavailable)?;
            let revision = domain_review::revision(authority, settings, vault)?;
            let seconds = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|_| Refusal::Unavailable)?
                .as_secs();
            with_ledger(catalog, vault, |ledger| {
                ledger.observe_managed_review(seconds, revision)
            })
        })();
        if result.is_ok() {
            self.recorded.insert(vault);
        } else {
            self.recorded.remove(&vault);
        }
    }

    pub(super) fn page(
        &mut self,
        authority: &Coordinator,
        settings: &Configuration,
        caller: &LaunchIdentity,
        id: RequestId,
        request: Request,
    ) -> Result<Option<Page>, Refusal> {
        let interactive = domain_review::require_review(authority, caller, request.vault)?;
        let owner = caller.execution();
        let catalog = settings.catalog.as_ref().ok_or(Refusal::Unavailable)?;
        let configuration = settings
            .managed_directory_reviews
            .get(&request.vault)
            .ok_or(Refusal::Denied)?;
        if request.kind == Kind::History {
            if !self.recorded.contains(&request.vault) {
                return Err(Refusal::Unavailable);
            }
            return with_ledger(catalog, request.vault, |ledger| {
                ledger.managed_review_history()
            })
            .map(|rows| Some(page(&rows, request.offset)));
        }
        if let Some(snapshot) = &self.snapshot
            && (request.kind == Kind::AdministratorPage || snapshot.scope.key.id == id)
        {
            if !snapshot.scope.matches(id, owner, request.vault, catalog) {
                return Err(Refusal::Unavailable);
            }
            return snapshot
                .pages
                .read(request.offset, Instant::now())
                .map(Some);
        }
        if request.kind == Kind::AdministratorPage {
            return Err(Refusal::Unavailable);
        }
        if let Some(lookup) = self.directory.take() {
            let current = lookup.scope.matches(id, owner, request.vault, catalog)
                && !lookup.canceled
                && Instant::now() < lookup.deadline;
            if !lookup.worker.is_finished() {
                self.directory = Some(lookup);
                return if current {
                    Ok(None)
                } else {
                    Err(Refusal::Unavailable)
                };
            }
            if current {
                let rows = lookup
                    .worker
                    .join()
                    .map_err(|_| Refusal::Unavailable)?
                    .map_err(|_| Refusal::Unavailable)?;
                let result = page(&rows, request.offset);
                self.snapshot = Some(Snapshot {
                    scope: lookup.scope,
                    pages: AdministratorPages {
                        rows,
                        deadline: Instant::now() + REVIEW_LIFETIME,
                    },
                });
                return Ok(Some(result));
            }
            if lookup.scope.key.id == id {
                return Err(Refusal::Unavailable);
            }
        }
        let configuration = configuration.clone();
        let deadline = Instant::now() + LOOKUP_LIMIT;
        let worker = thread::Builder::new()
            .name("managed-directory-review".to_owned())
            .spawn(move || directory::administrators(&configuration))
            .map_err(|_| Refusal::Unavailable)?;
        self.directory = Some(Lookup {
            scope: ReviewScope {
                key: ReviewKey {
                    id,
                    owner,
                    vault: request.vault,
                },
                catalog: Arc::clone(catalog),
                interactive,
            },
            deadline,
            canceled: false,
            worker,
        });
        Ok(None)
    }

    pub(super) fn cancel(&mut self, caller: ExecutionIdentity) {
        if let Some(lookup) = self.directory.as_mut()
            && lookup.scope.key.owner.same_sign_in(caller)
        {
            lookup.canceled = true;
        }
        if self
            .snapshot
            .as_ref()
            .is_some_and(|snapshot| snapshot.scope.key.owner.same_sign_in(caller))
        {
            self.snapshot = None;
        }
    }
}

fn page(rows: &[Row], offset: u16) -> Page {
    let remaining = rows.get(usize::from(offset)..).unwrap_or_default();
    let limit = remaining.len().min(PAGE_LIMIT);
    Page {
        rows: remaining[..limit].to_vec(),
        more: remaining.len() > PAGE_LIMIT,
    }
}

fn with_ledger<T>(
    catalog: &Catalog,
    vault: VaultId,
    operation: impl FnOnce(&mut Ledger) -> Result<T, crate::auth::ledger::Error>,
) -> Result<T, Refusal> {
    let paths = catalog.vaults.get(&vault).ok_or(Refusal::Denied)?;
    let owner = service_user_sid().map_err(|_| Refusal::Unavailable)?;
    let _pinned =
        pin_service_directory(&paths.ledger_directory, &owner).map_err(|_| Refusal::Unavailable)?;
    let mut ledger =
        windows_key::open(&paths.ledger_directory, vault).map_err(|_| Refusal::Unavailable)?;
    operation(&mut ledger).map_err(|_| Refusal::Unavailable)
}

#[cfg(test)]
mod tests {
    use super::*;
    use vault_core::policy::PrincipalId;
    use vault_protocol::ProfileId;

    #[test]
    fn review_key_rejects_a_different_ticket_sign_in_or_vault() {
        let owner = ExecutionIdentity {
            principal: PrincipalId([1; 16]),
            logon: 2,
            windows_session: 3,
            process_instance: [4; 16],
            profile: ProfileId([5; 16]),
        };
        let key = ReviewKey {
            id: RequestId([6; 16]),
            owner,
            vault: VaultId([7; 16]),
        };
        assert!(key.matches(key.id, owner, key.vault));
        assert!(!key.matches(RequestId([8; 16]), owner, key.vault));
        assert!(!key.matches(key.id, ExecutionIdentity { logon: 9, ..owner }, key.vault));
        assert!(!key.matches(key.id, owner, VaultId([8; 16])));
    }

    #[test]
    fn administrator_pages_retain_the_first_result_until_the_deadline() {
        let now = Instant::now();
        let deadline = now + REVIEW_LIFETIME;
        let mut directory: Vec<_> = (1..=9)
            .map(|id| Row::Administrator {
                object_id: [id; 16],
                account: format!("administrator{id}"),
            })
            .collect();
        let pages = AdministratorPages {
            rows: directory.clone(),
            deadline,
        };
        let first = pages.read(0, now).unwrap();
        assert!(first.more);
        assert_eq!(first.rows, directory[..8]);

        directory.remove(0);
        let second = pages.read(8, now + Duration::from_secs(1)).unwrap();
        assert!(!second.more);
        assert_eq!(second.rows, directory[7..]);
        assert!(page(&directory, 8).rows.is_empty());
        assert_eq!(pages.read(8, deadline), Err(Refusal::Unavailable));
    }
}
