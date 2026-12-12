//! Bounded history reads for a bound file with no current entry.

use std::num::NonZeroU64;

use vault_core::storage::{
    envelope::CollectionKey,
    manifest::{Name, Target},
    sqlite::{Head, Store},
};
use vault_protocol::{
    VersionId,
    document::{
        Command, Failure, HISTORY_PAGE_VERSIONS, HistoryDates, HistoryVersion, Request, Success,
    },
};

use crate::{
    coordinator::{Coordinator, DocumentTarget},
    sessions::ExecutionIdentity,
};

use super::super::{Error, SessionDocument, failure, respond};
use crate::documents::{DocumentError, MAX_DIRECTORY_DEPTH, fresh_id, retained_entry, walk};

#[derive(Clone, Copy)]
struct RemovedCursor {
    token: [u8; 16],
    head: Head,
    removed: Option<VersionId>,
    removed_created_at: Option<NonZeroU64>,
    last: Option<VersionId>,
}

pub(in crate::documents::endpoint) struct RemovedState {
    name: Name,
    cursor: Option<RemovedCursor>,
    #[cfg(any(windows, test))]
    offered: Option<(VersionId, Vec<VersionId>)>,
}

impl RemovedState {
    #[cfg(any(windows, test))]
    pub(in crate::documents::endpoint) fn new(name: Name) -> Self {
        Self {
            name,
            cursor: None,
            offered: None,
        }
    }

    #[cfg(any(windows, test))]
    pub(super) fn restore_name(&self, removed: VersionId, retained: VersionId) -> Option<&Name> {
        let (base, versions) = self.offered.as_ref()?;
        (*base == removed && versions.contains(&retained)).then_some(&self.name)
    }
}

impl SessionDocument {
    pub(in crate::documents::endpoint) fn dispatch_removed_history<E>(
        &mut self,
        authority: &Coordinator,
        caller: ExecutionIdentity,
        request: Request<'_>,
        send: impl FnOnce(&[u8]) -> Result<(), E>,
    ) -> Result<(), Error<E>> {
        let mut send = Some(send);
        let target = self.target();
        let Command::RemovedHistory {
            after,
            include_restore,
            include_dates,
        } = request.command
        else {
            return respond(request.id, Err(Failure::AccessDenied), &mut send);
        };
        if request.session != target.session
            || authority.deliver_history(caller, target, |_| ()).is_err()
        {
            return respond(request.id, Err(Failure::AccessDenied), &mut send);
        }
        let Some(state) = self.removed_history.as_mut() else {
            return respond(request.id, Err(Failure::AccessDenied), &mut send);
        };
        let route = &self.endpoint.directories;
        let page = (|| {
            let head = require_removed_location(&self.storage, &self.key, target, route)?;
            let mut cursor = match after {
                None => RemovedCursor {
                    token: [0; 16],
                    head,
                    removed: None,
                    removed_created_at: None,
                    last: None,
                },
                Some(token) => state
                    .cursor
                    .filter(|cursor| cursor.token == token)
                    .ok_or(DocumentError::StaleVersion)?,
            };
            let mut versions = Vec::with_capacity(HISTORY_PAGE_VERSIONS);
            let mut dates = include_dates.then(Vec::new);
            for _ in 0..HISTORY_PAGE_VERSIONS {
                let Some(previous) = self.storage.previous_head(&self.key, cursor.head)? else {
                    break;
                };
                cursor.head = previous;
                let Some(entry) =
                    retained_entry(&self.storage, &self.key, previous, route, target.resource)?
                else {
                    continue;
                };
                let Target::File {
                    version,
                    length,
                    created_at,
                    ..
                } = entry.target
                else {
                    return Err(DocumentError::InvalidLocation);
                };
                if cursor.removed.is_none() {
                    if entry.name != state.name {
                        return Err(DocumentError::InvalidLocation);
                    }
                    cursor.removed = Some(version);
                    cursor.removed_created_at = created_at;
                }
                if cursor.last != Some(version) {
                    cursor.last = Some(version);
                    versions.push(HistoryVersion { version, length });
                    if let Some(dates) = &mut dates {
                        dates.push(created_at);
                    }
                }
            }
            let next = if self
                .storage
                .previous_head(&self.key, cursor.head)?
                .is_some()
            {
                let token = fresh_id().map_err(DocumentError::Entropy)?;
                if token == [0; 16] || after == Some(token) {
                    return Err(DocumentError::InvalidLength);
                }
                cursor.token = token;
                Some(cursor)
            } else {
                if cursor.removed.is_none() {
                    return Err(DocumentError::MissingDocument);
                }
                None
            };
            let dates = dates.map(|rows| HistoryDates {
                base: cursor.removed_created_at,
                rows,
            });
            Ok((cursor.removed, versions, next, dates))
        })();
        let (removed, versions, next, dates) = match page {
            Ok(page) => page,
            Err(error) => return respond(request.id, Err(failure(error)), &mut send),
        };
        match authority.deliver_history(caller, target, |granted| {
            let can_restore =
                include_restore && granted && removed.is_some() && !versions.is_empty();
            #[cfg(any(windows, test))]
            let offered = removed
                .filter(|_| can_restore)
                .map(|base| (base, versions.iter().map(|entry| entry.version).collect()));
            let outcome = Success::RemovedHistoryPage {
                removed,
                next: next.map(|cursor| cursor.token),
                versions,
                can_restore,
                dates,
            };
            respond(request.id, Ok(outcome), &mut send)?;
            state.cursor = next;
            #[cfg(any(windows, test))]
            {
                state.offered = offered;
            }
            Ok(())
        }) {
            Ok(delivery) => delivery,
            Err(_) => respond(request.id, Err(Failure::AccessDenied), &mut send),
        }
    }
}

pub(in crate::documents) fn require_removed_location(
    store: &Store,
    key: &CollectionKey,
    target: DocumentTarget,
    route: &[[u8; 16]],
) -> Result<Head, DocumentError> {
    if key.identity().vault != target.vault {
        return Err(DocumentError::WrongVault);
    }
    if route.len() > MAX_DIRECTORY_DEPTH {
        return Err(DocumentError::InvalidLocation);
    }
    let head = store.head(key)?.ok_or(DocumentError::MissingDocument)?;
    let (_, _, entries) = walk(store, key, head.root, route)?;
    if entries.iter().any(
        |entry| matches!(entry.target, Target::File { object, .. } if object == target.resource),
    ) {
        return Err(DocumentError::StaleVersion);
    }
    Ok(head)
}
