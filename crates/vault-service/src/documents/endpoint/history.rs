//! Enumerate metadata for the exact approved document from authenticated roots.

use std::num::NonZeroU64;

use vault_core::storage::{manifest::Target, sqlite::Head};
#[cfg(any(windows, test))]
use vault_protocol::{
    Operation, RequestId,
    broker::{Refusal, delete, restore},
    document::history_restore,
};
use vault_protocol::{
    VersionId,
    document::{
        Command, Failure, HISTORY_PAGE_VERSIONS, HistoryDates, HistoryVersion, Request, Success,
    },
};

#[cfg(any(windows, test))]
use crate::coordinator::DocumentTarget;
use crate::{coordinator::Coordinator, sessions::ExecutionIdentity};

use super::super::{DocumentError, fresh_id, locate_file, retained_file};
use super::{Error, SessionDocument, failure, respond};

mod removed;
pub(super) use removed::RemovedState;
#[cfg(any(windows, test))]
pub(in crate::documents) use removed::require_removed_location;

#[derive(Clone, Copy)]
struct Cursor {
    token: [u8; 16],
    head: Head,
    current: VersionId,
    last: VersionId,
}

pub(super) struct Delivered {
    cursor: Option<Cursor>,
    #[cfg(any(windows, test))]
    current: VersionId,
    #[cfg(any(windows, test))]
    rows: Vec<RetainedRow>,
    #[cfg(any(windows, test))]
    can_restore: bool,
}

struct RetainedRow {
    version: HistoryVersion,
    created_at: Option<NonZeroU64>,
    #[cfg(any(windows, test))]
    head: Head,
}

#[cfg(any(windows, test))]
pub(crate) struct FileActionSubmission {
    pub caller: ExecutionIdentity,
    pub source: DocumentTarget,
    pub id: RequestId,
    pub request: FileActionRequest,
}

#[cfg(windows)]
pub(crate) struct HistoryPreviewSubmission {
    pub caller: ExecutionIdentity,
    pub source: DocumentTarget,
    pub request: vault_protocol::document::history_preview::Request,
    pub collection: vault_core::storage::envelope::CollectionIdentity,
    pub checkpoint: Head,
    pub length: u64,
}

#[cfg(windows)]
pub(crate) struct HistoryPreviewLookup {
    pub caller: ExecutionIdentity,
    pub source: DocumentTarget,
    pub collection: vault_core::storage::envelope::CollectionIdentity,
    pub length: u64,
    pub after: Option<vault_protocol::ProfileId>,
}

#[cfg(any(windows, test))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum FileActionRequest {
    Restore(restore::Request),
    Delete(delete::Request),
}

#[cfg(any(windows, test))]
impl FileActionRequest {
    pub(crate) fn operation(self) -> Operation {
        match self {
            Self::Restore(_) => Operation::Restore,
            Self::Delete(_) => Operation::Delete,
        }
    }

    pub(crate) fn is_status(self) -> bool {
        matches!(
            self,
            Self::Restore(restore::Request::Status(_)) | Self::Delete(delete::Request::Status(_))
        )
    }
}

#[cfg(any(windows, test))]
#[derive(Default)]
pub(super) struct FileActions {
    pub delete_offer: Option<VersionId>,
    pending: Option<(RequestId, Operation)>,
}

struct Page {
    current: VersionId,
    current_created_at: Option<NonZeroU64>,
    rows: Vec<RetainedRow>,
    next: Option<Cursor>,
}

impl SessionDocument {
    pub(super) fn dispatch_history<E>(
        &mut self,
        authority: &Coordinator,
        caller: ExecutionIdentity,
        request: Request<'_>,
        send: impl FnOnce(&[u8]) -> Result<(), E>,
    ) -> Result<(), Error<E>> {
        let mut send = Some(send);
        let target = self.endpoint.target;
        let Command::History {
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
        let page = self.history_page(after);
        let Page {
            current,
            current_created_at,
            rows,
            next,
        } = match page {
            Ok(page) => page,
            Err(error) => {
                self.history = None;
                error.revoke_on_integrity_failure(authority, target);
                return respond(request.id, Err(failure(error)), &mut send);
            }
        };
        match authority.deliver_history(caller, target, |granted| {
            let can_restore =
                include_restore && granted && self.endpoint.metadata_owner && !rows.is_empty();
            let versions = rows.iter().map(|row| row.version).collect();
            let dates = include_dates.then(|| HistoryDates {
                base: current_created_at,
                rows: rows.iter().map(|row| row.created_at).collect(),
            });
            let delivered = Delivered {
                cursor: next,
                #[cfg(any(windows, test))]
                current,
                #[cfg(any(windows, test))]
                rows,
                #[cfg(any(windows, test))]
                can_restore,
            };
            let outcome = Success::HistoryPage {
                current,
                next: next.map(|entry| entry.token),
                versions,
                can_restore,
                dates,
            };
            respond(request.id, Ok(outcome), &mut send)?;
            self.history = Some(Box::new(delivered));
            Ok(())
        }) {
            Ok(result) => result,
            Err(_) => respond(request.id, Err(Failure::AccessDenied), &mut send),
        }
    }

    #[cfg(any(windows, test))]
    pub(crate) fn dispatch_history_restore<E>(
        &mut self,
        authority: &Coordinator,
        caller: ExecutionIdentity,
        request: history_restore::Request,
        submit: impl FnOnce(FileActionSubmission) -> Result<restore::State, Refusal>,
        send: impl FnOnce(&[u8]) -> Result<(), E>,
    ) -> Result<(), Error<E>> {
        let source = self.target();
        let outcome = (|| {
            if request.session != source.session {
                return Err(Refusal::Denied);
            }
            let pending = self.file_actions.as_ref().and_then(|state| state.pending);
            let operation = match request.action {
                history_restore::Action::Delete { .. } => Operation::Delete,
                history_restore::Action::Status(ticket) => pending
                    .filter(|(active, _)| *active == ticket)
                    .map(|(_, operation)| operation)
                    .ok_or(Refusal::Denied)?,
                _ => Operation::Restore,
            };
            let granted = authority
                .deliver_metadata_action(caller, source, operation, |granted| granted)
                .map_err(|_| Refusal::Denied)?;
            if !matches!(request.action, history_restore::Action::Status(_))
                && (!granted || pending.is_some())
            {
                return Err(Refusal::Denied);
            }
            let command = match request.action {
                history_restore::Action::Start { retained, current } => {
                    if !self.history.as_ref().is_some_and(|page| page.can_restore) {
                        return Err(Refusal::Denied);
                    }
                    self.retained_selection(current, retained)?;
                    FileActionRequest::Restore(restore::Request::Start(restore::Start {
                        vault: source.vault,
                        resource: source.resource,
                        retained,
                        current,
                    }))
                }
                history_restore::Action::StartDeleted { retained, removed } => {
                    let name = self
                        .removed_history
                        .as_ref()
                        .and_then(|state| state.restore_name(removed, retained))
                        .ok_or(Refusal::Denied)?;
                    crate::documents::restore::require_absent(
                        &self.storage,
                        &self.key,
                        source,
                        &self.endpoint.directories,
                        name,
                    )
                    .map_err(|_| Refusal::Denied)?;
                    FileActionRequest::Restore(restore::Request::StartDeleted(
                        restore::DeletedStart {
                            vault: source.vault,
                            resource: source.resource,
                            retained,
                            removed,
                        },
                    ))
                }
                history_restore::Action::Delete { current } => {
                    if self
                        .file_actions
                        .as_ref()
                        .and_then(|state| state.delete_offer)
                        != Some(current)
                    {
                        return Err(Refusal::Denied);
                    }
                    let file =
                        locate_file(&self.storage, &self.key, source, &self.endpoint.directories)
                            .map_err(|_| Refusal::Unavailable)?;
                    if !matches!(file.entries[file.file].target, Target::File { version, .. } if version == current)
                    {
                        return Err(Refusal::Denied);
                    }
                    FileActionRequest::Delete(delete::Request::Start(delete::Start {
                        vault: source.vault,
                        resource: source.resource,
                        current,
                    }))
                }
                history_restore::Action::Status(ticket) if operation == Operation::Delete => {
                    FileActionRequest::Delete(delete::Request::Status(ticket))
                }
                history_restore::Action::Status(ticket) => {
                    FileActionRequest::Restore(restore::Request::Status(ticket))
                }
            };
            let result = submit(FileActionSubmission {
                caller,
                source,
                id: request.id,
                request: command,
            });
            if command.is_status() {
                if !matches!(
                    result,
                    Ok(restore::State::Pending(_)) | Err(Refusal::Unavailable)
                ) {
                    self.file_actions.get_or_insert_with(Box::default).pending = None;
                }
            } else if let Ok(restore::State::Pending(ticket)) = result
                && ticket == request.id
            {
                self.file_actions.get_or_insert_with(Box::default).pending =
                    Some((ticket, command.operation()));
            }
            result
        })();
        let mut send = Some(send);
        let mut reply = |outcome| {
            send.take().expect("a reply is delivered once")(&restore::encode_reply(
                request.id, outcome,
            ))
            .map_err(Error::Delivery)
        };
        if outcome.is_err() {
            return reply(outcome);
        }
        match authority.deliver_history(caller, source, |_| reply(outcome)) {
            Ok(delivered) => delivered,
            Err(_) if !matches!(request.action, history_restore::Action::Status(_)) => {
                reply(Ok(restore::State::Unconfirmed))
            }
            Err(_) => reply(Err(Refusal::Denied)),
        }
    }

    #[cfg(windows)]
    pub(crate) fn dispatch_history_preview<E>(
        &mut self,
        authority: &Coordinator,
        caller: ExecutionIdentity,
        request: vault_protocol::document::history_preview::Request,
        submit: impl FnOnce(HistoryPreviewSubmission) -> Result<vault_protocol::SessionId, Refusal>,
        send: impl FnOnce(&[u8]) -> Result<(), E>,
    ) -> Result<(), Error<E>> {
        use vault_protocol::{broker, document::history_preview};

        let source = self.target();
        let outcome = (|| {
            self.authorize_preview_selection(authority, caller, request.session)?;
            if let Some(receipt) = self.history_preview
                && !authority
                    .observed_open_state(receipt.session)
                    .map_err(|_| Refusal::Unavailable)?
                    .is_terminal()
            {
                return Err(Refusal::Unavailable);
            }
            let (checkpoint, length) = self.preview_selection(request.current, request.retained)?;
            submit(HistoryPreviewSubmission {
                caller,
                source,
                request,
                collection: self.key.identity(),
                checkpoint,
                length,
            })
        })();
        if let Ok(session) = outcome {
            self.history_preview = Some(broker::OpenReceipt {
                request: request.id,
                session,
            });
        }
        send(&history_preview::encode_reply(broker::Reply {
            id: request.id,
            outcome,
        }))
        .map_err(Error::Delivery)
    }

    #[cfg(windows)]
    pub(crate) fn dispatch_history_preview_control<E>(
        &self,
        authority: &Coordinator,
        caller: ExecutionIdentity,
        request: vault_protocol::document::history_preview::Control,
        send: impl FnOnce(&[u8]) -> Result<(), E>,
    ) -> Result<(), Error<E>> {
        let outcome = (|| {
            self.authorize_preview_selection(authority, caller, request.source)?;
            if self.history_preview != Some(request.receipt) {
                return Err(Refusal::Denied);
            }
            if request.close {
                authority
                    .cancel_active_open(request.receipt.session)
                    .map_err(|_| Refusal::Unavailable)?;
            }
            authority
                .observed_open_state(request.receipt.session)
                .map_err(|_| Refusal::Unavailable)
        })();
        send(&vault_protocol::document::history_preview::encode_state(
            request.id, outcome,
        ))
        .map_err(Error::Delivery)
    }

    #[cfg(windows)]
    pub(crate) fn dispatch_history_profiles<E>(
        &self,
        authority: &Coordinator,
        caller: ExecutionIdentity,
        request: vault_protocol::document::history_preview::ListProfiles,
        discover: impl FnOnce(
            HistoryPreviewLookup,
        ) -> Result<vault_protocol::broker::profiles::Page, Refusal>,
        send: impl FnOnce(&[u8]) -> Result<(), E>,
    ) -> Result<(), Error<E>> {
        let outcome = (|| {
            self.authorize_preview_selection(authority, caller, request.session)?;
            let (_, length) = self.preview_selection(request.current, request.retained)?;
            discover(HistoryPreviewLookup {
                caller,
                source: self.target(),
                collection: self.key.identity(),
                length,
                after: request.after,
            })
        })();
        send(&vault_protocol::document::history_preview::encode_profile_reply(request.id, outcome))
            .map_err(Error::Delivery)
    }

    #[cfg(windows)]
    fn preview_selection(
        &self,
        current: VersionId,
        selected: VersionId,
    ) -> Result<(Head, u64), Refusal> {
        if selected != current {
            let row = self.retained_selection(current, selected)?;
            return Ok((row.head, row.version.length));
        }
        self.history
            .as_ref()
            .filter(|page| page.current == current)
            .ok_or(Refusal::Denied)?;
        let location = locate_file(
            &self.storage,
            &self.key,
            self.target(),
            &self.endpoint.directories,
        )
        .map_err(|_| Refusal::Unavailable)?;
        match location.entries[location.file].target {
            Target::File {
                version, length, ..
            } if version == current => Ok((location.head, length)),
            _ => Err(Refusal::Denied),
        }
    }

    #[cfg(windows)]
    fn authorize_preview_selection(
        &self,
        authority: &Coordinator,
        caller: ExecutionIdentity,
        session: vault_protocol::SessionId,
    ) -> Result<(), Refusal> {
        let source = self.target();
        if source.session != session
            || !self.endpoint.metadata_owner
            || !authority
                .deliver_metadata_action(caller, source, Operation::View, |granted| granted)
                .map_err(|_| Refusal::Denied)?
        {
            return Err(Refusal::Denied);
        }
        Ok(())
    }

    #[cfg(any(windows, test))]
    fn retained_selection(
        &self,
        current: VersionId,
        retained: VersionId,
    ) -> Result<&RetainedRow, Refusal> {
        let source = self.target();
        let page = self.history.as_ref().ok_or(Refusal::Denied)?;
        if current != page.current {
            return Err(Refusal::Denied);
        }
        let row = page
            .rows
            .iter()
            .find(|row| row.version.version == retained)
            .ok_or(Refusal::Denied)?;
        let file = locate_file(&self.storage, &self.key, source, &self.endpoint.directories)
            .map_err(|_| Refusal::Unavailable)?;
        if row.head.sequence >= file.head.sequence
            || !matches!(file.entries[file.file].target, Target::File { version, .. } if version == current)
        {
            return Err(Refusal::Denied);
        }
        let head = self
            .storage
            .head_at(&self.key, row.head.sequence)
            .map_err(|_| Refusal::Unavailable)?;
        if head != row.head {
            return Err(Refusal::Denied);
        }
        let candidate = retained_file(
            &self.storage,
            &self.key,
            head,
            &self.endpoint.directories,
            source.resource,
        )
        .map_err(|_| Refusal::Unavailable)?;
        if !matches!(candidate, Some(Target::File { version, length, .. }) if version == retained && length == row.version.length)
        {
            return Err(Refusal::Denied);
        }
        Ok(row)
    }

    fn history_page(&self, after: Option<[u8; 16]>) -> Result<Page, DocumentError> {
        let target = self.endpoint.target;
        let route = &self.endpoint.directories;
        let location = locate_file(&self.storage, &self.key, target, route)?;
        let Target::File {
            version,
            created_at: current_created_at,
            ..
        } = location.entries[location.file].target
        else {
            return Err(DocumentError::MissingDocument);
        };
        let mut cursor = if let Some(token) = after {
            self.history
                .as_ref()
                .and_then(|page| page.cursor)
                .filter(|cursor| {
                    cursor.token == token
                        && cursor.current == version
                        && cursor.head.sequence <= location.head.sequence
                })
                .ok_or(DocumentError::StaleVersion)?
        } else {
            Cursor {
                token: [0; 16],
                head: location.head,
                current: version,
                last: version,
            }
        };
        let mut rows = Vec::with_capacity(HISTORY_PAGE_VERSIONS);
        for _ in 0..HISTORY_PAGE_VERSIONS {
            let Some(head) = self.storage.previous_head(&self.key, cursor.head)? else {
                break;
            };
            cursor.head = head;
            if let Some(Target::File {
                version,
                length,
                created_at,
                ..
            }) = retained_file(&self.storage, &self.key, head, route, target.resource)?
                && version != cursor.current
                && version != cursor.last
            {
                cursor.last = version;
                rows.push(RetainedRow {
                    version: HistoryVersion { version, length },
                    created_at,
                    #[cfg(any(windows, test))]
                    head,
                });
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
            None
        };
        Ok(Page {
            current: cursor.current,
            current_created_at,
            rows,
            next,
        })
    }
}
