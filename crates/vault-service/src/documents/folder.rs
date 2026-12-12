//! Bounded metadata-only request handling for a restricted folder worker.

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
    time::Instant,
};

use vault_core::policy;
use vault_core::storage::{
    envelope::{CollectionIdentity, CollectionKey},
    sqlite::{Head, Store},
};
use vault_protocol::{
    Operation, ProfileId, RequestId, ResourceId, SessionId, VaultId,
    broker::{OpenState, Refusal, profiles},
    folder as protocol,
};
use zeroize::Zeroizing;

use crate::{
    coordinator::{Coordinator, DocumentTarget, FolderMetadataTarget},
    sessions::ExecutionIdentity,
};

use super::migration::FolderGrantScope;
use super::{DocumentError, browse_folder_with_grants, endpoint::Error, fresh_id};

pub struct SessionFolder {
    session: SessionId,
    vault: VaultId,
    resources: Vec<ResourceId>,
    directories: Vec<[u8; 16]>,
    migrated_path: Option<String>,
    navigation_only: bool,
    mapped_children: BTreeMap<String, FolderGrantScope>,
    storage: Store,
    key: Arc<CollectionKey>,
    #[cfg(windows)]
    approved_apps: Arc<BTreeMap<ProfileId, vault_protocol::broker::Mode>>,
    #[cfg(windows)]
    pub(crate) explorer: bool,
    #[cfg(windows)]
    dedicated_anchor: Option<ResourceId>,
    snapshot: Option<Snapshot>,
    #[cfg(windows)]
    presentable_snapshot: Option<[u8; 16]>,
    #[cfg(windows)]
    explorer_files_snapshot: Option<Snapshot>,
    #[cfg(windows)]
    explorer_files_presentable: Option<[u8; 16]>,
    open_receipts: Vec<FolderOpenReceipt>,
    #[cfg(windows)]
    _storage_pins: Option<Box<[crate::windows_security::PinnedServiceDirectory; 2]>>,
}

#[derive(Clone, Copy)]
struct FolderOpenReceipt {
    request: RequestId,
    session: SessionId,
    #[cfg(windows)]
    file: bool,
}

struct Snapshot {
    id: [u8; 16],
    head: Head,
    include_children: bool,
    can_request_parent: bool,
    managed_children: Option<ChildDirectorySnapshot>,
}

pub struct FolderChildren {
    pub source: DocumentTarget,
    pub caller: ExecutionIdentity,
    pub resources: Vec<ResourceId>,
}

pub(crate) struct ChildDirectorySnapshot {
    pub(crate) resources: Vec<ResourceId>,
    pub(crate) deadline: Instant,
}

pub struct FolderSubmission {
    pub source: DocumentTarget,
    pub caller: ExecutionIdentity,
    pub action: FolderAction,
    pub length: Option<u64>,
    #[cfg(windows)]
    pub(crate) unlocked_key: Option<Arc<CollectionKey>>,
    /// ADR 0766 stage 1: the approved-app map of the folder session that
    /// released `unlocked_key`. Set only for folder navigation, where the
    /// next folder session inherits it instead of asking for another touch.
    #[cfg(windows)]
    pub(crate) unlocked_apps: Option<Arc<BTreeMap<ProfileId, vault_protocol::broker::Mode>>>,
    #[cfg(windows)]
    pub(crate) explorer_navigation: bool,
}

pub enum FolderAction {
    Open(protocol::selection::Request),
    Parent {
        id: vault_protocol::RequestId,
        collection: CollectionIdentity,
        depth: usize,
    },
    Child {
        id: vault_protocol::RequestId,
        collection: CollectionIdentity,
        depth: usize,
        name: Zeroizing<String>,
    },
    #[cfg(windows)]
    DedicatedChild {
        id: RequestId,
        directory: DedicatedDirectory,
    },
}

#[cfg(windows)]
pub struct DedicatedDirectory {
    pub(crate) collection: CollectionIdentity,
    pub(crate) anchor: ResourceId,
    pub(crate) directories: Vec<[u8; 16]>,
    pub(crate) head: Head,
}

pub struct FolderApplications {
    pub source: DocumentTarget,
    pub caller: ExecutionIdentity,
    pub after: Option<ProfileId>,
    pub length: u64,
    /// The file's current name, for app file-type filtering.
    pub name: String,
    #[cfg(windows)]
    pub(crate) approved_apps: Option<Arc<BTreeMap<ProfileId, vault_protocol::broker::Mode>>>,
}

impl SessionFolder {
    /// Use the route, store, and key resolved by the trusted approval provider.
    pub fn new(
        session: SessionId,
        vault: VaultId,
        resources: Vec<ResourceId>,
        directories: Vec<[u8; 16]>,
        storage: Store,
        key: CollectionKey,
    ) -> Self {
        Self::with_shared_key(
            session,
            vault,
            resources,
            directories,
            storage,
            Arc::new(key),
        )
    }

    /// ADR 0766 stage 1: build a folder session around a collection key that
    /// an earlier hardware approval already released inside this service.
    pub(crate) fn with_shared_key(
        session: SessionId,
        vault: VaultId,
        resources: Vec<ResourceId>,
        directories: Vec<[u8; 16]>,
        storage: Store,
        key: Arc<CollectionKey>,
    ) -> Self {
        Self {
            session,
            vault,
            resources,
            directories,
            migrated_path: None,
            navigation_only: false,
            mapped_children: BTreeMap::new(),
            storage,
            key,
            #[cfg(windows)]
            approved_apps: Arc::default(),
            #[cfg(windows)]
            explorer: false,
            #[cfg(windows)]
            dedicated_anchor: None,
            snapshot: None,
            #[cfg(windows)]
            presentable_snapshot: None,
            #[cfg(windows)]
            explorer_files_snapshot: None,
            #[cfg(windows)]
            explorer_files_presentable: None,
            open_receipts: Vec::new(),
            #[cfg(windows)]
            _storage_pins: None,
        }
    }

    #[cfg(any(windows, test))]
    pub(crate) fn session(&self) -> SessionId {
        self.session
    }

    #[cfg(windows)]
    pub(super) fn allow_approved_apps(
        &mut self,
        apps: BTreeMap<ProfileId, vault_protocol::broker::Mode>,
    ) {
        self.approved_apps = Arc::new(apps);
    }

    /// ADR 0766 stage 1: inherit the parent folder session's approved apps.
    #[cfg(windows)]
    pub(super) fn allow_shared_approved_apps(
        &mut self,
        apps: Arc<BTreeMap<ProfileId, vault_protocol::broker::Mode>>,
    ) {
        self.approved_apps = apps;
    }

    #[cfg(windows)]
    pub(super) fn navigation_apps(
        &self,
    ) -> Option<Arc<BTreeMap<ProfileId, vault_protocol::broker::Mode>>> {
        (self.explorer || !self.approved_apps.is_empty()).then(|| Arc::clone(&self.approved_apps))
    }

    #[cfg(any(windows, test))]
    pub(super) fn with_migration(
        mut self,
        migrated_path: Option<String>,
        navigation_only: bool,
        mapped_children: BTreeMap<String, FolderGrantScope>,
    ) -> Self {
        self.migrated_path = migrated_path;
        self.navigation_only = navigation_only;
        self.mapped_children = mapped_children;
        self
    }

    #[cfg(windows)]
    pub(super) fn retain_storage_pins(
        &mut self,
        pins: [crate::windows_security::PinnedServiceDirectory; 2],
    ) {
        self._storage_pins = Some(Box::new(pins));
    }

    #[cfg(windows)]
    pub(super) fn with_dedicated_anchor(mut self, anchor: Option<ResourceId>) -> Self {
        self.dedicated_anchor = anchor;
        self
    }

    /// Send within the authority callback. A failed send is terminal for the caller.
    pub fn dispatch<E>(
        &mut self,
        authority: &Coordinator,
        caller: ExecutionIdentity,
        frame: &[u8],
        send: impl FnOnce(&[u8]) -> Result<(), E>,
    ) -> Result<(), Error<E>> {
        self.dispatch_with_children(authority, caller, frame, |_| Ok(None), send)
    }

    pub(crate) fn dispatch_with_children<E>(
        &mut self,
        authority: &Coordinator,
        caller: ExecutionIdentity,
        frame: &[u8],
        discover: impl FnOnce(
            FolderChildren,
        ) -> Result<Option<ChildDirectorySnapshot>, protocol::Failure>,
        send: impl FnOnce(&[u8]) -> Result<(), E>,
    ) -> Result<(), Error<E>> {
        let request = protocol::decode_request(frame).map_err(Error::Frame)?;
        if request.session != self.session {
            return reply(request, Err(protocol::Failure::AccessDenied), send);
        }
        #[cfg(windows)]
        if request.after.is_none() && self.refresh_explorer_copies(authority, caller).is_err() {
            return reply(request, Err(protocol::Failure::AccessDenied), send);
        }
        // Explorer owns the namespace root and cannot navigate above it.
        #[cfg(windows)]
        let explorer = self.explorer;
        #[cfg(not(windows))]
        let explorer = false;
        #[cfg(windows)]
        let dedicated = explorer && self.dedicated_anchor.is_some();
        #[cfg(not(windows))]
        let dedicated = false;
        let can_request_parent =
            !explorer && request.include_navigation && self.can_request_parent();
        // The Explorer view can enumerate while its Open command is looking up
        // approved apps. Each listing still owns only one current snapshot.
        #[cfg(windows)]
        let (snapshot, presentable) = if self.explorer && !request.include_children {
            (
                &mut self.explorer_files_snapshot,
                &mut self.explorer_files_presentable,
            )
        } else {
            (&mut self.snapshot, &mut self.presentable_snapshot)
        };
        #[cfg(not(windows))]
        let snapshot = &mut self.snapshot;
        #[cfg(windows)]
        if request.after.is_none() {
            *presentable = None;
        }
        let initial = match request.after {
            Some(_) => None,
            None => match fresh_id() {
                Ok(id) => Some(id),
                Err(_) => return reply(request, Err(protocol::Failure::Unavailable), send),
            },
        };
        let target = FolderMetadataTarget {
            session: self.session,
            vault: self.vault,
            resources: &self.resources,
        };
        let mut managed_children = None;
        if initial.is_some() && request.include_children && !self.mapped_children.is_empty() {
            let Some(&resource) = self.resources.first() else {
                return reply(request, Err(protocol::Failure::AccessDenied), send);
            };
            if authority
                .deliver_folder_metadata(caller, target, || ())
                .is_err()
            {
                return reply(request, Err(protocol::Failure::AccessDenied), send);
            }
            let resources = self
                .mapped_children
                .values()
                .flat_map(FolderGrantScope::resources)
                .map(|&id| ResourceId(id))
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();
            let lookup = FolderChildren {
                source: DocumentTarget {
                    session: self.session,
                    vault: self.vault,
                    resource,
                },
                caller,
                resources,
            };
            managed_children = match discover(lookup) {
                Ok(result) => result,
                Err(failure) => return reply(request, Err(failure), send),
            };
        }
        let expired_directory = if initial.is_some() {
            protocol::Failure::Unavailable
        } else {
            protocol::Failure::StaleSnapshot
        };
        let mut send = Some(send);
        let result = browse_folder_with_grants(
            authority,
            &self.storage,
            &self.key,
            caller,
            target,
            &self.directories,
            |view, grants| {
                let send = send.take().expect("one folder response");
                if !matches_migrated_route(self.migrated_path.as_deref(), view.components) {
                    return reply(request, Err(protocol::Failure::StaleSnapshot), send);
                }
                let (id, offset, directory) = if let Some(cursor) = request.after {
                    let Some(snapshot) = snapshot.as_ref().filter(|snapshot| {
                        snapshot.id == cursor.snapshot
                            && snapshot.head == view.head
                            && snapshot.include_children == request.include_children
                    }) else {
                        return reply(request, Err(protocol::Failure::StaleSnapshot), send);
                    };
                    (
                        cursor.snapshot,
                        usize::from(cursor.offset),
                        snapshot.managed_children.as_ref(),
                    )
                } else {
                    (
                        initial.expect("first page has a snapshot token"),
                        0,
                        managed_children.as_ref(),
                    )
                };
                if directory.is_some_and(|evidence| Instant::now() >= evidence.deadline) {
                    return reply(request, Err(expired_directory), send);
                }
                let allowed = if request.include_children && !self.mapped_children.is_empty() {
                    Self::allowed_child_resources(self.vault, caller, grants, directory)
                } else {
                    BTreeSet::new()
                };
                let children = view.children.iter().copied().filter(|name| {
                    dedicated && request.include_children
                        || !allowed.is_empty()
                            && self
                                .mapped_children
                                .get(*name)
                                .is_some_and(|batch| batch.permits(|id| allowed.contains(id)))
                });
                let visible_files = if self.navigation_only {
                    &[]
                } else {
                    view.files
                };
                let start = offset.min(visible_files.len());
                let end = (offset + protocol::PAGE_FILES).min(visible_files.len());
                let files = &visible_files[start..end];
                let child_capacity = protocol::PAGE_FILES - files.len();
                let mut children: Vec<_> = children
                    .skip(offset.saturating_sub(visible_files.len()))
                    .take(child_capacity + 1)
                    .collect();
                let more = end < visible_files.len() || children.len() > child_capacity;
                children.truncate(child_capacity);
                if files.is_empty() && children.is_empty() {
                    *snapshot = None;
                    let Some(id) = initial else {
                        return reply(request, Err(protocol::Failure::StaleSnapshot), send);
                    };
                    let mut page = protocol::Page::empty(id);
                    page.can_request_parent = can_request_parent;
                    reply(request, Ok(&page), send)?;
                    #[cfg(windows)]
                    {
                        *presentable = Some(id);
                    }
                    if can_request_parent {
                        *snapshot = Some(Snapshot {
                            id,
                            head: view.head,
                            include_children: false,
                            can_request_parent: true,
                            managed_children: None,
                        });
                    }
                    return Ok(());
                }
                let page = protocol::Page {
                    snapshot: id,
                    more,
                    can_request_parent,
                    can_request_child: request.include_child_request
                        && (self.migrated_path.is_some() || dedicated),
                    parents: if explorer {
                        Vec::new()
                    } else {
                        view.components.to_vec()
                    },
                    children,
                    files: files
                        .iter()
                        .map(|file| protocol::File {
                            resource: file.resource,
                            name: file.name,
                            version: file.version,
                            length: file.length,
                            created_at: file.created_at,
                        })
                        .collect(),
                };
                if directory.is_some_and(|evidence| Instant::now() >= evidence.deadline) {
                    return reply(request, Err(expired_directory), send);
                }
                reply(request, Ok(&page), send)?;
                if initial.is_some() {
                    #[cfg(windows)]
                    {
                        *presentable = Some(id);
                    }
                    *snapshot = Some(Snapshot {
                        id,
                        head: view.head,
                        include_children: request.include_children,
                        can_request_parent,
                        managed_children: managed_children.take(),
                    });
                }
                Ok(())
            },
        );
        match result {
            Ok(result) => result,
            Err(error) => {
                let failure = match error {
                    DocumentError::Authority(_) => protocol::Failure::AccessDenied,
                    _ => protocol::Failure::Unavailable,
                };
                reply(
                    request,
                    Err(failure),
                    send.expect("folder callback was not invoked"),
                )
            }
        }
    }

    /// Validate the selected row and submit a separate broker operation after
    /// releasing the metadata authority lock.
    pub fn dispatch_selection<E>(
        &mut self,
        authority: &Coordinator,
        caller: ExecutionIdentity,
        frame: &[u8],
        submit: impl FnOnce(FolderSubmission) -> Result<SessionId, protocol::Failure>,
        send: impl FnOnce(&[u8]) -> Result<(), E>,
    ) -> Result<(), Error<E>> {
        use protocol::selection::Command;
        let command = protocol::selection::decode_command(frame).map_err(Error::Frame)?;
        #[cfg(windows)]
        let explorer_navigation =
            self.explorer && matches!(command, Command::Navigate { child: Some(_), .. });
        #[cfg(not(windows))]
        let explorer_navigation = false;
        let track_open = command.is_file_open() || matches!(command, Command::Navigate { .. });
        let file_row = |row, child| {
            self.resolve_row(authority, caller, row, child)
                .map(|(source, length)| (source, Some(length)))
        };
        let (source, action) = match command {
            Command::Handoff { id, row, kind } => {
                let outcome =
                    self.resolve_row(authority, caller, row, None)
                        .and_then(|(source, _)| {
                            authority
                                .request_folder_handoff(caller, source, kind)
                                .map_err(|_| protocol::Failure::AccessDenied)
                        });
                return send(&protocol::selection::encode_reply(id, outcome))
                    .map_err(Error::Delivery);
            }
            Command::Open(request) | Command::OpenApproved(request) => {
                (file_row(request.row(), None), FolderAction::Open(request))
            }
            Command::Parent { id, row } => (
                file_row(row, None),
                FolderAction::Parent {
                    id,
                    collection: self.key.identity(),
                    depth: self.directories.len(),
                },
            ),
            Command::Child { id, row, name } => (
                file_row(row, Some(name)),
                FolderAction::Child {
                    id,
                    collection: self.key.identity(),
                    depth: self.directories.len(),
                    name: Zeroizing::new(name.to_owned()),
                },
            ),
            Command::Navigate {
                id,
                session,
                snapshot,
                child,
            } => {
                #[cfg(windows)]
                if self.explorer && self.dedicated_anchor.is_some() {
                    return self.dispatch_dedicated_child(
                        authority, caller, id, session, snapshot, child, submit, send,
                    );
                }
                let collection = self.key.identity();
                let depth = self.directories.len();
                let action = match child {
                    Some(name) => FolderAction::Child {
                        id,
                        collection,
                        depth,
                        name: Zeroizing::new(name.to_owned()),
                    },
                    None => FolderAction::Parent {
                        id,
                        collection,
                        depth,
                    },
                };
                (
                    self.resolve_navigation(authority, caller, session, snapshot, child)
                        .map(|source| (source, None)),
                    action,
                )
            }
        };
        let outcome = source.and_then(|(source, length)| {
            if matches!(action, FolderAction::Parent { .. }) && !self.can_request_parent() {
                return Err(protocol::Failure::AccessDenied);
            }
            #[cfg(windows)]
            let unlocked_key = match &action {
                FolderAction::Open(request)
                    if !request.resume_checkpoint
                        && self
                            .approved_apps
                            .get(&request.profile)
                            .is_some_and(|&mode| {
                                request.mode == vault_protocol::broker::Mode::View
                                    || mode == request.mode
                            }) =>
                {
                    Some(Arc::clone(&self.key))
                }
                FolderAction::Parent { .. } | FolderAction::Child { .. }
                    if self.explorer || !self.approved_apps.is_empty() =>
                {
                    Some(Arc::clone(&self.key))
                }
                _ => None,
            };
            if matches!(command, Command::OpenApproved(_)) || explorer_navigation {
                #[cfg(windows)]
                let covered = unlocked_key.is_some();
                #[cfg(not(windows))]
                let covered = false;
                if !covered {
                    return Err(protocol::Failure::AccessDenied);
                }
            }
            if track_open {
                self.reserve_open_receipt(authority, command.id())?;
            }
            submit(FolderSubmission {
                source,
                caller,
                // ADR 0766 stage 1: navigation inside the approved collection
                // reuses the key and approved apps of this hardware-approved
                // folder session. Explorer also keeps browsing with an
                // empty app grant.
                #[cfg(windows)]
                unlocked_apps: match &action {
                    FolderAction::Parent { .. } | FolderAction::Child { .. } => {
                        self.navigation_apps()
                    }
                    FolderAction::DedicatedChild { .. } => self.navigation_apps(),
                    FolderAction::Open(_) if unlocked_key.is_some() => self.navigation_apps(),
                    FolderAction::Open(_) => None,
                },
                #[cfg(windows)]
                unlocked_key,
                #[cfg(windows)]
                explorer_navigation,
                action,
                length,
            })
        });
        if let Ok(session) = outcome
            && track_open
        {
            self.open_receipts.push(FolderOpenReceipt {
                request: command.id(),
                session,
                #[cfg(windows)]
                file: command.is_file_open(),
            });
        }
        let delivery = if explorer_navigation {
            send(&protocol::explorer::child_open_reply(command.id(), outcome))
        } else {
            send(&protocol::selection::encode_reply(
                command.id(),
                outcome.map(|_| ()),
            ))
        };
        #[cfg(windows)]
        if delivery.is_err()
            && let Ok(session) = outcome
        {
            let _ = authority.cancel_pending_open(session);
        }
        delivery.map_err(Error::Delivery)
    }

    #[cfg(windows)]
    #[expect(
        clippy::too_many_arguments,
        reason = "the dispatch boundary takes distinct capability, path and reply inputs"
    )]
    fn dispatch_dedicated_child<E>(
        &mut self,
        authority: &Coordinator,
        caller: ExecutionIdentity,
        id: RequestId,
        session: SessionId,
        snapshot_id: [u8; 16],
        child: Option<&str>,
        submit: impl FnOnce(FolderSubmission) -> Result<SessionId, protocol::Failure>,
        send: impl FnOnce(&[u8]) -> Result<(), E>,
    ) -> Result<(), Error<E>> {
        let outcome = (|| {
            let anchor = self
                .dedicated_anchor
                .ok_or(protocol::Failure::AccessDenied)?;
            let name = child
                .filter(|_| session == self.session)
                .ok_or(protocol::Failure::AccessDenied)?;
            let snapshot = self
                .snapshot
                .as_ref()
                .filter(|snapshot| snapshot.id == snapshot_id && snapshot.include_children)
                .ok_or(protocol::Failure::StaleSnapshot)?;
            let directory = browse_folder_with_grants(
                authority,
                &self.storage,
                &self.key,
                caller,
                self.metadata_target(),
                &self.directories,
                |view, _| {
                    if snapshot.head != view.head {
                        return Err(protocol::Failure::StaleSnapshot);
                    }
                    let child = view
                        .child_directory(name)
                        .ok_or(protocol::Failure::AccessDenied)?;
                    let mut directories = self.directories.clone();
                    directories.push(child);
                    if directories.len() > super::MAX_DIRECTORY_DEPTH {
                        return Err(protocol::Failure::AccessDenied);
                    }
                    Ok(DedicatedDirectory {
                        collection: self.key.identity(),
                        anchor,
                        directories,
                        head: view.head,
                    })
                },
            )
            .map_err(|error| match error {
                DocumentError::Authority(_) => protocol::Failure::AccessDenied,
                _ => protocol::Failure::Unavailable,
            })??;
            self.reserve_open_receipt(authority, id)?;
            submit(FolderSubmission {
                source: DocumentTarget {
                    session,
                    vault: self.vault,
                    resource: anchor,
                },
                caller,
                action: FolderAction::DedicatedChild { id, directory },
                length: None,
                unlocked_key: Some(Arc::clone(&self.key)),
                unlocked_apps: self.navigation_apps(),
                explorer_navigation: true,
            })
        })();
        if let Ok(session) = outcome {
            self.open_receipts.push(FolderOpenReceipt {
                request: id,
                session,
                file: false,
            });
        }
        let delivered = send(&protocol::explorer::child_open_reply(id, outcome));
        if delivered.is_err()
            && let Ok(session) = outcome
        {
            let _ = authority.cancel_pending_open(session);
        }
        delivered.map_err(Error::Delivery)
    }

    fn reserve_open_receipt(
        &mut self,
        authority: &Coordinator,
        request: RequestId,
    ) -> Result<(), protocol::Failure> {
        let observe = |receipt: &FolderOpenReceipt| {
            authority
                .observed_open_state(receipt.session)
                .map_err(|_| protocol::Failure::Unavailable)
        };
        if self
            .open_receipts
            .iter()
            .any(|receipt| receipt.request == request)
        {
            return Err(protocol::Failure::AccessDenied);
        }
        if let Some(latest) = self.open_receipts.last()
            && matches!(
                observe(latest)?,
                OpenState::CheckingDirectory
                    | OpenState::Pending
                    | OpenState::ConnectingApplication
                    | OpenState::DeliveringDocument
            )
        {
            return Err(protocol::Failure::Unavailable);
        }
        if self.open_receipts.len() < protocol::selection::MAX_OPEN_RECEIPTS {
            return Ok(());
        }
        for (index, receipt) in self.open_receipts.iter().enumerate() {
            if observe(receipt)?.is_terminal() {
                self.open_receipts.remove(index);
                return Ok(());
            }
        }
        Err(protocol::Failure::Unavailable)
    }

    #[cfg(windows)]
    pub(crate) fn dispatch_presentation<E>(
        &self,
        authority: &Coordinator,
        caller: ExecutionIdentity,
        request: protocol::selection::Presentation,
        send: impl FnOnce(&[u8]) -> Result<(), E>,
    ) -> Result<(), Error<E>> {
        let mut send = Some(send);
        let mut respond = |result| {
            send.take().expect("one presentation reply")(&protocol::selection::encode_reply(
                request.id, result,
            ))
            .map_err(Error::Delivery)
        };
        if request.session == self.session
            && (self.presentable_snapshot == Some(request.snapshot)
                || self.explorer_files_presentable == Some(request.snapshot))
            && let Ok(result) =
                authority
                    .confirm_folder_presented(caller, self.metadata_target(), || respond(Ok(())))
        {
            return result;
        }
        respond(Err(protocol::Failure::AccessDenied))
    }

    #[cfg(windows)]
    pub(crate) fn dispatch_navigation_status<E>(
        &self,
        authority: &Coordinator,
        caller: ExecutionIdentity,
        request: protocol::selection::StatusRequest,
        file_only: bool,
        send: impl FnOnce(&[u8]) -> Result<(), E>,
    ) -> Result<(), Error<E>> {
        use protocol::selection::StatusKind;

        let outcome = (|| {
            if request.session != self.session {
                return Err(Refusal::Denied);
            }
            let receipt = self
                .open_receipts
                .iter()
                .find(|receipt| {
                    receipt.request == request.navigation && (!file_only || receipt.file)
                })
                .ok_or(Refusal::Denied)?;
            let result = match request.kind {
                StatusKind::Cancel => authority.cancel_folder_navigation(
                    caller,
                    self.metadata_target(),
                    receipt.session,
                ),
                StatusKind::LockFile if receipt.file => {
                    authority.lock_folder_file(caller, self.metadata_target(), receipt.session)
                }
                StatusKind::LockFile => return Err(Refusal::Denied),
                StatusKind::Observe | StatusKind::ObserveWithSave => {
                    authority.deliver_folder_metadata(caller, self.metadata_target(), || ())
                }
            };
            result.map_err(|error| match error {
                crate::coordinator::Error::Unavailable => Refusal::Unavailable,
                _ => Refusal::Denied,
            })?;
            authority
                .observed_open(receipt.session)
                .map_err(|_| Refusal::Unavailable)
        })();
        let mut send = Some(send);
        let mut respond = |result| {
            let (frame, used) = request.encode_reply(result);
            send.take().expect("one navigation status response")(&frame[..used])
                .map_err(Error::Delivery)
        };
        match outcome {
            Err(refusal) => respond(Err(refusal)),
            Ok(state) => {
                match authority
                    .deliver_folder_metadata(caller, self.metadata_target(), || respond(Ok(state)))
                {
                    Ok(result) => result,
                    Err(_) => respond(Err(Refusal::Denied)),
                }
            }
        }
    }

    fn allowed_child_resources(
        vault: VaultId,
        caller: ExecutionIdentity,
        grants: &[policy::Grant],
        directory: Option<&ChildDirectorySnapshot>,
    ) -> BTreeSet<[u8; 16]> {
        policy::scope_grants(grants, caller.principal, vault, Operation::BrowseMetadata)
            .flat_map(|grant| grant.resources.iter().map(|resource| resource.0))
            .chain(
                directory
                    .into_iter()
                    .flat_map(|evidence| evidence.resources.iter().map(|id| id.0)),
            )
            .collect()
    }

    fn resolve_navigation(
        &self,
        authority: &Coordinator,
        caller: ExecutionIdentity,
        session: SessionId,
        snapshot_id: [u8; 16],
        child: Option<&str>,
    ) -> Result<DocumentTarget, protocol::Failure> {
        if session != self.session || self.migrated_path.is_none() {
            return Err(protocol::Failure::AccessDenied);
        }
        let snapshot = self
            .snapshot
            .as_ref()
            .filter(|snapshot| snapshot.id == snapshot_id)
            .ok_or(protocol::Failure::StaleSnapshot)?;
        // The approved file batch identifies the source route even when none
        // of its files have a current version. This carries metadata authority.
        let resource = *self
            .resources
            .first()
            .ok_or(protocol::Failure::AccessDenied)?;
        browse_folder_with_grants(
            authority,
            &self.storage,
            &self.key,
            caller,
            self.metadata_target(),
            &self.directories,
            |view, grants| {
                if snapshot.head != view.head
                    || !matches_migrated_route(self.migrated_path.as_deref(), view.components)
                {
                    return Err(protocol::Failure::StaleSnapshot);
                }
                match child {
                    None if snapshot.can_request_parent => {}
                    Some(name)
                        if snapshot.include_children && view.child_directory(name).is_some() =>
                    {
                        let evidence = snapshot.managed_children.as_ref();
                        if evidence.is_some_and(|evidence| Instant::now() >= evidence.deadline) {
                            return Err(protocol::Failure::StaleSnapshot);
                        }
                        let allowed =
                            Self::allowed_child_resources(self.vault, caller, grants, evidence);
                        if !self
                            .mapped_children
                            .get(name)
                            .is_some_and(|batch| batch.permits(|id| allowed.contains(id)))
                        {
                            return Err(protocol::Failure::AccessDenied);
                        }
                    }
                    _ => return Err(protocol::Failure::AccessDenied),
                }
                Ok(())
            },
        )
        .map_err(|error| match error {
            DocumentError::Authority(_) => protocol::Failure::AccessDenied,
            _ => protocol::Failure::Unavailable,
        })??;
        Ok(DocumentTarget {
            session,
            vault: self.vault,
            resource,
        })
    }

    pub fn dispatch_applications<E>(
        &self,
        authority: &Coordinator,
        caller: ExecutionIdentity,
        frame: &[u8],
        discover: impl FnOnce(FolderApplications) -> Result<profiles::Page, Refusal>,
        send: impl FnOnce(&[u8]) -> Result<(), E>,
    ) -> Result<(), Error<E>> {
        let (request, approved_only) =
            protocol::applications::decode_discovery(frame).map_err(Error::Frame)?;
        let page = self
            .resolve_named_row(authority, caller, request.row, None)
            .map_err(|failure| match failure {
                protocol::Failure::AccessDenied | protocol::Failure::StaleSnapshot => {
                    Refusal::Denied
                }
                _ => Refusal::Unavailable,
            })
            .and_then(|(source, length, name)| {
                #[cfg(not(windows))]
                let no_approved_apps = approved_only;
                #[cfg(windows)]
                let no_approved_apps = approved_only && self.approved_apps.is_empty();
                if no_approved_apps {
                    return Ok(profiles::Page {
                        entries: Vec::new(),
                        more: false,
                    });
                }
                discover(FolderApplications {
                    source,
                    caller,
                    after: request.after,
                    length,
                    name,
                    #[cfg(windows)]
                    approved_apps: approved_only.then(|| Arc::clone(&self.approved_apps)),
                })
            });
        let page = match page {
            Ok(page) => page,
            Err(refusal) => {
                return send(&protocol::applications::encode_reply(
                    request.id,
                    Err(refusal),
                ))
                .map_err(Error::Delivery);
            }
        };
        let mut send = Some(send);
        match authority.deliver_folder_metadata(caller, self.metadata_target(), || {
            send.take().expect("one folder response")(&protocol::applications::encode_reply(
                request.id,
                Ok(page),
            ))
        }) {
            Ok(result) => result.map_err(Error::Delivery),
            Err(_) => send.expect("folder callback was not invoked")(
                &protocol::applications::encode_reply(request.id, Err(Refusal::Denied)),
            )
            .map_err(Error::Delivery),
        }
    }

    #[cfg(windows)]
    pub(crate) fn dispatch_app_requirements<E>(
        &self,
        authority: &Coordinator,
        caller: ExecutionIdentity,
        id: RequestId,
        row: protocol::Row,
        send: impl FnOnce(&[u8]) -> Result<(), E>,
    ) -> Result<Result<(), E>, protocol::Failure> {
        self.resolve_row(authority, caller, row, None)?;
        let scope = self.storage.scope();
        authority
            .deliver_folder_metadata(caller, self.metadata_target(), || {
                send(&protocol::explorer::app_requirements_reply(
                    id,
                    scope.vault,
                    scope.collection,
                ))
            })
            .map_err(|_| protocol::Failure::AccessDenied)
    }

    #[cfg(windows)]
    pub(crate) fn dispatch_root_copy_scope<E>(
        &self,
        authority: &Coordinator,
        caller: ExecutionIdentity,
        id: RequestId,
        send: impl FnOnce(&[u8]) -> Result<(), E>,
    ) -> Result<Result<(), E>, protocol::Failure> {
        let anchor = self
            .dedicated_anchor
            .filter(|anchor| {
                self.explorer
                    && self.directories.is_empty()
                    && self.resources.binary_search(anchor).is_ok()
            })
            .ok_or(protocol::Failure::AccessDenied)?;
        authority
            .deliver_folder_metadata_with_grants(caller, self.metadata_target(), |grants| {
                if !policy::allows(
                    grants,
                    policy::Access {
                        principal: caller.principal,
                        vault: self.vault,
                        resource: anchor,
                        operation: Operation::Create,
                    },
                ) {
                    return Err(protocol::Failure::AccessDenied);
                }
                Ok(send(&protocol::explorer::root_copy_scope_reply(
                    id, self.vault, anchor,
                )))
            })
            .map_err(|_| protocol::Failure::AccessDenied)?
    }

    #[cfg(windows)]
    pub(crate) fn dispatch_copy_destination<E>(
        &self,
        authority: &Coordinator,
        caller: ExecutionIdentity,
        id: RequestId,
        send: impl FnOnce(&[u8]) -> Result<(), E>,
    ) -> Result<Result<(), E>, protocol::Failure> {
        let anchor = self
            .dedicated_anchor
            .filter(|_| self.explorer)
            .ok_or(protocol::Failure::AccessDenied)?;
        authority
            .offer_explorer_copy(
                caller,
                self.metadata_target(),
                self.key.identity(),
                anchor,
                &self.directories,
            )
            .map_err(|_| protocol::Failure::AccessDenied)?;
        Ok(send(&protocol::explorer::copy_destination_reply(
            id,
            self.vault,
            self.session,
        )))
    }

    fn resolve_row(
        &self,
        authority: &Coordinator,
        caller: ExecutionIdentity,
        row: protocol::Row,
        child: Option<&str>,
    ) -> Result<(DocumentTarget, u64), protocol::Failure> {
        self.resolve_named_row(authority, caller, row, child)
            .map(|(target, length, _)| (target, length))
    }

    /// [`Self::resolve_row`] that also returns the file's current name.
    fn resolve_named_row(
        &self,
        authority: &Coordinator,
        caller: ExecutionIdentity,
        row: protocol::Row,
        child: Option<&str>,
    ) -> Result<(DocumentTarget, u64, String), protocol::Failure> {
        if self.navigation_only
            || row.session != self.session
            || self.resources.binary_search(&row.resource).is_err()
        {
            return Err(protocol::Failure::AccessDenied);
        }
        let target = self.metadata_target();
        let (length, name) = browse_folder_with_grants(
            authority,
            &self.storage,
            &self.key,
            caller,
            target,
            &self.directories,
            |view, _| {
                let current =
                    |snapshot: &Snapshot| snapshot.id == row.snapshot && snapshot.head == view.head;
                let valid = self.snapshot.as_ref().is_some_and(current);
                #[cfg(windows)]
                let valid = valid || self.explorer_files_snapshot.as_ref().is_some_and(current);
                if !valid || !matches_migrated_route(self.migrated_path.as_deref(), view.components)
                {
                    return Err(protocol::Failure::StaleSnapshot);
                }
                let file = view
                    .files
                    .iter()
                    .find(|file| file.resource == row.resource && file.version == row.version)
                    .ok_or(protocol::Failure::StaleSnapshot)?;
                if child.is_some_and(|name| {
                    self.migrated_path.is_none() || view.child_directory(name).is_none()
                }) {
                    return Err(protocol::Failure::AccessDenied);
                }
                Ok((file.length, file.name.to_owned()))
            },
        )
        .map_err(|error| match error {
            DocumentError::Authority(_) => protocol::Failure::AccessDenied,
            _ => protocol::Failure::Unavailable,
        })??;
        Ok((
            DocumentTarget {
                session: self.session,
                vault: self.vault,
                resource: row.resource,
            },
            length,
            name,
        ))
    }

    #[cfg(windows)]
    pub(crate) fn refresh_explorer_copies(
        &mut self,
        authority: &Coordinator,
        caller: ExecutionIdentity,
    ) -> Result<u16, crate::coordinator::Error> {
        if self.explorer
            && !self.navigation_only
            && let Some(resources) = authority.refresh_explorer_copy_batch(
                caller,
                self.metadata_target(),
                self.key.identity(),
                self.dedicated_anchor.map(|_| self.directories.as_slice()),
            )?
        {
            self.resources = resources;
        }
        Ok(self.resources.len() as u16)
    }

    #[cfg(windows)]
    pub(crate) fn explorer_revision(&self) -> Result<u64, vault_core::storage::sqlite::Error> {
        if !self.explorer || self.dedicated_anchor.is_none() {
            return Ok(0);
        }
        self.storage
            .head(&self.key)
            .map(|head| head.map_or(0, |head| head.sequence))
    }

    #[cfg(windows)]
    pub(crate) fn metadata_target(&self) -> FolderMetadataTarget<'_> {
        FolderMetadataTarget {
            session: self.session,
            vault: self.vault,
            resources: &self.resources,
        }
    }

    #[cfg(all(windows, feature = "winfsp-pilot", mexasafe_native_workspace))]
    pub(crate) fn mounted_store(
        &mut self,
    ) -> (
        FolderMetadataTarget<'_>,
        super::protected_folder::ProtectedStore<'_>,
    ) {
        (
            FolderMetadataTarget {
                session: self.session,
                vault: self.vault,
                resources: &self.resources,
            },
            super::protected_folder::ProtectedStore {
                store: &mut self.storage,
                key: &self.key,
                route: &self.directories,
            },
        )
    }

    fn can_request_parent(&self) -> bool {
        self.migrated_path
            .as_ref()
            .is_some_and(|path| !path.is_empty())
    }
}

pub(super) fn matches_migrated_route(expected: Option<&str>, actual: &[&str]) -> bool {
    expected.is_none_or(|path| path.split_terminator('\\').eq(actual.iter().copied()))
}

fn reply<E>(
    request: protocol::Request,
    outcome: Result<&protocol::Page<'_>, protocol::Failure>,
    send: impl FnOnce(&[u8]) -> Result<(), E>,
) -> Result<(), Error<E>> {
    let mut frame = Zeroizing::new(vec![0; protocol::MAX_REPLY_BYTES]);
    let used = protocol::encode_reply(request, outcome, &mut frame).map_err(Error::Frame)?;
    send(&frame[..used]).map_err(Error::Delivery)
}
