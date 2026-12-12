//! Bounded document frame dispatch after the transport establishes a caller.

use std::{
    io::{self, Read, Write},
    time::Instant,
};

use vault_core::storage::{
    envelope::CollectionKey,
    manifest::{Name, Target},
    object::MAX_OBJECT_BYTES,
    sqlite,
};
#[cfg(windows)]
use vault_protocol::broker::Refusal;
use vault_protocol::{
    Operation, RequestId, VersionId,
    document::{self, Command, Failure, Request, Response, Success},
};
use zeroize::Zeroizing;

use super::{
    DocumentError, EditRequest, ExportRequest, OpenError, SavedVersion, ViewRequest, open_current,
    save_existing, save_existing_before, save_existing_checked, stream_export,
};
use crate::{
    coordinator::{
        Coordinator, DeleteScope, DeletedRestoreScope, DocumentTarget, ExportScope, RestoreScope,
        SavePause,
    },
    sessions::ExecutionIdentity,
};

#[cfg(windows)]
mod directory_cache;
mod history;
#[cfg(all(windows, feature = "winfsp-pilot", mexasafe_native_workspace))]
mod resource_provenance;
mod snapshot;
mod transfer;
pub mod workspace;

#[cfg(any(windows, test))]
pub(super) use history::require_removed_location;
#[cfg(any(windows, test))]
pub(crate) use history::{FileActionRequest, FileActionSubmission};
#[cfg(windows)]
pub(crate) use history::{HistoryPreviewLookup, HistoryPreviewSubmission};
use snapshot::ReadSnapshot;
use transfer::SaveTransfer;

pub struct Endpoint {
    target: DocumentTarget,
    directories: Vec<[u8; 16]>,
    metadata_owner: bool,
}

#[cfg(windows)]
pub(crate) struct AppPolicyLookup {
    pub(crate) caller: ExecutionIdentity,
    pub(crate) source: DocumentTarget,
    pub(crate) collection: vault_core::storage::envelope::CollectionIdentity,
    pub(crate) after: Option<vault_protocol::ProfileId>,
}

#[cfg(windows)]
pub(crate) struct ExportSubmission {
    pub(crate) id: RequestId,
    pub(crate) caller: ExecutionIdentity,
    pub(crate) source: DocumentTarget,
    pub(crate) action: ExportAction,
}

#[cfg(windows)]
pub(crate) enum ExportAction {
    Start {
        version: VersionId,
        destination: Zeroizing<String>,
    },
    Status(RequestId),
}

#[cfg(windows)]
pub(crate) struct RetentionSubmission {
    pub caller: ExecutionIdentity,
    pub source: DocumentTarget,
    pub id: RequestId,
    pub action: RetentionAction,
    pub retirement: Option<sqlite::HistoryRetirementLease>,
}

#[cfg(windows)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum RetentionAction {
    Start {
        collection: vault_core::storage::envelope::CollectionIdentity,
        expected: sqlite::RetentionRule,
        minimum: Option<std::num::NonZeroU64>,
    },
    StartPurge {
        collection: vault_core::storage::envelope::CollectionIdentity,
        review: sqlite::HistoryReview,
        retain_from: sqlite::Head,
    },
    StartRestore {
        collection: vault_core::storage::envelope::CollectionIdentity,
        current: sqlite::Head,
        retained: sqlite::Head,
    },
    Status(RequestId),
}

#[derive(Clone, Copy)]
#[cfg(windows)]
enum ResumeCheckpoint {
    Document(sqlite::EditCheckpoint),
    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    Collection(sqlite::EditCheckpoint),
}

pub struct SessionDocument {
    endpoint: Endpoint,
    storage: sqlite::Store,
    key: std::sync::Arc<CollectionKey>,
    transfer: SaveTransfer,
    /// Per-session byte bound; generic staging derives it from the original's size.
    transfer_limit: u64,
    #[cfg(windows)]
    pub(super) generic_staging: bool,
    workspace_name: Option<String>,
    #[cfg(windows)]
    collection_workspace_root: Option<vault_core::storage::manifest::ManifestId>,
    #[cfg(windows)]
    collection_directory_cache: std::sync::Mutex<directory_cache::DirectoryCache>,
    #[cfg(all(windows, feature = "winfsp-pilot", mexasafe_native_workspace))]
    resource_provenance: std::sync::Mutex<Box<resource_provenance::ResourceProvenance>>,
    #[cfg(windows)]
    folder_wide_edit: bool,
    #[cfg(windows)]
    resume_checkpoint: Option<ResumeCheckpoint>,
    snapshot: Option<Box<ReadSnapshot>>,
    history: Option<Box<history::Delivered>>,
    history_permissions: document::HistoryPermissions,
    removed_history: Option<Box<history::RemovedState>>,
    #[cfg(windows)]
    export_ticket: Option<RequestId>,
    #[cfg(any(windows, test))]
    file_actions: Option<Box<history::FileActions>>,
    #[cfg(windows)]
    history_preview: Option<vault_protocol::broker::OpenReceipt>,
    #[cfg(windows)]
    _storage_pins: Option<Box<[crate::windows_security::PinnedServiceDirectory; 2]>>,
    #[cfg(windows)]
    transfer_directory: Option<std::path::PathBuf>,
}

#[derive(Clone, Copy)]
pub struct AdapterDocument<'a> {
    pub name: &'a str,
    pub version: VersionId,
    pub length: u64,
}

#[cfg(windows)]
pub struct AdapterReadRequest<'a> {
    pub receiver: &'a crate::isolation::windows::AdapterReaderTarget,
    pub directory: &'a std::path::Path,
    pub version: VersionId,
    pub byte_limit: u64,
    pub deadline: Instant,
}

/// Private adapter output before it is ready for the final authorization.
pub trait AdapterStage: Write {
    type Ready;

    /// Finish any blocking work without making the output accessible to the app.
    fn finish(self) -> io::Result<Self::Ready>;
}

#[cfg(any(windows, test))]
#[derive(Clone, Copy)]
pub(crate) struct HandoffSubmission {
    pub caller: ExecutionIdentity,
    pub target: DocumentTarget,
    pub id: RequestId,
    pub request: document::Handoff,
    pub length: u64,
}

#[cfg(any(windows, test))]
impl HandoffSubmission {
    pub(crate) fn check_authority(&self, authority: &Coordinator) -> Result<u64, Failure> {
        Self::authorize(authority, self.caller, self.target, self.request)
    }

    fn authorize(
        authority: &Coordinator,
        caller: ExecutionIdentity,
        target: DocumentTarget,
        request: document::Handoff,
    ) -> Result<u64, Failure> {
        authority
            .authorize_handoff_request(caller, target, request)
            .map_err(|error| match error {
                crate::coordinator::Error::Capacity | crate::coordinator::Error::Unavailable => {
                    Failure::Unavailable
                }
                _ => Failure::AccessDenied,
            })
    }
}

impl SessionDocument {
    #[cfg(windows)]
    pub(crate) fn dispatch_export_request<E>(
        &mut self,
        authority: &Coordinator,
        caller: ExecutionIdentity,
        request: document::export_request::Request<'_>,
        submit: impl FnOnce(
            ExportSubmission,
        ) -> Result<
            vault_protocol::broker::export::Receipt,
            vault_protocol::broker::Refusal,
        >,
        send: impl FnOnce(&[u8]) -> Result<(), E>,
    ) -> Result<(), Error<E>> {
        use document::export_request::Action;
        use vault_protocol::broker::{Refusal, export};

        let source = self.target();
        let outcome = (|| {
            if request.session != source.session
                || !self.endpoint.metadata_owner
                || authority
                    .deliver_metadata_action(caller, source, Operation::Export, |granted| granted)
                    != Ok(true)
            {
                return Err(Refusal::Denied);
            }
            let action = match request.action {
                Action::Start {
                    version,
                    destination,
                } => {
                    let location = super::locate_file(
                        &self.storage,
                        &self.key,
                        source,
                        &self.endpoint.directories,
                    )
                    .map_err(|_| Refusal::Unavailable)?;
                    if !matches!(location.entries[location.file].target, Target::File { version: current, .. } if current == version)
                    {
                        return Err(Refusal::Denied);
                    }
                    self.export_ticket = Some(request.id);
                    ExportAction::Start {
                        version,
                        destination: Zeroizing::new(destination.to_owned()),
                    }
                }
                Action::Status(ticket) if self.export_ticket == Some(ticket) => {
                    ExportAction::Status(ticket)
                }
                Action::Status(_) => return Err(Refusal::Denied),
            };
            submit(ExportSubmission {
                id: request.id,
                caller,
                source,
                action,
            })
        })();
        send(&export::encode_reply(request.id, outcome)).map_err(Error::Delivery)
    }

    #[cfg(windows)]
    pub(crate) fn dispatch_app_policy<E>(
        &self,
        authority: &Coordinator,
        caller: ExecutionIdentity,
        request: document::app_policy::Request,
        discover: impl FnOnce(
            AppPolicyLookup,
        )
            -> Result<document::app_policy::Page, vault_protocol::broker::Refusal>,
        send: impl FnOnce(&[u8]) -> Result<(), E>,
    ) -> Result<(), Error<E>> {
        use vault_protocol::broker::Refusal;
        let source = self.target();
        let outcome = if request.session == source.session
            && self.endpoint.metadata_owner
            && authority.deliver_metadata_action(
                caller,
                source,
                Operation::ManagePolicy,
                |granted| granted,
            ) == Ok(true)
        {
            discover(AppPolicyLookup {
                caller,
                source,
                collection: self.key.identity(),
                after: request.after,
            })
        } else {
            Err(Refusal::Denied)
        };
        let mut send = Some(send);
        let mut respond = |outcome| {
            let mut frame = [0; document::app_policy::REPLY_BYTES];
            let used = document::app_policy::encode_reply(request, outcome, &mut frame)
                .map_err(Error::Frame)?;
            let send = send
                .take()
                .ok_or(Error::Frame(document::Error::WrongResponse))?;
            send(&frame[..used]).map_err(Error::Delivery)
        };
        match outcome {
            Err(refusal) => respond(Err(refusal)),
            Ok(page) => match authority.deliver_metadata_action(
                caller,
                source,
                Operation::ManagePolicy,
                |granted| respond(granted.then_some(page).ok_or(Refusal::Denied)),
            ) {
                Ok(result) => result,
                Err(_) => respond(Err(Refusal::Denied)),
            },
        }
    }
    pub fn new(
        target: DocumentTarget,
        directories: Vec<[u8; 16]>,
        storage: sqlite::Store,
        key: impl Into<std::sync::Arc<CollectionKey>>,
    ) -> Self {
        Self {
            endpoint: Endpoint::new(target, directories),
            storage,
            key: key.into(),
            transfer: SaveTransfer::default(),
            transfer_limit: u64::from(document::DEFAULT_LOCAL_TRANSFER_BYTES),
            #[cfg(windows)]
            generic_staging: false,
            workspace_name: None,
            #[cfg(windows)]
            collection_workspace_root: None,
            #[cfg(windows)]
            collection_directory_cache: Default::default(),
            #[cfg(all(windows, feature = "winfsp-pilot", mexasafe_native_workspace))]
            resource_provenance: Default::default(),
            #[cfg(windows)]
            folder_wide_edit: false,
            #[cfg(windows)]
            resume_checkpoint: None,
            snapshot: None,
            history: None,
            history_permissions: document::HistoryPermissions::default(),
            removed_history: None,
            #[cfg(windows)]
            export_ticket: None,
            #[cfg(any(windows, test))]
            file_actions: None,
            #[cfg(windows)]
            history_preview: None,
            #[cfg(windows)]
            _storage_pins: None,
            #[cfg(windows)]
            transfer_directory: None,
        }
    }

    #[cfg(windows)]
    pub(super) fn bind_collection_workspace(
        &mut self,
        version: VersionId,
    ) -> Result<(), DocumentError> {
        let location = super::locate_file(
            &self.storage,
            &self.key,
            self.target(),
            &self.endpoint.directories,
        )?;
        if !matches!(location.entries[location.file].target, Target::File { version: source, .. } if source == version)
        {
            return Err(DocumentError::StaleVersion);
        }
        self.collection_workspace_root = Some(location.leaf);
        if let Ok(cache) = self.collection_directory_cache.get_mut() {
            cache.clear();
        }
        #[cfg(all(windows, feature = "winfsp-pilot", mexasafe_native_workspace))]
        if let Ok(observed) = self.resource_provenance.get_mut() {
            *observed = Default::default();
        }
        Ok(())
    }

    /// The workspace mounts the file's folder, so the mount has the synthetic app temp folder.
    #[cfg(windows)]
    pub(crate) fn is_collection_workspace(&self) -> bool {
        self.collection_workspace_root.is_some()
    }

    #[cfg(windows)]
    pub(crate) fn enable_folder_wide_edit(&mut self, requested: bool) {
        self.folder_wide_edit = requested && self.collection_workspace_root.is_some();
    }

    #[cfg(all(windows, feature = "winfsp-pilot", mexasafe_native_workspace))]
    fn resource_revision_fingerprint(
        &self,
        resource: vault_protocol::ResourceId,
        version: VersionId,
    ) -> Option<[u8; 32]> {
        Some(resource_provenance::fingerprint(
            self.key.identity(),
            self.collection_workspace_root?.directory,
            resource,
            version,
        ))
    }

    #[cfg(all(windows, feature = "winfsp-pilot", mexasafe_native_workspace))]
    fn observe_resource_read(&self, resource: vault_protocol::ResourceId, version: VersionId) {
        if let Some(revision) = self.resource_revision_fingerprint(resource, version)
            && let Ok(mut observed) = self.resource_provenance.lock()
        {
            observed.read(revision);
        }
    }

    #[cfg(all(windows, feature = "winfsp-pilot", mexasafe_native_workspace))]
    fn observe_resource_commit(
        &self,
        previous: Option<(vault_protocol::ResourceId, VersionId)>,
        current: (vault_protocol::ResourceId, VersionId),
    ) {
        if let Some(revision) = self.resource_revision_fingerprint(current.0, current.1)
            && let Ok(mut observed) = self.resource_provenance.lock()
        {
            observed.commit(
                previous.and_then(|(resource, version)| {
                    self.resource_revision_fingerprint(resource, version)
                }),
                revision,
            );
        }
    }

    #[cfg(all(windows, feature = "winfsp-pilot", mexasafe_native_workspace))]
    fn resource_provenance_report(&self, provider: &str) -> Option<String> {
        self.collection_workspace_root?;
        Some(self.resource_provenance.lock().ok()?.report(
            self.target().session,
            provider,
            self.folder_wide_edit,
        ))
    }

    #[cfg(all(windows, feature = "winfsp-pilot", mexasafe_native_workspace))]
    fn resource_requirements_report(&self, provider: &str, stream_limit: u64) -> Option<String> {
        self.collection_workspace_root?;
        Some(self.resource_provenance.lock().ok()?.requirements_report(
            self.target().session,
            provider,
            stream_limit,
        ))
    }

    #[cfg(windows)]
    pub(super) fn workspace_folder(
        &self,
        version: VersionId,
    ) -> Result<(crate::installed_policy::FolderDesktopScope, String), DocumentError> {
        let location = super::locate_file(
            &self.storage,
            &self.key,
            self.target(),
            &self.endpoint.directories,
        )?;
        if !matches!(location.entries[location.file].target, Target::File { version: current, .. } if current == version)
        {
            return Err(DocumentError::StaleVersion);
        }
        let label = location.parents.last().map_or_else(
            || "Collection root".to_owned(),
            |parent| parent.entries[parent.child_index].name.as_str().to_owned(),
        );
        let identity = self.key.identity();
        Ok((
            (
                identity.vault,
                identity.collection,
                identity.key_id,
                location.leaf.directory,
            ),
            label,
        ))
    }

    #[cfg(windows)]
    fn workspace_primary_entry(
        &self,
        authority: &Coordinator,
        caller: ExecutionIdentity,
        version: VersionId,
    ) -> Result<vault_core::storage::manifest::Entry, DocumentError> {
        let Some(root) = self.collection_workspace_root else {
            return self.versioned_adapter_entry(authority, caller, version);
        };
        let target = self.target();
        authority
            .authorize_view(caller, target)
            .map_err(DocumentError::Authority)?;
        let (_, mut entries) = self
            .storage
            .read_directory_path(&self.key, root, &[])?
            .ok_or(DocumentError::MissingDocument)?;
        let index = super::unique_entry(
            &entries,
            |entry| matches!(entry.target, Target::File { object, .. } if object == target.resource),
        )?;
        let entry = entries.swap_remove(index);
        if !matches!(entry.target, Target::File { version: source, .. } if source == version) {
            return Err(DocumentError::StaleVersion);
        }
        Ok(entry)
    }

    #[cfg(windows)]
    fn workspace_collection_named_entry(
        &self,
        authority: &Coordinator,
        caller: ExecutionIdentity,
        path: &str,
    ) -> Result<Option<vault_core::storage::manifest::Entry>, DocumentError> {
        let (parent, name) = path.rsplit_once('\\').unwrap_or(("", path));
        Ok(self
            .workspace_collection_rows(authority, caller, parent)?
            .iter()
            .find(|entry| entry.name.matches_case_insensitively(name))
            .filter(|entry| self.workspace_companion_entry(parent, entry))
            .cloned())
    }

    #[cfg(all(windows, feature = "winfsp-pilot", mexasafe_native_workspace))]
    fn workspace_collection_entries(
        &self,
        authority: &Coordinator,
        caller: ExecutionIdentity,
        parent: &str,
    ) -> Result<Vec<vault_core::storage::manifest::Entry>, DocumentError> {
        Ok(self
            .workspace_collection_rows(authority, caller, parent)?
            .iter()
            .filter(|entry| self.workspace_companion_entry(parent, entry))
            .cloned()
            .collect())
    }

    #[cfg(windows)]
    fn workspace_companion_entry(
        &self,
        parent: &str,
        entry: &vault_core::storage::manifest::Entry,
    ) -> bool {
        let primary =
            matches!(entry.target, Target::File { object, .. } if object == self.target().resource);
        let alias = parent.is_empty()
            && self
                .workspace_name
                .as_ref()
                .is_some_and(|name| entry.name.matches_case_insensitively(name));
        !(primary || alias)
    }

    #[cfg(windows)]
    fn workspace_collection_rows(
        &self,
        authority: &Coordinator,
        caller: ExecutionIdentity,
        parent: &str,
    ) -> Result<std::sync::Arc<[vault_core::storage::manifest::Entry]>, DocumentError> {
        let Some(root) = self.collection_workspace_root else {
            return Ok(std::sync::Arc::from([]));
        };
        let target = self.target();
        authority
            .authorize_view(caller, target)
            .map_err(DocumentError::Authority)?;
        if let Some(entries) = self
            .collection_directory_cache
            .lock()
            .ok()
            .and_then(|mut cache| cache.get(root, parent))
        {
            return Ok(entries);
        }
        let components: Vec<_> = if parent.is_empty() {
            Vec::new()
        } else {
            parent.split('\\').collect()
        };
        let Some((_, entries)) = self
            .storage
            .read_directory_path(&self.key, root, &components)?
        else {
            return Ok(std::sync::Arc::from([]));
        };
        let mut names = Vec::with_capacity(entries.len());
        let mut companions = Vec::new();
        for entry in entries {
            if components.len() == super::MAX_DIRECTORY_DEPTH
                && matches!(entry.target, Target::Directory(_))
            {
                continue;
            }
            if !vault_protocol::broker::export::valid_windows_file_name(entry.name.as_str()) {
                continue;
            }
            names.push(Zeroizing::new(entry.name.as_str().to_uppercase()));
            companions.push(entry);
        }
        names.sort_unstable_by(|first, second| first.as_str().cmp(second.as_str()));
        if names
            .windows(2)
            .any(|names| names[0].as_str() == names[1].as_str())
        {
            return Err(DocumentError::InvalidLocation);
        }
        #[cfg(all(windows, feature = "winfsp-pilot", mexasafe_native_workspace))]
        if let Ok(mut observed) = self.resource_provenance.lock() {
            for entry in &companions {
                if let Target::File { length, .. } = entry.target {
                    observed.observe_file_size(length);
                }
            }
        }
        let entries = std::sync::Arc::from(companions);
        if let Ok(mut cache) = self.collection_directory_cache.lock() {
            cache.insert(root, parent, std::sync::Arc::clone(&entries));
        }
        Ok(entries)
    }

    #[cfg(windows)]
    pub(super) fn set_history_permissions(&mut self, permissions: document::HistoryPermissions) {
        self.history_permissions = permissions;
    }

    #[cfg(windows)]
    pub(super) fn select_edit_checkpoint(
        &mut self,
        caller: ExecutionIdentity,
        base: VersionId,
        #[cfg_attr(
            not(all(feature = "winfsp-pilot", mexasafe_native_workspace)),
            allow(unused_variables)
        )]
        collection_scope: bool,
    ) -> Result<(), DocumentError> {
        #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
        if collection_scope
            && let Some(checkpoint) = self
                .storage
                .workspace_checkpoint(&self.key, self.checkpoint_scope(caller))?
                .filter(|checkpoint| checkpoint.base == base)
        {
            self.bind_collection_workspace(base)?;
            self.resume_checkpoint = Some(ResumeCheckpoint::Collection(checkpoint));
            return Ok(());
        }
        let checkpoint = self
            .storage
            .edit_checkpoint(&self.key, self.checkpoint_scope(caller))?
            .filter(|checkpoint| checkpoint.base == base)
            .ok_or(DocumentError::CheckpointUnavailable)?;
        self.resume_checkpoint = Some(ResumeCheckpoint::Document(checkpoint));
        Ok(())
    }

    #[cfg(windows)]
    fn checkpoint_scope(&self, caller: ExecutionIdentity) -> sqlite::EditCheckpointScope {
        sqlite::EditCheckpointScope {
            principal: caller.principal,
            resource: self.endpoint.target.resource,
        }
    }

    pub fn target(&self) -> DocumentTarget {
        self.endpoint.target
    }

    /// Keep the collection key in the local worker and release only the
    /// authenticated version snapshot for its exact live document scope.
    #[cfg(windows)]
    pub(crate) fn capture_shared_read(
        &self,
        authority: &Coordinator,
        caller: ExecutionIdentity,
        route: &crate::auth::ledger::catalog::Resource,
        deadline: Instant,
        recipient_limit: u32,
        current: impl Fn() -> io::Result<()>,
    ) -> Result<super::shared::HostedSnapshot, DocumentError> {
        let target = self.target();
        if route.collection.vault != target.vault || route.directories != self.endpoint.directories
        {
            return Err(DocumentError::InvalidLocation);
        }
        let check = || {
            if Instant::now() >= deadline {
                return Err(io::ErrorKind::TimedOut.into());
            }
            current()?;
            authority
                .authorize_view(caller, target)
                .map_err(|_| io::ErrorKind::PermissionDenied.into())
        };
        let unavailable = |_| DocumentError::Authority(crate::coordinator::Error::Unavailable);
        check().map_err(unavailable)?;
        let host_limit =
            self.snapshot_limit(vault_protocol::sharing::snapshot::MAX_EXTENDED_SHARED_BYTES);
        let limit = host_limit.min(recipient_limit);
        let (version, length, content) = super::shared::capture(
            &self.storage,
            &self.key,
            target.resource,
            route,
            limit,
            |object| self.capture_snapshot(object, limit as usize, check),
        )?;
        check().map_err(unavailable)?;
        authority
            .deliver_document(caller, target, version, false, || {
                Ok(super::shared::HostedSnapshot {
                    version,
                    length,
                    content,
                    host_limit,
                })
            })
            .map_err(DocumentError::Authority)?
    }

    #[cfg(windows)]
    #[expect(
        clippy::too_many_arguments,
        reason = "shared publication validates distinct authority and storage inputs"
    )]
    pub(crate) fn publish_shared_edit(
        &mut self,
        authority: &Coordinator,
        caller: ExecutionIdentity,
        route: &crate::auth::ledger::catalog::Resource,
        permit: crate::coordinator::HostedEdit,
        length: u32,
        mut source: impl Read,
        check: &dyn Fn() -> io::Result<()>,
    ) -> Result<SavedVersion, DocumentError> {
        let target = self.target();
        if route.collection != self.key.identity() || route.directories != self.endpoint.directories
        {
            return Err(DocumentError::InvalidLocation);
        }
        if length
            > self.snapshot_limit(vault_protocol::sharing::snapshot::MAX_EXTENDED_SHARED_BYTES)
        {
            return Err(DocumentError::TooLarge);
        }
        super::save_existing_for(
            authority,
            &mut self.storage,
            &self.key,
            caller,
            EditRequest {
                target,
                directories: &self.endpoint.directories,
                expected_version: permit.base(),
                length: u64::from(length),
            },
            super::SaveInputs::primary(&mut source),
            check,
            super::SaveScope::Hosted(permit),
        )
    }

    #[cfg(windows)]
    pub(crate) fn expire_idle_transfers(&mut self) {
        let now = Instant::now();
        self.transfer.expire_idle_upload(now);
        self.expire_idle_snapshot(now);
    }

    #[cfg(windows)]
    pub(crate) fn needs_save_commit_window(&self, frame: &[u8]) -> bool {
        self.transfer.large_ready_transfer().is_some_and(|ready| {
            document::decode_request(frame).is_ok_and(|request| {
                request.session == self.endpoint.target.session
                    && matches!(request.command, Command::CommitSave { transfer } if transfer == ready)
            })
        })
    }

    #[cfg(any(windows, test))]
    pub(super) fn with_history_restore_route(
        mut self,
        eligible: bool,
        removed: Option<Name>,
    ) -> Self {
        self.endpoint.metadata_owner = eligible;
        self.removed_history = removed.map(|name| Box::new(history::RemovedState::new(name)));
        self
    }

    /// Restore through the same service-owned storage and route prepared for
    /// this one-use approval. The caller supplies lifecycle cancellation.
    pub fn restore(
        &mut self,
        authority: &Coordinator,
        caller: ExecutionIdentity,
        scope: RestoreScope,
        keep_running: impl FnMut() -> std::io::Result<()>,
        before_publish: impl FnOnce(sqlite::CommitFingerprint, VersionId) -> std::io::Result<()>,
    ) -> Result<super::SavedVersion, DocumentError> {
        let target = self.endpoint.target;
        if scope.vault != target.vault || scope.resource != target.resource {
            return Err(DocumentError::InvalidLocation);
        }
        super::restore::restore_existing_with_commit(
            authority,
            &mut self.storage,
            &self.key,
            caller,
            super::restore::Request {
                session: target.session,
                scope,
                directories: &self.endpoint.directories,
            },
            keep_running,
            before_publish,
        )
    }

    pub fn delete_current(
        &mut self,
        authority: &Coordinator,
        caller: ExecutionIdentity,
        scope: DeleteScope,
        keep_running: impl FnMut() -> std::io::Result<()>,
        before_publish: impl FnOnce(sqlite::CommitFingerprint, VersionId) -> std::io::Result<()>,
    ) -> Result<sqlite::Head, DocumentError> {
        let target = self.target();
        if scope.vault != target.vault || scope.resource != target.resource {
            return Err(DocumentError::InvalidLocation);
        }
        super::delete::delete_current_with_commit(
            authority,
            &mut self.storage,
            &self.key,
            caller,
            super::delete::Request {
                session: target.session,
                scope,
                directories: &self.endpoint.directories,
            },
            keep_running,
            before_publish,
        )
    }

    pub fn restore_deleted(
        &mut self,
        authority: &Coordinator,
        caller: ExecutionIdentity,
        scope: DeletedRestoreScope,
        name: &Name,
        keep_running: impl FnMut() -> std::io::Result<()>,
        before_publish: impl FnOnce(sqlite::CommitFingerprint, VersionId) -> std::io::Result<()>,
    ) -> Result<super::SavedVersion, DocumentError> {
        let target = self.target();
        if scope.vault != target.vault || scope.resource != target.resource {
            return Err(DocumentError::InvalidLocation);
        }
        super::restore::restore_deleted_with_commit(
            authority,
            &mut self.storage,
            &self.key,
            caller,
            super::restore::DeletedRequest {
                session: target.session,
                scope,
                directories: &self.endpoint.directories,
                name,
            },
            keep_running,
            before_publish,
        )
    }

    #[cfg(windows)]
    pub(super) fn retain_storage_pins(
        &mut self,
        pins: [crate::windows_security::PinnedServiceDirectory; 2],
    ) {
        self._storage_pins = Some(Box::new(pins));
    }

    #[cfg(windows)]
    pub(super) fn set_transfer_directory(&mut self, directory: std::path::PathBuf) {
        self.transfer_directory = Some(directory);
    }

    #[cfg(windows)]
    pub(crate) fn set_workspace_name(&mut self, name: Option<String>) {
        self.workspace_name = name;
    }

    #[cfg(windows)]
    pub(super) fn set_transfer_limit(&mut self, limit: u64) {
        self.transfer_limit = limit.min(
            u64::from(document::reader::MAX_LOCAL_HANDLE_BYTES)
                .max(document::MAX_NAMED_WORKSPACE_STREAM_BYTES),
        );
    }

    #[cfg(windows)]
    pub(crate) fn read_handle_limit(&self, requested: u64) -> u64 {
        requested.min(self.transfer_limit)
    }

    /// Commit a verified adapter output to this session's exact document.
    /// The existing save path checks the base version and live edit grant.
    #[cfg(windows)]
    pub fn commit_captured_write_back(
        &mut self,
        authority: &Coordinator,
        caller: ExecutionIdentity,
        captured: crate::ipc::windows::CapturedWriteBack,
    ) -> Result<super::SavedVersion, DocumentError> {
        let (target, expected_version) = captured.binding();
        if target != self.endpoint.target {
            return Err(DocumentError::InvalidLocation);
        }
        self.receive_write_back(
            authority,
            caller,
            expected_version,
            captured.length(),
            captured,
        )
    }

    /// Stream a bounded result from the verified adapter directly into the
    /// encrypted save path. The adapter must bound and cancel blocking reads.
    pub fn receive_write_back(
        &mut self,
        authority: &Coordinator,
        caller: ExecutionIdentity,
        base: vault_protocol::VersionId,
        length: u64,
        source: impl Read,
    ) -> Result<super::SavedVersion, DocumentError> {
        if length > u64::from(document::MAX_SAVE_UPLOAD_BYTES) {
            return Err(DocumentError::TooLarge);
        }
        self.receive_write_back_checked(authority, caller, base, length, source, &|| Ok(()))
    }

    fn receive_write_back_checked(
        &mut self,
        authority: &Coordinator,
        caller: ExecutionIdentity,
        base: vault_protocol::VersionId,
        length: u64,
        source: impl Read,
        check: &dyn Fn() -> io::Result<()>,
    ) -> Result<super::SavedVersion, DocumentError> {
        if length
            > self
                .transfer_limit
                .min(document::MAX_NAMED_WORKSPACE_STREAM_BYTES)
        {
            return Err(DocumentError::TooLarge);
        }
        let result = save_existing_checked(
            authority,
            &mut self.storage,
            &self.key,
            caller,
            EditRequest {
                target: self.endpoint.target,
                directories: &self.endpoint.directories,
                expected_version: base,
                length,
            },
            source,
            check,
        );
        update_save_status(authority, caller, self.endpoint.target, &result);
        result
    }

    /// Stage an authenticated version for the verified adapter. The stage
    /// must keep work bytes private and discard them on error. Its final
    /// activation runs under the authority lock and must be nonblocking.
    pub fn open_for_adapter<S: AdapterStage, T>(
        &self,
        authority: &Coordinator,
        caller: ExecutionIdentity,
        version: VersionId,
        byte_limit: u64,
        prepare: impl FnOnce(AdapterDocument<'_>) -> io::Result<S>,
        activate: impl FnOnce(AdapterDocument<'_>, S::Ready) -> io::Result<T>,
    ) -> Result<T, OpenError<io::Error>> {
        let entry = self.versioned_adapter_entry(authority, caller, version)?;
        self.open_entry_for_adapter(authority, caller, &entry, byte_limit, prepare, activate)
    }

    fn versioned_adapter_entry(
        &self,
        authority: &Coordinator,
        caller: ExecutionIdentity,
        version: VersionId,
    ) -> Result<vault_core::storage::manifest::Entry, DocumentError> {
        let entry = self.adapter_entry(authority, caller)?;
        if !matches!(entry.target, Target::File { version: current, .. } if current == version) {
            return Err(DocumentError::StaleVersion);
        }
        Ok(entry)
    }

    fn open_entry_for_adapter<S: AdapterStage, T>(
        &self,
        authority: &Coordinator,
        caller: ExecutionIdentity,
        entry: &vault_core::storage::manifest::Entry,
        byte_limit: u64,
        prepare: impl FnOnce(AdapterDocument<'_>) -> io::Result<S>,
        activate: impl FnOnce(AdapterDocument<'_>, S::Ready) -> io::Result<T>,
    ) -> Result<T, OpenError<io::Error>> {
        let (metadata, ready) =
            self.stage_adapter_entry(authority, caller, entry, byte_limit, prepare)?;
        authority
            .deliver_document(caller, self.target(), metadata.version, true, || {
                activate(metadata, ready)
            })
            .map_err(DocumentError::Authority)?
            .map_err(OpenError::Delivery)
    }

    fn stage_adapter_entry<'a, S: AdapterStage>(
        &self,
        authority: &Coordinator,
        caller: ExecutionIdentity,
        entry: &'a vault_core::storage::manifest::Entry,
        byte_limit: u64,
        prepare: impl FnOnce(AdapterDocument<'a>) -> io::Result<S>,
    ) -> Result<(AdapterDocument<'a>, S::Ready), OpenError<io::Error>> {
        let target = self.target();
        let Target::File {
            version, length, ..
        } = entry.target
        else {
            return Err(DocumentError::MissingDocument.into());
        };
        if length > byte_limit {
            return Err(DocumentError::TooLarge.into());
        }
        let metadata = AdapterDocument {
            name: entry.name.as_str(),
            version,
            length,
        };
        let authorize = || authority.authorize_view(caller, target);
        authorize().map_err(DocumentError::Authority)?;
        let mut stage = prepare(metadata).map_err(OpenError::Delivery)?;
        super::read_guarded(
            &self.storage,
            &self.key,
            &entry.target,
            length,
            &authorize,
            &mut stage,
        )?;
        authorize().map_err(DocumentError::Authority)?;
        let ready = stage.finish().map_err(OpenError::Delivery)?;
        Ok((metadata, ready))
    }

    /// Native file-backed preparation under a service-owned intake directory.
    /// The caller supplies the independently verified adapter activation.
    #[cfg(windows)]
    pub fn open_for_encrypted_adapter<T>(
        &self,
        authority: &Coordinator,
        caller: ExecutionIdentity,
        version: VersionId,
        byte_limit: u64,
        directory: &std::path::Path,
        activate: impl FnOnce(
            AdapterDocument<'_>,
            crate::ipc::windows::ReadyEncryptedAdapterStage,
        ) -> io::Result<T>,
    ) -> Result<T, OpenError<io::Error>> {
        self.open_for_adapter(
            authority,
            caller,
            version,
            byte_limit,
            |metadata| {
                if !vault_protocol::broker::export::valid_windows_file_name(metadata.name) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "document name cannot be used by a Windows file adapter",
                    ));
                }
                private_encrypted_stage(directory)
            },
            activate,
        )
    }

    /// Candidate handle-based delivery to a protected adapter. The delivery
    /// callback sends immediately over the pinned process's private channel.
    #[cfg(windows)]
    pub(crate) fn adapter_read_version(
        &self,
        authority: &Coordinator,
        caller: ExecutionIdentity,
    ) -> Result<VersionId, DocumentError> {
        let entry = self.adapter_entry(authority, caller)?;
        let Target::File { version, .. } = entry.target else {
            return Err(DocumentError::MissingDocument);
        };
        Ok(version)
    }

    fn adapter_entry(
        &self,
        authority: &Coordinator,
        caller: ExecutionIdentity,
    ) -> Result<vault_core::storage::manifest::Entry, DocumentError> {
        let target = self.target();
        let preview = authority
            .document_history_preview(caller, target)
            .map_err(DocumentError::Authority)?;
        let mut location =
            super::locate_file(&self.storage, &self.key, target, &self.endpoint.directories)?;
        if let Some(scope) = preview {
            return super::history_preview_entry(
                &self.storage,
                &self.key,
                target,
                &self.endpoint.directories,
                scope,
                &location,
            );
        }
        let expected = authority
            .document_version(caller, target)
            .map_err(DocumentError::Authority)?;
        let entry = location.entries.swap_remove(location.file);
        let Target::File { version, .. } = entry.target else {
            return Err(DocumentError::MissingDocument);
        };
        if expected.is_some_and(|expected| expected != version) {
            return Err(DocumentError::StaleVersion);
        }
        Ok(entry)
    }

    #[cfg(windows)]
    pub fn open_for_adapter_handle<T>(
        &self,
        authority: &Coordinator,
        caller: ExecutionIdentity,
        request: AdapterReadRequest<'_>,
        deliver: impl FnOnce(
            AdapterDocument<'_>,
            crate::isolation::windows::AdapterReadHandle,
        ) -> io::Result<T>,
    ) -> Result<T, OpenError<io::Error>> {
        use std::os::windows::io::AsHandle;
        use vault_core::storage::object;

        use crate::sessions::RevokeReason;

        let target = self.target();
        let session = target.session;
        if !request.receiver.matches(session, caller) {
            return Err(DocumentError::Authority(crate::coordinator::Error::Denied(
                crate::sessions::Denied::WrongCaller,
            ))
            .into());
        }
        let entry = self.adapter_entry(authority, caller)?;
        let Target::File {
            version, length, ..
        } = entry.target
        else {
            return Err(DocumentError::MissingDocument.into());
        };
        if version != request.version {
            return Err(DocumentError::StaleVersion.into());
        }
        if length > self.transfer_limit {
            let _ = authority.fail_initial_document_delivery(
                caller,
                target,
                RevokeReason::DocumentOverProfileLimit,
            );
            return Err(DocumentError::TooLarge.into());
        }
        let mut duplicated = false;
        let outcome = self.open_entry_for_adapter(
            authority,
            caller,
            &entry,
            self.read_handle_limit(request.byte_limit),
            |_| {
                if Instant::now() >= request.deadline {
                    return Err(io::ErrorKind::TimedOut.into());
                }
                private_encrypted_stage(request.directory)?.with_deadline(request.deadline)
            },
            |metadata, stage| {
                if Instant::now() >= request.deadline {
                    return Err(io::ErrorKind::TimedOut.into());
                }
                let handle = request.receiver.duplicate_reader(stage.as_handle())?;
                duplicated = true;
                deliver(metadata, handle)
            },
        );
        if matches!(
            &outcome,
            Err(OpenError::Delivery(error)
                | OpenError::Document(DocumentError::Storage(
                    sqlite::Error::Io(error) | sqlite::Error::Object(object::Error::Io(error)),
                ))) if error.kind() == io::ErrorKind::TimedOut
        ) {
            let _ = authority.fail_initial_document_delivery(
                caller,
                target,
                RevokeReason::DocumentDeliveryTimedOut,
            );
        }
        if duplicated && outcome.is_err() {
            let _ = authority.revoke(session, RevokeReason::IsolationFailed);
            request.receiver.terminate_failed_delivery();
        }
        outcome
    }

    /// Stream authenticated chunks to a private stage. The caller flushes the
    /// complete stage before the one-use gate and cleans it up on drop.
    pub fn export<S: Write, T, E>(
        &self,
        authority: &Coordinator,
        caller: ExecutionIdentity,
        scope: ExportScope,
        prepare: impl FnOnce() -> Result<S, E>,
        finish: impl FnOnce(&mut S) -> Result<(), E>,
        publish: impl FnOnce(&mut S) -> Result<T, E>,
    ) -> Result<T, OpenError<E>> {
        let target = self.target();
        if scope.vault != target.vault || scope.resource != target.resource {
            return Err(DocumentError::InvalidLocation.into());
        }
        authority
            .authorize_export(caller, target.session, scope)
            .map_err(DocumentError::Authority)?;
        let mut stage = prepare().map_err(OpenError::Delivery)?;
        stream_export(
            authority,
            &self.storage,
            &self.key,
            caller,
            ExportRequest {
                session: target.session,
                scope,
                directories: &self.endpoint.directories,
                byte_limit: usize::try_from(MAX_OBJECT_BYTES).unwrap_or(usize::MAX),
            },
            &mut stage,
        )?;
        finish(&mut stage).map_err(OpenError::Delivery)?;
        authority
            .deliver_export(caller, target.session, scope, || publish(&mut stage))
            .map_err(DocumentError::Authority)?
            .map_err(OpenError::Delivery)
    }

    pub fn dispatch<E>(
        &mut self,
        authority: &Coordinator,
        caller: ExecutionIdentity,
        frame: &[u8],
        send: impl FnOnce(&[u8]) -> Result<(), E>,
    ) -> Result<(), Error<E>> {
        let request = document::decode_request(frame).map_err(Error::Frame)?;
        self.dispatch_request(authority, caller, request, None, send)
    }

    #[cfg(any(windows, test))]
    pub(crate) fn dispatch_with_handoff<E>(
        &mut self,
        authority: &Coordinator,
        caller: ExecutionIdentity,
        frame: &[u8],
        deadline: Option<Instant>,
        submit: impl FnOnce(HandoffSubmission) -> Result<(), Failure>,
        send: impl FnOnce(&[u8]) -> Result<(), E>,
    ) -> Result<(), Error<E>> {
        let request = document::decode_request(frame).map_err(Error::Frame)?;
        let Command::Handoff(handoff) = request.command else {
            return self.dispatch_request(authority, caller, request, deadline, send);
        };
        let target = self.target();
        let outcome = (|| {
            if request.session != target.session {
                return Err(Failure::AccessDenied);
            }
            HandoffSubmission::authorize(authority, caller, target, handoff)?;
            let entry = self
                .versioned_adapter_entry(authority, caller, handoff.version)
                .map_err(failure)?;
            let Target::File { length, .. } = entry.target else {
                return Err(Failure::AccessDenied);
            };
            let submission = HandoffSubmission {
                caller,
                target,
                id: request.id,
                request: handoff,
                length,
            };
            submission
                .check_authority(authority)
                .and_then(|_| submit(submission))
                .map(|()| Success::HandoffSubmitted)
        })();
        respond(request.id, outcome, &mut Some(send))
    }

    #[cfg(windows)]
    pub(crate) fn dispatch_retention_change<E>(
        &mut self,
        authority: &Coordinator,
        caller: ExecutionIdentity,
        request: document::retention::Request,
        submit: impl FnOnce(RetentionSubmission) -> Result<document::retention::State, Refusal>,
        send: impl FnOnce(&[u8]) -> Result<(), E>,
    ) -> Result<(), Error<E>> {
        use document::retention::{Action, State};

        let source = self.target();
        let outcome = (|| {
            let permitted = match request.action {
                Action::Start { .. } => self.history_permissions.change_retention,
                Action::StartPurge { .. } => self.history_permissions.purge_history,
                Action::StartRestore { .. } => self.history_permissions.restore_collection,
                Action::Status(_) => self.history_permissions.any(),
            };
            if request.session != source.session
                || !permitted
                || authority
                    .deliver_document_metadata(caller, source, || ())
                    .is_err()
            {
                return Err(Refusal::Denied);
            }
            let mut retirement = None;
            let action = match request.action {
                Action::Start {
                    expected_revision,
                    minimum,
                } => {
                    let review = self
                        .storage
                        .review_history(&self.key)
                        .map_err(|_| Refusal::Unavailable)?
                        .ok_or(Refusal::Unavailable)?;
                    if review.rule.revision != expected_revision
                        || review.rule.minimum_revisions == minimum
                    {
                        return Ok(State::StaleReview);
                    }
                    RetentionAction::Start {
                        collection: self.key.identity(),
                        expected: review.rule,
                        minimum,
                    }
                }
                Action::StartPurge {
                    expected_revision,
                    oldest,
                    current,
                    retain_from,
                } => {
                    let review = match self.storage.review_history(&self.key) {
                        Ok(Some(review)) => review,
                        Err(sqlite::Error::CollectionBusy) => return Ok(State::Busy),
                        _ => return Err(Refusal::Unavailable),
                    };
                    if review.rule.revision != expected_revision
                        || (review.oldest.sequence, review.current.sequence) != (oldest, current)
                        || retain_from <= oldest
                        || retain_from > current
                        || review
                            .rule
                            .minimum_revisions
                            .is_none_or(|minimum| current - retain_from + 1 < minimum.get())
                    {
                        return Ok(State::StaleReview);
                    }
                    let retain_from = self
                        .storage
                        .head_at(&self.key, retain_from)
                        .map_err(|_| Refusal::Unavailable)?;
                    let lease = match self.storage.reserve_history_retirement() {
                        Ok(lease) => lease,
                        Err(sqlite::Error::CollectionBusy) => return Ok(State::Busy),
                        Err(_) => return Err(Refusal::Unavailable),
                    };
                    retirement = Some(lease);
                    RetentionAction::StartPurge {
                        collection: self.key.identity(),
                        review,
                        retain_from,
                    }
                }
                Action::StartRestore { current, retained } => {
                    let review = match self.storage.review_history(&self.key) {
                        Ok(Some(review)) => review,
                        Err(sqlite::Error::CollectionBusy) => return Ok(State::Busy),
                        _ => return Err(Refusal::Unavailable),
                    };
                    if current != review.current.sequence || retained < review.oldest.sequence {
                        return Ok(State::StaleReview);
                    }
                    let retained = match self.storage.head_at(&self.key, retained) {
                        Ok(head) => head,
                        Err(sqlite::Error::HistoryRetired) => return Ok(State::StaleReview),
                        _ => return Err(Refusal::Unavailable),
                    };
                    if retained.root == review.current.root {
                        return Ok(State::StaleReview);
                    }
                    RetentionAction::StartRestore {
                        collection: self.key.identity(),
                        current: review.current,
                        retained,
                    }
                }
                Action::Status(ticket) => RetentionAction::Status(ticket),
            };
            submit(RetentionSubmission {
                caller,
                source,
                id: request.id,
                action,
                retirement,
            })
        })();
        let mut send = Some(send);
        let mut deliver = |outcome| {
            let send = send
                .take()
                .ok_or(Error::Frame(document::Error::WrongResponse))?;
            let frame = document::retention::encode_reply(request.id, outcome);
            send(&frame).map_err(Error::Delivery)
        };
        match authority.deliver_document_metadata(caller, source, || deliver(outcome)) {
            Ok(reply) => reply,
            Err(_) => deliver(Err(Refusal::Denied)),
        }
    }

    fn dispatch_history_maintenance<E>(
        &self,
        authority: &Coordinator,
        caller: ExecutionIdentity,
        request: Request<'_>,
        send: impl FnOnce(&[u8]) -> Result<(), E>,
    ) -> Result<(), Error<E>> {
        let target = self.endpoint.target;
        let mut send = Some(send);
        if request.session != target.session
            || !self.history_permissions.any()
            || authority
                .deliver_document_metadata(caller, target, || ())
                .is_err()
        {
            return respond(request.id, Err(Failure::AccessDenied), &mut send);
        }
        let report = match self.storage.review_history(&self.key) {
            Ok(Some(review)) => Ok(Success::HistoryMaintenance(document::HistoryMaintenance {
                oldest: review.oldest.sequence,
                current: review.current.sequence,
                rule_revision: review.rule.revision,
                minimum_revisions: review.rule.minimum_revisions,
                permissions: self.history_permissions,
            })),
            _ => Err(Failure::Unavailable),
        };
        match authority
            .deliver_document_metadata(caller, target, || respond(request.id, report, &mut send))
        {
            Ok(reply) => reply,
            Err(_) => respond(request.id, Err(Failure::AccessDenied), &mut send),
        }
    }

    fn dispatch_request<E>(
        &mut self,
        authority: &Coordinator,
        caller: ExecutionIdentity,
        mut request: Request<'_>,
        deadline: Option<Instant>,
        send: impl FnOnce(&[u8]) -> Result<(), E>,
    ) -> Result<(), Error<E>> {
        if matches!(request.command, Command::Handoff(_)) {
            return respond(request.id, Err(Failure::AccessDenied), &mut Some(send));
        }
        if matches!(request.command, Command::HistoryMaintenance) {
            return self.dispatch_history_maintenance(authority, caller, request, send);
        }
        if matches!(request.command, Command::History { .. }) {
            return self.dispatch_history(authority, caller, request, send);
        }
        if matches!(request.command, Command::RemovedHistory { .. }) {
            return self.dispatch_removed_history(authority, caller, request, send);
        }
        match &mut request.command {
            Command::Open { limit } => {
                *limit = (*limit).min(u32::try_from(self.transfer_limit).unwrap_or(u32::MAX))
            }
            Command::Save { expected, bytes } if bytes.len() as u64 > self.transfer_limit => {
                let allowed = request.session == self.endpoint.target.session
                    && authority
                        .authorize_edit_version(caller, self.endpoint.target, *expected)
                        .is_ok();
                let failure = if allowed {
                    Failure::TooLarge
                } else {
                    Failure::AccessDenied
                };
                return respond(request.id, Err(failure), &mut Some(send));
            }
            _ => {}
        }
        if matches!(
            request.command,
            Command::Location
                | Command::Details
                | Command::DetailsActions
                | Command::StorageUsage
                | Command::Open { .. }
                | Command::Save { .. }
        ) {
            let details_actions = matches!(request.command, Command::DetailsActions);
            let delete_offer = self.endpoint.dispatch_request(
                authority,
                &mut self.storage,
                &self.key,
                caller,
                request,
                send,
            )?;
            #[cfg(any(windows, test))]
            if details_actions {
                self.file_actions
                    .get_or_insert_with(Box::default)
                    .delete_offer = delete_offer;
            }
            #[cfg(not(any(windows, test)))]
            let _ = (details_actions, delete_offer);
            return Ok(());
        }
        if matches!(
            request.command,
            Command::BeginOpen { .. } | Command::ReadOpen { .. }
        ) {
            return self.read_snapshot(authority, caller, request, deadline, send);
        }
        let id = request.id;
        let edit_authority = || match request.command {
            Command::BeginSave { expected, .. } => {
                authority.authorize_edit_version(caller, self.endpoint.target, expected)
            }
            _ => authority.authorize_edit(caller, self.endpoint.target),
        };
        let outcome = if request.session != self.endpoint.target.session {
            Err(Failure::AccessDenied)
        } else if edit_authority().is_err() {
            self.transfer.clear_for(caller);
            Err(Failure::AccessDenied)
        } else if matches!(request.command, Command::BeginSave { length, .. } if u64::from(length) > self.transfer_limit)
        {
            Err(Failure::TooLarge)
        } else {
            #[cfg(windows)]
            let directory = self.transfer_directory.as_deref();
            #[cfg(not(windows))]
            let directory = None;
            self.transfer.handle(
                caller,
                self.endpoint.target,
                request,
                directory,
                |expected, length, bytes| {
                    let result = save_existing_before(
                        authority,
                        &mut self.storage,
                        &self.key,
                        caller,
                        EditRequest {
                            target: self.endpoint.target,
                            directories: &self.endpoint.directories,
                            expected_version: expected,
                            length,
                        },
                        bytes,
                        deadline,
                    );
                    if result.is_ok() {
                        authority.report_save_pause(caller, self.endpoint.target, None);
                    }
                    result.map(|saved| saved.version).map_err(save_failure)
                },
            )
        };
        if let Err(failure) = outcome {
            record_save_failure(authority, caller, self.endpoint.target, failure);
        }
        respond(id, outcome, &mut Some(send))
    }
}

#[cfg(windows)]
pub(crate) fn private_encrypted_stage(
    directory: &std::path::Path,
) -> io::Result<crate::ipc::windows::EncryptedAdapterStage> {
    use crate::ipc::windows::{EncryptedAdapterStage, ImportSourceError};

    EncryptedAdapterStage::create(directory).map_err(|error| match error {
        ImportSourceError::Io(error) => error,
        _ => io::Error::new(
            io::ErrorKind::PermissionDenied,
            "unverified encrypted adapter stage",
        ),
    })
}

#[derive(Debug)]
pub enum Error<E> {
    Frame(document::Error),
    Delivery(E),
}

impl Endpoint {
    /// Bind the opaque file and route selected by the trusted broker.
    pub fn new(target: DocumentTarget, directories: Vec<[u8; 16]>) -> Self {
        Self {
            target,
            directories,
            metadata_owner: false,
        }
    }

    /// For opens the callback writes the bounded plaintext response under
    /// current view authority. It must send immediately and must not block,
    /// enqueue plaintext for retry, or re-enter the coordinator.
    pub fn dispatch<E>(
        &self,
        authority: &Coordinator,
        storage: &mut sqlite::Store,
        key: &CollectionKey,
        caller: ExecutionIdentity,
        frame: &[u8],
        send: impl FnOnce(&[u8]) -> Result<(), E>,
    ) -> Result<(), Error<E>> {
        let request = document::decode_request(frame).map_err(Error::Frame)?;
        self.dispatch_request(authority, storage, key, caller, request, send)
            .map(drop)
    }

    fn dispatch_request<E>(
        &self,
        authority: &Coordinator,
        storage: &mut sqlite::Store,
        key: &CollectionKey,
        caller: ExecutionIdentity,
        request: Request<'_>,
        send: impl FnOnce(&[u8]) -> Result<(), E>,
    ) -> Result<Option<VersionId>, Error<E>> {
        let mut send = Some(send);
        if request.session != self.target.session {
            return respond(request.id, Err(Failure::AccessDenied), &mut send).map(|()| None);
        }

        match request.command {
            Command::StorageUsage => {
                let granted = || {
                    authority.deliver_metadata_action(
                        caller,
                        self.target,
                        Operation::ManagePolicy,
                        |granted| granted,
                    )
                };
                if !self.metadata_owner || granted() != Ok(true) {
                    return respond(request.id, Err(Failure::AccessDenied), &mut send)
                        .map(|()| None);
                }
                let usage = match storage.quota_usage() {
                    Ok(usage) => usage,
                    Err(_) => {
                        return respond(request.id, Err(Failure::Unavailable), &mut send)
                            .map(|()| None);
                    }
                };
                let budget = |limit: sqlite::Budget| document::StorageBudget {
                    used: limit.used,
                    limit: limit.limit,
                };
                let data = document::StorageUsage {
                    objects: budget(usage.objects),
                    manifests: budget(usage.manifests),
                    commits: budget(usage.commits),
                };
                let result = authority.deliver_metadata_action(
                    caller,
                    self.target,
                    Operation::ManagePolicy,
                    |granted| {
                        let outcome = granted
                            .then_some(Success::StorageUsage(data))
                            .ok_or(Failure::AccessDenied);
                        respond(request.id, outcome, &mut send)
                    },
                );
                match result {
                    Ok(reply) => reply,
                    Err(_) => respond(request.id, Err(Failure::AccessDenied), &mut send),
                }
                .map(|()| None)
            }
            Command::Location | Command::Details | Command::DetailsActions => {
                let location = (|| {
                    let approved = authority
                        .location_version(caller, self.target)
                        .map_err(DocumentError::Authority)?;
                    let location =
                        super::locate_file(storage, key, self.target, &self.directories)?;
                    let entry = &location.entries[location.file];
                    let vault_core::storage::manifest::Target::File {
                        version, length, ..
                    } = entry.target
                    else {
                        return Err(DocumentError::MissingDocument);
                    };
                    if approved.is_some_and(|approved| approved != version) {
                        return Err(DocumentError::StaleVersion);
                    }
                    Ok((location, version, length))
                })();
                let (location, version, length) = match location {
                    Ok(value) => value,
                    Err(error) => {
                        return respond(request.id, Err(failure(error)), &mut send).map(|()| None);
                    }
                };
                let mut components = location
                    .parents
                    .iter()
                    .map(|ancestor| ancestor.entries[ancestor.child_index].name.as_str())
                    .collect::<Vec<_>>();
                components.push(location.entries[location.file].name.as_str());
                let offer_delete =
                    self.metadata_owner && matches!(request.command, Command::DetailsActions);
                match authority.deliver_location(
                    caller,
                    self.target,
                    version,
                    offer_delete,
                    |can_delete| {
                        let outcome = if matches!(
                            request.command,
                            Command::Details | Command::DetailsActions
                        ) {
                            Success::Described {
                                version,
                                length,
                                components,
                                can_delete,
                            }
                        } else {
                            Success::Located {
                                version,
                                components,
                            }
                        };
                        respond(request.id, Ok(outcome), &mut send)
                            .map(|()| can_delete.then_some(version))
                    },
                ) {
                    Ok(result) => result,
                    Err(_) => {
                        respond(request.id, Err(Failure::AccessDenied), &mut send).map(|()| None)
                    }
                }
            }
            Command::Open { limit } => {
                let editable = authority.authorize_edit(caller, self.target).is_ok();
                let view = ViewRequest {
                    target: self.target,
                    directories: &self.directories,
                    byte_limit: limit as usize,
                };
                match open_current(authority, storage, key, caller, view, |opened| {
                    respond(
                        request.id,
                        Ok(Success::Opened {
                            version: opened.version,
                            editable,
                            name: opened.name,
                            bytes: opened.bytes,
                        }),
                        &mut send,
                    )
                }) {
                    Ok(()) => Ok(None),
                    Err(OpenError::Document(error)) => {
                        error.revoke_on_open_failure(authority, self.target);
                        respond(request.id, Err(failure(error)), &mut send).map(|()| None)
                    }
                    Err(OpenError::Delivery(error)) => Err(error),
                }
            }
            Command::Save { expected, bytes } => {
                let edit = EditRequest {
                    target: self.target,
                    directories: &self.directories,
                    expected_version: expected,
                    length: bytes.len() as u64,
                };
                let result = save_existing(authority, storage, key, caller, edit, bytes);
                let outcome =
                    report_save_result(authority, caller, self.target, result).map(|saved| {
                        Success::Saved {
                            version: saved.version,
                        }
                    });
                respond(request.id, outcome, &mut send).map(|()| None)
            }
            _ => respond(request.id, Err(Failure::InvalidTransfer), &mut send).map(|()| None),
        }
    }
}

fn respond<E>(
    id: RequestId,
    outcome: Result<Success<'_>, Failure>,
    send: &mut Option<impl FnOnce(&[u8]) -> Result<(), E>>,
) -> Result<(), Error<E>> {
    let mut output = Zeroizing::new(vec![0; document::response_capacity(&outcome)]);
    let length =
        document::encode_response(&Response { id, outcome }, &mut output).map_err(Error::Frame)?;
    let send = send
        .take()
        .ok_or(Error::Frame(document::Error::WrongResponse))?;
    send(&output[..length]).map_err(Error::Delivery)
}

fn report_save_result(
    authority: &Coordinator,
    caller: ExecutionIdentity,
    target: DocumentTarget,
    result: Result<SavedVersion, DocumentError>,
) -> Result<SavedVersion, Failure> {
    update_save_status(authority, caller, target, &result);
    result.map_err(save_failure)
}

fn update_save_status(
    authority: &Coordinator,
    caller: ExecutionIdentity,
    target: DocumentTarget,
    result: &Result<SavedVersion, DocumentError>,
) {
    match result {
        Ok(_) => authority.report_save_pause(caller, target, None),
        Err(DocumentError::SaveBusy) => {
            record_save_failure(authority, caller, target, Failure::SaveBusy);
        }
        Err(DocumentError::Storage(error)) => {
            if let Some(failure) = save_storage_failure(error) {
                record_save_failure(authority, caller, target, failure);
            }
        }
        Err(_) => {}
    }
}

fn record_save_failure(
    authority: &Coordinator,
    caller: ExecutionIdentity,
    target: DocumentTarget,
    failure: Failure,
) {
    let pause = match failure {
        Failure::SaveDiskFull | Failure::SaveQuotaExhausted => Some(SavePause::Capacity),
        Failure::SaveBlockedByProtection => Some(SavePause::EndpointProtection),
        Failure::SaveBusy => Some(SavePause::VaultBusy),
        _ => return,
    };
    authority.report_save_pause(caller, target, pause);
}

fn save_failure(error: DocumentError) -> Failure {
    if let DocumentError::Storage(cause) = &error
        && let Some(failure) = save_storage_failure(cause)
    {
        return failure;
    }
    failure(error)
}

fn save_storage_failure(error: &sqlite::Error) -> Option<Failure> {
    use vault_core::storage::object;

    match error {
        sqlite::Error::QuotaExceeded(_) => Some(Failure::SaveQuotaExhausted),
        sqlite::Error::DurabilityUnknown(_) => Some(Failure::SaveOutcomeUnknown),
        cause if super::disk_full(cause) => Some(Failure::SaveDiskFull),
        sqlite::Error::Io(cause) | sqlite::Error::Object(object::Error::Io(cause))
            if super::blocked_by_protection(cause) =>
        {
            Some(Failure::SaveBlockedByProtection)
        }
        _ => None,
    }
}

fn failure(error: DocumentError) -> Failure {
    match error {
        DocumentError::Authority(_) | DocumentError::WrongVault => Failure::AccessDenied,
        DocumentError::StaleVersion | DocumentError::Storage(sqlite::Error::Conflict) => {
            Failure::StaleVersion
        }
        DocumentError::TooLarge => Failure::TooLarge,
        DocumentError::SaveBusy => Failure::SaveBusy,
        DocumentError::Storage(sqlite::Error::DurabilityUnknown(_)) => Failure::SaveOutcomeUnknown,
        _ => Failure::Unavailable,
    }
}
