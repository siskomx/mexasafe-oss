//! Service-side access to current and edited document versions. Clients address
//! opaque resources and never receive a storage handle or collection key.

use std::{
    io::{self, Read, Write},
    time::Instant,
};

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;
#[cfg(any(windows, test))]
pub mod approval;
mod collection_directory;
mod commit_gate;
pub use commit_gate::HeldCollectionChange;
pub mod delete;
pub mod endpoint;
pub mod folder;
pub(crate) mod import;
pub mod migration;
#[cfg(any(
    test,
    all(windows, feature = "winfsp-pilot", mexasafe_native_workspace)
))]
pub(crate) mod protected_folder;
pub mod provision;
pub mod restore;
pub(crate) mod shared;

use vault_core::storage::{
    envelope::CollectionKey,
    manifest::{Entry, LastWriteTime, ManifestId, Target},
    object::VersionId,
    sqlite::{self, Head, Store, VersionWrite},
};
use vault_protocol::{ResourceId, VaultId};

use crate::{
    coordinator::{
        self, Coordinator, DocumentTarget, EditTarget, ExportScope, FolderMetadataTarget,
        PublishError,
    },
    sessions::ExecutionIdentity,
};

pub(crate) const MAX_DIRECTORY_DEPTH: usize = vault_protocol::document::MAX_LOCATION_COMPONENTS - 1;
const MAX_BUFFERED_VIEW: usize = vault_protocol::document::MAX_OPEN_BYTES as usize;

pub struct EditRequest<'a> {
    pub target: EditTarget,
    /// Opaque child directory IDs from the service's browsing result. The
    /// service walks these from the current authenticated root.
    pub directories: &'a [[u8; 16]],
    pub expected_version: VersionId,
    pub length: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SavedVersion {
    pub head: Head,
    pub version: VersionId,
}

#[derive(Debug)]
pub enum DocumentError {
    Authority(coordinator::Error),
    Storage(sqlite::Error),
    Entropy(getrandom::Error),
    WrongVault,
    InvalidLocation,
    MissingDocument,
    StaleVersion,
    CheckpointUnavailable,
    SaveBusy,
    BulkReviewRequired(Box<HeldCollectionChange>),
    TooLarge,
    InvalidLength,
    ContentMismatch,
    NameOccupied,
    DirectoryNotEmpty,
    FolderFull,
}

impl From<sqlite::Error> for DocumentError {
    fn from(value: sqlite::Error) -> Self {
        Self::Storage(value)
    }
}

fn disk_full(error: &sqlite::Error) -> bool {
    use vault_core::storage::object;

    let is_sqlite_full =
        |error: &rusqlite::Error| error.sqlite_error_code() == Some(rusqlite::ErrorCode::DiskFull);
    match error {
        sqlite::Error::Sqlite(error) => is_sqlite_full(error),
        sqlite::Error::Io(error) | sqlite::Error::Object(object::Error::Io(error)) => {
            error.kind() == io::ErrorKind::StorageFull
                || error
                    .get_ref()
                    .and_then(|cause| cause.downcast_ref::<rusqlite::Error>())
                    .is_some_and(is_sqlite_full)
        }
        _ => false,
    }
}

fn blocked_by_protection(error: &io::Error) -> bool {
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::{ERROR_VIRUS_DELETED, ERROR_VIRUS_INFECTED};

        error.raw_os_error().is_some_and(|code| {
            code == ERROR_VIRUS_INFECTED as i32 || code == ERROR_VIRUS_DELETED as i32
        })
    }
    #[cfg(not(windows))]
    {
        let _ = error;
        false
    }
}

impl DocumentError {
    pub(crate) fn integrity_failed(&self) -> bool {
        use vault_core::storage::{envelope, manifest, object};
        matches!(
            self,
            Self::Storage(
                sqlite::Error::InvalidRecord
                    | sqlite::Error::MissingDependency
                    | sqlite::Error::Object(
                        object::Error::InvalidHeader
                            | object::Error::InvalidLength
                            | object::Error::Authentication
                    )
                    | sqlite::Error::Manifest(
                        manifest::Error::Authentication
                            | manifest::Error::InvalidEncoding
                            | manifest::Error::InvalidName
                            | manifest::Error::InvalidOrder
                            | manifest::Error::LimitExceeded
                    )
                    | sqlite::Error::Envelope(
                        envelope::Error::InvalidEnvelope | envelope::Error::Authentication
                    )
            )
        )
    }

    #[cfg(windows)]
    pub(crate) fn storage_full(&self) -> bool {
        matches!(self, Self::Storage(error) if disk_full(error))
    }

    pub(crate) fn revoke_on_integrity_failure(
        &self,
        authority: &Coordinator,
        target: DocumentTarget,
    ) {
        if self.integrity_failed() {
            let _ = authority.revoke(
                target.session,
                crate::sessions::RevokeReason::DocumentIntegrityFailed,
            );
        }
    }

    pub(crate) fn revoke_on_open_failure(&self, authority: &Coordinator, target: DocumentTarget) {
        if matches!(self, Self::StaleVersion) {
            let _ = authority.revoke_stale_open(target.session);
        } else {
            self.revoke_on_integrity_failure(authority, target);
        }
    }
}

pub type SaveError = DocumentError;

#[derive(Debug)]
pub enum OpenError<E> {
    Document(DocumentError),
    Delivery(E),
}

impl<E> From<DocumentError> for OpenError<E> {
    fn from(value: DocumentError) -> Self {
        Self::Document(value)
    }
}

pub struct ViewRequest<'a> {
    pub target: DocumentTarget,
    pub directories: &'a [[u8; 16]],
    /// The transport's maximum plaintext capacity for this request.
    pub byte_limit: usize,
}

pub struct DocumentView<'a> {
    pub head: Head,
    pub version: VersionId,
    pub name: &'a str,
    pub bytes: &'a [u8],
}

pub struct FolderMetadata<'a> {
    pub head: Head,
    pub components: &'a [&'a str],
    pub files: &'a [FolderFile<'a>],
    pub children: &'a [&'a str],
    child_directories: &'a [[u8; 16]],
}

impl FolderMetadata<'_> {
    fn child_directory(&self, name: &str) -> Option<[u8; 16]> {
        self.children
            .iter()
            .position(|child| *child == name)
            .map(|index| self.child_directories[index])
    }
}

pub struct FolderFile<'a> {
    pub resource: vault_protocol::ResourceId,
    pub name: &'a str,
    pub version: VersionId,
    pub length: u64,
    pub created_at: Option<std::num::NonZeroU64>,
}

/// Resolve the broker's authenticated directory route to one immutable
/// manifest snapshot. Deliver only when all approved resources occur once in
/// that directory and the same worker still holds authority for the batch.
/// The callback must deliver immediately without re-entering the coordinator.
pub fn browse_folder<T>(
    authority: &Coordinator,
    store: &Store,
    key: &CollectionKey,
    caller: ExecutionIdentity,
    target: FolderMetadataTarget<'_>,
    directories: &[[u8; 16]],
    deliver: impl FnOnce(FolderMetadata<'_>) -> T,
) -> Result<T, DocumentError> {
    browse_folder_with_grants(
        authority,
        store,
        key,
        caller,
        target,
        directories,
        |metadata, _| {
            if metadata.files.len() != target.resources.len() {
                return Err(DocumentError::MissingDocument);
            }
            Ok(deliver(metadata))
        },
    )?
}

/// The restricted folder window can refresh a named route after one of its
/// approved resources becomes absent. Grants still cover the original batch,
/// and every delivered row comes from the current authenticated snapshot.
fn browse_folder_with_grants<T>(
    authority: &Coordinator,
    store: &Store,
    key: &CollectionKey,
    caller: ExecutionIdentity,
    target: FolderMetadataTarget<'_>,
    directories: &[[u8; 16]],
    deliver: impl FnOnce(FolderMetadata<'_>, &[vault_core::policy::Grant]) -> T,
) -> Result<T, DocumentError> {
    authority
        .deliver_folder_metadata(caller, target, || ())
        .map_err(DocumentError::Authority)?;
    inspect_folder(store, key, target, directories, |metadata| {
        authority
            .deliver_folder_metadata_with_grants(caller, target, |grants| deliver(metadata, grants))
            .map_err(DocumentError::Authority)
    })?
}

fn inspect_folder<T>(
    store: &Store,
    key: &CollectionKey,
    target: FolderMetadataTarget<'_>,
    directories: &[[u8; 16]],
    inspect: impl FnOnce(FolderMetadata<'_>) -> T,
) -> Result<T, DocumentError> {
    if key.identity().vault != target.vault {
        return Err(DocumentError::WrongVault);
    }
    if directories.len() > MAX_DIRECTORY_DEPTH {
        return Err(DocumentError::InvalidLocation);
    }
    let head = store.head(key)?.ok_or(DocumentError::MissingDocument)?;
    let (parents, _, entries) = walk(store, key, head.root, directories)?;
    let mut found = vec![false; target.resources.len()];
    let mut files = Vec::with_capacity(target.resources.len());
    let mut children = Vec::new();
    let mut child_directories = Vec::new();
    for entry in &entries {
        if let Target::Directory(child) = entry.target {
            children.push(entry.name.as_str());
            child_directories.push(child.directory);
            continue;
        }
        let Target::File {
            object,
            version,
            length,
            created_at,
            ..
        } = entry.target
        else {
            continue;
        };
        let Ok(position) = target
            .resources
            .binary_search_by_key(&object.0, |resource| resource.0)
        else {
            continue;
        };
        if std::mem::replace(&mut found[position], true) {
            return Err(DocumentError::InvalidLocation);
        }
        files.push(FolderFile {
            resource: object,
            name: entry.name.as_str(),
            version,
            length,
            created_at,
        });
    }
    let components: Vec<_> = parents
        .iter()
        .map(|parent| parent.entries[parent.child_index].name.as_str())
        .collect();
    Ok(inspect(FolderMetadata {
        head,
        components: &components,
        files: &files,
        children: &children,
        child_directories: &child_directories,
    }))
}

struct VerifiedDocument {
    head: Head,
    version: VersionId,
    name: Zeroizing<String>,
    bytes: Zeroizing<Vec<u8>>,
}

/// Authenticate the complete file in bounded service memory before making any
/// plaintext visible to the delivery callback. The callback must copy or send
/// only to the verified caller, without blocking or re-entering authority.
pub fn open_current<T, E>(
    authority: &Coordinator,
    store: &Store,
    key: &CollectionKey,
    caller: ExecutionIdentity,
    request: ViewRequest<'_>,
    deliver: impl FnOnce(DocumentView<'_>) -> Result<T, E>,
) -> Result<T, OpenError<E>> {
    let document = read_current(authority, store, key, caller, &request)?;
    let view = DocumentView {
        head: document.head,
        version: document.version,
        name: &document.name,
        bytes: &document.bytes,
    };
    authority
        .deliver_document(caller, request.target, document.version, true, || {
            deliver(view)
        })
        .map_err(DocumentError::Authority)?
        .map_err(OpenError::Delivery)
}

fn read_current(
    authority: &Coordinator,
    store: &Store,
    key: &CollectionKey,
    caller: ExecutionIdentity,
    request: &ViewRequest<'_>,
) -> Result<VerifiedDocument, DocumentError> {
    let expected = authority
        .document_version(caller, request.target)
        .map_err(DocumentError::Authority)?;
    read_document(store, key, request, expected, &|| {
        authority.authorize_view(caller, request.target)
    })
}

pub struct ExportRequest<'a> {
    pub session: vault_protocol::SessionId,
    pub scope: ExportScope,
    pub directories: &'a [[u8; 16]],
    pub byte_limit: usize,
}

/// Authenticate the approved version before exposing any bytes to the
/// broker-owned destination. The callback must deliver immediately without
/// blocking or re-entering authority. A delivery attempt consumes the grant.
pub fn export_current<T, E>(
    authority: &Coordinator,
    store: &Store,
    key: &CollectionKey,
    caller: ExecutionIdentity,
    request: ExportRequest<'_>,
    deliver: impl FnOnce(&[u8]) -> Result<T, E>,
) -> Result<T, OpenError<E>> {
    let document = read_export(authority, store, key, caller, &request)?;
    authority
        .deliver_export(caller, request.session, request.scope, || {
            deliver(&document.bytes)
        })
        .map_err(DocumentError::Authority)?
        .map_err(OpenError::Delivery)
}

fn stream_export(
    authority: &Coordinator,
    store: &Store,
    key: &CollectionKey,
    caller: ExecutionIdentity,
    request: ExportRequest<'_>,
    output: impl Write,
) -> Result<(), DocumentError> {
    let ExportRequest {
        session,
        scope,
        directories,
        byte_limit,
    } = request;
    let authorize = || authority.authorize_export(caller, session, scope);
    authorize().map_err(DocumentError::Authority)?;
    let target = DocumentTarget {
        session,
        vault: scope.vault,
        resource: scope.resource,
    };
    let location = locate_file(store, key, target, directories)?;
    let entry = &location.entries[location.file];
    let Target::File {
        version, length, ..
    } = entry.target
    else {
        return Err(DocumentError::MissingDocument);
    };
    if version != scope.version {
        return Err(DocumentError::StaleVersion);
    }
    if length > byte_limit as u64 {
        return Err(DocumentError::TooLarge);
    }
    read_guarded(store, key, &entry.target, length, &authorize, output)?;
    Ok(())
}

fn read_export(
    authority: &Coordinator,
    store: &Store,
    key: &CollectionKey,
    caller: ExecutionIdentity,
    request: &ExportRequest<'_>,
) -> Result<VerifiedDocument, DocumentError> {
    let ExportRequest {
        session,
        scope,
        directories,
        byte_limit,
    } = *request;
    let view = ViewRequest {
        target: DocumentTarget {
            session,
            vault: scope.vault,
            resource: scope.resource,
        },
        directories,
        byte_limit,
    };
    read_document(store, key, &view, Some(scope.version), &|| {
        authority.authorize_export(caller, session, scope)
    })
}

fn read_document(
    store: &Store,
    key: &CollectionKey,
    request: &ViewRequest<'_>,
    expected_version: Option<VersionId>,
    authorize: &dyn Fn() -> Result<(), coordinator::Error>,
) -> Result<VerifiedDocument, DocumentError> {
    authorize().map_err(DocumentError::Authority)?;
    let location = locate_file(store, key, request.target, request.directories)?;
    let entry = &location.entries[location.file];
    let Target::File {
        version, length, ..
    } = entry.target
    else {
        return Err(DocumentError::MissingDocument);
    };
    if expected_version.is_some_and(|expected| expected != version) {
        return Err(DocumentError::StaleVersion);
    }
    let bound = request.byte_limit.min(MAX_BUFFERED_VIEW);
    let length = usize::try_from(length).map_err(|_| DocumentError::TooLarge)?;
    if length > bound {
        return Err(DocumentError::TooLarge);
    }
    let mut bytes = Zeroizing::new(Vec::with_capacity(length));
    read_guarded(
        store,
        key,
        &entry.target,
        length as u64,
        authorize,
        &mut *bytes,
    )?;
    Ok(VerifiedDocument {
        head: location.head,
        version,
        name: Zeroizing::new(entry.name.as_str().to_owned()),
        bytes,
    })
}

fn read_guarded(
    store: &Store,
    key: &CollectionKey,
    target: &Target,
    length: u64,
    authorize: &dyn Fn() -> Result<(), coordinator::Error>,
    writer: impl Write,
) -> Result<(), DocumentError> {
    let mut output = GuardedOutput {
        authorize,
        remaining: length,
        writer,
        denied: None,
    };
    let verified = store.read_object(key, target, &mut output);
    if let Some(error) = output.denied {
        return Err(DocumentError::Authority(error));
    }
    verified.map_err(DocumentError::Storage)?;
    if output.remaining != 0 {
        return Err(DocumentError::InvalidLength);
    }
    Ok(())
}

struct GuardedOutput<'a, W> {
    authorize: &'a dyn Fn() -> Result<(), coordinator::Error>,
    remaining: u64,
    writer: W,
    denied: Option<coordinator::Error>,
}

impl<W: Write> Write for GuardedOutput<'_, W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if let Err(error) = (self.authorize)() {
            self.denied = Some(error);
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        if bytes.len() as u64 > self.remaining {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let written = self.writer.write(bytes)?;
        if written > bytes.len() {
            return Err(io::ErrorKind::InvalidData.into());
        }
        self.remaining -= written as u64;
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct Ancestor {
    id: ManifestId,
    entries: Vec<Entry>,
    child_index: usize,
}

/// Accept an existing-document edit from the service's verified execution.
/// The service supplies the collection key held for that session and streams
/// a bounded document. Stage outside the authority lock and publish only
/// after rechecking current authority and the prepared store checkpoint.
pub fn save_existing(
    authority: &Coordinator,
    store: &mut Store,
    key: &CollectionKey,
    caller: ExecutionIdentity,
    request: EditRequest<'_>,
    plaintext: impl Read,
) -> Result<SavedVersion, SaveError> {
    save_existing_before(authority, store, key, caller, request, plaintext, None)
}

pub(crate) fn save_existing_before(
    authority: &Coordinator,
    store: &mut Store,
    key: &CollectionKey,
    caller: ExecutionIdentity,
    request: EditRequest<'_>,
    plaintext: impl Read,
    deadline: Option<Instant>,
) -> Result<SavedVersion, SaveError> {
    save_existing_checked(authority, store, key, caller, request, plaintext, &|| {
        require_save_time(deadline)
    })
}

pub(crate) fn save_existing_checked(
    authority: &Coordinator,
    store: &mut Store,
    key: &CollectionKey,
    caller: ExecutionIdentity,
    request: EditRequest<'_>,
    mut plaintext: impl Read,
    check: &dyn Fn() -> io::Result<()>,
) -> Result<SavedVersion, SaveError> {
    save_existing_for(
        authority,
        store,
        key,
        caller,
        request,
        SaveInputs::primary(&mut plaintext),
        check,
        SaveScope::Local,
    )
}

struct SaveInputs<'a, 'b, 'c> {
    primary: Option<&'a mut dyn Read>,
    primary_last_write_time: Option<LastWriteTime>,
    additions: &'b mut [WorkspaceCompanion<'c>],
    directories: &'b [WorkspaceDirectory<'c>],
    gate: Option<&'b mut commit_gate::CommitGate>,
    workspace_checkpoint: Option<sqlite::EditCheckpoint>,
}

impl<'a> SaveInputs<'a, '_, '_> {
    fn primary(source: &'a mut dyn Read) -> Self {
        Self {
            primary: Some(source),
            primary_last_write_time: None,
            additions: &mut [],
            directories: &[],
            gate: None,
            workspace_checkpoint: None,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct WorkspaceCompanionVersion {
    resource: ResourceId,
    version: VersionId,
    directory: [u8; 16],
    #[cfg(all(windows, feature = "winfsp-pilot", mexasafe_native_workspace))]
    created_at: Option<std::num::NonZeroU64>,
}

struct WorkspaceCompanion<'a> {
    version: Option<WorkspaceCompanionVersion>,
    name: &'a str,
    previous_parent: &'a str,
    expected_directory: Option<[u8; 16]>,
    length: u64,
    source: Option<&'a mut dyn Read>,
    last_write_time: Option<LastWriteTime>,
}

struct WorkspaceDirectory<'a> {
    path: &'a str,
    parent: [u8; 16],
    directory: [u8; 16],
    remove: bool,
}

#[derive(Clone, Copy)]
enum SaveScope {
    Local,
    #[cfg(windows)]
    Hosted(coordinator::HostedEdit),
}

impl SaveScope {
    fn authorize(
        self,
        authority: &Coordinator,
        caller: ExecutionIdentity,
        target: EditTarget,
        base: VersionId,
    ) -> Result<(), coordinator::Error> {
        match self {
            Self::Local => authority.authorize_edit_version(caller, target, base),
            #[cfg(windows)]
            Self::Hosted(permit) if permit.base() == base => {
                permit.authorize(authority, caller, target)
            }
            #[cfg(windows)]
            Self::Hosted(_) => Err(coordinator::Error::Denied(
                crate::sessions::Denied::OutOfScope,
            )),
        }
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "the commit boundary revalidates caller and revision alongside input"
)]
fn save_existing_for(
    authority: &Coordinator,
    store: &mut Store,
    key: &CollectionKey,
    caller: ExecutionIdentity,
    request: EditRequest<'_>,
    mut inputs: SaveInputs<'_, '_, '_>,
    check: &dyn Fn() -> io::Result<()>,
    scope: SaveScope,
) -> Result<SavedVersion, SaveError> {
    let changes_time = inputs.primary_last_write_time.is_some()
        || inputs
            .additions
            .iter()
            .any(|addition| addition.last_write_time.is_some());
    let changes_collection =
        changes_time || !inputs.additions.is_empty() || !inputs.directories.is_empty();
    if (inputs.primary.is_none() && !changes_collection)
        || (changes_collection && !matches!(scope, SaveScope::Local))
        || ((changes_time || !inputs.directories.is_empty()) && inputs.gate.is_none())
        || inputs.workspace_checkpoint.is_some_and(|checkpoint| {
            !matches!(scope, SaveScope::Local)
                || inputs.gate.is_none()
                || checkpoint.base != request.expected_version
        })
    {
        return Err(SaveError::InvalidLocation);
    }
    let held = inputs
        .gate
        .as_deref()
        .and_then(commit_gate::CommitGate::pending);
    if let Some(held) = held {
        match authority.require_collection_save_approval(
            caller,
            request.target,
            request.expected_version,
            held,
        ) {
            Ok(()) => {}
            Err(coordinator::Error::Denied(crate::sessions::Denied::OutOfScope)) => {
                return Err(SaveError::BulkReviewRequired(Box::new(held)));
            }
            Err(error) => return Err(SaveError::Authority(error)),
        }
    }
    scope
        .authorize(authority, caller, request.target, request.expected_version)
        .map_err(SaveError::Authority)?;
    check().map_err(sqlite::Error::Io)?;
    if key.identity().vault != request.target.vault {
        return Err(SaveError::WrongVault);
    }
    // Read the current file route after acquiring the vault write transaction.
    // A prior save to a sibling can change the root without changing this file.
    let write = store.begin_version_write().map_err(|error| match error {
        sqlite::Error::Sqlite(cause)
            if matches!(
                cause.sqlite_error_code(),
                Some(rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked)
            ) =>
        {
            SaveError::SaveBusy
        }
        error => SaveError::Storage(error),
    })?;
    let Location {
        head: expected,
        parents,
        leaf,
        mut entries,
        file,
    } = locate_in_current_root(
        request.target.resource,
        request.directories,
        || write.head(key),
        |id| write.read_directory(key, id),
    )?;
    let Target::File { version, .. } = entries[file].target else {
        return Err(SaveError::MissingDocument);
    };
    if version != request.expected_version {
        drop(write);
        if matches!(scope, SaveScope::Local) {
            let _ = authority.revoke_stale_save(caller, request.target, request.expected_version);
        }
        return Err(SaveError::StaleVersion);
    }

    if matches!(scope, SaveScope::Local) && inputs.primary.is_some() {
        write.clear_edit_checkpoint(
            key,
            sqlite::EditCheckpointScope {
                principal: caller.principal,
                resource: request.target.resource,
            },
            request.expected_version,
        )?;
    }

    let capture_content = |target: &Target| {
        let mut denied = None;
        let probe = commit_gate::ContentProbe::capture(&write, key, target, || {
            if let Err(error) =
                scope.authorize(authority, caller, request.target, request.expected_version)
            {
                denied = Some(error);
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            check()
        });
        if let Some(error) = denied {
            return Err(SaveError::Authority(error));
        }
        probe.map_err(SaveError::Storage)
    };
    let stage = |resource,
                 version,
                 length,
                 source: &mut dyn Read,
                 probe: Option<&mut commit_gate::ContentProbe>| {
        let mut input = GuardedInput {
            authority,
            caller,
            target: request.target,
            base: request.expected_version,
            scope,
            source,
            denied: None,
            check,
            probe,
        };
        let staged = write.stage_object(key, resource, version, length, &mut input);
        if let Some(error) = input.denied {
            return Err(SaveError::Authority(error));
        }
        staged.map_err(SaveError::Storage)
    };
    let mut file_changes = Vec::new();
    let mut fingerprint = inputs
        .gate
        .is_some()
        .then(|| commit_gate::CandidateFingerprint::new(key.identity(), expected, &request));
    let version = if let Some(primary) = inputs.primary {
        let version = VersionId(fresh_id().map_err(SaveError::Entropy)?);
        let before = inputs
            .gate
            .is_some()
            .then(|| capture_content(&entries[file].target))
            .transpose()?;
        let mut after = commit_gate::ContentProbe::default();
        entries[file].target = stage(
            request.target.resource,
            version,
            request.length,
            primary,
            before.as_ref().map(|_| &mut after),
        )?;
        if let Some(before) = before {
            let mut change = commit_gate::FileChange::default();
            change.record_content(&before, &after);
            file_changes.push((request.target.resource, change));
        }
        if let Some(fingerprint) = fingerprint.as_mut() {
            fingerprint.primary(request.length, &after);
        }
        version
    } else {
        request.expected_version
    };
    if let Some(time) = inputs.primary_last_write_time {
        set_file_last_write_time(&mut entries[file].target, time)?;
        if let Some(fingerprint) = fingerprint.as_mut() {
            fingerprint.primary_last_write_time(time);
        }
    }
    let mut directory = collection_directory::CollectionDirectory::new(leaf, entries);
    let mut companion_probes = std::collections::BTreeMap::new();
    for (previous, addition) in inputs
        .additions
        .iter()
        .filter_map(|addition| addition.version.map(|previous| (previous, addition)))
    {
        if previous.resource == request.target.resource {
            return Err(SaveError::InvalidLocation);
        }
        let parent = directory.at_path(addition.previous_parent, &write, key)?;
        if parent.id.directory != previous.directory {
            return Err(SaveError::StaleVersion);
        }
        let index = unique_entry(&parent.entries, |entry| {
            matches!(entry.target, Target::File { object, .. } if object == previous.resource)
        }).map_err(|error| match error {
            SaveError::MissingDocument => SaveError::StaleVersion,
            error => error,
        })?;
        if !matches!(parent.entries[index].target, Target::File { version, .. } if version == previous.version)
        {
            return Err(SaveError::StaleVersion);
        }
        if let (None, Some(time)) = (&addition.source, addition.last_write_time) {
            let (next_parent, next_name) = addition
                .name
                .rsplit_once('\\')
                .unwrap_or(("", addition.name));
            let same_parent = next_parent.chars().flat_map(char::to_uppercase).eq(addition
                .previous_parent
                .chars()
                .flat_map(char::to_uppercase));
            if addition.name.starts_with('\\')
                || !same_parent
                || !parent.entries[index]
                    .name
                    .matches_case_insensitively(next_name)
            {
                return Err(SaveError::InvalidLocation);
            }
            if addition
                .expected_directory
                .is_some_and(|expected| expected != parent.id.directory)
            {
                return Err(SaveError::StaleVersion);
            }
            set_file_last_write_time(&mut parent.entries[index].target, time)?;
            continue;
        }
        let prior = parent.entries.remove(index);
        if inputs.gate.is_some() {
            let (next_parent, next_name) = addition
                .name
                .rsplit_once('\\')
                .unwrap_or(("", addition.name));
            let writes = addition.source.is_some();
            if writes {
                companion_probes.insert(
                    previous.resource,
                    (file_changes.len(), capture_content(&prior.target)?),
                );
            }
            file_changes.push((
                previous.resource,
                commit_gate::FileChange {
                    renamed: writes
                        && (next_name != prior.name.as_str()
                            || next_parent != addition.previous_parent),
                    removed: !writes,
                    ..Default::default()
                },
            ));
        }
    }
    for new in inputs.directories {
        check().map_err(sqlite::Error::Io)?;
        if request.directories.len() + new.path.split('\\').count() > MAX_DIRECTORY_DEPTH {
            return Err(SaveError::InvalidLocation);
        }
        if new.remove {
            directory.remove_empty_child(new, &write, key)?;
        } else {
            directory.create_child(new, &write, key)?;
        }
        if let Some(fingerprint) = fingerprint.as_mut() {
            fingerprint.directory(new);
        }
    }
    let mut companion_versions = Vec::with_capacity(inputs.additions.len());
    for addition in inputs.additions.iter_mut() {
        check().map_err(sqlite::Error::Io)?;
        let Some(source) = addition.source.as_deref_mut() else {
            if addition.version.is_none() {
                return Err(SaveError::InvalidLocation);
            }
            if let Some(fingerprint) = fingerprint.as_mut() {
                fingerprint.companion(addition, None, None);
            }
            companion_versions.push(
                addition
                    .version
                    .filter(|_| addition.last_write_time.is_some()),
            );
            continue;
        };
        let resource = match addition.version {
            Some(previous) => previous.resource,
            None => ResourceId(fresh_id().map_err(SaveError::Entropy)?),
        };
        let (parent, name) = addition
            .name
            .rsplit_once('\\')
            .unwrap_or(("", addition.name));
        if addition.name.starts_with('\\')
            || !vault_protocol::broker::export::valid_windows_file_name(name)
        {
            return Err(SaveError::InvalidLocation);
        }
        let name = vault_core::storage::manifest::Name::new(name)
            .map_err(|error| SaveError::Storage(sqlite::Error::Manifest(error)))?;
        let parent = directory.at_path(parent, &write, key)?;
        if addition
            .expected_directory
            .is_some_and(|expected| expected != parent.id.directory)
        {
            return Err(SaveError::StaleVersion);
        }
        let index = file_insertion_index(&parent.entries, &name, resource)?;
        let version = VersionId(fresh_id().map_err(SaveError::Entropy)?);
        let before = companion_probes.remove(&resource);
        let mut after = commit_gate::ContentProbe::default();
        let mut target = stage(
            resource,
            version,
            addition.length,
            source,
            fingerprint.as_ref().map(|_| &mut after),
        )?;
        if let Some(time) = addition.last_write_time {
            set_file_last_write_time(&mut target, time)?;
        }
        if let Some(fingerprint) = fingerprint.as_mut() {
            fingerprint.companion(addition, Some(parent.id.directory), Some(&after));
        }
        if let Some((index, before)) = before {
            file_changes[index].1.record_content(&before, &after);
        }
        companion_versions.push(Some(WorkspaceCompanionVersion {
            resource,
            version,
            directory: parent.id.directory,
            #[cfg(all(windows, feature = "winfsp-pilot", mexasafe_native_workspace))]
            created_at: match &target {
                Target::File { created_at, .. } => *created_at,
                Target::Directory(_) => None,
            },
        }));
        parent.entries.insert(index, Entry { name, target });
    }
    let proposed = match inputs
        .gate
        .as_deref_mut()
        .zip(fingerprint)
        .map(|(gate, fingerprint)| gate.review(file_changes, fingerprint))
        .transpose()
    {
        Ok(proposed) => proposed,
        Err(SaveError::BulkReviewRequired(candidate)) => {
            authority
                .hold_collection_save(caller, request.target, request.expected_version, *candidate)
                .map_err(SaveError::Authority)?;
            return Err(SaveError::BulkReviewRequired(candidate));
        }
        Err(error) => return Err(error),
    };
    check().map_err(sqlite::Error::Io)?;
    let entries = directory.seal_children(&write, key)?;
    let child = stage_changed_route(&write, key, parents, leaf, &entries)?;
    let prepared = write.prepare(key, expected, child)?;
    if let Some(checkpoint) = inputs.workspace_checkpoint {
        write.clear_workspace_checkpoint(
            key,
            sqlite::EditCheckpointScope {
                principal: caller.principal,
                resource: request.target.resource,
            },
            checkpoint,
        )?;
    }
    let publish = |_| {
        check().map_err(sqlite::Error::Io)?;
        write.publish(prepared)
    };
    let head = match (scope, held) {
        (SaveScope::Local, Some(held)) => authority.publish_reviewed_collection_save(
            caller,
            request.target,
            (request.expected_version, version),
            held,
            publish,
        ),
        (SaveScope::Local, None) => authority.publish_document_edit(
            caller,
            request.target,
            (request.expected_version, version),
            publish,
        ),
        #[cfg(windows)]
        (SaveScope::Hosted(permit), _) => {
            permit.publish(authority, caller, request.target, version, publish)
        }
    }
    .map_err(|err| match err {
        PublishError::Authority(cause) => SaveError::Authority(cause),
        PublishError::Storage(cause) => SaveError::Storage(cause),
    })?;
    for (addition, version) in inputs.additions.iter_mut().zip(companion_versions) {
        addition.version = version;
    }
    if let Some((gate, changes)) = inputs.gate.zip(proposed) {
        gate.committed(changes);
    }
    Ok(SavedVersion { head, version })
}

fn set_file_last_write_time(target: &mut Target, time: LastWriteTime) -> Result<(), SaveError> {
    let Target::File {
        last_write_time, ..
    } = target
    else {
        return Err(SaveError::InvalidLocation);
    };
    *last_write_time = Some(time);
    Ok(())
}

#[cfg(windows)]
enum CheckpointWrite {
    Document(Option<VersionId>),
    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    Collection {
        root: vault_core::storage::manifest::ManifestId,
        prior: Option<sqlite::EditCheckpoint>,
    },
}

/// Capture one private copy while edit authority and the saved base still
/// match. The optional prior ID prevents another editing session for the
/// same principal from replacing an existing draft unexpectedly.
#[cfg(windows)]
#[expect(
    clippy::too_many_arguments,
    reason = "the checkpoint binds the caller, base revision and live authorization"
)]
fn save_edit_checkpoint(
    authority: &Coordinator,
    store: &mut Store,
    key: &CollectionKey,
    caller: ExecutionIdentity,
    request: EditRequest<'_>,
    kind: CheckpointWrite,
    plaintext: impl Read,
    check: &dyn Fn() -> io::Result<()>,
) -> Result<sqlite::EditCheckpoint, DocumentError> {
    authority
        .authorize_edit_version(caller, request.target, request.expected_version)
        .map_err(DocumentError::Authority)?;
    check().map_err(sqlite::Error::Io)?;
    if key.identity().vault != request.target.vault {
        return Err(DocumentError::WrongVault);
    }
    let write = store.begin_version_write()?;
    let location = locate_in_current_root(
        request.target.resource,
        request.directories,
        || write.head(key),
        |id| write.read_directory(key, id),
    )?;
    if !matches!(location.entries[location.file].target, Target::File { version, .. } if version == request.expected_version)
    {
        return Err(DocumentError::StaleVersion);
    }
    let scope = sqlite::EditCheckpointScope {
        principal: caller.principal,
        resource: request.target.resource,
    };
    match kind {
        CheckpointWrite::Document(prior) => {
            if write.edit_checkpoint(key, scope)?.is_some_and(|previous| {
                previous.base == request.expected_version && Some(previous.id) != prior
            }) {
                return Err(sqlite::Error::Conflict.into());
            }
        }
        #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
        CheckpointWrite::Collection { root, .. } => {
            if location.leaf != root {
                return Err(DocumentError::StaleVersion);
            }
        }
    }
    let mut input = GuardedInput {
        authority,
        caller,
        target: request.target,
        base: request.expected_version,
        scope: SaveScope::Local,
        source: plaintext,
        denied: None,
        check,
        probe: None,
    };
    let staged = match kind {
        CheckpointWrite::Document(_) => write.stage_edit_checkpoint(
            key,
            scope,
            request.expected_version,
            request.length,
            &mut input,
        ),
        #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
        CheckpointWrite::Collection { prior, .. } => write.stage_workspace_checkpoint(
            key,
            scope,
            prior,
            request.expected_version,
            request.length,
            &mut input,
        ),
    };
    if let Some(error) = input.denied {
        return Err(DocumentError::Authority(error));
    }
    let staged = staged?;
    authority
        .publish_document_checkpoint(caller, request.target, request.expected_version, || {
            check().map_err(sqlite::Error::Io)?;
            staged.publish()
        })
        .map_err(|error| match error {
            PublishError::Authority(cause) => DocumentError::Authority(cause),
            PublishError::Storage(cause) => DocumentError::Storage(cause),
        })
}

fn require_save_time(deadline: Option<Instant>) -> io::Result<()> {
    if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
        return Err(io::ErrorKind::TimedOut.into());
    }
    Ok(())
}

struct GuardedInput<'a, R> {
    authority: &'a Coordinator,
    caller: ExecutionIdentity,
    target: EditTarget,
    base: VersionId,
    scope: SaveScope,
    source: R,
    denied: Option<coordinator::Error>,
    check: &'a dyn Fn() -> io::Result<()>,
    probe: Option<&'a mut commit_gate::ContentProbe>,
}

impl<R: Read> Read for GuardedInput<'_, R> {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        self.require_authority()?;
        let count = self.source.read(bytes)?;
        // An in-flight read can race with revocation. Do not use those bytes
        // or request further input once that loss of authority is observed.
        self.require_authority()?;
        if let Some(probe) = self.probe.as_deref_mut() {
            probe.record(&bytes[..count]);
        }
        Ok(count)
    }
}

impl<R> GuardedInput<'_, R> {
    fn require_authority(&mut self) -> io::Result<()> {
        if let Err(error) =
            self.scope
                .authorize(self.authority, self.caller, self.target, self.base)
        {
            self.denied = Some(error);
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        (self.check)()
    }
}

struct Location {
    head: Head,
    parents: Vec<Ancestor>,
    leaf: ManifestId,
    entries: Vec<Entry>,
    file: usize,
}

fn locate_file(
    store: &Store,
    key: &CollectionKey,
    target: DocumentTarget,
    directories: &[[u8; 16]],
) -> Result<Location, DocumentError> {
    locate_collection_file(store, key, target.vault, target.resource, directories)
}

fn locate_collection_file(
    store: &Store,
    key: &CollectionKey,
    vault: VaultId,
    resource: ResourceId,
    directories: &[[u8; 16]],
) -> Result<Location, DocumentError> {
    if key.identity().vault != vault {
        return Err(DocumentError::WrongVault);
    }
    locate_in_current_root(
        resource,
        directories,
        || store.head(key),
        |id| store.read_directory(key, id),
    )
}

fn locate_in_current_root(
    resource: ResourceId,
    directories: &[[u8; 16]],
    read_head: impl FnOnce() -> Result<Option<Head>, sqlite::Error>,
    read_directory: impl Fn(ManifestId) -> Result<Vec<Entry>, sqlite::Error>,
) -> Result<Location, DocumentError> {
    if directories.len() > MAX_DIRECTORY_DEPTH {
        return Err(DocumentError::InvalidLocation);
    }
    let head = read_head()?.ok_or(DocumentError::MissingDocument)?;
    let (parents, leaf, entries) = walk_directories(head.root, directories, read_directory)?;
    let file = unique_entry(
        &entries,
        |entry| matches!(entry.target, Target::File { object, .. } if object == resource),
    )?;
    Ok(Location {
        head,
        parents,
        leaf,
        entries,
        file,
    })
}

fn walk(
    store: &Store,
    key: &CollectionKey,
    id: ManifestId,
    path: &[[u8; 16]],
) -> Result<(Vec<Ancestor>, ManifestId, Vec<Entry>), SaveError> {
    walk_directories(id, path, |id| store.read_directory(key, id))
}

fn walk_directories(
    mut id: ManifestId,
    path: &[[u8; 16]],
    read_directory: impl Fn(ManifestId) -> Result<Vec<Entry>, sqlite::Error>,
) -> Result<(Vec<Ancestor>, ManifestId, Vec<Entry>), SaveError> {
    let mut parents = Vec::<Ancestor>::with_capacity(path.len());
    for directory in path {
        if id.directory == *directory
            || parents
                .iter()
                .any(|ancestor| ancestor.id.directory == *directory)
        {
            return Err(SaveError::InvalidLocation);
        }
        let entries = read_directory(id)?;
        let child_index = unique_entry(
            &entries,
            |entry| matches!(entry.target, Target::Directory(child) if child.directory == *directory),
        )?;
        let Target::Directory(child) = entries[child_index].target else {
            return Err(SaveError::InvalidLocation);
        };
        parents.push(Ancestor {
            id,
            entries,
            child_index,
        });
        id = child;
    }
    let entries = read_directory(id)?;
    Ok((parents, id, entries))
}

fn unique_entry(entries: &[Entry], matches: impl Fn(&Entry) -> bool) -> Result<usize, SaveError> {
    let mut found = entries
        .iter()
        .enumerate()
        .filter(|(_, entry)| matches(entry));
    let (index, _) = found.next().ok_or(SaveError::MissingDocument)?;
    if found.next().is_some() {
        return Err(SaveError::InvalidLocation);
    }
    Ok(index)
}

fn file_insertion_index(
    entries: &[Entry],
    name: &vault_core::storage::manifest::Name,
    resource: ResourceId,
) -> Result<usize, DocumentError> {
    for entry in entries {
        if matches!(entry.target, Target::File { object, .. } if object == resource) {
            return Err(DocumentError::StaleVersion);
        }
        if entry.name.matches_case_insensitively(name.as_str()) {
            return Err(DocumentError::NameOccupied);
        }
    }
    Ok(entries.partition_point(|entry| entry.name.as_str() < name.as_str()))
}

fn stage_snapshot(
    write: &VersionWrite<'_>,
    key: &CollectionKey,
    original: ManifestId,
    entries: &[Entry],
) -> Result<ManifestId, SaveError> {
    let id = ManifestId {
        revision: fresh_id().map_err(SaveError::Entropy)?,
        ..original
    };
    write.stage_directory(key, id, entries)?;
    Ok(id)
}

fn stage_changed_route(
    write: &VersionWrite<'_>,
    key: &CollectionKey,
    parents: Vec<Ancestor>,
    leaf: ManifestId,
    entries: &[Entry],
) -> Result<ManifestId, DocumentError> {
    let mut child = stage_snapshot(write, key, leaf, entries)?;
    for mut parent in parents.into_iter().rev() {
        parent.entries[parent.child_index].target = Target::Directory(child);
        child = stage_snapshot(write, key, parent.id, &parent.entries)?;
    }
    Ok(child)
}

fn retained_file(
    store: &Store,
    key: &CollectionKey,
    head: Head,
    route: &[[u8; 16]],
    resource: vault_protocol::ResourceId,
) -> Result<Option<Target>, DocumentError> {
    retained_entry(store, key, head, route, resource).map(|found| found.map(|entry| entry.target))
}

fn retained_entry(
    store: &Store,
    key: &CollectionKey,
    head: Head,
    route: &[[u8; 16]],
    resource: vault_protocol::ResourceId,
) -> Result<Option<Entry>, DocumentError> {
    let entries = match walk(store, key, head.root, route) {
        Ok((_, _, entries)) => entries,
        Err(DocumentError::MissingDocument) => return Ok(None),
        Err(error) => return Err(error),
    };
    match unique_entry(
        &entries,
        |entry| matches!(entry.target, Target::File { object, .. } if object == resource),
    ) {
        Ok(index) => Ok(entries.into_iter().nth(index)),
        Err(DocumentError::MissingDocument) => Ok(None),
        Err(error) => Err(error),
    }
}

fn history_preview_entry(
    store: &Store,
    key: &CollectionKey,
    target: DocumentTarget,
    route: &[[u8; 16]],
    scope: crate::coordinator::HistoryPreviewScope,
    location: &Location,
) -> Result<Entry, DocumentError> {
    if scope.collection != key.identity() {
        return Err(DocumentError::InvalidLocation);
    }
    let invalid_checkpoint = if scope.current == scope.retained {
        scope.checkpoint.sequence > location.head.sequence
    } else {
        scope.checkpoint.sequence >= location.head.sequence
    };
    if invalid_checkpoint
        || !matches!(location.entries[location.file].target, Target::File { version, .. } if version == scope.current)
    {
        return Err(DocumentError::StaleVersion);
    }
    let checkpoint = store.head_at(key, scope.checkpoint.sequence)?;
    if checkpoint != scope.checkpoint {
        return Err(DocumentError::Storage(sqlite::Error::InvalidRecord));
    }
    let entry = retained_entry(store, key, checkpoint, route, target.resource)?
        .ok_or(DocumentError::MissingDocument)?;
    if !matches!(entry.target, Target::File { version, length, .. } if version == scope.retained && length == scope.length)
    {
        return Err(DocumentError::StaleVersion);
    }
    Ok(entry)
}

pub(crate) fn fresh_id() -> Result<[u8; 16], getrandom::Error> {
    let mut id = [0; 16];
    getrandom::fill(&mut id)?;
    Ok(id)
}

fn object_digest(
    read: impl FnOnce(&mut dyn Write) -> Result<(), sqlite::Error>,
    check: impl Fn() -> io::Result<()>,
) -> Result<[u8; 32], sqlite::Error> {
    struct ContentDigest<F> {
        digest: Sha256,
        check: F,
    }

    impl<F: Fn() -> io::Result<()>> Write for ContentDigest<F> {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            (self.check)()?;
            self.digest.update(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    check().map_err(sqlite::Error::Io)?;
    let mut digest = ContentDigest {
        digest: Sha256::new(),
        check,
    };
    read(&mut digest)?;
    (digest.check)().map_err(sqlite::Error::Io)?;
    Ok(digest.digest.finalize().into())
}
