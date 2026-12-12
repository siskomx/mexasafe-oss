//! Join independently checked inputs for the service's initial editor approval.

use vault_core::storage::{
    envelope::{self, CollectionIdentity, RecipientKind},
    manifest::{Name, Target},
    sqlite::Store,
};
use vault_protocol::{SessionId, VaultId};

use crate::{
    auth::{
        ledger::{self, Ledger, catalog::FolderResources},
        verify::VerifiedAssertion,
    },
    coordinator::{
        self, AuthenticationEvidence, Coordinator, DeleteScope, DeletedRestoreScope,
        DocumentTarget, ExportScope, FolderMetadataTarget, HistoryPreviewScope, RestoreScope,
    },
    sessions::{Denied, ExecutionIdentity, RevokeReason},
};

use super::{
    DocumentError,
    endpoint::{SessionDocument, require_removed_location},
    folder::{SessionFolder, matches_migrated_route},
    inspect_folder, locate_file,
};

pub use crate::auth::presence::Observation as PresenceObservation;

/// Service-owned resolution of the approved file and its recipient envelope.
pub struct Binding<'a> {
    pub target: DocumentTarget,
    pub directories: Vec<[u8; 16]>,
    pub collection: CollectionIdentity,
    pub envelope: &'a [u8],
    pub store: Store,
}

/// Transfer to the one worker for this pending approval. The worker activates
/// only after it owns the prepared document.
pub struct Prepared {
    document: SessionDocument,
    evidence: DocumentEvidence,
    #[cfg(windows)]
    workspace_source: Option<(String, vault_protocol::VersionId, u64)>,
}

enum DocumentEvidence {
    Hardware(AuthenticationEvidence),
    #[cfg(windows)]
    UnlockedFolder {
        execution: ExecutionIdentity,
        credential: [u8; 16],
    },
}

pub struct FolderBinding {
    pub session: SessionId,
    pub vault: VaultId,
    pub resources: FolderResources,
    pub migrated_path: Option<String>,
    pub navigation_only: bool,
    pub mapped_children: std::collections::BTreeMap<String, super::migration::FolderGrantScope>,
    pub store: Store,
}

pub struct PreparedFolder {
    folder: SessionFolder,
    evidence: FolderEvidence,
    #[cfg(windows)]
    scoped_explorer: bool,
}

enum FolderEvidence {
    Hardware(AuthenticationEvidence),
    /// ADR 0766 stage 1: navigation from a live, hardware-approved folder
    /// session in the same collection. The coordinator takes the scope and
    /// expiry from that parent and checks it again at activation.
    #[cfg(windows)]
    UnlockedNavigation {
        execution: ExecutionIdentity,
        credential: [u8; 16],
    },
}

enum ExpectedDocument<'a> {
    Standard(Option<&'a str>),
    HistoryPreview {
        scope: HistoryPreviewScope,
        name: &'a str,
    },
    Export(ExportDocument<'a>),
    Restore(RestoreDocument<'a>),
    Delete(DeleteDocument<'a>),
    RestoreDeleted(DeletedRestoreDocument<'a>),
    Metadata(&'a str),
}

pub struct ExportDocument<'a> {
    pub scope: ExportScope,
    pub name: &'a str,
}

pub struct RestoreDocument<'a> {
    pub scope: RestoreScope,
    pub name: &'a str,
}

pub struct DeleteDocument<'a> {
    pub scope: DeleteScope,
    pub name: &'a str,
}

pub struct DeletedRestoreDocument<'a> {
    pub scope: DeletedRestoreScope,
    pub name: &'a Name,
}

#[derive(Debug)]
pub enum Error {
    Authority(coordinator::Error),
    Ledger(ledger::Error),
    Envelope(envelope::Error),
    Document(DocumentError),
}

impl Prepared {
    pub(crate) fn verify_history_preview(
        authority: &Coordinator,
        execution: ExecutionIdentity,
        binding: Binding<'_>,
        ledger: &mut Ledger,
        assertion: VerifiedAssertion,
        presence: PresenceObservation,
        (scope, name): (HistoryPreviewScope, &str),
    ) -> Result<Self, Error> {
        Self::verify_inner(
            authority,
            execution,
            binding,
            ledger,
            assertion,
            presence,
            ExpectedDocument::HistoryPreview { scope, name },
        )
    }

    #[cfg(windows)]
    pub(crate) fn credential(&self) -> [u8; 16] {
        match &self.evidence {
            DocumentEvidence::Hardware(evidence) => evidence.credential,
            DocumentEvidence::UnlockedFolder { credential, .. } => *credential,
        }
    }

    #[cfg(windows)]
    pub(crate) fn from_unlocked_folder(
        binding: Binding<'_>,
        key: std::sync::Arc<envelope::CollectionKey>,
        execution: ExecutionIdentity,
        credential: [u8; 16],
        expected_name: &Name,
        expected_version: vault_protocol::VersionId,
    ) -> Result<Self, Error> {
        if binding.collection != key.identity() {
            return Err(Error::Document(DocumentError::InvalidLocation));
        }
        let located = locate_file(&binding.store, &key, binding.target, &binding.directories)
            .map_err(Error::Document)?;
        let entry = &located.entries[located.file];
        if &entry.name != expected_name {
            return Err(Error::Document(DocumentError::InvalidLocation));
        }
        if !matches!(entry.target, Target::File { version, .. } if version == expected_version) {
            return Err(Error::Document(DocumentError::StaleVersion));
        }
        Ok(Self {
            document: SessionDocument::new(binding.target, binding.directories, binding.store, key),
            evidence: DocumentEvidence::UnlockedFolder {
                execution,
                credential,
            },
            workspace_source: Some((
                expected_name.as_str().to_owned(),
                expected_version,
                match entry.target {
                    Target::File { length, .. } => length,
                    _ => unreachable!(),
                },
            )),
        })
    }

    pub fn verify(
        authority: &Coordinator,
        execution: ExecutionIdentity,
        binding: Binding<'_>,
        ledger: &mut Ledger,
        assertion: VerifiedAssertion,
        presence: PresenceObservation,
    ) -> Result<Self, Error> {
        Self::verify_inner(
            authority,
            execution,
            binding,
            ledger,
            assertion,
            presence,
            ExpectedDocument::Standard(None),
        )
    }

    pub fn verify_named(
        authority: &Coordinator,
        execution: ExecutionIdentity,
        binding: Binding<'_>,
        ledger: &mut Ledger,
        assertion: VerifiedAssertion,
        presence: PresenceObservation,
        expected_name: &str,
    ) -> Result<Self, Error> {
        Self::verify_inner(
            authority,
            execution,
            binding,
            ledger,
            assertion,
            presence,
            ExpectedDocument::Standard(Some(expected_name)),
        )
    }

    pub fn verify_export(
        authority: &Coordinator,
        execution: ExecutionIdentity,
        binding: Binding<'_>,
        ledger: &mut Ledger,
        assertion: VerifiedAssertion,
        presence: PresenceObservation,
        document: ExportDocument<'_>,
    ) -> Result<Self, Error> {
        Self::verify_inner(
            authority,
            execution,
            binding,
            ledger,
            assertion,
            presence,
            ExpectedDocument::Export(document),
        )
    }

    pub fn verify_metadata(
        authority: &Coordinator,
        execution: ExecutionIdentity,
        binding: Binding<'_>,
        ledger: &mut Ledger,
        assertion: VerifiedAssertion,
        presence: PresenceObservation,
        expected_name: &str,
    ) -> Result<Self, Error> {
        Self::verify_inner(
            authority,
            execution,
            binding,
            ledger,
            assertion,
            presence,
            ExpectedDocument::Metadata(expected_name),
        )
    }

    pub fn verify_restore(
        authority: &Coordinator,
        execution: ExecutionIdentity,
        binding: Binding<'_>,
        ledger: &mut Ledger,
        assertion: VerifiedAssertion,
        presence: PresenceObservation,
        document: RestoreDocument<'_>,
    ) -> Result<Self, Error> {
        Self::verify_inner(
            authority,
            execution,
            binding,
            ledger,
            assertion,
            presence,
            ExpectedDocument::Restore(document),
        )
    }

    pub fn verify_delete(
        authority: &Coordinator,
        execution: ExecutionIdentity,
        binding: Binding<'_>,
        ledger: &mut Ledger,
        assertion: VerifiedAssertion,
        presence: PresenceObservation,
        document: DeleteDocument<'_>,
    ) -> Result<Self, Error> {
        Self::verify_inner(
            authority,
            execution,
            binding,
            ledger,
            assertion,
            presence,
            ExpectedDocument::Delete(document),
        )
    }

    pub fn verify_deleted_restore(
        authority: &Coordinator,
        execution: ExecutionIdentity,
        binding: Binding<'_>,
        ledger: &mut Ledger,
        assertion: VerifiedAssertion,
        presence: PresenceObservation,
        document: DeletedRestoreDocument<'_>,
    ) -> Result<Self, Error> {
        Self::verify_inner(
            authority,
            execution,
            binding,
            ledger,
            assertion,
            presence,
            ExpectedDocument::RestoreDeleted(document),
        )
    }

    fn verify_inner(
        authority: &Coordinator,
        execution: ExecutionIdentity,
        binding: Binding<'_>,
        ledger: &mut Ledger,
        assertion: VerifiedAssertion,
        presence: PresenceObservation,
        expected: ExpectedDocument<'_>,
    ) -> Result<Self, Error> {
        let evidence = approval_evidence(
            execution,
            binding.target.session,
            binding.target.vault,
            binding.collection,
            &assertion,
            presence,
        )?;
        let metadata = matches!(&expected, ExpectedDocument::Metadata(_));
        let preview = match &expected {
            ExpectedDocument::HistoryPreview { scope, .. }
                if scope.collection != binding.collection =>
            {
                return Err(Error::Document(DocumentError::InvalidLocation));
            }
            ExpectedDocument::HistoryPreview { scope, .. } => Some(*scope),
            _ => None,
        };
        let absent = match &expected {
            ExpectedDocument::RestoreDeleted(document) => Some(document.name),
            _ => None,
        };
        let (validation, expected_name) = match expected {
            ExpectedDocument::Standard(name) => (
                authority.validate_document_approval(binding.target, &evidence),
                name,
            ),
            ExpectedDocument::HistoryPreview { scope, name } => (
                authority
                    .validate_history_preview_approval(binding.target, &evidence, scope)
                    .map(|()| Some(scope.current)),
                Some(name),
            ),
            ExpectedDocument::Export(document) => (
                authority
                    .validate_export_approval(binding.target, &evidence, document.scope)
                    .map(|()| Some(document.scope.version)),
                Some(document.name),
            ),
            ExpectedDocument::Restore(document) => (
                authority
                    .validate_restore_approval(binding.target, &evidence, document.scope)
                    .map(|()| Some(document.scope.current)),
                Some(document.name),
            ),
            ExpectedDocument::Delete(document) => (
                authority
                    .validate_delete_approval(binding.target, &evidence, document.scope)
                    .map(|()| Some(document.scope.current)),
                Some(document.name),
            ),
            ExpectedDocument::RestoreDeleted(document) => (
                authority
                    .validate_deleted_restore_approval(binding.target, &evidence, document.scope)
                    .map(|()| None),
                None,
            ),
            ExpectedDocument::Metadata(name) => (
                authority.validate_metadata_approval(binding.target, &evidence),
                Some(name),
            ),
        };
        let approved_version = validation.map_err(Error::Authority)?;

        let prepared = (|| {
            let durable = ledger
                .accept(evidence.challenge, assertion)
                .map_err(Error::Ledger)?;
            let key = durable
                .into_recipient_key()
                .map_err(Error::Envelope)?
                .unwrap_collection(binding.collection, binding.envelope)
                .map_err(Error::Envelope)?;
            if preview.is_some() {
                let route = ledger
                    .owned_document_resource(binding.target.resource, evidence.credential)
                    .map_err(Error::Ledger)?;
                if route.directories != binding.directories
                    || route.collection != binding.collection
                    || route.envelope.as_slice() != binding.envelope
                    || Some(route.name.as_str()) != expected_name
                {
                    return Err(Error::Document(DocumentError::InvalidLocation));
                }
            }
            let owned_route = metadata
                .then(|| {
                    ledger
                        .owned_document_resource(binding.target.resource, evidence.credential)
                        .ok()
                })
                .flatten();
            let restore_route = owned_route.is_some();
            let mut removed = None;
            #[cfg(windows)]
            let mut workspace_source = None;
            if let Some(name) = absent {
                super::restore::require_absent(
                    &binding.store,
                    &key,
                    binding.target,
                    &binding.directories,
                    name,
                )
                .map_err(Error::Document)?;
            } else {
                match locate_file(&binding.store, &key, binding.target, &binding.directories) {
                    Ok(file) => {
                        let entry = &file.entries[file.file];
                        if expected_name.is_some_and(|name| entry.name.as_str() != name) {
                            return Err(Error::Document(DocumentError::InvalidLocation));
                        }
                        if approved_version.is_some_and(|approved| {
                            !matches!(entry.target, Target::File { version, .. } if version == approved)
                        }) {
                            return Err(Error::Document(DocumentError::StaleVersion));
                        }
                        let retained = preview
                            .map(|scope| {
                                super::history_preview_entry(
                                    &binding.store,
                                    &key,
                                    binding.target,
                                    &binding.directories,
                                    scope,
                                    &file,
                                )
                            })
                            .transpose()
                            .map_err(Error::Document)?;
                        #[cfg(windows)]
                        {
                            let source = retained.as_ref().unwrap_or(entry);
                            if let Target::File {
                                version, length, ..
                            } = source.target
                            {
                                workspace_source =
                                    Some((source.name.as_str().to_owned(), version, length));
                            }
                        }
                        #[cfg(not(windows))]
                        let _ = retained;
                    }
                    Err(DocumentError::MissingDocument) if metadata => {
                        let route = owned_route
                            .filter(|route| {
                                route.directories == binding.directories
                                    && route.collection == binding.collection
                                    && route.envelope.as_slice() == binding.envelope
                                    && Some(route.name.as_str()) == expected_name
                            })
                            .ok_or(Error::Document(DocumentError::MissingDocument))?;
                        require_removed_location(
                            &binding.store,
                            &key,
                            binding.target,
                            &binding.directories,
                        )
                        .map_err(Error::Document)?;
                        removed = Some(route.name);
                    }
                    Err(error) => return Err(Error::Document(error)),
                }
            }
            Ok(Self {
                document: SessionDocument::new(
                    binding.target,
                    binding.directories,
                    binding.store,
                    key,
                )
                .with_history_restore_route(restore_route, removed),
                evidence: DocumentEvidence::Hardware(evidence),
                #[cfg(windows)]
                workspace_source,
            })
        })();
        if let Err(error) = &prepared {
            if matches!(error, Error::Document(DocumentError::StaleVersion))
                && authority
                    .revoke_stale_open(binding.target.session)
                    .map_err(Error::Authority)?
            {
                return prepared;
            }
            let reason = if matches!(error, Error::Document(error) if error.integrity_failed()) {
                RevokeReason::DocumentIntegrityFailed
            } else {
                RevokeReason::VerificationFailed
            };
            authority
                .revoke(binding.target.session, reason)
                .map_err(Error::Authority)?;
        }
        prepared
    }

    #[cfg(windows)]
    pub(crate) fn session(&self) -> SessionId {
        self.document.target().session
    }

    #[cfg(windows)]
    pub(crate) fn workspace_source(&self) -> Option<(&str, vault_protocol::VersionId)> {
        self.workspace_source
            .as_ref()
            .map(|(name, version, _)| (name.as_str(), *version))
    }

    #[cfg(windows)]
    pub(crate) fn workspace_original_bytes(&self) -> Option<u64> {
        self.workspace_source.as_ref().map(|(_, _, length)| *length)
    }

    #[cfg(windows)]
    pub(crate) fn with_generic_staging(mut self, capacity: u64) -> Self {
        self.document.generic_staging = true;
        self.document.set_transfer_limit(capacity);
        self
    }

    // ADR 0801: used only by the parked protected-desktop start.
    #[cfg(windows)]
    #[allow(dead_code)]
    pub(crate) fn workspace_resource(&self) -> vault_protocol::ResourceId {
        self.document.target().resource
    }

    #[cfg(windows)]
    pub(crate) fn workspace_folder(
        &self,
    ) -> Result<(crate::installed_policy::FolderDesktopScope, String), DocumentError> {
        let (_, version) = self
            .workspace_source()
            .ok_or(DocumentError::MissingDocument)?;
        self.document.workspace_folder(version)
    }

    #[cfg(windows)]
    pub(crate) fn with_collection_workspace(mut self) -> Result<Self, DocumentError> {
        if !matches!(self.evidence, DocumentEvidence::UnlockedFolder { .. }) {
            return Err(DocumentError::InvalidLocation);
        }
        let (_, version) = self
            .workspace_source()
            .ok_or(DocumentError::MissingDocument)?;
        self.document.bind_collection_workspace(version)?;
        Ok(self)
    }

    #[cfg(windows)]
    pub(crate) fn is_collection_workspace(&self) -> bool {
        self.document.is_collection_workspace()
    }

    #[cfg(windows)]
    pub(crate) fn with_history_permissions(
        mut self,
        permissions: vault_protocol::document::HistoryPermissions,
    ) -> Self {
        self.document.set_history_permissions(permissions);
        self
    }

    #[cfg(windows)]
    pub(crate) fn select_edit_checkpoint(
        mut self,
        collection_scope: bool,
    ) -> Result<Self, DocumentError> {
        let (_, base) = self
            .workspace_source()
            .ok_or(DocumentError::CheckpointUnavailable)?;
        self.document
            .select_edit_checkpoint(self.execution(), base, collection_scope)?;
        Ok(self)
    }

    #[cfg(windows)]
    pub(crate) fn with_storage_pins(
        mut self,
        pins: [crate::windows_security::PinnedServiceDirectory; 2],
    ) -> Self {
        self.document.retain_storage_pins(pins);
        self
    }

    #[cfg(windows)]
    pub(crate) fn with_transfer_directory(mut self, directory: std::path::PathBuf) -> Self {
        self.document.set_transfer_directory(directory);
        self
    }

    #[cfg(windows)]
    pub(crate) fn with_transfer_limit(mut self, limit: u32) -> Self {
        self.document.set_transfer_limit(u64::from(limit));
        self
    }

    #[cfg(windows)]
    pub(crate) fn execution(&self) -> ExecutionIdentity {
        match &self.evidence {
            DocumentEvidence::Hardware(evidence) => evidence.execution,
            DocumentEvidence::UnlockedFolder { execution, .. } => *execution,
        }
    }

    /// Consume the prepared binding in its authenticated document worker.
    pub(crate) fn activate(
        self,
        authority: &Coordinator,
    ) -> Result<SessionDocument, coordinator::Error> {
        self.activate_with_delivery(authority, false)
    }

    #[cfg(windows)]
    pub(crate) fn activate_reader(
        self,
        authority: &Coordinator,
    ) -> Result<SessionDocument, coordinator::Error> {
        self.activate_with_delivery(authority, true)
    }

    fn activate_with_delivery(
        self,
        authority: &Coordinator,
        _await_first_delivery: bool,
    ) -> Result<SessionDocument, coordinator::Error> {
        let session = self.document.target().session;
        match self.evidence {
            #[cfg(windows)]
            DocumentEvidence::Hardware(evidence) if _await_first_delivery => {
                authority.activate_reader(session, evidence)?;
            }
            DocumentEvidence::Hardware(evidence) => authority.activate(session, evidence)?,
            #[cfg(windows)]
            DocumentEvidence::UnlockedFolder {
                execution,
                credential,
            } => authority.activate_unlocked_folder_document(
                session,
                execution,
                credential,
                _await_first_delivery,
            )?,
        }
        Ok(self.document)
    }
}

impl PreparedFolder {
    #[cfg(windows)]
    pub(crate) fn for_explorer(mut self, requested: bool) -> Self {
        self.folder.explorer = requested;
        self
    }

    #[cfg(windows)]
    pub(crate) fn for_scoped_explorer(mut self) -> Self {
        self.scoped_explorer = true;
        self.for_explorer(true)
    }

    #[cfg(windows)]
    pub(crate) fn is_explorer(&self) -> bool {
        self.folder.explorer
    }

    #[cfg(windows)]
    pub(crate) fn uses_scoped_explorer_endpoint(&self) -> bool {
        self.is_explorer()
            && (self.scoped_explorer
                || matches!(self.evidence, FolderEvidence::UnlockedNavigation { .. }))
    }

    #[cfg(windows)]
    pub(crate) fn with_approved_apps(
        mut self,
        apps: std::collections::BTreeMap<vault_protocol::ProfileId, vault_protocol::broker::Mode>,
    ) -> Self {
        self.folder.allow_approved_apps(apps);
        self
    }
    #[cfg(windows)]
    pub(crate) fn binding(&self) -> (SessionId, ExecutionIdentity) {
        let execution = match &self.evidence {
            FolderEvidence::Hardware(evidence) => evidence.execution,
            FolderEvidence::UnlockedNavigation { execution, .. } => *execution,
        };
        (self.folder.session(), execution)
    }

    /// ADR 0766 stage 1: prepare the next folder in the same collection from
    /// the key and approved apps of a live, hardware-approved folder session.
    /// No assertion is requested and nothing is accepted into the ledger. The
    /// coordinator authorizes the activation against the parent session.
    #[cfg(windows)]
    pub(crate) fn from_unlocked_navigation(
        authority: &Coordinator,
        execution: ExecutionIdentity,
        credential: [u8; 16],
        binding: FolderBinding,
        key: std::sync::Arc<envelope::CollectionKey>,
        apps: std::sync::Arc<
            std::collections::BTreeMap<vault_protocol::ProfileId, vault_protocol::broker::Mode>,
        >,
    ) -> Result<Self, Error> {
        let session = binding.session;
        let prepared = (|| {
            if binding.resources.collection != key.identity() {
                return Err(Error::Document(DocumentError::InvalidLocation));
            }
            let ids = binding.resources.granted_ids();
            check_folder_binding(&binding, &ids, &key)?;
            let mut folder = SessionFolder::with_shared_key(
                binding.session,
                binding.vault,
                ids,
                binding.resources.directories,
                binding.store,
                key,
            )
            .with_migration(
                binding.migrated_path,
                binding.navigation_only,
                binding.mapped_children,
            )
            .with_dedicated_anchor(binding.resources.dedicated_anchor);
            folder.allow_shared_approved_apps(apps);
            Ok(Self {
                folder,
                scoped_explorer: false,
                evidence: FolderEvidence::UnlockedNavigation {
                    execution,
                    credential,
                },
            })
        })();
        if prepared.is_err() {
            authority
                .revoke(session, RevokeReason::VerificationFailed)
                .map_err(Error::Authority)?;
        }
        prepared
    }

    pub fn verify(
        authority: &Coordinator,
        execution: ExecutionIdentity,
        binding: FolderBinding,
        ledger: &mut Ledger,
        assertion: VerifiedAssertion,
        presence: PresenceObservation,
    ) -> Result<Self, Error> {
        let evidence = approval_evidence(
            execution,
            binding.session,
            binding.vault,
            binding.resources.collection,
            &assertion,
            presence,
        )?;
        let ids = binding.resources.granted_ids();
        authority
            .validate_folder_metadata_approval(binding.session, binding.vault, &ids, &evidence)
            .map_err(Error::Authority)?;
        let session = binding.session;
        let prepared = (|| {
            let durable = ledger
                .accept(evidence.challenge, assertion)
                .map_err(Error::Ledger)?;
            let key = durable
                .into_recipient_key()
                .map_err(Error::Envelope)?
                .unwrap_collection(binding.resources.collection, &binding.resources.envelope)
                .map_err(Error::Envelope)?;
            check_folder_binding(&binding, &ids, &key)?;
            let folder = SessionFolder::new(
                binding.session,
                binding.vault,
                ids,
                binding.resources.directories,
                binding.store,
                key,
            )
            .with_migration(
                binding.migrated_path,
                binding.navigation_only,
                binding.mapped_children,
            );
            #[cfg(windows)]
            let folder = folder.with_dedicated_anchor(binding.resources.dedicated_anchor);
            Ok(Self {
                folder,
                evidence: FolderEvidence::Hardware(evidence),
                #[cfg(windows)]
                scoped_explorer: false,
            })
        })();
        if prepared.is_err() {
            authority
                .revoke(session, RevokeReason::VerificationFailed)
                .map_err(Error::Authority)?;
        }
        prepared
    }

    #[cfg(windows)]
    pub(crate) fn with_storage_pins(
        mut self,
        pins: [crate::windows_security::PinnedServiceDirectory; 2],
    ) -> Self {
        self.folder.retain_storage_pins(pins);
        self
    }

    pub fn activate(self, authority: &Coordinator) -> Result<SessionFolder, coordinator::Error> {
        let session = self.folder.session();
        match self.evidence {
            #[cfg(windows)]
            FolderEvidence::UnlockedNavigation {
                execution,
                credential,
            } => authority.activate_unlocked_folder_navigation(
                session,
                execution,
                credential,
                self.folder.explorer,
            )?,
            FolderEvidence::Hardware(evidence) => {
                #[cfg(windows)]
                if let Some(apps) = self.folder.navigation_apps() {
                    authority.activate_folder_with_apps(session, evidence, apps)?;
                    return Ok(self.folder);
                }
                authority.activate(session, evidence)?;
            }
        }
        Ok(self.folder)
    }
}

/// The approved list must be exactly the files of the route the encrypted
/// manifest shows for these directories.
fn check_folder_binding(
    binding: &FolderBinding,
    ids: &[vault_protocol::ResourceId],
    key: &envelope::CollectionKey,
) -> Result<(), Error> {
    let target = FolderMetadataTarget {
        session: binding.session,
        vault: binding.vault,
        resources: ids,
    };
    let matched = inspect_folder(
        &binding.store,
        key,
        target,
        &binding.resources.directories,
        |metadata| {
            matches_migrated_route(binding.migrated_path.as_deref(), metadata.components)
                && (!binding.navigation_only || metadata.files.is_empty())
                && metadata.files.iter().all(|file| {
                    binding
                        .resources
                        .files
                        .binary_search_by_key(&file.resource, |(id, _)| *id)
                        .ok()
                        .is_some_and(|index| binding.resources.files[index].1.as_str() == file.name)
                })
        },
    )
    .map_err(Error::Document)?;
    if !matched {
        return Err(Error::Document(DocumentError::InvalidLocation));
    }
    Ok(())
}

pub(crate) fn approval_evidence(
    execution: ExecutionIdentity,
    session: SessionId,
    vault: VaultId,
    collection: CollectionIdentity,
    assertion: &VerifiedAssertion,
    presence: PresenceObservation,
) -> Result<AuthenticationEvidence, Error> {
    let recipient = assertion.recipient();
    if session != presence.session
        || vault != recipient.vault
        || collection.vault != recipient.vault
        || execution.principal != recipient.principal
        || recipient != presence.recipient
        || recipient.kind != RecipientKind::Credential
    {
        return Err(Error::Authority(coordinator::Error::Denied(
            Denied::InvalidApproval,
        )));
    }
    Ok(AuthenticationEvidence {
        challenge: assertion.challenge(),
        credential: recipient.record_id,
        execution,
        presence_profile: presence.profile,
        presence_valid_until: presence.valid_until,
    })
}
