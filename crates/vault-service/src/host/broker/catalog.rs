//! Resolve the encrypted approval catalog under the Windows service identity.

mod database;

use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io,
    path::PathBuf,
    sync::Arc,
    time::Instant,
};

pub(super) use database::DatabaseBackend;

use vault_core::{
    policy::PrincipalId,
    storage::{
        envelope::{CollectionIdentity, RecipientIdentity},
        manifest::Name,
        sqlite::{self, HistoryRetirementLease, Store},
    },
};
use vault_protocol::broker::restore::State as ChangeState;
use vault_protocol::{
    ProfileId, RequestId, ResourceId, VaultId,
    broker::{Mode, Refusal, export::State, share::Invitation},
};

use crate::{
    auth::{
        ledger::{
            self, CollectionImportStatus, CurrentEnrollment, FolderMigrationStatus, Ledger,
            catalog::FolderResources,
            export_receipts::ReceiptOwner,
            recovery::{RecoveryStatus, RecoveryTarget},
            vault_backup::replica::EndpointReplica,
            windows_key,
        },
        presence::windows,
        registration::VaultRegistration,
        verify::VerifiedAssertion,
    },
    coordinator::{
        self, ApprovalIntent, ConfiguredShare, Coordinator, DocumentTarget, RecoveryAttempt,
        SetupAttempt, ShareScope,
    },
    databases::{
        ConfiguredDatabase, ConnectorProfile,
        postgres::{
            backup::Binding as ServerBinding, config::ConfiguredServer,
            provision::ConfiguredSetup as PostgresSetup,
        },
        sqlite::provision::ConfiguredSetup,
    },
    documents::{
        approval::{FolderBinding, PreparedFolder, PresenceObservation},
        migration::ConfiguredMigration,
        provision::ConfiguredImport,
    },
    host::devices::{AssociationSender, QualifiedAssociation},
    ipc::windows::{self as ipc_windows, service_user_sid},
    sessions::ExecutionIdentity,
    windows_security::{PinnedServiceDirectory, open_service_directory, pin_service_directory},
};

use super::{ApprovalDeclined, ApprovalRequest, MigratedDirectory, provider::ResolvedApproval};

pub struct VaultPaths {
    pub(in crate::host) device_association: crate::auth::presence::DeviceAssociation,
    pub ledger_directory: PathBuf,
    pub collections: BTreeMap<[u8; 16], PathBuf>,
    pub(in crate::host) replicas: BTreeMap<[u8; 16], Arc<EndpointReplica>>,
    pub(in crate::host) history_grants: crate::installed_policy::HistoryGrants,
    pub databases: BTreeMap<ResourceId, ConfiguredDatabase>,
    pub postgres: BTreeMap<ResourceId, Arc<ConfiguredServer>>,
    pub(crate) sql_server:
        BTreeMap<ResourceId, Arc<crate::databases::sql_server::ConfiguredServer>>,
    pub database_setups: BTreeMap<[u8; 16], ConfiguredSetup>,
    pub postgres_setups: BTreeMap<[u8; 16], PostgresSetup>,
    pub(crate) sql_server_setups:
        BTreeMap<[u8; 16], crate::databases::server_setup::ConfiguredSetup>,
    pub registration: Option<VaultRegistration>,
    pub recovery_recipients: BTreeMap<[u8; 16], (PrincipalId, RecipientIdentity)>,
    pub first_imports: BTreeMap<[u8; 16], ConfiguredImport>,
    pub folder_migrations: BTreeMap<[u8; 16], ConfiguredMigration>,
    pub local_shares: BTreeMap<(PrincipalId, PrincipalId, ResourceId), ConfiguredShare>,
}

/// Installed service policy supplies the protected paths and display labels.
/// Resource names and routes come from the encrypted vault ledger.
pub struct Catalog {
    pub vaults: BTreeMap<VaultId, VaultPaths>,
    pub users: BTreeMap<PrincipalId, String>,
    pub(in crate::host) hosted_share_owners:
        BTreeMap<(VaultId, ResourceId), (PrincipalId, [u8; 16])>,
    pub(in crate::host) hosted_share_recipients: BTreeMap<(PrincipalId, VaultId), [u8; 16]>,
    pub(in crate::host) protected_share_files: BTreeMap<(VaultId, ResourceId), ProtectedShareFile>,
    pub(in crate::host) shared_enrollments:
        BTreeMap<(PrincipalId, VaultId), super::enrollment::RemoteEnrollment>,
    pub(in crate::host) local_enrollment_roots: BTreeMap<(PrincipalId, VaultId), [u8; 16]>,
    pub applications: BTreeMap<ProfileId, String>,
    pub(in crate::host) collection_app_scopes: BTreeMap<ProfileId, CollectionAppScope>,
    pub database_connectors: BTreeMap<ProfileId, ConnectorProfile>,
}

pub(in crate::host) struct ProtectedShareFile {
    pub(in crate::host) name: Name,
    pub(in crate::host) binding: [u8; 32],
    pub(in crate::host) edit: bool,
}

pub(in crate::host) struct CollectionAppScope {
    pub(in crate::host) resources: BTreeSet<(VaultId, ResourceId)>,
    pub(in crate::host) collections: Vec<CollectionIdentity>,
    pub(in crate::host) folder_wide_edit: bool,
}

pub struct ResolvedFolderApproval {
    pub user_label: String,
    pub application_label: String,
    resources: FolderResources,
    migrated_path: Option<String>,
    navigation_only: bool,
    mapped_children: BTreeMap<String, crate::documents::migration::FolderGrantScope>,
    expected_head: Option<sqlite::Head>,
    pub ledger: Ledger,
    store: Store,
    storage_pins: [PinnedServiceDirectory; 2],
}

/// ADR 0766 stage 3: what a folder renewal prompt needs.
pub struct ResolvedFolderRenewal {
    pub user_label: String,
    pub files: Vec<(ResourceId, Name)>,
    pub ledger: Ledger,
    _ledger_directory: PinnedServiceDirectory,
}

impl ResolvedFolderApproval {
    pub(super) fn collection(&self) -> CollectionIdentity {
        self.resources.collection
    }

    pub(super) fn navigation_label(&self) -> Option<&str> {
        self.navigation_only.then(|| {
            self.migrated_path
                .as_deref()
                .and_then(|path| path.rsplit_terminator('\\').next())
                .filter(|label| !label.is_empty())
                .unwrap_or("Vault root")
        })
    }

    pub fn files(&self) -> &[(ResourceId, Name)] {
        &self.resources.files
    }

    pub(super) fn empty_root_anchor(&self) -> Option<ResourceId> {
        if self.resources.files.is_empty() {
            self.resources.dedicated_anchor
        } else {
            None
        }
    }

    pub fn prepare(
        mut self,
        authority: &Coordinator,
        session: vault_protocol::SessionId,
        intent: &ApprovalIntent,
        proof: VerifiedAssertion,
        presence: PresenceObservation,
    ) -> Result<PreparedFolder, ApprovalDeclined> {
        authority
            .validate_worker_attachment(session, intent.execution)
            .map_err(|_| ApprovalDeclined)?;
        let prepared = PreparedFolder::verify(
            authority,
            intent.execution,
            FolderBinding {
                session,
                vault: intent.vault,
                resources: self.resources,
                migrated_path: self.migrated_path,
                navigation_only: self.navigation_only,
                mapped_children: self.mapped_children,
                store: self.store,
            },
            &mut self.ledger,
            proof,
            presence,
        )
        .map_err(|_| ApprovalDeclined)?;
        Ok(prepared.with_storage_pins(self.storage_pins))
    }

    /// ADR 0766 stage 1: prepare this folder from a collection key that a
    /// live, hardware-approved folder session already released. The caller has
    /// checked that the key belongs to this collection.
    pub fn prepare_unlocked(
        self,
        authority: &Coordinator,
        session: vault_protocol::SessionId,
        intent: &ApprovalIntent,
        key: Arc<vault_core::storage::envelope::CollectionKey>,
        apps: Arc<BTreeMap<ProfileId, Mode>>,
    ) -> Result<PreparedFolder, ApprovalDeclined> {
        authority
            .validate_worker_attachment(session, intent.execution)
            .map_err(|_| ApprovalDeclined)?;
        if let Some(expected) = self.expected_head
            && self.store.head(&key).map_err(|_| ApprovalDeclined)? != Some(expected)
        {
            return Err(ApprovalDeclined);
        }
        let prepared = PreparedFolder::from_unlocked_navigation(
            authority,
            intent.execution,
            intent.credential,
            FolderBinding {
                session,
                vault: intent.vault,
                resources: self.resources,
                migrated_path: self.migrated_path,
                navigation_only: self.navigation_only,
                mapped_children: self.mapped_children,
                store: self.store,
            },
            key,
            apps,
        )
        .map_err(|_| ApprovalDeclined)?;
        Ok(prepared.with_storage_pins(self.storage_pins))
    }
}

impl VaultPaths {
    fn require_collection_replication(
        &self,
        collection: CollectionIdentity,
        store: Store,
    ) -> Store {
        match self.replicas.get(&collection.collection) {
            Some(replica) => store.with_replication(replica.clone()),
            None => store,
        }
    }

    fn is_database_collection(&self, collection: [u8; 16]) -> bool {
        self.databases
            .values()
            .chain(self.postgres.values().map(|server| &server.database))
            .any(|database| database.collection.collection == collection)
    }
}

pub struct RecoverySources<'a> {
    pub ledger: Ledger,
    pub recipient: RecipientIdentity,
    pub affected: PrincipalId,
    pub affected_label: &'a str,
    pub registration: &'a VaultRegistration,
    pub stores: Vec<(CollectionIdentity, Store)>,
    pub servers: Vec<ServerBinding>,
    pub sql_servers: Vec<ServerBinding>,
}

pub struct LocalShareSources<'a> {
    pub scope: ShareScope,
    pub(super) protected_binding: Option<[u8; 32]>,
    pub ledger: Ledger,
    pub owner: CurrentEnrollment,
    pub recipient: CurrentEnrollment,
    pub owner_label: &'a str,
    pub recipient_label: &'a str,
    pub vault_label: &'a str,
    pub resource_name: Name,
    _directory: File,
}

#[derive(Debug)]
pub enum ShareSourceError {
    UnknownBinding,
    ServiceIdentity(ipc_windows::Error),
    Directory(io::Error),
    LedgerOpen(windows_key::Error),
    Ledger(ledger::Error),
}

pub type ImportSources<'a> = SetupSources<'a, ConfiguredImport>;
pub type MigrationSources<'a> = SetupSources<'a, ConfiguredMigration>;

pub struct SetupSources<'a, C> {
    pub configured: &'a C,
    pub operator_label: &'a str,
    pub vault_label: &'a str,
    pub ledger: Ledger,
    pub enrollment: CurrentEnrollment,
    pub store: Store,
    _directory: File,
}

pub struct ServerSetupSources<'a> {
    pub configured: &'a PostgresSetup,
    pub operator_label: &'a str,
    pub vault_label: &'a str,
    pub database_label: &'a str,
    pub ledger: Ledger,
    pub enrollment: CurrentEnrollment,
    _ledger_directory: File,
}

#[derive(Debug)]
pub enum ImportSourceError {
    Authority(coordinator::Error),
    ServiceIdentity(ipc_windows::Error),
    Directory(io::Error),
    UnknownBinding,
    LedgerOpen(windows_key::Error),
    Ledger(ledger::Error),
    Store(sqlite::Error),
}

#[derive(Debug)]
pub enum RecoverySourceError {
    Authority(coordinator::Error),
    UnknownBinding,
    LedgerOpen(windows_key::Error),
    Ledger(ledger::Error),
    Store(sqlite::Error),
}

/// An exact device selection authorized by service management.
pub struct AssociationRequest<'a> {
    pub vault: VaultId,
    pub principal: PrincipalId,
    pub credential: [u8; 16],
    pub instance_id: &'a str,
    pub deadline: Instant,
}

#[derive(Debug)]
pub enum AssociationError {
    UnknownBinding,
    LedgerUnavailable,
    StaleEnrollment,
    Connection(windows::Error),
    Expired,
    QueueUnavailable,
}

fn open_setup_enrollment(
    paths: &VaultPaths,
    attempt: SetupAttempt,
    execution: ExecutionIdentity,
) -> Result<(Ledger, CurrentEnrollment), ImportSourceError> {
    let scope = attempt.scope();
    let vault = scope.collection.vault;
    let ledger =
        windows_key::open(&paths.ledger_directory, vault).map_err(ImportSourceError::LedgerOpen)?;
    let enrollment = ledger
        .current(scope.credential)
        .map_err(ImportSourceError::Ledger)?;
    let recipient = enrollment.credential.recipient();
    if recipient.vault != vault
        || recipient.principal != execution.principal
        || recipient.record_id != scope.credential
    {
        return Err(ImportSourceError::UnknownBinding);
    }
    Ok((ledger, enrollment))
}

impl Catalog {
    pub(super) fn owned_document_collection(
        &self,
        vault: VaultId,
        resource: ResourceId,
        principal: PrincipalId,
        credential: [u8; 16],
    ) -> Option<CollectionIdentity> {
        let paths = self.vaults.get(&vault)?;
        if paths.databases.contains_key(&resource) || paths.postgres.contains_key(&resource) {
            return None;
        }
        let owner = service_user_sid().ok()?;
        let _directory = pin_service_directory(&paths.ledger_directory, &owner).ok()?;
        let ledger = windows_key::open(&paths.ledger_directory, vault).ok()?;
        let enrollment = ledger.current(credential).ok()?;
        let recipient = enrollment.credential.recipient();
        if recipient.vault != vault
            || recipient.record_id != credential
            || recipient.principal != principal
        {
            return None;
        }
        let entry = ledger.owned_document_resource(resource, credential).ok()?;
        document_store_path(paths, entry.collection).ok()?;
        Some(entry.collection)
    }
    pub(super) fn explorer_migrated_root(
        &self,
        vault: VaultId,
        resources: &[[u8; 16]],
    ) -> Option<MigratedDirectory> {
        let mut matches = self
            .vaults
            .get(&vault)?
            .folder_migrations
            .iter()
            .filter(|(_, migration)| migration.resources.covers_batch(resources));
        let (&collection, _) = matches.next()?;
        matches.next().is_none().then_some(MigratedDirectory {
            collection,
            anchor: None,
            depth: None,
        })
    }

    pub(super) fn migrated_neighbor(
        &self,
        collection: CollectionIdentity,
        source: ResourceId,
        depth: usize,
        child: Option<&str>,
    ) -> Option<MigratedDirectory> {
        let migration = self
            .vaults
            .get(&collection.vault)?
            .folder_migrations
            .get(&collection.collection)?;
        if migration.scope.collection != collection {
            return None;
        }
        Some(MigratedDirectory {
            collection: collection.collection,
            anchor: match child {
                Some(name) => Some(migration.resources.child_anchor(source, depth, name)?),
                None => migration.resources.parent_anchor(source, depth)?,
            },
            depth: Some(if child.is_some() {
                depth.checked_add(1)?
            } else {
                depth.checked_sub(1)?
            }),
        })
    }

    pub(super) fn migrated_directory_grants(
        &self,
        vault: VaultId,
        principal: PrincipalId,
        directory: MigratedDirectory,
    ) -> Option<(
        Option<CollectionIdentity>,
        crate::documents::migration::FolderGrantScope,
    )> {
        let migration = self
            .vaults
            .get(&vault)?
            .folder_migrations
            .get(&directory.collection)?;
        let mapped = migration
            .resources
            .directory_resources(directory.anchor, directory.depth)?;
        Some((
            (migration.operator == principal).then_some(migration.scope.collection),
            mapped.grants,
        ))
    }

    pub(super) fn owned_folder_collection(
        &self,
        vault: VaultId,
        resource_ids: &[[u8; 16]],
        principal: PrincipalId,
        credential: [u8; 16],
    ) -> Option<CollectionIdentity> {
        let paths = self.vaults.get(&vault)?;
        if resource_ids.len() > vault_protocol::folder::MAX_FILES
            || resource_ids
                .iter()
                .copied()
                .map(ResourceId)
                .any(|resource| {
                    paths.databases.contains_key(&resource)
                        || paths.postgres.contains_key(&resource)
                })
        {
            return None;
        }
        let owner = service_user_sid().ok()?;
        let _directory = pin_service_directory(&paths.ledger_directory, &owner).ok()?;
        let ledger = windows_key::open(&paths.ledger_directory, vault).ok()?;
        let resources: Vec<_> = resource_ids.iter().copied().map(ResourceId).collect();
        let owned =
            match dedicated_folder_resources(paths, &ledger, &resources, credential, principal)
                .ok()?
            {
                Some(owned) => owned,
                None => ledger
                    .owned_folder_resources(&resources, credential, principal)
                    .ok()?,
            };
        document_store_path(paths, owned.collection).ok()?;
        Some(owned.collection)
    }

    /// Resolve the exact protected share against both live ledger records.
    /// Only the trusted caller receives labels for its restricted prompts.
    pub fn permits_local_share(&self, owner: PrincipalId, invitation: Invitation) -> bool {
        self.local_share(
            invitation.vault,
            invitation.resource,
            invitation.mode,
            owner,
            PrincipalId(invitation.recipient),
        )
        .is_some()
    }

    fn local_share(
        &self,
        vault: VaultId,
        resource: ResourceId,
        mode: Mode,
        owner: PrincipalId,
        recipient: PrincipalId,
    ) -> Option<(&VaultPaths, &ConfiguredShare)> {
        let paths = self.vaults.get(&vault)?;
        let configured = paths.local_shares.get(&(owner, recipient, resource))?;
        (configured.mode == mode).then_some((paths, configured))
    }

    pub(super) fn permits_hosted_removal(
        &self,
        owner: PrincipalId,
        invitation: Invitation,
    ) -> bool {
        self.hosted_share(owner, invitation, false).is_some()
    }

    pub(super) fn permits_protected_share(
        &self,
        owner: PrincipalId,
        invitation: Invitation,
    ) -> bool {
        self.hosted_share(owner, invitation, true).is_some()
    }

    fn hosted_share(
        &self,
        owner: PrincipalId,
        invitation: Invitation,
        protected: bool,
    ) -> Option<(&VaultPaths, ConfiguredShare)> {
        let recipient = PrincipalId(invitation.recipient);
        let (configured, owner_credential) = self
            .hosted_share_owners
            .get(&(invitation.vault, invitation.resource))?;
        let native = self
            .protected_share_files
            .get(&(invitation.vault, invitation.resource));
        if *configured != owner
            || recipient == owner
            || protected != native.is_some()
            || (invitation.mode == Mode::Edit && !native.is_some_and(|file| file.edit))
        {
            return None;
        }
        let recipient_credential = *self
            .hosted_share_recipients
            .get(&(recipient, invitation.vault))?;
        let paths = self.vaults.get(&invitation.vault)?;
        Some((
            paths,
            ConfiguredShare {
                owner_credential: *owner_credential,
                recipient_credential,
                mode: invitation.mode,
            },
        ))
    }

    pub fn resolve_local_share(
        &self,
        invitation: Invitation,
        owner: PrincipalId,
        removing: bool,
    ) -> Result<LocalShareSources<'_>, ShareSourceError> {
        self.resolve_share(invitation, owner, removing, false, false)
    }

    pub(super) fn resolve_hosted_removal(
        &self,
        invitation: Invitation,
        owner: PrincipalId,
    ) -> Result<LocalShareSources<'_>, ShareSourceError> {
        self.resolve_share(invitation, owner, true, true, false)
    }

    pub(super) fn resolve_protected_share(
        &self,
        invitation: Invitation,
        owner: PrincipalId,
    ) -> Result<LocalShareSources<'_>, ShareSourceError> {
        self.resolve_share(invitation, owner, true, true, true)
    }

    fn resolve_share(
        &self,
        invitation: Invitation,
        owner: PrincipalId,
        removing: bool,
        hosted: bool,
        protected: bool,
    ) -> Result<LocalShareSources<'_>, ShareSourceError> {
        let Invitation {
            vault,
            resource,
            mode,
            recipient,
        } = invitation;
        let recipient = PrincipalId(recipient);
        let binding = if hosted {
            self.hosted_share(owner, invitation, protected)
        } else {
            self.local_share(vault, resource, mode, owner, recipient)
                .map(|(paths, configured)| (paths, *configured))
        };
        let (paths, configured) = binding.ok_or(ShareSourceError::UnknownBinding)?;
        let owner_label = self
            .users
            .get(&owner)
            .ok_or(ShareSourceError::UnknownBinding)?;
        let recipient_label = self
            .users
            .get(&recipient)
            .ok_or(ShareSourceError::UnknownBinding)?;
        let vault_label = paths
            .registration
            .as_ref()
            .ok_or(ShareSourceError::UnknownBinding)?
            .label();
        let service = service_user_sid().map_err(ShareSourceError::ServiceIdentity)?;
        let directory = open_service_directory(&paths.ledger_directory, &service)
            .map_err(ShareSourceError::Directory)?;
        let ledger = windows_key::open(&paths.ledger_directory, vault)
            .map_err(ShareSourceError::LedgerOpen)?;
        let owner_credential = if hosted {
            ledger
                .reconcile_credential(owner, configured.owner_credential)
                .map_err(ShareSourceError::Ledger)?
                .ok_or(ShareSourceError::UnknownBinding)?
        } else {
            configured.owner_credential
        };
        let sender = ledger
            .current(owner_credential)
            .map_err(ShareSourceError::Ledger)?;
        let receiver = ledger
            .current(configured.recipient_credential)
            .map_err(ShareSourceError::Ledger)?;
        let sender_identity = sender.credential.recipient();
        let receiver_identity = receiver.credential.recipient();
        if sender_identity.principal != owner || receiver_identity.principal != recipient {
            return Err(ShareSourceError::UnknownBinding);
        }
        let native = self
            .protected_share_files
            .get(&(vault, resource))
            .filter(|_| protected);
        let resource_name = if let Some(native) = native {
            native.name.clone()
        } else {
            let entry = if hosted {
                ledger.owned_document_resource(resource, owner_credential)
            } else if removing {
                ledger.share_removal_resource(
                    resource,
                    configured.owner_credential,
                    configured.recipient_credential,
                    owner,
                    mode,
                )
            } else {
                ledger.resource_for_mode(resource, configured.owner_credential, mode)
            }
            .map_err(ShareSourceError::Ledger)?;
            if !paths.collections.contains_key(&entry.collection.collection)
                || paths.is_database_collection(entry.collection.collection)
            {
                return Err(ShareSourceError::UnknownBinding);
            }
            entry.name
        };
        Ok(LocalShareSources {
            protected_binding: native.map(|file| file.binding),
            scope: ShareScope {
                owner: sender_identity,
                recipient: receiver_identity,
                resource,
                mode,
            },
            ledger,
            owner: sender,
            recipient: receiver,
            owner_label,
            recipient_label,
            vault_label,
            resource_name,
            _directory: directory,
        })
    }

    pub(super) fn observed_file_copy(
        &self,
        authority: &Coordinator,
        vault: VaultId,
        ticket: RequestId,
        receipt_owner: ReceiptOwner,
    ) -> Result<vault_protocol::broker::file_copy::State, Refusal> {
        let paths = self.vaults.get(&vault).ok_or(Refusal::Denied)?;
        let owner = service_user_sid().map_err(|_| Refusal::Unavailable)?;
        let _ledger_pin = pin_service_directory(&paths.ledger_directory, &owner)
            .map_err(|_| Refusal::Unavailable)?;
        let ledger =
            windows_key::open(&paths.ledger_directory, vault).map_err(|_| Refusal::Unavailable)?;
        let binding = match ledger.file_import_binding(ticket, receipt_owner) {
            Ok(Some(binding)) => binding,
            Ok(None) => {
                let binding = ledger
                    .folder_copy_binding(ticket, receipt_owner)
                    .map_err(|error| match error {
                        crate::auth::ledger::Error::ApprovalMismatch => Refusal::Denied,
                        _ => Refusal::Unavailable,
                    })?
                    .ok_or(Refusal::Denied)?;
                return Ok(
                    match Self::reconcile_folder_copy(paths, &owner, &ledger, binding) {
                        Ok(Some(count)) => {
                            self.publish_folder_copy_access(authority, &ledger, binding, None);
                            vault_protocol::broker::file_copy::State::FolderCommitted(count)
                        }
                        _ => vault_protocol::broker::file_copy::State::Unconfirmed,
                    },
                );
            }
            Err(crate::auth::ledger::Error::ApprovalMismatch) => return Err(Refusal::Denied),
            Err(_) => return Err(Refusal::Unavailable),
        };
        let outcome = Self::reconcile_file_copy(paths, &owner, &ledger, binding)?;
        if matches!(
            outcome,
            vault_protocol::broker::file_copy::State::Committed(_)
        ) {
            self.publish_file_copy_access(authority, &ledger, binding);
        }
        Ok(outcome)
    }

    pub(super) fn publish_file_copy_access(
        &self,
        authority: &Coordinator,
        ledger: &Ledger,
        binding: ledger::file_imports::Binding,
    ) {
        let principal = binding.owner.principal;
        let vault = binding.scope.collection.vault;
        if !authority.needs_file_copy_access(principal, binding.scope) {
            return;
        }
        let Some(paths) = self.vaults.get(&vault) else {
            return;
        };
        if paths.databases.contains_key(&binding.scope.resource)
            || paths.postgres.contains_key(&binding.scope.resource)
            || document_store_path(paths, binding.scope.collection).is_err()
        {
            return;
        }
        let Some(&root) = self.local_enrollment_roots.get(&(principal, vault)) else {
            return;
        };
        let Ok(Some(credential)) = ledger.reconcile_credential(principal, root) else {
            return;
        };
        let Ok(directories) = ledger.verify_file_copy_owner(binding, credential) else {
            return;
        };
        if paths
            .first_imports
            .get(&binding.scope.collection.collection)
            .is_some_and(|root| {
                root.resource == binding.scope.anchor && root.collection == binding.scope.collection
            })
        {
            let _ = authority.grant_committed_folder_file(principal, binding.scope, directories);
        } else {
            let _ = authority.grant_committed_file_copy(principal, binding.scope);
        }
    }

    pub(super) fn publish_folder_copy_access(
        &self,
        authority: &Coordinator,
        ledger: &Ledger,
        binding: ledger::file_imports::Binding,
        live: Option<crate::sessions::ExecutionIdentity>,
    ) {
        let principal = binding.owner.principal;
        let vault = binding.scope.collection.vault;
        let Some(&root) = self.local_enrollment_roots.get(&(principal, vault)) else {
            return;
        };
        let Ok(Some(credential)) = ledger.reconcile_credential(principal, root) else {
            return;
        };
        let Some(paths) = self.vaults.get(&vault) else {
            return;
        };
        let Ok(resources) = ledger.folder_copy_resources(binding, credential) else {
            return;
        };
        for (resource, directories) in resources {
            if paths.databases.contains_key(&resource) || paths.postgres.contains_key(&resource) {
                continue;
            }
            let scope = coordinator::FileImportScope {
                resource,
                ..binding.scope
            };
            if authority.needs_file_copy_access(principal, scope)
                && authority
                    .grant_committed_folder_file(principal, scope, directories)
                    .is_ok()
                && let Some(execution) = live.filter(|_| binding.credential == credential)
            {
                authority.record_live_file_copy(execution, credential, scope);
            }
        }
    }

    fn reconcile_file_copy(
        paths: &VaultPaths,
        owner: &str,
        ledger: &Ledger,
        binding: ledger::file_imports::Binding,
    ) -> Result<vault_protocol::broker::file_copy::State, Refusal> {
        use vault_protocol::broker::file_copy::State;
        let path = document_store_path(paths, binding.scope.collection)
            .map_err(|_| Refusal::Unavailable)?;
        let _collection_pin =
            pin_service_directory(path.parent().ok_or(Refusal::Unavailable)?, owner)
                .map_err(|_| Refusal::Unavailable)?;
        let configured = paths
            .first_imports
            .get(&binding.scope.collection.collection);
        match ledger.reconcile_file_import(binding, path, configured) {
            Ok(Some(_)) => Ok(State::Committed(binding.scope.resource)),
            Ok(None) | Err(_) => Ok(State::Unconfirmed),
        }
    }

    /// Advance a bounded recovery sweep over one protected vault ledger.
    pub(super) fn recover_file_copy_page(
        &self,
        authority: &Coordinator,
        vault: VaultId,
        owner: &str,
        mut after: Option<RequestId>,
        folders: bool,
        mut stopped: impl FnMut() -> bool,
    ) -> Result<Option<RequestId>, Refusal> {
        let paths = self.vaults.get(&vault).ok_or(Refusal::Denied)?;
        let _ledger_pin = pin_service_directory(&paths.ledger_directory, owner)
            .map_err(|_| Refusal::Unavailable)?;
        let ledger =
            windows_key::open(&paths.ledger_directory, vault).map_err(|_| Refusal::Unavailable)?;
        for _ in 0..32 {
            if stopped() {
                return Ok(None);
            }
            let next = if folders {
                ledger.next_folder_copy(after)
            } else {
                ledger.next_file_import(after)
            };
            let Some((ticket, scanned)) = next.map_err(|_| Refusal::Unavailable)? else {
                return Ok(None);
            };
            // An unreadable row or absent commit does not stop the sweep.
            if let Ok((binding, finished)) = scanned {
                if folders {
                    if finished
                        || Self::reconcile_folder_copy(paths, owner, &ledger, binding)
                            .is_ok_and(|count| count.is_some())
                    {
                        self.publish_folder_copy_access(authority, &ledger, binding, None);
                    }
                } else if finished
                    || matches!(
                        Self::reconcile_file_copy(paths, owner, &ledger, binding),
                        Ok(vault_protocol::broker::file_copy::State::Committed(_))
                    )
                {
                    self.publish_file_copy_access(authority, &ledger, binding);
                }
            }
            after = Some(ticket);
        }
        Ok(after)
    }

    fn reconcile_folder_copy(
        paths: &VaultPaths,
        owner: &str,
        ledger: &Ledger,
        binding: ledger::file_imports::Binding,
    ) -> Result<Option<u32>, Refusal> {
        let configured = paths
            .first_imports
            .get(&binding.scope.collection.collection)
            .ok_or(Refusal::Denied)?;
        let path = document_store_path(paths, binding.scope.collection)
            .map_err(|_| Refusal::Unavailable)?;
        let _collection_pin =
            pin_service_directory(path.parent().ok_or(Refusal::Unavailable)?, owner)
                .map_err(|_| Refusal::Unavailable)?;
        ledger
            .reconcile_folder_copy(binding, configured, path)
            .map_err(|_| Refusal::Unavailable)
    }

    /// Select the protected inventory for the operator before admission.
    pub fn first_import(
        &self,
        operator: PrincipalId,
        vault: VaultId,
        collection: [u8; 16],
    ) -> Option<&ConfiguredImport> {
        let import = self.vaults.get(&vault)?.first_imports.get(&collection)?;
        (import.operator == operator).then_some(import)
    }

    pub fn resolve_first_import(
        &self,
        authority: &Coordinator,
        attempt: SetupAttempt,
        execution: ExecutionIdentity,
    ) -> Result<ImportSources<'_>, ImportSourceError> {
        authority
            .require_setup(attempt, execution)
            .map_err(ImportSourceError::Authority)?;
        let (paths, configured) = self.setup_target(attempt, execution, false)?;
        self.open_setup_sources(authority, attempt, execution, paths, configured)
    }

    pub(super) fn resolve_dedicated_root(
        &self,
        authority: &Coordinator,
        attempt: SetupAttempt,
        execution: ExecutionIdentity,
    ) -> Result<ImportSources<'_>, ImportSourceError> {
        authority
            .require_setup(attempt, execution)
            .map_err(ImportSourceError::Authority)?;
        let (paths, configured) = self.setup_target(attempt, execution, true)?;
        self.open_setup_sources(authority, attempt, execution, paths, configured)
    }

    pub(super) fn inspect_dedicated_root(
        &self,
        authority: &Coordinator,
        attempt: SetupAttempt,
        execution: ExecutionIdentity,
    ) -> Result<FolderMigrationStatus, ImportSourceError> {
        let inputs = self.resolve_dedicated_root(authority, attempt, execution)?;
        let status = inputs
            .ledger
            .folder_migration_status(attempt.scope(), execution.principal)
            .map_err(ImportSourceError::Ledger)?;
        authority
            .require_setup(attempt, execution)
            .map_err(ImportSourceError::Authority)?;
        Ok(status)
    }

    pub fn database_setup(
        &self,
        operator: PrincipalId,
        vault: VaultId,
        collection: [u8; 16],
    ) -> Option<&ConfiguredSetup> {
        let configured = self.vaults.get(&vault)?.database_setups.get(&collection)?;
        (configured.operator == operator).then_some(configured)
    }

    pub fn resolve_database_setup(
        &self,
        authority: &Coordinator,
        attempt: SetupAttempt,
        execution: ExecutionIdentity,
    ) -> Result<SetupSources<'_, ConfiguredSetup>, ImportSourceError> {
        authority
            .require_setup(attempt, execution)
            .map_err(ImportSourceError::Authority)?;
        let scope = attempt.scope();
        let paths = self
            .vaults
            .get(&scope.collection.vault)
            .ok_or(ImportSourceError::UnknownBinding)?;
        let configured = paths
            .database_setups
            .get(&scope.collection.collection)
            .filter(|configured| {
                attempt.is_database()
                    && configured.operator == execution.principal
                    && configured.scope() == scope
            })
            .ok_or(ImportSourceError::UnknownBinding)?;
        self.open_setup_sources(authority, attempt, execution, paths, configured)
    }

    pub(super) fn inspect_database_setup(
        &self,
        authority: &Coordinator,
        attempt: SetupAttempt,
        execution: ExecutionIdentity,
    ) -> Result<CollectionImportStatus, ImportSourceError> {
        let inputs = self.resolve_database_setup(authority, attempt, execution)?;
        let status = inputs
            .ledger
            .first_import_status(attempt.scope(), execution.principal)
            .map_err(ImportSourceError::Ledger)?;
        authority
            .require_setup(attempt, execution)
            .map_err(ImportSourceError::Authority)?;
        Ok(status)
    }

    pub(crate) fn server_setup(
        &self,
        operator: PrincipalId,
        vault: VaultId,
        collection: [u8; 16],
        engine: crate::databases::server_setup::Engine,
    ) -> Option<&crate::databases::server_setup::ConfiguredSetup> {
        use crate::databases::server_setup::Engine;
        let paths = self.vaults.get(&vault)?;
        let configured = match engine {
            Engine::Postgres => paths.postgres_setups.get(&collection)?,
            Engine::SqlServer => paths.sql_server_setups.get(&collection)?,
        };
        (configured.operator == operator && configured.engine == engine).then_some(configured)
    }

    pub(crate) fn resolve_server_setup(
        &self,
        authority: &Coordinator,
        attempt: SetupAttempt,
        execution: ExecutionIdentity,
        engine: crate::databases::server_setup::Engine,
    ) -> Result<ServerSetupSources<'_>, ImportSourceError> {
        use crate::databases::server_setup::Engine;
        authority
            .require_setup(attempt, execution)
            .map_err(ImportSourceError::Authority)?;
        let scope = attempt.scope();
        let vault = scope.collection.vault;
        let paths = self
            .vaults
            .get(&vault)
            .ok_or(ImportSourceError::UnknownBinding)?;
        let configured = self
            .server_setup(
                execution.principal,
                vault,
                scope.collection.collection,
                engine,
            )
            .filter(|configured| attempt.is_database() && configured.scope() == scope)
            .ok_or(ImportSourceError::UnknownBinding)?;
        let (resource, database, destination) = match engine {
            Engine::Postgres => {
                let server = paths
                    .postgres
                    .get(&configured.resource)
                    .ok_or(ImportSourceError::UnknownBinding)?;
                (
                    server.resource,
                    &server.database,
                    server.destination_binding(),
                )
            }
            Engine::SqlServer => {
                let server = paths
                    .sql_server
                    .get(&configured.resource)
                    .ok_or(ImportSourceError::UnknownBinding)?;
                (
                    server.resource,
                    &server.database,
                    server.destination_binding(),
                )
            }
        };
        if resource != configured.resource
            || database.collection != configured.collection
            || destination != configured.destination
        {
            return Err(ImportSourceError::UnknownBinding);
        }
        let operator_label = self
            .users
            .get(&execution.principal)
            .ok_or(ImportSourceError::UnknownBinding)?;
        let vault_label = paths
            .registration
            .as_ref()
            .ok_or(ImportSourceError::UnknownBinding)?
            .label();
        let owner = service_user_sid().map_err(ImportSourceError::ServiceIdentity)?;
        let directory = open_service_directory(&paths.ledger_directory, &owner)
            .map_err(ImportSourceError::Directory)?;
        let (ledger, enrollment) = open_setup_enrollment(paths, attempt, execution)?;
        authority
            .require_setup(attempt, execution)
            .map_err(ImportSourceError::Authority)?;
        Ok(ServerSetupSources {
            configured,
            operator_label,
            vault_label,
            database_label: &database.label,
            ledger,
            enrollment,
            _ledger_directory: directory,
        })
    }

    pub(super) fn inspect_server_setup(
        &self,
        authority: &Coordinator,
        attempt: SetupAttempt,
        execution: ExecutionIdentity,
        engine: crate::databases::server_setup::Engine,
    ) -> Result<CollectionImportStatus, ImportSourceError> {
        use crate::databases::server_setup::Engine;
        let inputs = self.resolve_server_setup(authority, attempt, execution, engine)?;
        let status = inputs
            .ledger
            .first_import_status(attempt.scope(), execution.principal)
            .map_err(ImportSourceError::Ledger)?;
        if let CollectionImportStatus::Committed(_) = status {
            let configured = inputs.configured;
            match engine {
                Engine::Postgres => inputs.ledger.postgres_resource(
                    configured.resource,
                    configured.credential,
                    configured.operator,
                    configured.collection,
                    configured.destination,
                ),
                Engine::SqlServer => inputs.ledger.sqlserver_resource(
                    configured.resource,
                    configured.credential,
                    configured.operator,
                    configured.collection,
                    configured.destination,
                ),
            }
            .map_err(ImportSourceError::Ledger)?;
        }
        authority
            .require_setup(attempt, execution)
            .map_err(ImportSourceError::Authority)?;
        Ok(status)
    }

    pub fn folder_migration(
        &self,
        operator: PrincipalId,
        vault: VaultId,
        collection: [u8; 16],
    ) -> Option<&ConfiguredMigration> {
        let migration = self
            .vaults
            .get(&vault)?
            .folder_migrations
            .get(&collection)?;
        (migration.operator == operator).then_some(migration)
    }

    pub fn resolve_folder_migration(
        &self,
        authority: &Coordinator,
        attempt: SetupAttempt,
        execution: ExecutionIdentity,
    ) -> Result<MigrationSources<'_>, ImportSourceError> {
        authority
            .require_setup(attempt, execution)
            .map_err(ImportSourceError::Authority)?;
        let (paths, configured) = self.folder_target(attempt, execution)?;
        self.open_setup_sources(authority, attempt, execution, paths, configured)
    }

    pub(crate) fn inspect_folder_migration(
        &self,
        authority: &Coordinator,
        attempt: SetupAttempt,
        execution: ExecutionIdentity,
    ) -> Result<crate::auth::ledger::FolderMigrationStatus, ImportSourceError> {
        authority
            .require_setup(attempt, execution)
            .map_err(ImportSourceError::Authority)?;
        let (paths, configured) = self.folder_target(attempt, execution)?;
        let scope = configured.scope;
        let ledger = windows_key::open(&paths.ledger_directory, scope.collection.vault)
            .map_err(ImportSourceError::LedgerOpen)?;
        let status = ledger
            .folder_migration_status(
                crate::coordinator::SetupScope {
                    inventory: configured.resources.checkpoint_binding(scope.inventory),
                    ..scope
                },
                execution.principal,
            )
            .map_err(ImportSourceError::Ledger)?;
        authority
            .require_setup(attempt, execution)
            .map_err(ImportSourceError::Authority)?;
        Ok(status)
    }

    fn folder_target(
        &self,
        attempt: SetupAttempt,
        execution: ExecutionIdentity,
    ) -> Result<(&VaultPaths, &ConfiguredMigration), ImportSourceError> {
        let scope = attempt.scope();
        let paths = self
            .vaults
            .get(&scope.collection.vault)
            .ok_or(ImportSourceError::UnknownBinding)?;
        let configured = paths
            .folder_migrations
            .get(&scope.collection.collection)
            .filter(|migration| {
                migration.operator == execution.principal && migration.scope == scope
            })
            .ok_or(ImportSourceError::UnknownBinding)?;
        Ok((paths, configured))
    }

    fn open_setup_sources<'a, C>(
        &'a self,
        authority: &Coordinator,
        attempt: SetupAttempt,
        execution: ExecutionIdentity,
        paths: &'a VaultPaths,
        configured: &'a C,
    ) -> Result<SetupSources<'a, C>, ImportSourceError> {
        let scope = attempt.scope();
        let collection = scope.collection;
        let path = paths
            .collections
            .get(&collection.collection)
            .ok_or(ImportSourceError::UnknownBinding)?;
        let operator_label = self
            .users
            .get(&execution.principal)
            .ok_or(ImportSourceError::UnknownBinding)?;
        let vault_label = paths
            .registration
            .as_ref()
            .ok_or(ImportSourceError::UnknownBinding)?
            .label();
        let (ledger, enrollment) = open_setup_enrollment(paths, attempt, execution)?;
        let owner = service_user_sid().map_err(ImportSourceError::ServiceIdentity)?;
        let parent = path.parent().ok_or(ImportSourceError::UnknownBinding)?;
        let directory =
            open_service_directory(parent, &owner).map_err(ImportSourceError::Directory)?;
        let store = Store::open(path, collection).map_err(ImportSourceError::Store)?;
        let store = paths.require_collection_replication(collection, store);
        authority
            .require_setup(attempt, execution)
            .map_err(ImportSourceError::Authority)?;
        Ok(SetupSources {
            configured,
            operator_label,
            vault_label,
            ledger,
            enrollment,
            store,
            _directory: directory,
        })
    }

    pub(super) fn inspect_first_import(
        &self,
        authority: &Coordinator,
        attempt: SetupAttempt,
        execution: ExecutionIdentity,
    ) -> Result<CollectionImportStatus, ImportSourceError> {
        authority
            .require_setup(attempt, execution)
            .map_err(ImportSourceError::Authority)?;
        let (paths, configured) = self.setup_target(attempt, execution, false)?;
        let ledger = windows_key::open(&paths.ledger_directory, configured.collection.vault)
            .map_err(ImportSourceError::LedgerOpen)?;
        let status = ledger
            .first_import_status(attempt.scope(), execution.principal)
            .map_err(ImportSourceError::Ledger)?;
        authority
            .require_setup(attempt, execution)
            .map_err(ImportSourceError::Authority)?;
        Ok(status)
    }

    fn setup_target(
        &self,
        attempt: SetupAttempt,
        execution: ExecutionIdentity,
        dedicated: bool,
    ) -> Result<(&VaultPaths, &ConfiguredImport), ImportSourceError> {
        let collection = attempt.scope().collection;
        let paths = self
            .vaults
            .get(&collection.vault)
            .ok_or(ImportSourceError::UnknownBinding)?;
        let configured = paths
            .first_imports
            .get(&collection.collection)
            .filter(|import| {
                import.operator == execution.principal
                    && !attempt.is_database()
                    && if dedicated {
                        import.empty_root_scope().ok() == Some(attempt.scope())
                    } else {
                        import.scope() == attempt.scope()
                    }
            })
            .ok_or(ImportSourceError::UnknownBinding)?;
        Ok((paths, configured))
    }

    pub(super) fn inspect_recovery(
        &self,
        authority: &Coordinator,
        attempt: RecoveryAttempt,
        execution: ExecutionIdentity,
    ) -> Result<RecoveryStatus, RecoverySourceError> {
        authority
            .require_recovery(attempt, execution)
            .map_err(RecoverySourceError::Authority)?;
        let (paths, (affected, recipient)) = self.recovery_target(attempt)?;
        let ledger = windows_key::open(&paths.ledger_directory, attempt.vault())
            .map_err(RecoverySourceError::LedgerOpen)?;
        let status = ledger
            .recovery_status(attempt.lost(), affected, recipient)
            .map_err(RecoverySourceError::Ledger)?;
        authority
            .require_recovery(attempt, execution)
            .map_err(RecoverySourceError::Authority)?;
        Ok(status)
    }

    /// Match a requested credential to the configured enrollment it descends
    /// from. An unresolved request keeps its own ID, so the exact grant check
    /// that follows refuses anything outside the policy.
    pub(super) fn recovery_scope(
        &self,
        authority: &Coordinator,
        operator: PrincipalId,
        vault: VaultId,
        requested: [u8; 16],
    ) -> ([u8; 16], [u8; 16]) {
        let resolve = || {
            // Only an operator with a recovery grant reaches the ledger.
            if !authority.permits_activity_review(operator, vault).ok()? {
                return None;
            }
            let paths = self.vaults.get(&vault)?;
            let owner = service_user_sid().ok()?;
            let _directory = pin_service_directory(&paths.ledger_directory, &owner).ok()?;
            let ledger = windows_key::open(&paths.ledger_directory, vault).ok()?;
            paths
                .recovery_recipients
                .iter()
                .find_map(|(&root, &(affected, recipient))| {
                    let lost = ledger
                        .recovery_descendant(root, affected, recipient, requested)
                        .ok()??;
                    Some((root, lost))
                })
        };
        resolve().unwrap_or((requested, requested))
    }

    fn recovery_target(
        &self,
        attempt: RecoveryAttempt,
    ) -> Result<(&VaultPaths, (PrincipalId, RecipientIdentity)), RecoverySourceError> {
        let paths = self
            .vaults
            .get(&attempt.vault())
            .ok_or(RecoverySourceError::UnknownBinding)?;
        let binding = paths
            .recovery_recipients
            .get(&attempt.root())
            .copied()
            .ok_or(RecoverySourceError::UnknownBinding)?;
        Ok((paths, binding))
    }

    /// Reconcile the authenticated replacement into an existing local policy binding.
    pub(super) fn recovered_local_enrollment(
        &self,
        attempt: RecoveryAttempt,
    ) -> Option<RecipientIdentity> {
        let vault = attempt.vault();
        let (paths, (affected, _)) = self.recovery_target(attempt).ok()?;
        let configured = *self.local_enrollment_roots.get(&(affected, vault))?;
        let owner = service_user_sid().ok()?;
        let _directory = pin_service_directory(&paths.ledger_directory, &owner).ok()?;
        let ledger = windows_key::open(&paths.ledger_directory, vault).ok()?;
        let record_id = ledger
            .reconcile_credential(affected, attempt.lost())
            .ok()??;
        if record_id == attempt.lost()
            || ledger.reconcile_credential(affected, configured).ok()? != Some(record_id)
        {
            return None;
        }
        let recipient = ledger.current(record_id).ok()?.credential.recipient();
        (recipient.vault == vault
            && recipient.principal == affected
            && recipient.record_id == record_id)
            .then_some(recipient)
    }

    /// Resolve recovery only for an admitted local execution. The paths and
    /// package identity come from protected policy and authenticated metadata.
    pub fn resolve_recovery(
        &self,
        authority: &Coordinator,
        attempt: RecoveryAttempt,
        execution: ExecutionIdentity,
    ) -> Result<RecoverySources<'_>, RecoverySourceError> {
        authority
            .require_recovery(attempt, execution)
            .map_err(RecoverySourceError::Authority)?;
        let vault = attempt.vault();
        let (paths, (affected, recipient)) = self.recovery_target(attempt)?;
        let affected_label = self
            .users
            .get(&affected)
            .ok_or(RecoverySourceError::UnknownBinding)?;
        let registration = paths
            .registration
            .as_ref()
            .ok_or(RecoverySourceError::UnknownBinding)?;
        let ledger = windows_key::open(&paths.ledger_directory, vault)
            .map_err(RecoverySourceError::LedgerOpen)?;
        let targets = ledger
            .recovery_targets(attempt.lost(), affected, recipient)
            .map_err(RecoverySourceError::Ledger)?;
        let mut stores = Vec::new();
        let mut servers = Vec::new();
        let mut sql_servers = Vec::new();
        for target in targets {
            match target {
                RecoveryTarget::Local(collection) => {
                    let path = paths
                        .collections
                        .get(&collection.collection)
                        .ok_or(RecoverySourceError::UnknownBinding)?;
                    let store =
                        Store::open(path, collection).map_err(RecoverySourceError::Store)?;
                    stores.push((
                        collection,
                        paths.require_collection_replication(collection, store),
                    ));
                }
                RecoveryTarget::SqlServer(binding) => {
                    let server = paths
                        .sql_server
                        .get(&binding.resource)
                        .ok_or(RecoverySourceError::UnknownBinding)?;
                    if server.resource != binding.resource
                        || server.database.collection != binding.collection
                        || server.destination_binding() != binding.destination
                    {
                        return Err(RecoverySourceError::UnknownBinding);
                    }
                    sql_servers.push(binding);
                }
                RecoveryTarget::Postgres(binding) => {
                    let server = paths
                        .postgres
                        .get(&binding.resource)
                        .ok_or(RecoverySourceError::UnknownBinding)?;
                    if server.resource != binding.resource
                        || server.database.collection != binding.collection
                        || server.destination_binding() != binding.destination
                    {
                        return Err(RecoverySourceError::UnknownBinding);
                    }
                    servers.push(binding);
                }
            }
        }
        authority
            .require_recovery(attempt, execution)
            .map_err(RecoverySourceError::Authority)?;
        Ok(RecoverySources {
            ledger,
            recipient,
            affected,
            affected_label,
            registration,
            stores,
            servers,
            sql_servers,
        })
    }

    pub(super) fn export_receipt(
        &self,
        vault: VaultId,
        ticket: RequestId,
        owner: ReceiptOwner,
    ) -> Result<State, Refusal> {
        let paths = self.vaults.get(&vault).ok_or(Refusal::Denied)?;
        let ledger =
            windows_key::open(&paths.ledger_directory, vault).map_err(|_| Refusal::Unavailable)?;
        ledger
            .observed_export_receipt(vault, ticket, owner)
            .map_err(|_| Refusal::Unavailable)?
            .ok_or(Refusal::Denied)
    }

    pub(super) fn change_receipt(
        &self,
        vault: VaultId,
        ticket: RequestId,
        owner: ReceiptOwner,
        deletion: bool,
    ) -> Result<Option<(ledger::change_receipts::Binding, ChangeState)>, Refusal> {
        let paths = self.vaults.get(&vault).ok_or(Refusal::Denied)?;
        let service = service_user_sid().map_err(|_| Refusal::Unavailable)?;
        let _ledger_path = pin_service_directory(&paths.ledger_directory, &service)
            .map_err(|_| Refusal::Unavailable)?;
        let ledger =
            windows_key::open(&paths.ledger_directory, vault).map_err(|_| Refusal::Unavailable)?;
        let receipt = ledger
            .observed_change_receipt(vault, ticket, owner)
            .map_err(|_| Refusal::Unavailable)?;
        if receipt.is_some_and(|(binding, _)| {
            (binding.kind == ledger::change_receipts::Kind::Delete) != deletion
        }) {
            return Err(Refusal::Denied);
        }
        let Some((binding, ChangeState::Unconfirmed)) = receipt else {
            return Ok(receipt);
        };
        let Some(proof) = ledger
            .observed_change_commit(binding)
            .map_err(|_| Refusal::Unavailable)?
        else {
            return Ok(receipt);
        };
        let Ok(path) = document_store_path(paths, proof.fingerprint.scope) else {
            return Ok(receipt);
        };
        let Some(parent) = path.parent() else {
            return Ok(receipt);
        };
        let Ok(_collection_path) = pin_service_directory(parent, &service) else {
            return Ok(receipt);
        };
        if Store::contains_commit(path, proof.fingerprint).is_ok_and(|found| found)
            && ledger.reconcile_change_commit(binding, proof).is_ok()
        {
            return Ok(Some((binding, ChangeState::Committed(proof.version))));
        }
        Ok(receipt)
    }

    /// Run on a trusted management task after prompting the authorized
    /// operator. A queued proof is subject to the worker's live watch check.
    pub fn queue_association(
        &self,
        sender: &AssociationSender,
        request: AssociationRequest<'_>,
    ) -> Result<(), AssociationError> {
        let association = self.capture_association(request, &|| false, None)?;
        sender
            .try_associate(association)
            .map_err(|_| AssociationError::QueueUnavailable)
    }

    pub(super) fn capture_association(
        &self,
        request: AssociationRequest<'_>,
        cancelled: &dyn Fn() -> bool,
        assisted: Option<(
            vault_protocol::RequestId,
            &crate::ipc::windows::LaunchIdentity,
        )>,
    ) -> Result<QualifiedAssociation, AssociationError> {
        if Instant::now() >= request.deadline {
            return Err(AssociationError::Expired);
        }
        let paths = self
            .vaults
            .get(&request.vault)
            .filter(|_| self.users.contains_key(&request.principal))
            .ok_or(AssociationError::UnknownBinding)?;
        let owner = service_user_sid().map_err(|_| AssociationError::LedgerUnavailable)?;
        let _ledger_directory = pin_service_directory(&paths.ledger_directory, &owner)
            .map_err(|_| AssociationError::LedgerUnavailable)?;
        let ledger = windows_key::open(&paths.ledger_directory, request.vault)
            .map_err(|_| AssociationError::LedgerUnavailable)?;
        let enrollment = ledger
            .current(request.credential)
            .map_err(|_| AssociationError::StaleEnrollment)?;
        let recipient = enrollment.credential.recipient();
        if recipient.vault != request.vault
            || recipient.principal != request.principal
            || recipient.record_id != request.credential
        {
            return Err(AssociationError::UnknownBinding);
        }
        let association = if let Some((ticket, caller)) = assisted {
            QualifiedAssociation::qualify_with_device(
                &enrollment,
                request.instance_id,
                request.deadline,
                paths.device_association,
                cancelled,
                |_| {
                    let handle = crate::ipc::windows::endpoint::presence::receive_device(
                        ticket,
                        caller,
                        request.instance_id,
                        request.deadline,
                        cancelled,
                    )
                    .map_err(|error| windows::Error::Helper(format!("{error:?}")))?;
                    windows::attach_helper_handle(handle, request.deadline)
                },
            )
        } else {
            QualifiedAssociation::qualify_until(
                &enrollment,
                request.instance_id,
                request.deadline,
                paths.device_association,
                cancelled,
            )
        }
        .map_err(AssociationError::Connection)?;
        ledger
            .require_current(&enrollment)
            .map_err(|_| AssociationError::StaleEnrollment)?;
        if Instant::now() >= request.deadline || cancelled() {
            return Err(AssociationError::Expired);
        }
        Ok(association)
    }

    pub(super) fn resolve(
        &self,
        intent: &ApprovalIntent,
        target: DocumentTarget,
    ) -> Result<ResolvedApproval, ApprovalDeclined> {
        self.resolve_document(intent, target, None)
    }

    pub(super) fn resolve_history_retirement(
        &self,
        intent: &ApprovalIntent,
        target: DocumentTarget,
        lease: HistoryRetirementLease,
    ) -> Result<ResolvedApproval, ApprovalDeclined> {
        if !intent.is_metadata_only() {
            return Err(ApprovalDeclined);
        }
        self.resolve_document(intent, target, Some(lease))
    }

    fn resolve_document(
        &self,
        intent: &ApprovalIntent,
        target: DocumentTarget,
        retirement: Option<HistoryRetirementLease>,
    ) -> Result<ResolvedApproval, ApprovalDeclined> {
        if intent.vault != target.vault || intent.resources.as_slice() != [target.resource] {
            return Err(ApprovalDeclined);
        }
        let user_label = self
            .users
            .get(&intent.execution.principal)
            .ok_or(ApprovalDeclined)?;
        let application_label = self
            .applications
            .get(&intent.execution.profile)
            .ok_or(ApprovalDeclined)?;
        let paths = self.vaults.get(&target.vault).ok_or(ApprovalDeclined)?;
        if paths.databases.contains_key(&target.resource)
            || paths.postgres.contains_key(&target.resource)
        {
            return Err(ApprovalDeclined);
        }
        let owner = service_user_sid().map_err(|_| ApprovalDeclined)?;
        let ledger_directory =
            pin_service_directory(&paths.ledger_directory, &owner).map_err(|_| ApprovalDeclined)?;
        let ledger = windows_key::open(&paths.ledger_directory, target.vault)
            .map_err(|_| ApprovalDeclined)?;
        let collection_scope = self
            .collection_app_scopes
            .get(&intent.execution.profile)
            .filter(|scope| !scope.resources.contains(&(target.vault, target.resource)));
        let dedicated = if intent.is_file_import()
            && let Some(configured) = paths.first_imports.values().find(|configured| {
                configured.resource == target.resource
                    && configured.operator == intent.execution.principal
            }) {
            ledger
                .dedicated_copy_target(
                    configured,
                    intent.execution.principal,
                    intent.credential,
                    target.resource,
                )
                .map_err(|_| ApprovalDeclined)?
        } else {
            None
        };
        let (entry, dedicated_copy_root) = if let Some((entry, root)) = dedicated {
            (entry, Some(root))
        } else {
            let entry = if intent.is_file_import()
                || intent.is_document_restore()
                || intent.is_document_delete()
                || collection_scope.is_some()
                || intent.execution.profile == crate::installed_policy::HOST_SNAPSHOT_PROFILE
            {
                ledger.owned_document_resource(target.resource, intent.credential)
            } else if intent.is_document_export() || intent.is_metadata_only() {
                ledger.resource(target.resource, intent.credential)
            } else {
                let mode = intent.editor_mode().ok_or(ApprovalDeclined)?;
                ledger.resource_for_mode(target.resource, intent.credential, mode)
            }
            .map_err(|_| ApprovalDeclined)?;
            (entry, None)
        };
        if collection_scope.is_some_and(|scope| !scope.collections.contains(&entry.collection)) {
            return Err(ApprovalDeclined);
        }
        let (store, collection_directory) =
            open_document_store(paths, &owner, entry.collection, retirement)?;
        Ok(ResolvedApproval {
            user_label: user_label.clone(),
            application_label: application_label.clone(),
            resource_name: entry.name,
            directories: entry.directories,
            collection: entry.collection,
            envelope: entry.envelope,
            dedicated_copy_root,
            ledger,
            store,
            storage_pins: [ledger_directory, collection_directory],
        })
    }

    /// ADR 0766 stage 3: resolve the labels and file names of a live folder
    /// session for its renewal prompt. This opens no storage and reads no
    /// document, and it applies the same ledger and collection-scope checks as
    /// the original folder approval.
    pub(super) fn resolve_folder_renewal(
        &self,
        intent: &ApprovalIntent,
    ) -> Result<ResolvedFolderRenewal, ApprovalDeclined> {
        if !intent.is_metadata_only() {
            return Err(ApprovalDeclined);
        }
        let user_label = self
            .users
            .get(&intent.execution.principal)
            .ok_or(ApprovalDeclined)?;
        let paths = self.vaults.get(&intent.vault).ok_or(ApprovalDeclined)?;
        if intent.resources.iter().any(|resource| {
            paths.databases.contains_key(resource) || paths.postgres.contains_key(resource)
        }) {
            return Err(ApprovalDeclined);
        }
        let owner = service_user_sid().map_err(|_| ApprovalDeclined)?;
        let ledger_directory =
            pin_service_directory(&paths.ledger_directory, &owner).map_err(|_| ApprovalDeclined)?;
        let ledger = windows_key::open(&paths.ledger_directory, intent.vault)
            .map_err(|_| ApprovalDeclined)?;
        let collection_scope = self
            .collection_app_scopes
            .get(&intent.execution.profile)
            .filter(|scope| {
                intent
                    .resources
                    .iter()
                    .any(|&resource| !scope.resources.contains(&(intent.vault, resource)))
            });
        let resources = if let Some(scope) = collection_scope {
            let resources = ledger
                .owned_folder_resources(
                    &intent.resources,
                    intent.credential,
                    intent.execution.principal,
                )
                .map_err(|_| ApprovalDeclined)?;
            if !scope.collections.contains(&resources.collection) {
                return Err(ApprovalDeclined);
            }
            resources
        } else {
            ledger
                .folder_resources(
                    &intent.resources,
                    intent.credential,
                    intent.execution.principal,
                )
                .map_err(|_| ApprovalDeclined)?
        };
        Ok(ResolvedFolderRenewal {
            user_label: user_label.clone(),
            files: resources.files,
            ledger,
            _ledger_directory: ledger_directory,
        })
    }

    /// Resolve the exact pending batch for a dedicated folder approval prompt.
    pub(super) fn resolve_folder(
        &self,
        authority: &Coordinator,
        request: &ApprovalRequest,
        migration: Option<MigratedDirectory>,
        explorer: bool,
        child_route: Option<&crate::documents::folder::DedicatedDirectory>,
    ) -> Result<ResolvedFolderApproval, ApprovalDeclined> {
        request
            .require_current(authority)
            .map_err(|_| ApprovalDeclined)?;
        let intent = &request.intent;
        if !intent.is_metadata_only()
            || authority
                .pending_handoff_review(request.attempt, request.deadline, intent)
                .map_err(|_| ApprovalDeclined)?
                .is_some()
        {
            return Err(ApprovalDeclined);
        }
        let user_label = self
            .users
            .get(&intent.execution.principal)
            .ok_or(ApprovalDeclined)?;
        let application_label = self
            .applications
            .get(&intent.execution.profile)
            .ok_or(ApprovalDeclined)?;
        let paths = self.vaults.get(&intent.vault).ok_or(ApprovalDeclined)?;
        if intent.resources.iter().any(|resource| {
            paths.databases.contains_key(resource) || paths.postgres.contains_key(resource)
        }) {
            return Err(ApprovalDeclined);
        }
        let owner = service_user_sid().map_err(|_| ApprovalDeclined)?;
        let ledger_directory =
            pin_service_directory(&paths.ledger_directory, &owner).map_err(|_| ApprovalDeclined)?;
        let ledger = windows_key::open(&paths.ledger_directory, intent.vault)
            .map_err(|_| ApprovalDeclined)?;
        let collection_scope = self
            .collection_app_scopes
            .get(&intent.execution.profile)
            .filter(|scope| {
                intent
                    .resources
                    .iter()
                    .any(|&resource| !scope.resources.contains(&(intent.vault, resource)))
            });
        let dedicated = if let Some(child) = child_route {
            let configured = paths
                .first_imports
                .get(&child.collection.collection)
                .filter(|configured| {
                    configured.collection == child.collection
                        && configured.operator == intent.execution.principal
                        && ledger
                            .reconcile_credential(configured.operator, configured.credential)
                            .is_ok_and(|current| current == Some(intent.credential))
                        && configured.resource == child.anchor
                })
                .ok_or(ApprovalDeclined)?;
            if migration.is_some()
                || child.directories.is_empty()
                || authority
                    .dedicated_copy_batch(
                        intent.execution.principal,
                        child.collection,
                        child.anchor,
                        &child.directories,
                    )
                    .map_err(|_| ApprovalDeclined)?
                    != intent.resources
            {
                return Err(ApprovalDeclined);
            }
            let mut scope = configured
                .empty_root_scope()
                .map_err(|_| ApprovalDeclined)?;
            scope.credential = intent.credential;
            Some(
                ledger
                    .dedicated_folder_resources(
                        scope,
                        configured.operator,
                        child.anchor,
                        &intent.resources,
                        &child.directories,
                    )
                    .map_err(|_| ApprovalDeclined)?
                    .ok_or(ApprovalDeclined)?,
            )
        } else if explorer && migration.is_none() {
            dedicated_folder_resources(
                paths,
                &ledger,
                &intent.resources,
                intent.credential,
                intent.execution.principal,
            )
            .map_err(|_| ApprovalDeclined)?
        } else {
            None
        };
        let mut resources = if let Some(dedicated) = dedicated {
            let anchor = dedicated.dedicated_anchor.ok_or(ApprovalDeclined)?;
            if collection_scope
                .is_some_and(|scope| !scope.collections.contains(&dedicated.collection))
                || child_route.is_none()
                    && !authority
                        .matches_migrated_folder_batch(
                            intent.execution.principal,
                            dedicated.collection,
                            &[anchor.0],
                            &intent.resources,
                        )
                        .map_err(|_| ApprovalDeclined)?
            {
                return Err(ApprovalDeclined);
            }
            dedicated
        } else if let Some(scope) = collection_scope {
            let resources = ledger
                .owned_folder_resources(
                    &intent.resources,
                    intent.credential,
                    intent.execution.principal,
                )
                .map_err(|_| ApprovalDeclined)?;
            if !scope.collections.contains(&resources.collection) {
                return Err(ApprovalDeclined);
            }
            resources
        } else {
            ledger
                .folder_resources(
                    &intent.resources,
                    intent.credential,
                    intent.execution.principal,
                )
                .map_err(|_| ApprovalDeclined)?
        };
        let (migrated_path, navigation_only, mapped_children) = if let Some(directory) = migration {
            use crate::documents::migration::FolderGrantScope;
            let configured = paths
                .folder_migrations
                .get(&directory.collection)
                .ok_or(ApprovalDeclined)?;
            let scope = configured.scope;
            let mapped = configured
                .resources
                .directory_resources(directory.anchor, directory.depth)
                .ok_or(ApprovalDeclined)?;
            let backing_depth = match &mapped.grants {
                FolderGrantScope::Direct(batch) => {
                    if !authority
                        .matches_migrated_folder_batch(
                            intent.execution.principal,
                            scope.collection,
                            batch,
                            &intent.resources,
                        )
                        .map_err(|_| ApprovalDeclined)?
                    {
                        return Err(ApprovalDeclined);
                    }
                    mapped.depth
                }
                FolderGrantScope::Navigation(candidates) => {
                    let [resource] = intent.resources.as_slice() else {
                        return Err(ApprovalDeclined);
                    };
                    if !candidates.contains(&resource.0) {
                        return Err(ApprovalDeclined);
                    }
                    let depth = configured
                        .resources
                        .backing_depth(*resource)
                        .ok_or(ApprovalDeclined)?;
                    if depth <= mapped.depth {
                        return Err(ApprovalDeclined);
                    }
                    depth
                }
            };
            if resources.collection != scope.collection
                || resources.directories.len() != backing_depth
                || !ledger
                    .folder_is_published(crate::coordinator::SetupScope {
                        inventory: configured.resources.checkpoint_binding(scope.inventory),
                        ..scope
                    })
                    .map_err(|_| ApprovalDeclined)?
            {
                return Err(ApprovalDeclined);
            }
            resources.directories.truncate(mapped.depth);
            (
                Some(mapped.path.to_owned()),
                backing_depth > mapped.depth,
                configured.resources.child_batches(mapped.path),
            )
        } else {
            (None, false, BTreeMap::new())
        };
        let (store, collection_directory) =
            open_document_store(paths, &owner, resources.collection, None)?;
        request
            .require_current(authority)
            .map_err(|_| ApprovalDeclined)?;
        Ok(ResolvedFolderApproval {
            user_label: user_label.clone(),
            application_label: application_label.clone(),
            resources,
            migrated_path,
            navigation_only,
            mapped_children,
            expected_head: child_route.map(|route| route.head),
            ledger,
            store,
            storage_pins: [ledger_directory, collection_directory],
        })
    }
}

fn dedicated_folder_resources(
    paths: &VaultPaths,
    ledger: &Ledger,
    resources: &[ResourceId],
    credential: [u8; 16],
    principal: PrincipalId,
) -> Result<Option<FolderResources>, ledger::Error> {
    let mut assigned = paths.first_imports.values().filter(|configured| {
        configured.operator == principal && resources.binary_search(&configured.resource).is_ok()
    });
    let Some(configured) = assigned.next() else {
        return Ok(None);
    };
    if assigned.next().is_some() {
        return Err(ledger::Error::ApprovalMismatch);
    }
    if ledger.reconcile_credential(principal, configured.credential)? != Some(credential) {
        return Err(ledger::Error::ApprovalMismatch);
    }
    let mut scope = configured
        .empty_root_scope()
        .map_err(|_| ledger::Error::InvalidRecord)?;
    scope.credential = credential;
    ledger.dedicated_folder_resources(scope, principal, configured.resource, resources, &[])
}

pub(super) fn open_document_store(
    paths: &VaultPaths,
    owner: &str,
    collection: CollectionIdentity,
    retirement: Option<HistoryRetirementLease>,
) -> Result<(Store, PinnedServiceDirectory), ApprovalDeclined> {
    let path = document_store_path(paths, collection)?;
    let directory = pin_service_directory(path.parent().ok_or(ApprovalDeclined)?, owner)
        .map_err(|_| ApprovalDeclined)?;
    let store = match retirement {
        Some(lease) => Store::open_for_history_retirement(path, collection, lease),
        None => Store::open(path, collection),
    }
    .map_err(|_| ApprovalDeclined)?;
    Ok((
        paths.require_collection_replication(collection, store),
        directory,
    ))
}

fn document_store_path(
    paths: &VaultPaths,
    collection: CollectionIdentity,
) -> Result<&std::path::Path, ApprovalDeclined> {
    if paths.is_database_collection(collection.collection) {
        return Err(ApprovalDeclined);
    }
    paths
        .collections
        .get(&collection.collection)
        .map(PathBuf::as_path)
        .ok_or(ApprovalDeclined)
}
