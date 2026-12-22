//! Encrypted service metadata for displaying and locating one approved file.

use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use vault_core::{
    policy::PrincipalId,
    storage::{
        envelope::{CollectionIdentity, ENVELOPE_BYTES, RecipientIdentity},
        manifest::Name,
    },
};
use vault_protocol::{ResourceId, VaultId, broker::Mode};
use zeroize::Zeroizing;

use super::{
    Error, Ledger, LedgerKey, read,
    record::{MAX_SEALED_RECORD, open_payload, seal_payload},
};
use crate::documents::MAX_DIRECTORY_DEPTH;

#[cfg(any(windows, test))]
use {
    super::{CollectionRecoveryRecord, CollectionSetup, collection_recovery, collection_setup},
    crate::{coordinator::SetupScope, documents::fresh_id},
    vault_core::storage::{
        envelope::{CollectionKey, RecipientKey, RecipientKind},
        object::VersionId,
    },
};

pub(super) const SCHEMA: &str = "
    CREATE TABLE approval_resources(
        resource BLOB NOT NULL CHECK(length(resource)=16),
        credential BLOB NOT NULL CHECK(length(credential)=16),
        revision INTEGER NOT NULL CHECK(revision>0),
        body BLOB NOT NULL,
        PRIMARY KEY(resource, credential)
    ) STRICT, WITHOUT ROWID;
";
const HEADER: [u8; 8] = *b"MXRES\0\x01\0";

#[derive(PartialEq, Eq)]
pub struct Resource {
    pub name: Name,
    pub directories: Vec<[u8; 16]>,
    pub collection: CollectionIdentity,
    pub envelope: [u8; ENVELOPE_BYTES],
}

pub struct FolderResources {
    pub collection: CollectionIdentity,
    pub directories: Vec<[u8; 16]>,
    pub files: Vec<(ResourceId, Name)>,
    pub envelope: [u8; ENVELOPE_BYTES],
    pub(crate) dedicated_anchor: Option<ResourceId>,
}

impl FolderResources {
    /// A dedicated root carries a metadata grant even with no document rows.
    pub(crate) fn granted_ids(&self) -> Vec<ResourceId> {
        let mut ids: Vec<_> = self.files.iter().map(|(id, _)| *id).collect();
        if let Some(anchor) = self.dedicated_anchor {
            ids.push(anchor);
            ids.sort_unstable();
        }
        ids
    }
}

/// The authenticated route type and sharing provenance survive credential
/// replacement.
#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum RouteAuthority {
    Owner,
    Database,
    Postgres([u8; 32]),
    SqlServer([u8; 32]),
    LegacyShare(Mode),
    Shared { owner: PrincipalId, mode: Mode },
}

impl RouteAuthority {
    pub(super) fn permits(self, requested: Mode) -> bool {
        match self {
            Self::Owner => true,
            Self::Database | Self::Postgres(_) | Self::SqlServer(_) => false,
            Self::LegacyShare(mode) | Self::Shared { mode, .. } => {
                mode == Mode::Edit || requested == Mode::View
            }
        }
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) enum SetupRoute {
    Document,
    Database,
}

impl SetupRoute {
    fn initial_authority(self) -> RouteAuthority {
        match self {
            Self::Document => RouteAuthority::Owner,
            Self::Database => RouteAuthority::Database,
        }
    }

    fn permits_existing(self, authority: RouteAuthority) -> bool {
        match self {
            Self::Document => authority.permits(Mode::View),
            Self::Database => matches!(authority, RouteAuthority::Database),
        }
    }
}

impl Ledger {
    #[cfg(any(windows, test))]
    pub(crate) fn publish_postgres_setup(
        &mut self,
        resource: ResourceId,
        scope: SetupScope,
        destination: [u8; 32],
        credential: &RecipientKey,
        recovery: &RecipientKey,
        commit: impl FnOnce(Transaction<'_>, VersionId) -> Result<VersionId, Error>,
    ) -> Result<VersionId, Error> {
        self.publish_server_database_setup(
            resource,
            scope,
            RouteAuthority::Postgres(destination),
            credential,
            recovery,
            commit,
        )
    }

    #[cfg(any(windows, test))]
    pub(crate) fn publish_sqlserver_setup(
        &mut self,
        resource: ResourceId,
        scope: SetupScope,
        destination: [u8; 32],
        credential: &RecipientKey,
        recovery: &RecipientKey,
        commit: impl FnOnce(Transaction<'_>, VersionId) -> Result<VersionId, Error>,
    ) -> Result<VersionId, Error> {
        self.publish_server_database_setup(
            resource,
            scope,
            RouteAuthority::SqlServer(destination),
            credential,
            recovery,
            commit,
        )
    }

    #[cfg(any(windows, test))]
    fn publish_server_database_setup(
        &mut self,
        resource: ResourceId,
        scope: SetupScope,
        route: RouteAuthority,
        credential: &RecipientKey,
        recovery: &RecipientKey,
        commit: impl FnOnce(Transaction<'_>, VersionId) -> Result<VersionId, Error>,
    ) -> Result<VersionId, Error> {
        let (label, destination) = match route {
            RouteAuthority::Postgres(destination) => ("PostgreSQL", destination),
            RouteAuthority::SqlServer(destination) => ("SQL Server", destination),
            _ => return Err(Error::InvalidRecord),
        };
        let recipient = credential.identity();
        let recovery_recipient = recovery.identity();
        let SetupScope {
            collection,
            inventory,
            ..
        } = scope;
        if recipient.vault != collection.vault
            || recipient.record_id != scope.credential
            || recovery_recipient.vault != collection.vault
            || recovery_recipient != scope.recovery
            || recovery_recipient.kind != RecipientKind::Recovery
            || collection.collection == [0; 16]
            || collection.key_id == [0; 16]
            || resource.0 == [0; 16]
            || destination == [0; 32]
        {
            return Err(Error::InvalidRecord);
        }
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if require_live(&tx, &self.key, recipient.record_id)? != recipient {
            return Err(Error::ApprovalMismatch);
        }
        if let Some(setup) = collection_setup::load(&tx, &self.key, collection)? {
            if setup.credential != recipient
                || setup.recovery.recipient != recovery_recipient
                || setup.inventory != inventory
            {
                return Err(Error::CollectionSetupConflict);
            }
            let (entry, authority) =
                read_approved_resource(&tx, &self.key, resource, recipient.record_id)?;
            if authority != route
                || entry.collection != collection
                || entry.envelope != setup.credential_envelope
                || collection_recovery::read(&tx, &self.key, collection)? != Some(setup.recovery)
            {
                return Err(Error::CollectionSetupConflict);
            }
            credential
                .unwrap_collection(collection, &setup.credential_envelope)
                .map_err(|_| Error::ApprovalMismatch)?;
            recovery
                .unwrap_collection(collection, &setup.recovery.envelope)
                .map_err(|_| Error::RecoveryBindingConflict)?;
            let receipt = collection_setup::read_completion(&tx, &self.key, collection, &setup)?
                .ok_or(Error::CollectionSetupConflict)?;
            return commit(tx, receipt);
        }
        require_unused_resource(&tx, resource)?;
        if collection_recovery::read(&tx, &self.key, collection)?.is_some()
            || super::folder_migration::load(&tx, &self.key, collection)?.is_some()
        {
            return Err(Error::CollectionSetupConflict);
        }
        let key = CollectionKey::generate(collection).map_err(|_| Error::InvalidRecord)?;
        let recovery = CollectionRecoveryRecord {
            recipient: recovery_recipient,
            envelope: recovery
                .wrap_collection(&key)
                .map_err(|_| Error::RecoveryBindingConflict)?,
        };
        let setup = CollectionSetup {
            credential: recipient,
            credential_envelope: credential
                .wrap_collection(&key)
                .map_err(|_| Error::ApprovalMismatch)?,
            recovery,
            inventory,
        };
        let receipt = VersionId(fresh_id().map_err(Error::Entropy)?);
        let entry = Resource {
            name: Name::new(label).map_err(|_| Error::InvalidRecord)?,
            directories: Vec::new(),
            collection,
            envelope: setup.credential_envelope,
        };
        collection_setup::insert(&tx, &self.key, collection, &setup)?;
        collection_recovery::insert(&tx, &self.key, collection, recovery)?;
        insert_initial(&tx, &self.key, resource, recipient.record_id, entry, route)?;
        collection_setup::record_completion(&tx, &self.key, collection, &setup, receipt)?;
        commit(tx, receipt)
    }

    pub(crate) fn require_unused_resource(&self, resource: ResourceId) -> Result<(), Error> {
        require_unused_resource(&self.connection, resource)
    }

    /// Called by the trusted management path after resolving the resource
    /// and selecting that credential's authenticated collection envelope.
    pub fn set_resource(
        &mut self,
        resource: ResourceId,
        credential: [u8; 16],
        entry: Resource,
    ) -> Result<(), Error> {
        self.write_resource(resource, credential, entry, None, commit_resource)
    }

    pub(crate) fn initialize_resource(
        &mut self,
        resource: ResourceId,
        recipient: RecipientIdentity,
        entry: Resource,
        completion: super::ImportCompletion<'_>,
        commit: impl FnOnce(Transaction<'_>) -> Result<(), Error>,
    ) -> Result<(), Error> {
        self.write_resource(
            resource,
            recipient.record_id,
            entry,
            Some((recipient, completion)),
            commit,
        )
    }

    fn write_resource(
        &mut self,
        resource: ResourceId,
        credential: [u8; 16],
        entry: Resource,
        initial: Option<(RecipientIdentity, super::ImportCompletion<'_>)>,
        commit: impl FnOnce(Transaction<'_>) -> Result<(), Error>,
    ) -> Result<(), Error> {
        if entry.collection.vault != self.key.vault {
            return Err(Error::WrongVault);
        }
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let enrolled = require_live(&tx, &self.key, credential)?;
        if initial
            .as_ref()
            .is_some_and(|(recipient, _)| *recipient != enrolled)
        {
            return Err(Error::ApprovalMismatch);
        }
        if let Some((_, completion)) = &initial {
            super::collection_setup::record_completion(
                &tx,
                &self.key,
                entry.collection,
                completion.setup,
                completion.version,
            )?;
        }
        let (revision, authority) = match read_resource(&tx, resource, credential)? {
            Some((revision, sealed)) => {
                let (existing, mode) =
                    open_resource(&self.key, resource, credential, revision, &sealed)?;
                if let Some((_, completion)) = &initial {
                    return if existing == entry && completion.route.permits_existing(mode) {
                        commit(tx)
                    } else {
                        Err(Error::ExistingResource)
                    };
                }
                if matches!(
                    mode,
                    RouteAuthority::Database
                        | RouteAuthority::Postgres(_)
                        | RouteAuthority::SqlServer(_)
                ) {
                    return Err(Error::ApprovalMismatch);
                }
                (revision.checked_add(1).ok_or(Error::InvalidRecord)?, mode)
            }
            None => {
                let authority = initial
                    .as_ref()
                    .map_or(RouteAuthority::Owner, |(_, completion)| {
                        completion.route.initial_authority()
                    });
                if matches!(authority, RouteAuthority::Database) {
                    require_unused_resource(&tx, resource)?;
                }
                (1, authority)
            }
        };
        let aad = context(self.key.vault, resource, credential, revision);
        let body = seal_payload(&self.key, HEADER, &aad, entry.encode(authority)?)?;
        tx.execute(
            "INSERT INTO approval_resources VALUES(?1,?2,?3,?4)
             ON CONFLICT(resource, credential) DO UPDATE SET revision=excluded.revision, body=excluded.body",
            params![resource.0.as_slice(), credential.as_slice(), revision, body],
        )?;
        commit(tx)
    }

    pub fn resource(&self, resource: ResourceId, credential: [u8; 16]) -> Result<Resource, Error> {
        self.resource_for_mode(resource, credential, Mode::View)
    }

    pub fn resource_for_mode(
        &self,
        resource: ResourceId,
        credential: [u8; 16],
        requested: Mode,
    ) -> Result<Resource, Error> {
        self.resource_with_authority(resource, credential, |mode| mode.permits(requested))
    }

    #[cfg(any(windows, test))]
    pub(crate) fn owned_document_resource(
        &self,
        resource: ResourceId,
        credential: [u8; 16],
    ) -> Result<Resource, Error> {
        self.resource_with_authority(resource, credential, |mode| {
            matches!(mode, RouteAuthority::Owner)
        })
    }

    fn resource_with_authority(
        &self,
        resource: ResourceId,
        credential: [u8; 16],
        permits: impl FnOnce(RouteAuthority) -> bool,
    ) -> Result<Resource, Error> {
        let tx = self.connection.unchecked_transaction()?;
        require_live(&tx, &self.key, credential)?;
        let (entry, mode) = read_approved_resource(&tx, &self.key, resource, credential)?;
        if !permits(mode) {
            return Err(Error::ApprovalMismatch);
        }
        tx.commit()?;
        Ok(entry)
    }

    /// Resolve an exact document batch for one live credential from one
    /// catalog snapshot. The approval worker must verify the names and
    /// membership in the authenticated manifest after unlocking it.
    pub fn folder_resources(
        &self,
        resources: &[ResourceId],
        credential: [u8; 16],
        principal: PrincipalId,
    ) -> Result<FolderResources, Error> {
        self.folder_resources_with_authority(resources, credential, principal, |mode| {
            mode.permits(Mode::View)
        })
    }

    #[cfg(windows)]
    pub(crate) fn owned_folder_resources(
        &self,
        resources: &[ResourceId],
        credential: [u8; 16],
        principal: PrincipalId,
    ) -> Result<FolderResources, Error> {
        self.folder_resources_with_authority(resources, credential, principal, |mode| {
            matches!(mode, RouteAuthority::Owner)
        })
    }

    #[cfg(windows)]
    pub(crate) fn dedicated_folder_resources(
        &self,
        scope: SetupScope,
        principal: PrincipalId,
        anchor: ResourceId,
        resources: &[ResourceId],
        directories: &[[u8; 16]],
    ) -> Result<Option<FolderResources>, Error> {
        if resources.len() > vault_protocol::folder::MAX_FILES
            || !resources.windows(2).all(|pair| pair[0] < pair[1])
            || anchor.0 == [0; 16]
            || resources.binary_search(&anchor).is_err()
            || directories.len() > MAX_DIRECTORY_DEPTH
            || directories.contains(&[0; 16])
        {
            return Err(Error::ApprovalMismatch);
        }
        let Some(envelope) = self.published_folder_envelope(scope, principal)? else {
            return Ok(None);
        };
        let files: Vec<_> = resources
            .iter()
            .copied()
            .filter(|&id| id != anchor)
            .collect();
        let files = if files.is_empty() {
            Vec::new()
        } else {
            let resolved = self.owned_folder_resources(&files, scope.credential, principal)?;
            if resolved.collection != scope.collection
                || resolved.directories != directories
                || resolved.envelope != envelope
            {
                return Err(Error::ApprovalMismatch);
            }
            resolved.files
        };
        Ok(Some(FolderResources {
            collection: scope.collection,
            directories: directories.to_vec(),
            files,
            envelope,
            dedicated_anchor: Some(anchor),
        }))
    }

    fn folder_resources_with_authority(
        &self,
        resources: &[ResourceId],
        credential: [u8; 16],
        principal: PrincipalId,
        permits: impl Fn(RouteAuthority) -> bool,
    ) -> Result<FolderResources, Error> {
        if !(1..=vault_protocol::folder::MAX_FILES).contains(&resources.len())
            || resources[0].0 == [0; 16]
            || !resources.windows(2).all(|pair| pair[0] < pair[1])
        {
            return Err(Error::ApprovalMismatch);
        }
        let tx = self.connection.unchecked_transaction()?;
        let recipient = require_live(&tx, &self.key, credential)?;
        if recipient.principal != principal || recipient.vault != self.key.vault {
            return Err(Error::ApprovalMismatch);
        }
        let read = |resource| {
            let (entry, mode) = read_approved_resource(&tx, &self.key, resource, credential)?;
            if !permits(mode) {
                return Err(Error::ApprovalMismatch);
            }
            Ok(entry)
        };
        let first = read(resources[0])?;
        let mut files = Vec::with_capacity(resources.len());
        files.push((resources[0], first.name));
        for &resource in &resources[1..] {
            let entry = read(resource)?;
            if entry.collection != first.collection || entry.directories != first.directories {
                return Err(Error::ApprovalMismatch);
            }
            files.push((resource, entry.name));
        }
        tx.commit()?;
        Ok(FolderResources {
            collection: first.collection,
            directories: first.directories,
            files,
            envelope: first.envelope,
            dedicated_anchor: None,
        })
    }

    /// Resolve an authenticated database route for the exact enrollment and
    /// expected collection generation from protected policy.
    pub fn database_resource(
        &self,
        resource: ResourceId,
        credential: [u8; 16],
        principal: PrincipalId,
        scope: CollectionIdentity,
    ) -> Result<Resource, Error> {
        self.resource_for_database(
            resource,
            credential,
            principal,
            scope,
            RouteAuthority::Database,
        )
    }

    pub fn postgres_resource(
        &self,
        resource: ResourceId,
        credential: [u8; 16],
        principal: PrincipalId,
        scope: CollectionIdentity,
        destination: [u8; 32],
    ) -> Result<Resource, Error> {
        self.resource_for_database(
            resource,
            credential,
            principal,
            scope,
            RouteAuthority::Postgres(destination),
        )
    }

    #[cfg(any(windows, test))]
    pub(crate) fn sqlserver_resource(
        &self,
        resource: ResourceId,
        credential: [u8; 16],
        principal: PrincipalId,
        scope: CollectionIdentity,
        destination: [u8; 32],
    ) -> Result<Resource, Error> {
        self.resource_for_database(
            resource,
            credential,
            principal,
            scope,
            RouteAuthority::SqlServer(destination),
        )
    }

    fn resource_for_database(
        &self,
        resource: ResourceId,
        credential: [u8; 16],
        principal: PrincipalId,
        scope: CollectionIdentity,
        expected: RouteAuthority,
    ) -> Result<Resource, Error> {
        let tx = self.connection.unchecked_transaction()?;
        let recipient = require_live(&tx, &self.key, credential)?;
        let (entry, authority) = read_approved_resource(&tx, &self.key, resource, credential)?;
        if recipient.principal != principal
            || authority != expected
            || entry.collection != scope
            || !entry.directories.is_empty()
        {
            return Err(Error::ApprovalMismatch);
        }
        tx.commit()?;
        Ok(entry)
    }
}

pub(super) fn read_approved_resource(
    connection: &Connection,
    key: &LedgerKey,
    resource: ResourceId,
    credential: [u8; 16],
) -> Result<(Resource, RouteAuthority), Error> {
    let (revision, sealed) =
        read_resource(connection, resource, credential)?.ok_or(Error::MissingResource)?;
    open_resource(key, resource, credential, revision, &sealed)
}

fn commit_resource(tx: Transaction<'_>) -> Result<(), Error> {
    tx.commit().map_err(Error::DurabilityUnknown)
}

pub(super) fn require_live(
    connection: &Connection,
    key: &LedgerKey,
    credential: [u8; 16],
) -> Result<RecipientIdentity, Error> {
    let (_, state) = read(connection, key, credential)?;
    if state.revoked {
        return Err(Error::Revoked);
    }
    Ok(state.record.recipient)
}

fn read_resource(
    connection: &Connection,
    resource: ResourceId,
    credential: [u8; 16],
) -> Result<Option<(i64, Vec<u8>)>, Error> {
    connection.query_row(
        "SELECT revision, substr(body,1,?3) FROM approval_resources WHERE resource=?1 AND credential=?2",
        params![resource.0.as_slice(), credential.as_slice(), MAX_SEALED_RECORD as i64 + 1],
        |row| Ok((row.get(0)?, row.get(1)?)),
    ).optional().map_err(Error::Sqlite)
}

pub(super) fn open_resource(
    key: &LedgerKey,
    resource: ResourceId,
    credential: [u8; 16],
    revision: i64,
    sealed: &[u8],
) -> Result<(Resource, RouteAuthority), Error> {
    if revision <= 0 {
        return Err(Error::InvalidRecord);
    }
    let aad = context(key.vault, resource, credential, revision);
    let plain = open_payload(key, HEADER, &aad, sealed)?;
    Resource::decode(key.vault, &plain)
}

pub(super) fn insert_initial(
    connection: &Connection,
    key: &LedgerKey,
    resource: ResourceId,
    credential: [u8; 16],
    entry: Resource,
    authority: RouteAuthority,
) -> Result<(), Error> {
    let aad = context(key.vault, resource, credential, 1);
    let body = seal_payload(key, HEADER, &aad, entry.encode(authority)?)?;
    connection.execute(
        "INSERT INTO approval_resources VALUES(?1,?2,1,?3)",
        params![resource.0.as_slice(), credential.as_slice(), body],
    )?;
    Ok(())
}

/// Rebind all historical route copies while preserving their envelopes and
/// credential tombstones. The locked restore coordinator owns the transaction.
pub(super) fn rebind_restored_postgres(
    connection: &Connection,
    key: &LedgerKey,
    source: crate::databases::postgres::backup::Binding,
    destination: [u8; 32],
) -> Result<(), Error> {
    let resource = source.resource;
    let mut select = connection.prepare(
        "SELECT credential,revision,substr(body,1,?2) FROM approval_resources
         WHERE resource=?1 AND credential>?3 ORDER BY credential LIMIT 1",
    )?;
    let mut cursor = Vec::new();
    loop {
        let row = select
            .query_row(
                params![resource.0.as_slice(), MAX_SEALED_RECORD as i64 + 1, &cursor],
                |row| {
                    Ok((
                        row.get::<_, [u8; 16]>(0)?,
                        row.get::<_, i64>(1)?,
                        row.get::<_, Vec<u8>>(2)?,
                    ))
                },
            )
            .optional()?;
        let Some((credential, revision, body)) = row else {
            return if cursor.is_empty() {
                Err(Error::MissingResource)
            } else {
                Ok(())
            };
        };
        let (entry, authority) = open_resource(key, resource, credential, revision, &body)?;
        if entry.collection != source.collection
            || authority != RouteAuthority::Postgres(source.destination)
            || !read(connection, key, credential)?.1.revoked
        {
            return Err(Error::ApprovalMismatch);
        }
        let next = revision.checked_add(1).ok_or(Error::InvalidRecord)?;
        let aad = context(key.vault, resource, credential, next);
        let body = seal_payload(
            key,
            HEADER,
            &aad,
            entry.encode(RouteAuthority::Postgres(destination))?,
        )?;
        if connection.execute(
            "UPDATE approval_resources SET revision=?3,body=?4 WHERE resource=?1 AND credential=?2 AND revision=?5",
            params![resource.0.as_slice(), credential.as_slice(), next, body, revision],
        )? != 1 {
            return Err(Error::ApprovalMismatch);
        }
        cursor = credential.to_vec();
    }
}

pub(super) fn require_unused_resource(
    connection: &Connection,
    resource: ResourceId,
) -> Result<(), Error> {
    let used: bool = connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM approval_resources WHERE resource=?1
         UNION ALL SELECT 1 FROM file_imports WHERE resource=?1
         UNION ALL SELECT 1 FROM folder_copies WHERE reservation=?1
         UNION ALL SELECT 1 FROM folder_copy_files WHERE resource=?1)",
        [resource.0.as_slice()],
        |row| row.get(0),
    )?;
    if used {
        return Err(Error::ExistingResource);
    }
    Ok(())
}

fn context(vault: VaultId, resource: ResourceId, credential: [u8; 16], revision: i64) -> [u8; 64] {
    let mut aad = [0; 64];
    aad[..8].copy_from_slice(&HEADER);
    aad[8..24].copy_from_slice(&vault.0);
    aad[24..40].copy_from_slice(&resource.0);
    aad[40..56].copy_from_slice(&credential);
    aad[56..].copy_from_slice(&revision.to_le_bytes());
    aad
}

impl Resource {
    pub(super) fn encode(&self, authority: RouteAuthority) -> Result<Zeroizing<Vec<u8>>, Error> {
        if self.directories.len() > MAX_DIRECTORY_DEPTH {
            return Err(Error::InvalidRecord);
        }
        let name = self.name.as_str().as_bytes();
        let mut plain = Zeroizing::new(Vec::with_capacity(
            2 + 32 + ENVELOPE_BYTES + 16 * self.directories.len() + name.len() + 33,
        ));
        plain.push(self.directories.len() as u8);
        plain.push(name.len() as u8);
        plain.extend(self.collection.collection);
        plain.extend(self.collection.key_id);
        plain.extend(self.envelope);
        for directory in &self.directories {
            plain.extend(directory);
        }
        plain.extend(name);
        let mode_tag = |mode| match mode {
            Mode::View => 1,
            Mode::Edit => 2,
        };
        match authority {
            RouteAuthority::Owner => {}
            RouteAuthority::Database => {
                if !self.directories.is_empty() {
                    return Err(Error::InvalidRecord);
                }
                plain.push(3);
            }
            RouteAuthority::Postgres(destination) | RouteAuthority::SqlServer(destination) => {
                if !self.directories.is_empty() || destination == [0; 32] {
                    return Err(Error::InvalidRecord);
                }
                plain.push(if matches!(authority, RouteAuthority::Postgres(_)) {
                    4
                } else {
                    5
                });
                plain.extend(destination);
            }
            RouteAuthority::LegacyShare(mode) => plain.push(mode_tag(mode)),
            RouteAuthority::Shared { owner, mode } => {
                if owner.0 == [0; 16] {
                    return Err(Error::InvalidRecord);
                }
                plain.push(mode_tag(mode));
                plain.extend(owner.0);
            }
        }
        Ok(plain)
    }

    pub(super) fn decode(vault: VaultId, bytes: &[u8]) -> Result<(Self, RouteAuthority), Error> {
        let ([depth, name_len], bytes) =
            bytes.split_first_chunk::<2>().ok_or(Error::InvalidRecord)?;
        let depth = usize::from(*depth);
        if depth > MAX_DIRECTORY_DEPTH {
            return Err(Error::InvalidRecord);
        }
        let (collection, bytes) = bytes.split_first_chunk().ok_or(Error::InvalidRecord)?;
        let (key_id, bytes) = bytes.split_first_chunk().ok_or(Error::InvalidRecord)?;
        let (envelope, bytes) = bytes.split_first_chunk().ok_or(Error::InvalidRecord)?;
        let (directories, name) = bytes
            .split_at_checked(depth * 16)
            .ok_or(Error::InvalidRecord)?;
        let (name, authority) = name
            .split_at_checked(usize::from(*name_len))
            .ok_or(Error::InvalidRecord)?;
        let authority = match authority {
            [] => RouteAuthority::Owner,
            [1] => RouteAuthority::LegacyShare(Mode::View),
            [2] => RouteAuthority::LegacyShare(Mode::Edit),
            [3] if depth == 0 => RouteAuthority::Database,
            [tag @ (4 | 5), destination @ ..]
                if depth == 0 && destination.len() == 32 && destination != [0; 32] =>
            {
                let destination = destination.try_into().map_err(|_| Error::InvalidRecord)?;
                if *tag == 4 {
                    RouteAuthority::Postgres(destination)
                } else {
                    RouteAuthority::SqlServer(destination)
                }
            }
            [tag @ (1 | 2), owner @ ..] if owner.len() == 16 && owner != [0; 16] => {
                RouteAuthority::Shared {
                    owner: PrincipalId(owner.try_into().map_err(|_| Error::InvalidRecord)?),
                    mode: if *tag == 1 { Mode::View } else { Mode::Edit },
                }
            }
            _ => return Err(Error::InvalidRecord),
        };
        let name = std::str::from_utf8(name).map_err(|_| Error::InvalidRecord)?;
        let name = Name::new(name).map_err(|_| Error::InvalidRecord)?;
        let directories = directories.as_chunks::<16>().0.to_vec();
        Ok((
            Self {
                name,
                directories,
                collection: CollectionIdentity {
                    vault,
                    collection: *collection,
                    key_id: *key_id,
                },
                envelope: *envelope,
            },
            authority,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn route_authority_preserves_legacy_caps_and_authenticates_new_issuers() {
        let vault = VaultId([1; 16]);
        let entry = Resource {
            name: Name::new("test.txt").unwrap(),
            directories: vec![],
            collection: CollectionIdentity {
                vault,
                collection: [2; 16],
                key_id: [3; 16],
            },
            envelope: [4; ENVELOPE_BYTES],
        };
        let owner = PrincipalId([5; 16]);
        let old = entry
            .encode(RouteAuthority::LegacyShare(Mode::View))
            .unwrap();
        let (_, old_authority) = Resource::decode(vault, &old).unwrap();
        assert!(matches!(
            old_authority,
            RouteAuthority::LegacyShare(Mode::View)
        ));
        assert!(!old_authority.permits(Mode::Edit));

        let mut shared = entry
            .encode(RouteAuthority::Shared {
                owner,
                mode: Mode::Edit,
            })
            .unwrap();
        let (_, stored) = Resource::decode(vault, &shared).unwrap();
        assert!(
            matches!(stored, RouteAuthority::Shared { owner: issuer, mode: Mode::Edit } if issuer == owner)
        );
        let issuer_start = shared.len() - 16;
        shared[issuer_start..].fill(0);
        assert!(Resource::decode(vault, &shared).is_err());
    }
}
