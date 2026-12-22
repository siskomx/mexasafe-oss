//! An encrypted catalog reservation and the exact collection commit it can publish.

use std::path::Path;

use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use vault_core::storage::sqlite::{self, CommitFingerprint, Store};
#[cfg(any(windows, test))]
use vault_core::{policy::PrincipalId, storage::manifest::ManifestId};
use vault_protocol::{RequestId, ResourceId, VersionId};
use zeroize::Zeroizing;

use crate::coordinator::FileImportScope;
#[cfg(any(windows, test))]
use crate::documents::provision::ConfiguredImport;

use super::{
    Error, Ledger,
    catalog::{self, Resource, RouteAuthority},
    export_receipts::ReceiptOwner,
    record::{MAX_SEALED_RECORD, open_payload, seal_payload},
};

#[cfg(any(windows, test))]
pub(crate) mod folders;

pub(super) const SCHEMA: &str = "
    CREATE TABLE IF NOT EXISTS file_imports(
        ticket BLOB PRIMARY KEY CHECK(length(ticket)=16),
        resource BLOB NOT NULL UNIQUE CHECK(length(resource)=16),
        body BLOB NOT NULL
    ) STRICT, WITHOUT ROWID;";
pub(super) const FOLDER_COPY_SCHEMA: &str = "
    CREATE TABLE IF NOT EXISTS folder_copies(
        ticket BLOB PRIMARY KEY CHECK(length(ticket)=16),
        reservation BLOB NOT NULL UNIQUE CHECK(length(reservation)=16),
        body BLOB NOT NULL
    ) STRICT, WITHOUT ROWID;
    CREATE TABLE IF NOT EXISTS folder_copy_files(
        resource BLOB PRIMARY KEY CHECK(length(resource)=16),
        ticket BLOB NOT NULL REFERENCES folder_copies(ticket) CHECK(length(ticket)=16),
        body BLOB NOT NULL
    ) STRICT, WITHOUT ROWID;
    CREATE INDEX IF NOT EXISTS folder_copy_files_by_ticket ON folder_copy_files(ticket, resource);";
const HEADER: [u8; 8] = *b"MXFIMP\x01\0";
const MAX_RECEIPTS: i64 = 65_536;
type PendingReceipt = Option<(RequestId, Result<(Binding, bool), Error>)>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Binding {
    pub(crate) ticket: RequestId,
    pub(crate) owner: ReceiptOwner,
    pub(crate) credential: [u8; 16],
    pub(crate) scope: FileImportScope,
}

pub(crate) enum ReconcileError {
    Ledger(Error),
    Storage(sqlite::Error),
}

impl std::fmt::Debug for ReconcileError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Ledger(error) => formatter.debug_tuple("Ledger").field(error).finish(),
            Self::Storage(error) => formatter.debug_tuple("Storage").field(error).finish(),
        }
    }
}

impl From<Error> for ReconcileError {
    fn from(error: Error) -> Self {
        Self::Ledger(error)
    }
}

#[derive(PartialEq, Eq)]
struct Receipt {
    binding: Binding,
    route: Resource,
    fingerprint: CommitFingerprint,
    version: VersionId,
    finished: bool,
}

impl Ledger {
    /// Record the new resource and fingerprint durably before publishing the root.
    pub(crate) fn prepare_file_import(
        &self,
        binding: Binding,
        directories: &[[u8; 16]],
        name: vault_core::storage::manifest::Name,
        fingerprint: CommitFingerprint,
        version: VersionId,
        #[cfg(any(windows, test))] configured_root: Option<&ConfiguredImport>,
    ) -> Result<(), Error> {
        let tx = Transaction::new_unchecked(&self.connection, TransactionBehavior::Immediate)?;
        let mut route = self.file_import_owner_route(
            &tx,
            binding,
            directories,
            #[cfg(any(windows, test))]
            configured_root,
        )?;
        if binding.scope.collection != fingerprint.scope {
            return Err(Error::InvalidRecord);
        }
        route.name = name;
        let receipt = Receipt {
            binding,
            route,
            fingerprint,
            version,
            finished: false,
        };
        if let Some(existing) = self.read_file_import(&tx, binding.ticket, binding.owner)? {
            if existing != receipt {
                return Err(Error::ApprovalMismatch);
            }
            return Ok(());
        }
        catalog::require_unused_resource(&tx, binding.scope.resource)?;
        let count: i64 = tx.query_row("SELECT count(*) FROM file_imports", [], |row| row.get(0))?;
        if count >= MAX_RECEIPTS {
            return Err(Error::AuditCapacity);
        }
        let body = receipt.seal(self)?;
        tx.execute(
            "INSERT INTO file_imports VALUES (?1,?2,?3)",
            params![binding.ticket.0, binding.scope.resource.0, body],
        )?;
        tx.commit().map_err(Error::DurabilityUnknown)
    }

    /// Resolve the exact prepared root from the pinned collection path. A
    /// missing or different root leaves the reservation inaccessible.
    pub(crate) fn reconcile_file_import(
        &self,
        binding: Binding,
        collection_path: &Path,
        #[cfg(any(windows, test))] configured_root: Option<&ConfiguredImport>,
    ) -> Result<Option<VersionId>, ReconcileError> {
        let receipt = self
            .read_file_import(&self.connection, binding.ticket, binding.owner)?
            .filter(|receipt| receipt.binding == binding)
            .ok_or(Error::ApprovalMismatch)?;
        if receipt.finished {
            let _ = self.file_import_owner_route(
                &self.connection,
                binding,
                &receipt.route.directories,
                #[cfg(any(windows, test))]
                configured_root,
            )?;
            return Ok(Some(receipt.version));
        }
        if !Store::contains_commit(collection_path, receipt.fingerprint)
            .map_err(ReconcileError::Storage)?
        {
            return Ok(None);
        }
        let tx = Transaction::new_unchecked(&self.connection, TransactionBehavior::Immediate)
            .map_err(Error::from)?;
        let mut stored = self
            .read_file_import(&tx, binding.ticket, binding.owner)?
            .filter(|stored| stored.binding == binding)
            .ok_or(Error::ApprovalMismatch)?;
        let route = self.file_import_owner_route(
            &tx,
            binding,
            &stored.route.directories,
            #[cfg(any(windows, test))]
            configured_root,
        )?;
        if route.collection != stored.route.collection
            || route.directories != stored.route.directories
            || route.envelope != stored.route.envelope
        {
            return Err(Error::ApprovalMismatch.into());
        }
        let already_finished = stored.finished;
        stored.finished = false;
        if stored != receipt {
            return Err(Error::ApprovalMismatch.into());
        }
        if already_finished {
            return Ok(Some(stored.version));
        }
        let exists: bool = tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM approval_resources WHERE resource=?1)",
                [binding.scope.resource.0],
                |row| row.get(0),
            )
            .map_err(Error::from)?;
        if exists {
            return Err(Error::ExistingResource.into());
        }
        stored.finished = true;
        let body = stored.seal(self)?;
        catalog::insert_initial(
            &tx,
            &self.key,
            binding.scope.resource,
            binding.credential,
            stored.route,
            RouteAuthority::Owner,
        )?;
        if tx
            .execute(
                "UPDATE file_imports SET body=?2 WHERE ticket=?1",
                params![binding.ticket.0, body],
            )
            .map_err(Error::from)?
            != 1
        {
            return Err(Error::ApprovalMismatch.into());
        }
        tx.commit().map_err(Error::DurabilityUnknown)?;
        Ok(Some(stored.version))
    }

    pub(crate) fn file_import_binding(
        &self,
        ticket: RequestId,
        owner: ReceiptOwner,
    ) -> Result<Option<Binding>, Error> {
        self.read_file_import(&self.connection, ticket, owner)
            .map(|receipt| receipt.map(|receipt| receipt.binding))
    }

    /// Service-only cursor for catalog recovery and owner access reconciliation.
    pub(crate) fn next_file_import(
        &self,
        after: Option<RequestId>,
    ) -> Result<PendingReceipt, Error> {
        let after = after.map_or([0; 16], |ticket| ticket.0);
        let row = self
            .connection
            .query_row(
                "SELECT ticket, resource, substr(body,1,?2) FROM file_imports
             WHERE ticket>?1 ORDER BY ticket LIMIT 1",
                params![after, MAX_SEALED_RECORD as i64 + 1],
                |row| {
                    Ok((
                        RequestId(row.get(0)?),
                        ResourceId(row.get(1)?),
                        row.get::<_, Vec<u8>>(2)?,
                    ))
                },
            )
            .optional()?;
        let Some((ticket, resource, body)) = row else {
            return Ok(None);
        };
        Ok(Some((
            ticket,
            self.open_file_import(ticket, resource, &body)
                .map(|receipt| (receipt.binding, receipt.finished)),
        )))
    }

    #[cfg(any(windows, test))]
    pub(crate) fn verify_file_copy_owner(
        &self,
        binding: Binding,
        credential: [u8; 16],
    ) -> Result<Vec<[u8; 16]>, Error> {
        let tx = self.connection.unchecked_transaction()?;
        let receipt = self
            .read_file_import(&tx, binding.ticket, binding.owner)?
            .filter(|receipt| receipt.binding == binding && receipt.finished)
            .ok_or(Error::ApprovalMismatch)?;
        let recipient = catalog::require_live(&tx, &self.key, credential)?;
        let (route, authority) =
            catalog::read_approved_resource(&tx, &self.key, binding.scope.resource, credential)?;
        if recipient.principal != binding.owner.principal
            || recipient.vault != binding.scope.collection.vault
            || authority != RouteAuthority::Owner
            || route.collection != receipt.route.collection
            || route.directories != receipt.route.directories
        {
            return Err(Error::ApprovalMismatch);
        }
        tx.commit()?;
        Ok(route.directories)
    }

    fn file_import_owner_route(
        &self,
        connection: &Connection,
        binding: Binding,
        directories: &[[u8; 16]],
        #[cfg(any(windows, test))] configured_root: Option<&ConfiguredImport>,
    ) -> Result<Resource, Error> {
        let scope = binding.scope;
        if self.key.vault != scope.collection.vault
            || !binding.owner.valid()
            || [
                binding.ticket.0,
                binding.credential,
                scope.collection.collection,
                scope.collection.key_id,
                scope.anchor.0,
                scope.resource.0,
            ]
            .contains(&[0; 16])
            || scope.anchor == scope.resource
            || scope.inventory == [0; 32]
        {
            return Err(Error::InvalidRecord);
        }
        let recipient = catalog::require_live(connection, &self.key, binding.credential)?;
        if recipient.vault != scope.collection.vault
            || recipient.principal != binding.owner.principal
        {
            return Err(Error::ApprovalMismatch);
        }
        #[cfg(any(windows, test))]
        if let Some(configured) = configured_root
            && let Some((mut route, root)) = self.dedicated_copy_route(
                connection,
                configured,
                binding.owner.principal,
                binding.credential,
                scope.anchor,
            )?
        {
            if route.collection != scope.collection
                || directories.len() > crate::documents::MAX_DIRECTORY_DEPTH
                || directories.contains(&[0; 16])
                || directories.contains(&root.directory)
            {
                return Err(Error::ApprovalMismatch);
            }
            // The copy worker resolves the destination against the authenticated
            // manifest before preparing the commit. Recovery uses the sealed
            // receipt's route and requires that exact commit to be durable.
            route.directories = directories.to_vec();
            return Ok(route);
        }
        let (route, authority) = catalog::read_approved_resource(
            connection,
            &self.key,
            scope.anchor,
            binding.credential,
        )?;
        if authority != RouteAuthority::Owner
            || route.collection != scope.collection
            || route.directories != directories
        {
            return Err(Error::ApprovalMismatch);
        }
        Ok(route)
    }

    #[cfg(any(windows, test))]
    pub(crate) fn dedicated_copy_target(
        &self,
        configured: &ConfiguredImport,
        principal: PrincipalId,
        credential: [u8; 16],
        anchor: ResourceId,
    ) -> Result<Option<(Resource, ManifestId)>, Error> {
        let tx = self.connection.unchecked_transaction()?;
        let resolved = self.dedicated_copy_route(&tx, configured, principal, credential, anchor)?;
        tx.commit()?;
        Ok(resolved)
    }

    #[cfg(any(windows, test))]
    fn dedicated_copy_route(
        &self,
        connection: &Connection,
        configured: &ConfiguredImport,
        principal: PrincipalId,
        credential: [u8; 16],
        anchor: ResourceId,
    ) -> Result<Option<(Resource, ManifestId)>, Error> {
        if configured.operator != principal
            || configured.resource != anchor
            || self.reconcile_on(connection, principal, configured.credential)? != Some(credential)
        {
            return Ok(None);
        }
        let mut scope = configured
            .empty_root_scope()
            .map_err(|_| Error::InvalidRecord)?;
        scope.credential = credential;
        let Some(checkpoint) = self
            .checked_folder_checkpoint_on(connection, scope, principal)?
            .filter(|record| record.published)
        else {
            return Ok(None);
        };
        Ok(Some((
            Resource {
                name: vault_core::storage::manifest::Name::new("Mexasafe folder")
                    .map_err(|_| Error::InvalidRecord)?,
                directories: Vec::new(),
                collection: scope.collection,
                envelope: checkpoint.setup.credential_envelope,
            },
            checkpoint.root.ok_or(Error::InvalidRecord)?,
        )))
    }

    fn read_file_import(
        &self,
        connection: &Connection,
        ticket: RequestId,
        owner: ReceiptOwner,
    ) -> Result<Option<Receipt>, Error> {
        if ticket.0 == [0; 16] || !owner.valid() {
            return Err(Error::InvalidRecord);
        }
        let row = connection
            .query_row(
                "SELECT resource, substr(body,1,?2) FROM file_imports WHERE ticket=?1",
                params![ticket.0, MAX_SEALED_RECORD as i64 + 1],
                |row| Ok((ResourceId(row.get(0)?), row.get::<_, Vec<u8>>(1)?)),
            )
            .optional()?;
        let Some((resource, body)) = row else {
            return Ok(None);
        };
        let receipt = self.open_file_import(ticket, resource, &body)?;
        if receipt.binding.owner != owner {
            return Err(Error::ApprovalMismatch);
        }
        Ok(Some(receipt))
    }

    fn open_file_import(
        &self,
        ticket: RequestId,
        resource: ResourceId,
        body: &[u8],
    ) -> Result<Receipt, Error> {
        let plain = open_payload(&self.key, HEADER, &context(self, ticket, resource), body)?;
        Receipt::decode(self, ticket, resource, &plain)
    }
}

impl Receipt {
    fn valid(&self) -> bool {
        let scope = self.binding.scope;
        self.binding.owner.valid()
            && ![
                self.binding.ticket.0,
                self.binding.credential,
                scope.collection.collection,
                scope.collection.key_id,
                scope.anchor.0,
                scope.resource.0,
            ]
            .contains(&[0; 16])
            && scope.anchor != scope.resource
            && scope.inventory != [0; 32]
            && self.route.collection == scope.collection
            && self.fingerprint.scope == scope.collection
            && (1..=i64::MAX as u64).contains(&self.fingerprint.sequence)
            && self.version.0 != [0; 16]
            && vault_protocol::broker::export::valid_windows_file_name(self.route.name.as_str())
    }

    fn seal(&self, ledger: &Ledger) -> Result<Vec<u8>, Error> {
        if !self.valid() {
            return Err(Error::InvalidRecord);
        }
        let scope = self.binding.scope;
        let route = self.route.encode(RouteAuthority::Owner)?;
        let mut plain = Zeroizing::new(Vec::with_capacity(157 + route.len()));
        plain.extend(self.binding.owner.encode());
        plain.extend(self.binding.credential);
        plain.extend(scope.anchor.0);
        plain.extend(scope.inventory);
        plain.extend(self.fingerprint.sequence.to_le_bytes());
        plain.extend(self.fingerprint.digest);
        plain.extend(self.version.0);
        plain.push(u8::from(self.finished));
        plain.extend_from_slice(&route);
        seal_payload(
            &ledger.key,
            HEADER,
            &context(ledger, self.binding.ticket, scope.resource),
            plain,
        )
    }

    fn decode(
        ledger: &Ledger,
        ticket: RequestId,
        resource: ResourceId,
        mut plain: &[u8],
    ) -> Result<Self, Error> {
        let owner = ReceiptOwner::decode(&take(&mut plain)?);
        let credential = take(&mut plain)?;
        let anchor = ResourceId(take(&mut plain)?);
        let inventory = take(&mut plain)?;
        let sequence = u64::from_le_bytes(take(&mut plain)?);
        let digest = take(&mut plain)?;
        let version = VersionId(take(&mut plain)?);
        let finished = match take::<1>(&mut plain)? {
            [0] => false,
            [1] => true,
            _ => return Err(Error::InvalidRecord),
        };
        let (route, authority) = Resource::decode(ledger.key.vault, plain)?;
        if authority != RouteAuthority::Owner {
            return Err(Error::InvalidRecord);
        }
        let collection = route.collection;
        let receipt = Self {
            binding: Binding {
                ticket,
                owner,
                credential,
                scope: FileImportScope {
                    collection,
                    anchor,
                    resource,
                    inventory,
                },
            },
            route,
            fingerprint: CommitFingerprint {
                scope: collection,
                sequence,
                digest,
            },
            version,
            finished,
        };
        if !receipt.valid() {
            return Err(Error::InvalidRecord);
        }
        Ok(receipt)
    }
}

fn context(ledger: &Ledger, ticket: RequestId, resource: ResourceId) -> [u8; 48] {
    let mut context = [0; 48];
    context[..16].copy_from_slice(&ledger.key.vault.0);
    context[16..32].copy_from_slice(&ticket.0);
    context[32..].copy_from_slice(&resource.0);
    context
}

fn take<const N: usize>(bytes: &mut &[u8]) -> Result<[u8; N], Error> {
    let (value, rest) = bytes.split_first_chunk().ok_or(Error::InvalidRecord)?;
    *bytes = rest;
    Ok(*value)
}
