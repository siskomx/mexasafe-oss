//! Durable all-or-nothing catalog publication for a copied folder tree.

use sha2::{Digest, Sha256};
use vault_core::storage::envelope::CollectionIdentity;

use crate::documents::migration::{MAX_INVENTORY_ENTRIES, StagedSubtree};

use super::*;

const HEADER_TAG: [u8; 8] = *b"MXFCPY\x01\0";
const ROUTE_TAG: [u8; 8] = *b"MXFCAT\x01\0";
type FolderIds = Vec<[u8; 16]>;

#[derive(PartialEq, Eq)]
struct Journal {
    binding: Binding,
    initial: ManifestId,
    subtree: ManifestId,
    fingerprint: CommitFingerprint,
    count: u32,
    routes_digest: [u8; 32],
    published: bool,
}

impl Ledger {
    pub(crate) fn folder_copy_resources(
        &self,
        binding: Binding,
        credential: [u8; 16],
    ) -> Result<Vec<(ResourceId, FolderIds)>, Error> {
        let tx = self.connection.unchecked_transaction()?;
        let journal = self
            .read_folder_copy(&tx, binding)?
            .filter(|journal| journal.published)
            .ok_or(Error::ApprovalMismatch)?;
        let recipient = catalog::require_live(&tx, &self.key, credential)?;
        if recipient.principal != binding.owner.principal || recipient.vault != self.key.vault {
            return Err(Error::ApprovalMismatch);
        }
        let mut files = Vec::with_capacity(journal.count as usize);
        let mut digest = Sha256::new();
        {
            let mut query = tx.prepare(
                "SELECT resource, substr(body,1,?2) FROM folder_copy_files
                WHERE ticket=?1 ORDER BY resource LIMIT ?3",
            )?;
            let mut rows = query.query(params![
                binding.ticket.0,
                MAX_SEALED_RECORD as i64 + 1,
                i64::from(journal.count) + 1
            ])?;
            while let Some(row) = rows.next()? {
                let resource = ResourceId(row.get(0)?);
                let body: Vec<u8> = row.get(1)?;
                let plain = open_payload(
                    &self.key,
                    ROUTE_TAG,
                    &context(self, binding.ticket, resource),
                    &body,
                )?;
                hash_route(&mut digest, resource, &plain);
                let (original, _) = plain.split_last_chunk::<16>().ok_or(Error::InvalidRecord)?;
                let (original, _) = Resource::decode(self.key.vault, original)?;
                let (live, access) =
                    catalog::read_approved_resource(&tx, &self.key, resource, credential)?;
                if access != RouteAuthority::Owner
                    || live.collection != original.collection
                    || live.directories != original.directories
                {
                    return Err(Error::ApprovalMismatch);
                }
                files.push((resource, live.directories));
            }
        }
        if files.len() != journal.count as usize
            || <[u8; 32]>::from(digest.finalize()) != journal.routes_digest
        {
            return Err(Error::ApprovalMismatch);
        }
        tx.commit()?;
        Ok(files)
    }

    pub(crate) fn prepare_folder_copy(
        &self,
        binding: Binding,
        configured: &ConfiguredImport,
        destination: &[[u8; 16]],
        fingerprint: CommitFingerprint,
        staged: &StagedSubtree,
    ) -> Result<(), Error> {
        let tx = Transaction::new_unchecked(&self.connection, TransactionBehavior::Immediate)?;
        let (owner_route, initial) = self.folder_copy_owner(&tx, binding, configured)?;
        if fingerprint.scope != binding.scope.collection
            || fingerprint.sequence < 2
            || staged.files.len() > MAX_INVENTORY_ENTRIES
            || staged.root.directory == initial.directory
            || destination.contains(&staged.root.directory)
            || [staged.root.directory, staged.root.revision].contains(&[0; 16])
        {
            return Err(Error::InvalidRecord);
        }
        let mut files: Vec<_> = staged.files.iter().collect();
        files.sort_unstable_by_key(|file| file.resource.0);
        let mut digest = Sha256::new();
        let mut rows = Vec::with_capacity(files.len());
        let mut previous = None;
        for file in files {
            if previous == Some(file.resource)
                || file.resource == binding.scope.anchor
                || file.resource == binding.scope.resource
                || file.resource.0 == [0; 16]
                || file.version.0 == [0; 16]
                || !vault_protocol::broker::export::valid_windows_file_name(file.name.as_str())
                || file
                    .directories
                    .strip_prefix(destination)
                    .is_none_or(|tail| tail.first() != Some(&staged.root.directory))
            {
                return Err(Error::InvalidRecord);
            }
            previous = Some(file.resource);
            let route = Resource {
                name: vault_core::storage::manifest::Name::new(file.name.as_str())
                    .map_err(|_| Error::InvalidRecord)?,
                directories: file.directories.clone(),
                collection: owner_route.collection,
                envelope: owner_route.envelope,
            };
            let mut plain = route.encode(RouteAuthority::Owner)?;
            plain.extend(file.version.0);
            hash_route(&mut digest, file.resource, &plain);
            let body = seal_payload(
                &self.key,
                ROUTE_TAG,
                &context(self, binding.ticket, file.resource),
                plain,
            )?;
            rows.push((file.resource, body));
        }
        let journal = Journal {
            binding,
            initial,
            subtree: staged.root,
            fingerprint,
            count: rows.len() as u32,
            routes_digest: digest.finalize().into(),
            published: false,
        };
        if let Some(stored) = self.read_folder_copy(&tx, binding)? {
            if stored == journal {
                return Ok(());
            }
            return Err(Error::ApprovalMismatch);
        }
        catalog::require_unused_resource(&tx, binding.scope.resource)?;
        let count: i64 =
            tx.query_row("SELECT count(*) FROM folder_copies", [], |row| row.get(0))?;
        if count >= MAX_RECEIPTS {
            return Err(Error::AuditCapacity);
        }
        tx.execute(
            "INSERT INTO folder_copies VALUES (?1,?2,?3)",
            params![
                binding.ticket.0,
                binding.scope.resource.0,
                journal.seal(self)?
            ],
        )?;
        for (resource, body) in rows {
            catalog::require_unused_resource(&tx, resource)?;
            tx.execute(
                "INSERT INTO folder_copy_files VALUES (?1,?2,?3)",
                params![resource.0, binding.ticket.0, body],
            )?;
        }
        tx.commit().map_err(Error::DurabilityUnknown)
    }

    pub(crate) fn reconcile_folder_copy(
        &self,
        binding: Binding,
        configured: &ConfiguredImport,
        collection_path: &Path,
    ) -> Result<Option<u32>, ReconcileError> {
        let expected = self
            .read_folder_copy(&self.connection, binding)?
            .ok_or(Error::ApprovalMismatch)?;
        if !expected.published
            && !Store::contains_commit(collection_path, expected.fingerprint)
                .map_err(ReconcileError::Storage)?
        {
            return Ok(None);
        }
        let tx = Transaction::new_unchecked(&self.connection, TransactionBehavior::Immediate)
            .map_err(Error::from)?;
        let mut journal = self
            .read_folder_copy(&tx, binding)?
            .ok_or(Error::ApprovalMismatch)?;
        let (owner_route, initial) = self.folder_copy_owner(&tx, binding, configured)?;
        let published = journal.published;
        journal.published = expected.published;
        if journal != expected || journal.initial != initial {
            return Err(Error::ApprovalMismatch.into());
        }
        if published {
            return Ok(Some(journal.count));
        }
        let mut digest = Sha256::new();
        let mut count = 0;
        {
            let mut select = tx
                .prepare(
                    "SELECT resource, substr(body,1,?2) FROM folder_copy_files
                 WHERE ticket=?1 ORDER BY resource LIMIT ?3",
                )
                .map_err(Error::from)?;
            let mut rows = select
                .query(params![
                    binding.ticket.0,
                    MAX_SEALED_RECORD as i64 + 1,
                    i64::from(journal.count) + 1
                ])
                .map_err(Error::from)?;
            while let Some(row) = rows.next().map_err(Error::from)? {
                let resource = ResourceId(row.get(0).map_err(Error::from)?);
                let body: Vec<u8> = row.get(1).map_err(Error::from)?;
                let plain = open_payload(
                    &self.key,
                    ROUTE_TAG,
                    &context(self, binding.ticket, resource),
                    &body,
                )?;
                hash_route(&mut digest, resource, &plain);
                let (route, version) =
                    plain.split_last_chunk::<16>().ok_or(Error::InvalidRecord)?;
                let (route, access) = Resource::decode(self.key.vault, route)?;
                if access != RouteAuthority::Owner
                    || route.collection != owner_route.collection
                    || route.envelope != owner_route.envelope
                    || *version == [0; 16]
                    || !route.directories.contains(&journal.subtree.directory)
                {
                    return Err(Error::ApprovalMismatch.into());
                }
                let exists: bool = tx
                    .query_row(
                        "SELECT EXISTS(SELECT 1 FROM approval_resources WHERE resource=?1)",
                        [resource.0],
                        |row| row.get(0),
                    )
                    .map_err(Error::from)?;
                if exists {
                    return Err(Error::ExistingResource.into());
                }
                catalog::insert_initial(
                    &tx,
                    &self.key,
                    resource,
                    binding.credential,
                    route,
                    RouteAuthority::Owner,
                )?;
                count += 1;
            }
        }
        if count != journal.count || <[u8; 32]>::from(digest.finalize()) != journal.routes_digest {
            return Err(Error::ApprovalMismatch.into());
        }
        journal.published = true;
        tx.execute(
            "UPDATE folder_copies SET body=?2 WHERE ticket=?1",
            params![binding.ticket.0, journal.seal(self)?],
        )
        .map_err(Error::from)?;
        tx.commit().map_err(Error::DurabilityUnknown)?;
        Ok(Some(journal.count))
    }

    fn folder_copy_owner(
        &self,
        connection: &Connection,
        binding: Binding,
        configured: &ConfiguredImport,
    ) -> Result<(Resource, ManifestId), Error> {
        if binding.scope.collection != configured.collection
            || binding.scope.anchor != configured.resource
            || binding.scope.resource == binding.scope.anchor
            || [binding.ticket.0, binding.scope.resource.0].contains(&[0; 16])
            || binding.scope.inventory == [0; 32]
            || !binding.owner.valid()
        {
            return Err(Error::InvalidRecord);
        }
        let recipient = catalog::require_live(connection, &self.key, binding.credential)?;
        if recipient.vault != self.key.vault || recipient.principal != binding.owner.principal {
            return Err(Error::ApprovalMismatch);
        }
        self.dedicated_copy_route(
            connection,
            configured,
            binding.owner.principal,
            binding.credential,
            binding.scope.anchor,
        )?
        .ok_or(Error::ApprovalMismatch)
    }

    fn read_folder_copy(
        &self,
        connection: &Connection,
        binding: Binding,
    ) -> Result<Option<Journal>, Error> {
        self.folder_copy_for_owner(connection, binding.ticket, binding.owner)?
            .map(|journal| {
                (journal.binding == binding)
                    .then_some(journal)
                    .ok_or(Error::ApprovalMismatch)
            })
            .transpose()
    }

    pub(crate) fn folder_copy_binding(
        &self,
        ticket: RequestId,
        owner: ReceiptOwner,
    ) -> Result<Option<Binding>, Error> {
        self.folder_copy_for_owner(&self.connection, ticket, owner)
            .map(|journal| journal.map(|journal| journal.binding))
    }

    fn folder_copy_for_owner(
        &self,
        connection: &Connection,
        ticket: RequestId,
        owner: ReceiptOwner,
    ) -> Result<Option<Journal>, Error> {
        if ticket.0 == [0; 16] || !owner.valid() {
            return Err(Error::InvalidRecord);
        }
        let row = connection
            .query_row(
                "SELECT reservation, substr(body,1,?2) FROM folder_copies WHERE ticket=?1",
                params![ticket.0, MAX_SEALED_RECORD as i64 + 1],
                |row| Ok((ResourceId(row.get(0)?), row.get::<_, Vec<u8>>(1)?)),
            )
            .optional()?;
        let Some((resource, body)) = row else {
            return Ok(None);
        };
        let journal = self.open_folder_copy(ticket, resource, &body)?;
        if journal.binding.owner != owner {
            return Err(Error::ApprovalMismatch);
        }
        Ok(Some(journal))
    }

    pub(crate) fn next_folder_copy(
        &self,
        after: Option<RequestId>,
    ) -> Result<super::PendingReceipt, Error> {
        let after = after.map_or([0; 16], |ticket| ticket.0);
        let row = self
            .connection
            .query_row(
                "SELECT ticket, reservation, substr(body,1,?2) FROM folder_copies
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
        Ok(row.map(|(ticket, resource, body)| {
            (
                ticket,
                self.open_folder_copy(ticket, resource, &body)
                    .map(|journal| (journal.binding, journal.published)),
            )
        }))
    }

    fn open_folder_copy(
        &self,
        ticket: RequestId,
        resource: ResourceId,
        body: &[u8],
    ) -> Result<Journal, Error> {
        let plain = open_payload(
            &self.key,
            HEADER_TAG,
            &context(self, ticket, resource),
            body,
        )?;
        Journal::decode(ticket, resource, self.key.vault, &plain)
    }
}

impl Journal {
    fn seal(&self, ledger: &Ledger) -> Result<Vec<u8>, Error> {
        let binding = self.binding;
        let scope = binding.scope;
        let mut plain = Zeroizing::new(Vec::new());
        plain.extend(binding.owner.encode());
        plain.extend(binding.credential);
        plain.extend(scope.collection.collection);
        plain.extend(scope.collection.key_id);
        plain.extend(scope.anchor.0);
        plain.extend(scope.inventory);
        for manifest in [self.initial, self.subtree] {
            plain.extend(manifest.directory);
            plain.extend(manifest.revision);
        }
        plain.extend(self.fingerprint.sequence.to_le_bytes());
        plain.extend(self.fingerprint.digest);
        plain.extend(self.count.to_le_bytes());
        plain.extend(self.routes_digest);
        plain.push(u8::from(self.published));
        seal_payload(
            &ledger.key,
            HEADER_TAG,
            &context(ledger, binding.ticket, scope.resource),
            plain,
        )
    }

    fn decode(
        ticket: RequestId,
        resource: ResourceId,
        vault: vault_protocol::VaultId,
        mut plain: &[u8],
    ) -> Result<Self, Error> {
        let owner = ReceiptOwner::decode(&take(&mut plain)?);
        let credential = take(&mut plain)?;
        let collection = CollectionIdentity {
            vault,
            collection: take(&mut plain)?,
            key_id: take(&mut plain)?,
        };
        let anchor = ResourceId(take(&mut plain)?);
        let inventory = take(&mut plain)?;
        let binding = Binding {
            ticket,
            owner,
            credential,
            scope: FileImportScope {
                collection,
                anchor,
                resource,
                inventory,
            },
        };
        let mut manifest = || -> Result<ManifestId, Error> {
            Ok(ManifestId {
                directory: take(&mut plain)?,
                revision: take(&mut plain)?,
            })
        };
        let initial = manifest()?;
        let subtree = manifest()?;
        let sequence = u64::from_le_bytes(take(&mut plain)?);
        let digest = take(&mut plain)?;
        let count = u32::from_le_bytes(take(&mut plain)?);
        let routes_digest = take(&mut plain)?;
        let published = match plain {
            [0] => false,
            [1] => true,
            _ => return Err(Error::InvalidRecord),
        };
        if count as usize > MAX_INVENTORY_ENTRIES || !(2..=i64::MAX as u64).contains(&sequence) {
            return Err(Error::InvalidRecord);
        }
        Ok(Self {
            binding,
            initial,
            subtree,
            fingerprint: CommitFingerprint {
                scope: collection,
                sequence,
                digest,
            },
            count,
            routes_digest,
            published,
        })
    }
}

fn hash_route(digest: &mut Sha256, resource: ResourceId, route: &[u8]) {
    digest.update(resource.0);
    digest.update((route.len() as u64).to_le_bytes());
    digest.update(route);
}
