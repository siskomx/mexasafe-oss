//! Restore the server components selected by an authenticated locked stage.

use std::{
    collections::{BTreeMap, BTreeSet},
    io::Seek,
    path::Path,
};

use rusqlite::TransactionBehavior;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::auth::ledger::{
    catalog, read,
    record::{MARKER, seal_row},
};

use super::{
    CollectionIdentity, Component, Error, Ledger, PENDING_MARKER, RESTORE_PENDING, RecipientKey,
    RestoreReview, Store, backup, collection_path, manifest, postgres, read_manifest, scope_id,
    server_backup,
};

pub struct ServerRestoreTarget<'a> {
    /// Collection and resource from the reviewed restore. The destination
    /// digest describes the quarantined target, independent of the source.
    pub binding: server_backup::Binding,
    pub endpoint: postgres::Endpoint<'a>,
}

impl Ledger {
    /// Verify or restore every reviewed destination before committing a single
    /// ledger transaction that rebinds the routes and publishes completion.
    pub async fn complete_mixed_restore<'a>(
        &mut self,
        staging: &Path,
        review: &RestoreReview,
        targets: &[ServerRestoreTarget<'_>],
        recovery: impl Fn(CollectionIdentity) -> Option<&'a RecipientKey>,
    ) -> Result<(), Error> {
        let targets_by_scope: BTreeMap<_, _> = targets
            .iter()
            .map(|target| (scope_id(target.binding.collection), target.binding))
            .collect();
        if targets_by_scope.len() != targets.len()
            || targets_by_scope.is_empty()
            || targets.iter().any(|target| {
                target.binding
                    != server_backup::Binding::for_endpoint(
                        target.binding.collection,
                        target.binding.resource,
                        target.endpoint,
                    )
            })
        {
            return Err(Error::CollectionSet);
        }
        self.require_restore_receipt(staging, review, RESTORE_PENDING, PENDING_MARKER)?;
        let state = Self::restore_state(&self.connection, &self.key)
            .map_err(Error::Ledger)?
            .ok_or(Error::ReviewMismatch)?;
        let completion = target_digest(targets_by_scope.values());
        if state.servers.is_some() {
            let bindings = targets_by_scope.values().copied().collect::<Vec<_>>();
            self.completed_restore_collections(staging, review, &bindings)?;
            return Ok(());
        }

        let sources = self.server_bindings()?;
        self.restore_pending_servers(staging, review, targets, recovery)
            .await?;
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let locked = Self::restore_state(&tx, &self.key)
            .map_err(Error::Ledger)?
            .ok_or(Error::ReviewMismatch)?;
        if locked.stamp != state.stamp
            || locked.servers.is_some()
            || Self::server_bindings_in(&tx, &self.key)? != sources
        {
            return Err(Error::ReviewMismatch);
        }
        {
            let mut credentials = tx.prepare("SELECT id FROM credentials")?;
            let mut rows = credentials.query([])?;
            while let Some(row) = rows.next()? {
                if !read(&tx, &self.key, row.get(0)?)
                    .map_err(Error::Ledger)?
                    .1
                    .revoked
                {
                    return Err(Error::ReviewMismatch);
                }
            }
        }
        for (scope, source) in sources {
            let target = targets_by_scope.get(&scope).ok_or(Error::CollectionSet)?;
            catalog::rebind_restored_postgres(&tx, &self.key, source, target.destination)
                .map_err(Error::Ledger)?;
        }
        let mut marker = Zeroizing::new(MARKER.to_vec());
        marker.extend(state.stamp);
        marker.extend(completion);
        let proof = seal_row(&self.key, [0; 16], 0, marker).map_err(Error::Ledger)?;
        if Self::server_bindings_in(&tx, &self.key)? != targets_by_scope
            || tx.execute("UPDATE context SET proof=?1 WHERE id=1", [proof])? != 1
        {
            return Err(Error::ReviewMismatch);
        }
        tx.commit()
            .map_err(|error| Error::Ledger(crate::auth::ledger::Error::DurabilityUnknown(error)))
    }

    /// Restore each selected server or verify an exact prior commit. The
    /// caller controls writes and connectivity to every quarantined target.
    /// This step keeps the ledger and restore receipt in the pending state.
    pub async fn restore_pending_servers<'a>(
        &self,
        staging: &Path,
        review: &RestoreReview,
        targets: &[ServerRestoreTarget<'_>],
        recovery: impl Fn(CollectionIdentity) -> Option<&'a RecipientKey>,
    ) -> Result<(), Error> {
        self.require_restore_receipt(staging, review, RESTORE_PENDING, PENDING_MARKER)?;
        if Self::restore_state(&self.connection, &self.key)
            .map_err(Error::Ledger)?
            .is_some_and(|state| state.servers.is_some())
        {
            return Err(Error::ReviewMismatch);
        }
        let manifest = read_manifest(staging, self.key.vault, review.checkpoint())?;
        let mut bindings = self.server_bindings()?;
        if !manifest.has_postgres()
            || targets.len() != bindings.len()
            || !self
                .backup_scopes()?
                .into_iter()
                .eq(manifest.collections.iter().map(|entry| entry.scope))
        {
            return Err(Error::CollectionSet);
        }
        let mut destinations = BTreeSet::new();
        let mut target_by_scope = BTreeMap::new();
        for target in targets {
            let binding = target.binding;
            if binding
                != server_backup::Binding::for_endpoint(
                    binding.collection,
                    binding.resource,
                    target.endpoint,
                )
                || !destinations.insert((
                    target.endpoint.host.to_ascii_lowercase(),
                    target.endpoint.port,
                    target.endpoint.database,
                ))
                || target_by_scope
                    .insert(scope_id(binding.collection), target)
                    .is_some()
            {
                return Err(Error::CollectionSet);
            }
        }
        let mut selected = Vec::with_capacity(targets.len());
        for entry in manifest.collections {
            let scope = entry.scope;
            let record = self.complete_backup_scope(scope)?;
            let recovery = recovery(scope).ok_or(Error::CollectionSet)?;
            if recovery.identity() != record.recipient {
                return Err(Error::InvalidCustodian);
            }
            let key = recovery
                .unwrap_collection(scope, &record.envelope)
                .map_err(Error::Envelope)?;
            match entry.component {
                Component::Sealed { .. } => return Err(Error::CollectionSet),
                Component::Sqlite { head, .. } => {
                    let store =
                        Store::open(&collection_path(staging, scope).join("vault.db"), scope)
                            .map_err(Error::Store)?;
                    if store.head(&key).map_err(Error::Store)? != Some(head) {
                        return Err(Error::ReviewMismatch);
                    }
                }
                Component::Postgres {
                    binding,
                    checkpoint,
                    envelope,
                } => {
                    if bindings.remove(&scope_id(scope)) != Some(binding)
                        || envelope != record.envelope
                    {
                        return Err(Error::CollectionSet);
                    }
                    let target = target_by_scope
                        .remove(&scope_id(scope))
                        .filter(|target| {
                            target.binding.collection == scope
                                && target.binding.resource == binding.resource
                        })
                        .ok_or(Error::CollectionSet)?;
                    let path = manifest::server_path(staging, scope);
                    let mut archive = backup::open_regular(&path)?;
                    server_backup::verify(&mut archive, binding, &key, checkpoint)
                        .map_err(Error::ServerBackup)?;
                    archive.rewind()?;
                    selected.push((target.endpoint, archive, binding, key, checkpoint));
                }
            }
        }
        if !bindings.is_empty() || !target_by_scope.is_empty() {
            return Err(Error::CollectionSet);
        }
        for (endpoint, archive, binding, key, checkpoint) in selected {
            server_backup::restore_or_verify(endpoint, archive, binding, &key, checkpoint)
                .await
                .map_err(Error::ServerBackup)?;
        }
        Ok(())
    }
}

pub(super) fn target_digest<'a>(
    bindings: impl IntoIterator<Item = &'a server_backup::Binding>,
) -> [u8; 32] {
    let mut digest = Sha256::new();
    digest.update(b"Mexasafe completed PostgreSQL destinations v1");
    for binding in bindings {
        digest.update(binding.collection.vault.0);
        digest.update(binding.collection.collection);
        digest.update(binding.collection.key_id);
        digest.update(binding.resource.0);
        digest.update(binding.destination);
    }
    digest.finalize().into()
}
