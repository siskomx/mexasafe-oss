//! Transactional recovery for a credential that service management locked.

use std::{
    collections::{BTreeMap, BTreeSet},
    time::{SystemTime, UNIX_EPOCH},
};

use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use vault_core::{
    policy::PrincipalId,
    storage::{
        envelope::{
            CollectionIdentity, CollectionKey, ENVELOPE_BYTES, RecipientIdentity, RecipientKey,
            RecipientKind, recovery::UnlockedPackage,
        },
        sqlite::Store,
    },
};
use vault_protocol::{ResourceId, SessionId, VaultId};
use zeroize::Zeroizing;

use crate::{
    coordinator::{Coordinator, PublishError, RecoveryAttempt},
    databases::postgres::backup::Binding as ServerBinding,
    sessions::ExecutionIdentity,
};

use super::{
    ConfirmedEnrollment, EnrollmentRecord, Error, Ledger, LedgerKey, Stored, VerifiedAssertion,
    catalog, database_audit, insert_stored, read,
    record::{MAX_SEALED_RECORD, open_payload, seal_payload},
    stage_tombstone,
};

pub(super) const SCHEMA: &str = "
    CREATE TABLE credential_replacements(
        lost BLOB PRIMARY KEY CHECK(length(lost)=16),
        body BLOB NOT NULL
    ) STRICT, WITHOUT ROWID;
";
const HEADER: [u8; 8] = *b"MXREPL\x01\0";

/// Collection envelopes from the trusted recovery configuration.
pub struct CollectionRecovery<'a> {
    pub collection: CollectionIdentity,
    pub envelope: [u8; ENVELOPE_BYTES],
    pub store: &'a Store,
}

/// Store selected by trusted policy for an authenticated collection record.
#[derive(Clone, Copy)]
pub struct RecoveryStore<'a> {
    pub collection: CollectionIdentity,
    pub store: &'a Store,
}

#[derive(Clone, Copy)]
pub enum RecoverySource<'a> {
    Local(RecoveryStore<'a>),
    Postgres(ServerBinding),
    SqlServer(ServerBinding),
}

impl<'a> From<RecoveryStore<'a>> for RecoverySource<'a> {
    fn from(store: RecoveryStore<'a>) -> Self {
        Self::Local(store)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RecoveryTarget {
    Local(CollectionIdentity),
    Postgres(ServerBinding),
    SqlServer(ServerBinding),
}

impl RecoveryTarget {
    fn collection(self) -> CollectionIdentity {
        match self {
            Self::Local(collection) => collection,
            Self::Postgres(binding) | Self::SqlServer(binding) => binding.collection,
        }
    }

    fn for_route(
        resource: ResourceId,
        collection: CollectionIdentity,
        route: catalog::RouteAuthority,
    ) -> Self {
        match route {
            catalog::RouteAuthority::Postgres(destination) => Self::Postgres(ServerBinding {
                collection,
                resource,
                destination,
            }),
            catalog::RouteAuthority::SqlServer(destination) => Self::SqlServer(ServerBinding {
                collection,
                resource,
                destination,
            }),
            _ => Self::Local(collection),
        }
    }
}

/// Scope approved by the management path, independently of the package.
pub struct Replacement<'a, C = CollectionRecovery<'a>> {
    pub lost: [u8; 16],
    pub operator: PrincipalId,
    pub expected_recovery: RecipientIdentity,
    pub collections: &'a [C],
    /// Challenge bound to this operation. Recorded recovery uses the
    /// hardware registration creation challenge.
    pub challenge: [u8; 32],
}

struct RecoveryInput<'a> {
    source: RecoverySource<'a>,
    supplied_envelope: Option<[u8; ENVELOPE_BYTES]>,
}

impl<'a> RecoverySource<'a> {
    fn binding(self) -> RecoveryInput<'a> {
        RecoveryInput {
            source: self,
            supplied_envelope: None,
        }
    }
}

impl<C> Replacement<'_, C> {
    fn matches(
        &self,
        attempt: RecoveryAttempt,
        vault: VaultId,
        execution: ExecutionIdentity,
    ) -> bool {
        attempt.vault() == vault
            && attempt.lost() == self.lost
            && attempt.challenge() == self.challenge
            && execution.principal == self.operator
    }
}

#[derive(Debug, Eq, PartialEq)]
pub struct ReplacementRecord {
    pub replacement: [u8; 16],
    pub operator: PrincipalId,
    pub recovery: RecipientIdentity,
    pub unix_seconds: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RecoveryStatus {
    Unrevoked,
    Locked,
    Replaced([u8; 16]),
}

impl Ledger {
    /// Resolve a recovery request against the enrollment its grant names.
    /// Returns `None` unless `requested` is `root` or an authenticated
    /// replacement of it for the same person and recovery package.
    ///
    /// Naming a replaced key selects the end of the chain only when that key is
    /// already locked, as after a restore. A live replacement must be named
    /// itself, so a repeated request cannot lock a key enrolled since.
    pub fn recovery_descendant(
        &self,
        root: [u8; 16],
        affected: PrincipalId,
        recipient: RecipientIdentity,
        requested: [u8; 16],
    ) -> Result<Option<[u8; 16]>, Error> {
        let tx = self.connection.unchecked_transaction()?;
        let mut found = false;
        let (last, revoked) = walk_replacements(&tx, &self.key, root, affected, recipient, |id| {
            found |= id == requested;
        })?;
        tx.commit()?;
        Ok(found.then_some(if revoked { last } else { requested }))
    }

    /// Read an enrollment and the current end of its audited replacements in
    /// one snapshot, under the identity configured for the recovery grant.
    pub fn recovery_status(
        &self,
        lost: [u8; 16],
        affected: PrincipalId,
        recipient: RecipientIdentity,
    ) -> Result<RecoveryStatus, Error> {
        if recipient.vault != self.key.vault || recipient.kind != RecipientKind::Recovery {
            return Err(Error::ApprovalMismatch);
        }
        let tx = self.connection.unchecked_transaction()?;
        let (last, revoked) = walk_replacements(&tx, &self.key, lost, affected, recipient, |_| ())?;
        let status = match (revoked, last == lost) {
            (true, _) => RecoveryStatus::Locked,
            (false, true) => RecoveryStatus::Unrevoked,
            (false, false) => RecoveryStatus::Replaced(last),
        };
        tx.commit()?;
        Ok(status)
    }

    /// Resolve the exact collection generations for the configured enrollment.
    /// The operator's scope and the expected package identity come from policy.
    pub fn recovery_collections(
        &self,
        lost: [u8; 16],
        affected: PrincipalId,
        recipient: RecipientIdentity,
    ) -> Result<Vec<CollectionIdentity>, Error> {
        self.recovery_targets(lost, affected, recipient)
            .map(|targets| {
                targets
                    .into_iter()
                    .map(RecoveryTarget::collection)
                    .collect()
            })
    }

    pub fn recovery_targets(
        &self,
        lost: [u8; 16],
        affected: PrincipalId,
        recipient: RecipientIdentity,
    ) -> Result<Vec<RecoveryTarget>, Error> {
        let tx = self.connection.unchecked_transaction()?;
        let (_, enrollment) = read(&tx, &self.key, lost)?;
        if enrollment.record.recipient.principal != affected
            || recipient.vault != self.key.vault
            || recipient.kind != RecipientKind::Recovery
        {
            return Err(Error::ApprovalMismatch);
        }
        if replacement_for(&tx, &self.key, lost)?.is_some() {
            return Err(Error::AlreadyReplaced);
        }
        let mut collections = BTreeMap::new();
        walk_resources(&tx, &self.key, lost, |resource, entry, route| {
            let target = RecoveryTarget::for_route(resource, entry.collection, route);
            if let Some(existing) = collections.insert(entry.collection.collection, target)
                && existing != target
            {
                return Err(Error::RecoveryBindingConflict);
            }
            Ok(())
        })?;
        // An empty protected folder has a published root but no document routes.
        for (scope, _) in recovery_folders(&tx, &self.key, enrollment.record.recipient, recipient)?
        {
            let target = RecoveryTarget::Local(scope);
            if let Some(previous) = collections.insert(scope.collection, target)
                && previous != target
            {
                return Err(Error::RecoveryBindingConflict);
            }
        }
        for &target in collections.values() {
            let record = super::collection_recovery::read(&tx, &self.key, target.collection())?
                .ok_or(Error::MissingRecoveryBinding)?;
            if record.recipient != recipient {
                return Err(Error::RecoveryBindingConflict);
            }
        }
        tx.commit()?;
        Ok(collections.into_values().collect())
    }

    /// Prove that every catalog route for the lost credential has a
    /// recoverable collection, then revoke the credential and its sessions.
    /// A retry can verify the same package and resume the durable lock.
    pub fn lock_for_recovery<'a, C: Copy + Into<RecoverySource<'a>>>(
        &mut self,
        authority: &Coordinator,
        attempt: RecoveryAttempt,
        execution: ExecutionIdentity,
        request: &Replacement<'_, C>,
        package: &UnlockedPackage,
    ) -> Result<(), Error> {
        if !request.matches(attempt, self.key.vault, execution) {
            return Err(Error::ApprovalMismatch);
        }
        authority
            .require_recovery(attempt, execution)
            .map_err(Error::Authority)?;
        let (tx, affected) = match self.stage_recovery_lock(request, package) {
            Ok(tx) => tx,
            Err(error) => {
                authority
                    .cancel_recovery(attempt)
                    .map_err(Error::Authority)?;
                return Err(error);
            }
        };
        authority
            .commit_recovery_lock(attempt, execution, || tx.commit())
            .map_err(publication_error)?;
        if let Some(principal) = affected {
            self.audit_credential_lock(
                request.lost,
                principal,
                Some((attempt.session(), execution.principal)),
            );
        }
        Ok(())
    }

    fn stage_recovery_lock<'a, C: Copy + Into<RecoverySource<'a>>>(
        &mut self,
        request: &Replacement<'_, C>,
        package: &UnlockedPackage,
    ) -> Result<(Transaction<'_>, Option<PrincipalId>), Error> {
        let recovery = package.recipient_key();
        if recovery.identity() != request.expected_recovery
            || recovery.identity().vault != self.key.vault
        {
            return Err(Error::ApprovalMismatch);
        }
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if replacement_for(&tx, &self.key, request.lost)?.is_some() {
            return Err(Error::AlreadyReplaced);
        }
        let keys = load_collection_keys(
            &tx,
            &self.key,
            recovery,
            request
                .collections
                .iter()
                .map(|entry| (*entry).into().binding()),
        )?;
        walk_resources(&tx, &self.key, request.lost, |resource, entry, route| {
            key_for_route(&keys, resource, entry.collection, route).map(|_| ())
        })?;
        let original = read(&tx, &self.key, request.lost)?.1.record.recipient;
        for (scope, _) in recovery_folders(&tx, &self.key, original, recovery.identity())? {
            folder_key(&keys, scope)?;
        }
        let affected = stage_tombstone(&tx, &self.key, request.lost)?;
        Ok((tx, affected))
    }

    /// Publish staged replacement rows only while the exact recovery
    /// authorization remains current for this execution identity.
    pub fn replace_authorized<'a, C: Copy + Into<RecoverySource<'a>>>(
        &mut self,
        authority: &Coordinator,
        attempt: RecoveryAttempt,
        execution: ExecutionIdentity,
        request: Replacement<'_, C>,
        package: &UnlockedPackage,
        enrollment: ConfirmedEnrollment,
    ) -> Result<(), Error> {
        if !request.matches(attempt, self.key.vault, execution) {
            return Err(Error::ApprovalMismatch);
        }
        authority
            .require_recovery(attempt, execution)
            .map_err(Error::Authority)?;
        let tx = match self.stage_recorded_replacement(
            request,
            package,
            enrollment,
            Some(attempt.session()),
        ) {
            Ok(tx) => tx,
            Err(error) => {
                authority
                    .cancel_recovery(attempt)
                    .map_err(Error::Authority)?;
                return Err(error);
            }
        };
        authority
            .commit_recovery(attempt, execution, || tx.commit())
            .map_err(publication_error)
    }

    /// Commit recovery using envelopes from the authenticated ledger. The
    /// management caller must authorize the operator, select the protected
    /// stores, and durably revoke the lost credential before this call.
    pub fn replace_from_records<'a, C: Copy + Into<RecoverySource<'a>>>(
        &mut self,
        request: Replacement<'_, C>,
        package: &UnlockedPackage,
        enrollment: ConfirmedEnrollment,
    ) -> Result<(), Error> {
        self.stage_recorded_replacement(request, package, enrollment, None)?
            .commit()
            .map_err(Error::DurabilityUnknown)
    }

    fn stage_recorded_replacement<'a, C: Copy + Into<RecoverySource<'a>>>(
        &mut self,
        request: Replacement<'_, C>,
        package: &UnlockedPackage,
        enrollment: ConfirmedEnrollment,
        session: Option<SessionId>,
    ) -> Result<Transaction<'_>, Error> {
        if request.challenge == [0; 32] || enrollment.creation_challenge() != request.challenge {
            return Err(Error::ApprovalMismatch);
        }
        let (record, proof) = enrollment.into_parts();
        self.stage_replacement(request, package, record, proof, session, |entry| {
            (*entry).into().binding()
        })
    }

    /// Commit a confirmed hardware registration through the locked recovery
    /// transaction, using the challenge authorized for this replacement.
    pub fn replace_confirmed(
        &mut self,
        request: Replacement<'_>,
        package: &UnlockedPackage,
        enrollment: ConfirmedEnrollment,
    ) -> Result<(), Error> {
        let (record, proof) = enrollment.into_parts();
        self.replace_locked(request, package, record, proof)
    }

    /// Management must authorize the recovery, durably revoke the affected
    /// credential through the coordinator, and verify the new hardware.
    /// An error leaves the existing tombstone in effect. This operation
    /// records the replacement proof as consumed and issues no session.
    pub fn replace_locked(
        &mut self,
        request: Replacement<'_>,
        package: &UnlockedPackage,
        enrollment: EnrollmentRecord,
        proof: VerifiedAssertion,
    ) -> Result<(), Error> {
        if proof.challenge() != request.challenge {
            return Err(Error::ApprovalMismatch);
        }
        self.stage_replacement(request, package, enrollment, proof, None, |entry| {
            RecoveryInput {
                source: RecoverySource::Local(RecoveryStore {
                    collection: entry.collection,
                    store: entry.store,
                }),
                supplied_envelope: Some(entry.envelope),
            }
        })?
        .commit()
        .map_err(Error::DurabilityUnknown)
    }

    fn stage_replacement<'a, C>(
        &mut self,
        request: Replacement<'_, C>,
        package: &UnlockedPackage,
        enrollment: EnrollmentRecord,
        proof: VerifiedAssertion,
        session: Option<SessionId>,
        binding: impl Fn(&C) -> RecoveryInput<'a>,
    ) -> Result<Transaction<'_>, Error> {
        let replacement = enrollment.recipient;
        let recovery = package.recipient_key();
        if recovery.identity() != request.expected_recovery
            || recovery.identity().vault != self.key.vault
            || replacement.vault != self.key.vault
            || proof.challenge() == [0; 32]
            || replacement.record_id == [0; 16]
            || !proof.matches_enrollment(&enrollment.enrolled()?)
        {
            return Err(Error::ApprovalMismatch);
        }

        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (_, lost) = read(&tx, &self.key, request.lost)?;
        if !lost.revoked {
            return Err(Error::RecoveryNotLocked);
        }
        if replacement.principal != lost.record.recipient.principal
            || replacement.key_id == [0; 16]
            || replacement.key_id == lost.record.recipient.key_id
            || enrollment.sec1_public_key == lost.record.sec1_public_key
            || enrollment.rp_id != lost.record.rp_id
        {
            return Err(Error::ApprovalMismatch);
        }
        if replacement_for(&tx, &self.key, request.lost)?.is_some() {
            return Err(Error::AlreadyReplaced);
        }

        let collections = load_collection_keys(
            &tx,
            &self.key,
            recovery,
            request.collections.iter().map(binding),
        )?;
        let state = Stored::confirmed(enrollment, &proof);
        let recipient_key = proof
            .into_recipient_key()
            .map_err(|_| Error::Authentication)?;
        insert_stored(&tx, &self.key, state, false)?;
        // Keep the anchor and all child routes on the same authenticated envelope.
        // Publish them atomically with the replacement and its audit record.
        let mut folders = BTreeMap::new();
        for (scope, mut checkpoint) in
            recovery_folders(&tx, &self.key, lost.record.recipient, recovery.identity())?
        {
            let key = folder_key(&collections, scope)?;
            let envelope = recipient_key
                .wrap_collection(key)
                .map_err(|_| Error::Authentication)?;
            checkpoint.setup.credential = replacement;
            checkpoint.setup.credential_envelope = envelope;
            super::folder_migration::write_root(
                &tx,
                &self.key,
                scope,
                &checkpoint.setup,
                checkpoint.root.ok_or(Error::InvalidRecord)?,
                true,
            )?;
            folders.insert((scope.collection, scope.key_id), envelope);
        }
        walk_resources(&tx, &self.key, request.lost, |resource, mut entry, mode| {
            let key = key_for_route(&collections, resource, entry.collection, mode)?;
            entry.envelope =
                match folders.get(&(entry.collection.collection, entry.collection.key_id)) {
                    Some(envelope) => *envelope,
                    None => recipient_key
                        .wrap_collection(key)
                        .map_err(|_| Error::Authentication)?,
                };
            catalog::insert_initial(&tx, &self.key, resource, replacement.record_id, entry, mode)
        })?;
        let record = ReplacementRecord {
            replacement: replacement.record_id,
            operator: request.operator,
            recovery: recovery.identity(),
            unix_seconds: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|_| Error::InvalidRecord)?
                .as_secs(),
        };
        let sealed = seal_payload(
            &self.key,
            HEADER,
            &context(&self.key, request.lost),
            record.encode(),
        )?;
        tx.execute(
            "INSERT INTO credential_replacements VALUES(?1,?2)",
            params![request.lost.as_slice(), sealed],
        )?;
        if let Some(session) = session {
            database_audit::record_credential_change(
                &tx,
                &self.key,
                session,
                request.operator,
                replacement.record_id,
                Some(request.lost),
            )?;
        }
        Ok(tx)
    }

    /// Read the authenticated result when reconciling protected broker policy.
    pub fn replacement_for(&self, lost: [u8; 16]) -> Result<Option<ReplacementRecord>, Error> {
        replacement_for(&self.connection, &self.key, lost)
    }

    /// Resolve a protected policy enrollment to its live credential. Each
    /// replacement must be authenticated in the same ledger snapshot.
    pub fn reconcile_credential(
        &self,
        principal: PrincipalId,
        configured: [u8; 16],
    ) -> Result<Option<[u8; 16]>, Error> {
        let tx = self.connection.unchecked_transaction()?;
        let current = self.reconcile_on(&tx, principal, configured)?;
        tx.commit()?;
        Ok(current)
    }

    /// True when `live` is the current credential for a policy row that names
    /// `configured`, directly or through its replacement chain.
    #[cfg(any(
        test,
        all(windows, feature = "winfsp-pilot", mexasafe_native_workspace)
    ))]
    pub(crate) fn resolves_to(
        &self,
        principal: PrincipalId,
        configured: [u8; 16],
        live: [u8; 16],
    ) -> bool {
        self.reconcile_credential(principal, configured)
            .is_ok_and(|current| current == Some(live))
    }

    /// The collection key sealed to `recipient`. A dedicated-root folder keeps
    /// it in its published checkpoint and has no collection setup row.
    #[cfg(any(
        test,
        all(windows, feature = "winfsp-pilot", mexasafe_native_workspace)
    ))]
    pub(crate) fn collection_envelope(
        &self,
        scope: CollectionIdentity,
        recipient: RecipientIdentity,
    ) -> Result<Option<[u8; ENVELOPE_BYTES]>, Error> {
        let setup = match self.folder_checkpoint(scope)? {
            Some(folder) if folder.published => Some(folder.setup),
            Some(_) => None,
            None => self.collection_setup(scope)?,
        };
        Ok(setup
            .filter(|setup| setup.credential == recipient)
            .map(|setup| setup.credential_envelope))
    }

    pub(super) fn reconcile_on(
        &self,
        tx: &Connection,
        principal: PrincipalId,
        configured: [u8; 16],
    ) -> Result<Option<[u8; 16]>, Error> {
        let mut credential = configured;
        let mut visited = BTreeSet::new();
        let current = loop {
            if !visited.insert(credential) {
                return Err(Error::InvalidRecord);
            }
            let (_, state) = read(tx, &self.key, credential)?;
            if state.record.recipient.principal != principal {
                return Err(Error::ApprovalMismatch);
            }
            match (state.revoked, replacement_for(tx, &self.key, credential)?) {
                (false, None) => break Some(credential),
                (true, None) => break None,
                (true, Some(next)) => credential = next.replacement,
                (false, Some(_)) => return Err(Error::InvalidRecord),
            }
        };
        Ok(current)
    }
}

type CollectionKeys = BTreeMap<([u8; 16], [u8; 16]), (RecoveryTarget, CollectionKey)>;

fn folder_key(keys: &CollectionKeys, scope: CollectionIdentity) -> Result<&CollectionKey, Error> {
    match keys.get(&(scope.collection, scope.key_id)) {
        Some((RecoveryTarget::Local(identity), key)) if *identity == scope => Ok(key),
        _ => Err(Error::MissingRecoveryBinding),
    }
}

fn recovery_folders(
    connection: &Connection,
    ledger: &LedgerKey,
    original: RecipientIdentity,
    recipient: RecipientIdentity,
) -> Result<Vec<(CollectionIdentity, super::FolderCheckpoint)>, Error> {
    let mut query = connection.prepare("SELECT collection, key_id FROM folder_migration")?;
    let mut rows = query.query([])?;
    let mut folders = Vec::new();
    while let Some(row) = rows.next()? {
        let scope = CollectionIdentity {
            vault: ledger.vault,
            collection: row.get(0)?,
            key_id: row.get(1)?,
        };
        let checkpoint = super::folder_migration::load(connection, ledger, scope)?
            .ok_or(Error::InvalidRecord)?;
        if checkpoint.setup.credential.record_id != original.record_id {
            continue;
        }
        if checkpoint.setup.credential != original
            || !checkpoint.published
            || checkpoint.root.is_none()
            || checkpoint.setup.recovery.recipient != recipient
            || super::collection_recovery::read(connection, ledger, scope)?
                != Some(checkpoint.setup.recovery)
        {
            return Err(Error::RecoveryBindingConflict);
        }
        folders.push((scope, checkpoint));
    }
    Ok(folders)
}

fn key_for_route(
    keys: &CollectionKeys,
    resource: ResourceId,
    collection: CollectionIdentity,
    route: catalog::RouteAuthority,
) -> Result<&CollectionKey, Error> {
    let (target, key) = keys
        .get(&(collection.collection, collection.key_id))
        .ok_or(Error::MissingResource)?;
    if *target != RecoveryTarget::for_route(resource, collection, route) {
        return Err(Error::RecoveryBindingConflict);
    }
    Ok(key)
}

fn publication_error(error: PublishError<rusqlite::Error>) -> Error {
    match error {
        PublishError::Authority(error) => Error::Authority(error),
        PublishError::Storage(error) => Error::DurabilityUnknown(error),
    }
}

fn load_collection_keys<'a>(
    connection: &Connection,
    ledger: &LedgerKey,
    recovery: &RecipientKey,
    entries: impl Iterator<Item = RecoveryInput<'a>>,
) -> Result<CollectionKeys, Error> {
    let mut collections = BTreeMap::new();
    for entry in entries {
        let target = match entry.source {
            RecoverySource::Local(store) => RecoveryTarget::Local(store.collection),
            RecoverySource::Postgres(binding) => RecoveryTarget::Postgres(binding),
            RecoverySource::SqlServer(binding) => RecoveryTarget::SqlServer(binding),
        };
        let collection = target.collection();
        let persisted = super::collection_recovery::read(connection, ledger, collection)?;
        let envelope = match (persisted, entry.supplied_envelope) {
            (Some(record), supplied)
                if record.recipient == recovery.identity()
                    && supplied.is_none_or(|envelope| envelope == record.envelope) =>
            {
                record.envelope
            }
            (Some(_), _) => return Err(Error::RecoveryBindingConflict),
            (None, Some(envelope)) => envelope,
            (None, None) => return Err(Error::MissingRecoveryBinding),
        };
        let key = recovery
            .unwrap_collection(collection, &envelope)
            .map_err(|_| Error::Authentication)?;
        match entry.source {
            RecoverySource::Local(store) => {
                store
                    .store
                    .head(&key)
                    .map_err(Error::RecoveryStorage)?
                    .ok_or(Error::MissingResource)?;
            }
            RecoverySource::Postgres(binding) | RecoverySource::SqlServer(binding) => {
                let expected_route = match target {
                    RecoveryTarget::Postgres(_) => {
                        catalog::RouteAuthority::Postgres(binding.destination)
                    }
                    RecoveryTarget::SqlServer(_) => {
                        catalog::RouteAuthority::SqlServer(binding.destination)
                    }
                    RecoveryTarget::Local(_) => return Err(Error::InvalidRecord),
                };
                let setup = super::collection_setup::load(connection, ledger, collection)?
                    .ok_or(Error::MissingRecoveryBinding)?;
                let (entry, route) = catalog::read_approved_resource(
                    connection,
                    ledger,
                    binding.resource,
                    setup.credential.record_id,
                )?;
                if read(connection, ledger, setup.credential.record_id)?
                    .1
                    .record
                    .recipient
                    != setup.credential
                    || Some(setup.recovery) != persisted
                    || entry.collection != collection
                    || entry.envelope != setup.credential_envelope
                    || route != expected_route
                    || super::collection_setup::read_completion(
                        connection, ledger, collection, &setup,
                    )?
                    .is_none()
                {
                    return Err(Error::RecoveryBindingConflict);
                }
            }
        }
        if collections
            .insert((collection.collection, collection.key_id), (target, key))
            .is_some()
        {
            return Err(Error::InvalidRecord);
        }
    }
    Ok(collections)
}

fn walk_resources(
    connection: &Connection,
    key: &LedgerKey,
    credential: [u8; 16],
    mut visit: impl FnMut(ResourceId, catalog::Resource, catalog::RouteAuthority) -> Result<(), Error>,
) -> Result<(), Error> {
    let mut resources = connection.prepare(
        "SELECT resource, revision, substr(body,1,?2)
         FROM approval_resources WHERE credential=?1 AND resource>?3
         ORDER BY resource LIMIT 1",
    )?;
    let mut previous: Option<ResourceId> = None;
    loop {
        let after = previous
            .as_ref()
            .map_or(&[][..], |resource| resource.0.as_slice());
        let row = resources
            .query_row(
                params![credential.as_slice(), MAX_SEALED_RECORD as i64 + 1, after],
                |row| {
                    Ok((
                        ResourceId(row.get(0)?),
                        row.get(1)?,
                        row.get::<_, Vec<u8>>(2)?,
                    ))
                },
            )
            .optional()?;
        let Some((resource, revision, sealed)) = row else {
            break;
        };
        let (entry, mode) = catalog::open_resource(key, resource, credential, revision, &sealed)?;
        visit(resource, entry, mode)?;
        previous = Some(resource);
    }
    Ok(())
}

/// Follow authenticated replacements to the last credential and report whether
/// it is revoked. Every link must keep the person and the recovery package.
fn walk_replacements(
    tx: &Connection,
    key: &LedgerKey,
    root: [u8; 16],
    affected: PrincipalId,
    recipient: RecipientIdentity,
    mut visit: impl FnMut([u8; 16]),
) -> Result<([u8; 16], bool), Error> {
    let mut credential = root;
    let mut visited = BTreeSet::new();
    loop {
        if !visited.insert(credential) {
            return Err(Error::InvalidRecord);
        }
        visit(credential);
        let (_, state) = read(tx, key, credential)?;
        if state.record.recipient.principal != affected {
            return Err(if credential == root {
                Error::ApprovalMismatch
            } else {
                Error::RecoveryBindingConflict
            });
        }
        match (state.revoked, replacement_for(tx, key, credential)?) {
            (revoked, None) => return Ok((credential, revoked)),
            (true, Some(next)) if next.recovery == recipient => credential = next.replacement,
            (true, Some(_)) => return Err(Error::RecoveryBindingConflict),
            (false, Some(_)) => return Err(Error::InvalidRecord),
        }
    }
}

fn replacement_for(
    connection: &Connection,
    key: &LedgerKey,
    lost: [u8; 16],
) -> Result<Option<ReplacementRecord>, Error> {
    let sealed: Option<Vec<u8>> = connection
        .query_row(
            "SELECT substr(body,1,?2) FROM credential_replacements WHERE lost=?1",
            params![lost.as_slice(), MAX_SEALED_RECORD as i64 + 1],
            |row| row.get(0),
        )
        .optional()?;
    sealed
        .map(|sealed| {
            let plain = open_payload(key, HEADER, &context(key, lost), &sealed)?;
            ReplacementRecord::decode(key, &plain)
        })
        .transpose()
}

fn context(key: &LedgerKey, lost: [u8; 16]) -> [u8; 40] {
    let mut aad = [0; 40];
    aad[..8].copy_from_slice(&HEADER);
    aad[8..24].copy_from_slice(&key.vault.0);
    aad[24..].copy_from_slice(&lost);
    aad
}

impl ReplacementRecord {
    fn encode(&self) -> Zeroizing<Vec<u8>> {
        let mut body = Zeroizing::new(Vec::with_capacity(88));
        body.extend(self.replacement);
        body.extend(self.operator.0);
        body.extend(self.recovery.principal.0);
        body.extend(self.recovery.record_id);
        body.extend(self.recovery.key_id);
        body.extend(self.unix_seconds.to_le_bytes());
        body
    }

    fn decode(key: &LedgerKey, bytes: &[u8]) -> Result<Self, Error> {
        let (replacement, bytes) = bytes.split_first_chunk().ok_or(Error::InvalidRecord)?;
        let (operator, bytes) = bytes.split_first_chunk().ok_or(Error::InvalidRecord)?;
        let (principal, bytes) = bytes.split_first_chunk().ok_or(Error::InvalidRecord)?;
        let (record_id, bytes) = bytes.split_first_chunk().ok_or(Error::InvalidRecord)?;
        let (key_id, bytes) = bytes.split_first_chunk().ok_or(Error::InvalidRecord)?;
        let unix_seconds = u64::from_le_bytes(bytes.try_into().map_err(|_| Error::InvalidRecord)?);
        Ok(Self {
            replacement: *replacement,
            operator: PrincipalId(*operator),
            recovery: RecipientIdentity {
                vault: key.vault,
                kind: RecipientKind::Recovery,
                principal: PrincipalId(*principal),
                record_id: *record_id,
                key_id: *key_id,
            },
            unix_seconds,
        })
    }
}
