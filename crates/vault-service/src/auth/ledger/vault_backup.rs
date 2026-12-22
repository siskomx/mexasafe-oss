//! Coordinated vault backup. Verification never activates a vault.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
};

use sha2::{Digest, Sha256};
use vault_core::storage::{
    envelope::{
        self, CollectionIdentity, CollectionKey, RecipientKey, RecipientKind,
        backup_seal::BackupSealKey,
    },
    sqlite::{self, Store},
    sqlite_backup,
};
use vault_protocol::{ResourceId, VaultId};
use zeroize::Zeroizing;

use crate::databases::postgres::{self, backup as server_backup};

use super::{
    CollectionRecoveryRecord, Ledger, LedgerKey, backup, catalog, collection_setup,
    record::{MAX_SEALED_RECORD, seal_payload},
};

pub use super::protected_policy::KnownFolder;

mod manifest;
#[cfg(windows)]
mod pull;
pub(crate) use pull::expose_receipt;
#[cfg(windows)]
pub use pull::fetch_archive;
#[cfg(windows)]
pub mod replica;
mod review;
mod server_restore;
use manifest::{CollectionCheckpoint, Component, MANIFEST, VaultManifest, read_manifest};
pub use review::RestoreReview;
pub(super) use review::{RestoreState, decode_marker};
pub use server_restore::ServerRestoreTarget;

const LEDGER: &str = "ledger";
pub(crate) const RESTORE_RECEIPT: &str = "restore.receipt";
pub(crate) const RESTORE_PENDING: &str = "restore.pending";
const RESTORE_FORMAT: [u8; 8] = *b"MXRST\0\x04\0";
const RESTORE_MARKER: &[u8] = b"Mexasafe completed locked vault restore";
const PENDING_MARKER: &[u8] = b"Mexasafe pending PostgreSQL vault restore";
const MAX_COLLECTIONS: usize = 4096;

/// The expected manifest digest comes from independent checkpoint custody.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Checkpoint(pub [u8; 32]);

pub struct CollectionSource<'a> {
    pub store: &'a Store,
    pub recovery: &'a RecipientKey,
}

pub struct ServerSource<'a> {
    pub binding: server_backup::Binding,
    pub endpoint: postgres::Endpoint<'a>,
    pub recovery: &'a RecipientKey,
}

#[cfg(windows)]
pub(crate) struct InstalledBackupSource {
    pub scope: CollectionIdentity,
    pub recipient: envelope::RecipientIdentity,
    pub server: Option<server_backup::Binding>,
}

#[derive(Debug)]
pub enum Error {
    Io(io::Error),
    Ledger(super::Error),
    LedgerBackup(backup::Error),
    Store(sqlite::Error),
    CollectionBackup(sqlite_backup::Error),
    ServerBackup(server_backup::Error),
    ServerRestoreRequired,
    Envelope(envelope::Error),
    InvalidCustodian,
    IncompleteSetup,
    CollectionSet,
    InvalidManifest,
    WrongCheckpoint,
    ReviewMismatch,
    #[cfg(windows)]
    ServiceKey(super::windows_key::Error),
}

impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<rusqlite::Error> for Error {
    fn from(error: rusqlite::Error) -> Self {
        Self::Ledger(super::Error::Sqlite(error))
    }
}

impl Ledger {
    #[cfg(windows)]
    pub(crate) fn installed_backup_sources(&self) -> Result<Vec<InstalledBackupSource>, Error> {
        let mut servers = self.server_bindings()?;
        let sources = self
            .backup_scopes()?
            .into_iter()
            .map(|scope| {
                let record = self.complete_backup_scope(scope)?;
                Ok(InstalledBackupSource {
                    scope,
                    recipient: record.recipient,
                    server: servers.remove(&scope_id(scope)),
                })
            })
            .collect::<Result<_, Error>>()?;
        if !servers.is_empty() {
            return Err(Error::CollectionSet);
        }
        Ok(sources)
    }

    /// Write one backup into a new directory below a protected parent.
    /// The caller must authorize backup and control the dedicated custodian
    /// and source handles. A partial directory has no usable checkpoint.
    pub fn backup_vault(
        &self,
        directory: &Path,
        custodian: &RecipientKey,
        sources: &[CollectionSource<'_>],
    ) -> Result<Checkpoint, Error> {
        self.backup_with_server_capture(directory, custodian, sources, &[], |_, _, _| {
            Err(Error::CollectionSet)
        })
    }

    /// The authorized maintenance caller quiesces gateway writes before
    /// starting a whole-vault backup. A dedicated runtime drives TLS while
    /// the ledger and local collection snapshots remain pinned.
    pub fn backup_vault_with_postgres(
        &self,
        directory: &Path,
        custodian: &RecipientKey,
        sources: &[CollectionSource<'_>],
        servers: &[ServerSource<'_>],
    ) -> Result<Checkpoint, Error> {
        if servers.is_empty() {
            return self.backup_vault(directory, custodian, sources);
        }
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let result = self.backup_with_server_capture(
            directory,
            custodian,
            sources,
            servers,
            |source, key, archive| {
                runtime
                    .block_on(server_backup::capture(
                        source.endpoint,
                        source.binding,
                        key,
                        archive,
                    ))
                    .map_err(Error::ServerBackup)
            },
        );
        runtime.shutdown_timeout(std::time::Duration::ZERO);
        result
    }

    fn backup_with_server_capture(
        &self,
        directory: &Path,
        custodian: &RecipientKey,
        sources: &[CollectionSource<'_>],
        servers: &[ServerSource<'_>],
        mut capture: impl FnMut(
            &ServerSource<'_>,
            &CollectionKey,
            &Path,
        ) -> Result<server_backup::Checkpoint, Error>,
    ) -> Result<Checkpoint, Error> {
        let vault = self.key.vault;
        let recipient = custodian.identity();
        if recipient.vault != vault || recipient.kind != RecipientKind::Recovery {
            return Err(Error::InvalidCustodian);
        }
        if sources.len().saturating_add(servers.len()) > MAX_COLLECTIONS {
            return Err(Error::CollectionSet);
        }
        let source_by_scope: BTreeMap<_, _> = sources
            .iter()
            .map(|source| {
                let scope = source.store.scope();
                ((scope.collection, scope.key_id), source)
            })
            .collect();
        let servers_by_scope: BTreeMap<_, _> = servers
            .iter()
            .map(|source| (scope_id(source.binding.collection), source))
            .collect();
        if source_by_scope.len() != sources.len()
            || servers_by_scope.len() != servers.len()
            || servers
                .iter()
                .any(|source| source.binding.collection.vault != vault)
            || sources
                .iter()
                .any(|source| source.store.scope().vault != vault)
        {
            return Err(Error::CollectionSet);
        }

        // Keep the rollback-journal ledger and local collection transactions
        // pinned until every component exists.
        let ledger = self.connection.unchecked_transaction()?;
        let _: i64 = ledger.query_row("SELECT id FROM context WHERE id=1", [], |row| row.get(0))?;
        let mode: String = ledger.query_row("PRAGMA journal_mode", [], |row| row.get(0))?;
        if mode != "delete" {
            return Err(Error::Ledger(super::Error::UnsupportedLedger));
        }
        let scopes = self.backup_scopes()?;
        let bindings = self.server_bindings()?;
        if scopes.len() != sources.len() + servers.len() || bindings.len() != servers.len() {
            return Err(Error::CollectionSet);
        }
        let mut pinned = Vec::with_capacity(scopes.len());
        let mut selected_servers = Vec::with_capacity(servers.len());
        for scope in scopes {
            let record = self.complete_backup_scope(scope)?;
            let scope_id = scope_id(scope);
            if let Some(binding) = bindings.get(&scope_id) {
                let source = servers_by_scope
                    .get(&scope_id)
                    .filter(|source| {
                        source.binding == *binding && !source_by_scope.contains_key(&scope_id)
                    })
                    .ok_or(Error::CollectionSet)?;
                let key =
                    backup_collection_key(scope, record, source.recovery, custodian.identity())?;
                selected_servers.push((*source, key, record.envelope));
                continue;
            }
            let source = source_by_scope.get(&scope_id).ok_or(Error::CollectionSet)?;
            let key = backup_collection_key(scope, record, source.recovery, custodian.identity())?;
            let snapshot = source.store.pin_backup_source().map_err(Error::Store)?;
            let head = snapshot
                .head(&key)
                .map_err(Error::Store)?
                .ok_or(Error::IncompleteSetup)?;
            pinned.push((snapshot, key, head, record.envelope, source.recovery));
        }

        fs::create_dir(directory)?;
        let ledger_checkpoint = self
            .backup_to(&directory.join(LEDGER), custodian)
            .map_err(Error::LedgerBackup)?;
        backup::verify(
            &directory.join(LEDGER),
            vault,
            custodian,
            ledger_checkpoint,
            false,
        )
        .map_err(Error::LedgerBackup)?;
        let mut entries = Vec::with_capacity(pinned.len() + selected_servers.len());
        for (source, key, head, envelope, recovery) in &pinned {
            let scope = key.identity();
            let path = collection_path(directory, scope);
            source
                .backup_to(&path, key, *head, envelope)
                .map_err(Error::CollectionBackup)?;
            let digest = sqlite_backup::verify(&path, scope, recovery, *head, None)
                .map_err(Error::CollectionBackup)?;
            entries.push(CollectionCheckpoint {
                scope,
                component: Component::Sqlite {
                    head: *head,
                    manifest: digest,
                },
            });
        }
        for (source, key, envelope) in selected_servers {
            let binding = source.binding;
            let path = manifest::server_path(directory, binding.collection);
            let checkpoint = capture(source, &key, &path)?;
            server_backup::verify(backup::open_regular(&path)?, binding, &key, checkpoint)
                .map_err(Error::ServerBackup)?;
            entries.push(CollectionCheckpoint {
                scope: binding.collection,
                component: Component::Postgres {
                    binding,
                    checkpoint,
                    envelope,
                },
            });
        }
        drop(pinned);
        ledger.commit()?;

        let manifest = VaultManifest::encode(vault, ledger_checkpoint, entries);
        let mut completion = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(directory.join(MANIFEST))?;
        completion.write_all(&manifest)?;
        completion.sync_all()?;
        Ok(Checkpoint(Sha256::digest(&manifest).into()))
    }

    /// Back up without recovery material (ADR 0817). Each store is copied as
    /// it is on disk, still encrypted with its collection key, and the ledger
    /// key is sealed to the custodian public key.
    pub fn backup_vault_sealed(
        &self,
        directory: &Path,
        seal: &BackupSealKey,
        stores: &[&Store],
    ) -> Result<Checkpoint, Error> {
        let vault = self.key.vault;
        let custodian = seal.identity();
        if custodian.vault != vault || custodian.kind != RecipientKind::Recovery {
            return Err(Error::InvalidCustodian);
        }
        let by_scope: BTreeMap<_, _> = stores
            .iter()
            .map(|store| (scope_id(store.scope()), *store))
            .collect();
        if by_scope.len() != stores.len() || stores.iter().any(|store| store.scope().vault != vault)
        {
            return Err(Error::CollectionSet);
        }
        let ledger = self.connection.unchecked_transaction()?;
        let _: i64 = ledger.query_row("SELECT id FROM context WHERE id=1", [], |row| row.get(0))?;
        let mode: String = ledger.query_row("PRAGMA journal_mode", [], |row| row.get(0))?;
        if mode != "delete" {
            return Err(Error::Ledger(super::Error::UnsupportedLedger));
        }
        // ponytail: a server capture needs the collection key; those vaults
        // keep the recovery-drive archive format.
        if !self.server_bindings()?.is_empty() {
            return Err(Error::ServerRestoreRequired);
        }
        let scopes = self.backup_scopes()?;
        if scopes.len() != stores.len() {
            return Err(Error::CollectionSet);
        }
        let mut pinned = Vec::with_capacity(scopes.len());
        for scope in scopes {
            if self.complete_backup_scope(scope)?.recipient == custodian {
                return Err(Error::InvalidCustodian);
            }
            let store = by_scope.get(&scope_id(scope)).ok_or(Error::CollectionSet)?;
            pinned.push((scope, store.pin_backup_source().map_err(Error::Store)?));
        }

        fs::create_dir(directory)?;
        let ledger_checkpoint = self
            .backup_sealed_to(&directory.join(LEDGER), seal)
            .map_err(Error::LedgerBackup)?;
        backup::verify_sealed_with(&directory.join(LEDGER), &self.key, ledger_checkpoint)
            .map_err(Error::LedgerBackup)?;
        let mut entries = Vec::with_capacity(pinned.len());
        for (scope, source) in &pinned {
            let path = collection_path(directory, *scope);
            fs::create_dir(&path)?;
            let (length, digest) = source
                .copy_sealed_to(&path.join(COLLECTION_DATABASE))
                .map_err(Error::CollectionBackup)?;
            entries.push((*scope, length, digest));
        }
        drop(pinned);
        ledger.commit()?;

        let manifest = VaultManifest::encode_sealed(vault, ledger_checkpoint, entries, seal)?;
        let mut completion = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(directory.join(MANIFEST))?;
        completion.write_all(&manifest)?;
        completion.sync_all()?;
        Ok(Checkpoint(Sha256::digest(&manifest).into()))
    }

    /// Check an archive made without recovery material using only what the
    /// service holds: its tag, the ledger snapshot and each copy's digest.
    pub(crate) fn verify_sealed_backup(
        &self,
        directory: &Path,
        seal: &BackupSealKey,
        expected: Checkpoint,
    ) -> Result<(), Error> {
        let vault = self.key.vault;
        let manifest = read_manifest(directory, vault, expected)?;
        if !manifest.sealed {
            return Err(Error::InvalidManifest);
        }
        manifest.check_seal(vault, seal)?;
        backup::verify_sealed_with(&directory.join(LEDGER), &self.key, manifest.ledger)
            .map_err(Error::LedgerBackup)?;
        for entry in manifest.collections {
            let Component::Sealed { length, digest } = entry.component else {
                return Err(Error::InvalidManifest);
            };
            check_sealed_copy(directory, entry.scope, length, digest)?;
        }
        Ok(())
    }

    fn backup_scopes(&self) -> Result<Vec<CollectionIdentity>, Error> {
        let mut statement = self.connection.prepare(
            "SELECT collection,key_id FROM collection_recovery
             UNION SELECT collection,key_id FROM collection_setup
             UNION SELECT collection,key_id FROM folder_migration
             ORDER BY collection,key_id LIMIT ?1",
        )?;
        let rows = statement.query_map([MAX_COLLECTIONS as u32 + 1], |row| {
            Ok(CollectionIdentity {
                vault: self.key.vault,
                collection: row.get(0)?,
                key_id: row.get(1)?,
            })
        })?;
        let scopes = rows.collect::<Result<Vec<_>, _>>()?;
        if scopes.len() > MAX_COLLECTIONS {
            return Err(Error::CollectionSet);
        }
        Ok(scopes)
    }

    fn server_bindings(&self) -> Result<BTreeMap<ScopeId, server_backup::Binding>, Error> {
        Self::server_bindings_in(&self.connection, &self.key)
    }

    fn server_bindings_in(
        connection: &rusqlite::Connection,
        key: &LedgerKey,
    ) -> Result<BTreeMap<ScopeId, server_backup::Binding>, Error> {
        let mut query = connection.prepare(
            "SELECT resource, credential, revision, substr(body,1,?1) FROM approval_resources",
        )?;
        let mut rows = query.query([MAX_SEALED_RECORD as i64 + 1])?;
        let mut bindings = BTreeMap::new();
        let mut local = BTreeSet::new();
        while let Some(row) = rows.next()? {
            let resource = ResourceId(row.get(0)?);
            let body: Vec<u8> = row.get(3)?;
            let (entry, authority) =
                catalog::open_resource(key, resource, row.get(1)?, row.get(2)?, &body)
                    .map_err(Error::Ledger)?;
            let id = scope_id(entry.collection);
            if let catalog::RouteAuthority::Postgres(destination) = authority {
                let binding = server_backup::Binding {
                    collection: entry.collection,
                    resource,
                    destination,
                };
                if bindings
                    .insert(id, binding)
                    .is_some_and(|existing| existing != binding)
                {
                    return Err(Error::CollectionSet);
                }
            } else {
                local.insert(id);
            }
        }
        if bindings.len() > MAX_COLLECTIONS || bindings.keys().any(|scope| local.contains(scope)) {
            return Err(Error::CollectionSet);
        }
        Ok(bindings)
    }

    fn complete_backup_scope(
        &self,
        scope: CollectionIdentity,
    ) -> Result<CollectionRecoveryRecord, Error> {
        let record = self
            .collection_recovery(scope)
            .map_err(Error::Ledger)?
            .ok_or(Error::IncompleteSetup)?;
        if let Some(folder) = self.folder_checkpoint(scope).map_err(Error::Ledger)?
            && (!folder.published || folder.setup.recovery != record)
        {
            return Err(Error::IncompleteSetup);
        }
        let connection = &self.connection;
        let key = &self.key;
        if let Some(first) =
            collection_setup::load(connection, key, scope).map_err(Error::Ledger)?
            && (first.recovery != record
                || collection_setup::read_completion(connection, key, scope, &first)
                    .map_err(Error::Ledger)?
                    .is_none())
        {
            return Err(Error::IncompleteSetup);
        }
        Ok(record)
    }
}

type ScopeId = ([u8; 16], [u8; 16]);

const COLLECTION_DATABASE: &str = "vault.db";

fn check_sealed_copy(
    directory: &Path,
    scope: CollectionIdentity,
    length: u64,
    digest: [u8; 32],
) -> Result<(), Error> {
    let file = backup::open_regular(&collection_path(directory, scope).join(COLLECTION_DATABASE))?;
    let actual =
        sqlite_backup::fingerprint_database(file, Some(length)).map_err(Error::CollectionBackup)?;
    if actual != (length, digest) {
        return Err(Error::CollectionBackup(
            sqlite_backup::Error::DatabaseMismatch,
        ));
    }
    Ok(())
}

/// A sealed archive's tag is checked with material derived from the
/// recovery media, so restore does not trust the service that made it.
fn check_archive(
    manifest: &VaultManifest,
    vault: VaultId,
    custodian: &RecipientKey,
) -> Result<(), Error> {
    if manifest.sealed {
        let seal = custodian.backup_seal_key().map_err(Error::Envelope)?;
        manifest.check_seal(vault, &seal)?;
    }
    Ok(())
}

fn scope_id(scope: CollectionIdentity) -> ScopeId {
    (scope.collection, scope.key_id)
}

fn backup_collection_key(
    scope: CollectionIdentity,
    record: CollectionRecoveryRecord,
    recovery: &RecipientKey,
    custodian: envelope::RecipientIdentity,
) -> Result<CollectionKey, Error> {
    if record.recipient != recovery.identity() || record.recipient == custodian {
        return Err(Error::InvalidCustodian);
    }
    recovery
        .unwrap_collection(scope, &record.envelope)
        .map_err(Error::Envelope)
}

/// Verify every component against an independently supplied vault checkpoint.
pub fn verify<'a>(
    directory: &Path,
    vault: VaultId,
    custodian: &RecipientKey,
    expected: Checkpoint,
    recovery: impl Fn(CollectionIdentity) -> Option<&'a RecipientKey>,
) -> Result<(), Error> {
    let manifest = read_manifest(directory, vault, expected)?;
    check_archive(&manifest, vault, custodian)?;
    backup::verify(
        &directory.join(LEDGER),
        vault,
        custodian,
        manifest.ledger,
        manifest.sealed,
    )
    .map_err(Error::LedgerBackup)?;
    for collection in manifest.collections {
        let key = recovery(collection.scope).ok_or(Error::CollectionSet)?;
        match collection.component {
            // The key is checked against the ledger's record at restore.
            Component::Sealed { length, digest } => {
                check_sealed_copy(directory, collection.scope, length, digest)?;
            }
            Component::Sqlite { head, manifest } => {
                sqlite_backup::verify(
                    &collection_path(directory, collection.scope),
                    collection.scope,
                    key,
                    head,
                    Some(manifest),
                )
                .map_err(Error::CollectionBackup)?;
            }
            Component::Postgres {
                binding,
                checkpoint,
                envelope,
            } => {
                if key.identity() == custodian.identity() {
                    return Err(Error::InvalidCustodian);
                }
                let key = key
                    .unwrap_collection(collection.scope, &envelope)
                    .map_err(Error::Envelope)?;
                let archive =
                    backup::open_regular(&manifest::server_path(directory, collection.scope))?;
                server_backup::verify(archive, binding, &key, checkpoint)
                    .map_err(Error::ServerBackup)?;
            }
        }
    }
    Ok(())
}

/// Restore into a new child of a protected staging parent. The caller holds
/// restore authority and supplies an independently retained checkpoint.
/// Every backed-up credential is durably locked pending explicit recovery.
pub fn stage_restore<'a>(
    directory: &Path,
    staging: &Path,
    vault: VaultId,
    custodian: &RecipientKey,
    review: &RestoreReview,
    recovery: impl Fn(CollectionIdentity) -> Option<&'a RecipientKey>,
) -> Result<(), Error> {
    restore(
        directory,
        staging,
        vault,
        custodian,
        review,
        recovery,
        (
            |path: &Path| fs::create_dir(path),
            |_: &Path, _| Ok(()),
            RestoreMode::Local,
        ),
    )
}

/// Stage an authenticated mixed backup below a protected parent. The
/// archived PostgreSQL ciphertext is verified and staged locally. The
/// ledger remains locked and the stage has only a pending receipt.
pub fn stage_mixed_restore<'a>(
    directory: &Path,
    staging: &Path,
    vault: VaultId,
    custodian: &RecipientKey,
    review: &RestoreReview,
    recovery: impl Fn(CollectionIdentity) -> Option<&'a RecipientKey>,
) -> Result<(), Error> {
    restore(
        directory,
        staging,
        vault,
        custodian,
        review,
        recovery,
        (
            |path: &Path| fs::create_dir(path),
            |_: &Path, _| Ok(()),
            RestoreMode::Mixed,
        ),
    )
}

/// Stage a locked restore under the destination service's primary identity
/// and bind its ledger key to that account's DPAPI profile. The caller
/// supplies a protected, installer-controlled destination, current restore
/// authority, and separately held recovery material and checkpoint.
#[cfg(windows)]
pub fn stage_restore_for_service<'a>(
    directory: &Path,
    staging: &Path,
    vault: VaultId,
    custodian: &RecipientKey,
    review: &RestoreReview,
    recovery: impl Fn(CollectionIdentity) -> Option<&'a RecipientKey>,
) -> Result<(), Error> {
    use super::windows_key;
    use crate::{
        installed_policy,
        ipc::windows,
        windows_security::{create_service_directory, open_service_directory},
    };

    let checked = staging
        .to_str()
        .and_then(installed_policy::local_path)
        .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
    let parent = checked
        .parent()
        .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
    let owner = windows::service_user_sid()
        .map_err(|error| Error::ServiceKey(windows_key::Error::Identity(error)))?;
    let _directory = open_service_directory(parent, &owner)?;
    let mode = if read_manifest(directory, vault, review.checkpoint())?.has_postgres() {
        RestoreMode::Mixed
    } else {
        RestoreMode::Local
    };
    restore(
        directory,
        &checked,
        vault,
        custodian,
        review,
        recovery,
        (
            |path: &Path| create_service_directory(path, &owner).map(drop),
            |ledger: &Path, key| {
                windows_key::bind_staged_ledger(ledger, key).map_err(Error::ServiceKey)
            },
            mode,
        ),
    )
}

#[cfg(windows)]
pub(crate) struct InstalledBackup {
    pub components: Vec<(CollectionIdentity, Option<ResourceId>)>,
    sealed: bool,
    directory: PathBuf,
    _directories: Vec<std::fs::File>,
}

/// Pin the containing directories for every file the archive readers use.
#[cfg(windows)]
pub(crate) fn open_installed_backup(
    directory: &Path,
    vault: VaultId,
    expected: Checkpoint,
    owner: &str,
) -> Result<InstalledBackup, Error> {
    use crate::windows_security::{open_service_directory, pin_directory, pin_fixed_ancestors};

    let mut directories = pin_fixed_ancestors(&directory.join(manifest::MANIFEST))?;
    let parent = directory
        .parent()
        .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::InvalidInput))?;
    directories.push(open_service_directory(parent, owner)?);
    let manifest = read_manifest(directory, vault, expected)?;
    directories.push(pin_directory(&directory.join(LEDGER))?);
    let mut components = Vec::with_capacity(manifest.collections.len());
    for entry in manifest.collections {
        let resource = match entry.component {
            Component::Sqlite { .. } | Component::Sealed { .. } => {
                directories.push(pin_directory(&collection_path(directory, entry.scope))?);
                None
            }
            Component::Postgres { binding, .. } => Some(binding.resource),
        };
        components.push((entry.scope, resource));
    }
    Ok(InstalledBackup {
        components,
        sealed: manifest.sealed,
        directory: directory.to_path_buf(),
        _directories: directories,
    })
}

/// The folders in a backup copy, authenticated with the custodian. Collection
/// contents are not read. `scratch` must not exist; the caller removes it.
pub fn backup_folders(
    directory: &Path,
    scratch: &Path,
    vault: VaultId,
    custodian: &RecipientKey,
    expected: Checkpoint,
) -> Result<Vec<KnownFolder>, Error> {
    let manifest = read_manifest(directory, vault, expected)?;
    check_archive(&manifest, vault, custodian)?;
    let ledger = backup::stage_into(
        &directory.join(LEDGER),
        scratch,
        vault,
        (custodian, manifest.sealed),
        manifest.ledger,
        &RestoreReview::new(expected),
        |path: &Path| fs::create_dir(path),
    )
    .map_err(Error::LedgerBackup)?;
    let known = ledger.known_folders().map_err(Error::Ledger)?;
    Ok(manifest
        .collections
        .iter()
        .map(|entry| {
            let scope = entry.scope;
            let mut folder = known
                .iter()
                .find(|folder| folder.collection == scope.collection)
                .cloned()
                .unwrap_or(KnownFolder {
                    collection: scope.collection,
                    key_id: scope.key_id,
                    anchor: [0; 16],
                    mounted: true,
                    path: String::new(),
                });
            folder.key_id = scope.key_id;
            folder
        })
        .collect())
}

enum RestoreMode {
    Local,
    Mixed,
}

fn restore<'a>(
    directory: &Path,
    staging: &Path,
    vault: VaultId,
    custodian: &RecipientKey,
    review: &RestoreReview,
    recovery: impl Fn(CollectionIdentity) -> Option<&'a RecipientKey>,
    (create, bind, mode): (
        impl Fn(&Path) -> io::Result<()>,
        impl FnOnce(&Path, LedgerKey) -> Result<(), Error>,
        RestoreMode,
    ),
) -> Result<(), Error> {
    let expected = review.checkpoint();
    let manifest = read_manifest(directory, vault, expected)?;
    let mixed = manifest.has_postgres();
    let (receipt_name, marker_bytes) = match (mode, mixed) {
        (RestoreMode::Local, false) => (RESTORE_RECEIPT, RESTORE_MARKER),
        (RestoreMode::Mixed, true) => (RESTORE_PENDING, PENDING_MARKER),
        (RestoreMode::Local, true) => return Err(Error::ServerRestoreRequired),
        (RestoreMode::Mixed, false) => return Err(Error::CollectionSet),
    };
    let collections = manifest
        .collections
        .iter()
        .map(|entry| {
            let key = recovery(entry.scope).ok_or(Error::CollectionSet)?;
            Ok((entry, key))
        })
        .collect::<Result<Vec<_>, Error>>()?;

    check_archive(&manifest, vault, custodian)?;

    create(staging)?;
    let mut guard = IncompleteRestore(Some(staging));
    let restored = backup::stage_into(
        &directory.join(LEDGER),
        &staging.join(LEDGER),
        vault,
        (custodian, manifest.sealed),
        manifest.ledger,
        review,
        &create,
    )
    .map_err(Error::LedgerBackup)?;
    let mut servers = if mixed {
        if !restored
            .backup_scopes()?
            .into_iter()
            .eq(manifest.collections.iter().map(|entry| entry.scope))
        {
            return Err(Error::CollectionSet);
        }
        restored.server_bindings()?
    } else {
        BTreeMap::new()
    };
    for (entry, recovery) in collections {
        let scope = entry.scope;
        match entry.component {
            Component::Sealed { length, digest } => {
                let record = restored.complete_backup_scope(scope)?;
                let key = backup_collection_key(scope, record, recovery, custodian.identity())?;
                sqlite_backup::restore_sealed(
                    &collection_path(directory, scope),
                    &collection_path(staging, scope),
                    &key,
                    length,
                    digest,
                    &create,
                )
                .map_err(Error::CollectionBackup)?;
            }
            Component::Sqlite { head, manifest } => {
                let destination = collection_path(staging, scope);
                sqlite_backup::restore_verified_with_directory(
                    &collection_path(directory, scope),
                    &destination,
                    scope,
                    recovery,
                    head,
                    manifest,
                    &create,
                )
                .map_err(Error::CollectionBackup)?;
                if mixed {
                    let record = restored.complete_backup_scope(scope)?;
                    let key = backup_collection_key(scope, record, recovery, custodian.identity())?;
                    let store =
                        Store::open(&destination.join("vault.db"), scope).map_err(Error::Store)?;
                    if store.head(&key).map_err(Error::Store)? != Some(head) {
                        return Err(Error::ReviewMismatch);
                    }
                }
            }
            Component::Postgres {
                binding,
                checkpoint,
                envelope,
            } => {
                let record = restored.complete_backup_scope(scope)?;
                if servers.remove(&scope_id(scope)) != Some(binding) || record.envelope != envelope
                {
                    return Err(Error::CollectionSet);
                }
                let key = backup_collection_key(scope, record, recovery, custodian.identity())?;
                stage_postgres_archive(directory, staging, binding, &key, checkpoint)?;
            }
        }
    }
    if !servers.is_empty() {
        return Err(Error::CollectionSet);
    }
    let Ledger { connection, key } = restored;
    connection
        .close()
        .map_err(|(_, error)| Error::Ledger(super::Error::Sqlite(error)))?;

    let mut selected = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(staging.join(MANIFEST))?;
    selected.write_all(&manifest.bytes)?;
    selected.sync_all()?;
    let mut marker = Zeroizing::new(marker_bytes.to_vec());
    marker.extend(review.stamp(vault));
    let sealed = seal_payload(
        &key,
        RESTORE_FORMAT,
        &restore_context(vault, expected),
        marker,
    )
    .map_err(Error::Ledger)?;
    let mut receipt = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(staging.join(receipt_name))?;
    receipt.write_all(&sealed)?;
    receipt.sync_all()?;
    drop(receipt);
    bind(&staging.join(LEDGER), key)?;
    guard.0 = None;
    Ok(())
}

fn stage_postgres_archive(
    directory: &Path,
    staging: &Path,
    binding: server_backup::Binding,
    key: &CollectionKey,
    checkpoint: server_backup::Checkpoint,
) -> Result<(), Error> {
    let mut copy = ArchiveCopy {
        source: backup::open_regular(&manifest::server_path(directory, binding.collection))?,
        destination: OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(manifest::server_path(staging, binding.collection))?,
    };
    server_backup::verify(&mut copy, binding, key, checkpoint).map_err(Error::ServerBackup)?;
    copy.destination.sync_all()?;
    Ok(())
}

struct ArchiveCopy {
    source: File,
    destination: File,
}

impl Read for ArchiveCopy {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        let count = self.source.read(bytes)?;
        self.destination.write_all(&bytes[..count])?;
        Ok(count)
    }
}

fn restore_context(vault: VaultId, expected: Checkpoint) -> [u8; 48] {
    let mut context = [0; 48];
    context[..16].copy_from_slice(&vault.0);
    context[16..].copy_from_slice(&expected.0);
    context
}

impl Ledger {
    /// Recheck the exact local snapshots before resuming an installed restore.
    #[cfg(windows)]
    pub(crate) fn verify_restored_local_snapshots<'a>(
        &self,
        staging: &Path,
        review: &RestoreReview,
        owner: &str,
        custodian: envelope::RecipientIdentity,
        recovery: impl Fn(CollectionIdentity) -> Option<&'a RecipientKey>,
    ) -> Result<(), Error> {
        let manifest = read_manifest(staging, self.key.vault, review.checkpoint())?;
        if manifest.has_postgres() {
            self.require_restore_receipt(staging, review, RESTORE_PENDING, PENDING_MARKER)?;
        } else {
            self.require_restore_receipt(staging, review, RESTORE_RECEIPT, RESTORE_MARKER)?;
        }
        for entry in manifest.collections {
            let head = match entry.component {
                Component::Sqlite { head, .. } => Some(head),
                Component::Sealed { .. } => None,
                Component::Postgres { .. } => continue,
            };
            let scope = entry.scope;
            let path = collection_path(staging, scope);
            let _pins = crate::windows_security::pin_service_directory(&path, owner)?;
            // A sealed copy may have been migrated when restore opened it, so
            // its archive digest no longer applies; its head is checked with
            // the collection key below.
            let record = self.complete_backup_scope(scope)?;
            let recovery = recovery(scope).ok_or(Error::CollectionSet)?;
            let key = backup_collection_key(scope, record, recovery, custodian)?;
            let mut store =
                Store::open(&path.join(COLLECTION_DATABASE), scope).map_err(Error::Store)?;
            let head = match head {
                Some(head) => head,
                None => store
                    .head(&key)
                    .map_err(Error::Store)?
                    .ok_or(Error::IncompleteSetup)?,
            };
            store.verify_checkpoint(&key, head).map_err(Error::Store)?;
        }
        Ok(())
    }

    #[cfg(any(windows, test))]
    pub(crate) fn has_restore_review(&self) -> Result<bool, Error> {
        Self::restore_stamp(&self.connection, &self.key)
            .map(|stamp| stamp.is_some())
            .map_err(Error::Ledger)
    }

    /// Resolve the selected restore from its authenticated staging receipt.
    #[cfg(test)]
    pub(crate) fn restored_collections(
        &self,
        staging: &Path,
        review: &RestoreReview,
    ) -> Result<Vec<CollectionIdentity>, Error> {
        self.completed_restore_collections(staging, review, &[])
    }

    pub fn completed_restore_collections(
        &self,
        staging: &Path,
        review: &RestoreReview,
        servers: &[server_backup::Binding],
    ) -> Result<Vec<CollectionIdentity>, Error> {
        let manifest = read_manifest(staging, self.key.vault, review.checkpoint())?;
        if !manifest.has_postgres() {
            self.require_restore_receipt(staging, review, RESTORE_RECEIPT, RESTORE_MARKER)?;
            if !servers.is_empty() {
                return Err(Error::CollectionSet);
            }
        } else {
            self.require_restore_receipt(staging, review, RESTORE_PENDING, PENDING_MARKER)?;
            let state = Self::restore_state(&self.connection, &self.key)
                .map_err(Error::Ledger)?
                .ok_or(Error::ReviewMismatch)?;
            let selected: BTreeMap<_, _> = servers
                .iter()
                .map(|server| (scope_id(server.collection), *server))
                .collect();
            if selected.len() != servers.len()
                || state.servers != Some(server_restore::target_digest(selected.values()))
                || self.server_bindings()? != selected
                || manifest
                    .collections
                    .iter()
                    .filter_map(|entry| match entry.component {
                        Component::Postgres { binding, .. } => {
                            Some((scope_id(entry.scope), binding.resource))
                        }
                        _ => None,
                    })
                    .ne(selected.iter().map(|(id, binding)| (*id, binding.resource)))
            {
                return Err(Error::ReviewMismatch);
            }
        }
        Ok(manifest
            .collections
            .into_iter()
            .filter_map(|entry| {
                matches!(
                    entry.component,
                    Component::Sqlite { .. } | Component::Sealed { .. }
                )
                .then_some(entry.scope)
            })
            .collect())
    }

    fn require_restore_receipt(
        &self,
        staging: &Path,
        review: &RestoreReview,
        receipt: &str,
        marker: &[u8],
    ) -> Result<(), Error> {
        use super::record::open_payload;
        let vault = self.key.vault;
        let expected = review.checkpoint();
        let stamp = review.stamp(vault);
        if Self::restore_stamp(&self.connection, &self.key).map_err(Error::Ledger)? != Some(stamp) {
            return Err(Error::ReviewMismatch);
        }
        let mut bytes = Vec::new();
        backup::open_regular(&staging.join(receipt))?
            .take((MAX_SEALED_RECORD + 1) as u64)
            .read_to_end(&mut bytes)?;
        let payload = open_payload(
            &self.key,
            RESTORE_FORMAT,
            &restore_context(vault, expected),
            &bytes,
        )
        .map_err(Error::Ledger)?;
        if payload.strip_prefix(marker) != Some(stamp.as_slice()) {
            return Err(Error::ReviewMismatch);
        }
        Ok(())
    }
}

struct IncompleteRestore<'a>(Option<&'a Path>);

impl Drop for IncompleteRestore<'_> {
    fn drop(&mut self) {
        if let Some(staging) = self.0.take() {
            // Only the exclusively created child is owned by this attempt.
            let _ = fs::remove_dir_all(staging);
        }
    }
}

pub(crate) fn collection_path(parent: &Path, scope: CollectionIdentity) -> PathBuf {
    parent.join(format!(
        "collection-{:032x}-{:032x}",
        u128::from_be_bytes(scope.collection),
        u128::from_be_bytes(scope.key_id)
    ))
}
