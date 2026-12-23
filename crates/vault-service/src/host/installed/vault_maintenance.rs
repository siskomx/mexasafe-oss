mod backup_publication;
mod restore_import;

pub(in crate::host) use restore_import::{discard_restore_material, import_restore};

use std::{
    collections::BTreeMap,
    fs::{self, OpenOptions},
    io::{self, Write},
    os::windows::fs::OpenOptionsExt,
    path::Path,
};

use vault_core::storage::{
    envelope::{CollectionIdentity, backup_seal::BackupSealKey, recovery::UnlockedPackage},
    sqlite::Store,
};
use vault_protocol::{RequestId, VaultId, broker::export::valid_windows_file_name};
use windows_sys::Win32::{
    Foundation::ERROR_NOT_FOUND,
    Storage::FileSystem::{DELETE, FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_WRITE},
};

use crate::{
    audit_health::Notice,
    auth::{
        ledger::{
            Error as LedgerError, Ledger,
            vault_backup::{self, CollectionSource, ServerRestoreTarget, ServerSource},
            windows_key,
        },
        recovery_media,
    },
    databases::postgres::{
        audit_archive, backup::Binding, config::LoginScope, windows_credentials,
    },
    installed_policy::{RecoveryMaterial, RestorePolicy},
    ipc::windows::service_user_sid,
    managed_audit,
    windows_security::{
        PinnedServiceDirectory, caller_available_disk_bytes, create_service_directory,
        mark_for_deletion, open_service_directory, pin_service_directory,
    },
};

use super::{load_policy, store_error, untrusted};

type BackupKeys = BTreeMap<([u8; 16], [u8; 16]), UnlockedPackage>;

pub(in crate::host) fn revoke_credential(vault: VaultId, credential: [u8; 16]) -> io::Result<()> {
    let not_found = || io::Error::from_raw_os_error(ERROR_NOT_FOUND as i32);
    let policy = load_policy()?;
    let paths = policy.vaults.get(&vault).ok_or_else(not_found)?;
    let owner = service_user_sid().map_err(|_| untrusted())?;
    let _ledger_directory = pin_service_directory(&paths.ledger, &owner)?;
    let mut ledger = windows_key::open(&paths.ledger, vault).map_err(|_| untrusted())?;
    ledger
        .revoke_in_maintenance(credential)
        .map_err(|error| match error {
            LedgerError::MissingCredential => not_found(),
            _ => io::Error::other("The credential revocation result could not be confirmed"),
        })
}

pub(in crate::host) fn retire_export_receipt(vault: VaultId, ticket: RequestId) -> io::Result<()> {
    let policy = load_policy()?;
    let paths = policy.vaults.get(&vault).ok_or_else(untrusted)?;
    let ledger = windows_key::open(&paths.ledger, vault).map_err(|_| untrusted())?;
    ledger
        .retire_export_receipt(vault, ticket)
        .map_err(|_| io::Error::other("export receipt retirement did not complete"))
}

pub(in crate::host) fn retire_change_receipt(vault: VaultId, ticket: RequestId) -> io::Result<()> {
    let policy = load_policy()?;
    let paths = policy.vaults.get(&vault).ok_or_else(untrusted)?;
    let ledger = windows_key::open(&paths.ledger, vault).map_err(|_| untrusted())?;
    ledger
        .retire_change_receipt(vault, ticket)
        .map_err(|_| io::Error::other("file change receipt retirement did not complete"))
}

pub(in crate::host) fn export_database_audit(vault: VaultId) -> io::Result<()> {
    let policy = load_policy()?;
    let paths = policy.vaults.get(&vault).ok_or_else(untrusted)?;
    let export = paths.audit_export.as_ref().ok_or_else(untrusted)?;
    let owner = service_user_sid().map_err(|_| untrusted())?;
    let _archive = open_service_directory(export.archive.parent().ok_or_else(untrusted)?, &owner)?;
    let _receipt = open_service_directory(export.receipt.parent().ok_or_else(untrusted)?, &owner)?;
    let _ledger = open_service_directory(&paths.ledger, &owner)?;
    if export.archive.try_exists()? || export.receipt.try_exists()? {
        return Err(io::ErrorKind::AlreadyExists.into());
    }
    let ledger = windows_key::open(&paths.ledger, vault).map_err(|_| untrusted())?;
    let receipt = ledger
        .export_database_audit(&export.archive)
        .map_err(|_| io::Error::other("database audit export did not complete"))?;
    let mut output = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&export.receipt)?;
    write!(output, "{}\t", receipt.previous.sequence)?;
    for byte in receipt.previous.digest {
        write!(output, "{byte:02x}")?;
    }
    write!(output, "\t{}\t", receipt.through.sequence)?;
    for byte in receipt.through.digest {
        write!(output, "{byte:02x}")?;
    }
    write!(output, "\t")?;
    for byte in receipt.sha256 {
        write!(output, "{byte:02x}")?;
    }
    writeln!(output)?;
    output.sync_all()
}

pub(in crate::host) fn seal_audit_login(vault: VaultId) -> io::Result<()> {
    let policy = load_policy()?;
    let paths = policy.vaults.get(&vault).ok_or_else(untrusted)?;
    if let Some(receiver) = &paths.audit_tls_receiver {
        let owner = service_user_sid().map_err(|_| untrusted())?;
        return managed_audit::windows_credentials::seal(receiver, vault, &owner)
            .map_err(|_| io::Error::other("audit upload token could not be sealed"));
    }
    let receiver = paths.audit_receiver.as_ref().ok_or_else(untrusted)?;
    windows_credentials::seal_audit(receiver, vault)
        .map_err(|_| io::Error::other("audit upload login could not be sealed"))
}

pub(in crate::host) fn complete_database_audit(vault: VaultId, managed: bool) -> io::Result<()> {
    let policy = load_policy()?;
    let paths = policy.vaults.get(&vault).ok_or_else(untrusted)?;
    let acknowledgment = paths
        .audit_acknowledgment
        .as_ref()
        .filter(|policy| policy.managed == managed)
        .ok_or_else(untrusted)?;
    let owner = service_user_sid().map_err(|_| untrusted())?;
    let _archive = open_service_directory(
        acknowledgment.archive.parent().ok_or_else(untrusted)?,
        &owner,
    )?;
    let _ledger = open_service_directory(&paths.ledger, &owner)?;
    let ledger = windows_key::open(&paths.ledger, vault).map_err(|_| untrusted())?;
    if managed {
        let receiver = paths.audit_receiver.as_ref().ok_or_else(untrusted)?;
        let login = windows_credentials::load_audit(receiver, vault)
            .map_err(|_| io::Error::other("audit upload login could not be opened"))?;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let result = runtime.block_on(audit_archive::deliver(
            login.endpoint(),
            vault,
            &ledger,
            &acknowledgment.archive,
            acknowledgment.receipt,
        ));
        runtime.shutdown_timeout(std::time::Duration::ZERO);
        return result
            .map_err(|_| io::Error::other("managed database audit delivery did not complete"));
    }
    ledger
        .acknowledge_database_audit_archive(&acknowledgment.archive, acknowledgment.receipt)
        .map_err(|_| io::Error::other("database audit acknowledgment did not complete"))
}

/// Run only when the installed Windows service is started for maintenance.
#[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
pub(in crate::host) fn backup_vault_for_operator(
    vault: VaultId,
    actor: vault_core::policy::PrincipalId,
) -> io::Result<[u8; 16]> {
    let policy = super::startup_policy()?;
    let paths = policy.vaults.get(&vault).ok_or_else(untrusted)?;
    if !policy.enrollment_grants.contains(&(actor, vault))
        || !paths
            .first_imports
            .values()
            .any(|folder| folder.operator == actor)
        || !paths.postgres.is_empty()
        || !paths.databases.is_empty()
    {
        return Err(untrusted());
    }
    let owner = service_user_sid().map_err(|_| untrusted())?;
    let _pin = pin_service_directory(&paths.ledger, &owner)?;
    let ledger = windows_key::open(&paths.ledger, vault).map_err(|_| untrusted())?;
    for &(vault_id, id) in policy.protected_folder_mounts.keys() {
        if vault_id == vault {
            let folder = paths.first_imports.get(&id).ok_or_else(untrusted)?;
            if ledger
                .protected_release(folder.collection)
                .map_err(|_| untrusted())?
                .is_some()
            {
                return Err(io::ErrorKind::ResourceBusy.into());
            }
        }
    }
    backup_vault(vault)
}

/// Returns the run ID that names the archive under a rotating backup root.
pub(in crate::host) fn backup_vault(vault: VaultId) -> io::Result<[u8; 16]> {
    let policy = super::backup_policy(vault)?;
    let paths = policy.vaults.get(&vault).ok_or_else(untrusted)?;
    let backup = paths.backup.as_ref().ok_or_else(untrusted)?;
    let owner = service_user_sid().map_err(|_| untrusted())?;
    let publication = backup_publication::Publication::new(backup, &owner, vault)?;
    let _ledger = pin_service_directory(&paths.ledger, &owner)?;
    let ledger = windows_key::open(&paths.ledger, vault)
        .map_err(|_| io::Error::other("backup ledger could not be opened"))?;
    if let Some(seal) = &backup.seal {
        return backup_sealed(&ledger, &publication, &paths.collections, seal, &owner);
    }
    let scopes = ledger
        .installed_backup_sources()
        .map_err(|_| io::Error::other("backup collection set could not be verified"))?;
    let keys = scopes
        .iter()
        .map(|source| {
            let recipient = source.recipient;
            let material = backup
                .collection_keys
                .get(&(recipient.record_id, recipient.key_id))
                .filter(|material| material.recipient == recipient)
                .ok_or_else(untrusted)?;
            let scope = source.scope;
            Ok(((scope.collection, scope.key_id), unlock(material, &owner)?))
        })
        .collect::<io::Result<BackupKeys>>()?;
    let custodian = unlock(&backup.custodian, &owner)?;
    let recovery_key = |scope: CollectionIdentity| {
        keys.get(&(scope.collection, scope.key_id))
            .map(UnlockedPackage::recipient_key)
    };
    if let Some(run) =
        publication.settle_interrupted(|run| run.resume(custodian.recipient_key(), recovery_key))?
    {
        return Ok(run);
    }
    let mut nonce = [0; 16];
    getrandom::fill(&mut nonce).map_err(io::Error::other)?;
    publication.require_new_outputs(nonce)?;
    let mut sources = Vec::with_capacity(scopes.len());
    let mut servers = Vec::new();
    for source in scopes {
        let scope = source.scope;
        let recovery = recovery_key(scope).ok_or_else(untrusted)?;
        if let Some(binding) = source.server {
            let server = paths
                .postgres
                .get(&binding.resource)
                .filter(|server| {
                    server.resource == binding.resource
                        && server.database.collection == scope
                        && server.destination_binding() == binding.destination
                })
                .ok_or_else(untrusted)?;
            let login = windows_credentials::load(server, LoginScope::Backup)
                .map_err(|_| io::Error::other("PostgreSQL backup login could not be opened"))?;
            servers.push((binding, login, recovery));
            continue;
        }
        let path = paths
            .collections
            .get(&scope.collection)
            .ok_or_else(untrusted)?;
        let directory = pin_maintenance_parent(path, &owner)?;
        let store = Store::open(path, scope).map_err(store_error)?;
        sources.push((directory, store, recovery));
    }
    let input = sources
        .iter()
        .map(|(_, store, recovery)| CollectionSource { store, recovery })
        .collect::<Vec<_>>();
    let server_input = servers
        .iter()
        .map(|(binding, login, recovery)| ServerSource {
            binding: *binding,
            endpoint: login.endpoint(),
            recovery,
        })
        .collect::<Vec<_>>();
    let stage_path = publication.stage_path(nonce)?;
    let stage = create_service_directory(&stage_path, &owner)?;
    let payload = stage_path.join("payload");
    let checkpoint = ledger
        .backup_vault_with_postgres(&payload, custodian.recipient_key(), &input, &server_input)
        .map_err(|_| io::Error::other("vault backup did not complete"));
    drop(stage);
    let checkpoint = checkpoint.inspect_err(|_| {
        let _ = fs::remove_dir_all(&stage_path);
    })?;
    // Retain the complete stage if writing the pending record is interrupted.
    publication.record(nonce, checkpoint)?;
    let run = publication
        .resume(custodian.recipient_key(), recovery_key)?
        .ok_or_else(|| io::Error::other("pending backup publication disappeared"))?;
    publication.prune(BACKUP_RUNS_KEPT, run)?;
    Ok(run)
}

/// ADR 0817: reads no recovery material. The archive is checked with the
/// service's own keys before it is published.
fn backup_sealed(
    ledger: &Ledger,
    publication: &backup_publication::Publication,
    collections: &BTreeMap<[u8; 16], std::path::PathBuf>,
    seal: &BackupSealKey,
    owner: &str,
) -> io::Result<[u8; 16]> {
    let verify = |source: &Path, checkpoint| ledger.verify_sealed_backup(source, seal, checkpoint);
    if let Some(run) = publication.settle_interrupted(|run| run.resume_with(verify))? {
        return Ok(run);
    }
    let scopes = ledger
        .installed_backup_sources()
        .map_err(|_| io::Error::other("backup collection set could not be verified"))?;
    let mut nonce = [0; 16];
    getrandom::fill(&mut nonce).map_err(io::Error::other)?;
    publication.require_new_outputs(nonce)?;
    let mut sources = Vec::with_capacity(scopes.len());
    for source in scopes {
        if source.server.is_some() {
            return Err(io::Error::other(
                "a server-backed collection needs the recovery drive to back up",
            ));
        }
        let scope = source.scope;
        let path = collections.get(&scope.collection).ok_or_else(untrusted)?;
        let directory = pin_maintenance_parent(path, owner)?;
        sources.push((directory, Store::open(path, scope).map_err(store_error)?));
    }
    let stores: Vec<_> = sources.iter().map(|(_, store)| store).collect();
    // A copy that fills the drive would also stop saves in open folders.
    let mut needed = 256 * 1024 * 1024;
    for (_, store) in &sources {
        needed += fs::metadata(store.database_path().ok_or_else(untrusted)?)?.len();
    }
    let stage_path = publication.stage_path(nonce)?;
    let root = stage_path.parent().ok_or_else(untrusted)?;
    if caller_available_disk_bytes(root)? < needed {
        return Err(io::ErrorKind::StorageFull.into());
    }
    let stage = create_service_directory(&stage_path, owner)?;
    let checkpoint = ledger
        .backup_vault_sealed(&stage_path.join("payload"), seal, &stores)
        .map_err(|_| io::Error::other("vault backup did not complete"));
    drop(stage);
    let checkpoint = checkpoint.inspect_err(|_| {
        let _ = fs::remove_dir_all(&stage_path);
    })?;
    // Retain the complete stage if writing the pending record is interrupted.
    publication.record(nonce, checkpoint)?;
    let run = publication
        .resume_with(verify)?
        .ok_or_else(|| io::Error::other("pending backup publication disappeared"))?;
    publication.prune(BACKUP_RUNS_KEPT, run)?;
    Ok(run)
}

/// Runs kept under a rotating root. Users keep their own copies (ADR 0816).
const BACKUP_RUNS_KEPT: usize = 2;

fn checkpoint_bytes(checkpoint: vault_backup::Checkpoint) -> [u8; 65] {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut bytes = [b'\n'; 65];
    for (byte, digits) in checkpoint
        .0
        .into_iter()
        .zip(bytes[..64].chunks_exact_mut(2))
    {
        digits[0] = HEX[usize::from(byte >> 4)];
        digits[1] = HEX[usize::from(byte & 0x0f)];
    }
    bytes
}

fn publish_checkpoint(
    directory: &Path,
    parent: &PinnedServiceDirectory,
    name: &str,
    checkpoint: vault_backup::Checkpoint,
    publish_archive: impl FnOnce() -> io::Result<()>,
) -> io::Result<()> {
    let mut nonce = [0; 16];
    getrandom::fill(&mut nonce).map_err(io::Error::other)?;
    let path = directory.join(format!(
        "backup-receipt-{:032x}.tmp",
        u128::from_le_bytes(nonce)
    ));
    let mut stage = OpenOptions::new()
        .write(true)
        .create_new(true)
        .access_mode(FILE_GENERIC_WRITE | DELETE)
        .share_mode(0)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    let result = (|| {
        stage.write_all(&checkpoint_bytes(checkpoint))?;
        stage.sync_all()?;
        publish_archive()?;
        parent.rename_file_into(&stage, name)
    })();
    if result.is_err() {
        let _ = mark_for_deletion(&stage);
    }
    result?;
    stage.sync_all()
}

/// Check the reviewed archive and all its components before recovery.
pub(in crate::host) fn verify_vault_backup(vault: VaultId) -> io::Result<()> {
    let policy = load_policy()?;
    let paths = policy.vaults.get(&vault).ok_or_else(untrusted)?;
    let restore = paths.restore.as_ref().ok_or_else(untrusted)?;
    let review = paths.restore_review.as_ref().ok_or_else(untrusted)?;
    let owner = service_user_sid().map_err(|_| untrusted())?;
    let checkpoint = review.checkpoint();
    let source = vault_backup::open_installed_backup(&restore.source, vault, checkpoint, &owner)
        .map_err(|_| io::Error::other("backup source could not be verified"))?;
    let keys = unlock_collection_keys(
        restore,
        source.components.iter().map(|(scope, _)| *scope),
        &owner,
    )?;
    let custodian = unlock(&restore.custodian, &owner)?;
    vault_backup::verify(
        &restore.source,
        vault,
        custodian.recipient_key(),
        checkpoint,
        |scope| {
            keys.get(&(scope.collection, scope.key_id))
                .map(UnlockedPackage::recipient_key)
        },
    )
    .map_err(|_| io::Error::other("vault backup integrity check did not complete"))?;

    // Verification also runs on a clean recovery PC before any ledger exists.
    match pin_service_directory(&paths.ledger, &owner) {
        Ok(_directory) => {
            let journaled = windows_key::open(&paths.ledger, vault)
                .ok()
                .is_some_and(|ledger| {
                    ledger
                        .record_backup_verification(
                            restore.custodian.recipient.principal,
                            checkpoint,
                        )
                        .is_ok()
                });
            if !journaled {
                super::super::publish_audit_notice(vault, Notice::BackupVerificationRecordMissing);
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(_) => {
            super::super::publish_audit_notice(vault, Notice::BackupVerificationRecordMissing);
        }
    }
    Ok(())
}

/// Run only in installed maintenance mode, without a normal broker.
pub(in crate::host) fn restore_vault(vault: VaultId) -> io::Result<()> {
    let policy = load_policy()?;
    let paths = policy.vaults.get(&vault).ok_or_else(untrusted)?;
    let restore = paths.restore.as_ref().ok_or_else(untrusted)?;
    let review = paths.restore_review.as_ref().ok_or_else(untrusted)?;
    let owner = service_user_sid().map_err(|_| untrusted())?;
    let checkpoint = review.checkpoint();
    let source = vault_backup::open_installed_backup(&restore.source, vault, checkpoint, &owner)
        .map_err(|_| io::Error::other("restore source could not be verified"))?;
    let components = &source.components;
    if components
        .iter()
        .filter(|(_, resource)| resource.is_some())
        .count()
        != restore.postgres_targets.len()
    {
        return Err(untrusted());
    }
    let keys = unlock_collection_keys(restore, components.iter().map(|(scope, _)| *scope), &owner)?;
    let mut servers = Vec::new();
    let mut remaining = restore.postgres_targets.clone();
    for &(scope, resource) in components {
        if let Some(resource) = resource {
            if !remaining.remove(&resource) {
                return Err(untrusted());
            }
            let server = paths
                .postgres
                .get(&resource)
                .filter(|server| server.resource == resource && server.database.collection == scope)
                .ok_or_else(untrusted)?;
            let login = windows_credentials::load(server, LoginScope::Restore)
                .map_err(|_| io::Error::other("PostgreSQL restore login could not be opened"))?;
            servers.push((
                Binding {
                    collection: scope,
                    resource,
                    destination: server.destination_binding(),
                },
                login,
            ));
        } else if !paths.collections.contains_key(&scope.collection) {
            return Err(untrusted());
        }
    }
    let recovery = |scope: CollectionIdentity| {
        keys.get(&(scope.collection, scope.key_id))
            .map(UnlockedPackage::recipient_key)
    };
    let stage_parent = pin_maintenance_parent(&restore.staging, &owner)?;
    let resuming = restore.staging.try_exists()?;
    if !resuming {
        let stage_name = restore
            .staging
            .file_name()
            .and_then(|name| name.to_str())
            .filter(|name| valid_windows_file_name(name))
            .ok_or_else(untrusted)?;
        let mut nonce = [0; 16];
        getrandom::fill(&mut nonce).map_err(io::Error::other)?;
        let private_stage = restore
            .staging
            .parent()
            .ok_or_else(untrusted)?
            .join(format!("restore-stage-{:032x}", u128::from_le_bytes(nonce)));
        let custodian = unlock(&restore.custodian, &owner)?;
        vault_backup::stage_restore_for_service(
            &restore.source,
            &private_stage,
            vault,
            custodian.recipient_key(),
            review,
            recovery,
        )
        .map_err(|_| io::Error::other("vault restore could not be staged"))?;
        if let Err(error) = stage_parent.rename_directory_into(&private_stage, stage_name) {
            let _ = fs::remove_dir_all(private_stage);
            return Err(error);
        }
    }
    if !resuming && servers.is_empty() {
        return Ok(());
    }
    let _stage = pin_service_directory(&restore.staging, &owner)?;
    let ledger_path = restore.staging.join("ledger");
    let _ledger = pin_service_directory(&ledger_path, &owner)?;
    let mut ledger = windows_key::open(&ledger_path, vault)
        .map_err(|_| io::Error::other("staged restore ledger could not be opened"))?;
    if resuming {
        ledger
            .verify_restored_local_snapshots(
                &restore.staging,
                review,
                &owner,
                restore.custodian.recipient,
                recovery,
            )
            .map_err(|_| {
                io::Error::other("existing local restore snapshots could not be verified")
            })?;
    }
    if servers.is_empty() {
        return Ok(());
    }
    let targets = servers
        .iter()
        .map(|(binding, login)| ServerRestoreTarget {
            binding: *binding,
            endpoint: login.endpoint(),
        })
        .collect::<Vec<_>>();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let complete = runtime.block_on(ledger.complete_mixed_restore(
        &restore.staging,
        review,
        &targets,
        recovery,
    ));
    runtime.shutdown_timeout(std::time::Duration::ZERO);
    complete.map_err(|_| io::Error::other("mixed vault restore did not complete"))
}

fn pin_maintenance_parent(path: &Path, owner: &str) -> io::Result<PinnedServiceDirectory> {
    pin_service_directory(path.parent().ok_or_else(untrusted)?, owner)
}

fn unlock_collection_keys(
    restore: &RestorePolicy,
    scopes: impl ExactSizeIterator<Item = CollectionIdentity>,
    owner: &str,
) -> io::Result<BackupKeys> {
    if scopes.len() != restore.collection_keys.len() {
        return Err(untrusted());
    }
    scopes
        .map(|scope| {
            let id = (scope.collection, scope.key_id);
            let material = restore.collection_keys.get(&id).ok_or_else(untrusted)?;
            Ok((id, unlock(material, owner)?))
        })
        .collect()
}

fn unlock(material: &RecoveryMaterial, owner: &str) -> io::Result<UnlockedPackage> {
    recovery_media::read_backup_material(
        &material.package,
        &material.unlock_key,
        owner,
        material.recipient,
    )
    .map_err(|_| io::Error::other("offline backup material could not be authenticated"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        auth::ledger::{Ledger, LedgerKey},
        installed_policy::BackupPolicy,
        windows_security::create_service_directory,
    };
    use std::{
        fs,
        os::windows::{fs::symlink_dir, io::AsHandle},
    };
    use vault_core::{
        policy::PrincipalId,
        storage::envelope::{RecipientIdentity, RecipientKind, RecoverySecret},
    };
    use zeroize::Zeroizing;

    #[test]
    fn rotating_root_names_each_run_exposes_its_receipt_and_prunes_old_runs() {
        use crate::windows_security::Descriptor;

        let owner = service_user_sid().unwrap();
        let reader = "S-1-5-21-31-32-33-2001";
        let vault = VaultId([1; 16]);
        let recipient = RecipientIdentity {
            vault,
            kind: RecipientKind::Recovery,
            principal: PrincipalId([2; 16]),
            record_id: [3; 16],
            key_id: [4; 16],
        };
        let custodian = RecoverySecret::generate()
            .unwrap()
            .recipient_key(recipient)
            .unwrap();
        let mut id = [0; 16];
        getrandom::fill(&mut id).unwrap();
        let base = std::env::temp_dir().join(format!(
            "mexasafe-backup-root-{:032x}",
            u128::from_le_bytes(id)
        ));
        drop(create_service_directory(&base, &owner).unwrap());
        let root = base.join("root");
        let policy = BackupPolicy {
            destination: root.clone(),
            rotating: true,
            receipt: root.clone(),
            pull_reader: Some(reader.to_owned()),
            replicas: BTreeMap::new(),
            custodian: RecoveryMaterial {
                recipient,
                package: base.join("unused-package"),
                unlock_key: base.join("unused-unlock-key"),
            },
            collection_keys: BTreeMap::new(),
            seal: None,
        };
        let ledger = Ledger::create(
            &base.join("enrollment.db"),
            LedgerKey::from_protected_storage(vault, Zeroizing::new([5; 32])),
        )
        .unwrap();
        let publication = backup_publication::Publication::new(&policy, &owner, vault).unwrap();
        let reader_acl = Descriptor::backup_reader(&owner, reader, false).unwrap();
        let mut runs = Vec::new();
        for _ in 0..3 {
            let mut nonce = [0; 16];
            getrandom::fill(&mut nonce).unwrap();
            publication.require_new_outputs(nonce).unwrap();
            let stage = publication.stage_path(nonce).unwrap();
            assert_eq!(stage.parent(), Some(root.as_path()));
            drop(create_service_directory(&stage, &owner).unwrap());
            let checkpoint = ledger
                .backup_vault(&stage.join("payload"), &custodian, &[])
                .unwrap();
            publication.record(nonce, checkpoint).unwrap();
            assert_eq!(
                publication.resume(&custodian, |_| None).unwrap(),
                Some(nonce)
            );
            let (archive, receipt) = publication.outputs(nonce);
            assert_eq!(
                archive,
                root.join(format!("archive-{:032x}", u128::from_be_bytes(nonce)))
            );
            assert!(archive.join("vault.manifest").is_file());
            assert_eq!(fs::read(&receipt).unwrap(), checkpoint_bytes(checkpoint));
            let file = fs::File::open(&receipt).unwrap();
            assert!(
                reader_acl
                    .matches_explicit_allow_file(file.as_handle())
                    .unwrap()
            );
            drop(file);
            assert!(publication.require_new_outputs(nonce).is_err());
            runs.push(nonce);
        }
        publication.prune(2, runs[2]).unwrap();
        let (oldest, oldest_receipt) = publication.outputs(runs[0]);
        assert!(!oldest.exists() && !oldest_receipt.exists());
        for &kept in &runs[1..] {
            let (archive, receipt) = publication.outputs(kept);
            assert!(archive.is_dir() && receipt.is_file());
        }

        // ADR 0817: a run that reads no recovery material, checked at restore
        // with the custodian key.
        let seal = custodian.backup_seal_key().unwrap();
        // A copy that an interruption left without a pending record goes first.
        let abandoned = publication.stage_path([9; 16]).unwrap();
        drop(create_service_directory(&abandoned, &owner).unwrap());
        backup_sealed(&ledger, &publication, &BTreeMap::new(), &seal, &owner).unwrap();
        assert!(!abandoned.exists());
        // An interrupted run is replaced, whether it is only old, damaged, or
        // published without its receipt.
        for (step, damaged, published) in [
            (1, false, false),
            (2, true, false),
            (3, false, true),
            (4, true, true),
        ] {
            let stale = [0x20 + step; 16];
            let stage = publication.stage_path(stale).unwrap();
            drop(create_service_directory(&stage, &owner).unwrap());
            let mut source = stage.join("payload");
            let checkpoint = ledger.backup_vault_sealed(&source, &seal, &[]).unwrap();
            publication.record(stale, checkpoint).unwrap();
            if published {
                let archive = publication.outputs(stale).0;
                fs::rename(&source, &archive).unwrap();
                source = archive;
            }
            if damaged {
                fs::write(source.join("ledger").join("enrollment.db"), b"damaged").unwrap();
            }
            let fresh =
                backup_sealed(&ledger, &publication, &BTreeMap::new(), &seal, &owner).unwrap();
            assert_ne!(fresh, stale);
            assert!(!stage.exists() && !publication.outputs(stale).0.exists());
            let (archive, receipt) = publication.outputs(fresh);
            assert!(archive.is_dir() && receipt.is_file());
        }
        let run = backup_sealed(&ledger, &publication, &BTreeMap::new(), &seal, &owner).unwrap();
        // The run just made survives even as the only one kept.
        publication.prune(1, run).unwrap();
        assert!(!publication.outputs(runs[2]).0.exists());
        let (archive, receipt) = publication.outputs(run);
        let text = fs::read_to_string(&receipt).unwrap();
        let checkpoint = vault_backup::Checkpoint(std::array::from_fn(|index| {
            u8::from_str_radix(&text[2 * index..2 * index + 2], 16).unwrap()
        }));
        vault_backup::verify(&archive, vault, &custodian, checkpoint, |_| None).unwrap();
        drop(ledger);
        drop(publication);
        fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn backup_retry_authenticates_archive_before_publishing_or_receipting() {
        use crate::windows_security::Descriptor;

        let owner = service_user_sid().unwrap();
        let reader = "S-1-5-21-31-32-33-2001";
        let vault = VaultId([1; 16]);
        let recipient = RecipientIdentity {
            vault,
            kind: RecipientKind::Recovery,
            principal: PrincipalId([2; 16]),
            record_id: [3; 16],
            key_id: [4; 16],
        };
        let custodian = RecoverySecret::generate()
            .unwrap()
            .recipient_key(recipient)
            .unwrap();
        for already_published in [false, true] {
            let mut nonce = [0; 16];
            getrandom::fill(&mut nonce).unwrap();
            let root = std::env::temp_dir().join(format!(
                "mexasafe-backup-retry-{:032x}",
                u128::from_le_bytes(nonce)
            ));
            drop(create_service_directory(&root, &owner).unwrap());
            let policy = BackupPolicy {
                destination: root.join("archive"),
                rotating: false,
                receipt: root.join("receipt"),
                pull_reader: Some(reader.to_owned()),
                replicas: BTreeMap::new(),
                custodian: RecoveryMaterial {
                    recipient,
                    package: root.join("unused-package"),
                    unlock_key: root.join("unused-unlock-key"),
                },
                collection_keys: BTreeMap::new(),
                seal: None,
            };
            let publication = backup_publication::Publication::new(&policy, &owner, vault).unwrap();
            let stage = publication.stage_path(nonce).unwrap();
            drop(create_service_directory(&stage, &owner).unwrap());
            let payload = stage.join("payload");
            let ledger = Ledger::create(
                &root.join("enrollment.db"),
                LedgerKey::from_protected_storage(vault, Zeroizing::new([5; 32])),
            )
            .unwrap();
            let checkpoint = ledger.backup_vault(&payload, &custodian, &[]).unwrap();
            publication.record(nonce, checkpoint).unwrap();
            let archive = if already_published {
                fs::rename(&payload, &policy.destination).unwrap();
                &policy.destination
            } else {
                &payload
            };
            let database = archive.join("ledger").join("enrollment.db");
            let original = fs::read(&database).unwrap();
            let mut corrupted = original.clone();
            corrupted[0] ^= 1;
            fs::write(&database, corrupted).unwrap();

            let error = publication.resume(&custodian, |_| None).unwrap_err();
            assert_eq!(
                error.to_string(),
                "pending backup component authentication failed"
            );
            assert!(!policy.receipt.exists());
            assert_eq!(policy.destination.exists(), already_published);

            fs::write(database, original).unwrap();
            fs::write(archive.join("unlisted"), b"disposable fixture").unwrap();
            assert!(publication.resume(&custodian, |_| None).unwrap().is_some());
            assert!(policy.destination.is_dir());
            assert_eq!(
                fs::read(&policy.receipt).unwrap(),
                checkpoint_bytes(checkpoint)
            );
            let reader_acl = Descriptor::backup_reader(&owner, reader, false).unwrap();
            for relative in [
                "vault.manifest",
                r"ledger\enrollment.db",
                r"ledger\ledger.manifest",
            ] {
                let file = fs::File::open(policy.destination.join(relative)).unwrap();
                assert!(
                    reader_acl
                        .matches_explicit_allow_file(file.as_handle())
                        .unwrap()
                );
            }
            let unrelated = fs::File::open(policy.destination.join("unlisted")).unwrap_err();
            assert_eq!(unrelated.raw_os_error(), Some(5));
            let receipt = fs::File::open(&policy.receipt).unwrap();
            assert!(
                !reader_acl
                    .matches_explicit_allow_file(receipt.as_handle())
                    .unwrap()
            );
            drop(receipt);
            assert!(publication.resume(&custodian, |_| None).unwrap().is_none());
            let pulled = root.join("backup-host-archive");
            assert!(matches!(
                vault_backup::fetch_archive(
                    &policy.destination,
                    &pulled,
                    vault,
                    vault_backup::Checkpoint([0x22; 32])
                ),
                Err(vault_backup::Error::WrongCheckpoint)
            ));
            assert!(!pulled.exists());
            vault_backup::fetch_archive(&policy.destination, &pulled, vault, checkpoint).unwrap();
            vault_backup::verify(&pulled, vault, &custodian, checkpoint, |_| None).unwrap();
            assert!(!pulled.join("unlisted").exists());
            assert!(
                matches!(vault_backup::fetch_archive(&policy.destination, &pulled, vault, checkpoint), Err(vault_backup::Error::Io(error)) if error.kind() == io::ErrorKind::AlreadyExists)
            );
            assert!(policy.destination.join("vault.manifest").is_file());
            drop(ledger);
            drop(publication);
            fs::remove_dir_all(root).unwrap();
        }
    }

    #[test]
    fn backup_checkpoint_publication_keeps_the_existing_receipt() {
        let owner = service_user_sid().unwrap();
        let mut id = [0; 16];
        getrandom::fill(&mut id).unwrap();
        let root = std::env::temp_dir().join(format!(
            "mexasafe-checkpoint-{:032x}",
            u128::from_le_bytes(id)
        ));
        drop(create_service_directory(&root, &owner).unwrap());
        let receipt = root.join("checkpoint");
        let parent = pin_maintenance_parent(&receipt, &owner).unwrap();

        publish_checkpoint(
            &root,
            &parent,
            "checkpoint",
            vault_backup::Checkpoint([0xab; 32]),
            || Ok(()),
        )
        .unwrap();
        let expected = format!("{}\n", "ab".repeat(32));
        assert_eq!(fs::read_to_string(&receipt).unwrap(), expected);
        assert_eq!(
            publish_checkpoint(
                &root,
                &parent,
                "checkpoint",
                vault_backup::Checkpoint([0xcd; 32]),
                || Ok(())
            )
            .unwrap_err()
            .kind(),
            io::ErrorKind::AlreadyExists
        );
        assert_eq!(fs::read_to_string(&receipt).unwrap(), expected);
        assert_eq!(fs::read_dir(&root).unwrap().count(), 1);
        drop(parent);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    #[ignore = "requires a fixed local Windows test volume and directory symlink privilege"]
    fn maintenance_paths_hold_ancestors_and_reject_redirected_parents() {
        let owner = service_user_sid().unwrap();
        let mut id = [0; 16];
        getrandom::fill(&mut id).unwrap();
        let root = std::env::temp_dir().join(format!(
            "mexasafe-backup-paths-{:032x}",
            u128::from_le_bytes(id)
        ));
        let outer = root.join("outer");
        let protected = outer.join("protected");
        fs::create_dir_all(&outer).unwrap();
        drop(create_service_directory(&protected, &owner).unwrap());

        let alias = root.join("redirect");
        symlink_dir(&outer, &alias).unwrap();
        assert!(pin_maintenance_parent(&alias.join("protected").join("archive"), &owner).is_err());
        fs::remove_dir(&alias).unwrap();

        let archive = protected.join("archive");
        let receipt = protected.join("checkpoint");
        let archive_pin = pin_maintenance_parent(&archive, &owner).unwrap();
        let receipt_pin = pin_maintenance_parent(&receipt, &owner).unwrap();
        let renamed = root.join("renamed");
        assert!(fs::rename(&outer, &renamed).is_err());
        fs::create_dir(&archive).unwrap();
        drop(archive_pin);
        fs::write(&receipt, b"synthetic checkpoint").unwrap();
        assert!(fs::rename(&outer, &renamed).is_err());
        drop(receipt_pin);
        fs::rename(&outer, &renamed).unwrap();
        fs::remove_dir_all(root).unwrap();
    }
}
