//! Apply the vault owner's authenticated native policy edits to the installed baseline.

use std::{
    io,
    path::{Path, PathBuf},
};

use sha2::{Digest, Sha256};
use vault_core::{
    policy::PrincipalId,
    storage::{envelope::CollectionIdentity, sqlite::QuotaLimits},
};
use vault_protocol::{
    RequestId, VaultId,
    broker::protected_policy::{Edit, EditAction, EditRequest},
};

use crate::{
    auth::ledger::{
        Ledger, ProtectedPolicyEdit, ReleasePhase, ReleaseReceipt, vault_backup::KnownFolder,
        windows_key,
    },
    coordinator::ProtectedPolicyScope,
    documents::protected_folder::{EncryptedStopStage, directory_identity, stop_stage_path},
    installed_policy::{self, Policy},
    ipc::windows::service_user_sid,
    windows_security::{
        PinnedServiceDirectory, create_service_directory, pin_application_image,
        pin_service_directory,
    },
};

use super::{SESSION_CAPACITY, untrusted};

pub(in crate::host) fn retire_published_folder(
    id: RequestId,
    actor: PrincipalId,
    original: &Path,
    receipt: ReleaseReceipt,
    ledger: &Ledger,
) -> io::Result<()> {
    if !matches!(receipt.phase, ReleasePhase::Published(_))
        || ledger
            .protected_release(receipt.scope)
            .map_err(|_| untrusted())?
            != Some(receipt)
    {
        return Err(untrusted());
    }
    let registry = super::verified_policy_key()?;
    super::require_no_restore_candidate(&registry)?;
    let raw = registry.read("Configuration", installed_policy::MAX_BYTES)?;
    let baseline = installed_policy::decode(&raw, SESSION_CAPACITY).ok_or_else(untrusted)?;
    let vault = receipt.scope.vault;
    let collection = receipt.scope.collection;
    let edits = ledger.protected_policy_edits().map_err(|_| untrusted())?;
    let (mut rows, policy) = replay(&raw, baseline, vault, &edits)?;
    if policy
        .protected_folder_mounts
        .get(&(vault, collection))
        .map(PathBuf::as_path)
        != Some(original)
        || !policy
            .vaults
            .get(&vault)
            .and_then(|paths| paths.first_imports.get(&collection))
            .is_some_and(|folder| folder.collection == receipt.scope && folder.operator == actor)
    {
        return Err(untrusted());
    }
    let path = original.to_str().ok_or_else(untrusted)?;
    let path_digest: [u8; 32] = Sha256::digest(path.as_bytes()).into();
    if path_digest != receipt.path_digest {
        return Err(untrusted());
    }
    let request = EditRequest {
        vault,
        action: EditAction::Start(Edit::RemoveFolder { path, collection }),
    };
    let record = ProtectedPolicyEdit {
        baseline: Sha256::digest(&raw).into(),
        previous: edits.last().map_or([0; 32], ProtectedPolicyEdit::digest),
        actor,
        new_folder: [[0; 16]; 3],
        request: request.encode(id).map_err(|_| untrusted())?,
    };
    apply(&mut rows, &policy, vault, &record)?;
    installed_policy::decode(rows.join("\n").as_bytes(), SESSION_CAPACITY).ok_or_else(untrusted)?;
    ledger
        .append_protected_policy_edit(&record)
        .map_err(|_| untrusted())
}

pub(super) fn recover_pending_releases(policy: &Policy) -> io::Result<()> {
    if policy.protected_folder_mounts.is_empty() {
        return Ok(());
    }
    let owner = service_user_sid().map_err(|_| untrusted())?;
    for (&vault, paths) in &policy.vaults {
        let scopes: Vec<_> = policy
            .protected_folder_mounts
            .iter()
            .filter_map(|(&(id, collection), path)| (id == vault).then_some((collection, path)))
            .collect();
        if scopes.is_empty() {
            continue;
        }
        let _pin = pin_service_directory(&paths.ledger, &owner)?;
        let ledger = windows_key::open(&paths.ledger, vault).map_err(|_| untrusted())?;
        for (collection, original) in scopes {
            let scope = paths
                .first_imports
                .get(&collection)
                .ok_or_else(untrusted)?
                .collection;
            let Some(receipt) = ledger.protected_release(scope).map_err(|_| untrusted())? else {
                continue;
            };
            let path = original.to_str().ok_or_else(untrusted)?;
            let digest: [u8; 32] = Sha256::digest(path.as_bytes()).into();
            if digest != receipt.path_digest {
                return Err(untrusted());
            }
            let stage = stop_stage_path(&policy.workspace, receipt.stage)?;
            match receipt.phase {
                ReleasePhase::Reserved => {
                    EncryptedStopStage::recover_reserved(stage, owner.clone())?
                }
                ReleasePhase::Staged(identity) => {
                    EncryptedStopStage::recover_private(stage, owner.clone(), identity)?;
                }
                ReleasePhase::Publishing(identity) => {
                    if directory_identity(&stage)?.is_none() {
                        if directory_identity(original).ok().flatten() == Some(identity) {
                            ledger
                                .advance_protected_release(
                                    receipt,
                                    ReleasePhase::Published(identity),
                                )
                                .map_err(|_| untrusted())?;
                        }
                        // Keep the path fenced if publication may have completed.
                        continue;
                    }
                    EncryptedStopStage::recover_private(stage, owner.clone(), identity)?;
                }
                ReleasePhase::Published(_) => continue,
            }
            ledger
                .clear_abandoned_release(receipt)
                .map_err(|_| untrusted())?;
        }
    }
    Ok(())
}

pub(super) fn active(raw: &[u8], baseline: Policy) -> io::Result<(Policy, Option<String>)> {
    if baseline.protected_folder_mounts.is_empty() {
        for (&vault, paths) in &baseline.vaults {
            if let Some(restored) = &paths.restored {
                let owner = service_user_sid().map_err(|_| untrusted())?;
                let _pin = pin_service_directory(&paths.ledger, &owner)?;
                let ledger = windows_key::open(&paths.ledger, vault).map_err(|_| untrusted())?;
                let expected = (restored.checkpoint, Sha256::digest(raw).into());
                if ledger
                    .restored_policy_baseline()
                    .map_err(|_| untrusted())?
                    .is_some_and(|stamp| stamp != expected)
                {
                    return Err(untrusted());
                }
            }
        }
        return Ok((baseline, None));
    }
    let mut scopes = baseline.vaults.iter();
    let (&vault, paths) = scopes.next().ok_or_else(untrusted)?;
    let owner = service_user_sid().map_err(|_| untrusted())?;
    let _pin = pin_service_directory(&paths.ledger, &owner)?;
    let ledger = windows_key::open(&paths.ledger, vault).map_err(|_| untrusted())?;
    if let Some(restored) = &paths.restored
        && ledger.restored_policy_baseline().map_err(|_| untrusted())?
            != Some((restored.checkpoint, Sha256::digest(raw).into()))
    {
        return Err(untrusted());
    }
    let edits = ledger.protected_policy_edits().map_err(|_| untrusted())?;
    if edits.is_empty() {
        return Ok((baseline, None));
    }
    if scopes.next().is_some() {
        return Err(untrusted());
    }
    let (rows, policy) = replay(raw, baseline, vault, &edits)?;
    Ok((policy, Some(rows.join("\n"))))
}

pub(super) fn prepare_restored_policy(
    active: &Policy,
    candidate: &Policy,
    vault: VaultId,
    digest: [u8; 32],
) -> io::Result<()> {
    let paths = candidate.vaults.get(&vault).ok_or_else(untrusted)?;
    let restored = paths.restored.as_ref().ok_or_else(untrusted)?;
    let owner = service_user_sid().map_err(|_| untrusted())?;
    let staging = pin_service_directory(&paths.ledger, &owner)?;
    let ledger = windows_key::open(&paths.ledger, vault).map_err(|_| untrusted())?;
    let stamp = ledger.restored_policy_baseline().map_err(|_| untrusted())?;
    if stamp == Some((restored.checkpoint, digest)) {
        return Ok(());
    }
    // Policy order is stable, but the first folder has no special place here.
    let folders: Vec<_> = paths
        .first_imports
        .values()
        .map(|folder| {
            let mount = candidate
                .protected_folder_mounts
                .get(&(vault, folder.collection.collection));
            KnownFolder {
                collection: folder.collection.collection,
                key_id: folder.collection.key_id,
                anchor: folder.resource.0,
                mounted: mount.is_some(),
                path: mount
                    .and_then(|path| path.to_str())
                    .unwrap_or_default()
                    .to_owned(),
            }
        })
        .collect();
    let mut has_mounts = false;
    for &(id, collection) in candidate.protected_folder_mounts.keys() {
        if id != vault {
            return Err(untrusted());
        }
        let assignment = paths.first_imports.get(&collection).ok_or_else(untrusted)?;
        // A first-import collection has a setup row; a dedicated-root folder
        // has a published folder checkpoint instead (as the backup requires).
        let scope = assignment.collection;
        let folder = ledger.folder_checkpoint(scope).map_err(|_| untrusted())?;
        if ledger
            .collection_setup(scope)
            .map_err(|_| untrusted())?
            .is_none()
            && !folder.is_some_and(|folder| folder.published)
        {
            return Err(untrusted());
        }
        has_mounts = true;
    }
    if !has_mounts
        && stamp.is_none()
        && ledger
            .protected_policy_edits()
            .map_err(|_| untrusted())?
            .is_empty()
    {
        return Ok(());
    }
    let staging_path = staging.volume_guid_path()?;
    for active_paths in active.vaults.values() {
        if active_paths.ledger.try_exists()? {
            let active = pin_service_directory(&active_paths.ledger, &owner)?.volume_guid_path()?;
            if active
                .to_string_lossy()
                .eq_ignore_ascii_case(&staging_path.to_string_lossy())
            {
                return Err(untrusted());
            }
        }
    }
    ledger
        .reset_detached_restored_policy(restored.checkpoint, digest, &folders)
        .map_err(|_| untrusted())
}

pub(super) fn restored_collection_additions(ledger: &Ledger) -> io::Result<Vec<[[u8; 16]; 3]>> {
    if ledger
        .restored_policy_baseline()
        .map_err(|_| untrusted())?
        .is_none()
    {
        return Ok(Vec::new());
    }
    let edits = ledger.protected_policy_edits().map_err(|_| untrusted())?;
    edits
        .into_iter()
        .filter_map(|edit| match EditRequest::decode(&edit.request) {
            Ok((_, request))
                if matches!(request.action, EditAction::Start(Edit::AddFolder { .. })) =>
            {
                Some(Ok(edit.new_folder))
            }
            Ok(_) => None,
            Err(_) => Some(Err(untrusted())),
        })
        .collect()
}

fn replay(
    raw: &[u8],
    baseline: Policy,
    vault: VaultId,
    edits: &[ProtectedPolicyEdit],
) -> io::Result<(Vec<String>, Policy)> {
    let digest: [u8; 32] = Sha256::digest(raw).into();
    let text = std::str::from_utf8(raw).map_err(|_| untrusted())?;
    let mut rows: Vec<_> = text.lines().map(str::to_owned).collect();
    let mut policy = baseline;
    for edit in edits {
        if edit.baseline != digest {
            return Err(untrusted());
        }
        apply(&mut rows, &policy, vault, edit)?;
        let candidate = rows.join("\n");
        policy = installed_policy::decode(candidate.as_bytes(), SESSION_CAPACITY)
            .ok_or_else(untrusted)?;
    }
    Ok((rows, policy))
}

pub(in crate::host) struct EditPlan {
    pub(in crate::host) scope: ProtectedPolicyScope,
    pub(in crate::host) ledger: Ledger,
    pub(in crate::host) path: String,
    pub(in crate::host) signer: Option<String>,
    _pin: PinnedServiceDirectory,
    record: ProtectedPolicyEdit,
    new_store: Option<(PathBuf, CollectionIdentity)>,
    removed_collection: Option<CollectionIdentity>,
    owner: String,
}

pub(in crate::host) fn review_edit(
    id: RequestId,
    request: EditRequest<'_>,
    actor: PrincipalId,
) -> io::Result<EditPlan> {
    let EditAction::Start(edit) = request.action else {
        return Err(untrusted());
    };
    let key = super::verified_policy_key()?;
    super::require_no_restore_candidate(&key)?;
    let raw = key.read("Configuration", installed_policy::MAX_BYTES)?;
    let baseline = installed_policy::decode(&raw, SESSION_CAPACITY).ok_or_else(untrusted)?;
    if baseline.vaults.len() != 1 || baseline.protected_folder_mounts.is_empty() {
        return Err(untrusted());
    }
    let vault = request.vault;
    let paths = baseline.vaults.get(&vault).ok_or_else(untrusted)?;
    let owner = service_user_sid().map_err(|_| untrusted())?;
    let pin = pin_service_directory(&paths.ledger, &owner)?;
    let ledger = windows_key::open(&paths.ledger, vault).map_err(|_| untrusted())?;
    let edits = ledger.protected_policy_edits().map_err(|_| untrusted())?;
    let (mut rows, policy) = replay(&raw, baseline, vault, &edits)?;
    let paths = policy.vaults.get(&vault).ok_or_else(untrusted)?;
    let assignment = paths
        .first_imports
        .values()
        .find(|folder| folder.operator == actor)
        .ok_or_else(untrusted)?;
    let credential = *policy
        .enrollments
        .get(&(actor, vault))
        .ok_or_else(untrusted)?;
    let credential = ledger
        .reconcile_credential(actor, credential)
        .map_err(|_| untrusted())?
        .ok_or_else(untrusted)?;
    let mut record = ProtectedPolicyEdit {
        baseline: Sha256::digest(&raw).into(),
        previous: edits.last().map_or([0; 32], ProtectedPolicyEdit::digest),
        actor,
        new_folder: [[0; 16]; 3],
        request: request.encode(id).map_err(|_| untrusted())?,
    };
    let mut new_store = None;
    let mut removed_collection = None;
    let (path, signer) = match edit {
        Edit::AddFolder { path } => {
            for bytes in &mut record.new_folder {
                getrandom::fill(bytes).map_err(io::Error::other)?;
            }
            let [collection, key_id, _] = record.new_folder;
            let store = store_path(&paths.ledger, &collection)?;
            new_store = Some((
                store,
                CollectionIdentity {
                    vault,
                    collection,
                    key_id,
                },
            ));
            (path, None)
        }
        Edit::RemoveFolder { path, collection } => {
            let folder = paths
                .first_imports
                .get(&collection)
                .filter(|folder| folder.operator == actor)
                .ok_or_else(untrusted)?;
            require_unused(&ledger, folder.collection)?;
            removed_collection = Some(folder.collection);
            (path, None)
        }
        Edit::AddProgram { path, signer } => {
            // Launch admission compares this value with the Authenticode leaf signer,
            // so review the same digest rather than the image file hash.
            if pin_application_image(Path::new(path), None)?.program_grant_signer()? != Some(signer)
            {
                return Err(untrusted());
            }
            (path, Some(hex(&signer)))
        }
        Edit::RemoveProgram { path, signer } => (path, Some(hex(&signer))),
    };
    apply(&mut rows, &policy, vault, &record)?;
    let candidate = rows.join("\n");
    let _ =
        installed_policy::decode(candidate.as_bytes(), SESSION_CAPACITY).ok_or_else(untrusted)?;
    let scope = ProtectedPolicyScope {
        vault,
        collection: assignment.collection.collection,
        anchor: assignment.resource,
        credential,
        change: edit.change(),
        review: record.digest(),
    };
    Ok(EditPlan {
        scope,
        ledger,
        path: path.to_owned(),
        signer,
        _pin: pin,
        record,
        new_store,
        removed_collection,
        owner,
    })
}

impl EditPlan {
    pub(in crate::host) fn publish(&self) -> io::Result<()> {
        let key = super::verified_policy_key()?;
        super::require_no_restore_candidate(&key)?;
        let raw = key.read("Configuration", installed_policy::MAX_BYTES)?;
        let digest: [u8; 32] = Sha256::digest(&raw).into();
        if digest != self.record.baseline {
            return Err(untrusted());
        }
        if let Some(collection) = self.removed_collection {
            require_unused(&self.ledger, collection)?;
        }
        if let Some((store, scope)) = &self.new_store {
            let collection_parent = store
                .parent()
                .and_then(Path::parent)
                .ok_or_else(untrusted)?;
            match create_service_directory(collection_parent, &self.owner) {
                Ok(_) => {}
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(error),
            }
            let _parent = pin_service_directory(collection_parent, &self.owner)?;
            super::provision_new_store(store, &self.owner, *scope, QuotaLimits::default())?;
        }
        self.ledger
            .append_protected_policy_edit(&self.record)
            .map_err(|_| untrusted())
    }
}

/// The folder assignments still block uninstall.
#[derive(Debug, Eq, PartialEq)]
pub(super) enum Assignments {
    /// A collection holds data, so its folder must be returned first.
    InUse,
    /// Unused assignments that an enrolled key can remove under Manage folders.
    Removable,
    /// Unused assignments in vaults where no key was ever enrolled. No data
    /// left the original folders and nobody can approve their removal.
    Unenrolled,
}

pub(super) fn folder_assignments(policy: &Policy) -> io::Result<Assignments> {
    let owner = service_user_sid().map_err(|_| untrusted())?;
    let mut enrolled = false;
    for &(vault, collection) in policy.protected_folder_mounts.keys() {
        let paths = policy.vaults.get(&vault).ok_or_else(untrusted)?;
        let scope = paths
            .first_imports
            .get(&collection)
            .ok_or_else(untrusted)?
            .collection;
        let _pin = pin_service_directory(&paths.ledger, &owner)?;
        let ledger = windows_key::open(&paths.ledger, vault).map_err(|_| untrusted())?;
        if !is_unused(&ledger, scope)? {
            return Ok(Assignments::InUse);
        }
        enrolled |= ledger.ever_enrolled_credential().map_err(|_| untrusted())?;
    }
    Ok(if enrolled {
        Assignments::Removable
    } else {
        Assignments::Unenrolled
    })
}

fn require_unused(ledger: &Ledger, scope: CollectionIdentity) -> io::Result<()> {
    is_unused(ledger, scope)?
        .then_some(())
        .ok_or_else(untrusted)
}

fn is_unused(ledger: &Ledger, scope: CollectionIdentity) -> io::Result<bool> {
    Ok(ledger
        .collection_setup(scope)
        .map_err(|_| untrusted())?
        .is_none()
        && ledger
            .collection_recovery(scope)
            .map_err(|_| untrusted())?
            .is_none()
        && ledger
            .folder_checkpoint(scope)
            .map_err(|_| untrusted())?
            .is_none()
        && ledger
            .protected_release(scope)
            .map_err(|_| untrusted())?
            .is_none())
}

fn apply(
    rows: &mut Vec<String>,
    policy: &Policy,
    vault: VaultId,
    record: &ProtectedPolicyEdit,
) -> io::Result<()> {
    let (_, request) = EditRequest::decode(&record.request).map_err(|_| untrusted())?;
    let EditAction::Start(edit) = request.action else {
        return Err(untrusted());
    };
    let paths = policy.vaults.get(&vault).ok_or_else(untrusted)?;
    if request.vault != vault
        || !policy.enrollment_grants.contains(&(record.actor, vault))
        || !paths
            .first_imports
            .values()
            .any(|folder| folder.operator == record.actor)
    {
        return Err(untrusted());
    }
    let vault_id = hex(&vault.0);
    let actor_id = hex(&record.actor.0);
    match edit {
        Edit::AddFolder { path } => {
            let folder = installed_policy::local_path(path).ok_or_else(untrusted)?;
            if forbidden_folder(policy, &folder) {
                return Err(untrusted());
            }
            let [collection, generation, anchor] = record.new_folder.map(|id| hex(&id));
            let storage = store_path(&paths.ledger, &record.new_folder[0])?;
            let store = storage.to_str().ok_or_else(untrusted)?;
            let empty = hex(&Sha256::digest([]));
            rows.extend([
                format!("collection\t{vault_id}\t{collection}\t{store}"),
                format!("first-import\t{actor_id}\t{vault_id}\t{collection}\t{generation}\t{anchor}\tMexasafe folder\t0\t{empty}"),
                format!("grant\t{actor_id}\t{vault_id}\t{anchor}\tcreate"),
                format!("grant\t{actor_id}\t{vault_id}\t{anchor}\tbrowse-metadata"),
                format!("grant\t{actor_id}\t{vault_id}\t{anchor}\trestore"),
                // Undoing ransomware needs the whole folder, as for the first one.
                format!("collection-history-grant\t{actor_id}\t{vault_id}\t{collection}\t{generation}\trestore-collection"),
                format!("protected-folder-mount\t{vault_id}\t{collection}\t{path}"),
            ]);
        }
        Edit::RemoveFolder { path, collection } => {
            if paths
                .first_imports
                .get(&collection)
                .is_none_or(|folder| folder.operator != record.actor)
            {
                return Err(untrusted());
            }
            let collection = hex(&collection);
            remove_row(
                rows,
                &["protected-folder-mount", &vault_id, &collection, path],
            )?;
        }
        Edit::AddProgram { path, signer } => {
            set_program(rows, path, &signer);
        }
        Edit::RemoveProgram { path, signer } => {
            remove_row(rows, &["protected-folder-program", path, &hex(&signer)])?;
        }
    }
    Ok(())
}

/// Approving an updated program replaces its earlier signer. The policy allows
/// one row for each path.
fn set_program(rows: &mut Vec<String>, path: &str, signer: &[u8; 32]) {
    rows.retain(|row| {
        let mut fields = row.split('\t');
        fields.next() != Some("protected-folder-program")
            || !fields
                .next()
                .is_some_and(|known| known.eq_ignore_ascii_case(path))
    });
    rows.push(format!("protected-folder-program\t{path}\t{}", hex(signer)));
}

#[cfg(test)]
#[test]
fn approving_an_updated_program_replaces_only_its_own_signer() {
    let mut rows = vec!["other\tC:\\Apps\\Word.exe".to_owned()];
    set_program(&mut rows, r"C:\Apps\Word.exe", &[1; 32]);
    set_program(&mut rows, r"C:\Apps\Excel.exe", &[1; 32]);
    set_program(&mut rows, r"c:\apps\WORD.exe", &[2; 32]);
    assert_eq!(
        rows,
        [
            "other\tC:\\Apps\\Word.exe".to_owned(),
            format!(
                "protected-folder-program\tC:\\Apps\\Excel.exe\t{}",
                "01".repeat(32)
            ),
            format!(
                "protected-folder-program\tc:\\apps\\WORD.exe\t{}",
                "02".repeat(32)
            ),
        ]
    );
}

fn remove_row(rows: &mut Vec<String>, fields: &[&str]) -> io::Result<()> {
    let index = rows
        .iter()
        .position(|row| {
            row.split('\t')
                .map(str::to_ascii_lowercase)
                .eq(fields.iter().map(|value| value.to_ascii_lowercase()))
        })
        .ok_or_else(untrusted)?;
    rows.remove(index);
    Ok(())
}

fn store_path(ledger: &Path, collection: &[u8; 16]) -> io::Result<PathBuf> {
    Ok(ledger
        .parent()
        .ok_or_else(untrusted)?
        .join("ProtectedFolders")
        .join(hex(collection))
        .join("vault.mexa"))
}

fn forbidden_folder(policy: &Policy, folder: &Path) -> bool {
    fn overlap(left: &Path, right: &Path) -> bool {
        let lower = |path: &Path| PathBuf::from(path.as_os_str().to_string_lossy().to_lowercase());
        let left = lower(left);
        let right = lower(right);
        left.starts_with(&right) || right.starts_with(&left)
    }
    folder
        .parent()
        .is_none_or(|parent| parent.parent().is_none())
        || overlap(folder, &policy.workspace)
        || policy
            .prompt
            .path
            .parent()
            .is_none_or(|path| overlap(folder, path))
        || policy
            .protected_folder_mounts
            .values()
            .any(|path| overlap(folder, path))
        || policy.vaults.values().any(|vault| {
            overlap(folder, &vault.ledger)
                || vault
                    .collections
                    .values()
                    .any(|store| overlap(folder, store))
        })
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
