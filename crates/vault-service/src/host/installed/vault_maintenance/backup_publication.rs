//! Durable publication state for the archive and the separately held receipt.

use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::windows::{
        fs::{MetadataExt, OpenOptionsExt},
        io::{AsHandle, FromRawHandle},
    },
    path::{Path, PathBuf},
    ptr::null_mut,
};

use sha2::{Digest, Sha256};
use vault_core::storage::envelope::{CollectionIdentity, RecipientKey};
use vault_protocol::{VaultId, broker::export::valid_windows_file_name};
use windows_sys::Win32::{
    Foundation::INVALID_HANDLE_VALUE,
    Storage::FileSystem::{
        CREATE_NEW, CreateFileW, DELETE, FILE_ALL_ACCESS, FILE_ATTRIBUTE_REPARSE_POINT,
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_READ, FILE_SHARE_READ,
    },
};

use crate::{
    auth::ledger::vault_backup::{self, Checkpoint, open_installed_backup},
    installed_policy::BackupPolicy,
    windows_security::{
        Descriptor, PinnedServiceDirectory, mark_for_deletion, pin_fixed_ancestors, wide_local_path,
    },
};

use super::{
    create_service_directory, pin_maintenance_parent, pin_service_directory, publish_checkpoint,
    untrusted,
};

const BINDING: &[u8; 8] = b"MXBKPND\x01";
const RECORD_BYTES: usize = 8 + 32 + 16 + 32;

pub(super) struct Publication<'a> {
    policy: &'a BackupPolicy,
    owner: &'a str,
    vault: VaultId,
    scope: [u8; 32],
    pending_name: String,
    destination: PinnedServiceDirectory,
    receipt: PinnedServiceDirectory,
}

impl<'a> Publication<'a> {
    pub(super) fn new(
        policy: &'a BackupPolicy,
        owner: &'a str,
        vault: VaultId,
    ) -> io::Result<Self> {
        let mut digest = Sha256::new();
        digest.update(BINDING);
        digest.update(vault.0);
        for path in [&policy.destination, &policy.receipt] {
            digest.update(path.to_str().ok_or_else(untrusted)?.as_bytes());
            digest.update([0]);
        }
        let scope: [u8; 32] = digest.finalize().into();
        let pending_name = format!(
            "backup-pending-{:032x}",
            u128::from_le_bytes(scope[..16].try_into().unwrap())
        );
        let (destination, receipt) = if policy.rotating {
            // Setup names the root; the service creates it on first use, with
            // its parents held open and checked to be ordinary directories.
            let _parents = pin_fixed_ancestors(&policy.destination)?;
            match create_service_directory(&policy.destination, owner) {
                Err(error) if error.kind() != io::ErrorKind::AlreadyExists => return Err(error),
                _ => {}
            }
            let root = pin_service_directory(&policy.destination, owner)?;
            (root, pin_service_directory(&policy.destination, owner)?)
        } else {
            (
                pin_maintenance_parent(&policy.destination, owner)?,
                pin_maintenance_parent(&policy.receipt, owner)?,
            )
        };
        Ok(Self {
            policy,
            owner,
            vault,
            scope,
            pending_name,
            destination,
            receipt,
        })
    }

    /// The archive and receipt for one run. A rotating root names both after
    /// the run, so every backup gets new outputs and a restart finds them again.
    pub(super) fn outputs(&self, nonce: [u8; 16]) -> (PathBuf, PathBuf) {
        if self.policy.rotating {
            let name = archive_name(nonce);
            (
                self.policy.destination.join(&name),
                self.policy.destination.join(format!("{name}.sha256")),
            )
        } else {
            (self.policy.destination.clone(), self.policy.receipt.clone())
        }
    }

    pub(super) fn stage_path(&self, nonce: [u8; 16]) -> io::Result<PathBuf> {
        Ok(self
            .outputs(nonce)
            .0
            .parent()
            .ok_or_else(untrusted)?
            .join(format!("backup-stage-{:032x}", u128::from_le_bytes(nonce))))
    }

    pub(super) fn require_new_outputs(&self, nonce: [u8; 16]) -> io::Result<()> {
        let (destination, receipt) = self.outputs(nonce);
        if destination.try_exists()? || receipt.try_exists()? {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        Ok(())
    }

    pub(super) fn record(&self, nonce: [u8; 16], checkpoint: Checkpoint) -> io::Result<()> {
        let (directory, descriptor) = self.receipt_state()?;
        let path = wide_local_path(&directory.join(format!(
            "backup-pending-{:032x}.tmp",
            u128::from_le_bytes(nonce)
        )))?;
        let attributes = descriptor.attributes();
        // SAFETY: The terminated name and descriptor stay live during exclusive creation.
        let raw = unsafe {
            CreateFileW(
                path.as_ptr(),
                FILE_ALL_ACCESS,
                0,
                &attributes,
                CREATE_NEW,
                FILE_FLAG_OPEN_REPARSE_POINT,
                null_mut(),
            )
        };
        if raw == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: successful creation transfers the uniquely owned file handle.
        let mut file = unsafe { File::from_raw_handle(raw) };
        let result = (|| {
            if !descriptor.matches_file(file.as_handle(), 0)? {
                return Err(untrusted());
            }
            file.write_all(BINDING)?;
            file.write_all(&self.scope)?;
            file.write_all(&nonce)?;
            file.write_all(&checkpoint.0)?;
            file.sync_all()?;
            self.receipt.rename_file_into(&file, &self.pending_name)
        })();
        if result.is_err() {
            let _ = mark_for_deletion(&file);
        }
        result?;
        file.sync_all()
    }

    /// Finish an interrupted publication. Returns the run it published.
    pub(super) fn resume<'key>(
        &self,
        custodian: &RecipientKey,
        recovery: impl Fn(CollectionIdentity) -> Option<&'key RecipientKey>,
    ) -> io::Result<Option<[u8; 16]>> {
        self.resume_with(|source, checkpoint| {
            vault_backup::verify(source, self.vault, custodian, checkpoint, recovery)
        })
    }

    /// Settle what an interrupted backup left before making a new one. A fixed
    /// destination has one place for the archive, so that run is finished and
    /// returned. A rotating root drops it instead: a stale copy must not stand
    /// in for a new backup, and a damaged one must not block every later one.
    pub(super) fn settle_interrupted(
        &self,
        resume: impl FnOnce(&Self) -> io::Result<Option<[u8; 16]>>,
    ) -> io::Result<Option<[u8; 16]>> {
        if !self.policy.rotating {
            return resume(self);
        }
        match fs::remove_file(self.receipt_state()?.0.join(&self.pending_name)) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
            _ => {}
        }
        self.discard_abandoned()?;
        Ok(None)
    }

    /// `verify` authenticates every component against the durable checkpoint.
    pub(super) fn resume_with(
        &self,
        verify: impl FnOnce(&Path, Checkpoint) -> Result<(), vault_backup::Error>,
    ) -> io::Result<Option<[u8; 16]>> {
        let (directory, descriptor) = self.receipt_state()?;
        let mut pending = match OpenOptions::new()
            .access_mode(FILE_GENERIC_READ | DELETE)
            .share_mode(0)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(directory.join(&self.pending_name))
        {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        if !descriptor.matches_file(pending.as_handle(), 0)? {
            return Err(untrusted());
        }
        let mut record = [0; RECORD_BYTES];
        pending.read_exact(&mut record)?;
        if pending.read(&mut [0])? != 0 || &record[..8] != BINDING || record[8..40] != self.scope {
            return Err(untrusted());
        }
        let nonce = record[40..56].try_into().unwrap();
        let checkpoint = Checkpoint(record[56..].try_into().unwrap());
        let stage = self.stage_path(nonce)?;
        let payload = stage.join("payload");
        let (destination, receipt) = self.outputs(nonce);
        let destination_name = leaf(&destination)?;
        let receipt_name = leaf(&receipt)?;
        let published = destination.try_exists()?;
        let receipt_published = receipt.try_exists()?;
        if (published && payload.try_exists()?) || (!published && receipt_published) {
            return Err(untrusted());
        }
        let source = if published { &destination } else { &payload };
        // A restart may only use the already durable checkpoint, never an archive-derived one.
        let verified = open_installed_backup(source, self.vault, checkpoint, self.owner)
            .map_err(|_| io::Error::other("pending backup does not match its checkpoint"))?;
        verify(source, checkpoint)
            .map_err(|_| io::Error::other("pending backup component authentication failed"))?;
        if !published {
            drop(verified);
        }
        if receipt_published {
            require_receipt(&receipt, checkpoint)?;
        } else {
            publish_checkpoint(directory, &self.receipt, receipt_name, checkpoint, || {
                if !published {
                    self.destination
                        .rename_directory_into(&payload, destination_name)?;
                }
                Ok(())
            })?;
        }
        if let Some(reader) = &self.policy.pull_reader {
            let archive = open_installed_backup(&destination, self.vault, checkpoint, self.owner)
                .map_err(|_| {
                io::Error::other("published backup does not match its checkpoint")
            })?;
            archive.publish_pull_reader(self.owner, reader)?;
            if self.policy.rotating {
                // The reader copies the archive out and needs its checkpoint.
                vault_backup::expose_receipt(&receipt, self.owner, reader)?;
            }
        }
        mark_for_deletion(&pending)?;
        let _ = fs::remove_dir(stage);
        Ok(Some(nonce))
    }

    fn receipt_state(&self) -> io::Result<(&Path, Descriptor)> {
        let directory = if self.policy.rotating {
            &self.policy.receipt
        } else {
            self.policy.receipt.parent().ok_or_else(untrusted)?
        };
        Ok((
            directory,
            Descriptor::service_owned(self.owner, FILE_ALL_ACCESS)?,
        ))
    }

    /// Remove copies without a pending record or a receipt: no run can use them
    /// any more.
    fn discard_abandoned(&self) -> io::Result<()> {
        const STAGE_PREFIX: &str = "backup-stage-";
        for entry in fs::read_dir(&self.policy.destination)? {
            let entry = entry?;
            let kind = entry.file_type()?;
            let named = |name: &str, prefix: &str| {
                name.len() == prefix.len() + 32 && name.starts_with(prefix)
            };
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if kind.is_dir()
                && !kind.is_symlink()
                && (named(&name, STAGE_PREFIX)
                    || named(&name, ARCHIVE_PREFIX)
                        && !self
                            .policy
                            .destination
                            .join(format!("{name}.sha256"))
                            .try_exists()?)
            {
                fs::remove_dir_all(entry.path())?;
            }
        }
        Ok(())
    }

    /// Delete the oldest published runs under a rotating root, keeping `keep`
    /// with `run`, which a wrong clock could otherwise make the oldest.
    pub(super) fn prune(&self, keep: usize, run: [u8; 16]) -> io::Result<()> {
        if !self.policy.rotating {
            return Ok(());
        }
        let mut runs = Vec::new();
        for entry in fs::read_dir(&self.policy.destination)? {
            let entry = entry?;
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            let kind = entry.file_type()?;
            if kind.is_dir()
                && !kind.is_symlink()
                && name.len() == ARCHIVE_PREFIX.len() + 32
                && name.starts_with(ARCHIVE_PREFIX)
                && name != archive_name(run)
            {
                runs.push((entry.metadata()?.created()?, name));
            }
        }
        runs.sort();
        let excess = (runs.len() + 1).saturating_sub(keep);
        for (_, name) in runs.into_iter().take(excess) {
            match fs::remove_file(self.policy.destination.join(format!("{name}.sha256"))) {
                Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
                _ => {}
            }
            fs::remove_dir_all(self.policy.destination.join(name))?;
        }
        Ok(())
    }
}

const ARCHIVE_PREFIX: &str = "archive-";

pub(crate) fn archive_name(nonce: [u8; 16]) -> String {
    format!("{ARCHIVE_PREFIX}{:032x}", u128::from_be_bytes(nonce))
}

fn require_receipt(receipt: &Path, checkpoint: Checkpoint) -> io::Result<()> {
    let mut file = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(receipt)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(untrusted());
    }
    let mut bytes = [0; 65];
    file.read_exact(&mut bytes)?;
    if file.read(&mut [0])? != 0 || bytes != super::checkpoint_bytes(checkpoint) {
        return Err(untrusted());
    }
    Ok(())
}

fn leaf(path: &Path) -> io::Result<&str> {
    path.file_name()
        .and_then(|name| name.to_str())
        .filter(|name| valid_windows_file_name(name))
        .ok_or_else(untrusted)
}
