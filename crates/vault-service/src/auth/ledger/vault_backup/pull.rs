//! Publish read access to the exact components of an authenticated backup.

use std::{
    fs::{self, OpenOptions},
    io::{self, Read, Write},
    os::windows::{
        fs::{MetadataExt, OpenOptionsExt},
        io::AsHandle,
    },
    path::Path,
};

use sha2::{Digest, Sha256};
use vault_protocol::{VaultId, broker::export::valid_windows_file_name};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, FILE_SHARE_READ, FILE_SHARE_WRITE,
    READ_CONTROL, WRITE_DAC,
};

use crate::windows_security::{
    Descriptor, pin_directory, pin_local_ancestors, rename_new_local_path,
};

use super::{
    Checkpoint, Component, Error, InstalledBackup, LEDGER, MANIFEST, backup, collection_path,
    manifest::server_path, read_manifest,
};

const LEDGER_FILES: [&str; 2] = ["enrollment.db", "ledger.manifest"];
const COLLECTION_FILES: [&str; 2] = ["vault.db", "backup.manifest"];

impl InstalledBackup {
    pub(crate) fn publish_pull_reader(&self, owner: &str, reader: &str) -> io::Result<()> {
        let archive = &self.directory;
        let file = Descriptor::backup_reader(owner, reader, false)?;
        let directory = Descriptor::backup_reader(owner, reader, true)?;
        let ledger = archive.join(LEDGER);
        for name in LEDGER_FILES {
            expose(&ledger.join(name), &file, 0)?;
        }
        expose(&ledger, &directory, FILE_ATTRIBUTE_DIRECTORY)?;
        for &(scope, server) in &self.components {
            if server.is_some() {
                expose(&server_path(archive, scope), &file, 0)?;
            } else {
                let component = collection_path(archive, scope);
                // A sealed archive's copies have no per-collection manifest (ADR 0817).
                let files = &COLLECTION_FILES[..if self.sealed { 1 } else { 2 }];
                for name in files {
                    expose(&component.join(name), &file, 0)?;
                }
                expose(&component, &directory, FILE_ATTRIBUTE_DIRECTORY)?;
            }
        }
        expose(&archive.join(MANIFEST), &file, 0)?;
        expose(archive, &directory, FILE_ATTRIBUTE_DIRECTORY)
    }
}

/// Run on the backup host with its read-only source credential and a local
/// destination. Recovery keys stay in separate custody until restore.
pub fn fetch_archive(
    source: &Path,
    destination: &Path,
    vault: VaultId,
    checkpoint: Checkpoint,
) -> Result<(), Error> {
    if !source.is_absolute() {
        return Err(io::Error::from(io::ErrorKind::InvalidInput).into());
    }
    let _source = pin_directory(source)?;
    publish_at_backup_host(destination, true, |staging| {
        let manifest = read_manifest(source, vault, checkpoint)?;
        copy_directory(
            &source.join(LEDGER),
            &staging.join(LEDGER),
            LEDGER_FILES,
            manifest.ledger.manifest_sha256,
        )?;
        for entry in manifest.collections {
            match entry.component {
                Component::Sqlite { manifest, .. } => copy_directory(
                    &collection_path(source, entry.scope),
                    &collection_path(staging, entry.scope),
                    COLLECTION_FILES,
                    manifest,
                )?,
                Component::Sealed { digest, .. } => {
                    let from = collection_path(source, entry.scope);
                    let to = collection_path(staging, entry.scope);
                    let _source = pin_directory(&from)?;
                    fs::create_dir(&to)?;
                    copy_component(
                        &from.join(COLLECTION_FILES[0]),
                        &to.join(COLLECTION_FILES[0]),
                        Some(digest),
                    )?
                }
                Component::Postgres { checkpoint, .. } => copy_component(
                    &server_path(source, entry.scope),
                    &server_path(staging, entry.scope),
                    Some(checkpoint.0),
                )?,
            }
        }
        write_component(&staging.join(MANIFEST), &manifest.bytes)
    })
}

/// `removable` admits a removable drive, such as a USB stick, for a copy the
/// reader makes with its own rights (ADR 0816). Service writes stay on fixed disks.
pub(super) fn publish_at_backup_host(
    destination: &Path,
    removable: bool,
    stage: impl FnOnce(&Path) -> Result<(), Error>,
) -> Result<(), Error> {
    if !destination
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(valid_windows_file_name)
    {
        return Err(io::Error::from(io::ErrorKind::InvalidInput).into());
    }
    let _destination = pin_local_ancestors(destination, removable)?;
    if destination.try_exists()? {
        return Err(io::Error::from(io::ErrorKind::AlreadyExists).into());
    }
    let mut nonce = [0; 16];
    getrandom::fill(&mut nonce).map_err(io::Error::other)?;
    let staging = destination.with_file_name(format!(
        "mexasafe-pull-{:032x}.pending",
        u128::from_be_bytes(nonce)
    ));
    fs::create_dir(&staging)?;
    let result = (|| {
        stage(&staging)?;
        rename_new_local_path(&staging, destination)?;
        Ok(())
    })();
    if result.is_err() {
        // Only the exclusively created staging directory belongs to this attempt.
        let _ = fs::remove_dir_all(&staging);
    }
    result
}

/// Let the backup reader read one published receipt (ADR 0816).
pub(crate) fn expose_receipt(receipt: &Path, owner: &str, reader: &str) -> io::Result<()> {
    expose(
        receipt,
        &Descriptor::backup_reader(owner, reader, false)?,
        0,
    )
}

pub(super) fn write_component(path: &Path, bytes: &[u8]) -> Result<(), Error> {
    let mut file = OpenOptions::new().create_new(true).write(true).open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

fn copy_directory(
    source: &Path,
    destination: &Path,
    [database, manifest]: [&str; 2],
    digest: [u8; 32],
) -> Result<(), Error> {
    let _source = pin_directory(source)?;
    fs::create_dir(destination)?;
    copy_component(
        &source.join(manifest),
        &destination.join(manifest),
        Some(digest),
    )?;
    copy_component(&source.join(database), &destination.join(database), None)
}

pub(super) fn copy_component(
    source: &Path,
    destination: &Path,
    expected: Option<[u8; 32]>,
) -> Result<(), Error> {
    let mut input = backup::open_regular(source)?;
    let mut output = OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(destination)?;
    if let Some(expected) = expected {
        let mut hash = Sha256::new();
        let mut buffer = [0; 32 * 1024];
        loop {
            let length = input.read(&mut buffer)?;
            if length == 0 {
                break;
            }
            let chunk = &buffer[..length];
            hash.update(chunk);
            output.write_all(chunk)?;
        }
        if hash.finalize()[..] != expected {
            return Err(Error::WrongCheckpoint);
        }
    } else {
        io::copy(&mut input, &mut output)?;
    }
    output.sync_all()?;
    Ok(())
}

pub(super) fn expose(path: &Path, descriptor: &Descriptor, kind: u32) -> io::Result<()> {
    let handle = OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES | READ_CONTROL | WRITE_DAC)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    let attributes = handle.metadata()?.file_attributes();
    if attributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT) != kind {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    descriptor
        .apply_protected_file_dacl(handle.as_handle())
        .map_err(|error| io::Error::new(error.kind(), format!("set backup reader ACL: {error}")))?;
    if !descriptor.matches_explicit_allow_file(handle.as_handle())? {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "backup reader ACL did not match",
        ));
    }
    Ok(())
}
