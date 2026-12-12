//! One-step restore material (ADR 0818). Setup copies the backup copy and the
//! recovery files into `<data>\RestoreImport` (SYSTEM, Administrators and the
//! service); this copies them into service-only `<data>\Restore` so the
//! restore reads them with the usual service-only checks, then removes them.

use std::{
    fs::{self, File},
    io::{self, Write},
    os::windows::{fs::MetadataExt, io::FromRawHandle},
    path::{Path, PathBuf},
    ptr::null_mut,
};

use vault_protocol::VaultId;
use windows_sys::Win32::{
    Foundation::INVALID_HANDLE_VALUE,
    Storage::FileSystem::{
        CREATE_NEW, CreateFileW, FILE_ALL_ACCESS, FILE_ATTRIBUTE_REPARSE_POINT,
        FILE_FLAG_OPEN_REPARSE_POINT,
    },
};

use super::super::{load_policy, untrusted};
use crate::{
    ipc::windows::service_user_sid,
    windows_security::{
        Descriptor, create_service_directory, pin_fixed_ancestors, pin_service_directory,
        wide_local_path,
    },
};

const IMPORT: &str = "RestoreImport";
/// The parts of `<data>\Restore` that hold copied material, not the vault.
const MATERIAL: [&str; 2] = ["material", "source"];

/// `<data>\Restore` and `<data>\RestoreImport` from the staging path
/// `<data>\Restore\vault`: the restore row's before promotion, the
/// restored vault's after it.
fn roots(vault: VaultId) -> io::Result<(PathBuf, PathBuf)> {
    let policy = load_policy()?;
    let paths = policy.vaults.get(&vault).ok_or_else(untrusted)?;
    let stage = match (&paths.restore, &paths.restored) {
        (Some(restore), _) => &restore.staging,
        (None, Some(restored)) => &restored.root,
        (None, None) => return Err(untrusted()),
    };
    let root = stage.parent().ok_or_else(untrusted)?;
    let data = root.parent().ok_or_else(untrusted)?;
    Ok((root.to_path_buf(), data.join(IMPORT)))
}

pub(in crate::host) fn import_restore(vault: VaultId) -> io::Result<()> {
    let (root, import) = roots(vault)?;
    let owner = service_user_sid().map_err(|_| untrusted())?;
    let _import = pin_fixed_ancestors(&import.join("x"))?;
    if !root.try_exists()? {
        drop(create_service_directory(&root, &owner)?);
    }
    let _root = pin_service_directory(&root, &owner)?;
    let file = Descriptor::service_owned(&owner, FILE_ALL_ACCESS)?;
    for name in MATERIAL {
        copy_tree(&import.join(name), &root.join(name), &owner, &file)?;
    }
    Ok(())
}

pub(in crate::host) fn discard_restore_material(vault: VaultId) -> io::Result<()> {
    let (root, _) = roots(vault)?;
    let owner = service_user_sid().map_err(|_| untrusted())?;
    let _root = match pin_service_directory(&root, &owner) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        result => result?,
    };
    for name in MATERIAL {
        match fs::remove_dir_all(root.join(name)) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
            _ => {}
        }
    }
    Ok(())
}

/// Copy regular files and directories only; any link or reparse point fails.
fn copy_tree(source: &Path, destination: &Path, owner: &str, file: &Descriptor) -> io::Result<()> {
    let metadata = fs::symlink_metadata(source)?;
    if metadata.file_type().is_symlink()
        || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
    {
        return Err(untrusted());
    }
    if metadata.is_dir() {
        drop(create_service_directory(destination, owner)?);
        for entry in fs::read_dir(source)? {
            let entry = entry?;
            copy_tree(
                &entry.path(),
                &destination.join(entry.file_name()),
                owner,
                file,
            )?;
        }
        return Ok(());
    }
    let attributes = file.attributes();
    let name = wide_local_path(destination)?;
    // SAFETY: the terminated name and descriptor stay live during exclusive creation.
    let raw = unsafe {
        CreateFileW(
            name.as_ptr(),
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
    let mut output = unsafe { File::from_raw_handle(raw) };
    io::copy(&mut File::open(source)?, &mut output)?;
    output.flush()?;
    output.sync_all()
}
