//! Flush a private export stage and rename it relative to the bound directory.

use std::{
    fs::{self, File, OpenOptions},
    io::{self, Write},
    os::windows::{
        fs::OpenOptionsExt,
        io::{AsHandle, FromRawHandle},
    },
    path::Path,
    ptr::null_mut,
};

use windows_sys::Win32::{
    Foundation::{GENERIC_READ, GENERIC_WRITE, INVALID_HANDLE_VALUE},
    Storage::FileSystem::{
        CREATE_NEW, CreateFileW, DELETE, FILE_ALL_ACCESS, FILE_ATTRIBUTE_NORMAL,
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, READ_CONTROL, WRITE_DAC,
    },
};

use crate::windows_security::{
    Descriptor, mark_for_deletion, open_service_directory, pin_fixed_ancestors,
    rename_relative_no_replace, wide_local_path,
};

use super::{BoundExportDestination, Error, information};

const STAGE_PREFIX: &str = "export-";

/// Clean up abandoned private stages before the broker starts accepting work.
pub(crate) fn recover_private_document_stages(directory: &Path, owner: &str) -> io::Result<u32> {
    let _ancestors = pin_fixed_ancestors(directory)?;
    let directory_handle = open_service_directory(directory, owner)?;
    let volume = information(&directory_handle)
        .map_err(|_| io::Error::from(io::ErrorKind::PermissionDenied))?
        .dwVolumeSerialNumber;
    let descriptor = Descriptor::service_owned(owner, FILE_ALL_ACCESS)?;
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        let name = entry.file_name();
        if !name.to_str().is_some_and(is_stage_name) {
            continue;
        }
        let file = OpenOptions::new()
            .access_mode(READ_CONTROL | FILE_READ_ATTRIBUTES | DELETE)
            .share_mode(0)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(entry.path())?;
        let info =
            information(&file).map_err(|_| io::Error::from(io::ErrorKind::PermissionDenied))?;
        if info.nNumberOfLinks != 1 || !descriptor.matches_file(file.as_handle(), 0)? {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        mark_for_deletion(&file)?;
    }
    Ok(volume)
}

fn is_stage_name(name: &str) -> bool {
    name.strip_prefix(STAGE_PREFIX)
        .or_else(|| name.strip_prefix(super::ciphertext::SNAPSHOT_STAGE_PREFIX))
        .or_else(|| name.strip_prefix(super::write_back::WRITE_BACK_STAGE_PREFIX))
        .is_some_and(|id| {
            id.len() == 32
                && id
                    .bytes()
                    .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
        })
}

/// A flushed, exclusively held file from the service-owned plaintext stage.
pub struct PreparedExportFile {
    file: File,
    delivered: bool,
    flushed: bool,
    destination: [u8; 16],
    _ancestors: Vec<File>,
    _directory: File,
}

impl BoundExportDestination {
    #[cfg(test)]
    pub fn prepare_private_stage(
        &self,
        directory: &Path,
        bytes: &[u8],
    ) -> Result<PreparedExportFile, Error> {
        let mut stage = self.create_private_stage(directory)?;
        stage.write_all(bytes).map_err(Error::Io)?;
        stage.flush().map_err(Error::Io)?;
        Ok(stage)
    }

    /// Open a new private stage on the destination volume. Its exclusive
    /// handle remains held until release or cleanup.
    pub fn create_private_stage(&self, directory: &Path) -> Result<PreparedExportFile, Error> {
        let owner = crate::ipc::windows::service_user_sid().map_err(Error::Native)?;
        let ancestors = pin_fixed_ancestors(directory).map_err(Error::Io)?;
        let directory_handle = open_service_directory(directory, &owner).map_err(Error::Io)?;
        if information(&directory_handle)?.dwVolumeSerialNumber != self.volume_serial() {
            return Err(Error::UnsupportedDestination);
        }

        let mut id = [0; 16];
        getrandom::fill(&mut id).map_err(Error::Entropy)?;
        let path = directory.join(format!("{STAGE_PREFIX}{:032x}", u128::from_le_bytes(id)));
        let name = wide_local_path(&path).map_err(Error::Io)?;
        let descriptor = Descriptor::service_owned(&owner, FILE_ALL_ACCESS).map_err(Error::Io)?;
        let attributes = descriptor.attributes();
        // SAFETY: name is terminated, the security attributes remain live,
        // and the synchronous create returns a new exclusive handle.
        let raw = unsafe {
            CreateFileW(
                name.as_ptr(),
                GENERIC_READ | GENERIC_WRITE | DELETE | WRITE_DAC,
                0,
                &attributes,
                CREATE_NEW,
                FILE_ATTRIBUTE_NORMAL,
                null_mut(),
            )
        };
        if raw == INVALID_HANDLE_VALUE {
            return Err(Error::Io(io::Error::last_os_error()));
        }
        let stage = PreparedExportFile {
            // SAFETY: the successful create transferred ownership to us.
            file: unsafe { File::from_raw_handle(raw) },
            delivered: false,
            flushed: false,
            destination: self.id(),
            _ancestors: ancestors,
            _directory: directory_handle,
        };
        if !descriptor
            .matches_file(stage.file.as_handle(), 0)
            .map_err(Error::Io)?
            || information(&stage.file)?.nNumberOfLinks != 1
        {
            return Err(Error::UnsupportedDestination);
        }
        Ok(stage)
    }

    /// Publish the stage relative to the bound directory. Grant the bound
    /// operator read access only after the no-replace rename succeeds.
    pub fn publish_export(&self, stage: &mut PreparedExportFile) -> Result<(), Error> {
        if stage.delivered || !stage.flushed || stage.destination != self.id() {
            return Err(Error::UnsupportedDestination);
        }
        let owner = crate::ipc::windows::service_user_sid().map_err(Error::Native)?;
        let descriptor =
            Descriptor::export_recipient(&owner, self.recipient_sid()).map_err(Error::Io)?;
        let private = Descriptor::service_owned(&owner, FILE_ALL_ACCESS).map_err(Error::Io)?;
        rename_relative_no_replace(&stage.file, self.parent(), self.name()).map_err(|error| {
            if error.kind() == io::ErrorKind::AlreadyExists {
                Error::DestinationExists
            } else {
                Error::Io(error)
            }
        })?;
        if let Err(error) = release_to_recipient(&stage.file, &descriptor) {
            let _ = private.apply_protected_file_dacl(stage.file.as_handle());
            return Err(Error::ExportReleaseUnconfirmed(error));
        }
        stage.delivered = true;
        Ok(())
    }
}

impl Write for PreparedExportFile {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if self.delivered {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        self.flushed = false;
        self.file.write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.sync_all()?;
        self.flushed = true;
        Ok(())
    }
}

fn release_to_recipient(file: &File, descriptor: &Descriptor) -> io::Result<()> {
    descriptor.apply_protected_file_dacl(file.as_handle())?;
    if !descriptor.matches_file(file.as_handle(), 0)? {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    file.sync_all()
}

impl Drop for PreparedExportFile {
    fn drop(&mut self) {
        if !self.delivered {
            let _ = mark_for_deletion(&self.file);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ipc::windows::service_user_sid, windows_security::create_service_directory};

    #[test]
    #[ignore = "requires native Windows and a fixed local non-reparse temporary directory"]
    fn startup_recovers_only_verified_private_export_stages() {
        let mut id = [0; 16];
        getrandom::fill(&mut id).unwrap();
        let workspace = std::env::temp_dir().join(format!(
            "mexasafe-export-recovery-{:032x}",
            u128::from_le_bytes(id)
        ));
        let owner = service_user_sid().unwrap();
        let pinned = create_service_directory(&workspace, &owner).unwrap();
        let abandoned = workspace.join(format!("{STAGE_PREFIX}{}", "a".repeat(32)));
        let legacy = workspace.join(format!(
            "{}{}",
            super::super::write_back::WRITE_BACK_STAGE_PREFIX,
            "c".repeat(32)
        ));
        let snapshot = workspace.join(format!(
            "{}{}",
            super::super::ciphertext::SNAPSHOT_STAGE_PREFIX,
            "d".repeat(32)
        ));
        let unrelated = workspace.join(format!("{STAGE_PREFIX}{}.opaque", "a".repeat(32)));
        let descriptor = Descriptor::service_owned(&owner, FILE_ALL_ACCESS).unwrap();
        let attributes = descriptor.attributes();
        for path in [&abandoned, &legacy, &snapshot, &unrelated] {
            let wide = wide_local_path(path).unwrap();
            // SAFETY: path and attributes remain live for the synchronous create.
            let raw = unsafe {
                CreateFileW(
                    wide.as_ptr(),
                    GENERIC_WRITE,
                    0,
                    &attributes,
                    CREATE_NEW,
                    FILE_ATTRIBUTE_NORMAL,
                    null_mut(),
                )
            };
            assert_ne!(raw, INVALID_HANDLE_VALUE);
            // SAFETY: the successful create returns a handle owned by the test.
            let mut file = unsafe { File::from_raw_handle(raw) };
            file.write_all(b"synthetic").unwrap();
        }
        let suspicious = workspace.join(format!("{STAGE_PREFIX}{}", "b".repeat(32)));
        fs::hard_link(&unrelated, &suspicious).unwrap();
        assert!(recover_private_document_stages(&workspace, &owner).is_err());
        assert!(suspicious.exists());
        fs::remove_file(&suspicious).unwrap();
        recover_private_document_stages(&workspace, &owner).unwrap();
        recover_private_document_stages(&workspace, &owner).unwrap();
        assert!(!abandoned.exists());
        assert!(!legacy.exists());
        assert!(!snapshot.exists());
        assert_eq!(fs::read(unrelated).unwrap(), b"synthetic");
        drop(pinned);
        fs::remove_dir_all(workspace).unwrap();
    }
}
