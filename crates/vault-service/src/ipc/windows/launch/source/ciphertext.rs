//! Private delete-on-close backing for authenticated snapshot ciphertext.

use std::{
    fs::File,
    io::{self, Read, Seek, SeekFrom, Write},
    os::windows::io::{AsHandle, FromRawHandle},
    path::Path,
    ptr::null_mut,
};

use windows_sys::Win32::{
    Foundation::INVALID_HANDLE_VALUE,
    Storage::FileSystem::{
        CREATE_NEW, CreateFileW, FILE_ALL_ACCESS, FILE_ATTRIBUTE_NORMAL, FILE_FLAG_DELETE_ON_CLOSE,
        FILE_FLAG_OPEN_REPARSE_POINT,
    },
};

use crate::{
    ipc::windows::service_user_sid,
    windows_security::{
        Descriptor, PinnedServiceDirectory, pin_service_directory, wide_local_path,
    },
};

pub(super) const SNAPSHOT_STAGE_PREFIX: &str = "snapshot-";

pub(crate) struct CiphertextStage {
    file: File,
    _directory: PinnedServiceDirectory,
}

impl CiphertextStage {
    pub(crate) fn create(directory: &Path) -> io::Result<Self> {
        let owner = service_user_sid().map_err(|_| io::ErrorKind::PermissionDenied)?;
        let pinned = pin_service_directory(directory, &owner)?;
        let descriptor = Descriptor::service_owned(&owner, FILE_ALL_ACCESS)?;
        let mut nonce = [0; 16];
        getrandom::fill(&mut nonce)
            .map_err(|_| io::Error::other("could not name snapshot stage"))?;
        let path = directory.join(format!(
            "{SNAPSHOT_STAGE_PREFIX}{:032x}",
            u128::from_le_bytes(nonce)
        ));
        let name = wide_local_path(&path)?;
        let attributes = descriptor.attributes();
        // SAFETY: verified ancestry cannot be replaced. The path and
        // attributes remain live while Windows creates an exclusive handle.
        let raw = unsafe {
            CreateFileW(
                name.as_ptr(),
                FILE_ALL_ACCESS,
                0,
                &attributes,
                CREATE_NEW,
                FILE_ATTRIBUTE_NORMAL | FILE_FLAG_DELETE_ON_CLOSE | FILE_FLAG_OPEN_REPARSE_POINT,
                null_mut(),
            )
        };
        if raw == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: successful creation transfers a non-inheritable handle.
        let file = unsafe { File::from_raw_handle(raw) };
        let info = super::information(&file).map_err(|_| io::ErrorKind::PermissionDenied)?;
        if info.nNumberOfLinks != 1 || !descriptor.matches_file(file.as_handle(), 0)? {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(Self {
            file,
            _directory: pinned,
        })
    }
}

impl Read for CiphertextStage {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        self.file.read(bytes)
    }
}

impl Write for CiphertextStage {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.file.write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

impl Seek for CiphertextStage {
    fn seek(&mut self, offset: SeekFrom) -> io::Result<u64> {
        self.file.seek(offset)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "requires native Windows and a fixed local non-reparse temporary directory"]
    fn snapshot_backing_is_exclusive_and_disappears_on_close() {
        let mut id = [0; 16];
        getrandom::fill(&mut id).unwrap();
        let directory = std::env::temp_dir().join(format!(
            "mexasafe-snapshot-{:032x}",
            u128::from_le_bytes(id)
        ));
        let root = crate::windows_security::create_service_directory(
            &directory,
            &service_user_sid().unwrap(),
        )
        .unwrap();
        let mut stage = CiphertextStage::create(&directory).unwrap();
        stage.write_all(b"synthetic backing bytes").unwrap();
        stage.rewind().unwrap();
        let mut bytes = Vec::new();
        stage.read_to_end(&mut bytes).unwrap();
        assert_eq!(bytes, b"synthetic backing bytes");
        let leaf = std::fs::read_dir(&directory)
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        assert!(File::open(&leaf).is_err());
        drop(stage);
        assert!(!leaf.exists());
        drop(root);
        std::fs::remove_dir(directory).unwrap();
    }
}
