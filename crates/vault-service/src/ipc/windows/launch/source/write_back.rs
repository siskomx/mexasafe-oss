//! Capture a completed file from a service-owned write-back stage.

use std::{
    fs::{File, OpenOptions},
    io::{self, Read, Seek, SeekFrom, Write},
    os::windows::{
        fs::{FileExt, OpenOptionsExt},
        io::{AsHandle, AsRawHandle, FromRawHandle},
    },
    path::Path,
    ptr::null_mut,
    time::Instant,
};

use vault_core::storage::object::MAX_OBJECT_BYTES;
use vault_protocol::{
    VersionId,
    broker::export::{destination_name, valid_windows_file_name},
    document::edit_buffer::EditStorage,
};
use windows_sys::Win32::{
    Foundation::{DuplicateHandle, INVALID_HANDLE_VALUE},
    Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, CREATE_NEW, CreateFileW, FILE_ALL_ACCESS,
        FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_ENCRYPTED, FILE_FLAG_DELETE_ON_CLOSE,
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_READ, FILE_SHARE_READ,
    },
    System::Threading::GetCurrentProcess,
};

use crate::{
    coordinator::DocumentTarget,
    documents::endpoint::AdapterStage,
    ipc::windows::service_user_sid,
    windows_security::{Descriptor, open_service_directory, pin_fixed_ancestors, wide_local_path},
};

use super::{Error, folder::check_streams, information, length};

pub(super) const WRITE_BACK_STAGE_PREFIX: &str = "writeback-";

/// An exclusive, service-owned EFS stage. Verify encryption on the actual
/// handle before accepting payload bytes.
pub struct EncryptedAdapterStage {
    file: File,
    directory: File,
    ancestors: Vec<File>,
    deadline: Option<Instant>,
}

impl EncryptedAdapterStage {
    pub fn create(directory: &Path) -> Result<Self, Error> {
        let owner = service_user_sid().map_err(Error::Native)?;
        let ancestors = pin_fixed_ancestors(directory).map_err(Error::Io)?;
        let pinned = open_service_directory(directory, &owner).map_err(Error::Io)?;
        let descriptor = Descriptor::service_owned(&owner, FILE_ALL_ACCESS).map_err(Error::Io)?;
        let mut nonce = [0; 16];
        getrandom::fill(&mut nonce).map_err(Error::Entropy)?;
        let path = directory.join(format!(
            "{WRITE_BACK_STAGE_PREFIX}{:032x}",
            u128::from_le_bytes(nonce)
        ));
        let path = wide_local_path(&path).map_err(Error::Io)?;
        let attributes = descriptor.attributes();
        // SAFETY: the path and attributes stay live while creating a fresh
        // non-inheritable, exclusive handle.
        let raw = unsafe {
            CreateFileW(
                path.as_ptr(),
                FILE_ALL_ACCESS,
                0,
                &attributes,
                CREATE_NEW,
                FILE_ATTRIBUTE_ENCRYPTED | FILE_FLAG_DELETE_ON_CLOSE | FILE_FLAG_OPEN_REPARSE_POINT,
                null_mut(),
            )
        };
        if raw == INVALID_HANDLE_VALUE {
            return Err(Error::Io(io::Error::last_os_error()));
        }
        // SAFETY: successful creation transfers a uniquely owned file handle.
        let file = unsafe { File::from_raw_handle(raw) };
        require_encrypted_file(&file, &descriptor)?;
        Ok(Self {
            file,
            directory: pinned,
            ancestors,
            deadline: None,
        })
    }

    pub(crate) fn with_deadline(mut self, deadline: Instant) -> io::Result<Self> {
        self.deadline = Some(deadline);
        self.check_deadline()?;
        Ok(self)
    }

    pub(crate) fn is_workspace_scratch_error(error: &io::Error) -> bool {
        error
            .get_ref()
            .is_some_and(|cause| cause.is::<WorkspaceScratchError>())
    }

    fn check_deadline(&self) -> io::Result<()> {
        if self
            .deadline
            .is_some_and(|deadline| Instant::now() >= deadline)
        {
            return Err(io::ErrorKind::TimedOut.into());
        }
        Ok(())
    }
}

impl Write for EncryptedAdapterStage {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.check_deadline()?;
        self.file.write(buffer)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.sync_staging()
    }
}

fn read_stage_exact(file: &File, mut offset: u64, mut output: &mut [u8]) -> io::Result<()> {
    while !output.is_empty() {
        match file.seek_read(output, offset) {
            Ok(0) => return Err(scratch_error(io::ErrorKind::UnexpectedEof.into())),
            Ok(read) => {
                output = &mut output[read..];
                offset += read as u64;
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(scratch_error(error)),
        }
    }
    Ok(())
}

impl EditStorage for EncryptedAdapterStage {
    fn read_exact_at(&self, offset: u64, output: &mut [u8]) -> io::Result<()> {
        read_stage_exact(&self.file, offset, output)
    }

    fn write_all_at(&mut self, mut offset: u64, mut input: &[u8]) -> io::Result<()> {
        while !input.is_empty() {
            match self.file.seek_write(input, offset) {
                Ok(0) => return Err(scratch_error(io::ErrorKind::WriteZero.into())),
                Ok(written) => {
                    input = &input[written..];
                    offset += written as u64;
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => return Err(scratch_error(error)),
            }
        }
        Ok(())
    }

    fn set_len(&mut self, length: u64) -> io::Result<()> {
        self.file.set_len(length).map_err(scratch_error)
    }

    fn sync_staging(&self) -> io::Result<()> {
        self.check_deadline()
            .and_then(|()| self.file.sync_all())
            .and_then(|()| self.check_deadline())
            .map_err(scratch_error)
    }
}

#[derive(Debug)]
struct WorkspaceScratchError(io::Error);

impl std::fmt::Display for WorkspaceScratchError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "encrypted workspace staging I/O failed: {}",
            self.0
        )
    }
}

impl std::error::Error for WorkspaceScratchError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.0)
    }
}

fn scratch_error(error: io::Error) -> io::Error {
    io::Error::new(error.kind(), WorkspaceScratchError(error))
}

/// Read access for the trusted adapter after the encrypted stage is complete.
pub struct ReadyEncryptedAdapterStage {
    file: File,
    _directory: File,
    _ancestors: Vec<File>,
}

impl AdapterStage for EncryptedAdapterStage {
    type Ready = ReadyEncryptedAdapterStage;

    fn finish(mut self) -> io::Result<Self::Ready> {
        self.flush()?;
        self.file.rewind()?;
        let mut reader = null_mut();
        // SAFETY: the source remains open, and the writable output receives
        // a non-inheritable handle to the same file object with read access.
        let result = unsafe {
            let service = GetCurrentProcess();
            DuplicateHandle(
                service,
                self.file.as_raw_handle(),
                service,
                &mut reader,
                FILE_GENERIC_READ,
                0,
                0,
            )
        };
        if result == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: successful duplication transfers ownership of a new handle.
        let reader = unsafe { File::from_raw_handle(reader) };
        drop(self.file);
        Ok(ReadyEncryptedAdapterStage {
            file: reader,
            _directory: self.directory,
            _ancestors: self.ancestors,
        })
    }
}

impl Read for ReadyEncryptedAdapterStage {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.file.read(buffer)
    }
}

impl Seek for ReadyEncryptedAdapterStage {
    fn seek(&mut self, position: SeekFrom) -> io::Result<u64> {
        self.file.seek(position)
    }
}

impl AsHandle for ReadyEncryptedAdapterStage {
    fn as_handle(&self) -> std::os::windows::io::BorrowedHandle<'_> {
        self.file.as_handle()
    }
}

impl EditStorage for ReadyEncryptedAdapterStage {
    fn read_exact_at(&self, offset: u64, output: &mut [u8]) -> io::Result<()> {
        read_stage_exact(&self.file, offset, output)
    }

    fn write_all_at(&mut self, _: u64, _: &[u8]) -> io::Result<()> {
        Err(io::ErrorKind::PermissionDenied.into())
    }

    fn set_len(&mut self, _: u64) -> io::Result<()> {
        Err(io::ErrorKind::PermissionDenied.into())
    }
}

/// The service admits only an exact file in its protected intake directory.
/// The application adapter transfers output there before capture.
pub struct CapturedWriteBack {
    file: File,
    length: u64,
    target: DocumentTarget,
    base: VersionId,
    _directory: File,
    _ancestors: Vec<File>,
}

impl CapturedWriteBack {
    /// The trusted worker chooses the intake directory and expected leaf.
    /// An EFS-encrypted handle denies writes and replacement for the entire read.
    pub fn open(
        directory: &Path,
        leaf: &str,
        target: DocumentTarget,
        base: VersionId,
    ) -> Result<Self, Error> {
        validate_binding(target, base)?;
        if !valid_windows_file_name(leaf) {
            return Err(Error::UnsupportedSource);
        }
        let path = directory.join(leaf);
        if path.to_str().and_then(destination_name) != Some(leaf) {
            return Err(Error::UnsupportedSource);
        }
        let owner = service_user_sid().map_err(Error::Native)?;
        let ancestors = pin_fixed_ancestors(directory).map_err(Error::Io)?;
        let directory = open_service_directory(directory, &owner).map_err(Error::Io)?;
        let descriptor = Descriptor::service_owned(&owner, FILE_ALL_ACCESS).map_err(Error::Io)?;
        let file = OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)
            .map_err(Error::Io)?;
        let info = require_encrypted_file(&file, &descriptor)?;
        let length = length(&info);
        if length > MAX_OBJECT_BYTES {
            return Err(Error::LengthMismatch);
        }
        check_streams(&file, false)?;
        Ok(Self {
            file,
            length,
            target,
            base,
            _directory: directory,
            _ancestors: ancestors,
        })
    }

    pub(crate) fn length(&self) -> u64 {
        self.length
    }

    pub(crate) fn binding(&self) -> (DocumentTarget, VersionId) {
        (self.target, self.base)
    }
}

fn require_encrypted_file(
    file: &File,
    descriptor: &Descriptor,
) -> Result<BY_HANDLE_FILE_INFORMATION, Error> {
    let info = information(file)?;
    if info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0
        || info.nNumberOfLinks != 1
        || !descriptor
            .matches_file(file.as_handle(), 0)
            .map_err(Error::Io)?
    {
        return Err(Error::UnsupportedSource);
    }
    if info.dwFileAttributes & FILE_ATTRIBUTE_ENCRYPTED == 0 {
        return Err(Error::UnencryptedWriteBack);
    }
    Ok(info)
}

fn validate_binding(target: DocumentTarget, base: VersionId) -> Result<(), Error> {
    if [target.session.0, target.vault.0, target.resource.0, base.0].contains(&[0; 16]) {
        return Err(Error::UnsupportedSource);
    }
    Ok(())
}

impl Read for CapturedWriteBack {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.file.read(buffer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use vault_protocol::{ResourceId, SessionId, VaultId};
    use windows_sys::Win32::{
        Foundation::{GetHandleInformation, HANDLE_FLAG_INHERIT},
        Storage::FileSystem::{EncryptFileW, FILE_ATTRIBUTE_NORMAL},
    };

    #[test]
    #[ignore = "requires an EFS-capable fixed local Windows volume with a plain temporary directory"]
    fn encrypted_adapter_staging_and_capture_check_the_actual_file_handle() {
        use crate::windows_security::{create_service_directory, wide_local_path};

        let owner = service_user_sid().unwrap();
        let mut nonce = [0; 16];
        getrandom::fill(&mut nonce).unwrap();
        let directory = std::env::temp_dir().join(format!(
            "mexasafe-write-back-{:032x}",
            u128::from_le_bytes(nonce)
        ));
        let pinned = create_service_directory(&directory, &owner).unwrap();
        let leaf = "extensionless";
        let path = directory.join(leaf);
        let wide = wide_local_path(&path).unwrap();
        let descriptor = Descriptor::service_owned(&owner, FILE_ALL_ACCESS).unwrap();
        let attributes = descriptor.attributes();
        // SAFETY: the synthetic path and descriptor remain valid for this call.
        let raw = unsafe {
            CreateFileW(
                wide.as_ptr(),
                FILE_ALL_ACCESS,
                0,
                &attributes,
                CREATE_NEW,
                FILE_ATTRIBUTE_NORMAL,
                null_mut(),
            )
        };
        assert_ne!(raw, INVALID_HANDLE_VALUE);
        // SAFETY: the successful create returned a uniquely owned handle.
        let file = unsafe { File::from_raw_handle(raw) };
        let bytes = b"\xff\0\x80";
        drop(file);

        let target = DocumentTarget {
            session: SessionId([1; 16]),
            vault: VaultId([2; 16]),
            resource: ResourceId([3; 16]),
        };
        let base = VersionId([4; 16]);
        assert!(matches!(
            CapturedWriteBack::open(&directory, leaf, target, base),
            Err(Error::UnencryptedWriteBack)
        ));
        // SAFETY: the fixture owns the empty file and its pinned parent.
        assert_ne!(unsafe { EncryptFileW(wide.as_ptr()) }, 0);
        OpenOptions::new()
            .write(true)
            .open(&path)
            .unwrap()
            .write_all(bytes)
            .unwrap();

        let mut stage = EncryptedAdapterStage::create(&directory).unwrap();
        assert_ne!(
            information(&stage.file).unwrap().dwFileAttributes & FILE_ATTRIBUTE_ENCRYPTED,
            0
        );
        stage.write_all(bytes).unwrap();
        let mut stage = stage.finish().unwrap();
        let mut flags = 0;
        // SAFETY: the staged file remains open and flags is writable.
        assert_ne!(
            unsafe { GetHandleInformation(stage.file.as_raw_handle(), &mut flags) },
            0
        );
        assert_eq!(flags & HANDLE_FLAG_INHERIT, 0);
        assert_eq!(
            stage.file.write_all(b"denied").unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        assert_eq!(
            stage.file.set_len(0).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        let mut staged = Vec::new();
        stage.read_to_end(&mut staged).unwrap();
        assert_eq!(staged, bytes);
        drop(stage);
        assert_eq!(fs::read_dir(&directory).unwrap().count(), 1);

        {
            let stage = EncryptedAdapterStage::create(&directory).unwrap();
            use vault_protocol::document::{
                MAX_NAMED_WORKSPACE_STREAM_BYTES, edit_buffer::EditBuffer,
            };

            let maximum = MAX_NAMED_WORKSPACE_STREAM_BYTES;
            let mut scratch = EditBuffer::with_storage(maximum, stage).unwrap();
            assert!(scratch.set_len(maximum + 1).is_err());
            scratch.seek(SeekFrom::Start(2)).unwrap();
            scratch.write_all(bytes).unwrap();
            scratch.set_len(4).unwrap();
            scratch.set_len(6).unwrap();
            let mut actual = [255; 6];
            scratch.reader().read_exact(&mut actual).unwrap();
            assert_eq!(actual, [0, 0, 255, 0, 0, 0]);
        }
        assert_eq!(fs::read_dir(&directory).unwrap().count(), 1);

        let mut captured = CapturedWriteBack::open(&directory, leaf, target, base).unwrap();
        assert_eq!(captured.binding(), (target, base));
        assert!(OpenOptions::new().write(true).open(&path).is_err());
        assert!(fs::rename(&path, directory.join("renamed")).is_err());
        let mut actual = Vec::new();
        captured.read_to_end(&mut actual).unwrap();
        assert_eq!(actual, bytes);
        drop(captured);

        let alias = directory.join("alias");
        fs::hard_link(&path, &alias).unwrap();
        assert!(CapturedWriteBack::open(&directory, leaf, target, base).is_err());
        fs::remove_file(&alias).unwrap();
        let stream = format!("{}:alternate", path.display());
        fs::write(&stream, b"synthetic").unwrap();
        assert!(matches!(
            CapturedWriteBack::open(&directory, leaf, target, base),
            Err(Error::AlternateStreams)
        ));
        drop(pinned);
        fs::remove_dir_all(directory).unwrap();
    }
}
