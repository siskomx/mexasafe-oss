use std::{
    fs::{File, OpenOptions},
    io::{self, Read, Seek},
    os::windows::{fs::OpenOptionsExt, io::AsRawHandle},
};

use sha2::{Digest, Sha256};
use vault_core::storage::{manifest::Name, object::MAX_OBJECT_BYTES};
use vault_protocol::broker::{export::valid_windows_file_name, import::valid_source_path};
use windows_sys::Win32::{
    Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_OFFLINE,
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_READ_ATTRIBUTES, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_TYPE_DISK, GetDriveTypeW,
        GetFileInformationByHandle, GetFileType,
    },
    System::WindowsProgramming::{DRIVE_FIXED, DRIVE_REMOVABLE},
};
use zeroize::Zeroizing;

use super::{LaunchIdentity, NativeError};

mod ciphertext;
mod destination;
mod folder;
mod publication;
mod write_back;
pub(crate) use ciphertext::CiphertextStage;
pub use destination::BoundExportDestination;
pub use publication::PreparedExportFile;
pub(crate) use publication::recover_private_document_stages;
pub use write_back::{CapturedWriteBack, EncryptedAdapterStage, ReadyEncryptedAdapterStage};

#[derive(Debug)]
pub enum Error {
    Native(NativeError),
    Io(io::Error),
    UnsupportedSource,
    SourceLink,
    SourceOffline,
    SparseSource,
    UnsupportedDestination,
    DestinationExists,
    ExportReleaseUnconfirmed(io::Error),
    Entropy(getrandom::Error),
    LengthMismatch,
    UnencryptedWriteBack,
    AlternateStreams,
    CaseSensitiveDirectory,
    /// Names the check that saw the change, for audit labels.
    ChangedDuringScan(&'static str),
    ReportTooLarge,
    Cancelled,
    Inventory(crate::documents::migration::Error),
    InventoryBlocked(vault_protocol::broker::inventory::BlockerCounts),
}

impl LaunchIdentity {
    /// Keep service privileges out of path resolution. Only the returned
    /// read handle survives impersonation, and the worker never writes to it.
    pub(crate) fn open_import_source(
        &self,
        path: &str,
        expected_length: u64,
    ) -> Result<File, Error> {
        if !valid_source_path(path) {
            return Err(Error::UnsupportedSource);
        }
        let (file, length) = self.as_operator(|| open_local(path))?;
        if length != expected_length {
            return Err(Error::LengthMismatch);
        }
        Ok(file)
    }

    /// Inventory the selected Windows file and keep the exact read
    /// handle open for the subsequent approved import.
    pub(crate) fn inspect_import_copy(
        &self,
        path: &str,
        mut current: impl FnMut() -> bool,
    ) -> Result<BoundImportSource, Error> {
        if !valid_source_path(path) {
            return Err(Error::UnsupportedSource);
        }
        let (_, leaf) = path.rsplit_once('\\').ok_or(Error::UnsupportedSource)?;
        if !valid_windows_file_name(leaf) {
            return Err(Error::UnsupportedSource);
        }
        let name = Name::new(leaf).map_err(|_| Error::UnsupportedSource)?;
        if !current() {
            return Err(Error::Cancelled);
        }
        let (mut file, length) = self.as_operator(|| open_local(path))?;
        if length > MAX_OBJECT_BYTES {
            return Err(Error::LengthMismatch);
        }
        folder::check_streams(&file, false)?;
        let mut bytes = Zeroizing::new(vec![0; 64 * 1024]);
        let mut digest = Sha256::new();
        let mut remaining = length;
        while remaining != 0 {
            if !current() {
                return Err(Error::Cancelled);
            }
            let size = remaining.min(bytes.len() as u64) as usize;
            file.read_exact(&mut bytes[..size]).map_err(Error::Io)?;
            digest.update(&bytes[..size]);
            remaining -= size as u64;
        }
        if file.read(&mut bytes[..1]).map_err(Error::Io)? != 0 {
            return Err(Error::ChangedDuringScan("import-length"));
        }
        if !current() {
            return Err(Error::Cancelled);
        }
        file.rewind().map_err(Error::Io)?;
        Ok(BoundImportSource {
            file,
            name,
            length,
            sha256: digest.finalize().into(),
        })
    }

    fn as_operator<T>(&self, operation: impl FnOnce() -> Result<T, Error>) -> Result<T, Error> {
        self.with_operator(operation).map_err(Error::Native)?
    }
}

pub(crate) struct BoundImportSource {
    pub(crate) file: File,
    pub(crate) name: Name,
    pub(crate) length: u64,
    pub(crate) sha256: [u8; 32],
}

fn open_local(path: &str) -> Result<(File, u64), Error> {
    let _directories = pin_ancestors(path)?;
    let file = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(format!(r"\\?\{path}"))
        .map_err(Error::Io)?;
    let info = information(&file)?;
    if info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0 || info.nNumberOfLinks != 1 {
        return Err(Error::UnsupportedSource);
    }
    Ok((file, length(&info)))
}

fn length(info: &BY_HANDLE_FILE_INFORMATION) -> u64 {
    (u64::from(info.nFileSizeHigh) << 32) | u64::from(info.nFileSizeLow)
}

fn pin_ancestors(path: &str) -> Result<Vec<File>, Error> {
    let root: Vec<u16> = path[..3].encode_utf16().chain([0]).collect();
    // SAFETY: the validated drive root is a terminated UTF-16 string.
    if !matches!(
        unsafe { GetDriveTypeW(root.as_ptr()) },
        DRIVE_FIXED | DRIVE_REMOVABLE
    ) {
        return Err(Error::UnsupportedSource);
    }
    let mut directories = Vec::new();
    for (separator, _) in path.match_indices('\\').skip(1) {
        let directory = OpenOptions::new()
            .access_mode(FILE_READ_ATTRIBUTES)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(format!(r"\\?\{}", &path[..separator]))
            .map_err(Error::Io)?;
        if information(&directory)?.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY == 0 {
            return Err(Error::UnsupportedSource);
        }
        directories.push(directory);
    }

    Ok(directories)
}

fn information(file: &File) -> Result<BY_HANDLE_FILE_INFORMATION, Error> {
    let handle = file.as_raw_handle();
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: the file owns the open handle and the output object is writable.
    if unsafe { GetFileType(handle) } != FILE_TYPE_DISK {
        return Err(Error::UnsupportedSource);
    }
    if unsafe { GetFileInformationByHandle(handle, &mut info) } == 0 {
        return Err(Error::Io(io::Error::last_os_error()));
    }
    if info.dwFileAttributes & FILE_ATTRIBUTE_OFFLINE != 0 {
        return Err(Error::SourceOffline);
    }
    if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(Error::SourceLink);
    }
    Ok(info)
}
