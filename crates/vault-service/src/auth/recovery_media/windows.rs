use std::{
    fs::{File, OpenOptions},
    io::{self, Read, Seek, Write},
    os::windows::{
        ffi::OsStrExt,
        fs::OpenOptionsExt,
        io::{AsHandle, AsRawHandle, FromRawHandle},
    },
    path::{Path, PathBuf},
    ptr::{null, null_mut},
};
use zeroize::Zeroizing;

use windows_sys::Win32::{
    Foundation::INVALID_HANDLE_VALUE,
    Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, CREATE_NEW, CreateFileW, DELETE, FILE_ALL_ACCESS,
        FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_TYPE_DISK, GetDriveTypeW,
        GetFileInformationByHandle, GetFileType, GetVolumeNameForVolumeMountPointW,
    },
    System::WindowsProgramming::{DRIVE_FIXED, DRIVE_REMOVABLE},
};

use crate::{
    installed_policy,
    windows_security::{Descriptor, mark_for_deletion, rename_relative_no_replace},
};

use super::{Error, PackageKey, RecipientIdentity, UnlockedPackage, read_bytes, read_verified};

/// Read exact offline material staged in protected local directories for
/// this maintenance run, holding each directory chain open during the read.
pub(crate) fn read_backup_material(
    package: &Path,
    unlock: &Path,
    owner: &str,
    recipient: RecipientIdentity,
) -> Result<UnlockedPackage, Error> {
    use crate::windows_security::pin_service_directory;

    let package_parent = package.parent().ok_or(Error::InvalidPath)?;
    let unlock_parent = unlock.parent().ok_or(Error::InvalidPath)?;
    let _package_directory = pin_service_directory(package_parent, owner).map_err(Error::Io)?;
    let _unlock_directory = pin_service_directory(unlock_parent, owner).map_err(Error::Io)?;
    let descriptor = Descriptor::service_owned(owner, FILE_ALL_ACCESS).map_err(Error::Io)?;
    let mut file = open_package(unlock.to_str().ok_or(Error::InvalidPath)?, false)?;
    if !descriptor
        .matches_file(file.as_handle(), 0)
        .map_err(Error::Io)?
    {
        return Err(Error::UntrustedFile);
    }
    let mut bytes = Zeroizing::new([0; 32]);
    file.read_exact(bytes.as_mut()).map_err(Error::Io)?;
    if file.read(&mut [0]).map_err(Error::Io)? != 0 {
        return Err(Error::InvalidLength);
    }
    let key = PackageKey::from_offline_material(bytes);
    let package = open_package(package.to_str().ok_or(Error::InvalidPath)?, false)?;
    if !descriptor
        .matches_file(package.as_handle(), 0)
        .map_err(Error::Io)?
    {
        return Err(Error::UntrustedFile);
    }
    read_verified(package, &key, recipient)
}

/// Create a new encrypted package at an operator-approved location. The
/// management caller must establish custody of the destination and its
/// ancestor directories before calling this function.
pub fn write_new_package(
    path: &str,
    key: &PackageKey,
    recipient: RecipientIdentity,
) -> Result<UnlockedPackage, Error> {
    let bytes = key.create(recipient).map_err(Error::Envelope)?;
    let mut file = open_package(path, true)?;
    file.write_all(&bytes).map_err(Error::Io)?;
    file.sync_all().map_err(Error::Io)?;
    file.rewind().map_err(Error::Io)?;
    let readback = read_bytes(&mut file)?;
    if readback != bytes {
        return Err(Error::ReadbackMismatch);
    }
    key.unlock(recipient, &readback).map_err(Error::Envelope)
}

/// Authenticate an existing package from the approved offline location.
/// The trusted caller supplies the expected recipient and the separately
/// held unlock key.
pub fn read_package(
    path: &str,
    key: &PackageKey,
    recipient: RecipientIdentity,
) -> Result<UnlockedPackage, Error> {
    read_verified(open_package(path, false)?, key, recipient)
}

struct OfflineLocation {
    volume: String,
    path: PathBuf,
    directories: Vec<File>,
}

impl OfflineLocation {
    fn open(path: &str) -> Result<Self, Error> {
        use vault_protocol::broker::export::valid_windows_file_name;

        installed_policy::local_path(path).ok_or(Error::InvalidPath)?;
        let mut parts: Vec<_> = path[3..].split('\\').collect();
        if !parts.iter().all(|part| valid_windows_file_name(part)) {
            return Err(Error::InvalidPath);
        }
        let leaf = parts.pop().ok_or(Error::InvalidPath)?;
        let drive: Vec<_> = path[..3].encode_utf16().chain([0]).collect();
        // SAFETY: the buffer is a terminated local drive root.
        if !matches!(
            unsafe { GetDriveTypeW(drive.as_ptr()) },
            DRIVE_FIXED | DRIVE_REMOVABLE
        ) {
            return Err(Error::InvalidPath);
        }
        let mut volume = [0u16; 64];
        // SAFETY: both the terminated root and the writable output stay live.
        if unsafe {
            GetVolumeNameForVolumeMountPointW(
                drive.as_ptr(),
                volume.as_mut_ptr(),
                volume.len() as u32,
            )
        } == 0
        {
            return Err(Error::Io(io::Error::last_os_error()));
        }
        let end = volume
            .iter()
            .position(|&unit| unit == 0)
            .ok_or(Error::InvalidPath)?;
        let volume = String::from_utf16(&volume[..end]).map_err(|_| Error::InvalidPath)?;
        let mut path = PathBuf::from(&volume);
        let mut directories = Vec::with_capacity(parts.len() + 1);
        directories.push(crate::windows_security::pin_directory(&path).map_err(Error::Io)?);
        for part in parts {
            path.push(part);
            directories.push(crate::windows_security::pin_directory(&path).map_err(Error::Io)?);
        }
        path.push(leaf);
        Ok(Self {
            volume,
            path,
            directories,
        })
    }
}

fn offline_pair(package: &str, unlock: &str) -> Result<(OfflineLocation, PackageKey), Error> {
    let package = OfflineLocation::open(package)?;
    let unlock = OfflineLocation::open(unlock)?;
    if package.volume.eq_ignore_ascii_case(&unlock.volume) {
        return Err(Error::InvalidPath);
    }
    let mut file = open_package_path(&unlock.path, false)?;
    let mut key = Zeroizing::new([0; 32]);
    file.read_exact(key.as_mut()).map_err(Error::Io)?;
    if file.read(&mut [0]).map_err(Error::Io)? != 0 {
        return Err(Error::InvalidLength);
    }
    Ok((package, PackageKey::from_offline_material(key)))
}

/// Prepare an encrypted package using a key already held on a separate volume.
pub fn prepare_offline_package(
    package: &str,
    unlock: &str,
    recipient: RecipientIdentity,
) -> Result<(), Error> {
    let (package, key) = offline_pair(package, unlock)?;
    let bytes = key.create(recipient).map_err(Error::Envelope)?;
    key.unlock(recipient, &bytes).map_err(Error::Envelope)?;
    publish_offline_bytes(&package, &bytes, None)
}

/// Generate the custodian's binary unlock key in a verified private file.
pub fn generate_offline_unlock_key(path: &str) -> Result<(), Error> {
    let location = OfflineLocation::open(path)?;
    let owner = crate::ipc::windows::service_user_sid().map_err(|_| Error::UntrustedFile)?;
    let descriptor = Descriptor::service_owned(&owner, FILE_ALL_ACCESS).map_err(Error::Io)?;
    let key = PackageKey::generate().map_err(Error::Envelope)?;
    publish_offline_bytes(
        &location,
        key.material_for_offline_custody(),
        Some(&descriptor),
    )
}

fn publish_offline_bytes(
    location: &OfflineLocation,
    bytes: &[u8],
    descriptor: Option<&Descriptor>,
) -> Result<(), Error> {
    let parent = location.directories.last().ok_or(Error::InvalidPath)?;
    let name = location
        .path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or(Error::InvalidPath)?;
    let mut nonce = [0u8; 16];
    getrandom::fill(&mut nonce)
        .map_err(|error| Error::Envelope(super::envelope::Error::Entropy(error)))?;
    let stage = location.path.with_file_name(format!(
        ".mexasafe-recovery-{:032x}.tmp",
        u128::from_be_bytes(nonce)
    ));
    let stage: Vec<_> = stage.as_os_str().encode_wide().chain([0]).collect();
    let attributes = descriptor.map(Descriptor::attributes);
    // SAFETY: Windows borrows the terminated path and optional descriptor.
    // The exclusive new handle includes delete access for publication.
    let raw = unsafe {
        CreateFileW(
            stage.as_ptr(),
            FILE_GENERIC_READ | FILE_GENERIC_WRITE | DELETE,
            0,
            attributes.as_ref().map_or(null(), |attributes| attributes),
            CREATE_NEW,
            FILE_FLAG_OPEN_REPARSE_POINT,
            null_mut(),
        )
    };
    if raw == INVALID_HANDLE_VALUE {
        return Err(Error::Io(io::Error::last_os_error()));
    }
    // SAFETY: successful creation transfers the new stage handle.
    let mut file = unsafe { File::from_raw_handle(raw) };
    let staged = (|| {
        check_regular_file(&file)?;
        require_private_file(&file, descriptor)?;
        file.write_all(bytes).map_err(Error::Io)?;
        file.sync_all().map_err(Error::Io)?;
        verify_offline_bytes(&mut file, bytes)?;
        rename_relative_no_replace(&file, parent, name).map_err(Error::Io)
    })();
    if let Err(error) = staged {
        let _ = mark_for_deletion(&file);
        return Err(error);
    }
    file.sync_all().map_err(Error::Io)?;
    drop(file);
    let mut published = open_package_path(&location.path, false)?;
    require_private_file(&published, descriptor)?;
    verify_offline_bytes(&mut published, bytes)
}

fn require_private_file(file: &File, descriptor: Option<&Descriptor>) -> Result<(), Error> {
    if let Some(descriptor) = descriptor
        && !descriptor
            .matches_file(file.as_handle(), 0)
            .map_err(Error::Io)?
    {
        return Err(Error::UntrustedFile);
    }
    Ok(())
}

fn verify_offline_bytes(file: &mut File, expected: &[u8]) -> Result<(), Error> {
    file.rewind().map_err(Error::Io)?;
    let mut readback = Zeroizing::new(vec![0; expected.len()]);
    let mut trailing = Zeroizing::new([0u8]);
    file.read_exact(&mut readback).map_err(Error::Io)?;
    if readback.as_slice() != expected || file.read(&mut trailing[..]).map_err(Error::Io)? != 0 {
        return Err(Error::ReadbackMismatch);
    }
    Ok(())
}

pub fn verify_offline_package(
    package: &str,
    unlock: &str,
    recipient: RecipientIdentity,
) -> Result<(), Error> {
    let (package, key) = offline_pair(package, unlock)?;
    read_verified(open_package_path(&package.path, false)?, &key, recipient).map(drop)
}

/// Derive the material for keyless backups (ADR 0817) so setup can record
/// it in protected service policy. Neither part opens a backup.
pub fn backup_seal_material(
    package: &str,
    unlock: &str,
    recipient: RecipientIdentity,
) -> Result<vault_core::storage::envelope::backup_seal::BackupSealKey, Error> {
    open_offline_package(package, unlock, recipient)?
        .recipient_key()
        .backup_seal_key()
        .map_err(Error::Envelope)
}

/// Open a package and its unlock key on separate volumes, as the caller.
pub fn open_offline_package(
    package: &str,
    unlock: &str,
    recipient: RecipientIdentity,
) -> Result<UnlockedPackage, Error> {
    let (package, key) = offline_pair(package, unlock)?;
    read_verified(open_package_path(&package.path, false)?, &key, recipient)
}

fn open_package(path: &str, create: bool) -> Result<File, Error> {
    installed_policy::local_path(path).ok_or(Error::InvalidPath)?;
    // The literal DOS-drive syntax avoids Win32 device and path normalization.
    let path = format!(r"\\?\{path}");
    open_package_path(Path::new(&path), create)
}

fn open_package_path(path: &Path, create: bool) -> Result<File, Error> {
    let file = OpenOptions::new()
        .read(true)
        .write(create)
        .create_new(create)
        .share_mode(0)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
        .map_err(Error::Io)?;
    check_regular_file(&file)?;
    Ok(file)
}

fn check_regular_file(file: &File) -> Result<(), Error> {
    let handle = file.as_raw_handle();
    // SAFETY: the file owns the live handle throughout these queries.
    if unsafe { GetFileType(handle) } != FILE_TYPE_DISK {
        return Err(Error::UntrustedFile);
    }
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: info is writable storage for the file information structure.
    if unsafe { GetFileInformationByHandle(handle, &mut info) } == 0 {
        return Err(Error::Io(io::Error::last_os_error()));
    }
    if info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT) != 0
        || info.nNumberOfLinks != 1
    {
        return Err(Error::UntrustedFile);
    }
    Ok(())
}
