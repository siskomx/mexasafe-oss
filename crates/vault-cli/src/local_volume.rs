//! Resolve a mounted local volume through a Windows file handle.

#![allow(unsafe_code)]

use std::{
    ffi::OsString,
    fs::{File, OpenOptions},
    io,
    os::windows::{
        ffi::OsStringExt,
        fs::{MetadataExt, OpenOptionsExt},
        io::AsRawHandle,
    },
    path::{Component, Path, PathBuf, Prefix},
};
use windows_sys::Win32::{
    Storage::FileSystem::{
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT, FILE_NAME_OPENED,
        FILE_SHARE_READ, FILE_TYPE_DISK, GetDriveTypeW, GetFileType, GetFinalPathNameByHandleW,
        VOLUME_NAME_DOS, VOLUME_NAME_GUID,
    },
    System::WindowsProgramming::{DRIVE_CDROM, DRIVE_FIXED, DRIVE_RAMDISK, DRIVE_REMOVABLE},
};

pub(crate) fn open_local_file(path: &Path) -> io::Result<File> {
    let drive = match path.components().next() {
        Some(Component::Prefix(prefix)) if path.is_absolute() => match prefix.kind() {
            Prefix::Disk(letter) => letter,
            _ => return Err(io::ErrorKind::InvalidInput.into()),
        },
        _ => return Err(io::ErrorKind::InvalidInput.into()),
    };
    let root = [u16::from(drive), u16::from(b':'), u16::from(b'\\'), 0];
    // SAFETY: root is a terminated drive root.
    let drive_type = unsafe { GetDriveTypeW(root.as_ptr()) };
    if !matches!(
        drive_type,
        DRIVE_FIXED | DRIVE_REMOVABLE | DRIVE_CDROM | DRIVE_RAMDISK
    ) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let file = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    local_volume_path(&file)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    Ok(file)
}

pub(crate) fn local_volume_path(file: &File) -> io::Result<PathBuf> {
    mounted_path(file, VOLUME_NAME_GUID)
}

pub(crate) fn local_dos_path(file: &File) -> io::Result<PathBuf> {
    let path = mounted_path(file, VOLUME_NAME_DOS)?;
    let local = path
        .to_str()
        .and_then(|path| path.strip_prefix(r"\\?\"))
        .filter(|path| vault_protocol::broker::import::valid_source_path(path))
        .ok_or(io::ErrorKind::InvalidInput)?;
    Ok(PathBuf::from(local))
}

fn mounted_path(file: &File, volume_name: u32) -> io::Result<PathBuf> {
    let handle = file.as_raw_handle();
    let mut first = 0u16;
    // SAFETY: The file is live. Windows returns the required size for this
    // one-unit buffer. Network shares have no volume GUID path.
    let capacity = unsafe {
        if GetFileType(handle) != FILE_TYPE_DISK {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        GetFinalPathNameByHandleW(handle, &mut first, 1, volume_name | FILE_NAME_OPENED)
    };
    if capacity == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut name = vec![0u16; capacity as usize];
    // SAFETY: name is writable for capacity units and the file is still live.
    let used = unsafe {
        GetFinalPathNameByHandleW(
            handle,
            name.as_mut_ptr(),
            capacity,
            volume_name | FILE_NAME_OPENED,
        )
    };
    if used == 0 {
        return Err(io::Error::last_os_error());
    }
    if used >= capacity {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(PathBuf::from(OsString::from_wide(&name[..used as usize])))
}
