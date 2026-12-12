//! Validate a previously migrated Windows profile before User Profile Service opens it.

use std::{
    fs::{self, File},
    io,
    os::windows::fs::MetadataExt,
    path::{Path, PathBuf},
    ptr::null_mut,
};

use windows_sys::{
    Win32::{
        Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT,
        System::Registry::{
            HKEY_LOCAL_MACHINE, RRF_NOEXPAND, RRF_RT_REG_EXPAND_SZ, RRF_RT_REG_SZ,
            RRF_SUBKEY_WOW6464KEY, RegGetValueW,
        },
    },
    core::w,
};

use crate::windows_security::pin_directory;

pub(super) fn verify(companion_sid: &str, mount: &Path) -> io::Result<(PathBuf, File)> {
    let registry =
        format!("SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList\\{companion_sid}");
    let registry: Vec<_> = registry.encode_utf16().chain([0]).collect();
    let mut value = [0u16; 1024];
    let mut bytes = size_of_val(&value) as u32;
    // SAFETY: the fixed registry names and bounded, writable outputs remain live.
    let status = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            registry.as_ptr(),
            w!("ProfileImagePath"),
            RRF_NOEXPAND | RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ | RRF_SUBKEY_WOW6464KEY,
            null_mut(),
            value.as_mut_ptr().cast(),
            &mut bytes,
        )
    };
    if status != 0 {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    if !bytes.is_multiple_of(2) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let Some([value @ .., 0]) = value.get(..(bytes / 2) as usize) else {
        return Err(io::ErrorKind::InvalidData.into());
    };
    let value = String::from_utf16(value).map_err(|_| io::ErrorKind::InvalidData)?;
    let expected = mount.join("profile");
    if !expected
        .to_str()
        .is_some_and(|path| path.eq_ignore_ascii_case(&value))
    {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let pin = pin_directory(&expected)?;
    let hive = fs::symlink_metadata(expected.join("NTUSER.DAT"))?;
    if !hive.is_file() || hive.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok((expected, pin))
}
