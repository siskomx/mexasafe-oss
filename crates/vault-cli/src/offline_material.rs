//! Read bounded offline recovery material without retaining plaintext key bytes.

#![allow(unsafe_code)]

use std::{
    fs::File,
    io::{self, ErrorKind, Read},
    os::windows::io::AsRawHandle,
    path::Path,
};

use crate::local_volume::{local_volume_path, open_local_file};
use vault_protocol::broker::recovery::{PACKAGE_BYTES, UNLOCK_BYTES};
use windows_sys::Win32::Storage::FileSystem::{FILE_TYPE_DISK, FILE_TYPE_PIPE, GetFileType};
use zeroize::Zeroizing;

pub struct OfflineMaterial {
    pub package: [u8; PACKAGE_BYTES],
    pub unlock_key: Zeroizing<[u8; UNLOCK_BYTES]>,
}

pub fn read_package(path: &Path) -> Result<[u8; PACKAGE_BYTES], &'static str> {
    let file = open_local_file(path)
        .map_err(|_| "Select an encrypted recovery package on a local drive.")?;
    let mut package = [0; PACKAGE_BYTES];
    read_exact_file(file, &mut package)
        .map_err(|_| "The offline recovery package must contain exactly 80 bytes.")?;
    Ok(package)
}

pub fn read_unlock_file(path: &Path) -> Result<Zeroizing<[u8; UNLOCK_BYTES]>, &'static str> {
    let file = open_local_file(path)
        .map_err(|_| "Select the separately held binary unlock key on a local drive.")?;
    read_unlock_key(file)
}

pub fn read_redirected_unlock(file: File) -> Result<Zeroizing<[u8; UNLOCK_BYTES]>, &'static str> {
    // SAFETY: The standard input handle is owned by file for this call.
    match unsafe { GetFileType(file.as_raw_handle()) } {
        FILE_TYPE_DISK => require_local_volume(&file)
            .map_err(|_| "Redirect the separate binary unlock key from a local drive.")?,
        FILE_TYPE_PIPE => {}
        _ => return Err("Redirect the separate binary unlock key from a file or pipe."),
    }
    read_unlock_key(file)
}

fn read_unlock_key(file: impl Read) -> Result<Zeroizing<[u8; UNLOCK_BYTES]>, &'static str> {
    let mut unlock_key = Zeroizing::new([0; UNLOCK_BYTES]);
    read_exact_file(file, &mut unlock_key[..])
        .map_err(|_| "The separate binary unlock key must contain exactly 32 bytes.")?;
    Ok(unlock_key)
}

fn require_local_volume(file: &File) -> io::Result<()> {
    local_volume_path(file).map(|_| ())
}

fn read_exact_file(mut file: impl Read, destination: &mut [u8]) -> std::io::Result<()> {
    file.read_exact(destination)?;
    let mut trailing = Zeroizing::new([0u8]);
    match file.read_exact(&mut trailing[..]) {
        Err(error) if error.kind() == ErrorKind::UnexpectedEof => Ok(()),
        Err(error) => Err(error),
        Ok(()) => Err(ErrorKind::InvalidData.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn offline_files_require_a_local_volume() {
        let image = std::env::current_exe().unwrap();
        let file = File::open(&image).unwrap();
        require_local_volume(&file).unwrap();
        assert_eq!(
            open_local_file(Path::new(r"\\server\share\unlock-key"))
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidInput,
        );
    }

    #[test]
    fn offline_unlock_intake_requires_the_exact_binary_length() {
        assert!(read_unlock_key(&[0x55; UNLOCK_BYTES - 1][..]).is_err());
        assert_eq!(
            *read_unlock_key(&[0x55; UNLOCK_BYTES][..]).unwrap(),
            [0x55; UNLOCK_BYTES]
        );
        assert!(read_unlock_key(&[0x55; UNLOCK_BYTES + 1][..]).is_err());
    }
}
