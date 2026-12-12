//! Record a successful encrypted profile load and final hive unload.

use std::{
    fmt::Write as _,
    fs::{self, OpenOptions},
    io::{self, Read, Write},
    os::windows::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
};

use sha2::{Digest, Sha256};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ,
};

use crate::windows_security::{Descriptor, open_checked_directory};

use super::DIRECTORY_DACL;

pub(super) fn record(mount: &Path) -> io::Result<()> {
    let recovery = mount.join("legacy-recovery");
    let descriptor = Descriptor::parse(DIRECTORY_DACL)?;
    let _directory = match open_checked_directory(&recovery, &descriptor) {
        Ok(directory) => directory,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    let manifest = hash_record(&recovery.join("entries.jsonl"))?;
    let source = hash_record(&recovery.join("legacy-source.txt"))?;
    let mut proof = String::from("MexasafeProfileReady\t1\n");
    for digest in [manifest, source] {
        for byte in &digest {
            let _ = write!(proof, "{byte:02x}");
        }
        proof.push('\n');
    }
    let mut nonce = [0u8; 16];
    getrandom::fill(&mut nonce).map_err(io::Error::other)?;
    let temporary = recovery.join(format!(
        ".profile-ready-{:032x}",
        u128::from_le_bytes(nonce)
    ));
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .share_mode(0)
        .open(&temporary)?;
    let write = file
        .write_all(proof.as_bytes())
        .and_then(|()| file.sync_all());
    drop(file);
    if let Err(error) =
        write.and_then(|()| fs::rename(&temporary, recovery.join("profile-ready.txt")))
    {
        let _ = fs::remove_file(&temporary);
        return Err(error);
    }
    Ok(())
}

fn hash_record(path: &Path) -> io::Result<sha2::digest::Output<Sha256>> {
    let mut file = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let mut hash = Sha256::new();
    let mut buffer = [0; 16 * 1024];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            return Ok(hash.finalize());
        }
        hash.update(&buffer[..read]);
    }
}
