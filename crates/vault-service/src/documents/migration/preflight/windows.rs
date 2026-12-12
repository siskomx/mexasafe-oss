use std::{io, path::Path};

use vault_core::storage::sqlite::Store;

use crate::windows_security::caller_available_disk_bytes;

/// Measure the volume backing this protected store under the service identity.
pub fn available_space(store: &Store) -> io::Result<u64> {
    let directory = store
        .database_path()
        .and_then(Path::parent)
        .ok_or(io::ErrorKind::InvalidInput)?;
    caller_available_disk_bytes(directory)
}
