use std::{
    fmt::Write as _,
    fs::{self, File, OpenOptions},
    io::{self, Read},
    mem::{offset_of, size_of_val},
    os::windows::{
        fs::OpenOptionsExt,
        io::{AsHandle, AsRawHandle},
    },
};

use sha2::{Digest, Sha256};
use vault_core::storage::{
    manifest::{LastWriteTime, MAX_ENTRIES, Name},
    object::MAX_OBJECT_BYTES,
};
use vault_protocol::{
    broker::{
        export::valid_windows_file_name,
        import::valid_source_path,
        inventory::{Blocker, BlockerCounts},
    },
    prompt::validate_label,
};
#[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
use windows_sys::Win32::{Foundation::GENERIC_READ, Storage::FileSystem::DELETE};
use windows_sys::Win32::{
    Foundation::{ERROR_HANDLE_EOF, ERROR_LOCK_VIOLATION, ERROR_SHARING_VIOLATION},
    Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_SPARSE_FILE,
        FILE_CASE_SENSITIVE_INFO, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_ID_INFO, FILE_SHARE_READ, FILE_STREAM_INFO, FileCaseSensitiveInfo, FileIdInfo,
        FileStreamInfo, GetFileInformationByHandleEx,
    },
};
use zeroize::Zeroizing;

use crate::documents::{
    MAX_DIRECTORY_DEPTH,
    migration::{
        self, Entry, FileSource, Folder, FolderSource, Inventory, Item, MAX_INVENTORY_ENTRIES,
        SourceIdentity,
    },
};
#[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
use crate::windows_security::pin_fixed_ancestors;
use crate::windows_security::{
    access_descriptor_digest, source_access_descriptor, source_access_digest,
};

use super::{Error, LaunchIdentity, information, length, pin_ancestors};

impl LaunchIdentity {
    pub fn migration_source<'a>(
        &'a self,
        path: &'a str,
    ) -> Result<impl FolderSource<Error = Error, Reader = File> + 'a, Error> {
        if !valid_source_path(path) {
            return Err(Error::UnsupportedSource);
        }
        Ok(MigrationSource {
            operator: self,
            path,
        })
    }

    /// Inspect a selected folder under the captured operator identity. The
    /// resulting inventory contains metadata and hashes, never file contents.
    pub fn inventory_folder(
        &self,
        path: &str,
        current: impl Fn() -> bool,
    ) -> Result<Inventory, Error> {
        self.scan_inventory(path, current, None, None)
    }

    /// Hold and revalidate all original file handles before marking the first
    /// for deletion. Only call after authenticated readback of the published
    /// encrypted tree. The caller supplies a live authority gate for each mark.
    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    pub(crate) fn retire_protected_originals(
        &self,
        path: &str,
        inventory: &Inventory,
        current: &dyn Fn() -> bool,
        mut mark: impl FnMut(&File) -> Result<(), Error>,
    ) -> Result<(), Error> {
        if !valid_source_path(path) {
            return Err(Error::UnsupportedSource);
        }
        let (handles, _ancestors) = self.as_operator(|| {
            let ancestors = pin_fixed_ancestors(std::path::Path::new(path)).map_err(Error::Io)?;
            let mut scanner = Scanner {
                remaining: inventory.entry_count(),
                current,
                buffer: Zeroizing::new(vec![0; 64 * 1024]),
                report: None,
                blockers: None,
            };
            let mut handles = Vec::new();
            scanner.pin_retirement(path, inventory.root(), &mut handles)?;
            Ok((handles, ancestors))
        })?;
        // Children must release their delete handles before the parent can be
        // marked. An unexpected new entry causes a nonempty-directory error.
        for (handle, access) in handles.into_iter().rev() {
            if !current() {
                return Err(Error::Cancelled);
            }
            // Compare in the identity that captured the digest: the rendered
            // descriptor differs between the operator and the service account.
            self.as_operator(|| ensure_access(&handle, access, "retire-mark-access"))?;
            mark(&handle)?;
        }
        Ok(())
    }

    /// Rename what is at `path`, as the operator and without reading it. A
    /// link is renamed, not followed.
    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    pub(crate) fn set_folder_aside(&self, path: &str) -> Result<(), Error> {
        if !valid_source_path(path) {
            return Err(Error::UnsupportedSource);
        }
        self.as_operator(|| {
            for aside in vault_protocol::broker::protected_session::found_while_locked(path) {
                match std::fs::symlink_metadata(&aside) {
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {
                        return std::fs::rename(path, aside).map_err(Error::Io);
                    }
                    Err(error) => return Err(Error::Io(error)),
                    Ok(_) => {}
                }
            }
            Err(Error::Io(io::ErrorKind::AlreadyExists.into()))
        })
    }

    pub(crate) fn review_folder_inventory(
        &self,
        path: &str,
        current: impl Fn() -> bool,
        permissions: bool,
        summarize_blockers: bool,
    ) -> Result<(Inventory, Option<String>), Error> {
        let mut report = permissions.then(|| PermissionReport {
            root: path,
            body: String::from("Entry\tKind\tWindows security descriptor (SDDL)\n"),
        });
        let mut counts = BlockerCounts::default();
        let inventory = match self.scan_inventory(
            path,
            current,
            report.as_mut(),
            summarize_blockers.then_some(&mut counts),
        ) {
            Ok(inventory) => inventory,
            Err(error) if summarize_blockers => {
                let Some(blocker) = error.inventory_blocker() else {
                    return Err(error);
                };
                counts.record(blocker);
                return Err(Error::InventoryBlocked(counts));
            }
            Err(error) => return Err(error),
        };
        if counts.iter().next().is_some() {
            return Err(Error::InventoryBlocked(counts));
        }
        Ok((inventory, report.map(|report| report.body)))
    }

    fn scan_inventory(
        &self,
        path: &str,
        current: impl Fn() -> bool,
        report: Option<&mut PermissionReport<'_>>,
        blockers: Option<&mut BlockerCounts>,
    ) -> Result<Inventory, Error> {
        if !valid_source_path(path) {
            return Err(Error::UnsupportedSource);
        }
        self.as_operator(|| {
            let mut scanner = Scanner {
                remaining: MAX_INVENTORY_ENTRIES,
                current: &current,
                buffer: Zeroizing::new(vec![0; 64 * 1024]),
                report,
                blockers,
            };
            scanner.check_current()?;
            let _ancestors = pin_ancestors(path)?;
            let source = open_scan_entry(path)?;
            let before = information(&source)?;
            if before.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY == 0 {
                return Err(Error::UnsupportedSource);
            }
            let root = scanner.scan_folder(path, source, before, 0)?;
            scanner.check_current()?;
            Inventory::new(root).map_err(Error::Inventory)
        })
    }
}

impl Error {
    pub(crate) fn inventory_blocker(&self) -> Option<Blocker> {
        use migration::Error as InventoryError;

        Some(match self {
            Self::Io(error) => match error.raw_os_error().map(|code| code as u32) {
                Some(ERROR_LOCK_VIOLATION | ERROR_SHARING_VIOLATION) => Blocker::InUse,
                _ if error.kind() == io::ErrorKind::PermissionDenied => Blocker::AccessDenied,
                _ if matches!(
                    error.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::UnexpectedEof
                ) =>
                {
                    Blocker::Changed
                }
                _ => return None,
            },
            Self::SourceLink => Blocker::Link,
            Self::SourceOffline => Blocker::Offline,
            Self::SparseSource => Blocker::Sparse,
            Self::AlternateStreams => Blocker::AlternateStreams,
            Self::CaseSensitiveDirectory => Blocker::CaseSensitive,
            Self::ChangedDuringScan(_) => Blocker::Changed,
            Self::Inventory(InventoryError::DuplicateIdentity) => Blocker::Link,
            Self::Inventory(InventoryError::LimitExceeded) => Blocker::InventoryLimit,
            Self::Inventory(_) | Self::UnsupportedSource => Blocker::Unsupported,
            Self::ReportTooLarge => Blocker::ReportLimit,
            _ => return None,
        })
    }
}

struct MigrationSource<'a> {
    operator: &'a LaunchIdentity,
    path: &'a str,
}

impl FolderSource for MigrationSource<'_> {
    type Error = Error;
    type Reader = File;

    fn last_write_time(&self, file: &File) -> Option<LastWriteTime> {
        let time = information(file).ok()?.ftLastWriteTime;
        LastWriteTime::from_ticks(
            u64::from(time.dwHighDateTime) << 32 | u64::from(time.dwLowDateTime),
        )
    }

    fn open_file(&self, file: FileSource<'_>) -> Result<File, Error> {
        self.operator.as_operator(|| {
            let mut pinned = pin_ancestors(self.path)?;
            let mut path = self.path.to_owned();
            pinned.push(open_expected_directory(
                &path,
                file.root,
                file.root_access_digest,
            )?);
            for directory in file.directories {
                path.push('\\');
                path.push_str(directory.name.as_str());
                pinned.push(open_expected_directory(
                    &path,
                    directory.identity,
                    directory.access_digest,
                )?);
            }
            path.push('\\');
            path.push_str(file.name.as_str());
            let source = open_scan_entry(&path)?;
            let info = information(&source)?;
            check_regular_file(&info)?;
            check_streams(&source, false)?;
            if source_identity(&source)? != file.identity {
                return Err(Error::ChangedDuringScan("stage-file-identity"));
            }
            if length(&info) != file.length {
                return Err(Error::LengthMismatch);
            }
            ensure_access(&source, file.access_digest, "stage-file-access")?;
            Ok(source)
        })
    }

    fn rescan(&self, current: &dyn Fn() -> bool) -> Result<Inventory, Error> {
        self.operator.inventory_folder(self.path, current)
    }
}

fn open_expected_directory(
    path: &str,
    identity: SourceIdentity,
    access_digest: Option<[u8; 32]>,
) -> Result<File, Error> {
    let directory = open_scan_entry(path)?;
    if information(&directory)?.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY == 0
        || source_identity(&directory)? != identity
    {
        return Err(Error::ChangedDuringScan("stage-directory-identity"));
    }
    check_case_sensitivity(&directory)?;
    check_streams(&directory, true)?;
    ensure_access(&directory, access_digest, "stage-directory-access")?;
    Ok(directory)
}

struct Scanner<'a, 'path> {
    remaining: usize,
    current: &'a dyn Fn() -> bool,
    buffer: Zeroizing<Vec<u8>>,
    report: Option<&'a mut PermissionReport<'path>>,
    blockers: Option<&'a mut BlockerCounts>,
}

struct PermissionReport<'a> {
    root: &'a str,
    body: String,
}

impl Scanner<'_, '_> {
    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    fn pin_retirement(
        &mut self,
        path: &str,
        folder: &Folder,
        handles: &mut Vec<(File, Option<[u8; 32]>)>,
    ) -> Result<(), Error> {
        self.check_current()?;
        let directory = open_for_retirement(path)?;
        if information(&directory)?.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY == 0
            || source_identity(&directory)? != folder.identity
        {
            return Err(Error::ChangedDuringScan("retire-directory-identity"));
        }
        check_case_sensitivity(&directory)?;
        check_streams(&directory, true)?;
        ensure_access(&directory, folder.access_digest, "retire-directory-access")?;
        handles.push((directory, folder.access_digest));
        for entry in &folder.entries {
            self.check_current()?;
            self.remaining = self
                .remaining
                .checked_sub(1)
                .ok_or(Error::ChangedDuringScan("retire-count"))?;
            let path = Zeroizing::new(format!("{path}\\{}", entry.name.as_str()));
            match &entry.item {
                Item::Folder(child) => self.pin_retirement(&path, child, handles)?,
                Item::File {
                    identity,
                    access_digest,
                    length,
                    sha256,
                } => {
                    let handle = open_for_retirement(&path)?;
                    let observed = self.scan_file(
                        &path,
                        handle.try_clone().map_err(Error::Io)?,
                        information(&handle)?,
                    )?;
                    if !matches!(observed, Item::File {
                        identity: found, access_digest: access, length: size, sha256: digest,
                    } if found == *identity && access == *access_digest && size == *length && digest == *sha256)
                    {
                        return Err(Error::ChangedDuringScan("retire-file"));
                    }
                    handles.push((handle, *access_digest));
                }
            }
        }
        Ok(())
    }

    fn scan_folder(
        &mut self,
        path: &str,
        handle: File,
        before: BY_HANDLE_FILE_INFORMATION,
        depth: usize,
    ) -> Result<Folder, Error> {
        if depth > MAX_DIRECTORY_DEPTH {
            return Err(Error::Inventory(migration::Error::LimitExceeded));
        }
        check_case_sensitivity(&handle)?;
        check_streams(&handle, true)?;
        let identity = source_identity(&handle)?;
        let access_digest = Some(self.capture_access(path, &handle, "directory")?);
        let mut entries = Vec::new();
        for (index, entry) in fs::read_dir(format!(r"\\?\{path}"))
            .map_err(Error::Io)?
            .enumerate()
        {
            self.check_current()?;
            if self.remaining == 0 || index == MAX_ENTRIES {
                return Err(Error::Inventory(migration::Error::LimitExceeded));
            }
            self.remaining -= 1;
            match self.scan_child(path, entry.map_err(Error::Io)?, depth) {
                Ok(entry) => entries.push(entry),
                Err(error) => {
                    let Some(counts) = self.blockers.as_deref_mut() else {
                        return Err(error);
                    };
                    match error.inventory_blocker() {
                        // These errors stop the scan at its current bound.
                        None | Some(Blocker::ReportLimit | Blocker::InventoryLimit) => {
                            return Err(error);
                        }
                        Some(blocker) => counts.record(blocker),
                    }
                }
            }
        }
        ensure_unchanged(&handle, &before, "scan-directory")?;
        ensure_access(&handle, access_digest, "scan-directory-access")?;
        Ok(Folder {
            identity,
            access_digest,
            entries,
        })
    }

    fn scan_child(
        &mut self,
        path: &str,
        entry: fs::DirEntry,
        depth: usize,
    ) -> Result<Entry, Error> {
        let label = entry
            .file_name()
            .into_string()
            .map_err(|_| Error::UnsupportedSource)?;
        validate_label(&label).map_err(|_| Error::UnsupportedSource)?;
        let name = Name::new(&label).map_err(|_| Error::UnsupportedSource)?;
        // A mounted folder refuses names such as `aux.xlsx` and files below the
        // last directory level, so refuse them while the originals still exist.
        if !valid_windows_file_name(&label) {
            return Err(Error::UnsupportedSource);
        }
        if depth >= MAX_DIRECTORY_DEPTH {
            return Err(Error::Inventory(migration::Error::LimitExceeded));
        }
        let child = format!(r"{path}\{label}");
        let opened = open_scan_entry(&child)?;
        let info = information(&opened)?;
        let item = if info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0 {
            Item::Folder(self.scan_folder(&child, opened, info, depth + 1)?)
        } else {
            self.scan_file(&child, opened, info)?
        };
        Ok(Entry { name, item })
    }

    fn scan_file(
        &mut self,
        path: &str,
        mut file: File,
        before: BY_HANDLE_FILE_INFORMATION,
    ) -> Result<Item, Error> {
        let size = length(&before);
        check_regular_file(&before)?;
        if size > MAX_OBJECT_BYTES {
            return Err(Error::Inventory(migration::Error::LimitExceeded));
        }
        check_streams(&file, false)?;
        let identity = source_identity(&file)?;
        let access_digest = Some(self.capture_access(path, &file, "file")?);
        let mut digest = Sha256::new();
        let mut remaining = size;
        while remaining != 0 {
            self.check_current()?;
            let count = remaining.min(self.buffer.len() as u64) as usize;
            file.read_exact(&mut self.buffer[..count])
                .map_err(Error::Io)?;
            digest.update(&self.buffer[..count]);
            remaining -= count as u64;
        }
        ensure_unchanged(&file, &before, "scan-file")?;
        ensure_access(&file, access_digest, "scan-file-access")?;
        Ok(Item::File {
            identity,
            access_digest,
            length: size,
            sha256: digest.finalize().into(),
        })
    }

    /// Scans run as the operator; the live authority check must not.
    fn check_current(&self) -> Result<(), Error> {
        if !crate::ipc::windows::outside_impersonation(|| (self.current)())
            .map_err(Error::Native)?
        {
            return Err(Error::Cancelled);
        }
        Ok(())
    }

    fn capture_access(&mut self, path: &str, file: &File, kind: &str) -> Result<[u8; 32], Error> {
        let descriptor = source_access_descriptor(file.as_handle()).map_err(Error::Io)?;
        if let Some(report) = &mut self.report {
            let relative = path
                .strip_prefix(report.root)
                .ok_or(Error::UnsupportedSource)?;
            let name = if relative.is_empty() {
                "."
            } else {
                relative
                    .strip_prefix('\\')
                    .ok_or(Error::UnsupportedSource)?
            };
            let value = descriptor.strip_suffix(&[0]).unwrap_or(&descriptor);
            let value = String::from_utf16(value).map_err(|_| Error::UnsupportedSource)?;
            let row = format!(
                "{}\t{kind}\t{}\n",
                name.escape_debug(),
                value.escape_debug()
            );
            if report.body.len() + row.len() > vault_protocol::broker::inventory::MAX_REPORT_BYTES {
                return Err(Error::ReportTooLarge);
            }
            report
                .body
                .write_str(&row)
                .expect("writing to a String cannot fail");
        }
        Ok(access_descriptor_digest(&descriptor))
    }
}

fn ensure_access(
    file: &File,
    expected: Option<[u8; 32]>,
    check: &'static str,
) -> Result<(), Error> {
    if Some(source_access_digest(file.as_handle()).map_err(Error::Io)?) != expected {
        return Err(Error::ChangedDuringScan(check));
    }
    Ok(())
}

fn check_regular_file(info: &BY_HANDLE_FILE_INFORMATION) -> Result<(), Error> {
    if info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0 {
        return Err(Error::UnsupportedSource);
    }
    if info.nNumberOfLinks != 1 {
        return Err(Error::SourceLink);
    }
    if info.dwFileAttributes & FILE_ATTRIBUTE_SPARSE_FILE != 0 {
        return Err(Error::SparseSource);
    }
    Ok(())
}

fn open_scan_entry(path: &str) -> Result<File, Error> {
    if !valid_source_path(path) {
        return Err(Error::UnsupportedSource);
    }
    OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(format!(r"\\?\{path}"))
        .map_err(Error::Io)
}

#[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
fn open_for_retirement(path: &str) -> Result<File, Error> {
    if !valid_source_path(path) {
        return Err(Error::UnsupportedSource);
    }
    OpenOptions::new()
        .access_mode(GENERIC_READ | DELETE)
        .share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(format!(r"\\?\{path}"))
        .map_err(Error::Io)
}

fn ensure_unchanged(
    file: &File,
    before: &BY_HANDLE_FILE_INFORMATION,
    check: &'static str,
) -> Result<(), Error> {
    let after = information(file)?;
    let stamp = |info: &BY_HANDLE_FILE_INFORMATION| {
        (
            info.dwFileAttributes,
            info.nNumberOfLinks,
            length(info),
            info.ftLastWriteTime.dwHighDateTime,
            info.ftLastWriteTime.dwLowDateTime,
        )
    };
    if stamp(&after) != stamp(before) {
        return Err(Error::ChangedDuringScan(check));
    }
    Ok(())
}

fn source_identity(file: &File) -> Result<SourceIdentity, Error> {
    let mut info = FILE_ID_INFO::default();
    // SAFETY: the open handle and correctly sized output live through the call.
    if unsafe {
        GetFileInformationByHandleEx(
            file.as_raw_handle(),
            FileIdInfo,
            (&mut info as *mut FILE_ID_INFO).cast(),
            size_of_val(&info) as u32,
        )
    } == 0
    {
        return Err(Error::Io(io::Error::last_os_error()));
    }
    Ok(SourceIdentity {
        volume: info.VolumeSerialNumber,
        file: info.FileId.Identifier,
    })
}

fn check_case_sensitivity(file: &File) -> Result<(), Error> {
    let mut info = FILE_CASE_SENSITIVE_INFO::default();
    // SAFETY: the live directory handle and sized output remain available.
    if unsafe {
        GetFileInformationByHandleEx(
            file.as_raw_handle(),
            FileCaseSensitiveInfo,
            (&mut info as *mut FILE_CASE_SENSITIVE_INFO).cast(),
            size_of_val(&info) as u32,
        )
    } == 0
    {
        return Err(Error::Io(io::Error::last_os_error()));
    }
    if info.Flags != 0 {
        return Err(Error::CaseSensitiveDirectory);
    }
    Ok(())
}

pub(super) fn check_streams(file: &File, directory: bool) -> Result<(), Error> {
    let mut aligned = [0u64; 128];
    // SAFETY: the handle is live and the aligned buffer has the stated capacity.
    if unsafe {
        GetFileInformationByHandleEx(
            file.as_raw_handle(),
            FileStreamInfo,
            aligned.as_mut_ptr().cast(),
            size_of_val(&aligned) as u32,
        )
    } == 0
    {
        let error = io::Error::last_os_error();
        if directory && error.raw_os_error() == Some(ERROR_HANDLE_EOF as i32) {
            return Ok(());
        }
        return Err(Error::Io(error));
    }
    // SAFETY: this byte slice borrows the fully initialized writable buffer.
    let bytes =
        unsafe { std::slice::from_raw_parts(aligned.as_ptr().cast::<u8>(), size_of_val(&aligned)) };
    let first = offset_of!(FILE_STREAM_INFO, StreamName);
    const DEFAULT_STREAM: [u8; 14] = [
        b':', 0, b':', 0, b'$', 0, b'D', 0, b'A', 0, b'T', 0, b'A', 0,
    ];
    let next = u32::from_le_bytes(bytes[..4].try_into().unwrap());
    let length = u32::from_le_bytes(bytes[4..8].try_into().unwrap()) as usize;
    if next == 0
        && ((directory && length == 0)
            || (length == DEFAULT_STREAM.len() && bytes[first..first + length] == DEFAULT_STREAM))
    {
        return Ok(());
    }
    Err(Error::AlternateStreams)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scan_counts_locked_and_streamed_files_without_treating_them_as_ready() {
        let suffix = crate::documents::fresh_id().unwrap();
        let root = std::env::temp_dir().join(format!(
            "Mexasafe-Blocked-{:032x}",
            u128::from_be_bytes(suffix)
        ));
        fs::create_dir(&root).unwrap();
        struct Cleanup(std::path::PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let _cleanup = Cleanup(root.clone());

        let lock_path = root.join("locked.txt");
        fs::write(&lock_path, b"fixture").unwrap();
        let _lock = OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(lock_path)
            .unwrap();
        fs::write(root.join("streamed.txt"), b"fixture").unwrap();
        fs::write(root.join("streamed.txt:fixture"), b"additional stream").unwrap();
        fs::write(root.join("extensionless"), b"ready").unwrap();
        // Windows 11 allows this name, but a mounted folder could not open it.
        fs::write(format!(r"\\?\{}\aux.xlsx", root.display()), b"reserved").unwrap();

        let path = root.to_str().unwrap();
        let handle = open_scan_entry(path).unwrap();
        let info = information(&handle).unwrap();
        let mut counts = BlockerCounts::default();
        let mut scanner = Scanner {
            remaining: MAX_INVENTORY_ENTRIES,
            current: &|| true,
            buffer: Zeroizing::new(vec![0; 64 * 1024]),
            report: None,
            blockers: Some(&mut counts),
        };
        let folder = scanner.scan_folder(path, handle, info, 0).unwrap();
        assert_eq!(folder.entries.len(), 1);
        assert_eq!(folder.entries[0].name.as_str(), "extensionless");
        assert_eq!(
            counts.iter().collect::<Vec<_>>(),
            [
                (Blocker::InUse, 1),
                (Blocker::AlternateStreams, 1),
                (Blocker::Unsupported, 1)
            ]
        );
    }
}
