//! Name-bound, service-owned encrypted staging for an approved folder release.

#![allow(unsafe_code)]

use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Seek, SeekFrom, Write},
    os::windows::{
        fs::{MetadataExt, OpenOptionsExt},
        io::{AsHandle, AsRawHandle, FromRawHandle},
    },
    path::{Path, PathBuf},
    ptr::null,
};

use sha2::{Digest, Sha256};
use vault_core::storage::sqlite;
use windows_sys::Win32::{
    Foundation::{FILETIME, INVALID_HANDLE_VALUE},
    Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, CREATE_NEW, CreateFileW, DecryptFileW, FILE_ADD_SUBDIRECTORY,
        FILE_ALL_ACCESS, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_ENCRYPTED,
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_READ_ATTRIBUTES, FILE_SHARE_READ, FILE_SHARE_WRITE, GetFileInformationByHandle,
        SetFileTime,
    },
};
use zeroize::Zeroizing;

use crate::windows_security::{
    Descriptor, create_service_directory, mark_for_deletion, pin_fixed_ancestors,
    pin_service_directory, rename_relative_no_replace, wide_local_path,
};

use super::{DocumentError, ProtectedStore, StopTree, Target};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct StopStageIdentity {
    pub(crate) volume: u32,
    pub(crate) file: u64,
}

pub(crate) fn stop_stage_path(workspace: &Path, stage: [u8; 16]) -> io::Result<PathBuf> {
    wide_local_path(workspace)?;
    if stage == [0; 16] {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    Ok(workspace.join(format!("folder-return-{:032x}", u128::from_be_bytes(stage))))
}

pub(crate) fn directory_identity(path: &Path) -> io::Result<Option<StopStageIdentity>> {
    match crate::windows_security::pin_directory(path) {
        Ok(directory) => file_identity(&directory).map(Some),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

pub(crate) struct StopDestination {
    directory: File,
    _ancestors: Vec<File>,
}

pub(crate) fn bind_stop_destination(path: &Path) -> io::Result<StopDestination> {
    let ancestors = pin_fixed_ancestors(path)?;
    let parent = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
    let handle = OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES | FILE_ADD_SUBDIRECTORY)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(parent)?;
    let metadata = handle.metadata()?;
    if !metadata.is_dir() || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    if ancestors
        .last()
        .is_some_and(|pinned| file_identity(pinned).ok() != file_identity(&handle).ok())
    {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(StopDestination {
        directory: handle,
        _ancestors: ancestors,
    })
}

impl StopDestination {
    pub(crate) fn require_same_volume(&self, workspace: &Path, owner: &str) -> io::Result<()> {
        let _pin = pin_service_directory(workspace, owner)?;
        let workspace = crate::windows_security::pin_directory(workspace)?;
        if file_identity(&self.directory)?.volume == file_identity(&workspace)?.volume {
            Ok(())
        } else {
            Err(io::ErrorKind::InvalidInput.into())
        }
    }
}

pub(crate) struct EncryptedStopStage {
    path: PathBuf,
    root: File,
    owner: String,
    _ancestors: Vec<File>,
    private: bool,
}

impl EncryptedStopStage {
    pub(crate) fn create(path: PathBuf, owner: String) -> io::Result<Self> {
        let ancestors = pin_fixed_ancestors(&path)?;
        drop(create_service_directory(&path, &owner)?);
        Self::open_private(path, owner, ancestors, None)
    }

    fn open_private(
        path: PathBuf,
        owner: String,
        ancestors: Vec<File>,
        expected: Option<StopStageIdentity>,
    ) -> io::Result<Self> {
        let root = OpenOptions::new()
            .access_mode(FILE_ALL_ACCESS)
            .share_mode(FILE_SHARE_READ)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(&path)?;
        let descriptor = Descriptor::service_directory(&owner, FILE_ALL_ACCESS)?;
        if !descriptor.matches_file(root.as_handle(), FILE_ATTRIBUTE_DIRECTORY)?
            || expected.is_some_and(|identity| file_identity(&root).ok() != Some(identity))
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(Self {
            path,
            root,
            owner,
            _ancestors: ancestors,
            private: true,
        })
    }

    pub(crate) fn identity(&self) -> io::Result<StopStageIdentity> {
        file_identity(&self.root)
    }

    pub(crate) fn stage_tree(
        &self,
        store: &ProtectedStore<'_>,
        review: StopTree,
        current: impl Fn() -> io::Result<()>,
    ) -> Result<(), DocumentError> {
        let convert = |error| DocumentError::from(sqlite::Error::Io(error));
        store.walk_stop_tree(review.head, |relative, target| {
            current().map_err(convert)?;
            let output = self.path.join(relative);
            match target {
                Target::Directory(_) => {
                    create_service_directory(&output, &self.owner).map_err(convert)?;
                }
                Target::File { length, .. } => {
                    let mut file = encrypted_file(&output, &self.owner).map_err(convert)?;
                    let mut digest = Sha256::new();
                    store.read(
                        target,
                        DigestOutput {
                            file: &mut file,
                            digest: &mut digest,
                            current: &current,
                        },
                    )?;
                    file.sync_all().map_err(convert)?;
                    if file.metadata().map_err(convert)?.len() != *length {
                        return Err(DocumentError::ContentMismatch);
                    }
                    file.seek(SeekFrom::Start(0)).map_err(convert)?;
                    let written = read_digest(&mut file, &current).map_err(convert)?;
                    if <[u8; 32]>::from(digest.finalize()) != written {
                        return Err(DocumentError::ContentMismatch);
                    }
                }
            }
            Ok(())
        })?;
        current().map_err(convert)
    }

    /// The caller has stopped WinFsp, checked that the original path is absent,
    /// and will finish publication under the approved release receipt.
    pub(crate) fn publish(
        &mut self,
        destination: &StopDestination,
        original: &Path,
    ) -> io::Result<()> {
        if !self.private || self.identity()?.volume != file_identity(&destination.directory)?.volume
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let leaf = original
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or(io::ErrorKind::InvalidInput)?;
        rename_relative_no_replace(&self.root, &destination.directory, leaf)?;
        self.private = false;
        self.path = original.to_owned();
        Ok(())
    }

    pub(crate) fn make_plaintext(
        &self,
        store: &ProtectedStore<'_>,
        review: StopTree,
        current: impl Fn() -> io::Result<()>,
    ) -> Result<(), DocumentError> {
        let convert = |error| DocumentError::from(sqlite::Error::Io(error));
        if self.private {
            return Err(DocumentError::InvalidLocation);
        }
        store.walk_stop_tree(review.head, |relative, target| {
            current().map_err(convert)?;
            let output = self.path.join(relative);
            let _parents = pin_output_parents(&self.path, relative).map_err(convert)?;
            let metadata = fs::symlink_metadata(&output).map_err(convert)?;
            let attrs = metadata.file_attributes();
            if attrs & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                return Err(DocumentError::InvalidLocation);
            }
            match target {
                Target::Directory(_) if metadata.is_dir() => Ok(()),
                Target::File {
                    length,
                    last_write_time,
                    ..
                } if metadata.is_file() => {
                    if attrs & FILE_ATTRIBUTE_ENCRYPTED != 0 {
                        let sealed = open_output(&output, false).map_err(convert)?;
                        if !Descriptor::service_owned(&self.owner, FILE_ALL_ACCESS)
                            .map_err(convert)?
                            .matches_file(sealed.as_handle(), 0)
                            .map_err(convert)?
                        {
                            return Err(DocumentError::InvalidLocation);
                        }
                        drop(sealed);
                        let wide = wide_local_path(&output).map_err(convert)?;
                        // SAFETY: the root and ancestors are pinned and only the
                        // service can alter entries in this tree before release.
                        if unsafe { DecryptFileW(wide.as_ptr(), 0) } == 0 {
                            return Err(convert(io::Error::last_os_error()));
                        }
                    }
                    let mut file = open_output(&output, false).map_err(convert)?;
                    let metadata = file.metadata().map_err(convert)?;
                    if metadata.len() != *length
                        || metadata.file_attributes() & FILE_ATTRIBUTE_ENCRYPTED != 0
                    {
                        return Err(DocumentError::ContentMismatch);
                    }
                    let mut expected = Sha256::new();
                    store.read(
                        target,
                        HashOutput {
                            digest: &mut expected,
                            current: &current,
                        },
                    )?;
                    if <[u8; 32]>::from(expected.finalize())
                        != read_digest(&mut file, &current).map_err(convert)?
                    {
                        return Err(DocumentError::ContentMismatch);
                    }
                    if let Some(time) = last_write_time {
                        let ticks = time.ticks();
                        let time = FILETIME {
                            dwLowDateTime: ticks as u32,
                            dwHighDateTime: (ticks >> 32) as u32,
                        };
                        // SAFETY: the handle has full access and the time is live.
                        if unsafe {
                            SetFileTime(file.as_raw_handle(), null(), null(), &time)
                        } == 0
                        {
                            return Err(convert(io::Error::last_os_error()));
                        }
                    }
                    file.sync_all().map_err(convert)
                }
                _ => Err(DocumentError::InvalidLocation),
            }
        })
    }

    fn granted_root(&self, recipient: &str) -> io::Result<Descriptor> {
        Descriptor::parse(&format!(
            "O:{}D:P(A;OICI;FA;;;{})(A;OICI;FA;;;{recipient})",
            self.owner, self.owner,
        ))
    }

    /// `grant_owner` changes the root last, so this means that every file was
    /// checked and handed over. The user may have edited them since.
    pub(crate) fn owner_granted(&self, recipient: &str) -> io::Result<bool> {
        self.granted_root(recipient)?
            .matches_file(self.root.as_handle(), FILE_ATTRIBUTE_DIRECTORY)
    }

    pub(crate) fn grant_owner(
        &self,
        store: &ProtectedStore<'_>,
        review: StopTree,
        recipient: &str,
        current: impl Fn() -> io::Result<()>,
    ) -> Result<(), DocumentError> {
        let convert = |error| DocumentError::from(sqlite::Error::Io(error));
        if self.private || self.owner == recipient {
            return Err(DocumentError::InvalidLocation);
        }
        let descriptor = Descriptor::parse(&format!(
            "O:{}D:P(A;;FA;;;{})(A;;FA;;;{recipient})",
            self.owner, self.owner,
        ))
        .map_err(convert)?;
        let mut directories = Vec::new();
        store.walk_stop_tree(review.head, |relative, target| {
            current().map_err(convert)?;
            let path = self.path.join(relative);
            if matches!(target, Target::Directory(_)) {
                directories.push(path);
            } else {
                let _parents = pin_output_parents(&self.path, relative).map_err(convert)?;
                let file = open_output(&path, false).map_err(convert)?;
                descriptor
                    .apply_protected_file_dacl(file.as_handle())
                    .map_err(convert)?;
            }
            Ok(())
        })?;
        for path in directories.into_iter().rev() {
            current().map_err(convert)?;
            let relative = path
                .strip_prefix(&self.path)
                .map_err(|_| DocumentError::InvalidLocation)?;
            let _parents = pin_output_parents(&self.path, relative).map_err(convert)?;
            let directory = open_output(&path, true).map_err(convert)?;
            descriptor
                .apply_protected_file_dacl(directory.as_handle())
                .map_err(convert)?;
        }
        current().map_err(convert)?;
        self.granted_root(recipient)
            .map_err(convert)?
            .apply_protected_file_dacl(self.root.as_handle())
            .map_err(convert)
    }

    pub(crate) fn check_owner_access(
        &self,
        store: &ProtectedStore<'_>,
        review: StopTree,
        operator: &crate::ipc::windows::LaunchIdentity,
        current: impl Fn() -> io::Result<()>,
    ) -> Result<(), DocumentError> {
        let convert = |error| DocumentError::from(sqlite::Error::Io(error));
        if self.private {
            return Err(DocumentError::InvalidLocation);
        }
        // The new DACL must admit the actual unelevated caller. Keep the
        // publication root pinned until the durable policy edit completes.
        operator
            .with_operator(|| {
                drop(open_as_owner(&self.path, true)?);
                Ok::<_, io::Error>(())
            })
            .map_err(|_| DocumentError::InvalidLocation)?
            .map_err(convert)?;
        store.walk_stop_tree(review.head, |relative, target| {
            current().map_err(convert)?;
            let _parents = pin_output_parents(&self.path, relative).map_err(convert)?;
            operator
                .with_operator(|| {
                    let is_directory = matches!(target, Target::Directory(_));
                    let file = open_as_owner(&self.path.join(relative), is_directory)?;
                    if let Target::File { length, .. } = target
                        && file.metadata()?.len() != *length
                    {
                        return Err(io::ErrorKind::InvalidData.into());
                    }
                    Ok(())
                })
                .map_err(|_| DocumentError::InvalidLocation)?
                .map_err(convert)
        })
    }

    pub(crate) fn open_published(
        path: PathBuf,
        owner: String,
        identity: StopStageIdentity,
    ) -> io::Result<Self> {
        let root = open_output(&path, true)?;
        if file_identity(&root)? != identity {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(Self {
            path,
            root,
            owner,
            _ancestors: Vec::new(),
            private: false,
        })
    }

    pub(crate) fn recover_private(
        path: PathBuf,
        owner: String,
        identity: StopStageIdentity,
    ) -> io::Result<()> {
        let ancestors = pin_fixed_ancestors(&path)?;
        let mut stage = match Self::open_private(path, owner, ancestors, Some(identity)) {
            Ok(stage) => stage,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error),
        };
        stage.discard()
    }

    pub(crate) fn recover_reserved(path: PathBuf, owner: String) -> io::Result<()> {
        let ancestors = pin_fixed_ancestors(&path)?;
        let mut stage = match Self::open_private(path, owner, ancestors, None) {
            Ok(stage) => stage,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error),
        };
        // No file bytes can be staged until the directory identity has been recorded.
        stage.private = false;
        if fs::read_dir(&stage.path)?.next().transpose()?.is_some() {
            return Err(io::ErrorKind::InvalidData.into());
        }
        stage.private = true;
        stage.discard()
    }

    pub(crate) fn discard(&mut self) -> io::Result<()> {
        if self.private {
            for entry in fs::read_dir(&self.path)? {
                let entry = entry?;
                if entry.file_type()?.is_dir() {
                    fs::remove_dir_all(entry.path())?;
                } else {
                    fs::remove_file(entry.path())?;
                }
            }
            mark_for_deletion(&self.root)?;
            self.private = false;
        }
        Ok(())
    }
}

impl Drop for EncryptedStopStage {
    fn drop(&mut self) {
        // Leave the durable cleanup receipt in place if Windows refuses deletion.
        let _ = self.discard();
    }
}

fn open_output(path: &Path, directory: bool) -> io::Result<File> {
    let file = OpenOptions::new()
        .access_mode(FILE_ALL_ACCESS)
        .share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    let metadata = file.metadata()?;
    if metadata.is_dir() != directory
        || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || (!directory && file_information(&file)?.nNumberOfLinks != 1)
    {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(file)
}

fn open_as_owner(path: &Path, directory: bool) -> io::Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    let metadata = file.metadata()?;
    if metadata.is_dir() != directory
        || metadata.file_attributes() & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_ENCRYPTED)
            != 0
    {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(file)
}

fn pin_output_parents(root: &Path, relative: &Path) -> io::Result<Vec<File>> {
    let mut path = root.to_owned();
    let mut pins = Vec::new();
    for component in relative
        .parent()
        .ok_or(io::ErrorKind::InvalidInput)?
        .components()
    {
        let std::path::Component::Normal(name) = component else {
            return Err(io::ErrorKind::InvalidInput.into());
        };
        path.push(name);
        pins.push(crate::windows_security::pin_directory(&path)?);
    }
    Ok(pins)
}

struct HashOutput<'a, F> {
    digest: &'a mut Sha256,
    current: &'a F,
}

impl<F: Fn() -> io::Result<()>> Write for HashOutput<'_, F> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        (self.current)()?;
        self.digest.update(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn encrypted_file(path: &Path, owner: &str) -> io::Result<File> {
    let wide = wide_local_path(path)?;
    let descriptor = Descriptor::service_owned(owner, FILE_ALL_ACCESS)?;
    let attributes = descriptor.attributes();
    // SAFETY: the terminated path and non-inheritable descriptor remain live for exclusive creation.
    let raw = unsafe {
        CreateFileW(
            wide.as_ptr(),
            FILE_ALL_ACCESS,
            0,
            &attributes,
            CREATE_NEW,
            FILE_ATTRIBUTE_ENCRYPTED | FILE_FLAG_OPEN_REPARSE_POINT,
            std::ptr::null_mut(),
        )
    };
    if raw == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: creation transferred the unique handle to this new file.
    let file = unsafe { File::from_raw_handle(raw) };
    let flags = file.metadata()?.file_attributes();
    if flags & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_ENCRYPTED)
        != FILE_ATTRIBUTE_ENCRYPTED
        || !descriptor.matches_file(file.as_handle(), 0)?
    {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(file)
}

fn file_identity(file: &File) -> io::Result<StopStageIdentity> {
    let info = file_information(file)?;
    Ok(StopStageIdentity {
        volume: info.dwVolumeSerialNumber,
        file: (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow),
    })
}

fn file_information(file: &File) -> io::Result<BY_HANDLE_FILE_INFORMATION> {
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: the handle is valid for the call and info is writable.
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(info)
}

struct DigestOutput<'a, F> {
    file: &'a mut File,
    digest: &'a mut Sha256,
    current: &'a F,
}

impl<F: Fn() -> io::Result<()>> Write for DigestOutput<'_, F> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        (self.current)()?;
        let written = self.file.write(bytes)?;
        self.digest.update(&bytes[..written]);
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

fn read_digest(file: &mut File, current: impl Fn() -> io::Result<()>) -> io::Result<[u8; 32]> {
    let mut digest = Sha256::new();
    let mut buffer = Zeroizing::new(vec![0; 64 * 1024]);
    loop {
        current()?;
        let read = file.read(&mut buffer)?;
        if read == 0 {
            return Ok(digest.finalize().into());
        }
        digest.update(&buffer[..read]);
    }
}
