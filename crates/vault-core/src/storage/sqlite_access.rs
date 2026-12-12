//! Process-local quiescence for collection history retirement.

use std::{
    collections::BTreeMap,
    path::Path,
    sync::{
        Arc, Mutex, MutexGuard, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
};

use super::{envelope::CollectionIdentity, sqlite::Error};

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
struct FileIdentity(u64, u128);

impl FileIdentity {
    #[cfg(unix)]
    fn read(path: &Path) -> Result<Self, Error> {
        use std::os::unix::fs::MetadataExt;

        // Closing a separately opened descriptor could release SQLite's POSIX
        // locks on this inode. A pathname stat does not open a descriptor.
        let metadata = std::fs::metadata(path).map_err(Error::Io)?;
        Ok(Self(metadata.dev(), u128::from(metadata.ino())))
    }

    #[cfg(windows)]
    #[allow(unsafe_code)]
    fn read(path: &Path) -> Result<Self, Error> {
        use std::{fs::File, mem::size_of, os::windows::io::AsRawHandle};
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_ID_INFO, FileIdInfo, GetFileInformationByHandleEx,
        };

        let file = File::open(path).map_err(Error::Io)?;
        let mut info = FILE_ID_INFO::default();
        // SAFETY: The file and correctly sized output buffer remain live.
        if unsafe {
            GetFileInformationByHandleEx(
                file.as_raw_handle().cast(),
                FileIdInfo,
                (&raw mut info).cast(),
                size_of::<FILE_ID_INFO>() as u32,
            )
        } == 0
        {
            return Err(Error::Io(std::io::Error::last_os_error()));
        }
        if info.FileId.Identifier == [0; 16] {
            return Err(Error::Io(std::io::ErrorKind::InvalidData.into()));
        }
        Ok(Self(
            info.VolumeSerialNumber,
            u128::from_le_bytes(info.FileId.Identifier),
        ))
    }
}

struct Entry {
    shared: usize,
    retiring: Arc<AtomicBool>,
}

type Entries = BTreeMap<FileIdentity, Entry>;
static ENTRIES: OnceLock<Mutex<Entries>> = OnceLock::new();

fn entries() -> Result<MutexGuard<'static, Entries>, Error> {
    ENTRIES
        .get_or_init(Mutex::default)
        .lock()
        .map_err(|_| Error::CollectionBusy)
}

pub(super) struct SharedAccess {
    file: FileIdentity,
    retiring: Arc<AtomicBool>,
}

impl SharedAccess {
    pub(super) fn open(path: &Path) -> Result<Self, Error> {
        let file = FileIdentity::read(path)?;
        let mut entries = entries()?;
        let entry = entries.entry(file).or_insert_with(|| Entry {
            shared: 0,
            retiring: Arc::new(AtomicBool::new(false)),
        });
        if entry.retiring.load(Ordering::Relaxed) {
            return Err(Error::CollectionBusy);
        }
        entry.shared = entry.shared.checked_add(1).ok_or(Error::CollectionBusy)?;
        Ok(Self {
            file,
            retiring: Arc::clone(&entry.retiring),
        })
    }

    pub(super) fn require_available(&self) -> Result<(), Error> {
        if self.retiring.load(Ordering::Acquire) {
            return Err(Error::CollectionBusy);
        }
        Ok(())
    }

    pub(super) fn reserve(
        &mut self,
        scope: CollectionIdentity,
    ) -> Result<HistoryRetirementLease, Error> {
        let entries = entries()?;
        let entry = entries.get(&self.file).ok_or(Error::CollectionBusy)?;
        if entry.shared != 1 || entry.retiring.load(Ordering::Relaxed) {
            return Err(Error::CollectionBusy);
        }
        entry.retiring.store(true, Ordering::Release);
        Ok(HistoryRetirementLease {
            file: self.file,
            scope,
        })
    }
}

impl Drop for SharedAccess {
    fn drop(&mut self) {
        if let Ok(mut entries) = entries()
            && let Some(entry) = entries.get_mut(&self.file)
        {
            entry.shared -= 1;
            if entry.shared == 0 && !entry.retiring.load(Ordering::Relaxed) {
                entries.remove(&self.file);
            }
        }
    }
}

/// Exclusive access to open a history retirement connection. While the lease
/// lives the source store is paused and other stores cannot open the file.
pub struct HistoryRetirementLease {
    file: FileIdentity,
    scope: CollectionIdentity,
}

impl HistoryRetirementLease {
    pub(super) fn require_database(
        &self,
        path: &Path,
        scope: CollectionIdentity,
    ) -> Result<(), Error> {
        if scope != self.scope || FileIdentity::read(path)? != self.file {
            return Err(Error::WrongCollection);
        }
        Ok(())
    }
}

impl Drop for HistoryRetirementLease {
    fn drop(&mut self) {
        if let Ok(mut entries) = entries()
            && let Some(entry) = entries.get(&self.file)
        {
            entry.retiring.store(false, Ordering::Release);
            if entry.shared == 0 {
                entries.remove(&self.file);
            }
        }
    }
}
