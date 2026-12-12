//! Bounded, seekable scratch storage for stream-based app adapters.

use std::{
    io::{self, Read, Seek, SeekFrom, Write},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

use zeroize::{Zeroize, Zeroizing};

use super::{MAX_NAMED_WORKSPACE_STREAM_BYTES, MAX_SAVE_UPLOAD_BYTES};

const PAGE_BYTES: usize = 64 * 1024;
type Page = Zeroizing<Vec<u8>>;

pub(super) struct EditBudget(AtomicU64);

impl EditBudget {
    pub(super) fn new(limit: u64) -> Arc<Self> {
        Arc::new(Self(AtomicU64::new(limit)))
    }
}

struct Reservation {
    budget: Arc<EditBudget>,
    bytes: u64,
}

impl Drop for Reservation {
    fn drop(&mut self) {
        self.budget.0.fetch_add(self.bytes, Ordering::Relaxed);
    }
}

/// Service-owned random-access scratch storage. The caller provides a fresh,
/// private backing and handles any errors whose effects may be partial.
pub trait EditStorage: Send + Sync {
    fn read_exact_at(&self, offset: u64, output: &mut [u8]) -> io::Result<()>;
    fn write_all_at(&mut self, offset: u64, input: &[u8]) -> io::Result<()>;
    fn set_len(&mut self, length: u64) -> io::Result<()>;

    /// Synchronize the private backing's data and file metadata.
    fn sync_staging(&self) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }
}

enum Storage {
    Paged(Vec<Option<Page>>),
    External(Box<dyn EditStorage>),
}

/// Bounded scratch for one adapter, with a cursor independent of the backing.
pub struct EditBuffer {
    storage: Storage,
    position: u64,
    length: u64,
    limit: u64,
    reservation: Option<Reservation>,
}

impl EditBuffer {
    /// Memory-backed scratch. The bound keeps every paged offset within
    /// `usize`, so the `as usize` conversions on paged paths cannot truncate.
    pub fn new(limit: u64) -> io::Result<Self> {
        if limit > u64::from(MAX_SAVE_UPLOAD_BYTES) {
            return Err(io::ErrorKind::FileTooLarge.into());
        }
        let page_count = (limit as usize).div_ceil(PAGE_BYTES);
        let mut pages = Vec::new();
        pages.try_reserve_exact(page_count).map_err(out_of_memory)?;
        pages.resize_with(page_count, || None);
        Ok(Self {
            storage: Storage::Paged(pages),
            position: 0,
            length: 0,
            limit,
            reservation: None,
        })
    }

    pub fn with_storage(limit: u64, mut storage: impl EditStorage + 'static) -> io::Result<Self> {
        if limit > MAX_NAMED_WORKSPACE_STREAM_BYTES {
            return Err(io::ErrorKind::FileTooLarge.into());
        }
        storage.set_len(0)?;
        Ok(Self {
            storage: Storage::External(Box::new(storage)),
            position: 0,
            length: 0,
            limit,
            reservation: None,
        })
    }

    /// Use an already verified, initialized backing as a fixed-length stream.
    pub fn from_initialized_storage(
        length: u64,
        storage: impl EditStorage + 'static,
    ) -> io::Result<Self> {
        if length > MAX_NAMED_WORKSPACE_STREAM_BYTES {
            return Err(io::ErrorKind::FileTooLarge.into());
        }
        Ok(Self {
            storage: Storage::External(Box::new(storage)),
            position: 0,
            length,
            limit: length,
            reservation: None,
        })
    }

    pub(super) fn load_from_reader(
        &mut self,
        length: u64,
        mut source: impl Read,
    ) -> io::Result<()> {
        if length > self.limit {
            return Err(io::ErrorKind::FileTooLarge.into());
        }
        let mut remaining = length;
        let mut chunk = Zeroizing::new(Vec::new());
        let chunk_size = remaining.min(PAGE_BYTES as u64) as usize;
        chunk.try_reserve_exact(chunk_size).map_err(out_of_memory)?;
        chunk.resize(chunk_size, 0);
        while remaining != 0 {
            let count = remaining.min(chunk.len() as u64) as usize;
            source.read_exact(&mut chunk[..count])?;
            self.write_all(&chunk[..count])?;
            remaining -= count as u64;
        }
        let mut extra = Zeroizing::new([0u8; 1]);
        match source.read_exact(&mut extra[..]) {
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => self.rewind(),
            Err(error) => Err(error),
            Ok(()) => Err(io::ErrorKind::InvalidData.into()),
        }
    }

    /// Maximum logical length this buffer can hold.
    pub fn capacity_limit(&self) -> u64 {
        self.limit
    }

    pub(super) fn attach_budget(&mut self, budget: &Arc<EditBudget>) -> io::Result<()> {
        if let Some(reservation) = &self.reservation {
            return if Arc::ptr_eq(&reservation.budget, budget) {
                Ok(())
            } else {
                Err(io::ErrorKind::InvalidInput.into())
            };
        }
        self.reservation = Some(Reservation {
            budget: budget.clone(),
            bytes: 0,
        });
        self.reserve_length(self.length)
    }

    /// Charge growth before backing allocation or writes. Failed I/O and
    /// truncation retain the charge until this backing is discarded.
    pub fn reserve_length(&mut self, length: u64) -> io::Result<()> {
        if length > self.limit {
            return Err(io::ErrorKind::FileTooLarge.into());
        }
        if let Some(reservation) = &mut self.reservation {
            let charged = length
                .div_ceil(PAGE_BYTES as u64)
                .saturating_mul(PAGE_BYTES as u64)
                .min(self.limit);
            let extra = charged.saturating_sub(reservation.bytes);
            reservation
                .budget
                .0
                .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |remaining| {
                    remaining.checked_sub(extra)
                })
                .map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::StorageFull,
                        "workspace staging budget exhausted",
                    )
                })?;
            reservation.bytes += extra;
        }
        Ok(())
    }

    pub fn len(&self) -> u64 {
        self.length
    }

    pub fn is_empty(&self) -> bool {
        self.length == 0
    }

    /// Make the existing private staging data durable without publishing it.
    pub fn sync_staging(&self) -> io::Result<()> {
        match &self.storage {
            Storage::Paged(_) => Err(io::ErrorKind::Unsupported.into()),
            Storage::External(storage) => storage.sync_staging(),
        }
    }

    /// Change the logical length, keeping the stream position unchanged.
    pub fn set_len(&mut self, length: u64) -> io::Result<()> {
        self.reserve_length(length)?;
        if length > self.limit {
            return Err(io::ErrorKind::FileTooLarge.into());
        }
        match &mut self.storage {
            Storage::External(storage) if length != self.length => storage.set_len(length)?,
            Storage::Paged(pages) if length < self.length => {
                let end = length as usize;
                let offset = end % PAGE_BYTES;
                if offset != 0
                    && let Some(page) = &mut pages[end / PAGE_BYTES]
                {
                    page[offset..].zeroize();
                }
                let first_discarded = end.div_ceil(PAGE_BYTES);
                let previous_end = (self.length as usize).div_ceil(PAGE_BYTES);
                for page in &mut pages[first_discarded..previous_end] {
                    *page = None;
                }
            }
            _ => {}
        }
        self.length = length;
        Ok(())
    }

    /// Borrow the complete output from its beginning for protected write-back.
    pub fn reader(&self) -> impl Read + '_ {
        EditReader {
            buffer: self,
            position: 0,
        }
    }

    fn read_at(&self, offset: u64, output: &mut [u8]) -> io::Result<usize> {
        let available = self.length.saturating_sub(offset);
        let count = usize::try_from(available)
            .map_or(output.len(), |available| output.len().min(available));
        if count == 0 {
            return Ok(0);
        }
        let pages = match &self.storage {
            Storage::Paged(pages) => pages,
            Storage::External(storage) => {
                storage.read_exact_at(offset, &mut output[..count])?;
                return Ok(count);
            }
        };
        let mut copied = 0;
        while copied < count {
            let position = offset as usize + copied;
            let index = position / PAGE_BYTES;
            let start = position % PAGE_BYTES;
            let chunk = (PAGE_BYTES - start).min(count - copied);
            let output = &mut output[copied..copied + chunk];
            match &pages[index] {
                Some(page) => output.copy_from_slice(&page[start..start + chunk]),
                None => output.fill(0),
            }
            copied += chunk;
        }
        Ok(count)
    }
}

fn allocate_page(index: usize, limit: u64) -> io::Result<Page> {
    let count = PAGE_BYTES.min(limit as usize - index * PAGE_BYTES);
    let mut page = Vec::new();
    page.try_reserve_exact(count).map_err(out_of_memory)?;
    page.resize(count, 0);
    Ok(Zeroizing::new(page))
}

struct EditReader<'a> {
    buffer: &'a EditBuffer,
    position: u64,
}

impl Read for EditReader<'_> {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        let count = self.buffer.read_at(self.position, output)?;
        self.position += count as u64;
        Ok(count)
    }
}

impl Read for EditBuffer {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        let count = self.read_at(self.position, output)?;
        self.position += count as u64;
        Ok(count)
    }
}

impl Write for EditBuffer {
    fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        if input.is_empty() {
            return Ok(0);
        }
        let start = self.position;
        let end = u64::try_from(input.len())
            .ok()
            .and_then(|count| start.checked_add(count))
            .filter(|&end| end <= self.limit)
            .ok_or(io::ErrorKind::FileTooLarge)?;

        self.reserve_length(end)?;

        match &mut self.storage {
            // Paged limits are bounded by `EditBuffer::new`, so these fit `usize`.
            Storage::Paged(pages) => {
                write_pages(pages, self.limit, start as usize, end as usize, input)?
            }
            Storage::External(storage) => storage.write_all_at(start, input)?,
        }
        self.length = self.length.max(end);
        self.position = end;
        Ok(input.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn write_pages(
    pages: &mut [Option<Page>],
    limit: u64,
    start: usize,
    end: usize,
    input: &[u8],
) -> io::Result<()> {
    // Acquire any new pages before changing existing data. Allocation
    // failure leaves content, length, and position unchanged.
    let first_page = start / PAGE_BYTES;
    let last_page = end.div_ceil(PAGE_BYTES);
    let mut staged = Vec::new();
    for (offset, page) in pages[first_page..last_page].iter().enumerate() {
        if page.is_none() {
            let index = first_page + offset;
            staged.try_reserve(1).map_err(out_of_memory)?;
            staged.push((index, allocate_page(index, limit)?));
        }
    }
    for (index, page) in staged {
        pages[index] = Some(page);
    }

    let mut copied = 0;
    while copied < input.len() {
        let position = start + copied;
        let index = position / PAGE_BYTES;
        let offset = position % PAGE_BYTES;
        let count = (PAGE_BYTES - offset).min(input.len() - copied);
        let page = pages[index].as_mut().expect("page allocated before write");
        page[offset..offset + count].copy_from_slice(&input[copied..copied + count]);
        copied += count;
    }
    Ok(())
}

fn out_of_memory(error: std::collections::TryReserveError) -> io::Error {
    io::Error::new(io::ErrorKind::OutOfMemory, error)
}

impl Seek for EditBuffer {
    fn seek(&mut self, from: SeekFrom) -> io::Result<u64> {
        let position = match from {
            SeekFrom::Start(offset) => i128::from(offset),
            SeekFrom::Current(offset) => i128::from(self.position) + i128::from(offset),
            SeekFrom::End(offset) => i128::from(self.len()) + i128::from(offset),
        };
        if !(0..=i128::from(self.limit)).contains(&position) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        self.position = position as u64;
        Ok(self.position)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collection_budget_precedes_backing_io_and_retains_failed_write_charge() {
        struct FailingStorage;
        impl EditStorage for FailingStorage {
            fn read_exact_at(&self, _: u64, _: &mut [u8]) -> io::Result<()> {
                unreachable!()
            }
            fn write_all_at(&mut self, _: u64, _: &[u8]) -> io::Result<()> {
                Err(io::ErrorKind::Other.into())
            }
            fn set_len(&mut self, _: u64) -> io::Result<()> {
                Ok(())
            }
        }
        let budget = EditBudget::new(PAGE_BYTES as u64);
        let mut failed = EditBuffer::with_storage(PAGE_BYTES as u64, FailingStorage).unwrap();
        failed.attach_budget(&budget).unwrap();
        assert_eq!(
            failed.write_all(b"x").unwrap_err().kind(),
            io::ErrorKind::Other
        );
        assert_eq!(failed.len(), 0);
        let mut next = EditBuffer::new(PAGE_BYTES as u64).unwrap();
        next.attach_budget(&budget).unwrap();
        assert_eq!(
            next.write_all(b"x").unwrap_err().kind(),
            io::ErrorKind::StorageFull
        );
        drop(failed);
        next.write_all(b"x").unwrap();
        assert_eq!(next.len(), 1);
    }

    #[test]
    fn staging_sync_reports_backing_failure_and_rejects_memory_only_storage() {
        use std::sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        };

        struct StorageProbe {
            sync_called: Arc<AtomicBool>,
        }

        impl EditStorage for StorageProbe {
            fn read_exact_at(&self, _: u64, output: &mut [u8]) -> io::Result<()> {
                output.fill(0);
                Ok(())
            }

            fn write_all_at(&mut self, _: u64, _: &[u8]) -> io::Result<()> {
                Ok(())
            }

            fn set_len(&mut self, _: u64) -> io::Result<()> {
                Ok(())
            }

            fn sync_staging(&self) -> io::Result<()> {
                self.sync_called.store(true, Ordering::Relaxed);
                Err(io::ErrorKind::StorageFull.into())
            }
        }

        let memory = EditBuffer::new(8).unwrap();
        assert_eq!(
            memory.sync_staging().unwrap_err().kind(),
            io::ErrorKind::Unsupported
        );
        let sync_called = Arc::new(AtomicBool::new(false));
        let mut external = EditBuffer::with_storage(
            8,
            StorageProbe {
                sync_called: Arc::clone(&sync_called),
            },
        )
        .unwrap();
        external.write_all(b"draft").unwrap();
        assert!(!sync_called.load(Ordering::Relaxed));
        assert_eq!(
            external.sync_staging().unwrap_err().kind(),
            io::ErrorKind::StorageFull
        );
        assert!(sync_called.load(Ordering::Relaxed));
    }

    #[test]
    fn sparse_sections_stay_unallocated_and_truncation_clears_cross_page_data() {
        let mut buffer = EditBuffer::new((3 * PAGE_BYTES) as u64).unwrap();
        buffer.set_len((3 * PAGE_BYTES) as u64).unwrap();
        let populated = |buffer: &EditBuffer| {
            let Storage::Paged(pages) = &buffer.storage else {
                panic!("expected paged storage")
            };
            pages.iter().filter(|page| page.is_some()).count()
        };
        assert_eq!(populated(&buffer), 0);
        let start = (PAGE_BYTES - 1) as u64;
        buffer.seek(SeekFrom::Start(start)).unwrap();
        buffer.write_all(b"abc").unwrap();
        assert_eq!(populated(&buffer), 2);

        {
            let mut bytes = [0; 5];
            let mut reader = buffer.reader();
            io::copy(&mut reader.by_ref().take(start - 1), &mut io::sink()).unwrap();
            reader.read_exact(&mut bytes).unwrap();
            assert_eq!(&bytes, b"\0abc\0");
        }

        buffer.set_len((PAGE_BYTES - 1) as u64).unwrap();
        assert_eq!(populated(&buffer), 1);
        buffer.set_len((PAGE_BYTES + 3) as u64).unwrap();
        assert_eq!(buffer.stream_position().unwrap(), start + 3);
        buffer.seek(SeekFrom::Start(start)).unwrap();
        let mut zeros = [255; 4];
        buffer.read_exact(&mut zeros).unwrap();
        assert_eq!(zeros, [0; 4]);
    }

    #[test]
    fn replaces_bytes_truncates_and_zero_fills_sparse_writes() {
        let mut edit = EditBuffer::new(8).unwrap();
        edit.write_all(b"abcdef").unwrap();
        edit.seek(SeekFrom::Start(1)).unwrap();
        edit.write_all(b"XY").unwrap();
        edit.set_len(4).unwrap();
        assert_eq!(edit.stream_position().unwrap(), 3);
        edit.seek(SeekFrom::End(2)).unwrap();
        edit.write_all(b"z").unwrap();
        let mut bytes = [0; 7];
        edit.reader().read_exact(&mut bytes).unwrap();
        assert_eq!(&bytes, b"aXYd\0\0z");

        // A rejected operation does not advance the position or alter bytes.
        assert_eq!(
            edit.write(b"no").unwrap_err().kind(),
            io::ErrorKind::FileTooLarge
        );
        assert!(edit.set_len(9).is_err());
        assert!(edit.seek(SeekFrom::End(i64::MAX)).is_err());
        assert_eq!(edit.stream_position().unwrap(), 7);
        edit.reader().read_exact(&mut bytes).unwrap();
        assert_eq!(&bytes, b"aXYd\0\0z");
    }

    #[test]
    fn external_storage_addresses_offsets_above_four_gib() {
        use std::collections::BTreeMap;

        #[derive(Default)]
        struct SparseStorage {
            bytes: BTreeMap<u64, u8>,
            furthest: Arc<AtomicU64>,
        }

        impl EditStorage for SparseStorage {
            fn read_exact_at(&self, offset: u64, output: &mut [u8]) -> io::Result<()> {
                for (index, byte) in output.iter_mut().enumerate() {
                    *byte = self
                        .bytes
                        .get(&(offset + index as u64))
                        .copied()
                        .unwrap_or(0);
                }
                Ok(())
            }
            fn write_all_at(&mut self, offset: u64, input: &[u8]) -> io::Result<()> {
                for (index, byte) in input.iter().enumerate() {
                    self.bytes.insert(offset + index as u64, *byte);
                }
                self.furthest.fetch_max(offset, Ordering::Relaxed);
                Ok(())
            }
            fn set_len(&mut self, length: u64) -> io::Result<()> {
                self.furthest.fetch_max(length, Ordering::Relaxed);
                Ok(())
            }
        }

        const OFFSET: u64 = 5 << 30;
        let storage = SparseStorage::default();
        let furthest = Arc::clone(&storage.furthest);
        let mut edit = EditBuffer::with_storage(MAX_NAMED_WORKSPACE_STREAM_BYTES, storage).unwrap();
        edit.seek(SeekFrom::Start(OFFSET)).unwrap();
        edit.write_all(b"tail").unwrap();
        assert_eq!(edit.len(), OFFSET + 4);
        assert_eq!(furthest.load(Ordering::Relaxed), OFFSET);
        let mut tail = [0; 4];
        edit.seek(SeekFrom::Start(OFFSET)).unwrap();
        edit.read_exact(&mut tail).unwrap();
        assert_eq!(&tail, b"tail");
        edit.set_len(OFFSET + 8).unwrap();
        assert_eq!(furthest.load(Ordering::Relaxed), OFFSET + 8);
        assert!(furthest.load(Ordering::Relaxed) > u64::from(u32::MAX));

        assert_eq!(
            EditBuffer::new(u64::from(MAX_SAVE_UPLOAD_BYTES) + 1)
                .err()
                .unwrap()
                .kind(),
            io::ErrorKind::FileTooLarge
        );
    }
}
