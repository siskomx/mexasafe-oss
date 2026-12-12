//! Pathless, in-process COM streams for approved Windows adapters.

use std::{
    ffi::c_void,
    fs::File,
    io::{self, Read, Seek, SeekFrom, Write},
    slice,
    sync::{Arc, Mutex, MutexGuard},
};

use vault_protocol::{document::edit_buffer::EditBuffer, windows::DocumentReadHandle};
use windows::{
    Win32::{
        Foundation::{
            S_FALSE, S_OK, STG_E_ACCESSDENIED, STG_E_INVALIDFUNCTION, STG_E_INVALIDPOINTER,
            STG_E_MEDIUMFULL, STG_E_READFAULT, STG_E_REVERTED, STG_E_WRITEFAULT,
        },
        System::Com::{
            IAgileObject, IAgileObject_Impl, INoMarshal, INoMarshal_Impl, ISequentialStream_Impl,
            IStream, IStream_Impl, LOCKTYPE, STATFLAG, STATSTG, STGC, STGM_READ, STGM_READWRITE,
            STGTY_STREAM, STREAM_SEEK, STREAM_SEEK_CUR, STREAM_SEEK_END, STREAM_SEEK_SET,
        },
    },
    core::{Error, HRESULT, Ref, Result, implement},
};

/// Give an in-process SDK a bounded view of the broker's read handle.
pub fn open(source: DocumentReadHandle) -> io::Result<IStream> {
    let length = u64::from(source.length);
    if source.file.metadata()?.len() != length {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let backing = Backing::ReadOnly {
        file: source.file,
        length,
    };
    Ok(AdapterStream::new(Arc::new(Mutex::new(backing)), 0).into())
}

/// A private output stream owner. Finishing or dropping it closes every COM
/// cursor that shares its backing store.
pub struct EditOutput {
    backing: Arc<Mutex<Backing>>,
}

impl EditOutput {
    pub fn new(limit: u32) -> io::Result<Self> {
        Ok(Self::from_buffer(EditBuffer::new(u64::from(limit))?))
    }

    /// Open a bounded working copy in an in-process SDK. New cursors start
    /// at the beginning, and the buffer keeps its original capacity.
    pub fn from_buffer(buffer: EditBuffer) -> Self {
        Self {
            backing: Arc::new(Mutex::new(Backing::Writable(buffer))),
        }
    }

    pub fn stream(&self) -> IStream {
        AdapterStream::new(Arc::clone(&self.backing), 0).into()
    }

    /// Freeze the output for submission through the protected save API.
    pub fn finish(self) -> Result<EditBuffer> {
        let mut backing = self
            .backing
            .lock()
            .map_err(|_| Error::from_hresult(STG_E_REVERTED))?;
        let Backing::Writable(buffer) = std::mem::replace(&mut *backing, Backing::Closed) else {
            return Err(Error::from_hresult(STG_E_REVERTED));
        };
        Ok(buffer)
    }
}

impl Drop for EditOutput {
    fn drop(&mut self) {
        let mut backing = self
            .backing
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        *backing = Backing::Closed;
    }
}

enum Backing {
    ReadOnly { file: File, length: u64 },
    Writable(EditBuffer),
    Closed,
}

impl Backing {
    fn length(&self) -> Result<u64> {
        match self {
            Self::ReadOnly { length, .. } => Ok(*length),
            Self::Writable(buffer) => Ok(buffer.len()),
            Self::Closed => Err(Error::from_hresult(STG_E_REVERTED)),
        }
    }

    fn writable(&mut self) -> Result<(&mut EditBuffer, u64)> {
        match self {
            Self::ReadOnly { .. } => Err(Error::from_hresult(STG_E_ACCESSDENIED)),
            Self::Writable(buffer) => {
                let limit = buffer.capacity_limit();
                Ok((buffer, limit))
            }
            Self::Closed => Err(Error::from_hresult(STG_E_REVERTED)),
        }
    }
}

#[implement(IStream, IAgileObject, INoMarshal)]
struct AdapterStream {
    backing: Arc<Mutex<Backing>>,
    position: Mutex<u64>,
}

impl IAgileObject_Impl for AdapterStream_Impl {}
impl INoMarshal_Impl for AdapterStream_Impl {}

impl AdapterStream {
    fn new(backing: Arc<Mutex<Backing>>, position: u64) -> Self {
        Self {
            backing,
            position: Mutex::new(position),
        }
    }

    fn backing(&self) -> Result<MutexGuard<'_, Backing>> {
        self.backing
            .lock()
            .map_err(|_| Error::from_hresult(STG_E_REVERTED))
    }

    fn position(&self) -> Result<MutexGuard<'_, u64>> {
        self.position
            .lock()
            .map_err(|_| Error::from_hresult(STG_E_REVERTED))
    }

    /// The destination must be writable for the number of bytes requested.
    unsafe fn read_at_cursor(&self, output: *mut u8, requested: u32) -> Result<usize> {
        let mut backing = self.backing()?;
        let mut position = self.position()?;
        let count = backing
            .length()?
            .saturating_sub(*position)
            .min(u64::from(requested)) as usize;
        if requested != 0 && output.is_null() {
            return Err(Error::from_hresult(STG_E_INVALIDPOINTER));
        }
        if count != 0 {
            // SAFETY: COM permits uninitialized output storage. The caller
            // provides a writable buffer at least as large as count.
            let data = unsafe {
                output.write_bytes(0, count);
                slice::from_raw_parts_mut(output, count)
            };
            let start = SeekFrom::Start(*position);
            match &mut *backing {
                Backing::ReadOnly { file, .. } => {
                    file.seek(start).and_then(|_| file.read_exact(data))
                }
                Backing::Writable(buffer) => {
                    buffer.seek(start).and_then(|_| buffer.read_exact(data))
                }
                Backing::Closed => return Err(Error::from_hresult(STG_E_REVERTED)),
            }
            .map_err(|_| Error::from_hresult(STG_E_READFAULT))?;
            *position += count as u64;
        }
        Ok(count)
    }

    /// The source must contain the number of initialized bytes requested.
    unsafe fn write_at_cursor(&self, input: *const u8, count: u32) -> Result<()> {
        let mut backing = self.backing()?;
        let (buffer, limit) = backing.writable()?;
        if count == 0 {
            return Ok(());
        }
        if input.is_null() {
            return Err(Error::from_hresult(STG_E_INVALIDPOINTER));
        }
        let mut position = self.position()?;
        let end = position
            .checked_add(u64::from(count))
            .filter(|&end| end <= limit)
            .ok_or_else(|| Error::from_hresult(STG_E_MEDIUMFULL))?;
        // SAFETY: The COM caller supplies count initialized bytes, and the
        // approved output buffer has capacity for the complete write.
        let input = unsafe { slice::from_raw_parts(input, count as usize) };
        buffer
            .seek(SeekFrom::Start(*position))
            .and_then(|_| buffer.write_all(input))
            .map_err(|_| Error::from_hresult(STG_E_WRITEFAULT))?;
        *position = end;
        Ok(())
    }
}

#[allow(non_snake_case, clippy::not_unsafe_ptr_arg_deref)]
impl ISequentialStream_Impl for AdapterStream_Impl {
    fn Read(&self, pv: *mut c_void, cb: u32, reported: *mut u32) -> HRESULT {
        // SAFETY: COM callers supply a writable cb-byte buffer.
        let result = unsafe { self.read_at_cursor(pv.cast(), cb) };
        if !reported.is_null() {
            // SAFETY: COM callers provide a writable optional count slot.
            unsafe { reported.write(result.as_ref().map_or(0, |&read| read as u32)) };
        }
        match result {
            Ok(read) if read == cb as usize => S_OK,
            Ok(_) => S_FALSE,
            Err(error) => error.code(),
        }
    }

    fn Write(&self, input: *const c_void, count: u32, reported: *mut u32) -> HRESULT {
        // SAFETY: COM callers supply count initialized bytes for reading.
        let result = unsafe { self.write_at_cursor(input.cast(), count) };
        if !reported.is_null() {
            // SAFETY: COM callers provide a writable optional count slot.
            unsafe { reported.write(if result.is_ok() { count } else { 0 }) };
        }
        result.into()
    }
}

#[allow(non_snake_case, clippy::not_unsafe_ptr_arg_deref)]
impl IStream_Impl for AdapterStream_Impl {
    fn Seek(&self, offset: i64, origin: STREAM_SEEK, reported: *mut u64) -> Result<()> {
        let backing = self.backing()?;
        let length = backing.length()?;
        let invalid = || Error::from_hresult(STG_E_INVALIDFUNCTION);
        let mut position = self.position()?;
        let base = match origin {
            STREAM_SEEK_SET => 0,
            STREAM_SEEK_CUR => *position,
            STREAM_SEEK_END => length,
            _ => return Err(invalid()),
        };
        let next = base.checked_add_signed(offset).ok_or_else(invalid)?;
        if matches!(&*backing, Backing::Writable(buffer) if next > buffer.capacity_limit()) {
            return Err(invalid());
        }
        *position = next;
        if !reported.is_null() {
            // SAFETY: COM callers provide a writable optional cursor slot.
            unsafe { reported.write(next) };
        }
        Ok(())
    }

    fn SetSize(&self, length: u64) -> Result<()> {
        let mut backing = self.backing()?;
        let (buffer, limit) = backing.writable()?;
        if length > limit {
            return Err(Error::from_hresult(STG_E_MEDIUMFULL));
        }
        buffer
            .set_len(length)
            .map_err(|_| Error::from_hresult(STG_E_WRITEFAULT))
    }

    fn CopyTo(&self, _: Ref<'_, IStream>, _: u64, read: *mut u64, written: *mut u64) -> Result<()> {
        for slot in [read, written] {
            if !slot.is_null() {
                // SAFETY: COM callers provide a writable optional count slot.
                unsafe { slot.write(0) };
            }
        }
        Err(Error::from_hresult(STG_E_ACCESSDENIED))
    }

    fn Commit(&self, _: &STGC) -> Result<()> {
        let mut backing = self.backing()?;
        backing.writable()?;
        Ok(())
    }

    fn Revert(&self) -> Result<()> {
        Err(Error::from_hresult(STG_E_INVALIDFUNCTION))
    }

    fn LockRegion(&self, _: u64, _: u64, _: &LOCKTYPE) -> Result<()> {
        Err(Error::from_hresult(STG_E_INVALIDFUNCTION))
    }

    fn UnlockRegion(&self, _: u64, _: u64, _: u32) -> Result<()> {
        Err(Error::from_hresult(STG_E_INVALIDFUNCTION))
    }

    fn Stat(&self, result: *mut STATSTG, _: &STATFLAG) -> Result<()> {
        if result.is_null() {
            return Err(Error::from_hresult(STG_E_INVALIDPOINTER));
        }
        let backing = self.backing()?;
        let length = backing.length()?;
        let mode = if matches!(&*backing, Backing::Writable(_)) {
            STGM_READWRITE
        } else {
            STGM_READ
        };
        // SAFETY: The caller passed a writable STATSTG.
        unsafe {
            result.write(STATSTG {
                r#type: STGTY_STREAM.0 as u32,
                cbSize: length,
                grfMode: mode,
                ..Default::default()
            })
        };
        Ok(())
    }

    fn Clone(&self) -> Result<IStream> {
        let backing = self.backing()?;
        backing.length()?;
        let position = *self.position()?;
        Ok(AdapterStream::new(Arc::clone(&self.backing), position).into())
    }
}
