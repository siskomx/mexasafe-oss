//! Complete or cancel one overlapped Windows HID report.

use std::{
    cell::Cell,
    io,
    os::windows::io::{AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle},
    ptr::{addr_of_mut, null, null_mut},
    time::{Duration, Instant},
};

use windows_sys::Win32::{
    Foundation::{ERROR_IO_INCOMPLETE, ERROR_IO_PENDING, WAIT_OBJECT_0, WAIT_TIMEOUT},
    Storage::FileSystem::{ReadFile, WriteFile},
    System::{
        IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED},
        Threading::{CreateEventW, WaitForSingleObject},
    },
};
use zeroize::Zeroize;

use crate::auth::presence::ctaphid::REPORT_BYTES;

use super::Error;

const POLL_INTERVAL: Duration = Duration::from_millis(10);
const CANCEL_DRAIN: Duration = Duration::from_millis(500);

pub(super) fn write(
    handle: BorrowedHandle<'_>,
    bytes: &[u8; REPORT_BYTES],
    deadline: Instant,
    removed: impl Fn() -> bool,
) -> Result<(), Error> {
    let operation = Operation::new(handle)?;
    // SAFETY: the transfer has not started and this owns the report.
    unsafe { (*operation.buffers).report.copy_from_slice(bytes) };
    operation.run(Direction::Write, deadline, removed)
}

pub(super) fn read(
    handle: BorrowedHandle<'_>,
    bytes: &mut [u8; REPORT_BYTES],
    deadline: Instant,
    removed: impl Fn() -> bool,
) -> Result<(), Error> {
    let operation = Operation::new(handle)?;
    operation.run(Direction::Read, deadline, removed)?;
    // SAFETY: successful run drained the read and owns the report.
    bytes.copy_from_slice(unsafe { &(*operation.buffers).report });
    Ok(())
}

enum Direction {
    Read,
    Write,
}

struct Operation<'a> {
    handle: BorrowedHandle<'a>,
    completion: OwnedHandle,
    // Owned allocation. Holding it as a raw pointer keeps the pending
    // buffers outside Rust reference reborrows, including during Drop.
    buffers: *mut Buffers,
    pending: Cell<bool>,
}

struct Buffers {
    overlapped: OVERLAPPED,
    report: [u8; REPORT_BYTES],
}

impl<'a> Operation<'a> {
    fn new(handle: BorrowedHandle<'a>) -> Result<Self, Error> {
        // SAFETY: this creates a private, nonsignaled manual-reset event.
        let raw = unsafe { CreateEventW(null(), 1, 0, null()) };
        if raw.is_null() {
            return Err(last_error());
        }
        // SAFETY: Windows transferred ownership of the event handle.
        let completion = unsafe { OwnedHandle::from_raw_handle(raw) };
        Ok(Self {
            handle,
            completion,
            buffers: Box::into_raw(Box::new(Buffers {
                overlapped: OVERLAPPED {
                    hEvent: raw,
                    ..Default::default()
                },
                report: [0; REPORT_BYTES],
            })),
            pending: Cell::new(false),
        })
    }

    fn run(
        &self,
        direction: Direction,
        deadline: Instant,
        removed: impl Fn() -> bool,
    ) -> Result<(), Error> {
        require_current(deadline, &removed)?;
        self.pending.set(true);
        // SAFETY: report and OVERLAPPED occupy stable, writable locations.
        // No Rust references borrow them until Windows completes.
        // Drop is responsible for cancelling and draining unfinished I/O.
        let status = unsafe {
            let handle = self.handle.as_raw_handle();
            let report = addr_of_mut!((*self.buffers).report).cast::<u8>();
            let overlapped = addr_of_mut!((*self.buffers).overlapped);
            match direction {
                Direction::Read => {
                    ReadFile(handle, report, REPORT_BYTES as u32, null_mut(), overlapped)
                }
                Direction::Write => {
                    WriteFile(handle, report, REPORT_BYTES as u32, null_mut(), overlapped)
                }
            }
        };
        if status == 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(ERROR_IO_PENDING as i32) {
                self.pending.set(false);
                return Err(Error::Io(error));
            }
        }
        loop {
            require_current(deadline, &removed)?;
            if let Some(count) = self.completion_result()? {
                require_current(deadline, &removed)?;
                return if count as usize == REPORT_BYTES {
                    Ok(())
                } else {
                    Err(Error::ShortReport)
                };
            }
            let wait = deadline
                .saturating_duration_since(Instant::now())
                .min(POLL_INTERVAL);
            self.wait(wait)?;
        }
    }

    fn completion_result(&self) -> Result<Option<u32>, Error> {
        let mut bytes = 0;
        // SAFETY: the operation and source handle are retained, and Windows
        // reads the completion record without waiting.
        if unsafe {
            GetOverlappedResult(
                self.handle.as_raw_handle(),
                addr_of_mut!((*self.buffers).overlapped),
                &mut bytes,
                0,
            )
        } != 0
        {
            self.pending.set(false);
            return Ok(Some(bytes));
        }
        let error = io::Error::last_os_error();
        if matches!(error.raw_os_error(), Some(code) if code == ERROR_IO_INCOMPLETE as i32 || code == ERROR_IO_PENDING as i32)
        {
            return Ok(None);
        }
        self.pending.set(false);
        Err(Error::Io(error))
    }

    fn wait(&self, timeout: Duration) -> Result<(), Error> {
        // SAFETY: the private event stays live for the wait.
        let status = unsafe {
            WaitForSingleObject(self.completion.as_raw_handle(), timeout.as_millis() as u32)
        };
        match status {
            WAIT_OBJECT_0 | WAIT_TIMEOUT => Ok(()),
            _ => Err(last_error()),
        }
    }
}

impl Drop for Operation<'_> {
    fn drop(&mut self) {
        if self.pending.get() {
            // SAFETY: cancel only this outstanding operation. Cancellation
            // does not grant permission to release its buffers yet.
            unsafe {
                CancelIoEx(
                    self.handle.as_raw_handle(),
                    addr_of_mut!((*self.buffers).overlapped),
                )
            };
            let end = Instant::now() + CANCEL_DRAIN;
            while self.pending.get() {
                let _ = self.completion_result();
                if self.pending.get() {
                    let wait = end.saturating_duration_since(Instant::now());
                    if wait.is_zero() || self.wait(wait.min(POLL_INTERVAL)).is_err() {
                        // A nonresponsive driver still owns these pointers.
                        // Terminate the service instead of unwinding them.
                        std::process::abort();
                    }
                }
            }
        }
        // SAFETY: the operation is complete. Reclaim the original Box and
        // wipe the report before freeing the allocation.
        unsafe { Box::from_raw(self.buffers) }.report.zeroize();
    }
}

pub(super) fn require_current(deadline: Instant, removed: &impl Fn() -> bool) -> Result<(), Error> {
    if removed() {
        return Err(Error::ConnectionEnded);
    }
    if Instant::now() >= deadline {
        return Err(Error::Io(io::ErrorKind::TimedOut.into()));
    }
    Ok(())
}

fn last_error() -> Error {
    Error::Io(io::Error::last_os_error())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs::{self, OpenOptions},
        os::windows::{fs::OpenOptionsExt, io::AsHandle},
    };
    use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OVERLAPPED;

    #[test]
    fn overlapped_transfer_checks_length_and_copies_only_complete_reports() {
        let mut nonce = [0; 16];
        getrandom::fill(&mut nonce).unwrap();
        let path = std::env::temp_dir().join(format!(
            "mexasafe-report-{:032x}",
            u128::from_le_bytes(nonce)
        ));
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .custom_flags(FILE_FLAG_OVERLAPPED)
            .open(&path)
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        let sent = [0x45; REPORT_BYTES];
        let mut received = [0; REPORT_BYTES];
        write(file.as_handle(), &sent, deadline, || false).unwrap();
        read(file.as_handle(), &mut received, deadline, || false).unwrap();
        assert_eq!(received, sent);
        file.set_len(1).unwrap();
        assert!(matches!(
            read(file.as_handle(), &mut received, deadline, || false),
            Err(Error::ShortReport)
        ));
        assert!(matches!(
            read(file.as_handle(), &mut received, deadline, || true),
            Err(Error::ConnectionEnded)
        ));
        drop(file);
        fs::remove_file(path).unwrap();
    }
}
