//! One-shot reply publication without a synchronous kernel send under authority.

use std::{
    cell::UnsafeCell,
    io,
    mem::size_of,
    os::windows::io::{AsHandle, AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle},
    ptr::{self, NonNull},
    slice,
    sync::atomic::{AtomicU32, Ordering},
};

use windows_sys::Win32::{
    Foundation::INVALID_HANDLE_VALUE,
    System::Memory::{
        CreateFileMappingW, FILE_MAP_WRITE, MEMORY_MAPPED_VIEW_ADDRESS, MapViewOfFile,
        PAGE_READWRITE, SECTION_ALL_ACCESS, UnmapViewOfFile, VirtualLock, VirtualUnlock,
    },
};
use zeroize::Zeroize;

use super::{
    Coordinator, Origin, WindowsWorkspace,
    frames::{FrameError, MAX_REPLY_BYTES, request_binding},
};
use crate::{
    ipc::windows::{self, service_user_sid},
    windows_security::Descriptor,
};

const WAITING: u32 = 0;
const WRITING: u32 = 1;
const READY: u32 = 2;
const CONSUMED: u32 = 4;
const CANCELED: u32 = 5;
const SLOT_VERSION: u32 = 1;
const FRAME_HEADER: usize = 32;

#[repr(C)]
struct Header {
    state: AtomicU32,
    length: UnsafeCell<u32>,
    request: [u8; 16],
    version: u32,
    reserved: u32,
}

const _: () = assert!(size_of::<Header>() == 32);
pub(super) const MAPPING_BYTES: usize = size_of::<Header>() + MAX_REPLY_BYTES;

/// The provider gives the unnamed mapping to its verified kernel peer for
/// this request. The native peer must follow the state and wipe contract.
pub struct ReplySlot {
    mapping: OwnedHandle,
    view: NonNull<Header>,
    request: [u8; 16],
}

impl ReplySlot {
    /// Allocate and lock the reply pages before dispatching the operation.
    /// Decrypted data never goes through a named section.
    pub fn create(request: [u8; 16]) -> io::Result<Self> {
        if request == [0; 16] {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let owner = service_user_sid().map_err(|error| match error {
            windows::Error::Windows(error) => error,
            _ => io::ErrorKind::PermissionDenied.into(),
        })?;
        let descriptor = Descriptor::service_owned(&owner, SECTION_ALL_ACCESS)?;
        let attributes = descriptor.attributes();
        // SAFETY: the descriptor stays live. The null name creates a fresh
        // pagefile-backed section with a non-inheritable handle.
        let handle = unsafe {
            CreateFileMappingW(
                INVALID_HANDLE_VALUE,
                &attributes,
                PAGE_READWRITE,
                0,
                MAPPING_BYTES as u32,
                ptr::null(),
            )
        };
        if handle.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: successful creation returned a uniquely owned handle.
        let mapping = unsafe { OwnedHandle::from_raw_handle(handle) };
        if !descriptor.matches_kernel_object(mapping.as_handle())? {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        // SAFETY: the unnamed section has exactly MAPPING_BYTES of capacity.
        let mapped =
            unsafe { MapViewOfFile(mapping.as_raw_handle(), FILE_MAP_WRITE, 0, 0, MAPPING_BYTES) };
        let view: NonNull<Header> =
            NonNull::new(mapped.Value.cast()).ok_or_else(io::Error::last_os_error)?;
        // SAFETY: Windows returned a valid writable, page-aligned mapping.
        if unsafe { VirtualLock(mapped.Value, MAPPING_BYTES) } == 0 {
            let error = io::Error::last_os_error();
            // SAFETY: this view has no remaining owners or borrowers.
            unsafe { UnmapViewOfFile(mapped) };
            return Err(error);
        }
        // SAFETY: the fresh, private view has room for the aligned header.
        // No peer has the mapping yet.
        unsafe {
            view.as_ptr().write(Header {
                state: AtomicU32::new(WAITING),
                length: UnsafeCell::new(0),
                request,
                version: SLOT_VERSION,
                reserved: 0,
            });
        }
        Ok(Self {
            mapping,
            view,
            request,
        })
    }

    /// Pass this borrowed mapping capability only to the trusted kernel peer.
    pub fn mapping_handle(&self) -> BorrowedHandle<'_> {
        self.mapping.as_handle()
    }

    pub fn consumed(&self) -> bool {
        self.header().state.load(Ordering::Acquire) == CONSUMED
    }

    pub(super) fn canceled(&self) -> bool {
        self.header().state.load(Ordering::Acquire) == CANCELED
    }

    fn header(&self) -> &Header {
        // SAFETY: the header stays mapped. The peer treats the request and
        // version as immutable and accesses the state atomically.
        unsafe { self.view.as_ref() }
    }

    fn data(&self) -> *mut u8 {
        // SAFETY: the reply area immediately follows this initialized header
        // and lies entirely within the mapped view.
        unsafe { self.view.as_ptr().add(1).cast() }
    }

    fn check_waiting(&self, request: &[u8]) -> io::Result<()> {
        if request != self.request {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        if self.header().state.load(Ordering::Acquire) != WAITING {
            return Err(io::ErrorKind::ResourceBusy.into());
        }
        Ok(())
    }

    fn publish(&self, reply: &[u8]) -> io::Result<()> {
        if !(FRAME_HEADER..=MAX_REPLY_BYTES).contains(&reply.len()) || &reply[..4] != b"MXFR" {
            return Err(io::ErrorKind::InvalidData.into());
        }
        self.check_waiting(&reply[8..24])?;
        let state = &self.header().state;
        state
            .compare_exchange(WAITING, WRITING, Ordering::AcqRel, Ordering::Acquire)
            .map_err(|_| io::ErrorKind::ResourceBusy)?;
        // SAFETY: the service alone writes the reply area while WRITING. The
        // kernel cannot read that area before atomically claiming READY.
        unsafe {
            ptr::copy_nonoverlapping(reply.as_ptr(), self.data(), reply.len());
            self.header().length.get().write(reply.len() as u32);
        }
        if state
            .compare_exchange(WRITING, READY, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            // SAFETY: a peer canceling WRITING promises never to read this
            // reply. The sole service writer still owns the unpublished bytes.
            unsafe { slice::from_raw_parts_mut(self.data(), reply.len()) }.zeroize();
            return Err(io::ErrorKind::Interrupted.into());
        }
        Ok(())
    }
}

impl Drop for ReplySlot {
    fn drop(&mut self) {
        let state = &self.header().state;
        let _ = state.compare_exchange(WAITING, CANCELED, Ordering::AcqRel, Ordering::Acquire);
        if state
            .compare_exchange(READY, CANCELED, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            // SAFETY: cancel won the race with the kernel's read claim. No
            // peer can read this unpublished reply area.
            unsafe { slice::from_raw_parts_mut(self.data(), MAX_REPLY_BYTES) }.zeroize();
        }
        // A kernel peer already reading the reply owns its own mapped view.
        // It wipes its reply bytes before marking CONSUMED and releasing it.
        let mapped = MEMORY_MAPPED_VIEW_ADDRESS {
            Value: self.view.as_ptr().cast(),
        };
        // SAFETY: the service owns this locked view and retains no borrows.
        unsafe {
            VirtualUnlock(mapped.Value, MAPPING_BYTES);
            UnmapViewOfFile(mapped);
        }
    }
}

impl WindowsWorkspace {
    pub(super) fn cleanup_to_reply_slot(
        &mut self,
        frame: &[u8],
        slot: &ReplySlot,
    ) -> Result<(), FrameError> {
        let (_, request) = request_binding(frame)?;
        slot.check_waiting(&request).map_err(FrameError::Delivery)?;
        self.dispatch_cleanup_frame(frame, |reply| slot.publish(reply))
    }

    /// Publish directly into the trusted provider's prepared reply slot.
    /// Dispatch never calls a transport API while the coordinator is locked.
    pub(super) fn dispatch_to_reply_slot(
        &mut self,
        authority: &Coordinator,
        origin: Origin<'_>,
        frame: &[u8],
        output: &mut [u8],
        slot: &ReplySlot,
        check_request: &dyn Fn() -> io::Result<()>,
    ) -> Result<(), FrameError> {
        let (_, request) = request_binding(frame)?;
        slot.check_waiting(&request).map_err(FrameError::Delivery)?;
        self.dispatch_frame(authority, origin, frame, output, check_request, |reply| {
            check_request()?;
            slot.publish(reply)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "requires a disposable Windows broker account with enough locked working set"]
    fn pending_reply_slot_publishes_only_its_exact_request_once() {
        let slot = ReplySlot::create([1; 16]).unwrap();
        let mut reply = [0; FRAME_HEADER];
        reply[..4].copy_from_slice(b"MXFR");
        reply[8..24].copy_from_slice(&[2; 16]);
        assert_eq!(
            slot.publish(&reply).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(slot.header().state.load(Ordering::Acquire), WAITING);
        reply[8..24].copy_from_slice(&[1; 16]);
        slot.publish(&reply).unwrap();
        assert_eq!(
            slot.publish(&reply).unwrap_err().kind(),
            io::ErrorKind::ResourceBusy
        );
        assert_eq!(slot.header().state.load(Ordering::Acquire), READY);
        // SAFETY: this fixture alone controls the slot; the publishing call
        // completed and no kernel peer has the mapping.
        assert_eq!(
            unsafe { slice::from_raw_parts(slot.data(), reply.len()) },
            &reply
        );
    }
}
