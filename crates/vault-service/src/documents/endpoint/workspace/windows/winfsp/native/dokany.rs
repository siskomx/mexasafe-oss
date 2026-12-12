//! Mount the shared encrypted workspace on the signed Dokany pilot provider.

use std::{
    ffi::{OsString, c_void},
    io,
    os::windows::ffi::{OsStrExt, OsStringExt},
    path::{Path, PathBuf},
    ptr::NonNull,
    sync::{Arc, Mutex, Weak},
};

use windows_sys::Win32::{Foundation::HMODULE, System::SystemInformation::GetSystemDirectoryW};

use crate::windows_security::{PinnedApplication, pin_application_image};

use super::{
    CallbackState, NativeCallback, ProviderBindingError, WinFspWorkspace, bind_provider_runtime,
    dokany_callback, null_mut,
};

#[cfg(test)]
pub(super) fn unused_drive() -> std::path::PathBuf {
    // SAFETY: GetLogicalDrives takes no arguments and returns a drive bit mask.
    let drives = unsafe { windows_sys::Win32::Storage::FileSystem::GetLogicalDrives() };
    assert_ne!(drives, 0);
    let letter = (b'R'..=b'W')
        .find(|letter| drives & (1 << (letter - b'A')) == 0)
        .expect("unused VM drive letter");
    std::path::PathBuf::from(format!("{}:\\", char::from(letter)))
}

unsafe extern "C" {
    fn mx_dokany_bind_runtime(module: HMODULE) -> i32;
    fn mx_dokany_available() -> i32;
    fn mx_dokany_start(
        path: *const u16,
        sddl: *const u16,
        volume_serial: u32,
        callback: NativeCallback,
        state: *const c_void,
        debug: i32,
        mount: *mut *mut c_void,
    ) -> i32;
    fn mx_dokany_stop(mount: *mut c_void);
    fn mx_dokany_alive(mount: *mut c_void) -> i32;
}

pub(crate) fn available() -> bool {
    if require_runtime().is_err() {
        return false;
    }
    // SAFETY: the native version check takes no arguments and initializes Dokany once.
    unsafe { mx_dokany_available() != 0 }
}

fn require_runtime() -> io::Result<()> {
    static RUNTIME: Mutex<Option<PinnedApplication>> = Mutex::new(None);
    let mut runtime = RUNTIME
        .lock()
        .map_err(|_| io::Error::other("Dokany runtime initialization interrupted"))?;
    // Only retain a successful bind so a later request can retry an unavailable provider.
    if runtime.is_none() {
        *runtime = Some(load_runtime()?);
    }
    Ok(())
}

fn load_runtime() -> io::Result<PinnedApplication> {
    let mut system = [0u16; 32768];
    // SAFETY: Windows receives the exact size of the writable directory buffer.
    let length = unsafe { GetSystemDirectoryW(system.as_mut_ptr(), system.len() as u32) } as usize;
    if length == 0 {
        return Err(io::Error::last_os_error());
    }
    if length >= system.len() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let path = PathBuf::from(OsString::from_wide(&system[..length])).join("dokan2.dll");
    let pinned = pin_application_image(&path, None)?;
    // SHA-256 of the LEOSAC leaf certificate in the qualified Dokany 2.3.1 runtime.
    const DOKANY_PUBLISHER: [u8; 32] = [
        0x3b, 0xf6, 0x04, 0x6b, 0x2a, 0x3f, 0x46, 0x29, 0x6b, 0xbc, 0x10, 0x69, 0xe1, 0xb8, 0xa6,
        0x81, 0x6f, 0xe9, 0xd2, 0xef, 0xd1, 0x19, 0x00, 0x1f, 0xa9, 0xd8, 0x63, 0x08, 0x98, 0x84,
        0x29, 0xf1,
    ];
    if !pinned.matches_publisher(DOKANY_PUBLISHER)? {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "unapproved Dokany runtime publisher",
        ));
    }
    bind_provider_runtime(&path, mx_dokany_bind_runtime).map_err(|error| match error {
        ProviderBindingError::Load(error) => error,
        ProviderBindingError::InvalidPath | ProviderBindingError::UnexpectedPath => io::Error::new(
            io::ErrorKind::PermissionDenied,
            "unexpected Dokany runtime path",
        ),
        ProviderBindingError::MissingExports => {
            io::Error::new(io::ErrorKind::Unsupported, "missing Dokany runtime exports")
        }
        ProviderBindingError::IncompatibleVersion => io::Error::new(
            io::ErrorKind::Unsupported,
            "incompatible Dokany runtime version",
        ),
    })?;
    Ok(pinned)
}

pub(crate) struct Mount {
    native: NonNull<c_void>,
    pub(super) state: Arc<Mutex<WinFspWorkspace>>,
    _callback: Box<CallbackState>,
}

// SAFETY: the native dispatcher shares only the heap-pinned, mutex-protected state.
// The owner closes and joins the dispatcher before dropping it.
unsafe impl Send for Mount {}

impl Mount {
    pub(crate) fn settlement_state(&self) -> Weak<Mutex<WinFspWorkspace>> {
        Arc::downgrade(&self.state)
    }

    pub(crate) fn settle_collection(
        &self,
        caller: crate::sessions::ExecutionIdentity,
        deadline: std::time::Instant,
    ) -> Result<bool, crate::documents::endpoint::workspace::WorkspaceError> {
        super::settle_collection(&self.state, caller, deadline)
    }
    pub(crate) fn start(
        path: &Path,
        descriptor: &str,
        workspace: WinFspWorkspace,
    ) -> std::io::Result<Self> {
        let path_units = path.as_os_str().encode_wide();
        if !path.is_absolute()
            || path_units.clone().count() >= 260
            || path_units.clone().any(|unit| unit == 0)
            || descriptor.contains('\0')
        {
            return Err(std::io::ErrorKind::InvalidInput.into());
        }
        require_runtime()?;
        let path: Vec<_> = path_units.chain([0]).collect();
        let descriptor: Vec<_> = descriptor.encode_utf16().chain([0]).collect();
        let volume_serial = super::next_volume_serial()?;
        let context = CallbackState::new(workspace);
        let mut native = null_mut();
        // SAFETY: The C transport copies both strings during start. The shared
        // state stays live until DokanCloseHandle joins the native dispatcher.
        let status = unsafe {
            mx_dokany_start(
                path.as_ptr(),
                descriptor.as_ptr(),
                volume_serial,
                dokany_callback,
                (&raw const *context).cast(),
                i32::from(cfg!(test) && std::env::var_os("MEXASAFE_DOKANY_TEST_TRACE").is_some()),
                &mut native,
            )
        };
        if status != 0 {
            return Err(std::io::Error::other(format!(
                "DokanCreateFileSystem failed: {status}"
            )));
        }
        let native = NonNull::new(native).ok_or_else(|| std::io::Error::other("missing mount"))?;
        Ok(Self {
            native,
            state: Arc::clone(&context.workspace),
            _callback: context,
        })
    }

    pub(crate) fn is_alive(&self) -> bool {
        // SAFETY: this borrow keeps the owned instance valid for the query.
        unsafe { mx_dokany_alive(self.native.as_ptr()) != 0 }
    }
}

impl Drop for Mount {
    fn drop(&mut self) {
        // SAFETY: The uniquely owned mount stays live until this call returns.
        unsafe { mx_dokany_stop(self.native.as_ptr()) };
        if let Ok(workspace) = self.state.lock()
            && let Some(diagnostics) = &workspace.diagnostics
        {
            diagnostics.publish_activity("dokany", &workspace);
            if diagnostics.data_reads == 0
                || diagnostics.read_failures != 0
                || diagnostics.app_open_failure.is_some()
            {
                diagnostics.publish_delivery("dokany-delivery", "dokany");
            }
        }
    }
}
