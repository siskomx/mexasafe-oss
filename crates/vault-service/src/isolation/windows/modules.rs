//! Verify required module mappings in the pinned application process.

use std::{
    io,
    mem::{size_of, size_of_val},
    os::windows::io::{AsRawHandle, OwnedHandle},
    path::{Path, PathBuf},
    ptr::null_mut,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use windows_sys::Win32::{
    Foundation::HMODULE,
    System::ProcessStatus::{K32EnumProcessModulesEx, K32GetMappedFileNameW, LIST_MODULES_ALL},
};

use crate::windows_security::{ApplicationFileIdentity, PinnedApplication, pin_application_image};

const MAX_MODULES: usize = 512;
const MAX_PATH_UNITS: usize = 32_768;
const CHECK_INTERVAL: Duration = Duration::from_millis(250);

#[derive(Clone)]
pub(crate) struct RequiredModule {
    path: PathBuf,
    native_path: Vec<u16>,
    identity: ApplicationFileIdentity,
    monitor: bool,
}

impl RequiredModule {
    pub(crate) fn from_verified_pin(
        path: &Path,
        pin: &PinnedApplication,
        monitor: bool,
    ) -> io::Result<Self> {
        Ok(Self {
            path: path.to_owned(),
            native_path: pin.native_path()?,
            identity: pin.file_identity()?,
            monitor,
        })
    }

    fn matches_current(&self) -> io::Result<bool> {
        let pin = pin_application_image(&self.path, None)?;
        Ok(pin.file_identity()? == self.identity && pin.native_path()? == self.native_path)
    }
}

pub(crate) struct InitialModuleCheck {
    process: OwnedHandle,
    required: Vec<RequiredModule>,
    ready: Arc<AtomicBool>,
}

impl InitialModuleCheck {
    pub(super) fn bind(
        process: OwnedHandle,
        required: Vec<RequiredModule>,
    ) -> (Self, Option<ModuleMonitor>) {
        let ready = Arc::new(AtomicBool::new(false));
        let monitored = required
            .iter()
            .filter(|module| module.monitor)
            .cloned()
            .collect::<Vec<_>>();
        let monitor = (!monitored.is_empty()).then(|| ModuleMonitor {
            required: monitored,
            ready: Arc::clone(&ready),
            next: Instant::now(),
        });
        (
            Self {
                process,
                required,
                ready,
            },
            monitor,
        )
    }

    pub(crate) fn verify(self) -> bool {
        let verified = verify_modules(&self.process, &self.required);
        if verified {
            self.ready.store(true, Ordering::Release);
        }
        verified
    }
}

pub(super) struct ModuleMonitor {
    required: Vec<RequiredModule>,
    ready: Arc<AtomicBool>,
    next: Instant,
}

impl ModuleMonitor {
    pub(super) fn current(&mut self, process: &OwnedHandle) -> bool {
        let now = Instant::now();
        if now < self.next || !self.ready.load(Ordering::Acquire) {
            return true;
        }
        self.next = now + CHECK_INTERVAL;
        verify_modules(process, &self.required)
    }
}

fn verify_modules(process: &OwnedHandle, required: &[RequiredModule]) -> bool {
    let mut modules = [null_mut(); MAX_MODULES];
    let mut used = 0u32;
    let process = process.as_raw_handle();
    // SAFETY: the process is a duplicate owned by the service. The array
    // and output length stay writable through this synchronous call.
    if unsafe {
        K32EnumProcessModulesEx(
            process,
            modules.as_mut_ptr(),
            size_of_val(&modules) as u32,
            &mut used,
            LIST_MODULES_ALL,
        )
    } == 0
    {
        return false;
    }
    let used = used as usize;
    if used == 0 || used > size_of_val(&modules) || used % size_of::<HMODULE>() != 0 {
        return false;
    }

    let mut native = vec![0u16; MAX_PATH_UNITS];
    let mut matched = vec![false; required.len()];
    let mut remaining = required.len();
    for &module in &modules[..used / size_of::<HMODULE>()] {
        if module.is_null() {
            return false;
        }
        // SAFETY: the address is interpreted in the pinned process and is
        // never dereferenced by the service. The path buffer is writable.
        let length = unsafe {
            K32GetMappedFileNameW(process, module, native.as_mut_ptr(), native.len() as u32)
        } as usize;
        if length == 0 || length >= native.len() {
            return false;
        }
        for (module, matched) in required.iter().zip(&mut matched) {
            if !*matched && module.native_path == native[..length] {
                if !matches!(module.matches_current(), Ok(true)) {
                    return false;
                }
                *matched = true;
                remaining -= 1;
            }
        }
        if remaining == 0 {
            return true;
        }
    }
    false
}
