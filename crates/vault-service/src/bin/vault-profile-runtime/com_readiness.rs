use std::{
    ffi::{OsStr, c_void},
    ptr::{null, null_mut},
    thread::sleep,
    time::{Duration, Instant},
};

use windows_sys::{
    Win32::{
        Foundation::{
            CloseHandle, E_ACCESSDENIED, E_INVALIDARG, E_UNEXPECTED, ERROR_TIMEOUT,
            REGDB_E_CLASSNOTREG,
        },
        Security::{GetTokenInformation, TOKEN_QUERY, TokenIsAppContainer},
        System::{
            Com::{
                CLSCTX_LOCAL_SERVER, CLSCTX_NO_CODE_DOWNLOAD, CLSCTX_NO_FAILURE_LOG,
                COINIT_APARTMENTTHREADED, CoGetClassObject, CoInitializeEx, CoUninitialize,
            },
            JobObjects::IsProcessInJob,
            Threading::{GetCurrentProcess, OpenProcessToken},
        },
    },
    core::GUID,
};

const IID_CLASS_FACTORY: GUID = GUID::from_u128(0x00000001_0000_0000_c000_000000000046);
const RETRY_LIMIT: Duration = Duration::from_secs(10);
const RETRY_INTERVAL: Duration = Duration::from_millis(100);
const READINESS_TIMEOUT: i32 = (0x8007_0000 | ERROR_TIMEOUT) as i32;

pub(super) fn probe(class: &OsStr) -> i32 {
    let Some(class) = class.to_str().and_then(class_id) else {
        return E_INVALIDARG;
    };
    if !in_protected_job() {
        return E_ACCESSDENIED;
    }
    // SAFETY: this entry point owns COM initialization for this thread.
    let status = unsafe { CoInitializeEx(null(), COINIT_APARTMENTTHREADED as u32) };
    if status < 0 {
        return status;
    }
    let result = wait_for_factory(&class);
    // SAFETY: CoInitializeEx succeeded on this thread and the factory is released.
    unsafe { CoUninitialize() };
    result
}

fn class_id(text: &str) -> Option<GUID> {
    let text = text.strip_prefix('{')?.strip_suffix('}')?;
    if text.len() != 36
        || !text.bytes().enumerate().all(|(index, value)| {
            if matches!(index, 8 | 13 | 18 | 23) {
                value == b'-'
            } else {
                value.is_ascii_hexdigit()
            }
        })
    {
        return None;
    }
    let value = u128::from_str_radix(&text.replace('-', ""), 16).ok()?;
    (value != 0).then(|| GUID::from_u128(value))
}

fn in_protected_job() -> bool {
    let (mut in_job, mut token) = (0, null_mut());
    // SAFETY: the process is a pseudo-handle and both outputs are valid.
    let opened = unsafe {
        let process = GetCurrentProcess();
        IsProcessInJob(process, null_mut(), &mut in_job) != 0
            && in_job != 0
            && OpenProcessToken(process, TOKEN_QUERY, &mut token) != 0
    };
    if !opened {
        return false;
    }
    let (mut app_container, mut returned) = (0u32, 0);
    let expected_size = size_of::<u32>() as u32;
    // SAFETY: the token is owned, and TokenIsAppContainer writes a single DWORD.
    let status = unsafe {
        let result = GetTokenInformation(
            token,
            TokenIsAppContainer,
            (&mut app_container as *mut u32).cast(),
            expected_size,
            &mut returned,
        );
        CloseHandle(token);
        result
    };
    status != 0 && returned == expected_size && app_container != 0
}

fn wait_for_factory(class: &GUID) -> i32 {
    let deadline = Instant::now() + RETRY_LIMIT;
    loop {
        if Instant::now() >= deadline {
            return READINESS_TIMEOUT;
        }
        let mut factory = null_mut();
        // SAFETY: COM was initialized on this thread, and all pointers are live.
        let status = unsafe {
            CoGetClassObject(
                class,
                CLSCTX_LOCAL_SERVER | CLSCTX_NO_CODE_DOWNLOAD | CLSCTX_NO_FAILURE_LOG,
                null(),
                &IID_CLASS_FACTORY,
                &mut factory,
            )
        };
        if status >= 0 {
            if factory.is_null() {
                return E_UNEXPECTED;
            }
            // SAFETY: success returned one owned IClassFactory interface reference.
            unsafe { release_factory(factory) };
            return 0;
        }
        if !matches!(status, E_ACCESSDENIED | REGDB_E_CLASSNOTREG) {
            return status;
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return READINESS_TIMEOUT;
        }
        sleep(remaining.min(RETRY_INTERVAL));
    }
}

unsafe fn release_factory(factory: *mut c_void) {
    #[repr(C)]
    struct UnknownVtable {
        query_interface:
            unsafe extern "system" fn(*mut c_void, *const GUID, *mut *mut c_void) -> i32,
        add_ref: unsafe extern "system" fn(*mut c_void) -> u32,
        release: unsafe extern "system" fn(*mut c_void) -> u32,
    }
    // SAFETY: the caller holds a live IClassFactory, whose first slots are IUnknown.
    unsafe {
        let table = *factory.cast::<*const UnknownVtable>();
        ((*table).release)(factory);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_nonzero_canonical_class_ids_are_accepted() {
        let valid = class_id("{975EdF8A-00cc-4182-9353-9753ebbe63f1}").unwrap();
        assert_eq!(valid.data1, 0x975edf8a);
        assert_eq!(
            valid.data4,
            [0x93, 0x53, 0x97, 0x53, 0xeb, 0xbe, 0x63, 0xf1]
        );
        for invalid in [
            "Excel.Sheet.12",
            "{00000000-0000-0000-0000-000000000000}",
            "{975edf8a-00cc-4182-9353-9753ebbe63fx}",
            "{975edf8a-00cc-4182-93539753ebbe-63f1}",
            "975edf8a-00cc-4182-9353-9753ebbe63f1",
        ] {
            assert!(class_id(invalid).is_none());
        }
    }
}
