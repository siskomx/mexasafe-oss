//! Run the short-lived operations used to launch a protected Windows workspace.

#![cfg_attr(windows, windows_subsystem = "windows")]

#[cfg(windows)]
#[allow(unsafe_code)]
#[path = "vault-profile-runtime/com_readiness.rs"]
mod com_readiness;

#[cfg(windows)]
#[allow(unsafe_code)]
fn main() {
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Security::{
        EqualSid, FreeSid,
        Isolation::{
            CreateAppContainerProfile, DeleteAppContainerProfile,
            DeriveAppContainerSidFromAppContainerName,
        },
    };

    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let [action, name] = args.as_slice() else {
        std::process::exit(2);
    };
    if action == "probe-local-com" {
        std::process::exit(com_readiness::probe(name));
    }
    let Some(name) = name.to_str().filter(|name| {
        name.strip_prefix("Mexasafe.Isolated.")
            .is_some_and(|id| id.len() == 32 && id.bytes().all(|byte| byte.is_ascii_hexdigit()))
    }) else {
        std::process::exit(2);
    };
    let name: Vec<_> = name.encode_utf16().chain([0]).collect();
    // SAFETY: The name and label are terminated and the SID output is writable.
    let status = unsafe {
        match action.to_str() {
            Some("create") => {
                let mut expected = null_mut();
                let status =
                    DeriveAppContainerSidFromAppContainerName(name.as_ptr(), &mut expected);
                if status != 0 || expected.is_null() {
                    if !expected.is_null() {
                        FreeSid(expected);
                    }
                    std::process::exit(if status == 0 { 2 } else { status });
                }
                let mut sid = null_mut();
                let status = CreateAppContainerProfile(
                    name.as_ptr(),
                    windows_sys::core::w!("Mexasafe application runtime"),
                    windows_sys::core::w!("Temporary launch profile"),
                    null(),
                    0,
                    &mut sid,
                );
                let matched = !sid.is_null() && EqualSid(sid, expected) != 0;
                FreeSid(expected);
                if !sid.is_null() {
                    FreeSid(sid);
                }
                if status == 0 && !matched {
                    DeleteAppContainerProfile(name.as_ptr());
                    2
                } else {
                    status
                }
            }
            Some("remove") => DeleteAppContainerProfile(name.as_ptr()),
            _ => 2,
        }
    };
    std::process::exit(status);
}

#[cfg(not(windows))]
fn main() {
    std::process::exit(2);
}
