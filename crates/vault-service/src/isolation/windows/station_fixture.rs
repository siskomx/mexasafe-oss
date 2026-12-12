//! Read-only access check against a snapshot of the interactive station.

use std::{
    io,
    mem::size_of_val,
    os::windows::io::{AsHandle, AsRawHandle, BorrowedHandle},
    ptr::null_mut,
};

use windows_sys::Win32::{
    Security::{
        AccessCheck, DuplicateTokenEx, GENERIC_MAPPING, PRIVILEGE_SET, SecurityImpersonation,
        TOKEN_QUERY, TokenImpersonation,
    },
    System::SystemServices::MAXIMUM_ALLOWED,
};

use super::{ContainerSid, Descriptor, windows};

pub(crate) fn compare(token: BorrowedHandle<'_>, sddl: &str) -> io::Result<String> {
    let native = |error| io::Error::other(format!("{error:?}"));
    let restricted = windows::restrict_companion_writes(token).map_err(native)?;
    let package = ContainerSid::fresh().map_err(|error| io::Error::other(format!("{error:?}")))?;
    let lowbox = package
        .token_for(restricted.as_handle())
        .map_err(|error| io::Error::other(format!("{error:?}")))?;
    let other_package =
        ContainerSid::fresh().map_err(|error| io::Error::other(format!("{error:?}")))?;
    let other_lowbox = other_package
        .token_for(restricted.as_handle())
        .map_err(|error| io::Error::other(format!("{error:?}")))?;
    let sid = windows::token_user_sid(token).map_err(native)?;
    let package_sid = windows::native_sid_text(package.bytes()).map_err(native)?;
    let logon_sid = windows::token_logon_sid(token).map_err(native)?;
    let baseline = Descriptor::parse(sddl)?;
    let only_atoms = Descriptor::parse(&format!("{sddl}(A;;0x20;;;{sid})"))?;
    let no_screen_or_clipboard = Descriptor::parse(&format!("{sddl}(A;;0x00020123;;;{sid})"))?;
    let package_only = Descriptor::parse(&format!("{sddl}(A;;0x00020123;;;{package_sid})"))?;
    let logon_only = Descriptor::parse(&format!("{sddl}(A;;0x00020123;;;{logon_sid})"))?;
    let logon_read_and_account_atoms = Descriptor::parse(&format!(
        "{sddl}(A;;0x00020103;;;{logon_sid})(A;;0x20;;;{sid})"
    ))?;

    Ok(format!(
        "Primary={:#010x};WriteRestricted={:#010x};LowBox={:#010x};WithAtoms={:#010x};WithStationReadAndAtoms={:#010x};PackageOnly={:#010x};PackageOnlyOther={:#010x};PackageOnlyPrimary={:#010x};LogonOnlyPrimary={:#010x};LogonOnlyRestricted={:#010x};LogonOnlyLowBox={:#010x};LogonReadAndAccountAtoms={:#010x}",
        station_access(token, &baseline)?,
        station_access(restricted.as_handle(), &baseline)?,
        station_access(lowbox.as_handle(), &baseline)?,
        station_access(lowbox.as_handle(), &only_atoms)?,
        station_access(lowbox.as_handle(), &no_screen_or_clipboard)?,
        station_access(lowbox.as_handle(), &package_only)?,
        station_access(other_lowbox.as_handle(), &package_only)?,
        station_access(token, &package_only)?,
        station_access(token, &logon_only)?,
        station_access(restricted.as_handle(), &logon_only)?,
        station_access(lowbox.as_handle(), &logon_only)?,
        station_access(lowbox.as_handle(), &logon_read_and_account_atoms)?,
    ))
}

fn station_access(primary: BorrowedHandle<'_>, descriptor: &Descriptor) -> io::Result<u32> {
    let mut impersonation = null_mut();
    // SAFETY: the token is verified by the live fixture and the output is writable.
    if unsafe {
        DuplicateTokenEx(
            primary.as_raw_handle(),
            TOKEN_QUERY,
            null_mut(),
            SecurityImpersonation,
            TokenImpersonation,
            &mut impersonation,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let impersonation = windows::own_token(impersonation)?;
    let mapping = GENERIC_MAPPING {
        GenericRead: 0x0002_0303,
        GenericWrite: 0x0002_001c,
        GenericExecute: 0x0002_0060,
        GenericAll: 0x000f_037f,
    };
    let mut privileges = [0u32; 32];
    let mut bytes = size_of_val(&privileges) as u32;
    let mut granted = 0;
    let mut allowed = 0;
    // SAFETY: the descriptor, token, mapping, and writable outputs live through the call.
    if unsafe {
        AccessCheck(
            descriptor.as_raw(),
            impersonation.as_raw_handle(),
            MAXIMUM_ALLOWED,
            &mapping,
            privileges.as_mut_ptr().cast::<PRIVILEGE_SET>(),
            &mut bytes,
            &mut granted,
            &mut allowed,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(if allowed == 0 { 0 } else { granted })
}
