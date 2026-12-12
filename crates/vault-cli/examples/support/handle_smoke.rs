use std::{
    io::{self, Read, Write},
    ptr::null_mut,
    time::{Duration, Instant},
};

use vault_protocol::{VersionId, document::MAX_CONTENT_BYTES, windows::DocumentReadHandle};
use windows_sys::Win32::UI::WindowsAndMessaging::MessageBoxW;
use zeroize::Zeroizing;

pub const LENGTH: usize = MAX_CONTENT_BYTES + 97;

pub fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(20)
}

pub fn payload(mask: u8) -> Vec<u8> {
    (0..LENGTH)
        .map(|index| (index % 251) as u8 ^ mask)
        .collect()
}

pub fn read_opened_fixture(
    opened: &mut DocumentReadHandle,
) -> Result<(VersionId, Zeroizing<Vec<u8>>), &'static str> {
    let mut bytes = Zeroizing::new(Vec::with_capacity(LENGTH + 1));
    (&mut opened.file)
        .take(LENGTH as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "Could not read the protected fixture.")?;
    if bytes.len() != opened.length as usize || bytes.len() > LENGTH {
        return Err("The size of the protected data did not match its receipt.");
    }
    match opened.file.write_all(b"\x01") {
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied => (),
        Ok(()) => return Err("The protected source handle unexpectedly allowed a write."),
        Err(_) => return Err("Could not verify the source handle was read-only."),
    }
    Ok((opened.version, bytes))
}

pub fn version_text(version: VersionId) -> String {
    format!("{:032x}", u128::from_be_bytes(version.0))
}

#[allow(unsafe_code)]
pub fn dialog(message: &str, style: u32) -> i32 {
    let message: Vec<u16> = message.encode_utf16().chain([0]).collect();
    // SAFETY: the two strings are NUL-terminated and live for the call.
    unsafe {
        MessageBoxW(
            null_mut(),
            message.as_ptr(),
            windows_sys::core::w!("Mexasafe · Protected adapter smoke test"),
            style,
        )
    }
}
