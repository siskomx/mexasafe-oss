use std::{io, ptr::null_mut, slice};

use windows_sys::Win32::{
    Foundation::LocalFree,
    Security::GetSecurityDescriptorLength,
    System::{
        Com::{CoGetSystemSecurityPermissions, SD_LAUNCHPERMISSIONS},
        Registry::{KEY_READ, RRF_RT_REG_BINARY},
    },
};

use super::{Key, VIEWS};
use crate::windows_security::Descriptor;

const INVALID: io::ErrorKind = io::ErrorKind::InvalidData;
const ACL_HEADER: usize = 8;

pub(super) fn with_default(account: &str, package: &str) -> io::Result<Option<Vec<u8>>> {
    // Resolve the Windows OLE view normally. WOW64 can link this key to
    // the other view. The activation lease only reads the defaults here.
    let read = |view| match Key::open_with_options("SOFTWARE\\Microsoft\\Ole", view, KEY_READ, 0)? {
        Some(key) => key.read("DefaultLaunchPermission", RRF_RT_REG_BINARY),
        None => Ok(None),
    };
    let configured = read(VIEWS[0])?;
    if read(VIEWS[1])? != configured {
        return Err(io::Error::new(
            INVALID,
            "COM launch defaults differ between registry views",
        ));
    }
    let baseline = configured.map_or_else(system_default, Ok)?;
    extend(baseline, account, package)
}

fn system_default() -> io::Result<Vec<u8>> {
    let mut descriptor = null_mut();
    // SAFETY: Windows writes to the output and owns the returned allocation until LocalFree.
    let result = unsafe { CoGetSystemSecurityPermissions(SD_LAUNCHPERMISSIONS, &mut descriptor) };
    let bytes = if result == 0 && !descriptor.is_null() {
        // SAFETY: The API returned a live native security descriptor allocation.
        unsafe {
            slice::from_raw_parts(
                descriptor.cast::<u8>(),
                GetSecurityDescriptorLength(descriptor) as usize,
            )
            .to_vec()
        }
    } else {
        Vec::new()
    };
    // SAFETY: The pointer is null or the allocation returned by the COM API.
    unsafe { LocalFree(descriptor) };
    if bytes.is_empty() {
        Err(io::Error::other(format!(
            "COM default launch permission unavailable ({result:#010x})"
        )))
    } else {
        Ok(bytes)
    }
}

pub(super) fn extend(
    mut baseline: Vec<u8>,
    account: &str,
    package: &str,
) -> io::Result<Option<Vec<u8>>> {
    for (sid, prefix) in [(account, "S-1-5-21-"), (package, "S-1-15-2-")] {
        if !sid.strip_prefix(prefix).is_some_and(|tail| {
            !tail.is_empty()
                && tail.len() <= 160
                && tail.split('-').all(|part| {
                    !part.is_empty() && part.bytes().all(|digit| digit.is_ascii_digit())
                })
        }) {
            return Err(INVALID.into());
        }
    }
    let Some(original) = dacl(&baseline)? else {
        // A default null DACL already allows Local Activation.
        return Ok(None);
    };
    let additions = Descriptor::parse(&format!("D:(A;;0x9;;;{account})(A;;0x9;;;{package})"))?;
    // SAFETY: Descriptor owns this valid self-relative allocation for the call.
    let bytes = unsafe {
        slice::from_raw_parts(
            additions.as_raw().cast::<u8>(),
            GetSecurityDescriptorLength(additions.as_raw()) as usize,
        )
    };
    let extra = dacl(bytes)?.ok_or(INVALID)?;
    let original_count = word(original, 4)?;
    let count = original_count.checked_add(word(extra, 4)?).ok_or(INVALID)?;
    let mut end = ACL_HEADER;
    let mut legacy = None;
    for _ in 0..original_count {
        let size = usize::from(word(original, end + 2)?);
        if size < 8 || size % 4 != 0 || end + size > original.len() {
            return Err(INVALID.into());
        }
        let mask = dword(original, end + 4)?;
        let old_format = mask == 1;
        if mask & 1 == 0 || mask & !0x1f != 0 || legacy.is_some_and(|old| old != old_format) {
            return Err(INVALID.into());
        }
        legacy = Some(old_format);
        end += size;
    }
    let mut acl = original[..end].to_vec();
    if legacy == Some(true) {
        let mut entry = ACL_HEADER;
        for _ in 0..original_count {
            let size = usize::from(word(&acl, entry + 2)?);
            // Legacy COM ACEs apply to both local and remote launch and activation.
            acl[entry + 4..entry + 8].copy_from_slice(&0x1fu32.to_le_bytes());
            entry += size;
        }
    }
    acl.extend_from_slice(&extra[ACL_HEADER..]);
    let length = u16::try_from(acl.len()).map_err(|_| INVALID)?;
    acl[2..4].copy_from_slice(&length.to_le_bytes());
    acl[4..6].copy_from_slice(&count.to_le_bytes());
    // Keep owner, group and SACL offsets intact and point to the extended DACL.
    let offset = baseline.len().next_multiple_of(4);
    let dacl_offset = u32::try_from(offset).map_err(|_| INVALID)?;
    baseline.resize(offset, 0);
    baseline[16..20].copy_from_slice(&dacl_offset.to_le_bytes());
    baseline.extend_from_slice(&acl);
    Ok(Some(baseline))
}

fn dacl(descriptor: &[u8]) -> io::Result<Option<&[u8]>> {
    let control = word(descriptor, 2)?;
    if control & 0x8000 == 0 {
        return Err(INVALID.into());
    }
    let offset = dword(descriptor, 16)? as usize;
    if offset == 0 || control & 4 == 0 {
        return Ok(None);
    }
    let acl = descriptor.get(offset..).ok_or(INVALID)?;
    let size = usize::from(word(acl, 2)?);
    if offset < 20 || offset % 4 != 0 || size < ACL_HEADER {
        return Err(INVALID.into());
    }
    acl.get(..size).map(Some).ok_or(INVALID.into())
}

fn word(bytes: &[u8], offset: usize) -> io::Result<u16> {
    let field = bytes.get(offset..offset + 2).ok_or(INVALID)?;
    Ok(u16::from_le_bytes(field.try_into().map_err(|_| INVALID)?))
}

fn dword(bytes: &[u8], offset: usize) -> io::Result<u32> {
    let field = bytes.get(offset..offset + 4).ok_or(INVALID)?;
    Ok(u32::from_le_bytes(field.try_into().map_err(|_| INVALID)?))
}
