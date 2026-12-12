//! Verify a signed app's pinned installation and Windows version resource.

use std::{
    ffi::c_void,
    fs::OpenOptions,
    io,
    mem::size_of,
    os::windows::{
        fs::OpenOptionsExt,
        io::{AsHandle, AsRawHandle, BorrowedHandle},
    },
    path::Path,
    ptr::{addr_of, null_mut},
};

use windows_sys::Win32::{
    Foundation::{GENERIC_ALL, GENERIC_WRITE, NO_ERROR},
    Security::{
        ACCESS_ALLOWED_ACE, ACE_HEADER,
        Authorization::{GetSecurityInfo, SE_FILE_OBJECT},
        GetAce, GetLengthSid, INHERIT_ONLY_ACE, IsValidSid, PSID,
    },
    Storage::FileSystem::{
        DELETE, FILE_APPEND_DATA, FILE_DELETE_CHILD, FILE_FLAG_BACKUP_SEMANTICS,
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_WRITE_ATTRIBUTES,
        FILE_WRITE_DATA, FILE_WRITE_EA, GetFileVersionInfoSizeW, GetFileVersionInfoW, READ_CONTROL,
        VS_FIXEDFILEINFO, VerQueryValueW, WRITE_DAC, WRITE_OWNER,
    },
    System::SystemServices::{ACCESS_ALLOWED_ACE_TYPE, ACCESS_DENIED_ACE_TYPE},
};

use super::{LocalAllocation, OWNER_AND_DACL, PinnedApplication, wide_local_path};

const REPLACEMENT_ACCESS: u32 =
    GENERIC_ALL | GENERIC_WRITE | WRITE_DAC | WRITE_OWNER | DELETE | FILE_DELETE_CHILD;
const WRITE_ACCESS: u32 =
    REPLACEMENT_ACCESS | FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_EA | FILE_WRITE_ATTRIBUTES;

impl PinnedApplication {
    pub(crate) fn require_protected_installation(&self, directory: &Path) -> io::Result<()> {
        let approved = directory.to_str().ok_or(io::ErrorKind::InvalidInput)?;
        protected_access(self.image.as_handle(), WRITE_ACCESS)?;
        let mut inside_installation = true;
        for ancestor in self.path.ancestors().skip(1) {
            // The image retains no-delete handles to these paths while we read their ACLs.
            let handle = OpenOptions::new()
                .access_mode(READ_CONTROL)
                .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
                .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
                .open(ancestor)?;
            let rights = if inside_installation {
                WRITE_ACCESS
            } else {
                REPLACEMENT_ACCESS
            };
            protected_access(handle.as_handle(), rights)?;
            let path = ancestor.to_str().ok_or(io::ErrorKind::InvalidInput)?;
            if path.eq_ignore_ascii_case(approved) {
                inside_installation = false;
            }
        }
        if inside_installation {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(())
    }

    pub(crate) fn matches_product_version(
        &self,
        product: &str,
        minimum: [u16; 4],
    ) -> io::Result<bool> {
        let path = wide_local_path(&self.path)?;
        // SAFETY: the pinned file cannot be replaced, and its path is terminated.
        let bytes = unsafe { GetFileVersionInfoSizeW(path.as_ptr(), null_mut()) };
        if bytes == 0 {
            return Err(io::Error::last_os_error());
        }
        if bytes > 256 * 1024 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let mut buffer = vec![0u32; (bytes as usize).div_ceil(size_of::<u32>())];
        // SAFETY: the aligned buffer is writable and has at least the requested byte count.
        if unsafe { GetFileVersionInfoW(path.as_ptr(), 0, bytes, buffer.as_mut_ptr().cast()) } == 0
        {
            return Err(io::Error::last_os_error());
        }
        let (fixed, length) = version_query(&buffer, "\\").ok_or(io::ErrorKind::InvalidData)?;
        if length != size_of::<VS_FIXEDFILEINFO>() || !version_range(&buffer, fixed, length) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        // SAFETY: the returned record is fully within the version resource buffer.
        let fixed = unsafe { fixed.cast::<VS_FIXEDFILEINFO>().read_unaligned() };
        let version = [
            (fixed.dwFileVersionMS >> 16) as u16,
            fixed.dwFileVersionMS as u16,
            (fixed.dwFileVersionLS >> 16) as u16,
            fixed.dwFileVersionLS as u16,
        ];
        if fixed.dwSignature != 0xfeef04bd || version < minimum {
            return Ok(false);
        }
        let (languages, length) = version_query(&buffer, "\\VarFileInfo\\Translation")
            .ok_or(io::ErrorKind::InvalidData)?;
        if length == 0 || length % 4 != 0 || !version_range(&buffer, languages, length) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        // SAFETY: the translation array lies within the retained buffer.
        let translations = unsafe { std::slice::from_raw_parts(languages.cast::<u8>(), length) };
        for entry in translations.chunks_exact(4) {
            let language = u16::from_le_bytes([entry[0], entry[1]]);
            let codepage = u16::from_le_bytes([entry[2], entry[3]]);
            let key = format!("\\StringFileInfo\\{language:04x}{codepage:04x}\\ProductName");
            if let Some((name, count)) = version_query(&buffer, &key)
                && (1..=256).contains(&count)
                && version_range(&buffer, name, count * 2)
            {
                // SAFETY: the declared UTF-16 data lie within the retained buffer.
                let bytes = unsafe { std::slice::from_raw_parts(name.cast::<u8>(), count * 2) };
                let words = bytes
                    .chunks_exact(2)
                    .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
                    .collect::<Vec<_>>();
                if let Some(words) = words.strip_suffix(&[0])
                    && String::from_utf16(words).is_ok_and(|name| name == product)
                {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }
}

fn version_query(buffer: &[u32], key: &str) -> Option<(*const c_void, usize)> {
    let key = key.encode_utf16().chain([0]).collect::<Vec<_>>();
    let mut result = null_mut();
    let mut length = 0;
    // SAFETY: the version block and terminated key are live. The output points into the block.
    let ok = unsafe {
        VerQueryValueW(
            buffer.as_ptr().cast(),
            key.as_ptr(),
            &mut result,
            &mut length,
        )
    };
    (ok != 0 && !result.is_null()).then_some((result, length as usize))
}

fn version_range(buffer: &[u32], entry: *const c_void, bytes: usize) -> bool {
    let base = buffer.as_ptr().addr();
    entry
        .addr()
        .checked_sub(base)
        .and_then(|offset| offset.checked_add(bytes))
        .is_some_and(|end| end <= size_of_val(buffer))
}

fn protected_access(handle: BorrowedHandle<'_>, write: u32) -> io::Result<()> {
    let mut owner = null_mut();
    let mut acl = null_mut();
    let mut allocation = null_mut();
    // SAFETY: the handle remains live, and Windows provides one descriptor and interior pointers.
    let result = unsafe {
        GetSecurityInfo(
            handle.as_raw_handle(),
            SE_FILE_OBJECT,
            OWNER_AND_DACL,
            &mut owner,
            null_mut(),
            &mut acl,
            null_mut(),
            &mut allocation,
        )
    };
    if result != NO_ERROR {
        return Err(io::Error::from_raw_os_error(result as i32));
    }
    let _descriptor = LocalAllocation(allocation);
    if acl.is_null() || !trusted_installation_sid(owner) {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    // SAFETY: the descriptor owns and keeps the ACL and its ACEs live inside this block.
    unsafe {
        for index in 0..u32::from((*acl).AceCount) {
            let mut entry = null_mut();
            if GetAce(acl, index, &mut entry) == 0 || entry.is_null() {
                return Err(io::ErrorKind::InvalidData.into());
            }
            let header = &*entry.cast::<ACE_HEADER>();
            if u32::from(header.AceFlags) & INHERIT_ONLY_ACE != 0 {
                continue;
            }
            match u32::from(header.AceType) {
                ACCESS_DENIED_ACE_TYPE => {}
                ACCESS_ALLOWED_ACE_TYPE
                    if usize::from(header.AceSize) >= size_of::<ACCESS_ALLOWED_ACE>() =>
                {
                    let allow = entry.cast::<ACCESS_ALLOWED_ACE>();
                    let sid = addr_of!((*allow).SidStart).cast_mut().cast();
                    if (*allow).Mask & write != 0 && !trusted_installation_sid(sid) {
                        return Err(io::ErrorKind::PermissionDenied.into());
                    }
                }
                _ => return Err(io::ErrorKind::PermissionDenied.into()),
            }
        }
    }
    Ok(())
}

fn trusted_installation_sid(sid: PSID) -> bool {
    // SAFETY: the OS returned the descriptor and its embedded SID buffers.
    if sid.is_null() || unsafe { IsValidSid(sid) } == 0 {
        return false;
    }
    // SAFETY: Windows validated the pointed-to SID, whose valid byte count is queried here.
    let bytes = unsafe { std::slice::from_raw_parts(sid.cast::<u8>(), GetLengthSid(sid) as usize) };
    matches!(
        crate::ipc::windows::native_sid_text(bytes).as_deref(),
        Ok("S-1-5-18"
            | "S-1-5-32-544"
            | "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464")
    )
}
