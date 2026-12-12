//! Read the installation identity from the protected native registry view.

use std::{
    io,
    mem::size_of_val,
    ptr::{null, null_mut},
};

use windows_sys::Win32::{
    Foundation::{ERROR_FILE_NOT_FOUND, NO_ERROR, WIN32_ERROR},
    Security::{
        Authorization::{
            ConvertSecurityDescriptorToStringSecurityDescriptorW,
            ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
        },
        DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
    },
    System::Registry::{
        HKEY, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_64KEY, REG_BINARY, REG_OPTION_OPEN_LINK,
        REG_SZ, RegCloseKey, RegGetKeySecurity, RegOpenKeyExW, RegQueryValueExW,
    },
};

use super::{Error, LocalAllocation, last_error, wide};
use crate::installation;

const KEY: &str = r"SOFTWARE\Mexasafe";
const VALUE: &str = "BrokerIdentity";
const PRE_PROMPT_POLICY: &str = "O:BAD:P(A;;KA;;;SY)(A;;KA;;;BA)(A;;KR;;;BU)";
const POLICY: &str = "O:BAD:P(A;;KA;;;SY)(A;;KA;;;BA)(A;;KR;;;BU)(A;;KR;;;AC)";
const CHECKED_SECURITY: u32 = OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;

pub(super) fn load() -> Result<(Vec<u8>, Option<[u8; 32]>), Error> {
    let key = RegistryKey::open()?;
    key.check_security()?;
    Ok((key.load_identity()?, key.load_service_digest()?))
}

pub(super) fn update_review() -> Result<installation::update::UpdateReview, Error> {
    let key = RegistryKey::open()?;
    key.check_security()?;
    if installation::decode(&key.load_identity()?).is_none() {
        return Err(Error::InvalidInstallation);
    }
    let transition = key.read_text("ReleaseUpdateState")?;
    let offer = key.read_text("ReviewedReleaseUpdate")?;
    if transition != key.read_text("ReleaseUpdateState")? {
        return Err(Error::InvalidInstallation);
    }
    installation::update::review(transition.as_deref(), offer.as_deref())
        .ok_or(Error::InvalidInstallation)
}

struct RegistryKey(HKEY);

impl RegistryKey {
    fn load_service_digest(&self) -> Result<Option<[u8; 32]>, Error> {
        let mut digest = [0; 32];
        let mut size = digest.len() as u32;
        let mut kind = 0;
        // SAFETY: The value name, output slots and digest buffer stay live during the query.
        let code = unsafe {
            RegQueryValueExW(
                self.0,
                wide("ReleaseServiceDigest").as_ptr(),
                null(),
                &mut kind,
                digest.as_mut_ptr(),
                &mut size,
            )
        };
        if code == ERROR_FILE_NOT_FOUND {
            return Ok(None);
        }
        status(code)?;
        if kind != REG_BINARY || size != digest.len() as u32 || digest == [0; 32] {
            return Err(Error::InvalidInstallation);
        }
        Ok(Some(digest))
    }

    fn load_identity(&self) -> Result<Vec<u8>, Error> {
        let mut record = vec![0; installation::MAX_RECORD_BYTES];
        let mut size = record.len() as u32;
        let mut kind = 0;
        // SAFETY: the registry handle and value name stay live, and record
        // supplies exactly size bytes of writable storage.
        status(unsafe {
            RegQueryValueExW(
                self.0,
                wide(VALUE).as_ptr(),
                null(),
                &mut kind,
                record.as_mut_ptr(),
                &mut size,
            )
        })?;
        if kind != REG_BINARY || size as usize > record.len() {
            return Err(Error::InvalidInstallation);
        }
        record.truncate(size as usize);
        Ok(record)
    }

    fn read_text(&self, name: &str) -> Result<Option<String>, Error> {
        let mut buffer = [0u16; 513];
        let mut size = size_of_val(&buffer) as u32;
        let mut kind = 0;
        // SAFETY: the native registry handle, value name, and output buffer
        // remain live and the supplied size describes the buffer in bytes.
        let code = unsafe {
            RegQueryValueExW(
                self.0,
                wide(name).as_ptr(),
                null(),
                &mut kind,
                buffer.as_mut_ptr().cast(),
                &mut size,
            )
        };
        if code == ERROR_FILE_NOT_FOUND {
            return Ok(None);
        }
        status(code)?;
        if kind != REG_SZ || size % 2 != 0 {
            return Err(Error::InvalidInstallation);
        }
        let Some((&0, text)) = buffer
            .get(..size as usize / 2)
            .and_then(|data| data.split_last())
        else {
            return Err(Error::InvalidInstallation);
        };
        if text.contains(&0) {
            return Err(Error::InvalidInstallation);
        }
        String::from_utf16(text)
            .map(Some)
            .map_err(|_| Error::InvalidInstallation)
    }

    fn open() -> Result<Self, Error> {
        let mut key = null_mut();
        // SAFETY: local HKLM is predefined and the name and output are valid.
        status(unsafe {
            RegOpenKeyExW(
                HKEY_LOCAL_MACHINE,
                wide(KEY).as_ptr(),
                REG_OPTION_OPEN_LINK,
                KEY_READ | KEY_WOW64_64KEY,
                &mut key,
            )
        })?;
        if key.is_null() {
            return Err(Error::InvalidInstallation);
        }
        Ok(Self(key))
    }

    fn check_security(&self) -> Result<(), Error> {
        // Both expected and actual security descriptors are rendered by
        // Windows to compare owner, protection flags and the exact ACEs.
        let mut actual = [0usize; 128];
        let mut size = size_of_val(&actual) as u32;
        // SAFETY: actual is aligned writable storage and size bounds it.
        status(unsafe {
            RegGetKeySecurity(
                self.0,
                CHECKED_SECURITY,
                actual.as_mut_ptr().cast(),
                &mut size,
            )
        })?;
        verify_security(actual.as_mut_ptr().cast())
    }
}

impl Drop for RegistryKey {
    fn drop(&mut self) {
        // SAFETY: this object owns the handle returned by RegOpenKeyExW.
        unsafe { RegCloseKey(self.0) };
    }
}

fn verify_security(actual: PSECURITY_DESCRIPTOR) -> Result<(), Error> {
    let actual = render(actual)?;
    for policy in [POLICY, PRE_PROMPT_POLICY] {
        let expected = parse_security(policy)?;
        if actual == render(expected.0)? {
            return Ok(());
        }
    }
    Err(Error::InvalidInstallation)
}

fn parse_security(policy: &str) -> Result<LocalAllocation, Error> {
    let mut raw = null_mut();
    // SAFETY: the policy is terminated and raw is a writable output.
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            wide(policy).as_ptr(),
            SDDL_REVISION_1,
            &mut raw,
            null_mut(),
        )
    } == 0
        || raw.is_null()
    {
        return Err(last_error());
    }
    Ok(LocalAllocation(raw))
}

fn render(descriptor: PSECURITY_DESCRIPTOR) -> Result<Vec<u16>, Error> {
    let mut raw = null_mut();
    let mut size = 0;
    // SAFETY: callers pass a descriptor from a successful Windows API.
    // Both output slots are writable throughout this synchronous call.
    if unsafe {
        ConvertSecurityDescriptorToStringSecurityDescriptorW(
            descriptor,
            SDDL_REVISION_1,
            CHECKED_SECURITY,
            &mut raw,
            &mut size,
        )
    } == 0
        || raw.is_null()
    {
        return Err(last_error());
    }
    let allocation = LocalAllocation(raw.cast());
    // SAFETY: Windows reports the length of the returned UTF-16 allocation.
    // The allocation stays live while the data is copied.
    Ok(unsafe { std::slice::from_raw_parts(allocation.0.cast::<u16>(), size as usize) }.to_vec())
}

fn status(code: WIN32_ERROR) -> Result<(), Error> {
    if code == NO_ERROR {
        Ok(())
    } else {
        Err(Error::Io(io::Error::from_raw_os_error(code as i32)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn installation_permissions_reject_new_writers_and_unprotected_inheritance() {
        assert!(verify_security(parse_security(POLICY).unwrap().0).is_ok());
        assert!(verify_security(parse_security(PRE_PROMPT_POLICY).unwrap().0).is_ok());
        for policy in [
            "O:BUD:P(A;;KA;;;SY)(A;;KA;;;BA)(A;;KR;;;BU)(A;;KR;;;AC)",
            "O:BAD:P(A;;KA;;;SY)(A;;KA;;;BA)(A;;KA;;;BU)(A;;KR;;;AC)",
            "O:BAD:P(A;;KA;;;SY)(A;;KA;;;BA)(A;;KR;;;BU)(A;;KA;;;AC)",
            "O:BAD:(A;;KA;;;SY)(A;;KA;;;BA)(A;;KR;;;BU)(A;;KR;;;AC)",
        ] {
            assert!(matches!(
                verify_security(parse_security(policy).unwrap().0),
                Err(Error::InvalidInstallation)
            ));
        }
    }
}
