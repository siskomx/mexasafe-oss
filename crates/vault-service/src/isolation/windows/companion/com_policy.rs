//! Check the installed machine COM launch restriction before a companion can run.

use std::{
    io,
    mem::size_of_val,
    os::windows::io::{AsRawHandle, BorrowedHandle},
    ptr::{null, null_mut},
};

use windows_sys::{
    Win32::{
        Security::{
            AccessCheck, DuplicateTokenEx, GENERIC_MAPPING, PRIVILEGE_SET, SecurityImpersonation,
            TOKEN_QUERY, TokenImpersonation,
        },
        System::Registry::{
            HKEY, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_64KEY, REG_OPTION_OPEN_LINK,
            RRF_NOEXPAND, RRF_RT_REG_MULTI_SZ, RRF_RT_REG_SZ, RRF_SUBKEY_WOW6432KEY,
            RRF_SUBKEY_WOW6464KEY, RegGetValueW, RegOpenKeyExW,
        },
    },
    core::{PCWSTR, w},
};

use super::PairingKey;
use crate::{ipc::windows::own_token, windows_security::Descriptor};

const DISCOVERY: PCWSTR = w!("SOFTWARE\\Mexasafe");
const DISCOVERY_DACL: &str = "O:BAD:P(A;;KA;;;SY)(A;;KA;;;BA)(A;;KR;;;BU)(A;;KR;;;AC)";
const POLICY_KEY: PCWSTR = w!("SOFTWARE\\Policies\\Microsoft\\Windows NT\\DCOM");
const POLICY_VALUE: PCWSTR = w!("MachineLaunchRestriction");
const OWNERSHIP_VALUE: PCWSTR = w!("CompanionComLaunchPolicy");
const MAX_REGISTRY_BYTES: u32 = 1024 * 1024;
const COM_EXECUTE: u32 = 1;
const COM_LOCAL_LAUNCH: u32 = 2;
const COM_REMOTE_LAUNCH: u32 = 4;

pub(super) struct ComLaunchPolicy {
    ownership: PairingKey,
    installed: Vec<u16>,
}

impl ComLaunchPolicy {
    pub(super) fn read() -> io::Result<Self> {
        let mut raw = null_mut();
        // SAFETY: the name is terminated and the native key output is writable.
        status(unsafe {
            RegOpenKeyExW(
                HKEY_LOCAL_MACHINE,
                DISCOVERY,
                REG_OPTION_OPEN_LINK,
                KEY_READ | KEY_WOW64_64KEY,
                &mut raw,
            )
        })?;
        let ownership = PairingKey(raw);
        if !Descriptor::parse(DISCOVERY_DACL)?.matches_registry_key(ownership.0)? {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "untrusted companion COM policy ownership key",
            ));
        }
        let record = read_units(ownership.0, null(), OWNERSHIP_VALUE, RRF_RT_REG_MULTI_SZ)?;
        let policy = Self {
            ownership,
            installed: committed_policy(&record)?.to_vec(),
        };
        policy.require_current()?;
        Ok(policy)
    }

    pub(super) fn require_current(&self) -> io::Result<()> {
        let record = read_units(
            self.ownership.0,
            null(),
            OWNERSHIP_VALUE,
            RRF_RT_REG_MULTI_SZ,
        )?;
        if committed_policy(&record)? != self.installed {
            return Err(policy_changed());
        }
        for view in [RRF_SUBKEY_WOW6464KEY, RRF_SUBKEY_WOW6432KEY] {
            let data = read_units(
                HKEY_LOCAL_MACHINE,
                POLICY_KEY,
                POLICY_VALUE,
                view | RRF_RT_REG_SZ,
            )?;
            if data.strip_suffix(&[0]) != Some(self.installed.as_slice()) {
                return Err(policy_changed());
            }
        }
        Ok(())
    }

    pub(super) fn require_launch_denied(&self, primary: BorrowedHandle<'_>) -> io::Result<()> {
        let sddl = String::from_utf16(&self.installed).map_err(|_| io::ErrorKind::InvalidData)?;
        let descriptor = Descriptor::parse(&sddl)?;
        let mut raw = null_mut();
        // SAFETY: the verified primary token is borrowed and the output is writable.
        if unsafe {
            DuplicateTokenEx(
                primary.as_raw_handle(),
                TOKEN_QUERY,
                null_mut(),
                SecurityImpersonation,
                TokenImpersonation,
                &mut raw,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        let token = own_token(raw)?;
        let mapping = GENERIC_MAPPING {
            GenericRead: 0,
            GenericWrite: 0,
            GenericExecute: COM_EXECUTE,
            GenericAll: 0x1f,
        };
        for operation in [COM_LOCAL_LAUNCH, COM_REMOTE_LAUNCH] {
            let mut privileges = [0u32; 32];
            let mut bytes = size_of_val(&privileges) as u32;
            let mut granted = 0;
            let mut allowed = 0;
            // SAFETY: the descriptor, impersonation token, mapping, and writable buffers
            // outlive this check. The mask contains only specific COM rights.
            if unsafe {
                AccessCheck(
                    descriptor.as_raw(),
                    token.as_raw_handle(),
                    COM_EXECUTE | operation,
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
            if allowed != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "machine policy allows the companion account to launch a COM server",
                ));
            }
        }
        Ok(())
    }
}

fn committed_policy(record: &[u16]) -> io::Result<&[u16]> {
    let fields = record.strip_suffix(&[0, 0]).ok_or_else(policy_changed)?;
    let mut fields = fields.split(|unit| *unit == 0);
    let version = fields.next();
    let applied = fields.next().ok_or_else(policy_changed)?;
    if version != Some(&[u16::from(b'1')])
        || applied.is_empty()
        || applied == [u16::from(b'-')]
        || fields.next() != Some(applied)
        || fields.next().is_some()
    {
        return Err(policy_changed());
    }
    Ok(applied)
}

fn policy_changed() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "the companion COM launch policy is absent, changed, or pending maintenance",
    )
}

fn read_units(root: HKEY, path: PCWSTR, name: PCWSTR, flags: u32) -> io::Result<Vec<u16>> {
    let mut bytes = 0;
    // SAFETY: the root is live, the names are terminated or null, and the size is writable.
    status(unsafe {
        RegGetValueW(
            root,
            path,
            name,
            flags | RRF_NOEXPAND,
            null_mut(),
            null_mut(),
            &mut bytes,
        )
    })?;
    if bytes == 0 || bytes > MAX_REGISTRY_BYTES || !bytes.is_multiple_of(2) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut data = vec![0u16; (bytes / 2) as usize];
    // SAFETY: the output buffer is writable for the measured byte count.
    status(unsafe {
        RegGetValueW(
            root,
            path,
            name,
            flags | RRF_NOEXPAND,
            null_mut(),
            data.as_mut_ptr().cast(),
            &mut bytes,
        )
    })?;
    if bytes == 0 || !bytes.is_multiple_of(2) || bytes as usize > size_of_val(data.as_slice()) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    // The size query can include room for terminators that the read does not use.
    data.truncate((bytes / 2) as usize);
    Ok(data)
}

fn status(status: u32) -> io::Result<()> {
    if status == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(status as i32))
    }
}
