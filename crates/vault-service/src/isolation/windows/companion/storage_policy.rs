//! Per-user storage policy in the verified companion's loaded profile hive.

use std::{
    io,
    mem::size_of,
    ptr::{null, null_mut},
};

use windows_sys::Win32::{
    Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS},
    Security::SECURITY_ATTRIBUTES,
    System::Registry::{
        HKEY, KEY_CREATE_SUB_KEY, KEY_READ, KEY_SET_VALUE, REG_CREATED_NEW_KEY, REG_DWORD,
        REG_OPTION_NON_VOLATILE, REG_OPTION_OPEN_LINK, RegCloseKey, RegCreateKeyExW, RegOpenKeyExW,
        RegQueryValueExW, RegSetValueExW,
    },
};
use windows_sys::core::{PCWSTR, w};

use crate::windows_security::Descriptor;

const POLICY_PARENT: &[PCWSTR] = &[
    w!("Software"),
    w!("Policies"),
    w!("Microsoft"),
    w!("Windows"),
];
const REMOVABLE: PCWSTR = w!("RemovableStorageDevices");
// User-scoped write policies in the Windows RemovableStorage.admx template.
const WRITE_CLASSES: &[PCWSTR] = &[
    w!("{53f56308-b6bf-11d0-94f2-00a0c91efb8b}"), // CD and DVD drives
    w!("{53f56311-b6bf-11d0-94f2-00a0c91efb8b}"), // Floppy drives
    w!("{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}"), // Removable disks
    w!("{53f5630b-b6bf-11d0-94f2-00a0c91efb8b}"), // Tape drives
    // The WPD policy enables both entries in RemovableStorage.admx.
    w!("{6AC27878-A6FA-4155-BA85-F98F491D4F33}"),
    w!("{F33FDC04-D1AC-4E8E-9A30-19BBD4B108AE}"),
];
const DENY_WRITE: PCWSTR = w!("Deny_Write");

pub(super) fn deny_removable_writes(hive: HKEY, companion_sid: &str) -> io::Result<()> {
    apply_policy(hive, &policy_descriptor(companion_sid)?)
}

pub(super) fn require_removable_write_policy(hive: HKEY, companion_sid: &str) -> io::Result<()> {
    require_policy(hive, &policy_descriptor(companion_sid)?)
}

fn policy_descriptor(companion_sid: &str) -> io::Result<Descriptor> {
    if !vault_protocol::windows::companion::valid_operator_sid(companion_sid) {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Descriptor::parse(&format!(
        "O:SYD:P(A;;KA;;;SY)(A;;KA;;;BA)(A;;KR;;;{companion_sid})"
    ))
}

fn require_policy(hive: HKEY, acl: &Descriptor) -> io::Result<()> {
    let mut parent = None;
    for &name in POLICY_PARENT {
        let current = parent.as_ref().map_or(hive, |key: &Key| key.0);
        parent = Some(open_without_redirect(current, name, KEY_READ)?);
    }
    let parent = parent.ok_or(io::ErrorKind::InvalidInput)?;
    let policy = open_without_redirect(parent.0, REMOVABLE, KEY_READ)?;
    require_key_acl(&policy, acl)?;
    for &class in WRITE_CLASSES {
        let key = open_without_redirect(policy.0, class, KEY_READ)?;
        require_key_acl(&key, acl)?;
        require_deny_write(key.0)?;
    }
    Ok(())
}

fn apply_policy(hive: HKEY, acl: &Descriptor) -> io::Result<()> {
    let mut parent = None;
    for &name in POLICY_PARENT {
        let current = parent.as_ref().map_or(hive, |key: &Key| key.0);
        parent = Some(open_or_create(
            current,
            name,
            KEY_READ | KEY_CREATE_SUB_KEY,
            null(),
        )?);
    }
    let parent = parent.ok_or(io::ErrorKind::InvalidInput)?;
    let policy = protected_key(parent.0, REMOVABLE, KEY_CREATE_SUB_KEY, acl)?;
    for &class in WRITE_CLASSES {
        let class_key = protected_key(policy.0, class, KEY_SET_VALUE, acl)?;
        set_deny_write(class_key.0)?;
    }
    Ok(())
}

fn protected_key(parent: HKEY, name: PCWSTR, access: u32, acl: &Descriptor) -> io::Result<Key> {
    let key = open_or_create(parent, name, KEY_READ | access, &acl.attributes())?;
    require_key_acl(&key, acl)?;
    Ok(key)
}

fn require_key_acl(key: &Key, acl: &Descriptor) -> io::Result<()> {
    if !acl.matches_registry_key(key.0)? {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(())
}

fn set_deny_write(key: HKEY) -> io::Result<()> {
    let deny = 1u32.to_le_bytes();
    // SAFETY: this is a verified class key in the paired hive. The name and
    // value remain live while Windows copies the setting.
    status(unsafe {
        RegSetValueExW(
            key,
            DENY_WRITE,
            0,
            REG_DWORD,
            deny.as_ptr(),
            deny.len() as u32,
        )
    })?;
    require_deny_write(key)
}

fn require_deny_write(key: HKEY) -> io::Result<()> {
    let mut value_type = 0;
    let mut bytes = [0; size_of::<u32>()];
    let mut size = bytes.len() as u32;
    // SAFETY: the key is held and the registry writes only into live outputs.
    status(unsafe {
        RegQueryValueExW(
            key,
            DENY_WRITE,
            null(),
            &mut value_type,
            bytes.as_mut_ptr(),
            &mut size,
        )
    })?;
    if value_type != REG_DWORD || size != size_of::<u32>() as u32 || u32::from_le_bytes(bytes) != 1
    {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(())
}

struct Key(HKEY);

impl Drop for Key {
    fn drop(&mut self) {
        // SAFETY: this wrapper owns the opened key, never the borrowed hive.
        unsafe { RegCloseKey(self.0) };
    }
}

fn open_or_create(
    parent: HKEY,
    name: PCWSTR,
    access: u32,
    attributes: *const SECURITY_ATTRIBUTES,
) -> io::Result<Key> {
    match open_without_redirect(parent, name, access) {
        Ok(key) => return Ok(key),
        Err(error) if error.raw_os_error() == Some(ERROR_FILE_NOT_FOUND as i32) => {}
        Err(error) => return Err(error),
    }
    let mut raw = null_mut();
    let mut disposition = 0;
    // SAFETY: parent is a verified live key and name is a single fixed
    // component. Attributes, if present, and the outputs are live.
    status(unsafe {
        RegCreateKeyExW(
            parent,
            name,
            0,
            null(),
            REG_OPTION_NON_VOLATILE,
            access,
            attributes,
            &mut raw,
            &mut disposition,
        )
    })?;
    let created = Key(raw);
    if disposition == REG_CREATED_NEW_KEY {
        Ok(created)
    } else {
        // If another caller created the name concurrently, re-open with
        // OPEN_LINK before using the returned object for any operation.
        drop(created);
        open_without_redirect(parent, name, access)
    }
}

fn open_without_redirect(parent: HKEY, name: PCWSTR, access: u32) -> io::Result<Key> {
    let mut raw = null_mut();
    // SAFETY: parent and the terminated single-component name stay live.
    status(unsafe { RegOpenKeyExW(parent, name, REG_OPTION_OPEN_LINK, access, &mut raw) })?;
    let key = Key(raw);
    let mut value_type = 0;
    let mut size = 0;
    // SAFETY: OPEN_LINK returns the link object itself. The reserved value
    // on a redirect key is queried without opening its target.
    let result = unsafe {
        RegQueryValueExW(
            key.0,
            w!("SymbolicLinkValue"),
            null(),
            &mut value_type,
            null_mut(),
            &mut size,
        )
    };
    match result {
        ERROR_FILE_NOT_FOUND => Ok(key),
        ERROR_SUCCESS => Err(io::ErrorKind::PermissionDenied.into()),
        code => Err(io::Error::from_raw_os_error(code as i32)),
    }
}

fn status(code: u32) -> io::Result<()> {
    if code == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(code as i32))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::System::Registry::{HKEY_CURRENT_USER, RegDeleteTreeW};

    struct Fixture {
        key: Option<Key>,
        name: Vec<u16>,
    }

    impl Fixture {
        fn new() -> Self {
            let mut id = [0; 16];
            getrandom::fill(&mut id).unwrap();
            let name: Vec<_> = format!("Mexasafe-Policy-Fixture-{:032x}", u128::from_le_bytes(id))
                .encode_utf16()
                .chain([0])
                .collect();
            let key = open_or_create(
                HKEY_CURRENT_USER,
                name.as_ptr(),
                KEY_READ | KEY_CREATE_SUB_KEY | KEY_SET_VALUE,
                null(),
            )
            .unwrap();
            Self {
                key: Some(key),
                name,
            }
        }

        fn hive(&self) -> HKEY {
            self.key.as_ref().unwrap().0
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            drop(self.key.take());
            // SAFETY: this deletes only the unique temporary fixture under HKCU.
            unsafe { RegDeleteTreeW(HKEY_CURRENT_USER, self.name.as_ptr()) };
        }
    }

    #[test]
    fn applies_write_only_policies_to_protected_class_keys() {
        let fixture = Fixture::new();
        let owner = crate::ipc::windows::service_user_sid().unwrap();
        let acl = Descriptor::parse(&format!("O:{owner}D:P(A;;KA;;;{owner})")).unwrap();
        apply_policy(fixture.hive(), &acl).unwrap();
        apply_policy(fixture.hive(), &acl).unwrap();
        require_policy(fixture.hive(), &acl).unwrap();
        let mut parent = None;
        for &name in POLICY_PARENT {
            let current = parent.as_ref().map_or(fixture.hive(), |key: &Key| key.0);
            parent = Some(open_without_redirect(current, name, KEY_READ).unwrap());
        }
        let policy = open_without_redirect(parent.unwrap().0, REMOVABLE, KEY_READ).unwrap();
        assert!(acl.matches_registry_key(policy.0).unwrap());
        assert_value(policy.0, w!("Deny_All"), ERROR_FILE_NOT_FOUND);
        assert_value(fixture.hive(), DENY_WRITE, ERROR_FILE_NOT_FOUND);
        let expected_classes = [
            w!("{53f56308-b6bf-11d0-94f2-00a0c91efb8b}"),
            w!("{53f56311-b6bf-11d0-94f2-00a0c91efb8b}"),
            w!("{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}"),
            w!("{53f5630b-b6bf-11d0-94f2-00a0c91efb8b}"),
            w!("{6AC27878-A6FA-4155-BA85-F98F491D4F33}"),
            w!("{F33FDC04-D1AC-4E8E-9A30-19BBD4B108AE}"),
        ];
        for class in expected_classes {
            let key = open_without_redirect(policy.0, class, KEY_READ).unwrap();
            assert!(acl.matches_registry_key(key.0).unwrap());
            assert_value(key.0, w!("Deny_Read"), ERROR_FILE_NOT_FOUND);
            assert_value(key.0, DENY_WRITE, ERROR_SUCCESS);
        }
        let class =
            open_without_redirect(policy.0, WRITE_CLASSES[0], KEY_READ | KEY_SET_VALUE).unwrap();
        let disabled = 0u32.to_le_bytes();
        // SAFETY: this temporary fixture owns the key and the value bytes stay live.
        status(unsafe {
            RegSetValueExW(
                class.0,
                DENY_WRITE,
                0,
                REG_DWORD,
                disabled.as_ptr(),
                disabled.len() as u32,
            )
        })
        .unwrap();
        assert_eq!(
            require_policy(fixture.hive(), &acl).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }

    fn assert_value(key: HKEY, name: PCWSTR, expected: u32) {
        let mut value = 0u32;
        let mut size = size_of::<u32>() as u32;
        // SAFETY: key is live, and the value buffer and size are writable.
        let result = unsafe {
            RegQueryValueExW(
                key,
                name,
                null(),
                null_mut(),
                (&mut value as *mut u32).cast(),
                &mut size,
            )
        };
        assert_eq!(result, expected);
        if expected == ERROR_SUCCESS {
            assert_eq!(value, 1);
        }
    }
}
