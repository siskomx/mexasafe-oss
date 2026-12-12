//! Read required app settings from the verified launch account's loaded hive.

use std::{io, ptr::null_mut};

use windows_sys::Win32::{
    Foundation::{ERROR_INVALID_DATA, ERROR_SUCCESS},
    System::Registry::{
        HKEY_USERS, RRF_NOEXPAND, RRF_RT_REG_DWORD, RRF_RT_REG_EXPAND_SZ, RegGetValueW,
    },
};

use crate::installed_policy::{AppSettingValue, RequiredAppSetting};

pub(super) fn verify(user: &str, settings: &[RequiredAppSetting]) -> io::Result<()> {
    // A missing hive must fail instead of resolving to the service or default profile.
    for setting in settings {
        let key = format!("{user}\\{}", setting.key);
        let matches = match &setting.expected {
            AppSettingValue::Dword(expected) => {
                let mut bytes = [0; 4];
                read_value(&key, &setting.value, RRF_RT_REG_DWORD, &mut bytes)? == bytes.len()
                    && u32::from_le_bytes(bytes) == *expected
            }
            AppSettingValue::ExpandableString(expected) => {
                let mut bytes = [0; 514];
                let length = read_value(
                    &key,
                    &setting.value,
                    RRF_RT_REG_EXPAND_SZ | RRF_NOEXPAND,
                    &mut bytes,
                )?;
                let expected_length = (expected.encode_utf16().count() + 1) * 2;
                length == expected_length
                    && bytes.get(length - 2..length) == Some(&[0, 0])
                    && String::from_utf16(
                        &bytes[..length - 2]
                            .chunks_exact(2)
                            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
                            .collect::<Vec<_>>(),
                    )
                    .is_ok_and(|actual| actual.eq_ignore_ascii_case(expected))
            }
        };
        if !matches {
            return Err(io::Error::from_raw_os_error(ERROR_INVALID_DATA as i32));
        }
    }
    Ok(())
}

fn read_value(key: &str, name: &str, flags: u32, data: &mut [u8]) -> io::Result<usize> {
    let key: Vec<_> = key.encode_utf16().chain([0]).collect();
    let name: Vec<_> = name.encode_utf16().chain([0]).collect();
    let mut bytes = data.len() as u32;
    // SAFETY: the key and value name are NUL-terminated and the byte count
    // describes the writable buffer for the duration of the synchronous call.
    let result = unsafe {
        RegGetValueW(
            HKEY_USERS,
            key.as_ptr(),
            name.as_ptr(),
            flags,
            null_mut(),
            data.as_mut_ptr().cast(),
            &mut bytes,
        )
    };
    if result == ERROR_SUCCESS {
        Ok(bytes as usize)
    } else {
        Err(io::Error::from_raw_os_error(result as i32))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::System::Registry::{
        HKEY_CURRENT_USER, KEY_SET_VALUE, REG_DWORD, REG_EXPAND_SZ, REG_OPTION_VOLATILE, REG_SZ,
        RegCloseKey, RegCreateKeyExW, RegDeleteTreeW, RegSetValueExW,
    };

    struct TestKey(String);

    impl TestKey {
        fn write(&self, subkey: &str, name: &str, kind: u32, bytes: &[u8]) {
            let path = wide(&format!("{}\\{subkey}", self.0));
            let name = wide(name);
            let mut key = null_mut();
            // SAFETY: the test uses a unique, volatile current-user subtree.
            let result = unsafe {
                RegCreateKeyExW(
                    HKEY_CURRENT_USER,
                    path.as_ptr(),
                    0,
                    null_mut(),
                    REG_OPTION_VOLATILE,
                    KEY_SET_VALUE,
                    null_mut(),
                    &mut key,
                    null_mut(),
                )
            };
            assert_eq!(result, ERROR_SUCCESS);
            // SAFETY: the API reads the named value's supplied bytes synchronously.
            let result = unsafe {
                let result = RegSetValueExW(
                    key,
                    name.as_ptr(),
                    0,
                    kind,
                    bytes.as_ptr(),
                    bytes.len() as u32,
                );
                RegCloseKey(key);
                result
            };
            assert_eq!(result, ERROR_SUCCESS);
        }
    }

    impl Drop for TestKey {
        fn drop(&mut self) {
            let path = wide(&self.0);
            // SAFETY: this path names only the test's unique disposable subtree.
            unsafe {
                RegDeleteTreeW(HKEY_CURRENT_USER, path.as_ptr());
            }
        }
    }

    fn wide(value: &str) -> Vec<u16> {
        value.encode_utf16().chain([0]).collect()
    }

    #[test]
    fn required_registry_settings_check_the_exact_hive_type_and_value() {
        let mut id = [0; 16];
        getrandom::fill(&mut id).unwrap();
        let fixture = TestKey(format!(
            "Software\\MexasafeAppSettingsTest{:032x}",
            u128::from_be_bytes(id)
        ));
        let user = crate::ipc::windows::service_user_sid().unwrap();
        let settings = [
            RequiredAppSetting {
                key: format!("{}\\security", fixture.0),
                value: "mode".into(),
                expected: AppSettingValue::Dword(4),
            },
            RequiredAppSetting {
                key: format!("{}\\options", fixture.0),
                value: "recovery".into(),
                expected: AppSettingValue::ExpandableString("%TEMP%".into()),
            },
        ];
        let check = || verify(&user, &settings);
        assert!(check().is_err());
        fixture.write("security", "mode", REG_DWORD, &4u32.to_le_bytes());
        let temp = b"%\0t\0e\0m\0p\0%\0\0\0";
        fixture.write("options", "recovery", REG_SZ, temp);
        assert!(check().is_err());
        fixture.write("options", "recovery", REG_EXPAND_SZ, temp);
        assert!(check().is_ok());
        assert!(verify("S-1-5-21-1-2-3-9876", &settings).is_err());
        fixture.write("security", "mode", REG_DWORD, &2u32.to_le_bytes());
        assert_eq!(
            check().unwrap_err().raw_os_error(),
            Some(ERROR_INVALID_DATA as i32)
        );
    }
}
