//! Read-only verification of an explicitly reviewed local COM server registration.

use std::{
    io,
    mem::size_of_val,
    os::windows::io::{AsRawHandle, BorrowedHandle},
    path::Path,
    ptr::null_mut,
    slice,
};

use windows_sys::{
    Win32::{
        Foundation::{ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND, LocalFree, NO_ERROR},
        System::{
            Environment::ExpandEnvironmentStringsForUserW,
            Registry::{
                HKEY, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_32KEY, KEY_WOW64_64KEY,
                REG_EXPAND_SZ, RRF_NOEXPAND, RRF_RT_ANY, RRF_RT_REG_BINARY, RRF_RT_REG_EXPAND_SZ,
                RRF_RT_REG_SZ, RRF_SUBKEY_WOW6432KEY, RRF_SUBKEY_WOW6464KEY, RegCloseKey,
                RegGetValueW, RegOpenKeyExW, RegOpenUserClassesRoot,
            },
        },
        UI::Shell::CommandLineToArgvW,
    },
    core::{PCWSTR, w},
};

use crate::installed_policy::valid_com_class_id;

mod activation;
pub(crate) use activation::{
    ActivationGrant, activation_failure_status, recover_activation_grants,
};

const MAX_COM_STRING_UNITS: usize = 8193;

pub(crate) fn readiness_class(
    registration: &str,
    executable: &Path,
    arguments: &[String],
    token: BorrowedHandle<'_>,
) -> io::Result<String> {
    let views = verify_registration(registration, executable, arguments, Some(token))?;
    let mut classes = views.into_iter().flatten().map(|view| view.class_id);
    let class = classes.next().ok_or(io::ErrorKind::NotFound)?;
    if classes.any(|other| other != class) {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "COM readiness requires the same class identity in the installed registry views",
        ));
    }
    Ok(class)
}

pub(crate) fn verify(
    registration: &str,
    executable: &Path,
    arguments: &[String],
) -> io::Result<()> {
    verify_registration(registration, executable, arguments, None).map(|_| ())
}

pub(super) fn verify_for_user(
    registration: &str,
    executable: &Path,
    arguments: &[String],
    token: BorrowedHandle<'_>,
) -> io::Result<()> {
    verify_registration(registration, executable, arguments, Some(token)).map(|_| ())
}

fn verify_registration(
    registration: &str,
    executable: &Path,
    arguments: &[String],
    token: Option<BorrowedHandle<'_>>,
) -> io::Result<[Option<VerifiedRegistration>; 2]> {
    let mut registrations = [None, None];
    for (slot, (view, access)) in registrations.iter_mut().zip([
        (RRF_SUBKEY_WOW6464KEY, KEY_WOW64_64KEY),
        (RRF_SUBKEY_WOW6432KEY, KEY_WOW64_32KEY),
    ]) {
        let machine = Classes {
            root: HKEY_LOCAL_MACHINE,
            prefix: "SOFTWARE\\Classes\\",
            view,
            access,
        };
        let registered = machine.verify_view(registration, executable, arguments, None)?;
        if let Some(token) = token {
            let user_root = UserClasses::open(token, access)?;
            let user = Classes {
                root: user_root.0,
                prefix: "",
                view,
                access,
            };
            let effective = user.verify_view(registration, executable, arguments, Some(token))?;
            if registered != effective {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
        }
        *slot = registered;
    }
    if registrations.iter().all(Option::is_none) {
        return Err(io::ErrorKind::NotFound.into());
    }
    Ok(registrations)
}

struct UserClasses(HKEY);

impl UserClasses {
    fn open(token: BorrowedHandle<'_>, access: u32) -> io::Result<Self> {
        let mut root = null_mut();
        // SAFETY: The token is retained and the output is a writable registry handle.
        let status = unsafe {
            RegOpenUserClassesRoot(token.as_raw_handle(), 0, KEY_READ | access, &mut root)
        } as u32;
        if status != NO_ERROR {
            return Err(io::Error::from_raw_os_error(status as i32));
        }
        Ok(Self(root))
    }
}

impl Drop for UserClasses {
    fn drop(&mut self) {
        // SAFETY: This handle was returned by RegOpenUserClassesRoot and is owned here.
        unsafe { RegCloseKey(self.0) };
    }
}

struct Classes {
    root: HKEY,
    prefix: &'static str,
    view: u32,
    access: u32,
}

#[derive(PartialEq, Eq)]
struct VerifiedRegistration {
    class_id: String,
    class_app: Option<VerifiedAppId>,
    executable_app: Option<VerifiedAppId>,
}

impl VerifiedRegistration {
    fn new(
        mut class_id: String,
        class_app: Option<VerifiedAppId>,
        executable_app: Option<VerifiedAppId>,
    ) -> Self {
        class_id.make_ascii_lowercase();
        Self {
            class_id,
            class_app,
            executable_app,
        }
    }
}

#[derive(PartialEq, Eq)]
struct VerifiedAppId {
    id: String,
    launch_permission: Option<Vec<u8>>,
    access_permission: Option<Vec<u8>>,
}

impl Classes {
    fn verify_view(
        &self,
        registration: &str,
        executable: &Path,
        arguments: &[String],
        token: Option<BorrowedHandle<'_>>,
    ) -> io::Result<Option<VerifiedRegistration>> {
        let path = executable.to_str().ok_or(io::ErrorKind::InvalidInput)?;
        let name = executable
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or(io::ErrorKind::InvalidInput)?;
        let class_id = if valid_com_class_id(registration) {
            if !self.key_exists(&format!("CLSID\\{registration}"))? {
                return Ok(None);
            }
            registration.to_owned()
        } else {
            let Some(id) = self.read_string(&format!("{registration}\\CLSID"), w!(""))? else {
                return Ok(None);
            };
            id
        };
        let class = class_key("CLSID", &class_id)?;
        if self.value_exists(&format!("{class}\\TreatAs"), w!(""))?
            || self.value_exists(&class, w!("LocalService"))?
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let class_app_id = self.read_string(&class, w!("AppID"))?;
        let executable_app_id = self.read_string(&format!("AppID\\{name}"), w!("AppID"))?;
        let class_app = class_app_id.map(|id| self.verify_app_id(id)).transpose()?;
        let executable_app = executable_app_id
            .map(|id| self.verify_app_id(id))
            .transpose()?;
        let server = format!("{class}\\LocalServer32");
        let explicit_executable = self.read_string(&server, w!("ServerExecutable"))?;
        if explicit_executable
            .as_deref()
            .is_some_and(|registered| !path.eq_ignore_ascii_case(registered))
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let command = self
            .read_server_command(&server, token)?
            .ok_or(io::ErrorKind::PermissionDenied)?;
        let command = command.trim();
        let registration = VerifiedRegistration::new(class_id, class_app, executable_app);
        // The broker starts the pinned image itself under a launch-blocked companion lease.
        // A path-only registration identifies that image without parsing executable arguments.
        if arguments.is_empty() && path.eq_ignore_ascii_case(command) {
            return Ok(Some(registration));
        }
        // COM passes a null application name when ServerExecutable is absent.
        if explicit_executable.is_none() && (path.contains(' ') || command.starts_with('"')) {
            let quoted_path = command
                .strip_prefix('"')
                .and_then(|rest| rest.split_once('"'));
            if !quoted_path.is_some_and(|(registered, tail)| {
                path.eq_ignore_ascii_case(registered) && (tail.is_empty() || tail.starts_with(' '))
            }) {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
        }
        if !command_matches(command, path, arguments) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(Some(registration))
    }

    fn verify_app_id(&self, mut id: String) -> io::Result<VerifiedAppId> {
        let app = class_key("AppID", &id)?;
        for value in [
            w!("RunAs"),
            w!("LocalService"),
            w!("DllSurrogate"),
            w!("DllSurrogateExecutable"),
            w!("RemoteServerName"),
            w!("ActivateAtStorage"),
        ] {
            if self.value_exists(&app, value)? {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
        }
        id.make_ascii_lowercase();
        Ok(VerifiedAppId {
            id,
            launch_permission: self.read_permission(&app, w!("LaunchPermission"))?,
            access_permission: self.read_permission(&app, w!("AccessPermission"))?,
        })
    }
}

fn expand_server_command(command: String, token: Option<BorrowedHandle<'_>>) -> io::Result<String> {
    if !command.contains('%') {
        return Ok(command);
    }
    let source: Vec<u16> = command.encode_utf16().chain([0]).collect();
    let mut expanded = [0u16; MAX_COM_STRING_UNITS];
    let token = token.map_or(null_mut(), |token| token.as_raw_handle());
    // SAFETY: The source is terminated, the output is writable, and the optional user token
    // stays live for the call. A null token selects the system environment.
    if unsafe {
        ExpandEnvironmentStringsForUserW(
            token,
            source.as_ptr(),
            expanded.as_mut_ptr(),
            expanded.len() as u32,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let end = expanded
        .iter()
        .position(|unit| *unit == 0)
        .ok_or(io::ErrorKind::InvalidData)?;
    let text = String::from_utf16(&expanded[..end]).map_err(|_| io::ErrorKind::InvalidData)?;
    if text.is_empty() || text.contains('%') || text.chars().any(char::is_control) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(text)
}

fn class_key(kind: &str, identifier: &str) -> io::Result<String> {
    if !valid_com_class_id(identifier) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(format!("{kind}\\{identifier}"))
}

impl Classes {
    fn read_permission(&self, key: &str, value: PCWSTR) -> io::Result<Option<Vec<u8>>> {
        let key: Vec<_> = self
            .prefix
            .encode_utf16()
            .chain(key.encode_utf16())
            .chain([0])
            .collect();
        let flags = self.view | RRF_RT_REG_BINARY | RRF_NOEXPAND;
        let mut bytes = 0;
        // SAFETY: The key and value names are terminated and the size output is writable.
        let status = unsafe {
            RegGetValueW(
                self.root,
                key.as_ptr(),
                value,
                flags,
                null_mut(),
                null_mut(),
                &mut bytes,
            )
        } as u32;
        match status {
            ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND => return Ok(None),
            NO_ERROR => (),
            _ => return Err(io::Error::from_raw_os_error(status as i32)),
        }
        // A self-relative descriptor must contain a header, and one ACL fits in 64 KiB.
        if !(20..=256 * 1024).contains(&bytes) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let mut data = vec![0; bytes as usize];
        // SAFETY: RegGetValueW receives the capacity of the writable byte buffer.
        let status = unsafe {
            RegGetValueW(
                self.root,
                key.as_ptr(),
                value,
                flags,
                null_mut(),
                data.as_mut_ptr().cast(),
                &mut bytes,
            )
        } as u32;
        if status != NO_ERROR {
            return Err(io::Error::from_raw_os_error(status as i32));
        }
        if bytes as usize != data.len() {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(Some(data))
    }

    fn key_exists(&self, key: &str) -> io::Result<bool> {
        let key: Vec<_> = self
            .prefix
            .encode_utf16()
            .chain(key.encode_utf16())
            .chain([0])
            .collect();
        let mut handle = null_mut();
        // SAFETY: The root is live, the key is terminated, and the output is writable.
        let status = unsafe {
            RegOpenKeyExW(
                self.root,
                key.as_ptr(),
                0,
                KEY_READ | self.access,
                &mut handle,
            )
        } as u32;
        match status {
            NO_ERROR => {
                // SAFETY: The successful open returned an owned registry handle.
                unsafe { RegCloseKey(handle) };
                Ok(true)
            }
            ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND => Ok(false),
            _ => Err(io::Error::from_raw_os_error(status as i32)),
        }
    }

    fn read_string(&self, key: &str, value: PCWSTR) -> io::Result<Option<String>> {
        Ok(self
            .read_string_value(key, value, RRF_RT_REG_SZ)?
            .map(|(text, _)| text))
    }

    fn read_server_command(
        &self,
        key: &str,
        token: Option<BorrowedHandle<'_>>,
    ) -> io::Result<Option<String>> {
        self.read_string_value(key, w!(""), RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ)?
            .map(|(text, value_type)| {
                if value_type == REG_EXPAND_SZ {
                    expand_server_command(text, token)
                } else {
                    Ok(text)
                }
            })
            .transpose()
    }

    fn read_string_value(
        &self,
        key: &str,
        value: PCWSTR,
        allowed_types: u32,
    ) -> io::Result<Option<(String, u32)>> {
        let key: Vec<_> = self
            .prefix
            .encode_utf16()
            .chain(key.encode_utf16())
            .chain([0])
            .collect();
        let mut data = [0u16; MAX_COM_STRING_UNITS];
        let mut bytes = size_of_val(&data) as u32;
        let mut value_type = 0;
        // SAFETY: Names are terminated, and the provided size covers the writable buffer.
        let status = unsafe {
            RegGetValueW(
                self.root,
                key.as_ptr(),
                value,
                self.view | allowed_types | RRF_NOEXPAND,
                &mut value_type,
                data.as_mut_ptr().cast(),
                &mut bytes,
            )
        } as u32;
        match status {
            ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND => return Ok(None),
            NO_ERROR => (),
            _ => return Err(io::Error::from_raw_os_error(status as i32)),
        }
        if !bytes.is_multiple_of(2) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let Some([text @ .., 0]) = data.get(..(bytes / 2) as usize) else {
            return Err(io::ErrorKind::InvalidData.into());
        };
        let text = String::from_utf16(text).map_err(|_| io::ErrorKind::InvalidData)?;
        if text.chars().any(char::is_control) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(Some((text, value_type)))
    }

    fn value_exists(&self, key: &str, value: PCWSTR) -> io::Result<bool> {
        let key: Vec<_> = self
            .prefix
            .encode_utf16()
            .chain(key.encode_utf16())
            .chain([0])
            .collect();
        let mut bytes = 0;
        // SAFETY: This asks only for the size of a value under a terminated key name.
        let status = unsafe {
            RegGetValueW(
                self.root,
                key.as_ptr(),
                value,
                self.view | RRF_RT_ANY | RRF_NOEXPAND,
                null_mut(),
                null_mut(),
                &mut bytes,
            )
        } as u32;
        match status {
            NO_ERROR => Ok(true),
            ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND => Ok(false),
            _ => Err(io::Error::from_raw_os_error(status as i32)),
        }
    }
}

fn command_matches(command: &str, executable: &str, arguments: &[String]) -> bool {
    if command.is_empty() {
        return false;
    }
    let command: Vec<_> = command.encode_utf16().chain([0]).collect();
    let mut count = 0;
    // SAFETY: The string is terminated and Windows writes the argument count.
    let list = unsafe { CommandLineToArgvW(command.as_ptr(), &mut count) };
    if list.is_null() {
        return false;
    }
    let matched = count as usize == arguments.len() + 1 && {
        // SAFETY: A successful parse returns count pointers to terminated strings in the allocation.
        let list = unsafe { slice::from_raw_parts(list, count as usize) };
        // SAFETY: These pointers refer to the still-live argument allocation.
        unsafe {
            argv_text(list[0]).is_some_and(|path| path.eq_ignore_ascii_case(executable))
                && list[1..]
                    .iter()
                    .zip(arguments)
                    .all(|(&arg, expected)| argv_text(arg).as_ref() == Some(expected))
        }
    };
    // SAFETY: Windows allocated this argument array for LocalFree.
    unsafe { LocalFree(list.cast()) };
    matched
}

unsafe fn argv_text(value: PCWSTR) -> Option<String> {
    // SAFETY: Used only for a terminated string from the still-live Windows argv allocation.
    let mut length = 0;
    unsafe {
        while *value.add(length) != 0 {
            length += 1;
        }
        String::from_utf16(slice::from_raw_parts(value, length)).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::{Classes, UserClasses, VerifiedAppId, VerifiedRegistration, command_matches};
    use std::{io, mem::size_of_val, os::windows::io::AsHandle, ptr::null_mut};
    use windows_sys::Win32::{
        Foundation::NO_ERROR,
        Security::{TOKEN_DUPLICATE, TOKEN_IMPERSONATE, TOKEN_QUERY},
        System::{
            Registry::{
                HKEY_CURRENT_USER, KEY_READ, KEY_SET_VALUE, REG_EXPAND_SZ, REG_OPTION_VOLATILE,
                REG_SZ, RegCreateKeyExW, RegDeleteKeyW, RegSetValueExW,
            },
            Threading::{GetCurrentProcess, OpenProcessToken},
        },
    };
    use windows_sys::core::{PCWSTR, w};

    fn app(id: &str, launch: Option<Vec<u8>>, access: Option<Vec<u8>>) -> VerifiedAppId {
        VerifiedAppId {
            id: id.to_ascii_lowercase(),
            launch_permission: launch,
            access_permission: access,
        }
    }

    #[test]
    fn matching_class_requires_matching_both_app_id_mappings() {
        let class = "{975EDF8A-00CC-4182-9353-9753EBBE63F1}";
        let app = "{CD241A9D-B501-42F1-A7B2-0D2BF82CB4AB}";
        let other = "{08E58BD0-59AA-4B54-B4F7-A18CE15CD96A}";
        let machine =
            VerifiedRegistration::new(class.into(), Some(self::app(app, None, None)), None);
        let same = VerifiedRegistration::new(
            class.to_ascii_lowercase(),
            Some(self::app(&app.to_ascii_lowercase(), None, None)),
            None,
        );
        let changed_class =
            VerifiedRegistration::new(class.into(), Some(self::app(other, None, None)), None);
        let added_image = VerifiedRegistration::new(
            class.into(),
            Some(self::app(app, None, None)),
            Some(self::app(other, None, None)),
        );
        assert!(machine == same);
        assert!(machine != changed_class);
        assert!(machine != added_image);
    }

    #[test]
    fn matching_app_id_requires_matching_launch_and_access_permissions() {
        let class = "{975EDF8A-00CC-4182-9353-9753EBBE63F1}";
        let id = "{CD241A9D-B501-42F1-A7B2-0D2BF82CB4AB}";
        let registration = |launch, access| {
            VerifiedRegistration::new(class.into(), Some(app(id, launch, access)), None)
        };
        let machine = registration(Some(vec![9]), Some(vec![3]));
        assert!(machine == registration(Some(vec![9]), Some(vec![3])));
        assert!(machine != registration(Some(vec![11]), Some(vec![3])));
        assert!(machine != registration(Some(vec![9]), None));
    }

    #[test]
    fn only_the_local_server_command_accepts_environment_expansion() {
        struct TestKey(Vec<u16>);
        impl Drop for TestKey {
            fn drop(&mut self) {
                // SAFETY: this is the unique leaf created by this fixture.
                unsafe { RegDeleteKeyW(HKEY_CURRENT_USER, self.0.as_ptr()) };
            }
        }
        let mut id = [0; 16];
        getrandom::fill(&mut id).unwrap();
        let key_path = TestKey(
            format!(
                "Software\\MexasafeComCommandTest{:032x}",
                u128::from_be_bytes(id)
            )
            .encode_utf16()
            .chain([0])
            .collect(),
        );
        let mut key = null_mut();
        // SAFETY: the key path is terminated and the output is writable.
        assert_eq!(
            unsafe {
                RegCreateKeyExW(
                    HKEY_CURRENT_USER,
                    key_path.0.as_ptr(),
                    0,
                    null_mut(),
                    REG_OPTION_VOLATILE,
                    KEY_READ | KEY_SET_VALUE,
                    null_mut(),
                    &mut key,
                    null_mut(),
                )
            } as u32,
            NO_ERROR
        );
        let key = UserClasses(key);
        let classes = Classes {
            root: key.0,
            prefix: "",
            view: 0,
            access: 0,
        };
        let write = |kind, value: PCWSTR, text: &str| {
            let data: Vec<_> = text.encode_utf16().chain([0]).collect();
            // SAFETY: the fixture owns the key and the terminated input is valid through the call.
            assert_eq!(
                unsafe {
                    RegSetValueExW(
                        key.0,
                        value,
                        0,
                        kind,
                        data.as_ptr().cast(),
                        size_of_val(data.as_slice()) as u32,
                    )
                } as u32,
                NO_ERROR
            );
        };
        let mut token = null_mut();
        // SAFETY: GetCurrentProcess is a pseudo handle and token is a writable output.
        assert_ne!(
            unsafe {
                OpenProcessToken(
                    GetCurrentProcess(),
                    TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_IMPERSONATE,
                    &mut token,
                )
            },
            0
        );
        let token = crate::ipc::windows::own_token(token).unwrap();
        let command = r#""%SystemRoot%\System32\synthetic.exe" /review"#;
        write(REG_EXPAND_SZ, w!(""), command);
        write(
            REG_EXPAND_SZ,
            w!("ServerExecutable"),
            r"%SystemRoot%\System32\synthetic.exe",
        );
        let root = String::from_utf16(&super::super::windows_directory().unwrap()).unwrap();
        let expected = format!("{root}\\System32\\synthetic.exe");
        for context in [None, Some(token.as_handle())] {
            let expanded = classes.read_server_command("", context).unwrap().unwrap();
            assert!(command_matches(&expanded, &expected, &["/review".into()]));
            assert!(!command_matches(
                &expanded,
                r"C:\Different\synthetic.exe",
                &["/review".into()]
            ));
            assert!(!command_matches(
                &expanded,
                &expected,
                &["/different".into()]
            ));
        }
        assert!(classes.read_string("", w!("ServerExecutable")).is_err());

        write(REG_SZ, w!(""), command);
        assert_eq!(
            classes.read_server_command("", None).unwrap().as_deref(),
            Some(command)
        );
        write(
            REG_EXPAND_SZ,
            w!(""),
            "%MexasafeMissingEnvironmentVariable%",
        );
        assert_eq!(
            classes.read_server_command("", None).unwrap_err().kind(),
            io::ErrorKind::InvalidData,
        );
    }
}
