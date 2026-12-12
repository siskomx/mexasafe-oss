//! Lease a dedicated AppID for a reviewed class.

use std::{io, os::windows::io::BorrowedHandle, path::Path, ptr::null_mut};

use windows_sys::Win32::{
    Foundation::{
        ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, ERROR_BUSY, ERROR_FILE_NOT_FOUND,
        ERROR_INVALID_DATA, ERROR_NO_MORE_ITEMS, ERROR_NOT_SUPPORTED, ERROR_PATH_NOT_FOUND,
        NO_ERROR,
    },
    System::Registry::{
        HKEY, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_32KEY, KEY_WOW64_64KEY, KEY_WRITE,
        REG_BINARY, REG_CREATED_NEW_KEY, REG_DWORD, REG_OPTION_OPEN_LINK, REG_SZ, RRF_NOEXPAND,
        RRF_RT_REG_BINARY, RRF_RT_REG_DWORD, RRF_RT_REG_SZ, RegCloseKey, RegCreateKeyExW,
        RegDeleteKeyExW, RegDeleteValueW, RegEnumValueW, RegFlushKey, RegGetValueW, RegOpenKeyExW,
        RegQueryInfoKeyW, RegQueryValueExW, RegSetValueExW,
    },
};
use windows_sys::core::w;

use super::{VerifiedRegistration, verify_registration};
use crate::{installed_policy::valid_com_class_id, windows_security::Descriptor};

mod permission;
mod record;

use record::{Binding, Record, SETTINGS, Settings, valid_setting};

const DISCOVERY_DACL: &str = "O:BAD:P(A;;KA;;;SY)(A;;KA;;;BA)(A;;KR;;;BU)(A;;KR;;;AC)";
const RECORD_PREFIX: &str = "PendingComActivationV1-";
const VIEWS: [u32; 2] = [KEY_WOW64_64KEY, KEY_WOW64_32KEY];

pub(crate) struct ActivationGrant {
    records: Vec<Record>,
}

struct ActivationView {
    binding: Binding,
    permission: Vec<u8>,
    settings: Settings,
}

impl ActivationGrant {
    pub(crate) fn grant(
        registration: &str,
        executable: &Path,
        arguments: &[String],
        token: BorrowedHandle<'_>,
        account: &str,
        package: &str,
        failure_stage: &mut &'static str,
    ) -> io::Result<Option<Self>> {
        *failure_stage = "companion-com-registration";
        let views = verify_registration(registration, executable, arguments, Some(token))?;
        *failure_stage = "companion-com-journal";
        let journal = journal()?.ok_or(io::ErrorKind::PermissionDenied)?;
        for view in views.iter().flatten() {
            for app in [&view.class_app, &view.executable_app]
                .into_iter()
                .flatten()
            {
                if journal
                    .read(&record_name(&app.id), RRF_RT_REG_BINARY)?
                    .is_some()
                {
                    return Err(io::Error::new(
                        io::ErrorKind::WouldBlock,
                        "COM activation lease is already active",
                    ));
                }
            }
        }
        let mut plans = [None, None];
        for ((view, registration), plan) in VIEWS.into_iter().zip(&views).zip(&mut plans) {
            let Some(registration) = registration else {
                continue;
            };
            *plan = prepare_view(view, registration, account, package, failure_stage)?;
        }
        *failure_stage = "companion-com-journal";
        let records = activation_records(plans)?;
        if records.is_empty() {
            return Ok(None);
        }
        let mut grant = Self {
            records: Vec::with_capacity(records.len()),
        };
        for record in records {
            for view in VIEWS {
                if Key::open(&record.app_path(), view, KEY_READ)?.is_some() {
                    return Err(io::ErrorKind::AlreadyExists.into());
                }
            }
            if journal.read(&record.name(), RRF_RT_REG_BINARY)?.is_some() {
                return Err(io::ErrorKind::AlreadyExists.into());
            }
            let encoded = record.encode();
            if encoded.len() > 64 * 1024 {
                return Err(io::ErrorKind::InvalidData.into());
            }
            journal.write(&record.name(), REG_BINARY, &encoded)?;
            grant.records.push(record);
        }
        // Commit ownership for every view before publishing any class binding.
        journal.flush()?;
        *failure_stage = "companion-com-publication";
        for record in &grant.records {
            record.install()?;
        }
        *failure_stage = "companion-com-readback";
        let installed = verify_registration(registration, executable, arguments, Some(token))?;
        for (index, (actual, original)) in installed.iter().zip(&views).enumerate() {
            if let Some((record, binding)) = grant.records.iter().find_map(|record| {
                record.bindings[index]
                    .as_ref()
                    .map(|binding| (record, binding))
            }) {
                if !actual.as_ref().is_some_and(|actual| {
                    actual.class_id == binding.class_id
                        && original.as_ref().is_some_and(|original| {
                            actual.executable_app == original.executable_app
                        })
                        && actual.class_app.as_ref().is_some_and(|app| {
                            app.id == record.app_id
                                && app.launch_permission.as_ref() == Some(&record.permission)
                                && app.access_permission == record.settings[0]
                        })
                }) {
                    return Err(io::ErrorKind::PermissionDenied.into());
                }
            } else if actual != original {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
        }
        Ok(Some(grant))
    }

    pub(crate) fn release(&mut self) -> io::Result<()> {
        if !self.records.is_empty() {
            let journal = journal()?.ok_or(io::ErrorKind::PermissionDenied)?;
            while let Some(record) = self.records.last() {
                record.restore(&journal)?;
                self.records.pop();
            }
        }
        Ok(())
    }
}

fn prepare_view(
    view: u32,
    registration: &VerifiedRegistration,
    account: &str,
    package: &str,
    failure_stage: &mut &'static str,
) -> io::Result<Option<ActivationView>> {
    *failure_stage = "companion-com-appid";
    let (original_app_id, settings, baseline) = if let Some(app) = &registration.class_app {
        let class = Key::open(&class_path(&registration.class_id), view, KEY_READ)?
            .ok_or(io::ErrorKind::NotFound)?;
        let original = class
            .read_original_app_id()?
            .filter(|bytes| is_app_id(bytes, &app.id))
            .ok_or(io::ErrorKind::PermissionDenied)?;
        let key = Key::open(&app_path(&app.id), view, KEY_READ)?.ok_or(io::ErrorKind::NotFound)?;
        let settings = key.app_settings()?;
        let baseline = key.read("LaunchPermission", RRF_RT_REG_BINARY)?;
        if settings[0] != app.access_permission || baseline != app.launch_permission {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        (Some(original), settings, baseline)
    } else {
        (None, Settings::default(), None)
    };
    *failure_stage = "companion-com-launch-permission";
    let permission = match baseline {
        Some(bytes) => permission::extend(bytes, account, package)?,
        None => permission::with_default(account, package)?,
    };
    Ok(permission.map(|permission| ActivationView {
        binding: Binding {
            class_id: registration.class_id.clone(),
            original_app_id,
        },
        permission,
        settings,
    }))
}

fn activation_records(plans: [Option<ActivationView>; 2]) -> io::Result<Vec<Record>> {
    let mut records: Vec<Record> = Vec::with_capacity(VIEWS.len());
    for (index, plan) in plans.into_iter().enumerate() {
        let Some(plan) = plan else {
            continue;
        };
        if let Some(record) = records.first_mut().filter(|prior| {
            prior.permission == plan.permission
                && prior.settings == plan.settings
                && prior.bindings.iter().flatten().all(|binding| {
                    binding.original_app_id.is_some() == plan.binding.original_app_id.is_some()
                })
        }) {
            record.bindings[index] = Some(plan.binding);
        } else {
            let mut bindings = [None, None];
            bindings[index] = Some(plan.binding);
            records.push(Record {
                app_id: fresh_app_id()?,
                bindings,
                permission: plan.permission,
                settings: plan.settings,
            });
        }
    }
    Ok(records)
}

pub(crate) fn activation_failure_status(error: &io::Error) -> Option<i32> {
    error.raw_os_error().or_else(|| {
        let code = match error.kind() {
            io::ErrorKind::NotFound => ERROR_FILE_NOT_FOUND,
            io::ErrorKind::PermissionDenied => ERROR_ACCESS_DENIED,
            io::ErrorKind::AlreadyExists => ERROR_ALREADY_EXISTS,
            io::ErrorKind::WouldBlock => ERROR_BUSY,
            io::ErrorKind::InvalidData => ERROR_INVALID_DATA,
            io::ErrorKind::Unsupported => ERROR_NOT_SUPPORTED,
            _ => return None,
        };
        Some(code as i32)
    })
}

impl Drop for ActivationGrant {
    fn drop(&mut self) {
        if let Err(error) = self.release() {
            eprintln!("Mexasafe COM activation cleanup: {error}");
        }
    }
}

pub(crate) fn recover_activation_grants() -> io::Result<()> {
    let Some(journal) = journal()? else {
        return Ok(());
    };
    for name in journal
        .value_names()?
        .into_iter()
        .filter(|name| name.starts_with(RECORD_PREFIX))
    {
        let bytes = journal
            .read(&name, RRF_RT_REG_BINARY)?
            .ok_or(io::ErrorKind::InvalidData)?;
        Record::decode(&name, &bytes)?.restore(&journal)?;
    }
    Ok(())
}

impl Record {
    fn name(&self) -> String {
        record_name(&self.app_id)
    }

    fn app_path(&self) -> String {
        app_path(&self.app_id)
    }

    fn install(&self) -> io::Result<()> {
        for (view, binding) in VIEWS.into_iter().zip(&self.bindings) {
            let Some(binding) = binding else {
                continue;
            };
            let path = self.app_path();
            if let Some(key) = Key::open(&path, view, KEY_READ)? {
                // Some Windows versions share AppID keys across registry views.
                key.require_app_values(self, true)?;
            } else {
                let key = Key::create(&path, view)?;
                for ((name, ty), data) in SETTINGS.into_iter().zip(&self.settings) {
                    if let Some(data) = data {
                        key.write(name, ty, data)?;
                    }
                }
                key.write("LaunchPermission", REG_BINARY, &self.permission)?;
                key.require_app_values(self, true)?;
                key.flush()?;
            }
            let key = Key::open(&class_path(&binding.class_id), view, KEY_READ | KEY_WRITE)?
                .ok_or(io::ErrorKind::NotFound)?;
            match key.read("AppID", RRF_RT_REG_SZ)? {
                current if current == binding.original_app_id => {
                    key.write("AppID", REG_SZ, &encoded_string(&self.app_id))?;
                }
                Some(value) if is_app_id(&value, &self.app_id) => (),
                _ => return Err(io::ErrorKind::AlreadyExists.into()),
            }
            if !key
                .read("AppID", RRF_RT_REG_SZ)?
                .is_some_and(|bytes| is_app_id(&bytes, &self.app_id))
            {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            key.flush()?;
        }
        Ok(())
    }

    fn restore(&self, journal: &Key) -> io::Result<()> {
        let owner = self.name();
        match journal.read(&owner, RRF_RT_REG_BINARY)? {
            Some(bytes) if bytes == self.encode() => (),
            None if self.is_removed()? => return journal.flush(),
            _ => return Err(io::ErrorKind::PermissionDenied.into()),
        }
        let path = self.app_path();
        for view in VIEWS {
            if let Some(key) = Key::open(&path, view, KEY_READ)? {
                key.require_app_values(self, false)?;
            }
        }
        for (view, binding) in VIEWS.into_iter().zip(&self.bindings) {
            if let Some(binding) = binding
                && let Some(key) =
                    Key::open(&class_path(&binding.class_id), view, KEY_READ | KEY_WRITE)?
                && key
                    .read("AppID", RRF_RT_REG_SZ)?
                    .is_some_and(|bytes| is_app_id(&bytes, &self.app_id))
            {
                if let Some(original) = &binding.original_app_id {
                    key.write("AppID", REG_SZ, original)?;
                } else {
                    key.remove("AppID")?;
                }
                key.flush()?;
            }
        }
        for view in VIEWS {
            if let Some(key) = Key::open(&path, view, KEY_READ)? {
                key.require_app_values(self, false)?;
                drop(key);
                let parent = Key::open("SOFTWARE\\Classes\\AppID", view, KEY_READ | KEY_WRITE)?
                    .ok_or(io::ErrorKind::NotFound)?;
                let app_id = wide(&self.app_id);
                // SAFETY: the exact owned AppID subkey was checked above and has no children.
                absent_ok(unsafe { RegDeleteKeyExW(parent.0, app_id.as_ptr(), view, 0) })?;
                parent.flush()?;
            }
        }
        journal.remove(&owner)?;
        journal.flush()
    }

    fn is_removed(&self) -> io::Result<bool> {
        for (view, binding) in VIEWS.into_iter().zip(&self.bindings) {
            if Key::open(&self.app_path(), view, KEY_READ)?.is_some() {
                return Ok(false);
            }
            if let Some(binding) = binding
                && let Some(key) = Key::open(&class_path(&binding.class_id), view, KEY_READ)?
                && key
                    .read("AppID", RRF_RT_REG_SZ)?
                    .is_some_and(|bytes| is_app_id(&bytes, &self.app_id))
            {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

fn journal() -> io::Result<Option<Key>> {
    if let Some(key) = Key::open("SOFTWARE\\Mexasafe", KEY_WOW64_64KEY, KEY_READ | KEY_WRITE)? {
        if Descriptor::parse(DISCOVERY_DACL)?.matches_registry_key(key.0)? {
            Ok(Some(key))
        } else {
            Err(io::ErrorKind::PermissionDenied.into())
        }
    } else {
        Ok(None)
    }
}

fn record_name(app_id: &str) -> String {
    format!("{RECORD_PREFIX}{app_id}")
}
fn class_path(class: &str) -> String {
    format!("SOFTWARE\\Classes\\CLSID\\{class}")
}
fn app_path(app_id: &str) -> String {
    format!("SOFTWARE\\Classes\\AppID\\{app_id}")
}
fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}
fn encoded_string(text: &str) -> Vec<u8> {
    wide(text).into_iter().flat_map(u16::to_le_bytes).collect()
}

fn is_app_id(bytes: &[u8], expected: &str) -> bool {
    let encoded = encoded_string(expected);
    bytes.eq_ignore_ascii_case(&encoded)
}

fn fresh_app_id() -> io::Result<String> {
    let mut random = [0; 16];
    getrandom::fill(&mut random).map_err(io::Error::other)?;
    let hex = format!("{:032x}", u128::from_be_bytes(random));
    Ok(format!(
        "{{{}-{}-{}-{}-{}}}",
        &hex[..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..]
    ))
}

struct Key(HKEY);

impl Key {
    fn open(path: &str, view: u32, access: u32) -> io::Result<Option<Self>> {
        Self::open_with_options(path, view, access, REG_OPTION_OPEN_LINK)
    }

    fn open_with_options(
        path: &str,
        view: u32,
        access: u32,
        options: u32,
    ) -> io::Result<Option<Self>> {
        let path = wide(path);
        let mut key = null_mut();
        // SAFETY: The terminated path and writable handle output outlive the call.
        match unsafe {
            RegOpenKeyExW(
                HKEY_LOCAL_MACHINE,
                path.as_ptr(),
                options,
                access | view,
                &mut key,
            )
        } {
            NO_ERROR => Ok(Some(Self(key))),
            ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND => Ok(None),
            code => Err(io::Error::from_raw_os_error(code as i32)),
        }
    }

    fn create(path: &str, view: u32) -> io::Result<Self> {
        let path = wide(path);
        let mut key = null_mut();
        let mut disposition = 0;
        // SAFETY: The path and both writable outputs remain valid throughout the call.
        status(unsafe {
            RegCreateKeyExW(
                HKEY_LOCAL_MACHINE,
                path.as_ptr(),
                0,
                null_mut(),
                0,
                view | KEY_READ | KEY_WRITE,
                null_mut(),
                &mut key,
                &mut disposition,
            )
        })?;
        let key = Self(key);
        if disposition != REG_CREATED_NEW_KEY {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        Ok(key)
    }

    fn read(&self, name: &str, kind: u32) -> io::Result<Option<Vec<u8>>> {
        let name = wide(name);
        let mut size = 0;
        let query = |size: &mut u32, output| {
            // SAFETY: the key is held and the caller supplies the measured buffer size.
            unsafe {
                RegGetValueW(
                    self.0,
                    std::ptr::null(),
                    name.as_ptr(),
                    kind | RRF_NOEXPAND,
                    null_mut(),
                    output,
                    size,
                )
            }
        };
        match query(&mut size, null_mut()) {
            ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND => return Ok(None),
            code => status(code)?,
        }
        if size > 64 * 1024 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let mut bytes = vec![0; size as usize];
        status(query(&mut size, bytes.as_mut_ptr().cast()))?;
        let returned = size as usize;
        // RegGetValue may reserve room for a terminator in its size query
        // even when the stored string already has one.
        if returned > bytes.len() || (kind != RRF_RT_REG_SZ && returned != bytes.len()) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        bytes.truncate(returned);
        Ok(Some(bytes))
    }

    fn write(&self, name: &str, kind: u32, data: &[u8]) -> io::Result<()> {
        let name = wide(name);
        // SAFETY: the registry key is held and the byte slice stays live through the call.
        status(unsafe {
            RegSetValueExW(
                self.0,
                name.as_ptr(),
                0,
                kind,
                data.as_ptr(),
                data.len() as u32,
            )
        })
    }

    fn remove(&self, name: &str) -> io::Result<()> {
        let name = wide(name);
        // SAFETY: the key is held and the value name is terminated.
        absent_ok(unsafe { RegDeleteValueW(self.0, name.as_ptr()) })
    }

    fn read_original_app_id(&self) -> io::Result<Option<Vec<u8>>> {
        let mut bytes = vec![0; 78];
        let (mut ty, mut size) = (0, bytes.len() as u32);
        // SAFETY: the name is terminated and size matches the output buffer.
        match unsafe {
            RegQueryValueExW(
                self.0,
                w!("AppID"),
                null_mut(),
                &mut ty,
                bytes.as_mut_ptr(),
                &mut size,
            )
        } {
            ERROR_FILE_NOT_FOUND => Ok(None),
            NO_ERROR if ty == REG_SZ && size as usize == bytes.len() => Ok(Some(bytes)),
            NO_ERROR => Err(io::ErrorKind::InvalidData.into()),
            code => Err(io::Error::from_raw_os_error(code as i32)),
        }
    }

    fn flush(&self) -> io::Result<()> {
        // SAFETY: the key remains owned until the flush returns.
        status(unsafe { RegFlushKey(self.0) })
    }

    fn app_settings(&self) -> io::Result<Settings> {
        if self.value_names()?.iter().any(|name| {
            !["", "LocalizedString", "LaunchPermission"]
                .iter()
                .any(|known| name.eq_ignore_ascii_case(known))
                && !SETTINGS
                    .iter()
                    .any(|(known, _)| name.eq_ignore_ascii_case(known))
        }) || self.counts()?.0 != 0
        {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "COM class AppID has unrecognized settings",
            ));
        }
        let mut settings = Settings::default();
        for ((name, ty), setting) in SETTINGS.into_iter().zip(&mut settings) {
            *setting = self.read_setting(name, ty)?;
        }
        Ok(settings)
    }

    fn read_setting(&self, name: &str, ty: u32) -> io::Result<Option<Vec<u8>>> {
        let flags = if ty == REG_BINARY {
            RRF_RT_REG_BINARY
        } else {
            RRF_RT_REG_DWORD
        };
        let value = self.read(name, flags)?;
        if value.as_ref().is_some_and(|data| !valid_setting(ty, data)) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(value)
    }

    fn require_app_values(&self, record: &Record, complete: bool) -> io::Result<()> {
        let (subkeys, values) = self.counts()?;
        let mut matched = 0;
        let values_to_check = SETTINGS
            .into_iter()
            .zip(record.settings.iter().map(Option::as_deref))
            .chain([(
                ("LaunchPermission", REG_BINARY),
                Some(record.permission.as_slice()),
            )]);
        for ((name, ty), expected) in values_to_check {
            match self.read_setting(name, ty)?.as_deref() {
                None if !complete || expected.is_none() => (),
                Some(actual) if Some(actual) == expected => matched += 1,
                _ => return Err(io::ErrorKind::PermissionDenied.into()),
            }
        }
        if subkeys != 0 || values != matched {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(())
    }

    fn counts(&self) -> io::Result<(u32, u32)> {
        let (mut subkeys, mut values) = (0, 0);
        // SAFETY: this requests only the two writable counts for the retained key.
        status(unsafe {
            RegQueryInfoKeyW(
                self.0,
                null_mut(),
                null_mut(),
                null_mut(),
                &mut subkeys,
                null_mut(),
                null_mut(),
                &mut values,
                null_mut(),
                null_mut(),
                null_mut(),
                null_mut(),
            )
        })?;
        Ok((subkeys, values))
    }

    fn value_names(&self) -> io::Result<Vec<String>> {
        let mut names = Vec::new();
        let mut name = vec![0u16; 16384];
        for index in 0.. {
            let mut length = name.len() as u32;
            // SAFETY: the buffer is sized for the maximum registry value name.
            match unsafe {
                RegEnumValueW(
                    self.0,
                    index,
                    name.as_mut_ptr(),
                    &mut length,
                    null_mut(),
                    null_mut(),
                    null_mut(),
                    null_mut(),
                )
            } {
                ERROR_NO_MORE_ITEMS => return Ok(names),
                code => status(code)?,
            }
            names.push(String::from_utf16_lossy(&name[..length as usize]));
        }
        unreachable!()
    }
}

impl Drop for Key {
    fn drop(&mut self) {
        // SAFETY: each key was opened or created here and is closed once.
        unsafe { RegCloseKey(self.0) };
    }
}

fn status(code: u32) -> io::Result<()> {
    if code == NO_ERROR {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(code as i32))
    }
}

fn absent_ok(code: u32) -> io::Result<()> {
    match code {
        ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND => Ok(()),
        _ => status(code),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::Security::{
        ACCESS_ALLOWED_ACE, GetAce, GetSecurityDescriptorDacl, GetSecurityDescriptorLength,
    };

    #[test]
    fn activation_status_keeps_native_failure_and_categorizes_policy_failure() {
        use windows_sys::Win32::Foundation::ERROR_INVALID_PARAMETER;

        assert_eq!(
            activation_failure_status(&io::Error::from_raw_os_error(
                ERROR_INVALID_PARAMETER as i32
            )),
            Some(ERROR_INVALID_PARAMETER as i32)
        );
        assert_eq!(
            activation_failure_status(&io::ErrorKind::Unsupported.into()),
            Some(ERROR_NOT_SUPPORTED as i32)
        );
        assert_eq!(
            activation_failure_status(&io::ErrorKind::InvalidData.into()),
            Some(ERROR_INVALID_DATA as i32)
        );
        assert_eq!(activation_failure_status(&io::Error::other("other")), None);
    }

    #[test]
    fn activation_records_reuse_compatible_views_and_keep_different_policies_separate() {
        let plan = |permission, bitness: u8, original: Option<&str>| {
            let mut settings = Settings::default();
            settings[3] = Some(vec![bitness, 0, 0, 0]);
            Some(ActivationView {
                binding: Binding {
                    class_id: "{975edf8a-00cc-4182-9353-9753ebbe63f1}".into(),
                    original_app_id: original.map(encoded_string),
                },
                permission: vec![permission; 20],
                settings,
            })
        };
        let app64 = "{6b314796-4bc4-496d-85b8-aafb6ed8b3a3}";
        let app32 = "{d62c3eb2-0a70-46f9-af43-6ec7bc0b172b}";
        let matching =
            activation_records([plan(1, 3, Some(app64)), plan(1, 3, Some(app32))]).unwrap();
        assert_eq!(matching.len(), 1);
        assert!(matching[0].bindings.iter().all(Option::is_some));
        let different =
            activation_records([plan(1, 3, Some(app64)), plan(1, 2, Some(app32))]).unwrap();
        assert_eq!(different.len(), 2);
        assert_ne!(different[0].app_id, different[1].app_id);
        for (view, record) in different.iter().enumerate() {
            assert!(record.bindings[1 - view].is_none());
            let restored = Record::decode(&record.name(), &record.encode()).unwrap();
            assert_eq!(restored.bindings, record.bindings);
            assert_eq!(restored.settings[3], Some(vec![3 - view as u8, 0, 0, 0]));
        }
        let mixed = activation_records([plan(1, 3, Some(app64)), plan(1, 3, None)]).unwrap();
        assert_eq!(mixed.len(), 2);
        assert!(
            mixed
                .iter()
                .all(|record| Record::decode(&record.name(), &record.encode()).is_ok())
        );
    }

    #[test]
    fn recovery_record_round_trips_to_local_activation_only() {
        let baseline = Descriptor::parse("O:SYG:SYD:P(A;;0xb;;;BU)").unwrap();
        // SAFETY: this descriptor is a live allocation from the Windows SDDL parser.
        let baseline = unsafe {
            std::slice::from_raw_parts(
                baseline.as_raw().cast::<u8>(),
                GetSecurityDescriptorLength(baseline.as_raw()) as usize,
            )
        }
        .to_vec();
        let permission =
            permission::extend(baseline, "S-1-5-21-1-2-3-1002", "S-1-15-2-1-2-3-4-5-6-7")
                .unwrap()
                .unwrap();
        let record = Record {
            app_id: "{6b314796-4bc4-496d-85b8-aafb6ed8b3a3}".into(),
            bindings: [
                Some(Binding {
                    class_id: "{975edf8a-00cc-4182-9353-9753ebbe63f1}".into(),
                    original_app_id: None,
                }),
                None,
            ],
            permission,
            settings: Settings::default(),
        };
        let recovered = Record::decode(&record.name(), &record.encode()).unwrap();
        assert_eq!(recovered.bindings, record.bindings);
        assert_eq!(recovered.permission, record.permission);
        let malformed = b"not-a-guid\n-\0invalid";
        assert!(Record::decode(&record.name(), malformed).is_err());

        let bytes = recovered.permission;
        // Copy to a buffer with the alignment required by Windows ACL types.
        let mut words = vec![0u32; bytes.len().div_ceil(4)];
        let descriptor = words.as_mut_ptr().cast::<std::ffi::c_void>();
        // SAFETY: the aligned destination is at least as long as this known valid descriptor.
        unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), descriptor.cast(), bytes.len()) };
        let (mut present, mut defaulted, mut acl) = (0, 0, null_mut());
        // SAFETY: the descriptor is the self-relative allocation copied above.
        assert_ne!(
            unsafe {
                GetSecurityDescriptorDacl(descriptor, &mut present, &mut acl, &mut defaulted)
            },
            0
        );
        assert_ne!(present, 0);
        assert!(!acl.is_null());
        // SAFETY: Windows returned the DACL pointer inside the live descriptor.
        assert_eq!(unsafe { (*acl).AceCount }, 3);
        for (index, expected) in [0xb, 9, 9].into_iter().enumerate() {
            let mut ace = null_mut();
            // SAFETY: the ACL is live and this index is in its verified range.
            assert_ne!(unsafe { GetAce(acl, index as u32, &mut ace) }, 0);
            // SAFETY: the descriptor was constructed with only allowed ACEs.
            assert_eq!(
                unsafe { (*ace.cast::<ACCESS_ALLOWED_ACE>()).Mask },
                expected
            );
        }
    }
}
