//! Pin the empty placeholder on an already provisioned workspace volume.

use std::{
    io,
    os::windows::io::{AsHandle, AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle},
    path::PathBuf,
    ptr,
};

use crate::{
    installed_policy::workspace_volume_root,
    ipc::windows::{native_sid_text, service_user_sid},
    windows_security::Descriptor,
};
use vault_protocol::broker::export::valid_windows_file_name;
use windows_sys::Win32::{
    Foundation::{
        ERROR_DEVICE_NOT_CONNECTED, ERROR_FILE_NOT_FOUND, ERROR_INVALID_DRIVE, ERROR_NOT_READY,
        ERROR_PATH_NOT_FOUND, INVALID_HANDLE_VALUE,
    },
    Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, CreateFileW, DELETE, FILE_ADD_FILE, FILE_ATTRIBUTE_DIRECTORY,
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_NAME_NORMALIZED, FILE_READ_ATTRIBUTES,
        FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_TRAVERSE, FILE_TYPE_DISK,
        GetFileInformationByHandle, GetFileType, GetFinalPathNameByHandleW, OPEN_EXISTING,
        READ_CONTROL, SYNCHRONIZE, VOLUME_NAME_GUID, WRITE_DAC,
    },
};

const PLACEHOLDER: &str = "MexasafeWorkspacePlaceholder";
const PLACEHOLDER_ACCESS: u32 = FILE_READ_ATTRIBUTES | READ_CONTROL | WRITE_DAC | SYNCHRONIZE;
const ROOT_ACCESS: u32 = PLACEHOLDER_ACCESS | FILE_TRAVERSE;

/// Holds the exact volume-bound handle from admission through detach.
/// The trusted provisioner supplies a private volume with the root
/// placeholder already present and controls its access and unmount.
pub struct ProvisionedVolume {
    root: String,
    directory: OwnedHandle,
    placeholder: OwnedHandle,
    broker_sid: String,
    app_grant: bool,
}

impl ProvisionedVolume {
    pub(super) fn open(root: String) -> io::Result<Option<Self>> {
        let root = workspace_volume_root(&root).ok_or(io::ErrorKind::InvalidInput)?;
        let path = format!("{root}{PLACEHOLDER}");
        let broker_sid = service_user_sid().map_err(|_| io::ErrorKind::PermissionDenied)?;
        let directory = match open_object(&root, ROOT_ACCESS, FILE_FLAG_BACKUP_SEMANTICS) {
            Ok(directory) => directory,
            Err(error)
                if matches!(
                    error.raw_os_error().map(|code| code as u32),
                    Some(
                        ERROR_DEVICE_NOT_CONNECTED
                            | ERROR_FILE_NOT_FOUND
                            | ERROR_INVALID_DRIVE
                            | ERROR_NOT_READY
                            | ERROR_PATH_NOT_FOUND
                    )
                ) =>
            {
                return Ok(None);
            }
            Err(error) => return Err(error),
        };
        let directory_info = file_info(directory.as_handle())?;
        let placeholder = open_object(&path, PLACEHOLDER_ACCESS, 0)?;
        let info = file_info(placeholder.as_handle())?;
        if directory_info.dwVolumeSerialNumber != info.dwVolumeSerialNumber
            || info.nNumberOfLinks != 1
            || info.nFileSizeHigh != 0
            || info.nFileSizeLow != 0
            || !checked_path(directory.as_handle(), &root, "")?
            || !checked_path(placeholder.as_handle(), &root, PLACEHOLDER)?
            || !access_policy(&broker_sid, ROOT_ACCESS, None)?
                .matches_file(directory.as_handle(), FILE_ATTRIBUTE_DIRECTORY)?
            || !access_policy(&broker_sid, PLACEHOLDER_ACCESS, None)?
                .matches_file(placeholder.as_handle(), 0)?
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(Some(Self {
            root,
            directory,
            placeholder,
            broker_sid,
            app_grant: false,
        }))
    }

    pub fn document_path(&self, leaf: &str) -> io::Result<PathBuf> {
        if !valid_windows_file_name(leaf) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        Ok(PathBuf::from(format!("{}{leaf}", self.root)))
    }

    pub(super) fn placeholder(&self) -> BorrowedHandle<'_> {
        self.placeholder.as_handle()
    }

    pub(super) fn grant_app(&mut self, container: &[u8]) -> io::Result<()> {
        let sid = native_sid_text(container).map_err(|_| io::ErrorKind::PermissionDenied)?;
        if self.app_grant || !sid.starts_with("S-1-15-2-") {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let file = access_policy(
            &self.broker_sid,
            PLACEHOLDER_ACCESS,
            Some((&sid, FILE_GENERIC_READ | FILE_GENERIC_WRITE | DELETE)),
        )?;
        let directory = access_policy(
            &self.broker_sid,
            ROOT_ACCESS,
            Some((&sid, FILE_GENERIC_READ | FILE_TRAVERSE | FILE_ADD_FILE)),
        )?;
        self.app_grant = true;
        apply_verified(&file, self.placeholder.as_handle())?;
        apply_verified(&directory, self.directory.as_handle())
    }

    pub(super) fn clear_app(&mut self) -> io::Result<()> {
        if !self.app_grant {
            return Ok(());
        }
        let directory = access_policy(&self.broker_sid, ROOT_ACCESS, None)
            .and_then(|policy| apply_verified(&policy, self.directory.as_handle()));
        let file = access_policy(&self.broker_sid, PLACEHOLDER_ACCESS, None)
            .and_then(|policy| apply_verified(&policy, self.placeholder.as_handle()));
        directory.and(file)?;
        self.app_grant = false;
        Ok(())
    }
}

fn access_policy(broker: &str, access: u32, app: Option<(&str, u32)>) -> io::Result<Descriptor> {
    let grant = app.map_or_else(String::new, |(sid, access)| {
        format!("(A;;{access:#010x};;;{sid})")
    });
    Descriptor::parse(&format!(
        "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;{access:#010x};;;{broker}){grant}"
    ))
}

fn apply_verified(policy: &Descriptor, handle: BorrowedHandle<'_>) -> io::Result<()> {
    policy.apply_protected_file_dacl(handle)?;
    if !policy.matches_kernel_object(handle)? {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(())
}

fn open_object(path: &str, access: u32, flags: u32) -> io::Result<OwnedHandle> {
    let wide: Vec<u16> = path.encode_utf16().chain([0]).collect();
    // SAFETY: the canonical volume-GUID path is terminated. Open a
    // synchronous, non-inheritable handle to the existing object.
    let raw = unsafe {
        CreateFileW(
            wide.as_ptr(),
            access,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT | flags,
            ptr::null_mut(),
        )
    };
    if raw == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: successful CreateFileW returned an owned file handle.
    Ok(unsafe { OwnedHandle::from_raw_handle(raw) })
}

fn file_info(handle: BorrowedHandle<'_>) -> io::Result<BY_HANDLE_FILE_INFORMATION> {
    let raw = handle.as_raw_handle();
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: the owned handle and writable information buffer stay live.
    unsafe {
        if GetFileType(raw) != FILE_TYPE_DISK {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        if GetFileInformationByHandle(raw, &mut info) == 0 {
            return Err(io::Error::last_os_error());
        }
    }
    if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }

    Ok(info)
}

fn checked_path(handle: BorrowedHandle<'_>, root: &str, leaf: &str) -> io::Result<bool> {
    let mut resolved = [0; 128];
    // SAFETY: Windows writes at most the provided buffer size.
    let count = unsafe {
        GetFinalPathNameByHandleW(
            handle.as_raw_handle(),
            resolved.as_mut_ptr(),
            resolved.len() as u32,
            VOLUME_NAME_GUID | FILE_NAME_NORMALIZED,
        )
    } as usize;
    if count == 0 {
        return Err(io::Error::last_os_error());
    }
    if count >= resolved.len() {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let actual = String::from_utf16(&resolved[..count]).map_err(|_| io::ErrorKind::InvalidData)?;
    Ok(actual
        .strip_suffix(leaf)
        .is_some_and(|actual_root| actual_root.eq_ignore_ascii_case(root)))
}
