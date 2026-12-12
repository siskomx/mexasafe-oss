//! Handle-owned attachment and partition identity checks for a profile VHDX.

use std::{
    fs::{File, OpenOptions},
    io,
    os::windows::{
        fs::OpenOptionsExt,
        io::{AsRawHandle, OwnedHandle},
    },
    path::Path,
    ptr::{null, null_mut},
    time::Duration,
};

use windows_sys::Win32::{
    Foundation::{ERROR_FILE_NOT_FOUND, ERROR_NOT_READY, ERROR_PATH_NOT_FOUND},
    Storage::{
        FileSystem::{FILE_SHARE_READ, FILE_SHARE_WRITE, IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS},
        Vhd::{
            ATTACH_VIRTUAL_DISK_FLAG_NO_DRIVE_LETTER, ATTACH_VIRTUAL_DISK_PARAMETERS,
            ATTACH_VIRTUAL_DISK_VERSION_1, AttachVirtualDisk, GetVirtualDiskPhysicalPath,
            OPEN_VIRTUAL_DISK_FLAG_NO_PARENTS, OPEN_VIRTUAL_DISK_PARAMETERS,
            OPEN_VIRTUAL_DISK_PARAMETERS_0, OPEN_VIRTUAL_DISK_PARAMETERS_0_0,
            OPEN_VIRTUAL_DISK_RW_DEPTH_DEFAULT, OPEN_VIRTUAL_DISK_VERSION_1, OpenVirtualDisk,
            VIRTUAL_DISK_ACCESS_ATTACH_RW, VIRTUAL_DISK_ACCESS_GET_INFO, VIRTUAL_STORAGE_TYPE,
            VIRTUAL_STORAGE_TYPE_DEVICE_VHDX, VIRTUAL_STORAGE_TYPE_VENDOR_MICROSOFT,
        },
    },
    System::{IO::DeviceIoControl, Ioctl::VOLUME_DISK_EXTENTS},
};

use crate::{
    ipc::windows::own_token,
    windows_security::{Descriptor, wide_local_path},
};

/// Closing the returned handle removes the attachment. The caller pins the
/// verified image and its ancestors for at least as long as it holds the handle.
pub(super) fn attach(
    image: &Path,
    volume: &str,
    companion_sid: &str,
    helper_logon_sid: Option<&str>,
) -> io::Result<OwnedHandle> {
    let security = attachment_security(companion_sid, helper_logon_sid)?;
    let path = wide_local_path(image)?;
    let storage = VIRTUAL_STORAGE_TYPE {
        DeviceId: VIRTUAL_STORAGE_TYPE_DEVICE_VHDX,
        VendorId: VIRTUAL_STORAGE_TYPE_VENDOR_MICROSOFT,
    };
    let open = OPEN_VIRTUAL_DISK_PARAMETERS {
        Version: OPEN_VIRTUAL_DISK_VERSION_1,
        Anonymous: OPEN_VIRTUAL_DISK_PARAMETERS_0 {
            Version1: OPEN_VIRTUAL_DISK_PARAMETERS_0_0 {
                RWDepth: OPEN_VIRTUAL_DISK_RW_DEPTH_DEFAULT,
            },
        },
    };
    let mut handle = null_mut();
    // SAFETY: the fixed VHDX type, terminated path and versioned parameters
    // stay live. Windows writes an owned handle on success.
    status(unsafe {
        OpenVirtualDisk(
            &storage,
            path.as_ptr(),
            VIRTUAL_DISK_ACCESS_ATTACH_RW | VIRTUAL_DISK_ACCESS_GET_INFO,
            OPEN_VIRTUAL_DISK_FLAG_NO_PARENTS,
            &open,
            &mut handle,
        )
    })?;
    let disk = own_token(handle)?;
    let attach = ATTACH_VIRTUAL_DISK_PARAMETERS {
        Version: ATTACH_VIRTUAL_DISK_VERSION_1,
        ..Default::default()
    };
    // SAFETY: the disk, descriptor and parameters remain live during this
    // synchronous attach. Omitting PERMANENT_LIFETIME leaves disk as owner.
    status(unsafe {
        AttachVirtualDisk(
            disk.as_raw_handle(),
            security.as_raw(),
            ATTACH_VIRTUAL_DISK_FLAG_NO_DRIVE_LETTER,
            0,
            &attach,
            null(),
        )
    })?;
    verify_volume(&disk, volume)?;
    Ok(disk)
}

fn attachment_security(
    companion_sid: &str,
    helper_logon_sid: Option<&str>,
) -> io::Result<Descriptor> {
    if !vault_protocol::windows::companion::valid_operator_sid(companion_sid) {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let mut security = format!("O:BAD:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGWGX;;;{companion_sid})");
    // Only a Windows-generated helper logon SID can receive the setup rights.
    if let Some(sid) = helper_logon_sid {
        let valid = sid
            .strip_prefix("S-1-5-5-")
            .and_then(|tail| tail.split_once('-'))
            .is_some_and(|(high, low)| {
                [high, low].into_iter().all(|part| {
                    part.parse::<u32>()
                        .is_ok_and(|part_id| part_id.to_string() == part)
                })
            });
        if !valid {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        security.push_str(&format!("(A;;WDWOSD;;;{sid})"));
    }
    Descriptor::parse(&security)
}

#[cfg(test)]
#[test]
fn attachment_grants_setup_rights_only_to_the_helper_logon() {
    use windows_sys::Win32::Security::{ACCESS_ALLOWED_ACE, GetAce, GetSecurityDescriptorDacl};

    let user = "S-1-5-21-100-200-300-1001";
    assert!(attachment_security(user, Some(user)).is_err());
    assert!(attachment_security(user, Some("S-1-5-5-1-2)(A;;GA;;;WD")).is_err());
    let descriptor = attachment_security(user, Some("S-1-5-5-1-2")).unwrap();
    let mut present = 0;
    let mut acl = null_mut();
    let mut defaulted = 0;
    // SAFETY: the parsed descriptor owns the ACL and each entry until it drops.
    unsafe {
        assert_ne!(
            GetSecurityDescriptorDacl(descriptor.as_raw(), &mut present, &mut acl, &mut defaulted),
            0
        );
        assert_ne!(present, 0);
        assert!(!acl.is_null());
        assert_eq!((*acl).AceCount, 4);
        let mut entry = null_mut();
        assert_ne!(GetAce(acl, 2, &mut entry), 0);
        assert_eq!((*entry.cast::<ACCESS_ALLOWED_ACE>()).Mask, 0xe000_0000);
        assert_ne!(GetAce(acl, 3, &mut entry), 0);
        assert_eq!((*entry.cast::<ACCESS_ALLOWED_ACE>()).Mask, 0x000d_0000);
    }
}

pub(super) fn verify_volume(disk: &OwnedHandle, volume: &str) -> io::Result<()> {
    let expected = attached_disk_number(disk)?;
    if volume_disk_number(volume)? != expected {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(())
}

fn attached_disk_number(disk: &OwnedHandle) -> io::Result<u32> {
    let mut path = [0u16; 128];
    let mut bytes = size_of_val(&path) as u32;
    // SAFETY: the disk is held and both writable results stay live.
    status(unsafe {
        GetVirtualDiskPhysicalPath(disk.as_raw_handle(), &mut bytes, path.as_mut_ptr())
    })?;
    let end = path
        .iter()
        .position(|unit| *unit == 0)
        .ok_or(io::ErrorKind::InvalidData)?;
    let path = String::from_utf16(&path[..end]).map_err(|_| io::ErrorKind::InvalidData)?;
    path.strip_prefix(r"\\.\PhysicalDrive")
        .and_then(|number| number.parse().ok())
        .ok_or_else(|| io::ErrorKind::InvalidData.into())
}

fn volume_disk_number(volume: &str) -> io::Result<u32> {
    let device = volume
        .strip_suffix('\\')
        .ok_or(io::ErrorKind::InvalidData)?;
    let mut attempt = 0;
    loop {
        match OpenOptions::new()
            .access_mode(0)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .open(device)
            .and_then(|device| device_disk_number(&device))
        {
            Err(error)
                if attempt < 20
                    && matches!(
                        error.raw_os_error().map(|code| code as u32),
                        Some(ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND | ERROR_NOT_READY)
                    ) =>
            {
                attempt += 1;
                std::thread::sleep(Duration::from_millis(50));
            }
            result => return result,
        }
    }
}

fn device_disk_number(device: &File) -> io::Result<u32> {
    let mut extents = VOLUME_DISK_EXTENTS::default();
    let mut written = 0;
    // SAFETY: the device handle and correctly sized output remain live.
    let ok = unsafe {
        DeviceIoControl(
            device.as_raw_handle(),
            IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS,
            null(),
            0,
            (&mut extents as *mut VOLUME_DISK_EXTENTS).cast(),
            size_of_val(&extents) as u32,
            &mut written,
            null_mut(),
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    if written as usize != size_of_val(&extents) || extents.NumberOfDiskExtents != 1 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(extents.Extents[0].DiskNumber)
}

fn status(code: u32) -> io::Result<()> {
    if code == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(code as i32))
    }
}
