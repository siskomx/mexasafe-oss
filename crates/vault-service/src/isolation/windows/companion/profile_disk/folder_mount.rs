//! A private folder alias for the verified profile volume.

use std::{
    fs::{self, OpenOptions},
    io,
    os::windows::{
        fs::{MetadataExt, OpenOptionsExt},
        io::AsHandle,
    },
    path::PathBuf,
};

use windows_sys::Win32::{
    Foundation::ERROR_ALREADY_EXISTS,
    Storage::FileSystem::{
        CreateDirectoryW, DeleteVolumeMountPointW, FILE_ATTRIBUTE_DIRECTORY,
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_SHARE_READ, FILE_SHARE_WRITE, GetVolumeNameForVolumeMountPointW, SetVolumeMountPointW,
    },
};

use crate::windows_security::{Descriptor, wide_local_path};

use super::{DIRECTORY_DACL, require_volume_guid_path};

pub(super) struct FolderMount {
    path: PathBuf,
    wide: Vec<u16>,
    volume: String,
    mounted: bool,
    placeholder: bool,
}

impl FolderMount {
    pub(super) fn open(path: PathBuf, volume: &str) -> io::Result<Self> {
        require_volume_guid_path(volume.as_bytes())?;
        let directory = wide_local_path(&path)?;
        let mut wide = directory[..directory.len() - 1].to_vec();
        wide.extend([u16::from(b'\\'), 0]);
        let security = Descriptor::parse(DIRECTORY_DACL)?;
        let attributes = security.attributes();
        // SAFETY: the fixed local path and protected attributes remain live.
        let created = unsafe { CreateDirectoryW(directory.as_ptr(), &attributes) } != 0;
        if !created {
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(ERROR_ALREADY_EXISTS as i32) {
                return Err(error);
            }
        }
        let mut mount = Self {
            path,
            wide,
            volume: volume.to_owned(),
            mounted: false,
            placeholder: created,
        };
        let entry = OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(&mount.path)?;
        let flags = entry.metadata()?.file_attributes();
        if flags & FILE_ATTRIBUTE_DIRECTORY == 0
            || !security.matches_kernel_object(entry.as_handle())?
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        drop(entry);
        if flags & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            mount.verify_volume()?;
            mount.mounted = true;
        } else {
            if fs::read_dir(&mount.path)?.next().transpose()?.is_some() {
                return Err(io::ErrorKind::DirectoryNotEmpty.into());
            }
            let volume: Vec<_> = volume.encode_utf16().chain([0]).collect();
            // SAFETY: both paths are terminated and the runtime owns the
            // empty directory below a pinned, administrator-only parent.
            if unsafe { SetVolumeMountPointW(mount.wide.as_ptr(), volume.as_ptr()) } == 0 {
                return Err(io::Error::last_os_error());
            }
            mount.mounted = true;
            mount.verify_volume()?;
        }
        mount.placeholder = true;
        Ok(mount)
    }

    pub(super) fn path(&self) -> &std::path::Path {
        &self.path
    }

    pub(super) fn close(&mut self) -> io::Result<()> {
        if self.mounted {
            self.verify_volume()?;
            // SAFETY: the path is live and still names the verified volume.
            if unsafe { DeleteVolumeMountPointW(self.wide.as_ptr()) } == 0 {
                return Err(io::Error::last_os_error());
            }
            self.mounted = false;
        }
        if self.placeholder {
            fs::remove_dir(&self.path)?;
            self.placeholder = false;
        }
        Ok(())
    }

    pub(super) fn verify_volume(&self) -> io::Result<()> {
        let mut volume = [0u16; 64];
        // SAFETY: the terminated mount point and output buffer remain live.
        if unsafe {
            GetVolumeNameForVolumeMountPointW(
                self.wide.as_ptr(),
                volume.as_mut_ptr(),
                volume.len() as u32,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        let end = volume
            .iter()
            .position(|unit| *unit == 0)
            .ok_or(io::ErrorKind::InvalidData)?;
        let volume = String::from_utf16(&volume[..end]).map_err(|_| io::ErrorKind::InvalidData)?;
        if !volume.eq_ignore_ascii_case(&self.volume) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(())
    }
}

impl Drop for FolderMount {
    fn drop(&mut self) {
        if let Err(error) = self.close() {
            eprintln!("Mexasafe companion profile folder teardown: {error}");
        }
    }
}
