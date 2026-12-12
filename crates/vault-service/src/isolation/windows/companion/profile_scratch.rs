//! Clear only private scratch directories under the leased companion profile.

use std::{
    ffi::OsString,
    fs::{self, File},
    io,
    os::windows::{
        ffi::OsStringExt,
        fs::MetadataExt,
        io::{AsRawHandle, BorrowedHandle},
    },
    path::{Component, Path, PathBuf},
};

use windows_sys::Win32::{
    Storage::FileSystem::{FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT},
    UI::Shell::{GetProfilesDirectoryW, GetUserProfileDirectoryW},
};

use crate::windows_security::{pin_directory, pin_fixed_ancestors, wide_local_path};

const LOCAL_SCRATCH: &[&str] = &[r"AppData\Local\Temp", r"AppData\Local\Mexasafe\Recovery"];

pub(super) struct ProfileScratch {
    root: PathBuf,
    _ancestors: Vec<File>,
    _root: File,
}

impl ProfileScratch {
    pub(super) fn resolve(token: BorrowedHandle<'_>, account: &str) -> io::Result<Self> {
        let profiles = profile_path(|buffer, units| {
            // SAFETY: the caller supplies writable storage with this capacity.
            unsafe { GetProfilesDirectoryW(buffer, units) }
        })?;
        let root = reported_profile_path(token)?;
        Self::pin(&profiles, &root, account)
    }

    fn pin(profiles: &Path, root: &Path, account: &str) -> io::Result<Self> {
        validate_profile_root(profiles, root, account)?;
        let ancestors = pin_fixed_ancestors(root)?;
        let pinned = pin_directory(root)?;
        Ok(Self {
            root: root.to_owned(),
            _ancestors: ancestors,
            _root: pinned,
        })
    }

    pub(super) fn clear(&self) -> io::Result<()> {
        let mut first_error = None;
        for relative in LOCAL_SCRATCH {
            if let Err(error) = clear_directory(&self.root.join(relative)) {
                first_error.get_or_insert(error);
            }
        }
        first_error.map_or(Ok(()), Err)
    }
}

pub(super) fn reported_profile_path(token: BorrowedHandle<'_>) -> io::Result<PathBuf> {
    profile_path(|buffer, units| {
        // SAFETY: both output slots and the companion token are retained
        // for the duration of the native query.
        unsafe { GetUserProfileDirectoryW(token.as_raw_handle(), buffer, units) }
    })
}

fn profile_path(mut query: impl FnMut(*mut u16, *mut u32) -> i32) -> io::Result<PathBuf> {
    let mut buffer = vec![0u16; 32_768];
    let mut units = buffer.len() as u32;
    if query(buffer.as_mut_ptr(), &mut units) == 0 {
        return Err(io::Error::last_os_error());
    }
    let used = buffer
        .get(..units as usize)
        .ok_or(io::ErrorKind::InvalidData)?;
    let path = used.strip_suffix(&[0]).unwrap_or(used);
    if path.is_empty() || path.contains(&0) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(PathBuf::from(OsString::from_wide(path)))
}

fn validate_profile_root(profiles: &Path, root: &Path, account: &str) -> io::Result<()> {
    wide_local_path(profiles)?;
    wide_local_path(root)?;
    if [profiles, root].iter().any(|path| {
        path.components()
            .any(|part| matches!(part, Component::ParentDir | Component::CurDir))
    }) {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let parent = root.parent().ok_or(io::ErrorKind::PermissionDenied)?;
    let parent = parent.to_str().ok_or(io::ErrorKind::PermissionDenied)?;
    let profiles = profiles.to_str().ok_or(io::ErrorKind::PermissionDenied)?;
    let name = root
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or(io::ErrorKind::PermissionDenied)?
        .to_ascii_lowercase();
    let matches_account = name == account
        || name
            .strip_prefix(account)
            .and_then(|suffix| suffix.strip_prefix('.'))
            .is_some_and(|suffix| {
                !suffix.is_empty()
                    && suffix
                        .bytes()
                        .all(|unit| unit.is_ascii_alphanumeric() || matches!(unit, b'.' | b'-'))
            });
    if !parent.eq_ignore_ascii_case(profiles.trim_end_matches('\\')) || !matches_account {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(())
}

fn clear_directory(path: &Path) -> io::Result<()> {
    let _ancestors = match pin_fixed_ancestors(path) {
        Ok(ancestors) => ancestors,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    let _directory = match pin_directory(path) {
        Ok(directory) => directory,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    let mut first_error = None;
    for entry in fs::read_dir(path)? {
        if let Err(error) = entry.and_then(|entry| clear_entry(&entry.path()))
            && error.kind() != io::ErrorKind::NotFound
        {
            first_error.get_or_insert(error);
        }
    }
    if let Some(error) = first_error {
        return Err(error);
    }
    if fs::read_dir(path)?.next().transpose()?.is_some() {
        return Err(io::ErrorKind::DirectoryNotEmpty.into());
    }
    Ok(())
}

fn clear_entry(path: &Path) -> io::Result<()> {
    let attributes = fs::symlink_metadata(path)?.file_attributes();
    match (
        attributes & FILE_ATTRIBUTE_DIRECTORY != 0,
        attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0,
    ) {
        (true, true) => fs::remove_dir(path),
        (true, false) => fs::remove_dir_all(path),
        (false, _) => fs::remove_file(path),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs::OpenOptions, os::windows::fs::OpenOptionsExt};
    use windows_sys::Win32::{
        Foundation::ERROR_SHARING_VIOLATION, Storage::FileSystem::FILE_SHARE_READ,
    };

    #[test]
    fn rejects_profiles_outside_the_paired_account_directory() {
        let profiles = Path::new(r"C:\Users");
        let account = "mx0123456789abcdef12";
        assert!(
            validate_profile_root(
                profiles,
                Path::new(r"C:\USERS\mx0123456789abcdef12.001"),
                account
            )
            .is_ok()
        );
        for invalid in [
            r"C:\Users\operator",
            r"C:\Users\alternate\mx0123456789abcdef12",
            r"D:\Users\mx0123456789abcdef12",
            r"\\host\Profiles\mx0123456789abcdef12",
            r"C:\Users\mx0123456789abcdef12-old",
        ] {
            assert!(validate_profile_root(profiles, Path::new(invalid), account).is_err());
        }
    }

    #[test]
    fn clears_only_the_paired_profile_scratch_directories() {
        let mut id = [0; 16];
        getrandom::fill(&mut id).unwrap();
        let profiles = std::env::temp_dir().join(format!(
            "mexasafe-profile-fixture-{:032x}",
            u128::from_le_bytes(id)
        ));
        fs::create_dir(&profiles).unwrap();
        let account = "mx0123456789abcdef12";
        let root = profiles.join(account);
        let temp = root.join(LOCAL_SCRATCH[0]);
        let recovery = root.join(LOCAL_SCRATCH[1]);
        fs::create_dir_all(temp.join("nested")).unwrap();
        fs::create_dir_all(&recovery).unwrap();
        fs::write(temp.join("nested").join("draft"), b"workspace scratch").unwrap();
        fs::write(recovery.join("draft"), b"companion recovery").unwrap();
        let config = root.join("config");
        let other_user = profiles.join("operator");
        fs::write(&config, b"companion configuration").unwrap();
        fs::write(&other_user, b"unrelated profile fixture").unwrap();
        fs::hard_link(&config, temp.join("nested").join("readonly")).unwrap();
        fs::hard_link(&config, recovery.join("readonly")).unwrap();
        let original_permissions = fs::metadata(&config).unwrap().permissions();
        let mut readonly = original_permissions.clone();
        readonly.set_readonly(true);
        fs::set_permissions(&config, readonly).unwrap();
        let held_path = temp.join("held");
        fs::write(&held_path, b"scratch with an open handle").unwrap();
        let held = OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .open(&held_path)
            .unwrap();

        let scratch = ProfileScratch::pin(&profiles, &root, account).unwrap();
        let first_clear = scratch.clear();
        let held_remained = held_path.is_file();
        let nested_removed = !temp.join("nested").exists();
        let recovery_empty = fs::read_dir(&recovery).unwrap().next().is_none();
        drop(held);
        let second_clear = scratch.clear();
        let idempotent_clear = scratch.clear();
        let temp_empty = fs::read_dir(&temp).unwrap().next().is_none();
        let config_content = fs::read(&config).unwrap();
        let config_readonly = fs::metadata(&config).unwrap().permissions().readonly();
        let other_content = fs::read(&other_user).unwrap();
        drop(scratch);
        fs::set_permissions(&config, original_permissions).unwrap();
        fs::remove_dir_all(profiles).unwrap();

        assert_eq!(
            first_clear.unwrap_err().raw_os_error(),
            Some(ERROR_SHARING_VIOLATION as i32)
        );
        assert!(held_remained);
        assert!(nested_removed);
        second_clear.unwrap();
        idempotent_clear.unwrap();
        assert!(temp_empty);
        assert!(recovery_empty);
        assert_eq!(config_content, b"companion configuration");
        assert!(config_readonly);
        assert_eq!(other_content, b"unrelated profile fixture");
    }
}
