//! Verify the profile disk record produced by the companion installer.

mod attachment;
mod binding;
mod bitlocker;
mod folder_mount;
mod recovery_proof;

use std::{
    cell::RefCell,
    ffi::OsString,
    fs::{File, OpenOptions},
    io::{self, Read},
    os::windows::{
        ffi::OsStringExt,
        fs::OpenOptionsExt,
        io::{AsHandle, BorrowedHandle, OwnedHandle},
    },
    path::{Path, PathBuf},
    ptr::null_mut,
    rc::Rc,
};

use windows_sys::{
    Win32::{
        Storage::FileSystem::{FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ, FILE_SHARE_WRITE},
        System::{
            Com::CoTaskMemFree,
            Registry::{HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ, RRF_SUBKEY_WOW6464KEY, RegGetValueW},
        },
        UI::Shell::{FOLDERID_ProgramFiles, SHGetKnownFolderPath},
    },
    core::w,
};

use crate::{
    ipc::windows::token_logon_sid,
    windows_security::{Descriptor, open_checked_directory, pin_fixed_ancestors},
};

use super::{Error, PASSWORD_UNITS, read_profile_password, registry_status};

const ROOT: &str = "MexasafeCompanionProfiles";
const DIRECTORY_DACL: &str = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
const FILE_DACL: &str = "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)";
const FILE_DACL_AUTO_INHERITED: &str = "O:BAD:PAI(A;;FA;;;SY)(A;;FA;;;BA)";
const VOLUME_PATH_BYTES: usize = 49;

pub(super) fn open_profile_storage(
    companion_sid: &str,
    logon_helper: impl FnOnce() -> Result<OwnedHandle, Error>,
) -> Result<Option<ProfileAttachment>, Error> {
    if is_home_edition()? {
        return Ok(None);
    }

    let directory = program_files()
        .map_err(|error| Error::Windows("companion profile disk directory", error))?
        .join(ROOT)
        .join(companion_sid);
    let record = verify_record(&directory)
        .map_err(|error| Error::Windows("companion profile disk record", error))?;
    let helper = logon_helper()?;
    let logon_sid = token_logon_sid(helper.as_handle()).map_err(Error::Identity)?;
    let password = read_profile_password(companion_sid)?;
    let disk = UnlockedProfileDisk::open(
        record,
        companion_sid,
        Some(&logon_sid),
        &password[..PASSWORD_UNITS],
    )?;
    Ok(Some(ProfileAttachment {
        disk: SharedProfileDisk::new(disk),
        helper: Rc::new(helper),
    }))
}

#[derive(Clone)]
pub(super) struct ProfileAttachment {
    pub(super) disk: SharedProfileDisk,
    helper: Rc<OwnedHandle>,
}

impl ProfileAttachment {
    pub(super) fn helper_token(&self) -> BorrowedHandle<'_> {
        self.helper.as_ref().as_handle()
    }
}

/// The companion endpoint schedules its leases on one thread. The final
/// owner closes the mounted profile only after its Windows hive is unloaded.
#[derive(Clone)]
pub(super) struct SharedProfileDisk(Rc<RefCell<UnlockedProfileDisk>>);

impl SharedProfileDisk {
    fn new(disk: UnlockedProfileDisk) -> Self {
        Self(Rc::new(RefCell::new(disk)))
    }

    pub(super) fn require_bound_profile(&self, companion_sid: &str) -> Result<PathBuf, Error> {
        self.0.borrow_mut().require_bound_profile(companion_sid)
    }

    pub(super) fn lock_if_last(&self) -> Result<(), Error> {
        if Rc::strong_count(&self.0) == 1 {
            self.0.borrow_mut().lock()?;
        }
        Ok(())
    }

    pub(super) fn record_reopen_if_last(&self) -> Result<(), Error> {
        if Rc::strong_count(&self.0) == 1 {
            let disk = self.0.borrow();
            let folder = disk.folder.as_ref().ok_or(Error::InvalidPairing)?;
            disk.verify_volume()
                .and_then(|()| folder.verify_volume())
                .and_then(|()| recovery_proof::record(folder.path()))
                .map_err(|error| {
                    Error::Windows("record encrypted companion profile reopen", error)
                })?;
        }
        Ok(())
    }
}

fn is_home_edition() -> Result<bool, Error> {
    let mut edition = [0u16; 64];
    let mut bytes = size_of_val(&edition) as u32;
    // SAFETY: the fixed registry names are terminated. The edition and length
    // buffers stay writable for this bounded REG_SZ query.
    let status = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            w!("SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion"),
            w!("EditionID"),
            RRF_RT_REG_SZ | RRF_SUBKEY_WOW6464KEY,
            null_mut(),
            edition.as_mut_ptr().cast(),
            &mut bytes,
        )
    };
    registry_status(status, "RegGetValueW(EditionID)")?;
    if !bytes.is_multiple_of(2) {
        return Err(Error::InvalidPairing);
    }
    let Some([edition @ .., 0]) = edition.get(..(bytes / 2) as usize) else {
        return Err(Error::InvalidPairing);
    };
    let edition = String::from_utf16(edition).map_err(|_| Error::InvalidPairing)?;
    Ok(
        ["Core", "CoreN", "CoreSingleLanguage", "CoreCountrySpecific"]
            .iter()
            .any(|home| edition.eq_ignore_ascii_case(home)),
    )
}

fn program_files() -> io::Result<PathBuf> {
    let mut path = null_mut();
    // SAFETY: this retrieves the machine known folder into a writable pointer.
    let result = unsafe { SHGetKnownFolderPath(&FOLDERID_ProgramFiles, 0, null_mut(), &mut path) };
    let directory = if result < 0 || path.is_null() {
        Err(io::Error::other(format!(
            "SHGetKnownFolderPath HRESULT {result:#010x}"
        )))
    } else {
        // SAFETY: on success, the API gives us a live terminated allocation.
        let wide = unsafe {
            let mut length = 0;
            while *path.add(length) != 0 {
                length += 1;
            }
            std::slice::from_raw_parts(path, length)
        };
        Ok(PathBuf::from(OsString::from_wide(wide)))
    };
    // SAFETY: the API uses the COM task allocator and accepts null.
    unsafe { CoTaskMemFree(path.cast()) };
    directory
}

struct ProfileDiskRecord {
    image_path: PathBuf,
    volume_path: String,
    _pins: Vec<File>,
}

struct UnlockedProfileDisk {
    pinned_profile: Option<File>,
    folder: Option<folder_mount::FolderMount>,
    attachment: Option<OwnedHandle>,
    record: ProfileDiskRecord,
}

impl UnlockedProfileDisk {
    fn open(
        record: ProfileDiskRecord,
        companion_sid: &str,
        helper_logon_sid: Option<&str>,
        password: &[u16],
    ) -> Result<Self, Error> {
        let attachment = attachment::attach(
            &record.image_path,
            &record.volume_path,
            companion_sid,
            helper_logon_sid,
        )
        .map_err(|error| Error::Windows("companion profile disk attachment", error))?;
        let mut disk = Self {
            pinned_profile: None,
            folder: None,
            record,
            attachment: Some(attachment),
        };
        bitlocker::run(&disk.record.volume_path, Some(password))
            .map_err(|error| Error::Windows("companion profile disk unlock", error))?;
        let folder = folder_mount::FolderMount::open(
            disk.record.image_path.with_file_name("mounted"),
            &disk.record.volume_path,
        )
        .map_err(|error| Error::Windows("companion profile folder mount", error))?;
        disk.folder = Some(folder);
        Ok(disk)
    }

    pub(super) fn require_bound_profile(&mut self, companion_sid: &str) -> Result<PathBuf, Error> {
        let folder = self.folder.as_ref().ok_or(Error::InvalidPairing)?;
        let result = self
            .verify_volume()
            .and_then(|_| folder.verify_volume())
            .and_then(|_| binding::verify(companion_sid, folder.path()))
            .map_err(|error| Error::Windows("companion encrypted profile binding", error))?;
        let (path, pin) = result;
        self.pinned_profile = Some(pin);
        Ok(path)
    }

    fn verify_volume(&self) -> io::Result<()> {
        let disk = self
            .attachment
            .as_ref()
            .ok_or(io::ErrorKind::NotConnected)?;
        attachment::verify_volume(disk, &self.record.volume_path)
    }

    pub(super) fn lock(&mut self) -> Result<(), Error> {
        drop(self.pinned_profile.take());
        let unmount = self
            .folder
            .as_mut()
            .map_or(Ok(()), folder_mount::FolderMount::close)
            .map_err(|error| Error::Windows("companion profile folder unmount", error));
        if unmount.is_ok() {
            self.folder = None;
        }
        if self.attachment.is_some() {
            self.verify_volume()
                .and_then(|()| bitlocker::run(&self.record.volume_path, None))
                .map_err(|error| Error::Windows("companion profile disk lock", error))?;
            // Keep the locked volume attached if its mount alias still needs a retry.
            if unmount.is_ok() {
                self.attachment = None;
            }
        }
        unmount
    }
}

impl Drop for UnlockedProfileDisk {
    fn drop(&mut self) {
        if let Err(error) = self.lock() {
            eprintln!("Mexasafe profile disk teardown: {error:?}");
        }
    }
}

fn verify_record(directory: &Path) -> io::Result<ProfileDiskRecord> {
    let image_path = directory.join("profile.vhdx");
    let mut pins = pin_fixed_ancestors(&image_path)?;
    let descriptor = Descriptor::parse(DIRECTORY_DACL)?;
    let root = directory.parent().ok_or(io::ErrorKind::InvalidInput)?;
    pins.push(open_checked_directory(root, &descriptor)?);
    pins.push(open_checked_directory(directory, &descriptor)?);
    pins.push(open_protected_file(
        &image_path,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
    )?);
    let record = open_protected_file(&directory.join("volume.txt"), FILE_SHARE_READ)?;
    let mut bytes = Vec::new();
    (&record)
        .take((VOLUME_PATH_BYTES + 1) as u64)
        .read_to_end(&mut bytes)?;
    let volume_path = require_volume_guid_path(&bytes)?.to_owned();
    pins.push(record);
    Ok(ProfileDiskRecord {
        image_path,
        volume_path,
        _pins: pins,
    })
}

fn open_protected_file(path: &Path, sharing: u32) -> io::Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .share_mode(sharing)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    if !Descriptor::parse(FILE_DACL)?.matches_file(file.as_handle(), 0)?
        && !Descriptor::parse(FILE_DACL_AUTO_INHERITED)?.matches_file(file.as_handle(), 0)?
    {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(file)
}

fn require_volume_guid_path(bytes: &[u8]) -> io::Result<&str> {
    let valid = bytes
        .strip_prefix(br"\\?\Volume{")
        .and_then(|bytes| bytes.strip_suffix(br"}\"))
        .is_some_and(|guid| {
            guid.len() == 36
                && guid.iter().enumerate().all(|(index, byte)| {
                    if matches!(index, 8 | 13 | 18 | 23) {
                        *byte == b'-'
                    } else {
                        byte.is_ascii_hexdigit()
                    }
                })
        });
    if !valid {
        return Err(io::ErrorKind::InvalidData.into());
    }
    std::str::from_utf8(bytes).map_err(|_| io::ErrorKind::InvalidData.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_record_accepts_only_a_complete_volume_guid_path() {
        assert!(
            require_volume_guid_path(br"\\?\Volume{d1e2e38b-0caa-4293-aafe-2db65975ee69}\").is_ok()
        );
        for record in [
            br"\\?\Volume{d1e2e38b-0caa-4293-aafe-2db65975ee69}\other".as_slice(),
            br"C:\".as_slice(),
            br"\\?\Volume{d1e2e38b-0caa-4293-aafe-2db65975ee6z}\".as_slice(),
            br"\\?\Volume{d1e2e38b-0caa-4293-aafe-2db65975ee69}".as_slice(),
        ] {
            assert!(require_volume_guid_path(record).is_err());
        }
    }

    #[test]
    #[ignore = "requires an elevated disposable BitLocker VHDX provisioning fixture"]
    fn encrypted_profile_attachment_verifies_the_recorded_volume() {
        use super::super::with_privileges;
        use windows_sys::Win32::Security::SE_MANAGE_VOLUME_NAME;

        let path = PathBuf::from(std::env::var_os("MEXASAFE_PROFILE_DISK_FIXTURE").unwrap());
        let record = verify_record(&path).unwrap();
        let sid = path.file_name().and_then(|name| name.to_str()).unwrap();
        assert!(vault_protocol::windows::companion::valid_operator_sid(sid));
        with_privileges(&[SE_MANAGE_VOLUME_NAME], || {
            let disk = attachment::attach(&record.image_path, &record.volume_path, sid, None)
                .map_err(|error| Error::Windows("attach recorded volume", error))?;
            drop(disk);
            assert!(
                attachment::attach(
                    &record.image_path,
                    r"\\?\Volume{ffffffff-ffff-ffff-ffff-ffffffffffff}\",
                    sid,
                    None,
                )
                .is_err()
            );
            let password = read_profile_password(sid)?;
            let mut disk =
                UnlockedProfileDisk::open(record, sid, None, &password[..PASSWORD_UNITS])?;
            drop(password);
            if std::env::var_os("MEXASAFE_PROFILE_BOUND_FIXTURE").is_some() {
                let profile = disk.require_bound_profile(sid)?;
                assert!(profile.join("NTUSER.DAT").is_file());
                if std::env::var_os("MEXASAFE_MIGRATED_PROFILE_FIXTURE").is_some() {
                    let marker = profile.join(r"AppData\Local\Mexasafe-migration-marker.txt");
                    assert_eq!(
                        std::fs::read(&marker).unwrap(),
                        b"existing synthetic companion profile"
                    );
                    if std::env::var_os("MEXASAFE_PROFILE_RECOVERY_FIXTURE").is_some() {
                        let recovery = disk.folder.as_ref().unwrap().path().join("legacy-recovery");
                        let copy =
                            recovery.join(r"profile\AppData\Local\Mexasafe-migration-marker.txt");
                        assert_eq!(
                            std::fs::read(&copy).unwrap(),
                            b"existing synthetic companion profile"
                        );
                        let stream = format!("{}:MexasafeRecovery", copy.display());
                        assert_eq!(std::fs::read(stream).unwrap(), b"synthetic private stream");
                        let manifest =
                            std::fs::read_to_string(recovery.join("entries.jsonl")).unwrap();
                        assert!(manifest.contains("MexasafeRecovery"));
                    }
                }
            }
            let mount = disk.folder.as_ref().unwrap().path().to_owned();
            let marker = mount.join("fixture-marker.txt");
            std::fs::write(&marker, b"temporary-profile-disk-fixture")
                .map_err(|error| Error::Windows("write unlocked fixture marker", error))?;
            let volume_marker = Path::new(&disk.record.volume_path).join("fixture-marker.txt");
            assert_eq!(
                std::fs::read(&volume_marker).unwrap(),
                b"temporary-profile-disk-fixture"
            );
            let first = SharedProfileDisk::new(disk);
            let last = first.clone();
            first.record_reopen_if_last()?;
            first.lock_if_last()?;
            drop(first);
            assert_eq!(
                std::fs::read(&marker).unwrap(),
                b"temporary-profile-disk-fixture"
            );
            if std::env::var_os("MEXASAFE_PROFILE_RECOVERY_FIXTURE").is_some() {
                let receipt = mount.join(r"legacy-recovery\profile-ready.txt");
                assert!(!receipt.exists());
                last.record_reopen_if_last()?;
                let proof = std::fs::read_to_string(receipt).unwrap();
                assert!(proof.starts_with("MexasafeProfileReady\t1\n"));
                assert_eq!(proof.lines().count(), 3);
            }
            last.lock_if_last()?;
            assert!(std::fs::read(&marker).is_err());
            assert!(!mount.exists());
            Ok(())
        })
        .unwrap();
    }
}
