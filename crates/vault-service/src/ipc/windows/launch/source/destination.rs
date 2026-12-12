//! Pin the destination directory under the authenticated operator token.

use std::{
    fs::{self, File, OpenOptions},
    io,
    os::windows::{fs::OpenOptionsExt, io::AsRawHandle},
    path::Path,
};

use windows_sys::Win32::Storage::FileSystem::{
    FILE_ADD_FILE, FILE_ATTRIBUTE_DIRECTORY, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_NAME_NORMALIZED, FILE_READ_ATTRIBUTES, FILE_SHARE_READ,
    FILE_SHARE_WRITE, GetFinalPathNameByHandleW, VOLUME_NAME_DOS,
};
use zeroize::Zeroizing;

use crate::windows_security::pin_fixed_ancestors;
use vault_protocol::broker::export::destination_name;

use super::{Error, LaunchIdentity, information};

/// Internal export destination. The pinned parent must be used for final
/// publication. Its display name alone conveys no file access.
pub struct BoundExportDestination {
    parent: File,
    _ancestors: Vec<File>,
    id: [u8; 16],
    volume_serial: u32,
    recipient_sid: String,
    display_path: Zeroizing<String>,
}

impl BoundExportDestination {
    pub fn id(&self) -> [u8; 16] {
        self.id
    }

    pub fn display_path(&self) -> &str {
        &self.display_path
    }

    pub fn parent(&self) -> &File {
        &self.parent
    }

    pub(crate) fn volume_serial(&self) -> u32 {
        self.volume_serial
    }

    pub(super) fn recipient_sid(&self) -> &str {
        &self.recipient_sid
    }

    pub fn name(&self) -> &str {
        self.display_path
            .rsplit('\\')
            .next()
            .expect("verified destination")
    }
}

impl LaunchIdentity {
    /// Confirm that this operator may create a file in the pinned parent.
    /// Leave the destination untouched until separate export approval.
    pub fn bind_export_destination(&self, path: &str) -> Result<BoundExportDestination, Error> {
        self.as_operator(|| bind_destination(path, self.user_sid()))
    }
}

fn bind_destination(path: &str, recipient_sid: String) -> Result<BoundExportDestination, Error> {
    let name = destination_name(path).ok_or(Error::UnsupportedDestination)?;
    let path = Path::new(path);
    let parent_path = path.parent().ok_or(Error::UnsupportedDestination)?;
    let ancestors = pin_fixed_ancestors(path).map_err(Error::Io)?;
    let parent = OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES | FILE_ADD_FILE)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(parent_path)
        .map_err(Error::Io)?;
    let actual = information(&parent)?;
    if actual.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY == 0 {
        return Err(Error::UnsupportedDestination);
    }
    if let Some(pinned) = ancestors.last() {
        let expected = information(pinned)?;
        if (
            expected.dwVolumeSerialNumber,
            expected.nFileIndexHigh,
            expected.nFileIndexLow,
        ) != (
            actual.dwVolumeSerialNumber,
            actual.nFileIndexHigh,
            actual.nFileIndexLow,
        ) {
            return Err(Error::UnsupportedDestination);
        }
    }
    let display_path = display_path(&parent, name)?;
    match fs::symlink_metadata(display_path.as_str()) {
        Ok(_) => return Err(Error::DestinationExists),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(Error::Io(error)),
    }
    let mut id = [0; 16];
    getrandom::fill(&mut id).map_err(Error::Entropy)?;
    if id == [0; 16] {
        return Err(Error::UnsupportedDestination);
    }
    Ok(BoundExportDestination {
        parent,
        _ancestors: ancestors,
        id,
        volume_serial: actual.dwVolumeSerialNumber,
        recipient_sid,
        display_path,
    })
}

fn display_path(parent: &File, name: &str) -> Result<Zeroizing<String>, Error> {
    const MAX_UNITS: usize = vault_protocol::prompt::export::MAX_DESTINATION_BYTES + 5;
    let mut path = Zeroizing::new([0u16; MAX_UNITS]);
    // SAFETY: the file remains open and the buffer is writable for MAX_UNITS.
    let length = unsafe {
        GetFinalPathNameByHandleW(
            parent.as_raw_handle(),
            path.as_mut_ptr(),
            MAX_UNITS as u32,
            FILE_NAME_NORMALIZED | VOLUME_NAME_DOS,
        )
    };
    if length == 0 {
        return Err(Error::Io(io::Error::last_os_error()));
    }
    if length as usize >= MAX_UNITS {
        return Err(Error::UnsupportedDestination);
    }
    let parent = path
        .get(..length as usize)
        .ok_or(Error::UnsupportedDestination)?;
    let parent =
        Zeroizing::new(String::from_utf16(parent).map_err(|_| Error::UnsupportedDestination)?);
    let parent = parent
        .strip_prefix(r"\\?\")
        .ok_or(Error::UnsupportedDestination)?;
    let parent = parent.trim_end_matches('\\');
    let display = Zeroizing::new(format!("{parent}\\{name}"));
    if destination_name(&display) != Some(name) {
        return Err(Error::UnsupportedDestination);
    }
    Ok(display)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::windows_security::{Descriptor, create_service_directory};
    use std::os::windows::io::AsHandle;

    const RECIPIENT: &str = "S-1-5-21-111-222-333-1234";

    #[test]
    #[ignore = "requires a Windows temporary directory on a fixed drive without reparse ancestors"]
    fn native_destination_pins_parent_and_refuses_existing_output() {
        let mut id = [0; 16];
        getrandom::fill(&mut id).unwrap();
        let directory =
            std::env::temp_dir().join(format!("mexasafe-export-{:032x}", u128::from_le_bytes(id)));
        fs::create_dir(&directory).unwrap();
        let path = directory.join("output.opaque");
        let selected = path.to_str().unwrap();
        let bound = bind_destination(selected, RECIPIENT.to_owned()).unwrap();
        assert_eq!(bound.name(), "output.opaque");
        assert_eq!(bound.display_path().rsplit('\\').next(), Some(bound.name()));
        assert!(bound.parent().metadata().unwrap().is_dir());
        assert!(!path.exists());
        let moved = directory.with_extension("moved");
        assert!(fs::rename(&directory, &moved).is_err());
        fs::write(&path, b"existing").unwrap();
        assert!(matches!(
            bind_destination(selected, RECIPIENT.to_owned()),
            Err(Error::DestinationExists)
        ));
        assert_eq!(fs::read(path).unwrap(), b"existing");
        drop(bound);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    #[ignore = "requires native Windows and a fixed local non-reparse temporary directory"]
    fn native_export_publication_refuses_late_collision_and_grants_recipient_read() {
        let mut id = [0; 16];
        getrandom::fill(&mut id).unwrap();
        let directory = std::env::temp_dir().join(format!(
            "mexasafe-export-publish-{:032x}",
            u128::from_le_bytes(id)
        ));
        fs::create_dir(&directory).unwrap();
        let stage_dir = directory.join("stage");
        let owner = crate::ipc::windows::service_user_sid().unwrap();
        let pinned_stage = create_service_directory(&stage_dir, &owner).unwrap();
        let descriptor = Descriptor::export_recipient(&owner, RECIPIENT).unwrap();

        let output = directory.join("output");
        let bound = bind_destination(output.to_str().unwrap(), RECIPIENT.to_owned()).unwrap();
        let bytes = b"\xff\x00\x80\r\n";
        let mut stage = bound.prepare_private_stage(&stage_dir, bytes).unwrap();
        let other = bind_destination(
            directory.join("other").to_str().unwrap(),
            RECIPIENT.to_owned(),
        )
        .unwrap();
        let mut other_stage = other.prepare_private_stage(&stage_dir, b"other").unwrap();
        assert!(matches!(
            bound.publish_export(&mut other_stage),
            Err(Error::UnsupportedDestination)
        ));
        drop(other_stage);
        assert!(!output.exists());
        assert_eq!(fs::read_dir(&stage_dir).unwrap().count(), 1);
        fs::write(&output, b"late collision").unwrap();
        assert!(matches!(
            bound.publish_export(&mut stage),
            Err(Error::DestinationExists)
        ));
        drop(stage);
        assert_eq!(fs::read(&output).unwrap(), b"late collision");
        assert!(fs::read_dir(&stage_dir).unwrap().next().is_none());
        fs::remove_file(&output).unwrap();
        let mut stage = bound.prepare_private_stage(&stage_dir, bytes).unwrap();
        bound.publish_export(&mut stage).unwrap();
        drop(stage);
        assert!(fs::read_dir(&stage_dir).unwrap().next().is_none());
        assert_eq!(fs::read(&output).unwrap(), bytes);
        assert!(
            descriptor
                .matches_file(File::open(&output).unwrap().as_handle(), 0)
                .unwrap()
        );
        drop((bound, other, pinned_stage));
        fs::remove_dir_all(directory).unwrap();
    }
}
