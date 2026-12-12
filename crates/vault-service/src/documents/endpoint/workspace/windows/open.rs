//! Translate a native create/open on the private workspace volume.

use std::io;

use vault_protocol::{broker::export::valid_windows_file_name, document::MAX_LOCATION_COMPONENTS};
use windows_sys::Wdk::Storage::FileSystem::{
    FILE_CREATE, FILE_DELETE_ON_CLOSE, FILE_NON_DIRECTORY_FILE, FILE_OPEN,
    FILE_OPEN_FOR_BACKUP_INTENT, FILE_OPEN_IF, FILE_OPEN_REPARSE_POINT, FILE_OVERWRITE,
    FILE_OVERWRITE_IF, FILE_RANDOM_ACCESS, FILE_SEQUENTIAL_ONLY, FILE_SYNCHRONOUS_IO_ALERT,
    FILE_SYNCHRONOUS_IO_NONALERT, FILE_WRITE_THROUGH,
};
use windows_sys::Win32::{
    Foundation::{GENERIC_EXECUTE, GENERIC_READ, GENERIC_WRITE},
    Storage::FileSystem::{
        DELETE, FILE_APPEND_DATA, FILE_GENERIC_EXECUTE, FILE_GENERIC_READ, FILE_GENERIC_WRITE,
        FILE_READ_DATA, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_TRAVERSE,
        FILE_WRITE_ATTRIBUTES, FILE_WRITE_DATA, FILE_WRITE_EA,
    },
};

use super::super::OpenRequest;
use super::{
    Coordinator, Error, FileOpen, FileRights, InvalidNativeOpenReason, NamedWorkspace, Reply,
    WorkspaceError,
};
use crate::{documents::OpenError, sessions::ExecutionIdentity};

const SHARE_FLAGS: u32 = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
// Windows also uses backup intent for ordinary directory handles. The broker
// still evaluates the request's identity and explicitly requested rights.
const CREATE_OPTIONS: u32 = FILE_NON_DIRECTORY_FILE
    | FILE_OPEN_FOR_BACKUP_INTENT
    | FILE_OPEN_REPARSE_POINT
    | FILE_DELETE_ON_CLOSE
    | FILE_SYNCHRONOUS_IO_ALERT
    | FILE_SYNCHRONOUS_IO_NONALERT
    | FILE_RANDOM_ACCESS
    | FILE_SEQUENTIAL_ONLY
    | FILE_WRITE_THROUGH;

#[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
pub(super) fn unsupported_collection_open_options(options: u32) -> u32 {
    use windows_sys::Wdk::Storage::FileSystem::FILE_DIRECTORY_FILE;

    // A rejected write-through open can depend on its backing or handle type.
    options & !((CREATE_OPTIONS | FILE_DIRECTORY_FILE) & !FILE_WRITE_THROUGH)
}

#[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
pub(super) const MAX_WORKSPACE_PATH_UNITS: usize =
    MAX_LOCATION_COMPONENTS * (1 + vault_protocol::broker::export::MAX_NAME_UNITS);

pub(super) fn relative_workspace_path(path: &str) -> Option<&str> {
    let relative = path.strip_prefix('\\')?;
    for (index, component) in relative.split('\\').enumerate() {
        if index >= MAX_LOCATION_COMPONENTS || !valid_windows_file_name(component) {
            return None;
        }
    }
    Some(relative)
}

pub(super) fn root_workspace_file(path: &str) -> Option<&str> {
    relative_workspace_path(path).filter(|path| !path.contains('\\'))
}

/// The provider supplies the attributes of the same kernel request that
/// supplied the verified origin. Paths are relative to the workspace volume.
#[derive(Clone, Copy)]
pub struct NativeOpen<'a> {
    pub path: &'a str,
    pub desired_access: u32,
    pub share_access: u32,
    pub disposition: u32,
    pub create_options: u32,
    pub custom_security: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OpenResult {
    Opened,
    Created,
    Overwritten,
}

#[derive(Clone, Copy)]
enum Disposition {
    Open,
    Create,
    OpenOrCreate,
    Overwrite,
    OverwriteOrCreate,
}

pub(super) struct DecodedOpen<'a> {
    name: &'a str,
    options: FileOpen,
    disposition: Disposition,
    write_access_requested: bool,
    write_through: bool,
    write_attributes: bool,
}

impl<'a> NativeOpen<'a> {
    fn invalid_path(self) -> Error {
        let reason = match self.path.split_once(':') {
            Some((base, stream))
                if !stream.contains('\\') && relative_workspace_path(base).is_some() =>
            {
                InvalidNativeOpenReason::NamedStreamPath
            }
            _ => InvalidNativeOpenReason::Path,
        };
        Error::InvalidNativeOpen(reason)
    }

    pub(super) fn decode(self) -> Result<DecodedOpen<'a>, Error> {
        let name = root_workspace_file(self.path).ok_or_else(|| self.invalid_path())?;
        self.decode_named(name)
    }

    pub(super) fn decode_collection(mut self, directory: bool) -> Result<DecodedOpen<'a>, Error> {
        use windows_sys::Wdk::Storage::FileSystem::FILE_DIRECTORY_FILE;
        let path = relative_workspace_path(self.path).ok_or_else(|| self.invalid_path())?;
        let type_options = self.create_options & (FILE_DIRECTORY_FILE | FILE_NON_DIRECTORY_FILE);
        if type_options == (FILE_DIRECTORY_FILE | FILE_NON_DIRECTORY_FILE) {
            return Err(Error::InvalidOpen);
        }
        if directory && type_options == FILE_NON_DIRECTORY_FILE {
            return Err(Error::InvalidNativeOpen(
                InvalidNativeOpenReason::FileIsDirectory,
            ));
        }
        if !directory && type_options == FILE_DIRECTORY_FILE {
            return Err(Error::InvalidNativeOpen(
                InvalidNativeOpenReason::NotADirectory,
            ));
        }
        if directory && self.create_options & FILE_WRITE_THROUGH != 0 {
            return Err(Error::UnsupportedOpen);
        }
        if directory {
            if self.desired_access & GENERIC_EXECUTE != 0 {
                self.desired_access =
                    (self.desired_access & !GENERIC_EXECUTE) | FILE_GENERIC_EXECUTE;
            }
            // On a directory this bit permits traversal without granting listing access.
            self.desired_access &= !FILE_TRAVERSE;
        }
        self.create_options &= !FILE_DIRECTORY_FILE;
        self.decode_named(path)
    }

    fn decode_named(self, name: &'a str) -> Result<DecodedOpen<'a>, Error> {
        if self.custom_security
            || self.share_access & !SHARE_FLAGS != 0
            || self.create_options & !CREATE_OPTIONS != 0
        {
            return Err(Error::UnsupportedOpen);
        }
        let mut access = self.desired_access & !(GENERIC_READ | GENERIC_WRITE);
        if self.desired_access & GENERIC_READ != 0 {
            access |= FILE_GENERIC_READ;
        }
        if self.desired_access & GENERIC_WRITE != 0 {
            access |= FILE_GENERIC_WRITE;
        }
        if access & !(FILE_GENERIC_READ | FILE_GENERIC_WRITE | DELETE) != 0 {
            return Err(Error::UnsupportedOpen);
        }
        let delete_on_close = self.create_options & FILE_DELETE_ON_CLOSE != 0;
        if delete_on_close && access & DELETE == 0 {
            return Err(Error::InvalidNativeOpen(
                InvalidNativeOpenReason::DeleteOnCloseAccess,
            ));
        }
        let disposition = match self.disposition {
            FILE_OPEN => Disposition::Open,
            FILE_CREATE => Disposition::Create,
            FILE_OPEN_IF => Disposition::OpenOrCreate,
            FILE_OVERWRITE => Disposition::Overwrite,
            FILE_OVERWRITE_IF => Disposition::OverwriteOrCreate,
            _ => return Err(Error::UnsupportedOpen),
        };
        if matches!(
            disposition,
            Disposition::Overwrite | Disposition::OverwriteOrCreate
        ) && access & FILE_WRITE_DATA == 0
        {
            return Err(Error::InvalidNativeOpen(
                InvalidNativeOpenReason::OverwriteAccess,
            ));
        }
        Ok(DecodedOpen {
            name,
            options: FileOpen {
                access: FileRights {
                    read: access & FILE_READ_DATA != 0,
                    write: access & (FILE_WRITE_DATA | FILE_APPEND_DATA) != 0,
                    delete: access & DELETE != 0,
                },
                share: FileRights {
                    read: self.share_access & FILE_SHARE_READ != 0,
                    write: self.share_access & FILE_SHARE_WRITE != 0,
                    delete: self.share_access & FILE_SHARE_DELETE != 0,
                },
                append_only: access & FILE_APPEND_DATA != 0 && access & FILE_WRITE_DATA == 0,
                delete_on_close,
            },
            disposition,
            write_through: self.create_options & FILE_WRITE_THROUGH != 0,
            write_attributes: access & FILE_WRITE_ATTRIBUTES != 0,
            write_access_requested: access
                & (FILE_WRITE_DATA
                    | FILE_APPEND_DATA
                    | FILE_WRITE_EA
                    | FILE_WRITE_ATTRIBUTES
                    | DELETE)
                != 0,
        })
    }
}

impl DecodedOpen<'_> {
    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    pub(super) fn can_create_directory(&self) -> bool {
        matches!(
            self.disposition,
            Disposition::Create | Disposition::OpenOrCreate
        ) && (self.directory_rights_supported() || self.options.access.delete)
    }

    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    pub(super) fn can_open_writable_directory(&self) -> bool {
        matches!(
            self.disposition,
            Disposition::Open | Disposition::OpenOrCreate
        ) && self.directory_rights_supported()
    }

    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    pub(super) fn can_open_deletable_directory(&self) -> bool {
        matches!(
            self.disposition,
            Disposition::Open | Disposition::OpenOrCreate
        ) && self.options.access.delete
    }

    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    pub(super) fn directory_rights_supported(&self) -> bool {
        !self.options.access.delete && !self.options.delete_on_close
    }

    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    pub(super) fn is_create_only(&self) -> bool {
        matches!(self.disposition, Disposition::Create)
    }

    pub(super) fn name(&self) -> &str {
        self.name
    }

    pub(super) fn is_read_only_open(&self) -> bool {
        self.is_existing_open() && self.is_read_only_access()
    }

    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    pub(super) fn can_open_existing_entry_read_only(&self) -> bool {
        matches!(
            self.disposition,
            Disposition::Open | Disposition::OpenOrCreate
        ) && self.is_read_only_access()
    }

    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    pub(super) fn is_metadata_only_open(&self) -> bool {
        self.is_read_only_open() && !self.options.access.read
    }

    fn is_read_only_access(&self) -> bool {
        !self.write_access_requested && !self.options.delete_on_close
    }

    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    pub(super) fn file_options(&self) -> FileOpen {
        self.options
    }

    pub(super) fn is_existing_open(&self) -> bool {
        matches!(self.disposition, Disposition::Open)
    }

    pub(super) fn preserves_existing_stream(&self) -> bool {
        self.is_existing_open() && !self.options.delete_on_close
    }

    pub(super) fn apply(
        self,
        workspace: &mut NamedWorkspace,
        authority: &Coordinator,
        caller: ExecutionIdentity,
        capacity: u64,
        checkpoint_fallback: Option<super::super::WriteDurability>,
    ) -> Result<Reply, WorkspaceError> {
        let request = OpenRequest {
            options: self.options,
            write_through: self.write_through,
            checkpoint_fallback,
            write_attributes: self.write_attributes,
        };
        let create = |workspace: &mut NamedWorkspace| {
            workspace
                .create_file_with_request(authority, caller, self.name, capacity, request)
                .map(|file| Reply::Opened {
                    file,
                    outcome: OpenResult::Created,
                })
        };
        if matches!(self.disposition, Disposition::Create) {
            return create(workspace);
        }
        let file = match workspace.open_file_with_request(authority, caller, self.name, request) {
            Ok(file) => file,
            Err(OpenError::Delivery(error))
                if error.kind() == io::ErrorKind::NotFound
                    && matches!(
                        self.disposition,
                        Disposition::OpenOrCreate | Disposition::OverwriteOrCreate
                    ) =>
            {
                return create(workspace);
            }
            Err(error) => return Err(error),
        };
        let outcome = if matches!(
            self.disposition,
            Disposition::Overwrite | Disposition::OverwriteOrCreate
        ) {
            if let Err(error) = workspace.mutate(
                authority,
                caller,
                super::Mutation::Resize {
                    handle: file,
                    length: 0,
                },
            ) {
                // Roll back this failed open without executing its cleanup intent.
                let _ = workspace.take_file(file);
                return Err(error);
            }
            OpenResult::Overwritten
        } else {
            OpenResult::Opened
        };
        Ok(Reply::Opened { file, outcome })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::{
        Wdk::Storage::FileSystem::{FILE_DIRECTORY_FILE, FILE_SUPERSEDE, FILE_WRITE_THROUGH},
        Win32::Storage::FileSystem::{FILE_EXECUTE, WRITE_DAC},
    };

    fn request<'a>() -> NativeOpen<'a> {
        NativeOpen {
            path: r"\extensionless",
            desired_access: GENERIC_READ | GENERIC_WRITE,
            share_access: FILE_SHARE_READ,
            disposition: FILE_OVERWRITE_IF,
            create_options: FILE_NON_DIRECTORY_FILE,
            custom_security: false,
        }
    }

    #[test]
    fn accepts_bounded_relative_paths_and_rejects_invalid_components() {
        assert_eq!(
            relative_workspace_path(r"\Accounts\December\ledger.qbw"),
            Some(r"Accounts\December\ledger.qbw")
        );
        assert_eq!(root_workspace_file(r"\ledger.qbw"), Some("ledger.qbw"));
        assert!(root_workspace_file(r"\Accounts\ledger.qbw").is_none());
        for invalid in [
            r"\",
            r"Accounts\ledger.qbw",
            r"\\server\share",
            r"\Accounts\\ledger.qbw",
            r"\Accounts\..\ledger.qbw",
            r"\Accounts\.",
            r"\Accounts\NUL.txt",
            r"\Accounts\ledger.qbw:stream",
            r"\Accounts\",
        ] {
            assert!(relative_workspace_path(invalid).is_none(), "{invalid}");
        }
        let deepest = r"\a".repeat(MAX_LOCATION_COMPONENTS);
        assert!(relative_workspace_path(&deepest).is_some());
        assert!(relative_workspace_path(&(deepest + r"\b")).is_none());
    }

    #[test]
    fn identifies_invalid_open_fields_without_retaining_request_text() {
        for (native, reason) in [
            (
                NativeOpen {
                    path: r"\fixture.pdf:Zone.Identifier:$DATA",
                    ..request()
                },
                InvalidNativeOpenReason::NamedStreamPath,
            ),
            (
                NativeOpen {
                    path: r"\folder:stream\fixture.pdf",
                    ..request()
                },
                InvalidNativeOpenReason::Path,
            ),
            (
                NativeOpen {
                    create_options: FILE_DIRECTORY_FILE,
                    ..request()
                },
                InvalidNativeOpenReason::NotADirectory,
            ),
            (
                NativeOpen {
                    create_options: FILE_DELETE_ON_CLOSE,
                    ..request()
                },
                InvalidNativeOpenReason::DeleteOnCloseAccess,
            ),
            (
                NativeOpen {
                    desired_access: GENERIC_READ,
                    ..request()
                },
                InvalidNativeOpenReason::OverwriteAccess,
            ),
        ] {
            assert!(matches!(
                native.decode_collection(false),
                Err(Error::InvalidNativeOpen(observed)) if observed == reason
            ));
        }
    }

    #[test]
    fn translates_access_without_granting_extra_sharing_or_delete_rights() {
        let open = request().decode().unwrap();
        assert_eq!(open.name, "extensionless");
        assert!(open.options.access.read && open.options.access.write);
        assert!(!open.options.access.delete);
        assert!(open.options.share.read);
        assert!(!open.options.share.write && !open.options.share.delete);
        assert!(!open.options.append_only);
    }

    #[test]
    fn directory_open_with_backup_intent_keeps_ordinary_access_checks() {
        use super::super::frames::status;
        use windows_sys::Win32::Foundation::{
            STATUS_FILE_IS_A_DIRECTORY, STATUS_INVALID_PARAMETER, STATUS_NOT_A_DIRECTORY,
        };

        let request = NativeOpen {
            path: r"\Accounts\December",
            desired_access: GENERIC_READ,
            disposition: FILE_OPEN,
            create_options: FILE_DIRECTORY_FILE | FILE_OPEN_FOR_BACKUP_INTENT,
            ..request()
        };
        let open = request.decode_collection(true).unwrap();
        assert!(open.is_read_only_open());
        assert!(open.options.access.read);
        assert!(!open.options.access.write && !open.options.access.delete);
        assert_eq!(
            request.decode_collection(false).err().map(status),
            Some(STATUS_NOT_A_DIRECTORY)
        );
        let non_directory = NativeOpen {
            create_options: FILE_NON_DIRECTORY_FILE,
            ..request
        };
        assert_eq!(
            non_directory.decode_collection(true).err().map(status),
            Some(STATUS_FILE_IS_A_DIRECTORY)
        );
        let conflicting = NativeOpen {
            create_options: FILE_DIRECTORY_FILE | FILE_NON_DIRECTORY_FILE,
            ..request
        };
        assert_eq!(
            conflicting.decode_collection(true).err().map(status),
            Some(STATUS_INVALID_PARAMETER)
        );
        assert!(
            NativeOpen {
                desired_access: GENERIC_READ | WRITE_DAC,
                ..request
            }
            .decode_collection(true)
            .is_err()
        );
        assert!(
            NativeOpen {
                create_options: request.create_options | FILE_WRITE_THROUGH,
                ..request
            }
            .decode_collection(true)
            .is_err()
        );
    }

    #[test]
    fn directory_traverse_does_not_request_file_execution_or_listing() {
        use super::super::frames::status;
        use windows_sys::Win32::Foundation::STATUS_NOT_SUPPORTED;

        for access in [FILE_TRAVERSE, GENERIC_EXECUTE] {
            let native = NativeOpen {
                desired_access: access,
                disposition: FILE_OPEN,
                create_options: 0,
                ..request()
            };
            let directory = native.decode_collection(true).map_err(status).unwrap();
            assert!(directory.is_read_only_open());
            assert!(!directory.options.access.read);
            assert!(!directory.options.access.write && !directory.options.access.delete);
            assert_eq!(
                native.decode_collection(false).err().map(status),
                Some(STATUS_NOT_SUPPORTED)
            );
            let directory = NativeOpen {
                desired_access: GENERIC_READ | access,
                ..native
            }
            .decode_collection(true)
            .map_err(status)
            .unwrap();
            assert!(directory.is_read_only_open() && directory.options.access.read);
        }
    }

    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    #[test]
    fn open_or_create_can_only_reuse_a_known_entry_for_read_only_access() {
        let request = NativeOpen {
            path: r"\Accounts\ledger",
            desired_access: GENERIC_READ,
            disposition: FILE_OPEN_IF,
            ..request()
        };
        let open = request.decode_collection(false).unwrap();
        assert!(open.can_open_existing_entry_read_only());
        assert!(!open.is_read_only_open());

        for (disposition, desired_access) in [
            (FILE_CREATE, GENERIC_READ),
            (FILE_OPEN_IF, GENERIC_READ | GENERIC_WRITE),
            (FILE_OVERWRITE_IF, GENERIC_READ | GENERIC_WRITE),
            (FILE_OPEN_IF, GENERIC_READ | DELETE),
        ] {
            let open = NativeOpen {
                disposition,
                desired_access,
                ..request
            }
            .decode_collection(false)
            .unwrap();
            assert!(!open.can_open_existing_entry_read_only());
        }
    }

    #[test]
    fn append_only_open_has_no_overwrite_right() {
        let open = NativeOpen {
            desired_access: FILE_APPEND_DATA,
            disposition: FILE_OPEN,
            ..request()
        }
        .decode()
        .unwrap();
        assert!(open.options.access.write && open.options.append_only);
        assert!(!open.options.access.read && !open.options.access.delete);
    }

    #[test]
    fn delete_on_close_requires_native_delete_access() {
        let open = NativeOpen {
            desired_access: DELETE,
            disposition: FILE_OPEN,
            create_options: FILE_NON_DIRECTORY_FILE | FILE_DELETE_ON_CLOSE,
            ..request()
        }
        .decode()
        .unwrap();
        assert!(open.options.access.delete && open.options.delete_on_close);
    }

    #[test]
    fn rejects_operations_outside_the_named_workspace_contract() {
        for open in [
            NativeOpen {
                path: r"\folder\extensionless",
                ..request()
            },
            NativeOpen {
                path: r"\extensionless:stream",
                ..request()
            },
            NativeOpen {
                desired_access: FILE_EXECUTE,
                ..request()
            },
            NativeOpen {
                desired_access: WRITE_DAC,
                ..request()
            },
            NativeOpen {
                desired_access: FILE_APPEND_DATA,
                ..request()
            },
            NativeOpen {
                desired_access: GENERIC_READ,
                ..request()
            },
            NativeOpen {
                disposition: FILE_SUPERSEDE,
                ..request()
            },
            NativeOpen {
                create_options: FILE_DELETE_ON_CLOSE,
                ..request()
            },
            NativeOpen {
                custom_security: true,
                ..request()
            },
        ] {
            assert!(open.decode().is_err());
        }
    }
}
