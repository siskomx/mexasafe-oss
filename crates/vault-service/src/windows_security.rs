//! Narrow helpers for service-owned native object security descriptors.

use std::{
    ffi::c_void,
    fs::{File, OpenOptions},
    io,
    mem::{offset_of, size_of},
    os::windows::{
        ffi::OsStrExt,
        fs::{MetadataExt, OpenOptionsExt},
        io::{AsHandle, AsRawHandle, BorrowedHandle},
    },
    path::{Component, Path, PathBuf, Prefix},
    ptr::{addr_of_mut, copy_nonoverlapping, null_mut},
};

use sha2::{Digest, Sha256};
use vault_protocol::broker::export::MAX_NAME_UNITS;
use windows_sys::Wdk::Storage::FileSystem::{
    FILE_RENAME_INFORMATION, FileRenameInformation, NtSetInformationFile,
};
use windows_sys::Win32::{
    Foundation::{
        ERROR_ACCESS_DENIED, INVALID_HANDLE_VALUE, LocalFree, NO_ERROR, RtlNtStatusToDosError,
        STATUS_OBJECT_NAME_COLLISION, STATUS_SUCCESS,
    },
    Security::{
        ACCESS_ALLOWED_ACE, ACE_HEADER,
        Authorization::{
            ConvertSecurityDescriptorToStringSecurityDescriptorW,
            ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo, SDDL_REVISION_1,
            SE_FILE_OBJECT, SetSecurityInfo,
        },
        CONTAINER_INHERIT_ACE,
        Cryptography::{
            NCRYPT_KEY_HANDLE, NCRYPT_SECURITY_DESCR_PROPERTY, NCryptGetProperty, NCryptSetProperty,
        },
        DACL_SECURITY_INFORMATION, GENERIC_MAPPING, GROUP_SECURITY_INFORMATION, GetAce,
        GetKernelObjectSecurity, GetLengthSid, GetSecurityDescriptorControl,
        GetSecurityDescriptorDacl, GetSecurityDescriptorLength, GetSecurityDescriptorOwner,
        GetUserObjectSecurity, IsValidSid, MapGenericMask, OBJECT_INHERIT_ACE,
        OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
        SE_DACL_PROTECTED, SECURITY_ATTRIBUTES, SetKernelObjectSecurity,
        WinTrust::{
            WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_DATA_0, WINTRUST_FILE_INFO,
            WINTRUST_SIGNATURE_SETTINGS, WSS_VERIFY_SPECIFIC, WTD_CACHE_ONLY_URL_RETRIEVAL,
            WTD_CHOICE_FILE, WTD_DISABLE_MD2_MD4, WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT,
            WTD_REVOKE_WHOLECHAIN, WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE,
            WTHelperGetProvCertFromChain, WTHelperGetProvSignerFromChain,
            WTHelperProvDataFromStateData, WinVerifyTrustEx,
        },
    },
    Storage::FileSystem::{
        CreateDirectoryW, DELETE, FILE_ALL_ACCESS, FILE_ATTRIBUTE_DIRECTORY,
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_ATTRIBUTE_TAG_INFO, FILE_DISPOSITION_FLAG_DELETE,
        FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE, FILE_DISPOSITION_INFO,
        FILE_DISPOSITION_INFO_EX, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_GENERIC_EXECUTE, FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_ID_INFO,
        FILE_NAME_NORMALIZED, FILE_READ_ATTRIBUTES, FILE_SHARE_READ, FILE_SHARE_WRITE,
        FileAttributeTagInfo, FileDispositionInfo, FileDispositionInfoEx, FileIdInfo,
        GetDiskFreeSpaceExW, GetDriveTypeW, GetFileInformationByHandleEx,
        GetFinalPathNameByHandleW, SetFileInformationByHandle, VOLUME_NAME_NT,
    },
    System::{
        IO::IO_STATUS_BLOCK,
        Registry::{HKEY, RegGetKeySecurity},
        Threading::{
            GetCurrentProcess, PROCESS_NAME_NATIVE, PROCESS_QUERY_LIMITED_INFORMATION,
            PROCESS_SYNCHRONIZE, QueryFullProcessImageNameW,
        },
        WindowsProgramming::DRIVE_FIXED,
    },
};
use zeroize::Zeroizing;

mod app_installation;

const OWNER_AND_DACL: u32 = OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;

/// Publish only the process rights used to authenticate the SCM broker.
/// The broker pipe independently authorizes every request.
pub(crate) fn publish_broker_process() -> io::Result<()> {
    publish_process_query_to("AU")
}

/// Give a trusted broker or client identity only query and wait access.
pub(crate) fn publish_process_query_to(client_sid: &str) -> io::Result<()> {
    let owner = crate::ipc::windows::service_user_sid()
        .map_err(|_| io::Error::from(io::ErrorKind::PermissionDenied))?;
    let client = PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE;
    let descriptor = Descriptor::parse(&format!(
        "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;{owner})(A;;{client:#010x};;;{client_sid})"
    ))?;
    // SAFETY: the pseudo-handle identifies only this process. Windows reads
    // the live descriptor synchronously and leaves owner and SACL untouched.
    let ok = unsafe {
        SetKernelObjectSecurity(
            GetCurrentProcess(),
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            descriptor.0.0,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
const NAME_OFFSET: usize = offset_of!(FILE_RENAME_INFORMATION, FileName);
const BUFFER_WORDS: usize =
    (NAME_OFFSET + MAX_NAME_UNITS * size_of::<u16>()).div_ceil(size_of::<usize>());

/// Fingerprint owner, primary group, and discretionary access as read from
/// the pinned source handle. The caller holds the operator's impersonation.
pub(crate) fn source_access_digest(file: BorrowedHandle<'_>) -> io::Result<[u8; 32]> {
    source_access_descriptor(file).map(|descriptor| access_descriptor_digest(&descriptor))
}

pub(crate) fn source_access_descriptor(file: BorrowedHandle<'_>) -> io::Result<Vec<u16>> {
    const INFORMATION: u32 = OWNER_AND_DACL | GROUP_SECURITY_INFORMATION;
    let mut descriptor = null_mut();
    // SAFETY: the file handle remains live. Windows writes a LocalAlloc
    // descriptor on success. The individual fields are read from that copy.
    let result = unsafe {
        GetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            INFORMATION,
            null_mut(),
            null_mut(),
            null_mut(),
            null_mut(),
            &mut descriptor,
        )
    };
    if result != NO_ERROR {
        return Err(io::Error::from_raw_os_error(result as i32));
    }
    let descriptor = LocalAllocation(descriptor);
    if descriptor.0.is_null() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    render_descriptor(descriptor.0, INFORMATION, 256 * 1024)
}

pub(crate) fn access_descriptor_digest(descriptor: &[u16]) -> [u8; 32] {
    let mut digest = Sha256::new();
    for unit in descriptor {
        digest.update(unit.to_le_bytes());
    }
    digest.finalize().into()
}

pub(crate) struct Descriptor(LocalAllocation);

/// The installer controls the ancestors. Retain the returned handle while
/// populating the verified directory to prevent a rename of the checked leaf.
pub(crate) fn create_service_directory(path: &Path, owner: &str) -> io::Result<File> {
    let wide = wide_local_path(path)?;
    let descriptor = Descriptor::service_directory(owner, FILE_ALL_ACCESS)?;
    let attributes = descriptor.attributes();
    // SAFETY: the path and attributes remain live during exclusive creation.
    if unsafe { CreateDirectoryW(wide.as_ptr(), &attributes) } == 0 {
        return Err(io::Error::last_os_error());
    }
    open_checked_directory(path, &descriptor)
}

pub(crate) fn open_service_directory(path: &Path, owner: &str) -> io::Result<File> {
    let descriptor = Descriptor::service_directory(owner, FILE_ALL_ACCESS)?;
    open_checked_directory(path, &descriptor)
}

pub(crate) struct PinnedServiceDirectory {
    directory: File,
    _ancestors: Vec<File>,
}

impl PinnedServiceDirectory {
    #[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
    pub(crate) fn volume_guid_path(&self) -> io::Result<PathBuf> {
        use std::{ffi::OsString, os::windows::ffi::OsStringExt};
        use windows_sys::Win32::Storage::FileSystem::VOLUME_NAME_GUID;
        let mut wide = vec![0u16; 32768];
        // SAFETY: the directory handle is pinned and the output buffer is writable.
        let length = unsafe {
            GetFinalPathNameByHandleW(
                self.directory.as_raw_handle(),
                wide.as_mut_ptr(),
                wide.len() as u32,
                FILE_NAME_NORMALIZED | VOLUME_NAME_GUID,
            )
        };
        if length == 0 {
            return Err(io::Error::last_os_error());
        }
        if length as usize >= wide.len() {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(PathBuf::from(OsString::from_wide(&wide[..length as usize])))
    }

    pub(crate) fn rename_file_into(&self, file: &File, name: &str) -> io::Result<()> {
        rename_relative_no_replace(file, &self.directory, name)
    }

    /// The source is a fresh directory under a pinned, service-owned stage.
    pub(crate) fn rename_directory_into(&self, path: &Path, name: &str) -> io::Result<()> {
        let directory = OpenOptions::new()
            .access_mode(DELETE | FILE_READ_ATTRIBUTES)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)?;
        let metadata = directory.metadata()?;
        if !metadata.is_dir() || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        rename_relative_no_replace(&directory, &self.directory, name)
    }
}

/// Keep name resolution stable for path-based database and sidecar I/O.
pub(crate) fn pin_service_directory(
    path: &Path,
    owner: &str,
) -> io::Result<PinnedServiceDirectory> {
    let ancestors = pin_fixed_ancestors(path)?;
    let directory = open_service_directory(path, owner)?;
    Ok(PinnedServiceDirectory {
        directory,
        _ancestors: ancestors,
    })
}

#[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
pub(crate) fn pin_workspace_mount_directory(
    path: &Path,
    owner: &str,
) -> io::Result<PinnedServiceDirectory> {
    let ancestors = pin_fixed_ancestors(path)?;
    let private = Descriptor::service_directory(owner, FILE_ALL_ACCESS)?;
    let directory = match open_checked_directory(path, &private) {
        Ok(directory) => directory,
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
            // Apps and process creation can probe mount-path attributes. The
            // extra ACEs do not permit listing or writing directory entries.
            let owner_ace = if owner == "S-1-5-18" {
                String::new()
            } else {
                format!("(A;OICI;FA;;;{owner})")
            };
            let mount_only = Descriptor::parse(&format!(
                "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA){owner_ace}\
                 (A;;0x001000a0;;;BU)(A;;0x001000a0;;;S-1-15-2-1)(A;;0x001000a0;;;S-1-15-2-2)"
            ))?;
            open_checked_directory(path, &mount_only)?
        }
        Err(error) => return Err(error),
    };
    Ok(PinnedServiceDirectory {
        directory,
        _ancestors: ancestors,
    })
}

pub(crate) fn mark_for_deletion(file: &File) -> io::Result<()> {
    match mark_writable_for_deletion(file) {
        // Windows refuses a read-only file or folder unless told to ignore the
        // attribute. Volumes without the extended class never get here for a
        // writable file.
        Err(error) if error.raw_os_error() == Some(ERROR_ACCESS_DENIED as i32) => {
            let disposition = FILE_DISPOSITION_INFO_EX {
                Flags: FILE_DISPOSITION_FLAG_DELETE
                    | FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE,
            };
            // SAFETY: the live file handle has DELETE access and the sized
            // input is valid throughout the call.
            let marked = unsafe {
                SetFileInformationByHandle(
                    file.as_raw_handle(),
                    FileDispositionInfoEx,
                    (&disposition as *const FILE_DISPOSITION_INFO_EX).cast(),
                    size_of::<FILE_DISPOSITION_INFO_EX>() as u32,
                )
            };
            if marked == 0 { Err(error) } else { Ok(()) }
        }
        result => result,
    }
}

fn mark_writable_for_deletion(file: &File) -> io::Result<()> {
    let disposition = FILE_DISPOSITION_INFO { DeleteFile: true };
    // SAFETY: the live file handle has DELETE access and the sized input
    // is valid throughout the call, even if the file has been renamed.
    let marked = unsafe {
        SetFileInformationByHandle(
            file.as_raw_handle(),
            FileDispositionInfo,
            (&disposition as *const FILE_DISPOSITION_INFO).cast(),
            size_of::<FILE_DISPOSITION_INFO>() as u32,
        )
    };
    if marked == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub(crate) fn rename_relative_no_replace(file: &File, parent: &File, name: &str) -> io::Result<()> {
    let name = Zeroizing::new(name.encode_utf16().collect::<Vec<_>>());
    if name.is_empty() || name.len() > MAX_NAME_UNITS {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let byte_length = name.len() * size_of::<u16>();
    let mut buffer = Zeroizing::new([0usize; BUFFER_WORDS]);
    let info = buffer.as_mut_ptr().cast::<FILE_RENAME_INFORMATION>();
    let length = (NAME_OFFSET + byte_length).max(size_of::<FILE_RENAME_INFORMATION>());
    let mut outcome = IO_STATUS_BLOCK::default();
    // SAFETY: the aligned buffer is zeroed, so ReplaceIfExists is false.
    // The counted name fits the buffer after the SDK's fixed fields. Both
    // handles remain live, and the synchronous source keeps the I/O status
    // and the rename buffer valid through completion.
    let status = unsafe {
        addr_of_mut!((*info).RootDirectory).write(parent.as_raw_handle());
        addr_of_mut!((*info).FileNameLength).write(byte_length as u32);
        copy_nonoverlapping(
            name.as_ptr(),
            info.cast::<u8>().add(NAME_OFFSET).cast::<u16>(),
            name.len(),
        );
        NtSetInformationFile(
            file.as_raw_handle(),
            &mut outcome,
            info.cast(),
            length as u32,
            FileRenameInformation,
        )
    };
    match status {
        STATUS_SUCCESS => Ok(()),
        STATUS_OBJECT_NAME_COLLISION => Err(io::ErrorKind::AlreadyExists.into()),
        // SAFETY: the conversion takes the NTSTATUS returned by Windows.
        other => Err(io::Error::from_raw_os_error(
            unsafe { RtlNtStatusToDosError(other) } as i32,
        )),
    }
}

pub(crate) struct PinnedApplication {
    image: File,
    path: PathBuf,
    _directories: Vec<File>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ApplicationFileIdentity {
    volume: u64,
    file: [u8; 16],
}

impl PinnedApplication {
    pub(crate) fn file_identity(&self) -> io::Result<ApplicationFileIdentity> {
        let mut info = FILE_ID_INFO::default();
        // SAFETY: The pinned file and correctly sized output are live for the call.
        if unsafe {
            GetFileInformationByHandleEx(
                self.image.as_raw_handle(),
                FileIdInfo,
                (&raw mut info).cast(),
                size_of::<FILE_ID_INFO>() as u32,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        if info.FileId.Identifier == [0; 16] {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(ApplicationFileIdentity {
            volume: info.VolumeSerialNumber,
            file: info.FileId.Identifier,
        })
    }

    pub(crate) fn matches_digest(&mut self, expected: [u8; 32]) -> io::Result<bool> {
        Ok(self.sha256()? == expected)
    }

    pub(crate) fn sha256(&mut self) -> io::Result<[u8; 32]> {
        use std::io::Seek;

        self.image.rewind()?;
        crate::application_image::sha256(&mut self.image)
    }

    /// Verify Authenticode on the pinned image and match the actual signer.
    pub(crate) fn matches_publisher(&self, expected: [u8; 32]) -> io::Result<bool> {
        Ok(self.authenticode_signer()? == Some(expected))
    }

    /// Verify the embedded Authenticode signature and return the trusted leaf pin.
    pub(crate) fn authenticode_signer(&self) -> io::Result<Option<[u8; 32]>> {
        self.verified_signer(false)
    }

    /// New program grants require an identifiable publisher from the pinned leaf.
    #[cfg_attr(
        not(all(feature = "winfsp-pilot", mexasafe_native_workspace)),
        allow(dead_code)
    )]
    pub(crate) fn program_grant_signer(&self) -> io::Result<Option<[u8; 32]>> {
        self.verified_signer(true)
    }

    fn verified_signer(&self, require_name: bool) -> io::Result<Option<[u8; 32]>> {
        let path = wide_local_path(&self.path)?;
        let mut file = WINTRUST_FILE_INFO {
            cbStruct: size_of::<WINTRUST_FILE_INFO>() as u32,
            pcwszFilePath: path.as_ptr(),
            hFile: self.image.as_raw_handle(),
            pgKnownSubject: null_mut(),
        };
        let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        let mut signature = WINTRUST_SIGNATURE_SETTINGS {
            cbStruct: size_of::<WINTRUST_SIGNATURE_SETTINGS>() as u32,
            dwFlags: WSS_VERIFY_SPECIFIC,
            ..WINTRUST_SIGNATURE_SETTINGS::default()
        };
        let mut data = WINTRUST_DATA {
            cbStruct: size_of::<WINTRUST_DATA>() as u32,
            dwUIChoice: WTD_UI_NONE,
            fdwRevocationChecks: WTD_REVOKE_WHOLECHAIN,
            dwUnionChoice: WTD_CHOICE_FILE,
            Anonymous: WINTRUST_DATA_0 { pFile: &mut file },
            dwStateAction: WTD_STATEACTION_VERIFY,
            dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL
                | WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT
                | WTD_DISABLE_MD2_MD4,
            pSignatureSettings: &mut signature,
            ..WINTRUST_DATA::default()
        };
        // SAFETY: the terminated path, borrowed file, and descriptors stay
        // live through verification, signer lookup, and state cleanup.
        let (signer, closed) = unsafe {
            let trusted = WinVerifyTrustEx(INVALID_HANDLE_VALUE, &mut action, &mut data) == 0;
            let signer = if trusted && signature.dwVerifiedSigIndex == 0 {
                authenticode_leaf_sha256(&data, require_name)
            } else {
                None
            };
            data.dwStateAction = WTD_STATEACTION_CLOSE;
            let closed = WinVerifyTrustEx(INVALID_HANDLE_VALUE, &mut action, &mut data) == 0;
            (signer, closed)
        };
        Ok(if closed { signer } else { None })
    }

    pub(crate) fn native_path(&self) -> io::Result<Vec<u16>> {
        const MAX_PATH_UNITS: usize = 32_768;
        let mut expected = vec![0u16; MAX_PATH_UNITS];
        // SAFETY: the pinned image and writable buffer remain live.
        let expected_length = unsafe {
            GetFinalPathNameByHandleW(
                self.image.as_raw_handle(),
                expected.as_mut_ptr(),
                MAX_PATH_UNITS as u32,
                FILE_NAME_NORMALIZED | VOLUME_NAME_NT,
            )
        };
        if expected_length == 0 {
            return Err(io::Error::last_os_error());
        }
        if expected_length as usize >= MAX_PATH_UNITS {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(expected[..expected_length as usize].to_vec())
    }

    /// Compare native paths before granting the suspended process any data.
    /// The expected path and every ancestor remain pinned on success.
    pub(crate) fn matches_process(&self, process: BorrowedHandle<'_>) -> io::Result<bool> {
        let expected = self.native_path()?;
        let mut actual = vec![0u16; 32_768];
        let mut actual_length = actual.len() as u32;
        // SAFETY: the borrowed process and writable output remain valid.
        let ok = unsafe {
            QueryFullProcessImageNameW(
                process.as_raw_handle(),
                PROCESS_NAME_NATIVE,
                actual.as_mut_ptr(),
                &mut actual_length,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        let actual = actual
            .get(..actual_length as usize)
            .ok_or(io::ErrorKind::InvalidData)?;
        Ok(actual == expected.as_slice())
    }
}

/// The caller must hold a successful, still-open WinTrust verification state.
unsafe fn authenticode_leaf_sha256(data: &WINTRUST_DATA, require_name: bool) -> Option<[u8; 32]> {
    if data.hWVTStateData.is_null() {
        return None;
    }
    // SAFETY: the provider, signer, and certificate pointers are borrowed
    // from the live WinTrust state. The leaf context supplies a DER buffer.
    unsafe {
        let provider = WTHelperProvDataFromStateData(data.hWVTStateData);
        if provider.is_null() {
            return None;
        }
        let signer = WTHelperGetProvSignerFromChain(provider, 0, 0, 0);
        if signer.is_null() || (*signer).dwError != 0 {
            return None;
        }
        let leaf = WTHelperGetProvCertFromChain(signer, 0).as_ref()?;
        let cert = leaf.pCert.as_ref()?;
        if cert.pbCertEncoded.is_null() || !(1..=65_536).contains(&cert.cbCertEncoded) {
            return None;
        }
        if require_name {
            use windows_sys::Win32::Security::Cryptography::{
                CERT_NAME_SIMPLE_DISPLAY_TYPE, CertGetNameStringW,
            };
            let mut name = [0u16; 512];
            let n = CertGetNameStringW(
                leaf.pCert,
                CERT_NAME_SIMPLE_DISPLAY_TYPE,
                0,
                null_mut(),
                name.as_mut_ptr(),
                name.len() as u32,
            ) as usize;
            if !(2..name.len()).contains(&n) {
                return None;
            }
            let name = String::from_utf16(&name[..n - 1]).ok()?;
            if name.trim().is_empty()
                || name.chars().any(|c| {
                    c.is_control() || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
                })
            {
                return None;
            }
        }
        let der = std::slice::from_raw_parts(cert.pbCertEncoded, cert.cbCertEncoded as usize);
        Some(Sha256::digest(der).into())
    }
}

/// Keep the local image and its path pinned for the caller's launch lifetime.
pub(crate) fn pin_application_image(
    path: &Path,
    expected: Option<[u8; 32]>,
) -> io::Result<PinnedApplication> {
    let directories = pin_fixed_ancestors(path)?;
    let mut image = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    let metadata = image.metadata()?;
    if !metadata.is_file() || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    if let Some(digest) = expected
        && !crate::application_image::matches_digest(&mut image, digest)?
    {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(PinnedApplication {
        image,
        path: path.to_owned(),
        _directories: directories,
    })
}

/// Open each parent before its child, without allowing rename or deletion.
pub(crate) fn pin_fixed_ancestors(path: &Path) -> io::Result<Vec<File>> {
    pin_local_ancestors(path, false)
}

/// As `pin_fixed_ancestors`, also admitting a removable drive when asked.
pub(crate) fn pin_local_ancestors(path: &Path, removable: bool) -> io::Result<Vec<File>> {
    use windows_sys::Win32::System::WindowsProgramming::DRIVE_REMOVABLE;

    wide_local_path(path)?;
    let mut ancestors: Vec<_> = path.ancestors().skip(1).collect();
    let root = wide_local_path(ancestors.pop().ok_or(io::ErrorKind::InvalidInput)?)?;
    // SAFETY: root is a terminated local drive path.
    let kind = unsafe { GetDriveTypeW(root.as_ptr()) };
    if kind != DRIVE_FIXED && !(removable && kind == DRIVE_REMOVABLE) {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let mut directories = Vec::with_capacity(ancestors.len());
    for ancestor in ancestors.into_iter().rev() {
        directories.push(pin_directory(ancestor)?);
    }
    Ok(directories)
}

/// Pin a directory entry below an already verified and pinned parent.
pub(crate) fn pin_directory(path: &Path) -> io::Result<File> {
    let directory = OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    let metadata = directory.metadata()?;
    if !metadata.is_dir() || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(directory)
}

pub(crate) fn open_checked_directory(path: &Path, descriptor: &Descriptor) -> io::Result<File> {
    let directory = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    if !descriptor.matches_file(directory.as_handle(), FILE_ATTRIBUTE_DIRECTORY)? {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(directory)
}

/// Query caller-available bytes on the volume backing a trusted local path.
pub(crate) fn caller_available_disk_bytes(directory: &Path) -> io::Result<u64> {
    let path = wide_local_path(directory)?;
    let mut available = 0;
    // SAFETY: the path is terminated and the writable result stays live.
    if unsafe { GetDiskFreeSpaceExW(path.as_ptr(), &mut available, null_mut(), null_mut()) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(available)
}

#[cfg(all(feature = "winfsp-pilot", mexasafe_native_workspace))]
pub(crate) fn local_volume_allocation_unit(directory: &Path) -> io::Result<u64> {
    use windows_sys::Win32::Storage::FileSystem::{GetDiskFreeSpaceW, GetVolumePathNameW};

    let directory = wide_local_path(directory)?;
    let mut volume = vec![0u16; 32768];
    let mut sectors = 0;
    let mut sector_bytes = 0;
    // SAFETY: the path is terminated and the volume buffer and numeric outputs are writable.
    if unsafe { GetVolumePathNameW(directory.as_ptr(), volume.as_mut_ptr(), volume.len() as u32) }
        == 0
        || unsafe {
            GetDiskFreeSpaceW(
                volume.as_ptr(),
                &mut sectors,
                &mut sector_bytes,
                null_mut(),
                null_mut(),
            )
        } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let bytes = u64::from(sectors) * u64::from(sector_bytes);
    if bytes == 0 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(bytes)
}

pub(crate) fn wide_local_path(path: &Path) -> io::Result<Vec<u16>> {
    if !path.is_absolute()
        || !matches!(path.components().next(), Some(Component::Prefix(prefix)) if matches!(prefix.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_)))
    {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let mut wide: Vec<_> = path.as_os_str().encode_wide().collect();
    if wide.contains(&0) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    wide.push(0);
    Ok(wide)
}

/// Publish an exclusively staged path beside its destination, without replacement.
pub(crate) fn rename_new_local_path(source: &Path, destination: &Path) -> io::Result<()> {
    use windows_sys::Win32::Storage::FileSystem::{MOVEFILE_WRITE_THROUGH, MoveFileExW};

    if source.parent() != destination.parent() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let source = wide_local_path(source)?;
    let destination = wide_local_path(destination)?;
    // SAFETY: the two local paths are terminated and live during the call.
    if unsafe {
        MoveFileExW(
            source.as_ptr(),
            destination.as_ptr(),
            MOVEFILE_WRITE_THROUGH,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

impl Descriptor {
    pub(crate) fn as_raw(&self) -> windows_sys::Win32::Security::PSECURITY_DESCRIPTOR {
        self.0.0
    }

    pub(crate) fn parse(sddl: &str) -> io::Result<Self> {
        let encoded: Vec<u16> = sddl.encode_utf16().chain(std::iter::once(0)).collect();
        let mut output = null_mut();
        // SAFETY: input is terminated, output is writable, and the API returns
        // a LocalAlloc allocation distinct from the input.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                encoded.as_ptr(),
                SDDL_REVISION_1,
                &mut output,
                null_mut(),
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(LocalAllocation(output)))
    }

    /// Owner comes from the current service token's validated native SID.
    pub(crate) fn service_owned(owner: &str, access: u32) -> io::Result<Self> {
        Self::service_owned_with_flags(owner, access, "")
    }

    pub(crate) fn service_directory(owner: &str, access: u32) -> io::Result<Self> {
        Self::service_owned_with_flags(owner, access, "OICI")
    }

    /// Both SIDs come from validated Windows user tokens.
    pub(crate) fn export_recipient(owner: &str, recipient: &str) -> io::Result<Self> {
        Self::read_recipient(owner, recipient, FILE_GENERIC_READ)
    }

    pub(crate) fn backup_reader(owner: &str, recipient: &str, directory: bool) -> io::Result<Self> {
        let access = FILE_GENERIC_READ | if directory { FILE_GENERIC_EXECUTE } else { 0 };
        Self::read_recipient(owner, recipient, access)
    }

    pub(crate) fn replica_receipt_writer(owner: &str, recipient: &str) -> io::Result<Self> {
        use windows_sys::Win32::Storage::FileSystem::FILE_GENERIC_WRITE;

        Self::read_recipient(owner, recipient, FILE_GENERIC_WRITE)
    }

    fn read_recipient(owner: &str, recipient: &str, access: u32) -> io::Result<Self> {
        if owner == recipient || recipient == "S-1-5-18" {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let system = if owner == "S-1-5-18" {
            String::new()
        } else {
            format!("(A;;{FILE_ALL_ACCESS:#010x};;;SY)")
        };
        Self::parse(&format!(
            "O:{owner}D:P(A;;{FILE_ALL_ACCESS:#010x};;;{owner}){system}(A;;{access:#010x};;;{recipient})"
        ))
    }

    pub(crate) fn apply_protected_file_dacl(&self, file: BorrowedHandle<'_>) -> io::Result<()> {
        self.apply_protected_dacl(file, SE_FILE_OBJECT)
    }

    pub(crate) fn apply_protected_dacl(
        &self,
        file: BorrowedHandle<'_>,
        kind: windows_sys::Win32::Security::Authorization::SE_OBJECT_TYPE,
    ) -> io::Result<()> {
        let mut present = 0;
        let mut defaulted = 0;
        let mut dacl = null_mut();
        // SAFETY: the parsed descriptor is live and these outputs are writable.
        if unsafe { GetSecurityDescriptorDacl(self.0.0, &mut present, &mut dacl, &mut defaulted) }
            == 0
        {
            return Err(io::Error::last_os_error());
        }
        if present == 0 || dacl.is_null() {
            return Err(io::ErrorKind::InvalidData.into());
        }
        // SAFETY: the handle stays live with WRITE_DAC access and the DACL
        // points into the live descriptor. No other security fields are set.
        let result = unsafe {
            SetSecurityInfo(
                file.as_raw_handle(),
                kind,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                dacl,
                null_mut(),
            )
        };
        if result != NO_ERROR {
            return Err(io::Error::from_raw_os_error(result as i32));
        }
        Ok(())
    }

    fn service_owned_with_flags(owner: &str, access: u32, flags: &str) -> io::Result<Self> {
        let system = if owner == "S-1-5-18" {
            String::new()
        } else {
            format!("(A;{flags};{access:#010x};;;SY)")
        };
        Self::parse(&format!(
            "O:{owner}D:P(A;{flags};{access:#010x};;;{owner}){system}"
        ))
    }

    pub(crate) fn attributes(&self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.0.0,
            bInheritHandle: 0,
        }
    }

    pub(crate) fn matches_file(
        &self,
        file: BorrowedHandle<'_>,
        expected_type: u32,
    ) -> io::Result<bool> {
        let mut info = FILE_ATTRIBUTE_TAG_INFO::default();
        // SAFETY: the borrowed handle and sized output remain available.
        let ok = unsafe {
            GetFileInformationByHandleEx(
                file.as_raw_handle(),
                FileAttributeTagInfo,
                (&mut info as *mut FILE_ATTRIBUTE_TAG_INFO).cast(),
                size_of::<FILE_ATTRIBUTE_TAG_INFO>() as u32,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        if info.FileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)
            != expected_type
        {
            return Ok(false);
        }
        if self.matches_kernel_object(file)? {
            return Ok(true);
        }
        let (allowed_flags, max_aces) = if expected_type == FILE_ATTRIBUTE_DIRECTORY {
            // A dedicated mount-only directory has three management ACEs
            // and three non-inheriting attribute and traverse ACEs.
            ((OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE) as u8, 6)
        } else {
            (0, 3)
        };
        self.matches_protected_allow_file(file, allowed_flags, max_aces)
    }

    /// Check a DACL applied to an existing file. Windows can reorder explicit
    /// allow ACEs and mark the DACL auto-inherited when replacing inherited ACLs.
    pub(crate) fn matches_explicit_allow_file(&self, file: BorrowedHandle<'_>) -> io::Result<bool> {
        self.matches_protected_allow_file(file, 0, 3)
    }

    fn matches_protected_allow_file(
        &self,
        file: BorrowedHandle<'_>,
        allowed_flags: u8,
        max_aces: u16,
    ) -> io::Result<bool> {
        let mut actual = null_mut();
        // SAFETY: the borrowed handle and writable descriptor output remain live.
        let status = unsafe {
            GetSecurityInfo(
                file.as_raw_handle(),
                SE_FILE_OBJECT,
                OWNER_AND_DACL,
                null_mut(),
                null_mut(),
                null_mut(),
                null_mut(),
                &mut actual,
            )
        };
        if status != NO_ERROR {
            return Err(io::Error::from_raw_os_error(status as i32));
        }
        let actual = LocalAllocation(actual);
        Ok(
            matches!((explicit_allow_acl(self.0.0, allowed_flags, max_aces), explicit_allow_acl(actual.0, allowed_flags, max_aces)), (Some(expected), Some(actual)) if expected == actual),
        )
    }

    /// Verify the effective owner and DACL on a suspended process or thread.
    /// A mismatched owner is significant even if the DACL excludes that user.
    pub(crate) fn matches_kernel_object(&self, object: BorrowedHandle<'_>) -> io::Result<bool> {
        // The expected descriptor has only two ACEs. Bound the query and fail
        // closed if Windows returns a substantially larger policy.
        let mut actual = [0usize; 512];
        let mut needed = 0;
        let pointer = actual.as_mut_ptr().cast();
        // SAFETY: the borrowed handle is live and the aligned writable buffer
        // and needed length are valid through the query.
        let ok = unsafe {
            GetKernelObjectSecurity(
                object.as_raw_handle(),
                OWNER_AND_DACL,
                pointer,
                size_of::<[usize; 512]>() as u32,
                &mut needed,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(render_owner_and_dacl(self.0.0)? == render_owner_and_dacl(pointer)?)
    }

    pub(crate) fn matches_user_object(&self, object: BorrowedHandle<'_>) -> io::Result<bool> {
        let mut actual = [0usize; 128];
        let mut needed = 0;
        let pointer = actual.as_mut_ptr().cast();
        // SAFETY: the live desktop is borrowed and the writable buffer is aligned.
        let ok = unsafe {
            GetUserObjectSecurity(
                object.as_raw_handle(),
                &OWNER_AND_DACL,
                pointer,
                size_of_val(&actual) as u32,
                &mut needed,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(render_owner_and_dacl(self.0.0)? == render_owner_and_dacl(pointer)?)
    }

    pub(crate) fn matches_registry_key(&self, key: HKEY) -> io::Result<bool> {
        let mut actual = [0usize; 128];
        let mut size = size_of::<[usize; 128]>() as u32;
        let pointer = actual.as_mut_ptr().cast();
        // SAFETY: the caller retains the registry key. The buffer is aligned
        // and its byte capacity is supplied to Windows.
        let status = unsafe { RegGetKeySecurity(key, OWNER_AND_DACL, pointer, &mut size) };
        if status != NO_ERROR {
            return Err(io::Error::from_raw_os_error(status as i32));
        }
        Ok(render_owner_and_dacl(self.0.0)? == render_owner_and_dacl(pointer)?)
    }

    pub(crate) fn restrict_cng_key(&self, key: NCRYPT_KEY_HANDLE) -> io::Result<()> {
        // CNG otherwise retains the token's default owner, which can be Administrators.
        // SAFETY: the held descriptor is valid and self-relative. The
        // caller keeps the CNG key handle open throughout the update.
        let status = unsafe {
            NCryptSetProperty(
                key,
                NCRYPT_SECURITY_DESCR_PROPERTY,
                self.0.0.cast(),
                GetSecurityDescriptorLength(self.0.0),
                OWNER_AND_DACL | PROTECTED_DACL_SECURITY_INFORMATION,
            )
        };
        if status != 0 {
            return Err(io::Error::from_raw_os_error(status));
        }
        Ok(())
    }

    pub(crate) fn matches_cng_key(&self, key: NCRYPT_KEY_HANDLE) -> io::Result<bool> {
        let mut actual = [0usize; 128];
        let mut size = 0;
        let pointer = actual.as_mut_ptr().cast();
        // SAFETY: the aligned writable buffer's capacity is provided to
        // CNG. The caller keeps the key handle open throughout the query.
        let status = unsafe {
            NCryptGetProperty(
                key,
                NCRYPT_SECURITY_DESCR_PROPERTY,
                pointer,
                size_of_val(&actual) as u32,
                &mut size,
                OWNER_AND_DACL,
            )
        };
        if status != 0 {
            return Err(io::Error::from_raw_os_error(status));
        }
        if size < size_of::<windows_sys::Win32::Security::SECURITY_DESCRIPTOR_RELATIVE>() as u32
            || size as usize > size_of_val(&actual)
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(matches!(
            (mapped_cng_acl(self.0.0), mapped_cng_acl(pointer.cast())),
            (Some(expected), Some(actual)) if expected == actual
        ))
    }
}

struct LocalAllocation(*mut c_void);

impl Drop for LocalAllocation {
    fn drop(&mut self) {
        // SAFETY: each pointer is an owned allocation returned by a Windows
        // security descriptor conversion function using LocalAlloc.
        unsafe { LocalFree(self.0) };
    }
}

type ExplicitAllowAcl = (Vec<u8>, Vec<(Vec<u8>, u8, u32)>);

fn mapped_cng_acl(descriptor: PSECURITY_DESCRIPTOR) -> Option<ExplicitAllowAcl> {
    let (owner, mut entries) = explicit_allow_acl(descriptor, 0, 3)?;
    let mapping = GENERIC_MAPPING {
        GenericRead: FILE_GENERIC_READ,
        GenericWrite: FILE_GENERIC_WRITE,
        GenericExecute: FILE_GENERIC_EXECUTE,
        GenericAll: FILE_ALL_ACCESS,
    };
    // The software KSP can expand the ACL with generic file access bits.
    for (_, _, mask) in &mut entries {
        // SAFETY: the mask is a writable DWORD and the mapping remains live.
        unsafe { MapGenericMask(mask, &mapping) };
    }
    entries.sort_unstable();
    Some((owner, entries))
}

#[cfg(test)]
#[test]
fn cng_access_mapping_preserves_owner_and_exact_principals() {
    let owner = "S-1-5-21-1-2-3-1001";
    let expected = Descriptor::service_owned(owner, FILE_ALL_ACCESS).unwrap();
    let mapped = |sddl: &str| mapped_cng_acl(Descriptor::parse(sddl).unwrap().0.0);
    let expected = mapped_cng_acl(expected.0.0).unwrap();
    let acl = format!("(A;;0xd01f01ff;;;SY)(A;;0xd01f01ff;;;{owner})");
    assert_eq!(
        mapped(&format!("O:{owner}D:P{acl}")),
        Some(expected.clone())
    );
    assert_ne!(mapped(&format!("O:BAD:P{acl}")), Some(expected.clone()));
    assert_ne!(
        mapped(&format!("O:{owner}D:P{acl}(A;;GR;;;AU)")),
        Some(expected),
    );
    assert!(mapped(&format!("O:{owner}D:{acl}")).is_none());
}

#[cfg(test)]
#[test]
fn protected_directory_acl_comparison_preserves_inheritance_and_rights() {
    let owner = "S-1-5-21-1-2-3-1001";
    let flags = (OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE) as u8;
    let expected = Descriptor::service_directory(owner, FILE_ALL_ACCESS).unwrap();
    let compare = |sddl: &str| explicit_allow_acl(Descriptor::parse(sddl).unwrap().0.0, flags, 6);
    let expected = explicit_allow_acl(expected.0.0, flags, 6);
    let allows = format!("(A;OICI;FA;;;SY)(A;OICI;FA;;;{owner})");
    assert!(expected.is_some());
    assert_eq!(compare(&format!("O:{owner}D:PAI{allows}")), expected);
    assert_ne!(
        compare(&format!("O:{owner}D:PAI{}", allows.replace("OICI", "OI"))),
        expected
    );
    assert_ne!(
        compare(&format!("O:{owner}D:PAI{}", allows.replace("FA", "FR"))),
        expected
    );
    assert!(compare(&format!("O:{owner}D:AI{allows}")).is_none());
}

#[cfg(test)]
#[test]
fn reordered_mount_directory_acl_requires_the_exact_protected_grants() {
    let service = "(A;OICI;FA;;;S-1-5-80-1-2-3-4-5)";
    let system = "(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
    let users = "(A;;0x1000a0;;;BU)";
    let packages = "(A;;0x1000a0;;;S-1-15-2-1)(A;;0x1000a0;;;S-1-15-2-2)";
    let expected = format!("O:BAD:P{system}{service}{users}{packages}");
    let reordered = format!("O:BAG:SYD:P{system}{users}{service}{packages}");
    let flags = (OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE) as u8;
    let normalize = |sddl: &str| explicit_allow_acl(Descriptor::parse(sddl).unwrap().0.0, flags, 6);
    let expected = normalize(&expected);
    assert!(expected.is_some());
    assert_eq!(normalize(&reordered), expected);
    assert_ne!(
        normalize(&reordered.replace("0x1000a0", "0x1000a1")),
        expected
    );
    assert_ne!(
        normalize(&reordered.replace("(A;;0x1000a0;;;BU)", "(A;CI;0x1000a0;;;BU)")),
        expected
    );
    assert!(normalize(&format!("{reordered}(A;;FR;;;AU)")).is_none());
    assert!(normalize(&reordered.replace("D:P", "D:")).is_none());
}

fn explicit_allow_acl(
    descriptor: PSECURITY_DESCRIPTOR,
    allowed_flags: u8,
    max_aces: u16,
) -> Option<ExplicitAllowAcl> {
    use windows_sys::Win32::System::SystemServices::ACCESS_ALLOWED_ACE_TYPE;

    if descriptor.is_null() {
        return None;
    }
    let mut owner = null_mut();
    let mut acl = null_mut();
    let mut present = 0;
    let mut defaulted = 0;
    let mut control = 0;
    let mut revision = 0;
    // SAFETY: the argument is a parsed or kernel-returned live descriptor.
    unsafe {
        if GetSecurityDescriptorOwner(descriptor, &mut owner, &mut defaulted) == 0
            || owner.is_null()
            || IsValidSid(owner) == 0
            || GetSecurityDescriptorControl(descriptor, &mut control, &mut revision) == 0
            || control & SE_DACL_PROTECTED == 0
            || GetSecurityDescriptorDacl(descriptor, &mut present, &mut acl, &mut defaulted) == 0
            || present == 0
            || acl.is_null()
            || (*acl).AceCount > max_aces
        {
            return None;
        }
        let owner =
            std::slice::from_raw_parts(owner.cast::<u8>(), GetLengthSid(owner) as usize).to_vec();
        let mut entries = Vec::with_capacity(usize::from((*acl).AceCount));
        for index in 0..u32::from((*acl).AceCount) {
            let mut entry = null_mut();
            if GetAce(acl, index, &mut entry) == 0 || entry.is_null() {
                return None;
            }
            let header = &*entry.cast::<ACE_HEADER>();
            if u32::from(header.AceType) != ACCESS_ALLOWED_ACE_TYPE
                || header.AceFlags & !allowed_flags != 0
                || usize::from(header.AceSize) < size_of::<ACCESS_ALLOWED_ACE>()
            {
                return None;
            }
            let allowed = entry.cast::<ACCESS_ALLOWED_ACE>();
            let sid = (&raw mut (*allowed).SidStart).cast();
            if IsValidSid(sid) == 0 {
                return None;
            }
            let bytes = GetLengthSid(sid) as usize;
            if bytes > usize::from(header.AceSize) - offset_of!(ACCESS_ALLOWED_ACE, SidStart) {
                return None;
            }
            entries.push((
                std::slice::from_raw_parts(sid.cast::<u8>(), bytes).to_vec(),
                header.AceFlags,
                (*allowed).Mask,
            ));
        }
        entries.sort_unstable();
        Some((owner, entries))
    }
}

fn render_owner_and_dacl(descriptor: PSECURITY_DESCRIPTOR) -> io::Result<Vec<u16>> {
    render_descriptor(descriptor, OWNER_AND_DACL, 8192)
}

pub(crate) fn window_object_sddl(
    object: windows_sys::Win32::Foundation::HANDLE,
) -> io::Result<Vec<u16>> {
    let mut user = [0usize; 1024];
    let mut needed = 0;
    // SAFETY: the caller retains the object and the aligned output is writable.
    if unsafe {
        GetUserObjectSecurity(
            object,
            &OWNER_AND_DACL,
            user.as_mut_ptr().cast(),
            size_of_val(&user) as u32,
            &mut needed,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    render_owner_and_dacl(user.as_mut_ptr().cast())
}

#[cfg(test)]
pub(crate) fn fixture_window_object_readback(
    object: windows_sys::Win32::Foundation::HANDLE,
) -> io::Result<(Vec<u16>, Vec<u16>)> {
    use windows_sys::Win32::Security::Authorization::SE_WINDOW_OBJECT;

    let mut info = null_mut();
    // SAFETY: the object handle is live and info receives the allocated descriptor.
    let status = unsafe {
        GetSecurityInfo(
            object,
            SE_WINDOW_OBJECT,
            OWNER_AND_DACL,
            null_mut(),
            null_mut(),
            null_mut(),
            null_mut(),
            &mut info,
        )
    };
    if status != 0 {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    let info = LocalAllocation(info.cast());
    Ok((
        window_object_sddl(object)?,
        render_owner_and_dacl(info.0.cast())?,
    ))
}

#[cfg(test)]
pub(crate) fn fixture_sddl_roundtrip(sddl: &str) -> io::Result<Vec<u16>> {
    render_owner_and_dacl(Descriptor::parse(sddl)?.as_raw())
}

fn render_descriptor(
    descriptor: PSECURITY_DESCRIPTOR,
    information: u32,
    maximum_units: u32,
) -> io::Result<Vec<u16>> {
    let mut output = null_mut();
    let mut length = 0;
    // SAFETY: the caller supplies a live descriptor from the OS, represented
    // in this module only by a conversion output or successful native query.
    let ok = unsafe {
        ConvertSecurityDescriptorToStringSecurityDescriptorW(
            descriptor,
            SDDL_REVISION_1,
            information,
            &mut output,
            &mut length,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    let allocation = LocalAllocation(output.cast());
    if allocation.0.is_null() || length == 0 || length > maximum_units {
        return Err(io::ErrorKind::InvalidData.into());
    }
    // SAFETY: the API returns a live UTF-16 buffer of the reported length.
    // Copy the entire reported representation before freeing the allocation.
    let value = unsafe { std::slice::from_raw_parts(output, length as usize) };
    Ok(value.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ipc::windows::service_user_sid;
    use std::{
        os::windows::io::{AsHandle, FromRawHandle, OwnedHandle},
        ptr::null,
    };
    use windows_sys::Win32::System::Threading::{
        CreateEventW, EVENT_ALL_ACCESS, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    #[test]
    fn deletion_removes_read_only_originals_but_not_a_filled_folder() {
        use std::{
            fs::{self, OpenOptions},
            os::windows::fs::OpenOptionsExt,
            process::Command,
        };
        use windows_sys::Win32::{
            Foundation::{ERROR_DIR_NOT_EMPTY, GENERIC_READ},
            Storage::FileSystem::{DELETE, FILE_FLAG_BACKUP_SEMANTICS, FILE_SHARE_READ},
        };

        let root = std::env::temp_dir().join(format!(
            "Mexasafe-ReadOnly-{:032x}",
            u128::from_be_bytes(crate::documents::fresh_id().unwrap())
        ));
        fs::create_dir(&root).unwrap();
        let file = root.join("invoice.txt");
        fs::write(&file, b"fixture").unwrap();
        for path in [&file, &root] {
            let status = Command::new("attrib").arg("+R").arg(path).status().unwrap();
            assert!(status.success());
        }
        // The same access the conversion holds on each original.
        let open = |path| {
            OpenOptions::new()
                .access_mode(GENERIC_READ | DELETE)
                .share_mode(FILE_SHARE_READ)
                .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
                .open(path)
                .unwrap()
        };
        let folder = open(&root);
        // The read-only override must not weaken the unexpected-entry check.
        let refused = mark_for_deletion(&folder).unwrap_err().raw_os_error();
        assert!(
            [ERROR_DIR_NOT_EMPTY, ERROR_ACCESS_DENIED]
                .map(|code| Some(code as i32))
                .contains(&refused)
        );
        let original = open(&file);
        mark_for_deletion(&original).unwrap();
        drop(original);
        assert!(!file.exists());
        mark_for_deletion(&folder).unwrap();
        drop(folder);
        assert!(!root.exists());
    }

    #[test]
    #[ignore = "requires native Windows and a fixed local application and temporary directory"]
    fn pinned_image_matches_only_the_reported_process_image() {
        let current = std::env::current_exe().unwrap();
        let expected = pin_application_image(&current, None).unwrap();
        let reopened = pin_application_image(&current, None).unwrap();
        assert_eq!(
            expected.file_identity().unwrap(),
            reopened.file_identity().unwrap()
        );
        // SAFETY: the current PID identifies a live process. The successful
        // call returns a new owned handle.
        let process =
            unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, std::process::id()) };
        assert!(!process.is_null());
        // SAFETY: OpenProcess returned a valid independently owned handle.
        let process = unsafe { OwnedHandle::from_raw_handle(process) };
        assert!(expected.matches_process(process.as_handle()).unwrap());

        let mut id = [0; 16];
        getrandom::fill(&mut id).unwrap();
        let directory = std::env::temp_dir().join(format!(
            "mexasafe-other-image-{:032x}",
            u128::from_le_bytes(id)
        ));
        std::fs::create_dir(&directory).unwrap();
        let unrelated = directory.join("image");
        std::fs::write(&unrelated, b"synthetic unrelated file").unwrap();
        let wrong = pin_application_image(&unrelated, None).unwrap();
        assert_ne!(
            expected.file_identity().unwrap(),
            wrong.file_identity().unwrap()
        );
        assert!(!wrong.matches_process(process.as_handle()).unwrap());
        drop(wrong);
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn application_pin_checks_exact_bytes_and_prevents_replacement() {
        let mut id = [0; 16];
        getrandom::fill(&mut id).unwrap();
        let directory =
            std::env::temp_dir().join(format!("mexasafe-image-{:032x}", u128::from_le_bytes(id)));
        let moved = directory.with_extension("moved");
        std::fs::create_dir(&directory).unwrap();
        let executable = directory.join("fixture.exe");
        let bytes = b"synthetic approved image";
        std::fs::write(&executable, bytes).unwrap();
        let digest: [u8; 32] = Sha256::digest(bytes).into();
        assert!(pin_application_image(&executable, Some([0; 32])).is_err());
        let pin = pin_application_image(&executable, Some(digest)).unwrap();
        assert!(!pin.matches_publisher([1; 32]).unwrap());
        assert!(OpenOptions::new().write(true).open(&executable).is_err());
        assert!(std::fs::rename(&directory, &moved).is_err());
        drop(pin);
        std::fs::rename(&directory, &moved).unwrap();
        std::fs::remove_dir_all(&moved).unwrap();
    }

    #[test]
    fn service_directory_pin_requires_protected_permissions_and_prevents_replacement() {
        let owner = service_user_sid().unwrap();
        let mut id = [0; 16];
        getrandom::fill(&mut id).unwrap();
        let root = std::env::temp_dir()
            .join(format!("mexasafe-storage-{:032x}", u128::from_le_bytes(id),));
        std::fs::create_dir(&root).unwrap();
        let protected = root.join("protected");
        let ordinary = root.join("ordinary");
        std::fs::create_dir(&ordinary).unwrap();
        assert!(pin_service_directory(&ordinary, &owner).is_err());
        drop(create_service_directory(&protected, &owner).unwrap());
        let pin = pin_service_directory(&protected, &owner).unwrap();
        let moved = root.with_extension("moved");
        assert!(std::fs::rename(&root, &moved).is_err());
        assert!(std::fs::rename(&protected, root.join("other")).is_err());
        drop(pin);
        std::fs::rename(&root, &moved).unwrap();
        std::fs::remove_dir_all(moved).unwrap();
    }

    #[test]
    fn kernel_object_verification_rejects_broader_permissions() {
        let owner = service_user_sid().unwrap();
        let expected = Descriptor::parse(&format!(
            "O:{owner}D:P(A;;{EVENT_ALL_ACCESS:#010x};;;{owner})"
        ))
        .unwrap();
        let broader = Descriptor::parse(&format!(
            "O:{owner}D:P(A;;{EVENT_ALL_ACCESS:#010x};;;{owner})(A;;0x00100000;;;WD)"
        ))
        .unwrap();
        let create = |descriptor: &Descriptor| {
            let attributes = descriptor.attributes();
            // SAFETY: the descriptor and its attributes remain live until
            // the synchronous call returns a new owned event handle.
            let handle = unsafe { CreateEventW(&attributes, 1, 0, null()) };
            assert!(!handle.is_null());
            // SAFETY: CreateEventW returned a valid unique handle.
            unsafe { OwnedHandle::from_raw_handle(handle) }
        };
        assert!(
            expected
                .matches_kernel_object(create(&expected).as_handle())
                .unwrap()
        );
        assert!(
            !expected
                .matches_kernel_object(create(&broader).as_handle())
                .unwrap()
        );
    }
}
