//! Win32 operations for the installer. Each function keeps the checks of the
//! PowerShell reference it replaces (ReleasePayload.psm1 and the writers).
use std::{
    ffi::{OsStr, c_void},
    io,
    os::windows::ffi::OsStrExt,
    path::Path,
    ptr::{null, null_mut},
    time::{Duration, Instant},
};

use sha2::{Digest, Sha256};

/// Never search the program folder, the current folder or PATH for a DLL.
pub fn use_system_libraries_only() -> Result<()> {
    use windows_sys::Win32::System::LibraryLoader::{
        LOAD_LIBRARY_SEARCH_SYSTEM32, SetDefaultDllDirectories,
    };
    // SAFETY: the call takes only a documented flag.
    if unsafe { SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32) } == 0 {
        return Err(format!(
            "Could not restrict where Windows loads libraries from: {}",
            io::Error::last_os_error()
        ));
    }
    Ok(())
}

#[test]
fn a_library_planted_beside_setup_is_not_loaded() {
    use windows_sys::Win32::{Foundation::FreeLibrary, System::LibraryLoader::LoadLibraryW};

    let name = format!("mexasafe-planted-{}.dll", std::process::id());
    let planted = std::env::current_exe().unwrap().with_file_name(&name);
    std::fs::copy(
        format!(
            "{}\\System32\\cabinet.dll",
            system_windows_directory().unwrap()
        ),
        &planted,
    )
    .unwrap();
    let load = || {
        let name: Vec<u16> = name.encode_utf16().chain([0]).collect();
        // SAFETY: the name is terminated and a loaded module is released once.
        unsafe {
            let module = LoadLibraryW(name.as_ptr());
            !module.is_null() && FreeLibrary(module) != 0
        }
    };
    let before = load();
    use_system_libraries_only().unwrap();
    let after = load();
    std::fs::remove_file(planted).unwrap();
    assert!(before && !after);
}
use windows_sys::Win32::System::WindowsProgramming::DRIVE_FIXED;
use windows_sys::Win32::{
    Foundation::{
        CloseHandle, ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, ERROR_NO_MORE_ITEMS,
        ERROR_SERVICE_DOES_NOT_EXIST, ERROR_SERVICE_MARKED_FOR_DELETE, ERROR_SERVICE_NOT_ACTIVE,
        ERROR_SUCCESS, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE, LocalFree, WAIT_ABANDONED,
        WAIT_OBJECT_0,
    },
    Security::{
        ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, ACL_SIZE_INFORMATION, AclSizeInformation,
        AdjustTokenPrivileges,
        Authorization::{
            ConvertSecurityDescriptorToStringSecurityDescriptorW, ConvertSidToStringSidW,
            ConvertStringSecurityDescriptorToSecurityDescriptorW, GetNamedSecurityInfoW,
            SDDL_REVISION_1, SE_FILE_OBJECT,
        },
        DACL_SECURITY_INFORMATION, GetAce, GetAclInformation, GetSecurityDescriptorControl,
        GetTokenInformation, INHERIT_ONLY_ACE, LookupAccountNameW, LookupPrivilegeValueW,
        OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
        PSID, SE_BACKUP_NAME, SE_PRIVILEGE_ENABLED, SE_RESTORE_NAME, SECURITY_ATTRIBUTES,
        SID_NAME_USE, SetKernelObjectSecurity, TOKEN_ADJUST_PRIVILEGES, TOKEN_ELEVATION,
        TOKEN_PRIVILEGES, TOKEN_QUERY, TokenElevation,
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
        BY_HANDLE_FILE_INFORMATION, CREATE_NEW, CreateDirectoryW, CreateFileW, DELETE,
        FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_REPARSE_POINT,
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_READ,
        FILE_READ_ATTRIBUTES, FILE_SHARE_READ, FlushFileBuffers, GetDriveTypeW,
        GetFileInformationByHandle, GetFinalPathNameByHandleW, GetVolumeInformationW,
        MOVEFILE_DELAY_UNTIL_REBOOT, MOVEFILE_WRITE_THROUGH, MoveFileExW, OPEN_EXISTING,
        READ_CONTROL, VOLUME_NAME_DOS, WRITE_DAC, WRITE_OWNER, WriteFile,
    },
    System::{
        Com::CoCreateGuid,
        Console::{
            ENABLE_ECHO_INPUT, GetConsoleMode, GetStdHandle, STD_INPUT_HANDLE, SetConsoleMode,
        },
        Registry::{
            HKEY, HKEY_LOCAL_MACHINE, KEY_ALL_ACCESS, KEY_READ, KEY_WOW64_64KEY, REG_BINARY,
            REG_DWORD, REG_EXPAND_SZ, REG_OPTION_NON_VOLATILE, REG_SZ, REG_VALUE_TYPE, RegCloseKey,
            RegCreateKeyExW, RegDeleteTreeW, RegDeleteValueW, RegEnumKeyExW, RegFlushKey,
            RegGetKeySecurity, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW,
        },
        Services::*,
        SystemInformation::{GetSystemWindowsDirectoryW, IMAGE_FILE_MACHINE},
        Threading::{
            CreateMutexW, GetCurrentProcess, IsWow64Process2, OpenProcessToken, ReleaseMutex,
            WaitForSingleObject,
        },
    },
    UI::Shell::{FOLDERID_Documents, FOLDERID_ProgramFiles, SHGetKnownFolderPath},
};

pub type Result<T> = std::result::Result<T, String>;

fn os(error: io::Error, context: &str) -> String {
    format!("{context}: {error}")
}

fn last(context: &str) -> String {
    os(io::Error::last_os_error(), context)
}

fn status(code: u32, context: &str) -> String {
    os(io::Error::from_raw_os_error(code as i32), context)
}

pub fn wide(text: impl AsRef<OsStr>) -> Vec<u16> {
    text.as_ref().encode_wide().chain(Some(0)).collect()
}

/// Read a NUL-terminated wide string and free it with `LocalFree`.
unsafe fn take_local_string(pointer: *mut u16) -> String {
    let mut length = 0;
    // SAFETY: the caller passes a NUL-terminated string from the system.
    unsafe {
        while *pointer.add(length) != 0 {
            length += 1;
        }
        let text = String::from_utf16_lossy(std::slice::from_raw_parts(pointer, length));
        LocalFree(pointer.cast());
        text
    }
}

// ---- process and environment ----------------------------------------------

pub fn is_elevated() -> bool {
    let mut token: HANDLE = null_mut();
    // SAFETY: the token handle and output buffer stay live and are closed.
    unsafe {
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION::default();
        let mut used = 0;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            (&raw mut elevation).cast(),
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut used,
        );
        CloseHandle(token);
        ok != 0 && elevation.TokenIsElevated != 0
    }
}

/// The native architecture, refusing an emulated or mismatched installer.
pub fn native_architecture() -> Result<&'static str> {
    let mut process: IMAGE_FILE_MACHINE = 0;
    let mut native: IMAGE_FILE_MACHINE = 0;
    // SAFETY: both outputs are live locals.
    if unsafe { IsWow64Process2(GetCurrentProcess(), &mut process, &mut native) } == 0 {
        return Err(last("Could not read the Windows architecture"));
    }
    let architecture = match native {
        0x8664 => "x64",
        0xaa64 => "ARM64",
        _ => return Err("Mexasafe requires Windows x64 or ARM64.".into()),
    };
    let built = if cfg!(target_arch = "aarch64") {
        "ARM64"
    } else {
        "x64"
    };
    if process != 0 || built != architecture {
        return Err(format!(
            "Run the {architecture} Mexasafe installer on this PC."
        ));
    }
    Ok(architecture)
}

pub fn program_files() -> Result<String> {
    known_folder(&FOLDERID_ProgramFiles, "Program Files")
}

/// Not the `ProgramData` variable: a user can change what an elevated program
/// inherits, and setup deletes and protects folders here.
pub fn program_data() -> Result<String> {
    known_folder(
        &windows_sys::Win32::UI::Shell::FOLDERID_ProgramData,
        "ProgramData",
    )
}

/// The all-users Start menu Programs folder.
pub fn common_programs() -> Result<String> {
    known_folder(
        &windows_sys::Win32::UI::Shell::FOLDERID_CommonPrograms,
        "the Start menu",
    )
}

pub fn documents_directory() -> Result<String> {
    known_folder(&FOLDERID_Documents, "Documents")
}

fn known_folder(id: &windows_sys::core::GUID, label: &str) -> Result<String> {
    let mut path = null_mut();
    // SAFETY: the returned buffer is freed with CoTaskMemFree.
    unsafe {
        let hr = SHGetKnownFolderPath(id, 0, null_mut(), &mut path);
        if hr < 0 {
            return Err(format!("Could not locate {label} (0x{hr:08X})."));
        }
        let mut length = 0;
        while *path.add(length) != 0 {
            length += 1;
        }
        let text = String::from_utf16_lossy(std::slice::from_raw_parts(path, length));
        windows_sys::Win32::System::Com::CoTaskMemFree(path.cast());
        Ok(text)
    }
}

pub fn system_windows_directory() -> Result<String> {
    let mut path = vec![0; 32_768];
    // SAFETY: the buffer can hold its reported capacity in UTF-16 units.
    let length = unsafe { GetSystemWindowsDirectoryW(path.as_mut_ptr(), path.len() as u32) };
    if length == 0 {
        return Err(last("Could not locate the Windows directory"));
    }
    if length as usize >= path.len() {
        return Err("The Windows directory path exceeds the supported length.".into());
    }
    String::from_utf16(&path[..length as usize])
        .map_err(|_| "The Windows directory path is not valid Unicode.".into())
}

pub fn new_guid() -> Result<String> {
    let mut guid = windows_sys::core::GUID::from_u128(0);
    // SAFETY: guid is a live output.
    if unsafe { CoCreateGuid(&mut guid) } < 0 {
        return Err("Could not create a unique stage name.".into());
    }
    Ok(format!(
        "{:08x}{:04x}{:04x}{}",
        guid.data1,
        guid.data2,
        guid.data3,
        guid.data4
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    ))
}

/// Read a password from the console without echo.
pub fn read_secret(prompt: &str) -> Result<String> {
    use std::io::{BufRead, Write};
    eprint!("{prompt}");
    let _ = io::stderr().flush();
    // SAFETY: the console handle is owned by the process; the mode is restored.
    let restore = unsafe {
        let input = GetStdHandle(STD_INPUT_HANDLE);
        let mut mode = 0;
        if GetConsoleMode(input, &mut mode) != 0 {
            SetConsoleMode(input, mode & !ENABLE_ECHO_INPUT);
            Some((input, mode))
        } else {
            None
        }
    };
    let mut line = String::new();
    let read = io::stdin().lock().read_line(&mut line);
    if let Some((input, mode)) = restore {
        // SAFETY: restores the mode read above.
        unsafe { SetConsoleMode(input, mode) };
        eprintln!();
    }
    read.map_err(|e| os(e, "Could not read the password"))?;
    Ok(line.trim_end_matches(['\r', '\n']).to_owned())
}

// ---- maintenance mutex ------------------------------------------------------

pub struct Maintenance(HANDLE);

impl Maintenance {
    pub fn acquire() -> Result<Self> {
        let name = wide("Global\\MexasafeMaintenance");
        // SAFETY: name is terminated; the handle is closed on drop.
        unsafe {
            let handle = CreateMutexW(null(), 0, name.as_ptr());
            if handle.is_null() {
                return Err(last("Could not open the maintenance lock"));
            }
            let wait = WaitForSingleObject(handle, 0);
            if wait != WAIT_OBJECT_0 && wait != WAIT_ABANDONED {
                CloseHandle(handle);
                return Err("Another Mexasafe maintenance operation is active.".into());
            }
            Ok(Self(handle))
        }
    }
}

impl Drop for Maintenance {
    fn drop(&mut self) {
        // SAFETY: this process owns the mutex and the handle.
        unsafe {
            ReleaseMutex(self.0);
            CloseHandle(self.0);
        }
    }
}

// ---- accounts ---------------------------------------------------------------

pub struct Account {
    pub sid: String,
    pub sid_bytes: Vec<u8>,
}

pub fn lookup_account(name: &str) -> Result<Account> {
    let account = wide(name);
    let mut sid = vec![0u8; 256];
    let mut sid_length = sid.len() as u32;
    let mut domain = vec![0u16; 256];
    let mut domain_length = domain.len() as u32;
    let mut kind: SID_NAME_USE = 0;
    // SAFETY: all buffers are live and sized as declared.
    unsafe {
        if LookupAccountNameW(
            null(),
            account.as_ptr(),
            sid.as_mut_ptr().cast(),
            &mut sid_length,
            domain.as_mut_ptr(),
            &mut domain_length,
            &mut kind,
        ) == 0
        {
            return Err(last("The service account could not be found"));
        }
        sid.truncate(sid_length as usize);
        let mut text = null_mut();
        if ConvertSidToStringSidW(sid.as_mut_ptr().cast(), &mut text) == 0 {
            return Err(last("Could not read the service account SID"));
        }
        Ok(Account {
            sid: take_local_string(text),
            sid_bytes: sid,
        })
    }
}

/// The account running this installer (the PC owner who is protecting files).
pub fn current_user() -> Result<Account> {
    use windows_sys::Win32::Security::{TOKEN_USER, TokenUser};
    let mut token: HANDLE = null_mut();
    let mut buffer = vec![0u64; 64];
    // SAFETY: the token is closed; the buffer is aligned and sized as passed.
    unsafe {
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return Err(last("Could not open the installer token"));
        }
        let mut used = 0;
        let ok = GetTokenInformation(
            token,
            TokenUser,
            buffer.as_mut_ptr().cast(),
            (buffer.len() * 8) as u32,
            &mut used,
        );
        CloseHandle(token);
        if ok == 0 {
            return Err(last("Could not read the installer account"));
        }
        let sid = (*buffer.as_ptr().cast::<TOKEN_USER>()).User.Sid;
        let length = windows_sys::Win32::Security::GetLengthSid(sid) as usize;
        let sid_bytes = std::slice::from_raw_parts(sid.cast::<u8>(), length).to_vec();
        let mut text = null_mut();
        if ConvertSidToStringSidW(sid, &mut text) == 0 {
            return Err(last("Could not read the installer account SID"));
        }
        Ok(Account {
            sid: take_local_string(text),
            sid_bytes,
        })
    }
}

// ---- security descriptors -----------------------------------------------------

struct Descriptor(PSECURITY_DESCRIPTOR);

impl Descriptor {
    fn parse(sddl: &str) -> Result<Self> {
        let text = wide(sddl);
        let mut descriptor = null_mut();
        // SAFETY: text is terminated; the descriptor is freed on drop.
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                text.as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                null_mut(),
            )
        } == 0
        {
            return Err(last("Invalid security descriptor"));
        }
        Ok(Self(descriptor))
    }

    fn attributes(&self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.0,
            bInheritHandle: 0,
        }
    }

    fn owner_and_dacl(&self) -> Result<String> {
        owner_dacl_sddl(self.0)
    }
}

impl Drop for Descriptor {
    fn drop(&mut self) {
        // SAFETY: allocated by the SDDL conversion.
        unsafe { LocalFree(self.0.cast()) };
    }
}

fn owner_dacl_sddl(descriptor: PSECURITY_DESCRIPTOR) -> Result<String> {
    let mut text = null_mut();
    // SAFETY: descriptor is a valid descriptor owned by the caller.
    unsafe {
        if ConvertSecurityDescriptorToStringSecurityDescriptorW(
            descriptor,
            SDDL_REVISION_1,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut text,
            null_mut(),
        ) == 0
        {
            return Err(last("Could not read a security descriptor"));
        }
        Ok(take_local_string(text))
    }
}

/// Owner and DACL of a file or directory, in canonical SDDL.
fn path_sddl(path: &str) -> Result<String> {
    let name = wide(path);
    let mut descriptor = null_mut();
    // SAFETY: outputs are live; the descriptor is freed below.
    unsafe {
        let code = GetNamedSecurityInfoW(
            name.as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            null_mut(),
            null_mut(),
            &mut descriptor,
        );
        if code != ERROR_SUCCESS {
            return Err(status(code, "Could not read permissions"));
        }
        let text = owner_dacl_sddl(descriptor);
        LocalFree(descriptor.cast());
        text
    }
}

pub fn assert_path_sddl(path: &str, sddl: &str) -> Result<()> {
    let expected = Descriptor::parse(sddl)?.owner_and_dacl()?;
    if path_sddl(path)? != expected {
        return Err(format!("{path} does not have the required owner and DACL."));
    }
    Ok(())
}

/// Backup and restore rights for the current process while this value lives.
/// An administrator holds them; without them the later open just fails.
struct FilePrivileges(Option<(HANDLE, Box<[TOKEN_PRIVILEGES]>)>);

impl FilePrivileges {
    fn enable() -> Self {
        let mut token: HANDLE = null_mut();
        // SAFETY: the token is owned by the guard and every buffer is live.
        unsafe {
            if OpenProcessToken(
                GetCurrentProcess(),
                TOKEN_QUERY | TOKEN_ADJUST_PRIVILEGES,
                &mut token,
            ) == 0
            {
                return Self(None);
            }
            let mut previous = Vec::new();
            for name in [SE_BACKUP_NAME, SE_RESTORE_NAME] {
                let mut wanted = TOKEN_PRIVILEGES {
                    PrivilegeCount: 1,
                    ..Default::default()
                };
                wanted.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
                if LookupPrivilegeValueW(null(), name, &mut wanted.Privileges[0].Luid) == 0 {
                    continue;
                }
                let mut before = TOKEN_PRIVILEGES::default();
                let mut used = 0;
                if AdjustTokenPrivileges(
                    token,
                    0,
                    &wanted,
                    size_of::<TOKEN_PRIVILEGES>() as u32,
                    &mut before,
                    &mut used,
                ) != 0
                {
                    // Holds a count of 0 when nothing changed.
                    previous.push(before);
                }
            }
            Self(Some((token, previous.into_boxed_slice())))
        }
    }
}

impl Drop for FilePrivileges {
    fn drop(&mut self) {
        if let Some((token, previous)) = &self.0 {
            // SAFETY: the guard owns the token and the saved states.
            unsafe {
                for state in previous {
                    AdjustTokenPrivileges(*token, 0, state, 0, null_mut(), null_mut());
                }
                CloseHandle(*token);
            }
        }
    }
}

/// Delete a folder whose contents only a service account may open. Links are
/// removed, never followed.
pub fn remove_tree(path: &str) -> Result<()> {
    let _privileges = FilePrivileges::enable();
    match std::fs::remove_dir_all(path) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => {
            Err(format!("Could not remove {path}: {error}"))
        }
        _ => Ok(()),
    }
}

/// Replace the owner and DACL of one existing file that this account cannot
/// read. The path can come from a file any program could have written, so only
/// a plain, single-link file of exactly `length` bytes at that literal path is
/// accepted. The caller decides which volumes are eligible.
pub fn take_over_file(path: &str, sddl: &str, length: u64) -> Result<()> {
    use std::os::windows::io::{AsRawHandle, FromRawHandle};
    let descriptor = Descriptor::parse(sddl)?;
    let literal = format!(r"\\?\{path}");
    let name = wide(&literal);
    let _privileges = FilePrivileges::enable();
    // SAFETY: name is terminated; the handle is owned by `file` right after.
    let file = unsafe {
        let handle = CreateFileW(
            name.as_ptr(),
            FILE_READ_ATTRIBUTES | WRITE_DAC | WRITE_OWNER,
            FILE_SHARE_READ,
            null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            null_mut(),
        );
        if handle == INVALID_HANDLE_VALUE {
            return Err(last(&format!("Could not change permissions on {path}")));
        }
        std::fs::File::from_raw_handle(handle)
    };
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    let mut resolved = vec![0u16; 1024];
    // SAFETY: the handle is live and both outputs are sized as passed.
    let used = unsafe {
        if GetFileInformationByHandle(file.as_raw_handle(), &mut info) == 0 {
            return Err(last(&format!("Could not check {path}")));
        }
        GetFinalPathNameByHandleW(
            file.as_raw_handle(),
            resolved.as_mut_ptr(),
            resolved.len() as u32,
            VOLUME_NAME_DOS,
        )
    } as usize;
    let size = u64::from(info.nFileSizeHigh) << 32 | u64::from(info.nFileSizeLow);
    if info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT) != 0
        || info.nNumberOfLinks != 1
        || size != length
        || !(1..resolved.len()).contains(&used)
        || !String::from_utf16_lossy(&resolved[..used]).eq_ignore_ascii_case(&literal)
    {
        return Err(format!("{path} is not a Mexasafe recovery file."));
    }
    // SAFETY: the handle has WRITE_DAC and WRITE_OWNER; the descriptor is live.
    if unsafe {
        SetKernelObjectSecurity(
            file.as_raw_handle(),
            OWNER_SECURITY_INFORMATION
                | DACL_SECURITY_INFORMATION
                | PROTECTED_DACL_SECURITY_INFORMATION,
            descriptor.0,
        )
    } == 0
    {
        return Err(last(&format!("Could not change permissions on {path}")));
    }
    Ok(())
}

pub struct AllowEntry {
    pub sid: String,
    pub mask: u32,
    pub inherit_only: bool,
}

/// Owner SID and allow entries of a file system object.
pub fn path_owner_and_allows(path: &str) -> Result<(String, Vec<AllowEntry>, bool)> {
    let name = wide(path);
    let mut owner: PSID = null_mut();
    let mut dacl: *mut ACL = null_mut();
    let mut descriptor = null_mut();
    // SAFETY: the pointers borrow from descriptor until it is freed.
    unsafe {
        let code = GetNamedSecurityInfoW(
            name.as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            &mut dacl,
            null_mut(),
            &mut descriptor,
        );
        if code != ERROR_SUCCESS {
            return Err(status(code, "Could not read permissions"));
        }
        let result = (|| {
            let mut text = null_mut();
            if owner.is_null() || ConvertSidToStringSidW(owner, &mut text) == 0 {
                return Err("Could not read an owner.".to_owned());
            }
            let owner = take_local_string(text);
            let mut entries = Vec::new();
            let mut reparse = false;
            if dacl.is_null() {
                // A NULL DACL grants everyone full access.
                entries.push(AllowEntry {
                    sid: "S-1-1-0".into(),
                    mask: u32::MAX,
                    inherit_only: false,
                });
            } else {
                let mut info = ACL_SIZE_INFORMATION::default();
                if GetAclInformation(
                    dacl,
                    (&raw mut info).cast(),
                    size_of::<ACL_SIZE_INFORMATION>() as u32,
                    AclSizeInformation,
                ) == 0
                {
                    return Err(last("Could not read a DACL"));
                }
                for index in 0..info.AceCount {
                    let mut ace: *mut c_void = null_mut();
                    if GetAce(dacl, index, &mut ace) == 0 {
                        return Err(last("Could not read a DACL entry"));
                    }
                    let header = &*(ace as *const ACE_HEADER);
                    // Allowed (0) and allowed-callback (9) entries share the leading layout.
                    if header.AceType != 0 && header.AceType != 9 {
                        continue;
                    }
                    let allowed = &*(ace as *const ACCESS_ALLOWED_ACE);
                    let mut sid_text = null_mut();
                    if ConvertSidToStringSidW(
                        (&raw const allowed.SidStart).cast_mut().cast(),
                        &mut sid_text,
                    ) == 0
                    {
                        return Err(last("Could not read a DACL entry"));
                    }
                    entries.push(AllowEntry {
                        sid: take_local_string(sid_text),
                        mask: allowed.Mask,
                        inherit_only: u32::from(header.AceFlags) & INHERIT_ONLY_ACE != 0,
                    });
                }
            }
            let attributes =
                windows_sys::Win32::Storage::FileSystem::GetFileAttributesW(name.as_ptr());
            if attributes != u32::MAX && attributes & 0x400 != 0 {
                reparse = true;
            }
            Ok((owner, entries, reparse))
        })();
        LocalFree(descriptor.cast());
        result
    }
}

/// Whether the DACL lets `sid` read a file directly or as any signed-in user.
/// Rights that come only from another group are not counted.
pub fn account_can_read(path: &str, sid: &str) -> Result<bool> {
    let (_, entries, _) = path_owner_and_allows(path)?;
    Ok(entries.iter().any(|entry| {
        !entry.inherit_only
            && entry.mask & FILE_GENERIC_READ == FILE_GENERIC_READ
            && (entry.sid == sid
                || ["S-1-1-0", "S-1-5-11", "S-1-5-32-545"].contains(&entry.sid.as_str()))
    }))
}

/// Whether the drive of a local path stores file permissions. FAT32 and exFAT,
/// the usual formats of USB drives, do not.
pub fn drive_keeps_permissions(path: &str) -> Result<bool> {
    const FILE_PERSISTENT_ACLS: u32 = 0x8;
    let root = path.get(..2).ok_or("A path has no drive.")?;
    let name = wide(format!("{root}\\"));
    let mut flags = 0;
    // SAFETY: name is terminated and flags is the only requested output.
    if unsafe {
        GetVolumeInformationW(
            name.as_ptr(),
            null_mut(),
            0,
            null_mut(),
            null_mut(),
            &mut flags,
            null_mut(),
            0,
        )
    } == 0
    {
        return Err(last(&format!("Could not check drive {root}")));
    }
    Ok(flags & FILE_PERSISTENT_ACLS != 0)
}

/// Create a new directory with an explicit owner and DACL and verify both.
pub fn create_directory(path: &str, sddl: &str) -> Result<()> {
    let descriptor = Descriptor::parse(sddl)?;
    let attributes = descriptor.attributes();
    let name = wide(path);
    // SAFETY: name and attributes are live.
    if unsafe { CreateDirectoryW(name.as_ptr(), &attributes) } == 0 {
        return Err(last(&format!("Could not create {path}")));
    }
    let (_, _, reparse) = path_owner_and_allows(path)?;
    if reparse {
        return Err(format!("{path} is a reparse point."));
    }
    assert_path_sddl(path, sddl)
}

/// Create a new file with optional explicit security, write it and flush it.
pub fn write_new_file(path: &str, bytes: &[u8], sddl: Option<&str>) -> Result<()> {
    let descriptor = sddl.map(Descriptor::parse).transpose()?;
    let attributes = descriptor.as_ref().map(Descriptor::attributes);
    let name = wide(path);
    // SAFETY: name, attributes and the data buffer are live; the handle is closed.
    unsafe {
        let handle = CreateFileW(
            name.as_ptr(),
            GENERIC_WRITE,
            0,
            attributes.as_ref().map_or(null(), |a| a),
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL,
            null_mut(),
        );
        if handle == INVALID_HANDLE_VALUE {
            return Err(last(&format!("Could not create {path}")));
        }
        let mut offset = 0;
        let mut result = Ok(());
        while offset < bytes.len() {
            let chunk = (bytes.len() - offset).min(1 << 20) as u32;
            let mut written = 0;
            if WriteFile(
                handle,
                bytes.as_ptr().add(offset),
                chunk,
                &mut written,
                null_mut(),
            ) == 0
                || written == 0
            {
                result = Err(last(&format!("Could not write {path}")));
                break;
            }
            offset += written as usize;
        }
        if result.is_ok() && FlushFileBuffers(handle) == 0 {
            result = Err(last(&format!("Could not flush {path}")));
        }
        CloseHandle(handle);
        result?;
    }
    if let Some(sddl) = sddl {
        assert_path_sddl(path, sddl)?;
    }
    Ok(())
}

pub fn move_directory(from: &str, to: &str) -> Result<()> {
    let (from_w, to_w) = (wide(from), wide(to));
    // SAFETY: both paths are terminated.
    if unsafe { MoveFileExW(from_w.as_ptr(), to_w.as_ptr(), MOVEFILE_WRITE_THROUGH) } == 0 {
        return Err(last(&format!("Could not move {from}")));
    }
    Ok(())
}

/// Ask Windows to delete what is left of `path` at the next restart: children
/// first, so each directory is empty when its own entry runs. Reparse points
/// are deleted as links, never followed.
pub fn delete_at_reboot(path: &Path) -> Result<()> {
    if std::fs::symlink_metadata(path)
        .map_err(|e| format!("Could not read {}: {e}", path.display()))?
        .is_dir()
    {
        let entries = std::fs::read_dir(path)
            .map_err(|e| format!("Could not list {}: {e}", path.display()))?;
        for entry in entries {
            let entry = entry.map_err(|e| format!("Could not list {}: {e}", path.display()))?;
            delete_at_reboot(&entry.path())?;
        }
    }
    let path_w = wide(path);
    // SAFETY: the path is terminated; a null target means delete.
    if unsafe {
        MoveFileExW(
            path_w.as_ptr(),
            std::ptr::null(),
            MOVEFILE_DELAY_UNTIL_REBOOT,
        )
    } == 0
    {
        return Err(last(&format!(
            "Could not schedule {} for deletion at restart",
            path.display()
        )));
    }
    Ok(())
}

// ---- Authenticode -------------------------------------------------------------

/// Verify a valid, timestamped embedded Authenticode signature and return the
/// SHA-256 of the signer certificate (DER).
pub fn authenticode_signer(path: &Path) -> Result<[u8; 32]> {
    authenticode(path, true)
}

/// Verify a valid embedded signature without requiring a timestamp (third-party drivers).
pub fn authenticode_valid(path: &Path) -> Result<()> {
    authenticode(path, false).map(drop)
}

fn authenticode(path: &Path, timestamped: bool) -> Result<[u8; 32]> {
    let name = wide(path);
    let mut file = WINTRUST_FILE_INFO {
        cbStruct: size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: name.as_ptr(),
        hFile: null_mut(),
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
    let label = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    // SAFETY: the path, file info and settings stay live through verify and close.
    unsafe {
        let trusted = WinVerifyTrustEx(INVALID_HANDLE_VALUE as _, &mut action, &mut data);
        let signer = if trusted == 0 && signature.dwVerifiedSigIndex == 0 {
            signer_digest(&data, timestamped)
        } else {
            None
        };
        data.dwStateAction = WTD_STATEACTION_CLOSE;
        WinVerifyTrustEx(INVALID_HANDLE_VALUE as _, &mut action, &mut data);
        if trusted != 0 {
            return Err(format!(
                "A trusted, timestamped embedded signature is required: {label} (0x{trusted:08X})"
            ));
        }
        signer.ok_or_else(|| {
            format!("A trusted, timestamped embedded signature is required: {label}")
        })
    }
}

/// The caller holds a successful, still-open WinTrust state.
unsafe fn signer_digest(data: &WINTRUST_DATA, timestamped: bool) -> Option<[u8; 32]> {
    // SAFETY: provider, signer and certificate pointers borrow from the live state.
    unsafe {
        let provider = WTHelperProvDataFromStateData(data.hWVTStateData);
        if provider.is_null() {
            return None;
        }
        let signer = WTHelperGetProvSignerFromChain(provider, 0, 0, 0).as_ref()?;
        if signer.dwError != 0
            || (timestamped && (signer.csCounterSigners == 0 || signer.pasCounterSigners.is_null()))
        {
            return None;
        }
        let leaf = WTHelperGetProvCertFromChain((&raw const *signer).cast_mut(), 0).as_ref()?;
        let cert = leaf.pCert.as_ref()?;
        if cert.pbCertEncoded.is_null() || !(1..=65_536).contains(&cert.cbCertEncoded) {
            return None;
        }
        let der = std::slice::from_raw_parts(cert.pbCertEncoded, cert.cbCertEncoded as usize);
        Some(Sha256::digest(der).into())
    }
}

// ---- registry -------------------------------------------------------------------

pub struct Key(HKEY);

impl Drop for Key {
    fn drop(&mut self) {
        // SAFETY: the key was opened by this module.
        unsafe { RegCloseKey(self.0) };
    }
}

pub fn open_key(path: &str, write: bool) -> Result<Option<Key>> {
    let name = wide(path);
    let mut key = null_mut();
    let access = (if write { KEY_ALL_ACCESS } else { KEY_READ }) | KEY_WOW64_64KEY;
    // SAFETY: name is terminated; the key is closed on drop.
    let code = unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, name.as_ptr(), 0, access, &mut key) };
    match code {
        ERROR_SUCCESS => Ok(Some(Key(key))),
        ERROR_FILE_NOT_FOUND => Ok(None),
        code => Err(status(code, &format!("Could not open HKLM\\{path}"))),
    }
}

/// Create (or open) a key; a new key gets `sddl`. The caller checks the result.
pub fn create_key(path: &str, sddl: Option<&str>) -> Result<(Key, bool)> {
    let descriptor = sddl.map(Descriptor::parse).transpose()?;
    let attributes = descriptor.as_ref().map(Descriptor::attributes);
    let name = wide(path);
    let mut key = null_mut();
    let mut disposition = 0;
    // SAFETY: inputs are live; the key is closed on drop.
    let code = unsafe {
        RegCreateKeyExW(
            HKEY_LOCAL_MACHINE,
            name.as_ptr(),
            0,
            null(),
            REG_OPTION_NON_VOLATILE,
            KEY_ALL_ACCESS | KEY_WOW64_64KEY,
            attributes.as_ref().map_or(null(), |a| a),
            &mut key,
            &mut disposition,
        )
    };
    if code != ERROR_SUCCESS {
        return Err(status(code, &format!("Could not create HKLM\\{path}")));
    }
    Ok((Key(key), disposition == 1))
}

/// Create (or open) a key in a signed-in user's loaded hive (`HKEY_USERS\<sid>`).
pub fn create_user_key(sid: &str, path: &str) -> Result<Key> {
    use windows_sys::Win32::System::Registry::HKEY_USERS;
    let name = wide(format!("{sid}\\{path}"));
    let mut key = null_mut();
    // SAFETY: inputs are live; the key is closed on drop.
    let code = unsafe {
        RegCreateKeyExW(
            HKEY_USERS,
            name.as_ptr(),
            0,
            null(),
            REG_OPTION_NON_VOLATILE,
            KEY_ALL_ACCESS | KEY_WOW64_64KEY,
            null(),
            &mut key,
            null_mut(),
        )
    };
    if code != ERROR_SUCCESS {
        return Err(status(
            code,
            &format!("Could not write HKEY_USERS\\{sid}\\{path}"),
        ));
    }
    Ok(Key(key))
}

/// The four-part fixed file version and `ProductName` of a signed image.
pub fn file_version(path: &Path) -> Result<(String, String)> {
    use windows_sys::Win32::Storage::FileSystem::{
        GetFileVersionInfoSizeW, GetFileVersionInfoW, VS_FIXEDFILEINFO, VerQueryValueW,
    };
    let name = wide(path);
    let fail = || format!("Could not read the version of {}", path.display());
    // SAFETY: buffers are sized by the first call; query results point into `data`.
    unsafe {
        let size = GetFileVersionInfoSizeW(name.as_ptr(), null_mut());
        if size == 0 {
            return Err(fail());
        }
        let mut data = vec![0u8; size as usize];
        if GetFileVersionInfoW(name.as_ptr(), 0, size, data.as_mut_ptr().cast()) == 0 {
            return Err(fail());
        }
        let query = |sub: &str| {
            let sub = wide(sub);
            let mut pointer = null_mut();
            let mut length = 0u32;
            (VerQueryValueW(
                data.as_ptr().cast(),
                sub.as_ptr(),
                &mut pointer,
                &mut length,
            ) != 0
                && !pointer.is_null())
            .then_some((pointer, length))
        };
        let (fixed, _) = query("\\").ok_or_else(fail)?;
        let fixed = &*fixed.cast::<VS_FIXEDFILEINFO>();
        let version = format!(
            "{}.{}.{}.{}",
            fixed.dwFileVersionMS >> 16,
            fixed.dwFileVersionMS & 0xffff,
            fixed.dwFileVersionLS >> 16,
            fixed.dwFileVersionLS & 0xffff
        );
        let (translation, length) = query("\\VarFileInfo\\Translation").ok_or_else(fail)?;
        if length < 4 {
            return Err(fail());
        }
        let pair = translation.cast::<u16>();
        let (language, codepage) = (*pair, *pair.add(1));
        let (product, length) = query(&format!(
            "\\StringFileInfo\\{language:04x}{codepage:04x}\\ProductName"
        ))
        .ok_or_else(fail)?;
        let units = std::slice::from_raw_parts(product.cast::<u16>(), length as usize);
        let product = String::from_utf16_lossy(units)
            .trim_end_matches('\0')
            .to_owned();
        Ok((product, version))
    }
}

pub fn delete_tree(path: &str) -> Result<()> {
    let Some((parent, child)) = path.rsplit_once('\\') else {
        return Err("Invalid registry path.".into());
    };
    let Some(key) = open_key(parent, true)? else {
        return Ok(());
    };
    let name = wide(child);
    // SAFETY: the parent key is open; name is terminated.
    let code = unsafe { RegDeleteTreeW(key.0, name.as_ptr()) };
    if code != ERROR_SUCCESS && code != ERROR_FILE_NOT_FOUND {
        return Err(status(code, &format!("Could not delete HKLM\\{path}")));
    }
    let code = unsafe {
        windows_sys::Win32::System::Registry::RegDeleteKeyExW(
            key.0,
            name.as_ptr(),
            KEY_WOW64_64KEY,
            0,
        )
    };
    if code != ERROR_SUCCESS && code != ERROR_FILE_NOT_FOUND {
        return Err(status(code, &format!("Could not delete HKLM\\{path}")));
    }
    Ok(())
}

impl Key {
    pub fn assert_sddl(&self, sddl: &str, label: &str) -> Result<()> {
        let expected = Descriptor::parse(sddl)?.owner_and_dacl()?;
        let mut length = 0u32;
        // SAFETY: first call sizes the buffer; second fills it.
        unsafe {
            RegGetKeySecurity(
                self.0,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                null_mut(),
                &mut length,
            );
            let mut buffer = vec![0u8; length.max(1) as usize];
            let code = RegGetKeySecurity(
                self.0,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                buffer.as_mut_ptr().cast(),
                &mut length,
            );
            if code != ERROR_SUCCESS {
                return Err(status(code, "Could not read registry permissions"));
            }
            if owner_dacl_sddl(buffer.as_mut_ptr().cast())? != expected {
                return Err(format!("The {label} key has unexpected permissions."));
            }
        }
        Ok(())
    }

    fn set(&self, name: &str, kind: REG_VALUE_TYPE, data: &[u8]) -> Result<()> {
        let value = wide(name);
        // SAFETY: inputs are live.
        let code = unsafe {
            RegSetValueExW(
                self.0,
                value.as_ptr(),
                0,
                kind,
                data.as_ptr(),
                data.len() as u32,
            )
        };
        if code != ERROR_SUCCESS {
            return Err(status(
                code,
                &format!("Could not write registry value {name}"),
            ));
        }
        Ok(())
    }

    pub fn set_binary(&self, name: &str, data: &[u8]) -> Result<()> {
        self.set(name, REG_BINARY, data)
    }

    pub fn set_string(&self, name: &str, text: &str) -> Result<()> {
        self.set_text(name, text, REG_SZ)
    }

    pub fn set_expand_string(&self, name: &str, text: &str) -> Result<()> {
        self.set_text(name, text, REG_EXPAND_SZ)
    }

    fn set_text(&self, name: &str, text: &str, kind: REG_VALUE_TYPE) -> Result<()> {
        let data: Vec<u8> = wide(text)
            .iter()
            .flat_map(|unit| unit.to_le_bytes())
            .collect();
        self.set(name, kind, &data)
    }

    pub fn set_dword(&self, name: &str, value: u32) -> Result<()> {
        self.set(name, REG_DWORD, &value.to_le_bytes())
    }

    pub fn delete_value(&self, name: &str) -> Result<()> {
        let value = wide(name);
        // SAFETY: inputs are live.
        let code = unsafe { RegDeleteValueW(self.0, value.as_ptr()) };
        if code != ERROR_SUCCESS && code != ERROR_FILE_NOT_FOUND {
            return Err(status(
                code,
                &format!("Could not delete registry value {name}"),
            ));
        }
        Ok(())
    }

    pub fn get(&self, name: &str) -> Result<Option<(u32, Vec<u8>)>> {
        let value = wide(name);
        let mut kind = 0;
        let mut length = 0u32;
        // SAFETY: first call sizes; second fills the live buffer.
        unsafe {
            let code = RegQueryValueExW(
                self.0,
                value.as_ptr(),
                null(),
                &mut kind,
                null_mut(),
                &mut length,
            );
            if code == ERROR_FILE_NOT_FOUND {
                return Ok(None);
            }
            if code != ERROR_SUCCESS && code != ERROR_MORE_DATA {
                return Err(status(
                    code,
                    &format!("Could not read registry value {name}"),
                ));
            }
            let mut buffer = vec![0u8; length as usize];
            let code = RegQueryValueExW(
                self.0,
                value.as_ptr(),
                null(),
                &mut kind,
                buffer.as_mut_ptr(),
                &mut length,
            );
            if code != ERROR_SUCCESS {
                return Err(status(
                    code,
                    &format!("Could not read registry value {name}"),
                ));
            }
            buffer.truncate(length as usize);
            Ok(Some((kind, buffer)))
        }
    }

    pub fn get_string(&self, name: &str) -> Result<Option<String>> {
        Ok(self.get(name)?.and_then(|(kind, data)| {
            (kind == REG_SZ || kind == REG_EXPAND_SZ).then(|| {
                let units: Vec<u16> = data
                    .chunks_exact(2)
                    .map(|p| u16::from_le_bytes([p[0], p[1]]))
                    .collect();
                String::from_utf16_lossy(&units)
                    .trim_end_matches('\0')
                    .to_owned()
            })
        }))
    }

    pub fn get_dword(&self, name: &str) -> Result<Option<u32>> {
        Ok(self.get(name)?.and_then(|(kind, data)| {
            (kind == REG_DWORD && data.len() == 4)
                .then(|| u32::from_le_bytes(data.try_into().unwrap()))
        }))
    }

    pub fn subkeys(&self) -> Result<Vec<String>> {
        let mut names = Vec::new();
        for index in 0.. {
            let mut buffer = [0u16; 256];
            let mut length = buffer.len() as u32;
            // SAFETY: buffer is live and sized.
            let code = unsafe {
                RegEnumKeyExW(
                    self.0,
                    index,
                    buffer.as_mut_ptr(),
                    &mut length,
                    null(),
                    null_mut(),
                    null_mut(),
                    null_mut(),
                )
            };
            if code == ERROR_NO_MORE_ITEMS {
                break;
            }
            if code != ERROR_SUCCESS {
                return Err(status(code, "Could not enumerate registry keys"));
            }
            names.push(String::from_utf16_lossy(&buffer[..length as usize]));
        }
        Ok(names)
    }

    pub fn flush(&self) {
        // SAFETY: the key is open.
        unsafe { RegFlushKey(self.0) };
    }
}

// ---- services ---------------------------------------------------------------------

struct Handle(SC_HANDLE);

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: opened by this module.
        unsafe { CloseServiceHandle(self.0) };
    }
}

fn manager() -> Result<Handle> {
    // SAFETY: plain call; the handle is closed on drop.
    let handle = unsafe { OpenSCManagerW(null(), null(), SC_MANAGER_ALL_ACCESS) };
    if handle.is_null() {
        return Err(last("Could not open the Service Control Manager"));
    }
    Ok(Handle(handle))
}

fn open_service(name: &str, access: u32) -> Result<Option<Handle>> {
    let scm = manager()?;
    let service = wide(name);
    // SAFETY: inputs are live.
    let handle = unsafe { OpenServiceW(scm.0, service.as_ptr(), access) };
    if handle.is_null() {
        let error = io::Error::last_os_error();
        if error.raw_os_error() == Some(ERROR_SERVICE_DOES_NOT_EXIST as i32) {
            return Ok(None);
        }
        return Err(os(error, &format!("Could not open service {name}")));
    }
    Ok(Some(Handle(handle)))
}

pub fn service_exists(name: &str) -> Result<bool> {
    Ok(open_service(name, SERVICE_QUERY_STATUS)?.is_some())
}

pub struct ServiceConfig {
    pub binary: String,
    pub account: String,
}

pub fn service_config(name: &str) -> Result<Option<ServiceConfig>> {
    let Some(service) = open_service(name, SERVICE_QUERY_CONFIG)? else {
        return Ok(None);
    };
    let mut needed = 0;
    // SAFETY: the buffer is sized by the first call and aligned for the struct.
    unsafe {
        QueryServiceConfigW(service.0, null_mut(), 0, &mut needed);
        let mut buffer = vec![0u64; (needed as usize).div_ceil(8)];
        let config = buffer.as_mut_ptr().cast::<QUERY_SERVICE_CONFIGW>();
        if QueryServiceConfigW(service.0, config, needed, &mut needed) == 0 {
            return Err(last("Could not read a service configuration"));
        }
        let read = |pointer: *mut u16| {
            if pointer.is_null() {
                return String::new();
            }
            let mut length = 0;
            while *pointer.add(length) != 0 {
                length += 1;
            }
            String::from_utf16_lossy(std::slice::from_raw_parts(pointer, length))
        };
        Ok(Some(ServiceConfig {
            binary: read((*config).lpBinaryPathName),
            account: read((*config).lpServiceStartName),
        }))
    }
}

pub fn service_state(name: &str) -> Result<Option<(u32, u32, u32)>> {
    let Some(service) = open_service(name, SERVICE_QUERY_STATUS)? else {
        return Ok(None);
    };
    let mut status = SERVICE_STATUS_PROCESS::default();
    let mut needed = 0;
    // SAFETY: status is live and sized.
    if unsafe {
        QueryServiceStatusEx(
            service.0,
            SC_STATUS_PROCESS_INFO,
            (&raw mut status).cast(),
            size_of::<SERVICE_STATUS_PROCESS>() as u32,
            &mut needed,
        )
    } == 0
    {
        return Err(last("Could not query a service"));
    }
    Ok(Some((
        status.dwCurrentState,
        status.dwWin32ExitCode,
        status.dwProcessId,
    )))
}

pub struct NewService<'a> {
    pub name: &'a str,
    pub display: &'a str,
    pub binary: &'a str,
    pub start: u32,
    pub account: Option<(&'a str, &'a str)>,
}

pub fn create_service(spec: &NewService) -> Result<()> {
    let scm = manager()?;
    let (name, display, binary) = (wide(spec.name), wide(spec.display), wide(spec.binary));
    let account = spec.account.map(|(user, _)| wide(user));
    let password = spec.account.map(|(_, password)| wide(password));
    // SAFETY: all strings are terminated and live.
    let handle = unsafe {
        CreateServiceW(
            scm.0,
            name.as_ptr(),
            display.as_ptr(),
            SERVICE_ALL_ACCESS,
            SERVICE_WIN32_OWN_PROCESS,
            spec.start,
            SERVICE_ERROR_NORMAL,
            binary.as_ptr(),
            null(),
            null_mut(),
            null(),
            account.as_ref().map_or(null(), |a| a.as_ptr()),
            password.as_ref().map_or(null(), |p| p.as_ptr()),
        )
    };
    if handle.is_null() {
        return Err(last(&format!("Could not register service {}", spec.name)));
    }
    drop(Handle(handle));
    Ok(())
}

pub fn set_service_dacl(name: &str, sddl: &str) -> Result<()> {
    let service = open_service(name, WRITE_DAC | READ_CONTROL)?.ok_or("The service is missing.")?;
    let descriptor = Descriptor::parse(sddl)?;
    // SAFETY: the descriptor and handle are live.
    if unsafe { SetServiceObjectSecurity(service.0, DACL_SECURITY_INFORMATION, descriptor.0) } == 0
    {
        return Err(last(&format!(
            "Failed to protect the {name} service control permissions"
        )));
    }
    Ok(())
}

pub fn set_start_type(name: &str, start: u32) -> Result<()> {
    let service = open_service(name, SERVICE_CHANGE_CONFIG)?.ok_or("The service is missing.")?;
    // SAFETY: the handle is live; other settings stay unchanged.
    if unsafe {
        ChangeServiceConfigW(
            service.0,
            SERVICE_NO_CHANGE,
            start,
            SERVICE_NO_CHANGE,
            null(),
            null(),
            null_mut(),
            null(),
            null(),
            null(),
            null(),
        )
    } == 0
    {
        return Err(last("Could not set the service startup mode"));
    }
    Ok(())
}

fn wait_state(name: &str, wanted: u32, timeout: Duration) -> Result<()> {
    let start = Instant::now();
    loop {
        match service_state(name)? {
            Some((state, _, _)) if state == wanted => return Ok(()),
            None => return Err(format!("The {name} service disappeared.")),
            _ if start.elapsed() > timeout => {
                return Err(format!(
                    "The {name} service did not reach the expected state."
                ));
            }
            _ => std::thread::sleep(Duration::from_millis(250)),
        }
    }
}

pub fn start_service(name: &str, timeout: Duration) -> Result<()> {
    let service = open_service(name, SERVICE_START | SERVICE_QUERY_STATUS)?
        .ok_or("The service is missing.")?;
    match service_state(name)? {
        Some((SERVICE_RUNNING, _, _)) => return Ok(()),
        Some((SERVICE_START_PENDING, _, _)) => {}
        _ => {
            // SAFETY: the handle is live; no arguments.
            if unsafe { StartServiceW(service.0, 0, null()) } == 0 {
                return Err(last(&format!("Could not start {name}")));
            }
        }
    }
    wait_state(name, SERVICE_RUNNING, timeout)
}

/// Start a stopped service once with arguments and return its Windows exit code
/// after it stops again (scoped maintenance commands).
pub fn run_service_once(name: &str, args: &[&str], timeout: Duration) -> Result<u32> {
    let service = open_service(name, SERVICE_START | SERVICE_QUERY_STATUS)?
        .ok_or("The service is missing.")?;
    let wide_args: Vec<Vec<u16>> = args.iter().map(wide).collect();
    let pointers: Vec<*const u16> = wide_args.iter().map(|arg| arg.as_ptr()).collect();
    // SAFETY: the handle and every argument string stay live through the call.
    if unsafe { StartServiceW(service.0, pointers.len() as u32, pointers.as_ptr()) } == 0 {
        return Err(last(&format!(
            "Windows could not start {}",
            args.first().unwrap_or(&name)
        )));
    }
    if let Err(error) = wait_state(name, SERVICE_STOPPED, timeout) {
        return Err(format!(
            "The result is unconfirmed because the wait expired ({error}). Windows may still be running maintenance."
        ));
    }
    Ok(service_state(name)?.map_or(u32::MAX, |(_, exit, _)| exit))
}

pub fn stop_service(name: &str, timeout: Duration) -> Result<()> {
    let Some(service) = open_service(name, SERVICE_STOP | SERVICE_QUERY_STATUS)? else {
        return Ok(());
    };
    if let Some((state, _, _)) = service_state(name)?
        && state != SERVICE_STOPPED
        && state != SERVICE_STOP_PENDING
    {
        let mut status = SERVICE_STATUS::default();
        // SAFETY: the handle and status are live.
        if unsafe { ControlService(service.0, SERVICE_CONTROL_STOP, &mut status) } == 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(ERROR_SERVICE_NOT_ACTIVE as i32) {
                return Err(os(error, &format!("Could not stop {name}")));
            }
        }
    }
    wait_state(name, SERVICE_STOPPED, timeout)
}

/// Mark a service for deletion and wait until the SCM removes it.
pub fn delete_service(name: &str, timeout: Duration) -> Result<()> {
    if let Some(service) = open_service(name, DELETE)? {
        // SAFETY: the handle is live.
        if unsafe { DeleteService(service.0) } == 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(ERROR_SERVICE_MARKED_FOR_DELETE as i32) {
                return Err(os(error, &format!("Could not mark {name} for removal")));
            }
        }
    }
    let start = Instant::now();
    while service_exists(name)? {
        if start.elapsed() > timeout {
            return Err(format!(
                "{name} service removal is still pending. Close open service handles and retry."
            ));
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    Ok(())
}

// ---- dedicated service account ------------------------------------------------------

/// Random bytes from the system RNG.
pub fn random_bytes(buffer: &mut [u8]) -> Result<()> {
    use windows_sys::Win32::Security::Cryptography::{
        BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptGenRandom,
    };
    // SAFETY: buffer is live and sized as passed.
    let status = unsafe {
        BCryptGenRandom(
            null_mut(),
            buffer.as_mut_ptr(),
            buffer.len() as u32,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    };
    if status < 0 {
        return Err(format!(
            "The system random generator failed (0x{status:08X})."
        ));
    }
    Ok(())
}

/// A 40-character password with upper, lower, digit and symbol, never shown.
pub fn new_password() -> Result<String> {
    const SETS: [&[u8]; 4] = [
        b"ABCDEFGHJKLMNPQRSTUVWXYZ",
        b"abcdefghijkmnopqrstuvwxyz",
        b"23456789",
        b"!#%+-.:=?@_~",
    ];
    let mut random = [0u8; 40];
    random_bytes(&mut random)?;
    Ok(random
        .iter()
        .enumerate()
        .map(|(index, byte)| {
            let set = SETS[if index < 4 { index } else { *byte as usize % 4 }];
            set[(*byte as usize / 4) % set.len()] as char
        })
        .collect())
}

/// Create a local account for the service. `Ok(false)` when the name exists:
/// the caller must not reset its password (that would lose its DPAPI keys).
pub fn create_local_user(name: &str, password: &str, comment: &str) -> Result<bool> {
    use windows_sys::Win32::NetworkManagement::NetManagement::{
        NERR_UserExists, NetUserAdd, UF_DONT_EXPIRE_PASSWD, UF_PASSWD_CANT_CHANGE, UF_SCRIPT,
        USER_INFO_1, USER_PRIV_USER,
    };
    let mut user = wide(name);
    let mut secret = wide(password);
    let mut note = wide(comment);
    let info = USER_INFO_1 {
        usri1_name: user.as_mut_ptr(),
        usri1_password: secret.as_mut_ptr(),
        usri1_priv: USER_PRIV_USER,
        usri1_comment: note.as_mut_ptr(),
        usri1_flags: UF_SCRIPT | UF_DONT_EXPIRE_PASSWD | UF_PASSWD_CANT_CHANGE,
        ..Default::default()
    };
    let mut parameter = 0;
    // SAFETY: info points at live terminated strings for the call.
    let code = unsafe { NetUserAdd(null(), 1, (&raw const info).cast(), &mut parameter) };
    secret.fill(0);
    match code {
        0 => Ok(true),
        code if code == NERR_UserExists => Ok(false),
        code => Err(status(
            code,
            "Could not create the Mexasafe service account",
        )),
    }
}

pub fn delete_local_user(name: &str) -> Result<()> {
    use windows_sys::Win32::NetworkManagement::NetManagement::NetUserDel;
    let user = wide(name);
    // SAFETY: user is terminated.
    match unsafe { NetUserDel(null(), user.as_ptr()) } {
        // 2221: the account does not exist.
        0 | 2221 => Ok(()),
        code => Err(status(
            code,
            "Could not remove the Mexasafe service account",
        )),
    }
}

/// Grant user rights (privileges and logon rights) to an account SID.
pub fn grant_rights(sid: &mut [u8], rights: &[&str]) -> Result<()> {
    use windows_sys::Win32::Security::Authentication::Identity::{
        LSA_HANDLE, LSA_OBJECT_ATTRIBUTES, LSA_UNICODE_STRING, LsaAddAccountRights, LsaClose,
        LsaNtStatusToWinError, LsaOpenPolicy, POLICY_CREATE_ACCOUNT, POLICY_LOOKUP_NAMES,
    };
    let attributes = LSA_OBJECT_ATTRIBUTES::default();
    let mut handle: LSA_HANDLE = 0;
    let fail = |code: i32, context: &str| {
        // SAFETY: plain status conversion.
        status(unsafe { LsaNtStatusToWinError(code) }, context)
    };
    // SAFETY: attributes and handle are live; the handle is closed below.
    let opened = unsafe {
        LsaOpenPolicy(
            null(),
            &attributes,
            (POLICY_CREATE_ACCOUNT | POLICY_LOOKUP_NAMES) as u32,
            &mut handle,
        )
    };
    if opened < 0 {
        return Err(fail(opened, "Could not open the local security policy"));
    }
    let mut names: Vec<Vec<u16>> = rights
        .iter()
        .map(|right| right.encode_utf16().collect())
        .collect();
    let strings: Vec<LSA_UNICODE_STRING> = names
        .iter_mut()
        .map(|name| LSA_UNICODE_STRING {
            Length: (name.len() * 2) as u16,
            MaximumLength: (name.len() * 2) as u16,
            Buffer: name.as_mut_ptr(),
        })
        .collect();
    // SAFETY: sid is a valid SID; strings point into live buffers.
    let added = unsafe {
        let added = LsaAddAccountRights(
            handle,
            sid.as_mut_ptr().cast(),
            strings.as_ptr(),
            strings.len() as u32,
        );
        LsaClose(handle);
        added
    };
    if added < 0 {
        return Err(fail(
            added,
            "Could not grant the service account its rights",
        ));
    }
    Ok(())
}

/// Set-AdministratorOnlyTaskDacl: replace a root task's DACL without the
/// principal entry Task Scheduler otherwise adds.
pub fn set_task_dacl(name: &str, sddl: &str) -> Result<()> {
    use windows::{
        Win32::System::{
            Com::{CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx},
            TaskScheduler::{ITaskService, TASK_DONT_ADD_PRINCIPAL_ACE, TaskScheduler},
            Variant::VARIANT,
        },
        core::BSTR,
    };
    let fail = |error: windows::core::Error| format!("Could not secure the {name} task: {error}");
    // SAFETY: COM calls on interfaces returned by the Task Scheduler service.
    unsafe {
        // S_FALSE or a different mode just means COM is already initialized here.
        let _ = CoInitializeEx(None, COINIT_MULTITHREADED);
        let service: ITaskService =
            CoCreateInstance(&TaskScheduler, None, CLSCTX_INPROC_SERVER).map_err(fail)?;
        let none = VARIANT::default();
        service.Connect(&none, &none, &none, &none).map_err(fail)?;
        let task = service
            .GetFolder(&BSTR::from("\\"))
            .and_then(|folder| folder.GetTask(&BSTR::from(name)))
            .map_err(fail)?;
        task.SetSecurityDescriptor(&BSTR::from(sddl), TASK_DONT_ADD_PRINCIPAL_ACE.0)
            .map_err(fail)
    }
}

/// Write a shell shortcut at `link` that starts `target`.
pub fn create_shortcut(link: &str, target: &str, description: &str) -> Result<()> {
    use windows::{
        Win32::{
            System::Com::{
                CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx,
                IPersistFile,
            },
            UI::Shell::{IShellLinkW, ShellLink},
        },
        core::{HSTRING, Interface},
    };
    let fail =
        |error: windows::core::Error| format!("Could not create the Start menu shortcut: {error}");
    // SAFETY: COM calls on the in-process shell link object; the strings outlive each call.
    unsafe {
        // S_FALSE or a different mode just means COM is already initialized here.
        let _ = CoInitializeEx(None, COINIT_MULTITHREADED);
        let shortcut: IShellLinkW =
            CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER).map_err(fail)?;
        shortcut.SetPath(&HSTRING::from(target)).map_err(fail)?;
        shortcut
            .SetDescription(&HSTRING::from(description))
            .map_err(fail)?;
        shortcut
            .cast::<IPersistFile>()
            .and_then(|file| file.Save(&HSTRING::from(link), true))
            .map_err(fail)
    }
}

// ---- external system tools ---------------------------------------------------------

/// Run a tool from System32 and return its exit code.
pub fn system_tool(tool: &str, args: &[&str]) -> Result<i32> {
    let system = system_windows_directory()?;
    let path = format!("{system}\\System32\\{tool}");
    let output = std::process::Command::new(&path)
        .args(args)
        .output()
        .map_err(|e| os(e, &format!("Could not run {tool}")))?;
    Ok(output.status.code().unwrap_or(-1))
}

pub fn is_fixed_drive(root: &str) -> bool {
    let name = wide(root);
    // SAFETY: name is terminated.
    unsafe { GetDriveTypeW(name.as_ptr()) == DRIVE_FIXED }
}

/// DACL of a self-relative descriptor (e.g. a task's stored `SD`), in SDDL.
pub fn descriptor_dacl_sddl(bytes: &mut [u8]) -> Result<String> {
    let mut text = null_mut();
    // SAFETY: the caller passes a self-relative descriptor read from the system.
    unsafe {
        let mut control = 0u16;
        let mut revision = 0u32;
        if bytes.len() < 20
            || GetSecurityDescriptorControl(bytes.as_mut_ptr().cast(), &mut control, &mut revision)
                == 0
        {
            return Err("Invalid stored security descriptor.".into());
        }
        if ConvertSecurityDescriptorToStringSecurityDescriptorW(
            bytes.as_mut_ptr().cast(),
            SDDL_REVISION_1,
            DACL_SECURITY_INFORMATION,
            &mut text,
            null_mut(),
        ) == 0
        {
            return Err(last("Could not read a stored security descriptor"));
        }
        Ok(take_local_string(text))
    }
}

// ---- machine root store (ADR 0819) ---------------------------------------------------

struct RootStore(windows_sys::Win32::Security::Cryptography::HCERTSTORE);

impl RootStore {
    fn open() -> Result<Self> {
        use windows_sys::Win32::Security::Cryptography::{
            CERT_STORE_PROV_SYSTEM_W, CERT_SYSTEM_STORE_LOCAL_MACHINE, CertOpenStore,
        };
        let name = wide("ROOT");
        // SAFETY: the store name outlives the call.
        let store = unsafe {
            CertOpenStore(
                CERT_STORE_PROV_SYSTEM_W,
                0,
                0,
                CERT_SYSTEM_STORE_LOCAL_MACHINE,
                name.as_ptr().cast(),
            )
        };
        if store.is_null() {
            return Err(last("Could not open the machine root certificate store"));
        }
        Ok(Self(store))
    }
}

impl Drop for RootStore {
    fn drop(&mut self) {
        // SAFETY: the store was opened by RootStore::open.
        unsafe { windows_sys::Win32::Security::Cryptography::CertCloseStore(self.0, 0) };
    }
}

/// Add a DER certificate to the machine's trusted roots; false when it was already there.
pub fn add_machine_root(der: &[u8]) -> Result<bool> {
    use windows_sys::Win32::Security::Cryptography::{
        CERT_STORE_ADD_NEW, CertAddEncodedCertificateToStore, X509_ASN_ENCODING,
    };
    let store = RootStore::open()?;
    let length = u32::try_from(der.len()).map_err(|_| "The certificate is too large.")?;
    // SAFETY: the store is open and the certificate bytes outlive the call.
    let added = unsafe {
        CertAddEncodedCertificateToStore(
            store.0,
            X509_ASN_ENCODING,
            der.as_ptr(),
            length,
            CERT_STORE_ADD_NEW,
            null_mut(),
        )
    };
    if added != 0 {
        return Ok(true);
    }
    let error = io::Error::last_os_error();
    if error.raw_os_error() == Some(windows_sys::Win32::Foundation::CRYPT_E_EXISTS) {
        return Ok(false);
    }
    Err(os(error, "Could not trust the Mexasafe test signer"))
}

/// Remove a DER certificate from the machine's trusted roots; false when it was absent.
pub fn remove_machine_root(der: &[u8]) -> Result<bool> {
    use windows_sys::Win32::Security::Cryptography::{
        CERT_FIND_EXISTING, CertCreateCertificateContext, CertDeleteCertificateFromStore,
        CertFindCertificateInStore, CertFreeCertificateContext, X509_ASN_ENCODING,
    };
    let store = RootStore::open()?;
    let length = u32::try_from(der.len()).map_err(|_| "The certificate is too large.")?;
    // SAFETY: the bytes outlive the call; each context is freed or consumed below.
    unsafe {
        let wanted = CertCreateCertificateContext(X509_ASN_ENCODING, der.as_ptr(), length);
        if wanted.is_null() {
            return Err(last("The Mexasafe test signer certificate is invalid"));
        }
        let found = CertFindCertificateInStore(
            store.0,
            X509_ASN_ENCODING,
            0,
            CERT_FIND_EXISTING,
            wanted.cast(),
            null(),
        );
        CertFreeCertificateContext(wanted);
        if found.is_null() {
            return Ok(false);
        }
        // CertDeleteCertificateFromStore frees `found` whether or not it succeeds.
        if CertDeleteCertificateFromStore(found) == 0 {
            return Err(last("Could not remove the Mexasafe test signer"));
        }
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    /// The other PC's owner: no account on this PC has this SID.
    const FOREIGN: &str = "S-1-5-21-1111111111-2222222222-3333333333-1001";

    fn key_file(name: &str, sddl: &str) -> (std::path::PathBuf, String) {
        let directory =
            std::env::temp_dir().join(format!("mexasafe-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&directory).unwrap();
        let directory = std::fs::canonicalize(&directory).unwrap();
        let directory =
            std::path::PathBuf::from(directory.to_str().unwrap().strip_prefix(r"\\?\").unwrap());
        let path = directory.join("unlock.key").to_str().unwrap().to_owned();
        super::write_new_file(&path, &[7; 32], Some(sddl)).unwrap();
        (directory, path)
    }

    #[test]
    fn takes_over_only_the_exact_recovery_file() {
        let owner = super::current_user().unwrap().sid;
        // This account may change permissions here but cannot read the key, so
        // the checks run without administrator rights.
        let locked =
            format!("O:{owner}D:P(A;;0x001e0000;;;{owner})(A;;FA;;;{FOREIGN})(A;;FA;;;SY)");
        let private = format!("O:{owner}D:P(A;;FA;;;{owner})(A;;FA;;;SY)");
        let (directory, path) = key_file("take-over", &locked);
        assert_eq!(
            std::fs::read(&path).unwrap_err().kind(),
            std::io::ErrorKind::PermissionDenied
        );
        // Wrong size, or a path that only leads to the file.
        let refused = |path: &str, length| {
            let error = super::take_over_file(path, &private, length).unwrap_err();
            assert!(error.contains("is not a Mexasafe recovery file"), "{error}");
        };
        refused(&path, 80);
        let detour = format!(r"{}\.\unlock.key", directory.display());
        assert!(super::take_over_file(&detour, &private, 32).is_err());
        refused(directory.to_str().unwrap(), 0);
        // A link in the path must not lead setup to a file elsewhere.
        let link = std::env::temp_dir().join(format!("mexasafe-junction-{}", std::process::id()));
        let made = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&link)
            .arg(&directory)
            .output()
            .unwrap();
        assert!(made.status.success());
        refused(link.join("unlock.key").to_str().unwrap(), 32);
        std::fs::remove_dir(&link).unwrap();
        assert!(std::fs::read(&path).is_err());

        super::take_over_file(&path, &private, 32).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), [7; 32]);
        super::assert_path_sddl(&path, &private).unwrap();

        std::fs::hard_link(&path, directory.join("second.key")).unwrap();
        refused(&path, 32);
        std::fs::remove_dir_all(&directory).unwrap();
    }

    #[test]
    #[ignore = "requires an administrator prompt"]
    fn administrator_takes_over_a_key_from_another_pc() {
        assert!(super::is_elevated());
        let owner = super::current_user().unwrap().sid;
        let private = format!("O:{owner}D:P(A;;FA;;;{owner})(A;;FA;;;SY)");
        let (directory, path) = key_file("foreign", &private);
        // Exactly what setup wrote on the old PC, with that PC's user.
        super::take_over_file(
            &path,
            &format!("O:{FOREIGN}D:P(A;;FA;;;{FOREIGN})(A;;FA;;;SY)"),
            32,
        )
        .unwrap();
        assert_eq!(
            std::fs::read(&path).unwrap_err().kind(),
            std::io::ErrorKind::PermissionDenied
        );
        super::take_over_file(&path, &private, 32).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), [7; 32]);
        std::fs::remove_dir_all(&directory).unwrap();
    }

    #[test]
    fn create_shortcut_writes_a_link_file() {
        let directory = std::env::temp_dir().join(format!("mexasafe-link-{}", std::process::id()));
        std::fs::create_dir_all(&directory).unwrap();
        let link = directory.join("Mexasafe.lnk");
        let target = std::env::current_exe().unwrap();
        super::create_shortcut(link.to_str().unwrap(), target.to_str().unwrap(), "test").unwrap();
        let bytes = std::fs::read(&link).unwrap();
        std::fs::remove_dir_all(&directory).unwrap();
        // Shell link header size and CLSID 00021401-0000-0000-C000-000000000046.
        assert_eq!(&bytes[..8], &[0x4c, 0, 0, 0, 0x01, 0x14, 0x02, 0]);
    }
}
