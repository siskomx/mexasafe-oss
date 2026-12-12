//! Native account and profile ownership for the privileged companion runtime.

mod com_policy;
pub(crate) mod jobs;
mod profile_disk;
mod profile_scratch;
mod storage_policy;

use std::{
    io,
    mem::size_of,
    os::windows::io::{AsHandle, AsRawHandle, BorrowedHandle, OwnedHandle},
    ptr::{NonNull, null, null_mut},
    sync::{Arc, Mutex},
};

use com_policy::ComLaunchPolicy;
use profile_disk::ProfileAttachment;
use profile_scratch::{ProfileScratch, reported_profile_path};
use sha2::{Digest, Sha256};
use vault_protocol::windows::companion::valid_operator_sid;
use windows_sys::{
    Win32::{
        Foundation::{GetLastError, LUID, SetLastError},
        Security::{
            AdjustTokenPrivileges,
            Authentication::Identity::{
                LSA_HANDLE, LSA_OBJECT_ATTRIBUTES, LSA_UNICODE_STRING, LsaClose, LsaFreeMemory,
                LsaNtStatusToWinError, LsaOpenPolicy, LsaRetrievePrivateData,
                POLICY_GET_PRIVATE_INFORMATION,
            },
            LOGON32_LOGON_INTERACTIVE, LOGON32_PROVIDER_DEFAULT, LUID_AND_ATTRIBUTES, LogonUserW,
            LookupPrivilegeValueW, SE_BACKUP_NAME, SE_MANAGE_VOLUME_NAME, SE_PRIVILEGE_ENABLED,
            SE_RESTORE_NAME, SE_TCB_NAME, SetTokenInformation, TOKEN_ADJUST_PRIVILEGES,
            TOKEN_PRIVILEGES, TOKEN_QUERY, TokenSessionId,
        },
        System::{
            Registry::{
                HKEY, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_64KEY, REG_OPTION_OPEN_LINK,
                RRF_RT_REG_SZ, RegCloseKey, RegGetValueW, RegOpenKeyExW,
            },
            RemoteDesktop::WTSQueryUserToken,
            Threading::{GetCurrentProcess, OpenProcessToken},
        },
        UI::Shell::{LoadUserProfileW, PROFILEINFOW, UnloadUserProfile},
    },
    core::PCWSTR,
};
use zeroize::{Zeroize, Zeroizing};

use crate::{
    ipc::windows::{
        self, NativeLogon, own_token, require_companion_token, service_user_sid, token_logon_sid,
        token_user_sid,
    },
    windows_security::Descriptor,
};

const PAIRINGS: *const u16 = windows_sys::core::w!("SOFTWARE\\Mexasafe\\CompanionAccounts");
const PAIRING_DACL: &str = "O:BAD:P(A;CI;KA;;;SY)(A;CI;KA;;;BA)";
const PASSWORD_UNITS: usize = 68;
const PI_NOUI: u32 = 1;
static PRIVILEGE_SCOPE: Mutex<()> = Mutex::new(());

#[derive(Debug)]
pub enum Error {
    Identity(windows::Error),
    Windows(&'static str, io::Error),
    Denied,
    InvalidPairing,
    InvalidSecret,
}

/// The profile hive remains loaded while requests use this lease. Keep it
/// on the runtime side until the broker ends the workspace and its job.
pub struct ProfileLease {
    token: OwnedHandle,
    profile: Option<NonNull<std::ffi::c_void>>,
    user_sid: String,
    operator_sid: String,
    operator_logon: NativeLogon,
    scratch: Option<Arc<ProfileScratch>>,
    encrypted_disk: Option<ProfileAttachment>,
    com_policy: ComLaunchPolicy,
}

impl ProfileLease {
    /// The authenticated runtime supplies the operator SID and session.
    /// The account name, credential and expected token come from local policy.
    pub(crate) fn open<'a>(
        operator_sid: &str,
        session: u32,
        existing: impl FnOnce(&str) -> Result<Option<&'a Self>, Error>,
    ) -> Result<(Self, Result<(), Error>), Error> {
        if session == 0
            || service_user_sid().map_err(Error::Identity)? != "S-1-5-18"
            || !valid_operator_sid(operator_sid)
        {
            return Err(Error::Denied);
        }
        let operator_logon = operator_session(operator_sid, session)?;
        let companion_sid = read_pairing(operator_sid)?;
        if companion_sid == operator_sid {
            return Err(Error::InvalidPairing);
        }
        let existing = existing(&companion_sid)?;
        with_privileges(
            &[
                SE_TCB_NAME,
                SE_BACKUP_NAME,
                SE_RESTORE_NAME,
                SE_MANAGE_VOLUME_NAME,
            ],
            || Self::open_as_system(operator_sid, operator_logon, companion_sid, existing),
        )
    }

    fn open_as_system(
        operator_sid: &str,
        operator_logon: NativeLogon,
        companion_sid: String,
        existing: Option<&Self>,
    ) -> Result<(Self, Result<(), Error>), Error> {
        let session = operator_logon.session();
        require_same_operator(operator_sid, &operator_logon)?;
        if read_pairing(operator_sid)? != companion_sid {
            return Err(Error::InvalidPairing);
        }
        let com_policy = ComLaunchPolicy::read()
            .map_err(|error| Error::Windows("read companion COM launch policy", error))?;
        let existing =
            existing.filter(|lease| lease.profile.is_some() && lease.user_sid() == companion_sid);
        let account = companion_name(operator_sid);
        let mut name = nul_terminated(&account);
        let password = read_password(&companion_sid)?;
        let token = companion_logon(&name, &password[..], &companion_sid, session)?;
        let workspace_logon_sid = token_logon_sid(token.as_handle()).map_err(Error::Identity)?;
        let encrypted_disk = if let Some(shared) = existing {
            shared.encrypted_disk.clone()
        } else {
            profile_disk::open_profile_storage(&companion_sid, || {
                let helper = companion_logon(&name, &password[..], &companion_sid, 0)?;
                com_policy
                    .require_launch_denied(helper.as_handle())
                    .map_err(|error| {
                        Error::Windows("check profile helper COM launch rights", error)
                    })?;
                Ok(helper)
            })?
        };
        drop(password);
        if let Some(disk) = &encrypted_disk
            && token_logon_sid(disk.helper_token()).map_err(Error::Identity)? == workspace_logon_sid
        {
            return Err(Error::Denied);
        }
        let encrypted_profile = encrypted_disk
            .as_ref()
            .map(|attachment| attachment.disk.require_bound_profile(&companion_sid))
            .transpose()?;
        com_policy
            .require_launch_denied(token.as_handle())
            .map_err(|error| Error::Windows("check companion COM launch rights", error))?;
        // Recheck the operator after the native logon work, which can block.
        require_same_operator(operator_sid, &operator_logon)?;
        let mut info = PROFILEINFOW {
            dwSize: size_of::<PROFILEINFOW>() as u32,
            dwFlags: PI_NOUI,
            lpUserName: name.as_mut_ptr(),
            ..Default::default()
        };
        // SAFETY: the owned token, writable profile structure and mutable
        // terminated account name all outlive the call.
        if unsafe { LoadUserProfileW(token.as_raw_handle(), &mut info) } == 0 {
            return Err(last_error("LoadUserProfileW"));
        }
        let profile = NonNull::new(info.hProfile).ok_or(Error::InvalidPairing)?;
        let setup = if let Some(expected) = &encrypted_profile {
            reported_profile_path(token.as_handle())
                .map_err(|error| Error::Windows("query loaded companion profile directory", error))
                .and_then(|actual| {
                    if actual
                        .to_str()
                        .zip(expected.to_str())
                        .is_some_and(|(actual, expected)| actual.eq_ignore_ascii_case(expected))
                    {
                        Ok(None)
                    } else {
                        Err(Error::InvalidPairing)
                    }
                })
        } else {
            ProfileScratch::resolve(token.as_handle(), &account)
                .map(|scratch| Some(Arc::new(scratch)))
                .map_err(|error| Error::Windows("pin companion profile scratch", error))
        };
        // A rejected overlapping lease can still become the last owner of cleanup.
        let (scratch, status) = match setup {
            Ok(scratch) => (
                scratch,
                storage_policy::deny_removable_writes(profile.as_ptr(), &companion_sid)
                    .map_err(|error| Error::Windows("companion removable storage policy", error)),
            ),
            Err(error) => (existing.and_then(|lease| lease.scratch.clone()), Err(error)),
        };
        Ok((
            Self {
                token,
                profile: Some(profile),
                user_sid: companion_sid,
                operator_sid: operator_sid.to_owned(),
                operator_logon,
                scratch,
                encrypted_disk,
                com_policy,
            },
            status,
        ))
    }

    pub fn token(&self) -> Option<BorrowedHandle<'_>> {
        self.profile.map(|_| self.token.as_handle())
    }

    pub(super) fn isolated_profile_helper(&self) -> Option<BorrowedHandle<'_>> {
        self.encrypted_disk
            .as_ref()
            .map(ProfileAttachment::helper_token)
    }

    pub(crate) fn user_sid(&self) -> &str {
        &self.user_sid
    }

    pub(crate) fn operator_sid(&self) -> &str {
        &self.operator_sid
    }

    pub(crate) fn same_operator_logon(&self, other: &Self) -> bool {
        self.operator_logon == other.operator_logon
    }

    pub(crate) fn unencrypted_profile(&self) -> bool {
        self.scratch.is_some()
    }

    pub(crate) fn require_current_launch_policy(&self) -> Result<(), Error> {
        require_same_operator(&self.operator_sid, &self.operator_logon)?;
        if read_pairing(&self.operator_sid)? != self.user_sid {
            return Err(Error::InvalidPairing);
        }
        self.com_policy
            .require_current()
            .map_err(|error| Error::Windows("recheck companion COM launch policy", error))?;
        let profile = self.profile.ok_or(Error::Denied)?;
        storage_policy::require_removable_write_policy(profile.as_ptr(), &self.user_sid)
            .map_err(|error| Error::Windows("recheck companion removable storage policy", error))
    }

    pub(crate) fn clear_scratch(&self) -> Result<(), Error> {
        if let Some(scratch) = &self.scratch {
            with_privileges(&[SE_BACKUP_NAME, SE_RESTORE_NAME], || {
                scratch
                    .clear()
                    .map_err(|error| Error::Windows("clear companion profile scratch", error))
            })?;
        }
        Ok(())
    }

    /// Revoke the broker's token lease and close the job before unloading.
    pub fn unload(&mut self) -> Result<(), Error> {
        if let Some(profile) = self.profile {
            with_privileges(&[SE_BACKUP_NAME, SE_RESTORE_NAME], || {
                // SAFETY: the token and profile belong to this successful load.
                if unsafe { UnloadUserProfile(self.token.as_raw_handle(), profile.as_ptr()) } == 0 {
                    return Err(last_error("UnloadUserProfile"));
                }
                Ok(())
            })?;
            self.profile = None;
            if let Some(disk) = &self.encrypted_disk
                && let Err(error) = disk.disk.record_reopen_if_last()
            {
                eprintln!("Mexasafe encrypted companion profile verification: {error:?}");
            }
        }
        if let Some(disk) = &self.encrypted_disk {
            disk.disk.lock_if_last()?;
            self.encrypted_disk = None;
        }
        Ok(())
    }
}

fn companion_logon(
    name: &[u16],
    password: &[u16],
    sid: &str,
    session: u32,
) -> Result<OwnedHandle, Error> {
    let mut raw = null_mut();
    // SAFETY: the caller supplies the terminated local name and scrubbed password.
    if unsafe {
        LogonUserW(
            name.as_ptr(),
            windows_sys::core::w!("."),
            password.as_ptr(),
            LOGON32_LOGON_INTERACTIVE,
            LOGON32_PROVIDER_DEFAULT,
            &mut raw,
        )
    } == 0
    {
        return Err(last_error("LogonUserW"));
    }
    let token = own_token(raw).map_err(|error| Error::Windows("LogonUserW token", error))?;
    if token_user_sid(token.as_handle()).map_err(Error::Identity)? != sid {
        return Err(Error::Denied);
    }
    // SAFETY: the new token is owned and session is a live, correctly sized input.
    if unsafe {
        SetTokenInformation(
            token.as_raw_handle(),
            TokenSessionId,
            (&raw const session).cast(),
            size_of::<u32>() as u32,
        )
    } == 0
    {
        return Err(last_error("SetTokenInformation(TokenSessionId)"));
    }
    if session == 0 {
        windows::require_profile_helper_token(token.as_handle(), sid)
    } else {
        require_companion_token(token.as_handle(), sid, session)
    }
    .map_err(Error::Identity)?;
    Ok(token)
}

impl Drop for ProfileLease {
    fn drop(&mut self) {
        let _ = self.unload();
    }
}

/// Scope privilege changes to the isolated runtime's own process token.
fn with_privileges<T>(
    names: &[PCWSTR],
    operation: impl FnOnce() -> Result<T, Error>,
) -> Result<T, Error> {
    if service_user_sid().map_err(Error::Identity)? != "S-1-5-18" {
        return Err(Error::Denied);
    }
    let _serial = PRIVILEGE_SCOPE.lock().map_err(|_| Error::Denied)?;
    let mut raw = null_mut();
    // SAFETY: this opens the current process's token into writable storage.
    if unsafe {
        OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_QUERY | TOKEN_ADJUST_PRIVILEGES,
            &mut raw,
        )
    } == 0
    {
        return Err(last_error("OpenProcessToken(companion runtime)"));
    }
    let token = own_token(raw).map_err(|error| Error::Windows("companion runtime token", error))?;
    let mut restore = Vec::with_capacity(names.len());
    for name in names {
        restore.push(Privilege::enable(token.as_handle(), *name)?);
    }
    operation()
}

struct Privilege<'a> {
    token: BorrowedHandle<'a>,
    previous: TOKEN_PRIVILEGES,
}

impl<'a> Privilege<'a> {
    fn enable(token: BorrowedHandle<'a>, name: PCWSTR) -> Result<Self, Error> {
        let mut luid = LUID::default();
        // SAFETY: the requested privilege is a fixed, terminated Windows name.
        if unsafe { LookupPrivilegeValueW(null(), name, &mut luid) } == 0 {
            return Err(last_error("LookupPrivilegeValueW"));
        }
        let enable = TOKEN_PRIVILEGES {
            PrivilegeCount: 1,
            Privileges: [LUID_AND_ATTRIBUTES {
                Luid: luid,
                Attributes: SE_PRIVILEGE_ENABLED,
            }],
        };
        let mut previous = TOKEN_PRIVILEGES::default();
        let mut size = 0;
        // SAFETY: there is one entry and previous has room for one entry.
        let (adjusted, status) = unsafe {
            SetLastError(0);
            let adjusted = AdjustTokenPrivileges(
                token.as_raw_handle(),
                0,
                &enable,
                size_of::<TOKEN_PRIVILEGES>() as u32,
                &mut previous,
                &mut size,
            );
            (adjusted, GetLastError())
        };
        if adjusted == 0 || status != 0 {
            return Err(Error::Windows(
                "AdjustTokenPrivileges(enable companion privilege)",
                io::Error::from_raw_os_error(status as i32),
            ));
        }
        Ok(Self { token, previous })
    }
}

impl Drop for Privilege<'_> {
    fn drop(&mut self) {
        if self.previous.PrivilegeCount == 0 {
            return;
        }
        // SAFETY: prior state came from adjusting the same token, held until
        // every privilege guard has dropped.
        let (adjusted, status) = unsafe {
            SetLastError(0);
            let adjusted = AdjustTokenPrivileges(
                self.token.as_raw_handle(),
                0,
                &self.previous,
                0,
                null_mut(),
                null_mut(),
            );
            (adjusted, GetLastError())
        };
        if adjusted == 0 || status != 0 {
            std::process::abort();
        }
    }
}

fn operator_session(operator_sid: &str, session: u32) -> Result<NativeLogon, Error> {
    let mut raw = null_mut();
    // SAFETY: Windows returns a new owned token for the session.
    if unsafe { WTSQueryUserToken(session, &mut raw) } == 0 {
        return Err(last_error("WTSQueryUserToken"));
    }
    let token = own_token(raw).map_err(|error| Error::Windows("WTSQueryUserToken token", error))?;
    if token_user_sid(token.as_handle()).map_err(Error::Identity)? != operator_sid {
        return Err(Error::Denied);
    }
    let logon = NativeLogon::from_primary(token.as_handle()).map_err(Error::Identity)?;
    if logon.session() != session {
        return Err(Error::Denied);
    }
    Ok(logon)
}

fn require_same_operator(operator_sid: &str, expected: &NativeLogon) -> Result<(), Error> {
    if operator_session(operator_sid, expected.session())? != *expected {
        return Err(Error::Denied);
    }
    Ok(())
}

struct PairingKey(HKEY);

impl Drop for PairingKey {
    fn drop(&mut self) {
        // SAFETY: the wrapper holds a single owned registry key.
        unsafe { RegCloseKey(self.0) };
    }
}

fn read_pairing(operator_sid: &str) -> Result<String, Error> {
    let mut raw = null_mut();
    // SAFETY: PAIRINGS is terminated and the key output is writable.
    let status = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            PAIRINGS,
            REG_OPTION_OPEN_LINK,
            KEY_READ | KEY_WOW64_64KEY,
            &mut raw,
        )
    };
    registry_status(status, "RegOpenKeyExW(CompanionAccounts)")?;
    let key = PairingKey(raw);
    let trusted = Descriptor::parse(PAIRING_DACL)
        .and_then(|expected| expected.matches_registry_key(key.0))
        .map_err(|error| Error::Windows("verify companion pairing ACL", error))?;
    if !trusted {
        return Err(Error::InvalidPairing);
    }
    let operator = nul_terminated(operator_sid);
    let mut value = [0u16; 64];
    let mut bytes = size_of::<[u16; 64]>() as u32;
    // SAFETY: the terminated name and fixed output remain live for the query.
    let status = unsafe {
        RegGetValueW(
            key.0,
            null(),
            operator.as_ptr(),
            RRF_RT_REG_SZ,
            null_mut(),
            value.as_mut_ptr().cast(),
            &mut bytes,
        )
    };
    registry_status(status, "RegGetValueW(companion SID)")?;
    decode_pairing(&value, bytes)
}

fn decode_pairing(value: &[u16], bytes: u32) -> Result<String, Error> {
    if !bytes.is_multiple_of(2) {
        return Err(Error::InvalidPairing);
    }
    let Some([sid @ .., 0]) = value.get(..(bytes / 2) as usize) else {
        return Err(Error::InvalidPairing);
    };
    let sid = String::from_utf16(sid).map_err(|_| Error::InvalidPairing)?;
    if !valid_operator_sid(&sid) {
        return Err(Error::InvalidPairing);
    }
    Ok(sid)
}

fn companion_name(operator_sid: &str) -> String {
    use std::fmt::Write;

    let hash = Sha256::digest(operator_sid.as_bytes());
    let mut name = String::from("mx");
    for byte in &hash[..9] {
        let _ = write!(name, "{byte:02x}");
    }
    name
}

struct PolicyHandle(LSA_HANDLE);

impl Drop for PolicyHandle {
    fn drop(&mut self) {
        // SAFETY: the wrapper owns the policy handle.
        unsafe { LsaClose(self.0) };
    }
}

struct SecretData(NonNull<LSA_UNICODE_STRING>);

impl Drop for SecretData {
    fn drop(&mut self) {
        // SAFETY: LSA returned a writable allocation. The buffer length
        // comes from that allocation and is reset before giving it back.
        unsafe {
            let data = self.0.as_ref();
            if !data.Buffer.is_null() && data.Length <= data.MaximumLength {
                std::slice::from_raw_parts_mut(data.Buffer.cast::<u8>(), data.Length.into())
                    .zeroize();
            }
            LsaFreeMemory(self.0.as_ptr().cast());
        }
    }
}

fn read_password(companion_sid: &str) -> Result<Zeroizing<[u16; PASSWORD_UNITS + 1]>, Error> {
    read_lsa_password(&format!("L$Mexasafe.Companion.{companion_sid}"))
}

fn read_profile_password(
    companion_sid: &str,
) -> Result<Zeroizing<[u16; PASSWORD_UNITS + 1]>, Error> {
    read_lsa_password(&format!("L$Mexasafe.Profile.{companion_sid}"))
}

fn read_lsa_password(key: &str) -> Result<Zeroizing<[u16; PASSWORD_UNITS + 1]>, Error> {
    let mut key = nul_terminated(key);
    let key_name = LSA_UNICODE_STRING {
        Length: ((key.len() - 1) * 2) as u16,
        MaximumLength: (key.len() * 2) as u16,
        Buffer: key.as_mut_ptr(),
    };
    let attributes = LSA_OBJECT_ATTRIBUTES {
        Length: size_of::<LSA_OBJECT_ATTRIBUTES>() as u32,
        ..Default::default()
    };
    let mut policy = 0;
    // SAFETY: the local policy is opened with a live descriptor and output.
    let status = unsafe {
        LsaOpenPolicy(
            null(),
            &attributes,
            POLICY_GET_PRIVATE_INFORMATION as u32,
            &mut policy,
        )
    };
    lsa_status(status, "LsaOpenPolicy")?;
    let policy = PolicyHandle(policy);
    let mut raw = null_mut();
    // SAFETY: the policy and key are held and the result pointer is writable.
    let status = unsafe { LsaRetrievePrivateData(policy.0, &key_name, &mut raw) };
    lsa_status(status, "LsaRetrievePrivateData")?;
    let secret = SecretData(NonNull::new(raw).ok_or(Error::InvalidSecret)?);
    // SAFETY: a successful query returned a live LSA allocation.
    let data = unsafe { secret.0.as_ref() };
    if data.Buffer.is_null()
        || data.Length as usize != PASSWORD_UNITS * 2
        || data.Length > data.MaximumLength
    {
        return Err(Error::InvalidSecret);
    }
    // SAFETY: the allocation describes exactly PASSWORD_UNITS UTF-16 units.
    let source = unsafe { std::slice::from_raw_parts(data.Buffer, PASSWORD_UNITS) };
    if source.contains(&0) {
        return Err(Error::InvalidSecret);
    }
    let mut password = Zeroizing::new([0; PASSWORD_UNITS + 1]);
    password[..PASSWORD_UNITS].copy_from_slice(source);
    Ok(password)
}

fn nul_terminated(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

fn registry_status(status: u32, operation: &'static str) -> Result<(), Error> {
    if status == 0 {
        Ok(())
    } else {
        Err(Error::Windows(
            operation,
            io::Error::from_raw_os_error(status as i32),
        ))
    }
}

fn lsa_status(status: i32, operation: &'static str) -> Result<(), Error> {
    if status == 0 {
        Ok(())
    } else {
        // SAFETY: this converts the status value without using any pointers.
        registry_status(unsafe { LsaNtStatusToWinError(status) }, operation)
    }
}

fn last_error(operation: &'static str) -> Error {
    Error::Windows(operation, io::Error::last_os_error())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn account_name_matches_the_windows_installer() {
        assert_eq!(
            companion_name("S-1-5-21-10-20-30-1001"),
            "mxb7b7a713ab75c2c68c"
        );
    }

    #[test]
    fn pairing_requires_one_canonical_account_sid() {
        let canonical = "S-1-5-21-10-20-30-1001";
        let value = nul_terminated(canonical);
        let size = (value.len() * 2) as u32;
        assert_eq!(decode_pairing(&value, size).unwrap(), canonical);
        for malformed in [
            "S-1-5-18",
            "S-1-5-21-010-20-30-1001",
            "S-1-5-21-10-20-30-+1001",
            "S-1-5-21-10-20-30-4294967296",
            "S-1-5-21-10-20-30-1001\0S-1-5-18",
        ] {
            let input = nul_terminated(malformed);
            assert!(matches!(
                decode_pairing(&input, (input.len() * 2) as u32),
                Err(Error::InvalidPairing)
            ));
        }
        for invalid_size in [0, size - 1, size - 2, size + 2] {
            assert!(matches!(
                decode_pairing(&value, invalid_size),
                Err(Error::InvalidPairing)
            ));
        }
    }
}
