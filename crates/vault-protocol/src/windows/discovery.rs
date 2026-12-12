//! Pinned local SCM service discovery and native broker pipe ownership checks.

use std::{
    fs::OpenOptions,
    io::{self, Read},
    mem::size_of,
    os::windows::{
        ffi::OsStrExt,
        fs::OpenOptionsExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    path::{Component, Path, Prefix},
    ptr::{null, null_mut},
    sync::Mutex,
    time::{Duration, Instant},
};

use sha2::{Digest, Sha256};
use windows_sys::Win32::{
    Foundation::{ERROR_SERVICE_ALREADY_RUNNING, ERROR_SERVICE_DOES_NOT_EXIST, FILETIME, NO_ERROR},
    Security::{
        Authorization::{ConvertStringSidToSidW, GetSecurityInfo, SE_FILE_OBJECT},
        EqualSid, OWNER_SECURITY_INFORMATION, PSID,
    },
    Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ, GetFileInformationByHandle,
    },
    System::{
        Services::{
            CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatusEx, SC_HANDLE,
            SC_MANAGER_CONNECT, SC_STATUS_PROCESS_INFO, SERVICE_QUERY_STATUS, SERVICE_RUNNING,
            SERVICE_START, SERVICE_START_PENDING, SERVICE_STATUS_PROCESS, SERVICE_STOPPED,
            SERVICE_WIN32_OWN_PROCESS, StartServiceW,
        },
        Threading::{
            GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
            QueryFullProcessImageNameW,
        },
    },
};

use super::{Error, LocalAllocation, check_deadline, last_error, require_live, service_pid, wide};
use crate::broker::SERVICE_NAME;

const MAX_IMAGE_UNITS: usize = 32_767;

/// Values supplied by protected installation metadata. A caller must resolve
/// this policy independently of the broker pipe and of document requests.
pub struct InstalledService<'a> {
    pub executable: &'a Path,
    pub owner_sid: &'a str,
}

/// Independently authenticate the bootstrap service before an interactive
/// prompt handles enrollment inputs or sends a capture.
pub(super) fn authenticate_prompt(service: &OwnedHandle, pipe: &OwnedHandle) -> Result<(), Error> {
    let (bytes, digest) = super::installation::load()?;
    let record = crate::installation::decode(&bytes).ok_or(Error::InvalidInstallation)?;
    let path = Path::new(record.executable);
    let image = expected_image(path)?;
    require_live(service)?;
    verify_image(service, &image)?;
    if let Some(digest) = digest {
        verify_release_digest(
            service,
            path,
            digest,
            Instant::now() + Duration::from_secs(5),
        )?;
    }
    OwnerSid::parse(record.owner_sid)?.check_pipe(pipe)?;
    require_live(service)
}

pub(super) fn pin(
    installation: &InstalledService<'_>,
    deadline: Instant,
) -> Result<(OwnedHandle, OwnerSid), Error> {
    pin_release(installation, None, deadline)
}

pub(super) fn pin_release(
    installation: &InstalledService<'_>,
    digest: Option<[u8; 32]>,
    deadline: Instant,
) -> Result<(OwnedHandle, OwnerSid), Error> {
    pin_named_release(SERVICE_NAME, installation, digest, deadline)
}

pub(super) fn pin_named_release(
    service_name: &str,
    installation: &InstalledService<'_>,
    digest: Option<[u8; 32]>,
    deadline: Instant,
) -> Result<(OwnedHandle, OwnerSid), Error> {
    check_deadline(deadline)?;
    let image = expected_image(installation.executable)?;
    let owner = OwnerSid::parse(installation.owner_sid)?;

    let service = open_service(service_name, SERVICE_QUERY_STATUS)?;
    let pid = running_pid(&service)?;
    check_deadline(deadline)?;
    // SAFETY: SCM supplied the PID. The returned handle is non-inheritable
    // and grants only limited process query and wait permissions.
    let raw = unsafe {
        OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
            0,
            pid,
        )
    };
    if raw.is_null() {
        return Err(last_error());
    }
    // SAFETY: a successful OpenProcess returns a uniquely owned handle.
    let process = unsafe { OwnedHandle::from_raw_handle(raw) };
    require_live(&process)?;
    verify_image(&process, &image)?;
    if let Some(digest) = digest {
        verify_release_digest(&process, installation.executable, digest, deadline)?;
    }
    if service_pid(&process)? != pid || running_pid(&service)? != pid {
        return Err(Error::UnexpectedServer);
    }
    require_live(&process)?;
    check_deadline(deadline)?;
    Ok((process, owner))
}

fn open_service(name: &str, access: u32) -> Result<ScHandle, Error> {
    // SAFETY: null selects the local SCM and its active services database.
    let manager = ScHandle::new(unsafe { OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT) })?;
    let name = wide(name);
    // SAFETY: the SCM handle is live and name is a terminated UTF-16 string.
    ScHandle::new(unsafe { OpenServiceW(manager.0, name.as_ptr(), access) })
}

pub(super) fn service_registered(name: &str) -> Result<bool, Error> {
    match open_service(name, SERVICE_QUERY_STATUS) {
        Ok(_) => Ok(true),
        Err(Error::Io(error))
            if error.raw_os_error() == Some(ERROR_SERVICE_DOES_NOT_EXIST as i32) =>
        {
            Ok(false)
        }
        Err(error) => Err(error),
    }
}

pub(super) fn start_named(name: &str, deadline: Instant) -> Result<(), Error> {
    check_deadline(deadline)?;
    let service = open_service(name, SERVICE_QUERY_STATUS | SERVICE_START)?;
    let status = query_status(&service)?;
    if status.dwServiceType != SERVICE_WIN32_OWN_PROCESS {
        return Err(Error::UnexpectedServer);
    }
    if status.dwCurrentState == SERVICE_STOPPED {
        // SAFETY: SCM owns the service handle and this invocation takes no arguments.
        if unsafe { StartServiceW(service.0, 0, null()) } == 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(ERROR_SERVICE_ALREADY_RUNNING as i32) {
                return Err(Error::Io(error));
            }
        }
    }
    loop {
        check_deadline(deadline)?;
        let status = query_status(&service)?;
        if status.dwCurrentState != SERVICE_START_PENDING {
            return status_pid(&status).map(|_| ());
        }
        super::wait(deadline)?;
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct ImageStamp {
    volume: u32,
    file: u64,
    size: u64,
    created: u64,
    written: u64,
}

static VERIFIED_IMAGE: Mutex<Option<([u8; 32], ImageStamp)>> = Mutex::new(None);

fn verify_release_digest(
    process: &OwnedHandle,
    path: &Path,
    expected: [u8; 32],
    deadline: Instant,
) -> Result<(), Error> {
    check_deadline(deadline)?;
    let mut image = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
        .map_err(|error| {
            if error.kind() == io::ErrorKind::NotFound {
                Error::UnverifiedReleaseImage
            } else {
                Error::Io(error)
            }
        })?;
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: The file and initialized output buffer are live during the query.
    if unsafe { GetFileInformationByHandle(image.as_raw_handle(), &mut info) } == 0 {
        return Err(last_error());
    }
    if info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        return Err(Error::InvalidInstallation);
    }
    let stamp = ImageStamp {
        volume: info.dwVolumeSerialNumber,
        file: joined(info.nFileIndexHigh, info.nFileIndexLow),
        size: joined(info.nFileSizeHigh, info.nFileSizeLow),
        created: file_time(info.ftCreationTime),
        written: file_time(info.ftLastWriteTime),
    };
    let [mut created, mut exited, mut kernel, mut user] = [FILETIME::default(); 4];
    // SAFETY: The query uses the retained process and four valid output slots.
    if unsafe {
        GetProcessTimes(
            process.as_raw_handle(),
            &mut created,
            &mut exited,
            &mut kernel,
            &mut user,
        )
    } == 0
    {
        return Err(last_error());
    }
    if stamp.created.max(stamp.written) > file_time(created) {
        return Err(Error::UnverifiedReleaseImage);
    }
    if VERIFIED_IMAGE
        .lock()
        .is_ok_and(|cache| *cache == Some((expected, stamp)))
    {
        return check_deadline(deadline);
    }
    let mut hash = Sha256::new();
    let mut buffer = [0; 64 * 1024];
    loop {
        check_deadline(deadline)?;
        let length = image.read(&mut buffer).map_err(Error::Io)?;
        if length == 0 {
            break;
        }
        hash.update(&buffer[..length]);
    }
    let actual: [u8; 32] = hash.finalize().into();
    if actual != expected {
        return Err(Error::UnverifiedReleaseImage);
    }
    if let Ok(mut cache) = VERIFIED_IMAGE.lock() {
        *cache = Some((expected, stamp));
    }
    Ok(())
}

fn file_time(value: FILETIME) -> u64 {
    joined(value.dwHighDateTime, value.dwLowDateTime)
}

fn joined(high: u32, low: u32) -> u64 {
    (u64::from(high) << 32) | u64::from(low)
}

fn running_pid(service: &ScHandle) -> Result<u32, Error> {
    status_pid(&query_status(service)?)
}

fn query_status(service: &ScHandle) -> Result<SERVICE_STATUS_PROCESS, Error> {
    let mut status = SERVICE_STATUS_PROCESS::default();
    let mut size = 0;
    // SAFETY: the service handle is retained and the buffer fits the
    // level-specific output and size value.
    if unsafe {
        QueryServiceStatusEx(
            service.0,
            SC_STATUS_PROCESS_INFO,
            (&raw mut status).cast(),
            size_of::<SERVICE_STATUS_PROCESS>() as u32,
            &mut size,
        )
    } == 0
    {
        return Err(last_error());
    }
    Ok(status)
}

fn status_pid(status: &SERVICE_STATUS_PROCESS) -> Result<u32, Error> {
    if status.dwCurrentState != SERVICE_RUNNING {
        return Err(Error::ServiceExited);
    }
    if status.dwServiceType != SERVICE_WIN32_OWN_PROCESS || status.dwProcessId == 0 {
        return Err(Error::UnexpectedServer);
    }
    Ok(status.dwProcessId)
}

fn expected_image(path: &Path) -> Result<Vec<u16>, Error> {
    let mut parts = path.components();
    if !matches!(parts.next(), Some(Component::Prefix(prefix)) if matches!(prefix.kind(), Prefix::Disk(_)))
        || parts.next() != Some(Component::RootDir)
        || !parts.all(|component| matches!(component, Component::Normal(_)))
        || path.file_name().is_none()
    {
        return Err(Error::InvalidInstallation);
    }
    let mut name = Vec::new();
    for unit in path.as_os_str().encode_wide() {
        if unit == 0
            || (unit == u16::from(b':') && name.len() != 1)
            || name.len() == MAX_IMAGE_UNITS
        {
            return Err(Error::InvalidInstallation);
        }
        name.push(unit);
    }
    Ok(name)
}

fn verify_image(process: &OwnedHandle, expected: &[u16]) -> Result<(), Error> {
    let mut actual = vec![0u16; expected.len() + 1];
    let mut units = actual.len() as u32;
    // SAFETY: the live process handle and buffer are valid through the
    // synchronous query. Win32 format matches the installed DOS path.
    if unsafe {
        QueryFullProcessImageNameW(process.as_raw_handle(), 0, actual.as_mut_ptr(), &mut units)
    } == 0
    {
        return Err(last_error());
    }
    if actual.get(..units as usize) != Some(expected) {
        return Err(Error::UnexpectedServer);
    }
    Ok(())
}

struct ScHandle(SC_HANDLE);

impl ScHandle {
    fn new(handle: SC_HANDLE) -> Result<Self, Error> {
        if handle.is_null() {
            Err(last_error())
        } else {
            Ok(Self(handle))
        }
    }
}

impl Drop for ScHandle {
    fn drop(&mut self) {
        // SAFETY: this object owns the successful SCM open result.
        unsafe { CloseServiceHandle(self.0) };
    }
}

pub(super) struct OwnerSid(LocalAllocation);

impl OwnerSid {
    fn parse(sid: &str) -> Result<Self, Error> {
        if !sid.starts_with("S-1-") || sid.len() > 184 || sid.as_bytes().contains(&0) {
            return Err(Error::InvalidInstallation);
        }
        let text = wide(sid);
        let mut raw = null_mut();
        // SAFETY: the string is terminated and the output pointer is writable.
        if unsafe { ConvertStringSidToSidW(text.as_ptr(), &mut raw) } == 0 || raw.is_null() {
            return Err(Error::InvalidInstallation);
        }
        Ok(Self(LocalAllocation(raw)))
    }

    pub(super) fn check_pipe(&self, pipe: &OwnedHandle) -> Result<(), Error> {
        let mut owner: PSID = null_mut();
        let mut raw = null_mut();
        // SAFETY: the pipe is live and both output slots are writable.
        // GetSecurityInfo returns the owner within its allocated descriptor.
        let code = unsafe {
            GetSecurityInfo(
                pipe.as_raw_handle(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION,
                &mut owner,
                null_mut(),
                null_mut(),
                null_mut(),
                &mut raw,
            )
        };
        if code != NO_ERROR {
            return Err(Error::Io(io::Error::from_raw_os_error(code as i32)));
        }
        let descriptor = LocalAllocation(raw);
        // SAFETY: both SIDs are native results. Keep descriptor alive until
        // EqualSid has finished borrowing its inline owner.
        if descriptor.0.is_null() || owner.is_null() || unsafe { EqualSid(self.0.0, owner) } == 0 {
            return Err(Error::UnexpectedServer);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::System::Services::{
        SERVICE_START_PENDING, SERVICE_WIN32_SHARE_PROCESS,
    };

    #[test]
    fn only_a_running_own_process_service_supplies_a_pid() {
        let mut status = SERVICE_STATUS_PROCESS {
            dwCurrentState: SERVICE_RUNNING,
            dwServiceType: SERVICE_WIN32_OWN_PROCESS,
            dwProcessId: 42,
            ..Default::default()
        };
        assert_eq!(status_pid(&status).unwrap(), 42);
        status.dwProcessId = 0;
        assert!(matches!(status_pid(&status), Err(Error::UnexpectedServer)));
        status.dwProcessId = 42;
        status.dwServiceType = SERVICE_WIN32_SHARE_PROCESS;
        assert!(matches!(status_pid(&status), Err(Error::UnexpectedServer)));
        status.dwCurrentState = SERVICE_START_PENDING;
        assert!(matches!(status_pid(&status), Err(Error::ServiceExited)));
    }

    #[test]
    fn native_pipe_owner_cannot_match_an_unrelated_account() {
        use windows_sys::Win32::{
            Foundation::INVALID_HANDLE_VALUE,
            Storage::FileSystem::{
                CreateFileW, FILE_FLAG_FIRST_PIPE_INSTANCE, OPEN_EXISTING, PIPE_ACCESS_DUPLEX,
                SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT,
            },
            System::{
                Pipes::{
                    CreateNamedPipeW, PIPE_READMODE_MESSAGE, PIPE_REJECT_REMOTE_CLIENTS,
                    PIPE_TYPE_MESSAGE,
                },
                Threading::GetCurrentProcessId,
            },
        };
        // SAFETY: the current process ID requires no argument or resource.
        let id = unsafe { GetCurrentProcessId() };
        let name = wide(&format!(r"\\.\pipe\Mexasafe.discovery.owner.{id}"));
        // SAFETY: this creates a local first-instance test pipe using the
        // test process's default security descriptor.
        let server = unsafe {
            CreateNamedPipeW(
                name.as_ptr(),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
                PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_REJECT_REMOTE_CLIENTS,
                1,
                128,
                128,
                0,
                null(),
            )
        };
        assert_ne!(server, INVALID_HANDLE_VALUE);
        // SAFETY: a successful named-pipe creation owns the server handle.
        let _server = unsafe { OwnedHandle::from_raw_handle(server) };
        // SAFETY: name is live and the handle requests only client rights.
        let client = unsafe {
            CreateFileW(
                name.as_ptr(),
                super::super::PIPE_CLIENT_ACCESS,
                0,
                null(),
                OPEN_EXISTING,
                SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
                null_mut(),
            )
        };
        assert_ne!(client, INVALID_HANDLE_VALUE);
        // SAFETY: a successful file open returns a new client handle.
        let client = unsafe { OwnedHandle::from_raw_handle(client) };
        let unrelated = OwnerSid::parse("S-1-5-7").unwrap();
        assert!(matches!(
            unrelated.check_pipe(&client),
            Err(Error::UnexpectedServer)
        ));
    }

    #[test]
    fn installed_image_and_owner_reject_ambiguous_identifiers() {
        assert!(expected_image(Path::new(r"C:\Program Files\Mexasafe\vault-service.exe")).is_ok());
        for path in [
            "vault-service.exe",
            r"C:vault-service.exe",
            r"\\host\share\vault-service.exe",
            r"C:\vault-service.exe:stream",
            r"C:\workspace\..\vault-service.exe",
            "C:\\",
        ] {
            assert!(matches!(
                expected_image(Path::new(path)),
                Err(Error::InvalidInstallation)
            ));
        }
        assert!(OwnerSid::parse("S-1-5-18").is_ok());
        for sid in ["SY", "S-1-invalid", "S-1-5-18\0other"] {
            assert!(matches!(
                OwnerSid::parse(sid),
                Err(Error::InvalidInstallation)
            ));
        }
    }
}
