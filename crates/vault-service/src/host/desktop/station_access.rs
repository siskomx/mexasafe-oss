//! Noninheriting window station access for one companion logon.

use std::{
    io,
    os::windows::io::{AsHandle, AsRawHandle, FromRawHandle, OwnedHandle},
    ptr::null_mut,
};

use windows_sys::{
    Win32::{
        Foundation::{WAIT_ABANDONED, WAIT_OBJECT_0, WAIT_TIMEOUT},
        Security::{
            ACE_HEADER, ACL,
            Authorization::{SE_WINDOW_OBJECT, SetSecurityInfo},
            DACL_SECURITY_INFORMATION, DeleteAce, GetAce, GetSecurityDescriptorDacl,
        },
        Storage::FileSystem::READ_CONTROL,
        System::{
            StationsAndDesktops::{
                CloseWindowStation, GetProcessWindowStation, HWINSTA, OpenWindowStationW,
            },
            SystemServices::MAXIMUM_ALLOWED,
            Threading::{CreateMutexW, MUTEX_ALL_ACCESS, ReleaseMutex, WaitForSingleObject},
        },
        UI::WindowsAndMessaging::{
            WINSTA_ACCESSCLIPBOARD, WINSTA_ACCESSGLOBALATOMS, WINSTA_ENUMDESKTOPS,
            WINSTA_ENUMERATE, WINSTA_EXITWINDOWS, WINSTA_READATTRIBUTES, WINSTA_READSCREEN,
        },
    },
    core::w,
};

use crate::windows_security::{Descriptor, window_object_sddl};

// User32 cannot initialize a companion process on WinSta0 without WINSTA_EXITWINDOWS
// (ADR 0796). The app job UI limit is what refuses ExitWindowsEx: every app job carries
// JOB_OBJECT_UILIMIT_EXITWINDOWS and the write-restricted app token has no shutdown
// privilege. Without the job limit a companion process can log off the operator.
const COMPANION_STATION_ACCESS: u32 = READ_CONTROL
    | (WINSTA_ENUMDESKTOPS
        | WINSTA_ENUMERATE
        | WINSTA_READATTRIBUTES
        | WINSTA_ACCESSGLOBALATOMS
        | WINSTA_EXITWINDOWS) as u32;

// The companion must never read the screen or the operator's clipboard through WinSta0.
const _: () =
    assert!(COMPANION_STATION_ACCESS & (WINSTA_READSCREEN | WINSTA_ACCESSCLIPBOARD) as u32 == 0);

fn station_sddl(handle: HWINSTA) -> io::Result<String> {
    let data = window_object_sddl(handle)?;
    let end = data
        .iter()
        .position(|unit| *unit == 0)
        .unwrap_or(data.len());
    String::from_utf16(&data[..end]).map_err(io::Error::other)
}

pub(super) struct StationLock(OwnedHandle);

impl StationLock {
    pub(super) fn acquire() -> io::Result<Self> {
        let descriptor = Descriptor::service_owned("S-1-5-18", MUTEX_ALL_ACCESS)?;
        let attributes = descriptor.attributes();
        // SAFETY: the descriptor and terminated name live through the call.
        let mutex =
            unsafe { CreateMutexW(&attributes, 0, w!("Local\\MexasafeCompanionStationAcl")) };
        if mutex.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: CreateMutexW transferred a handle to this process.
        let mutex = unsafe { OwnedHandle::from_raw_handle(mutex) };
        if !descriptor.matches_kernel_object(mutex.as_handle())? {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        // SAFETY: the handle remains live. After abandonment we read the live DACL again.
        match unsafe { WaitForSingleObject(mutex.as_raw_handle(), 5000) } {
            WAIT_OBJECT_0 | WAIT_ABANDONED => Ok(Self(mutex)),
            WAIT_TIMEOUT => Err(io::ErrorKind::TimedOut.into()),
            _ => Err(io::Error::last_os_error()),
        }
    }
}

impl Drop for StationLock {
    fn drop(&mut self) {
        // SAFETY: acquire returned only after this thread took ownership.
        unsafe { ReleaseMutex(self.0.as_raw_handle()) };
    }
}

struct Station(HWINSTA);

impl Drop for Station {
    fn drop(&mut self) {
        // SAFETY: this is the owned station handle opened for the grant.
        unsafe { CloseWindowStation(self.0) };
    }
}

impl Station {
    fn open() -> io::Result<Self> {
        // SAFETY: the process station handle is borrowed for the name check.
        let process_station = unsafe { GetProcessWindowStation() };
        if !super::object_name(process_station)?.eq_ignore_ascii_case("WinSta0") {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        // SAFETY: this runs as authenticated LocalSystem in the interactive session.
        // MAXIMUM_ALLOWED prevents SetSecurityInfo from propagating changes to desktops.
        let handle = unsafe { OpenWindowStationW(w!("WinSta0"), 0, MAXIMUM_ALLOWED) };
        if handle.is_null() {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(handle))
    }

    fn set_dacl(&self, descriptor: &Descriptor) -> io::Result<()> {
        let acl = dacl(descriptor)?;
        // SAFETY: the live descriptor owns a non-null ACL. No other security fields are set.
        let status = unsafe {
            SetSecurityInfo(
                self.0,
                SE_WINDOW_OBJECT,
                DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                acl,
                null_mut(),
            )
        };
        if status != 0 {
            return Err(io::Error::from_raw_os_error(status as i32));
        }
        Ok(())
    }

    fn remove(&self, ace: &[u8]) -> io::Result<()> {
        let _lock = StationLock::acquire()?;
        let current = Descriptor::parse(&station_sddl(self.0)?)?;
        let Some(index) = find_ace(&current, ace)? else {
            return Ok(());
        };
        // SAFETY: DeleteAce removes the exact companion ACE from this local ACL copy.
        if unsafe { DeleteAce(dacl(&current)?, index) } == 0 {
            return Err(io::Error::last_os_error());
        }
        self.set_dacl(&current)?;
        let actual = Descriptor::parse(&station_sddl(self.0)?)?;
        if find_ace(&actual, ace)?.is_some() {
            return Err(io::Error::other(
                "companion station ACL removal did not match",
            ));
        }
        Ok(())
    }
}

fn dacl(descriptor: &Descriptor) -> io::Result<*mut ACL> {
    let (mut present, mut defaulted, mut acl) = (0, 0, null_mut());
    // SAFETY: the descriptor was parsed by Windows and the three outputs are writable.
    if unsafe {
        GetSecurityDescriptorDacl(descriptor.as_raw(), &mut present, &mut acl, &mut defaulted)
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    if present == 0 || acl.is_null() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(acl)
}

fn ace_bytes(descriptor: &Descriptor, index: u32) -> io::Result<&[u8]> {
    let mut ace = null_mut();
    // SAFETY: the ACL belongs to the retained parsed descriptor.
    if unsafe { GetAce(dacl(descriptor)?, index, &mut ace) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the OS returned a valid entry and validated length internal to the ACL.
    Ok(unsafe {
        std::slice::from_raw_parts(ace.cast(), (*ace.cast::<ACE_HEADER>()).AceSize.into())
    })
}

fn find_ace(descriptor: &Descriptor, expected: &[u8]) -> io::Result<Option<u32>> {
    // SAFETY: the owner keeps the parsed ACL allocation live during enumeration.
    let count = u32::from(unsafe { (*dacl(descriptor)?).AceCount });
    let mut found = None;
    for index in 0..count {
        if ace_bytes(descriptor, index)? == expected && found.replace(index).is_some() {
            return Err(io::Error::other("the companion station ACE is duplicated"));
        }
    }
    Ok(found)
}

pub(super) struct Grant {
    station: Station,
    ace: Vec<u8>,
    active: bool,
}

fn logon_entry(logon: &str) -> io::Result<(String, Vec<u8>)> {
    logon_entry_with(logon, COMPANION_STATION_ACCESS)
}

fn logon_entry_with(logon: &str, access: u32) -> io::Result<(String, Vec<u8>)> {
    let valid = logon
        .strip_prefix("S-1-5-5-")
        .and_then(|parts| parts.split_once('-'))
        .is_some_and(|(high, low)| {
            high.parse::<u32>()
                .is_ok_and(|part| part.to_string() == high)
                && low.parse::<u32>().is_ok_and(|part| part.to_string() == low)
        });
    if !valid {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    // The ACE does not inherit to desktops or grant clipboard and screen access.
    let entry = format!("(A;;{access:#x};;;{logon})");
    let ace = ace_bytes(&Descriptor::parse(&format!("D:{entry}"))?, 0)?.to_vec();
    Ok((entry, ace))
}

pub(super) fn revoke(logon: &str) -> io::Result<()> {
    let station = Station::open()?;
    // Recovery also removes a grant left by a helper from before ADR 0796.
    let legacy = COMPANION_STATION_ACCESS & !(WINSTA_EXITWINDOWS as u32);
    for access in [COMPANION_STATION_ACCESS, legacy] {
        let (_, ace) = logon_entry_with(logon, access)?;
        station.remove(&ace)?;
    }
    Ok(())
}

impl Grant {
    pub(super) fn install(logon: &str, arm: impl FnOnce() -> io::Result<()>) -> io::Result<Self> {
        let (entry, ace) = logon_entry(logon)?;
        let station = Station::open()?;
        let lock = StationLock::acquire()?;
        let baseline = station_sddl(station.0)?;
        dacl(&Descriptor::parse(&baseline)?)?;
        if baseline.split([';', ')']).any(|part| part == logon) {
            return Err(io::Error::other(
                "companion logon already has a station ACE",
            ));
        }
        let candidate = Descriptor::parse(&format!("{baseline}{entry}"))?;
        if find_ace(&candidate, &ace)?.is_none() {
            return Err(io::Error::other(
                "the exact companion ACE was absent before the station write",
            ));
        }
        // Arm recovery while the lock is held and before the only persistent mutation.
        arm()?;
        station.set_dacl(&candidate)?;
        let grant = Self {
            station,
            ace,
            active: true,
        };
        let verified = station_sddl(grant.station.0)
            .and_then(|actual| Descriptor::parse(&actual))
            .and_then(|actual| find_ace(&actual, &grant.ace));
        drop(lock);
        if verified?.is_none() {
            return Err(io::Error::other(
                "the companion station ACE failed readback",
            ));
        }
        Ok(grant)
    }

    pub(super) fn remove(&mut self) -> io::Result<()> {
        if !self.active {
            return Ok(());
        }
        self.station.remove(&self.ace)?;
        self.active = false;
        Ok(())
    }
}

impl Drop for Grant {
    fn drop(&mut self) {
        if let Err(error) = self.remove() {
            eprintln!("Mexasafe companion station grant cleanup: {error}");
            #[cfg(test)]
            super::agent::fixture_stage(&format!("station ACE cleanup failed: {error:?}"));
        }
    }
}
