//! Compare interactive-station descriptor reads in the installed system helper.

use std::io;

use windows_sys::{
    Win32::System::{
        StationsAndDesktops::{
            CloseWindowStation, GetProcessWindowStation, HWINSTA, OpenWindowStationW,
        },
        SystemServices::MAXIMUM_ALLOWED,
    },
    core::w,
};

use crate::windows_security::{fixture_sddl_roundtrip, fixture_window_object_readback};

pub(super) fn compare(companion: &str) -> io::Result<String> {
    // SAFETY: the helper is already bound to the operator's interactive session.
    let process = unsafe { GetProcessWindowStation() };
    if process.is_null() {
        return Err(io::Error::last_os_error());
    }
    let process_name = super::object_name(process)?;
    // SAFETY: the tool retains this new handle until all queries finish.
    let named = unsafe { OpenWindowStationW(w!("WinSta0"), 0, MAXIMUM_ALLOWED) };
    if named.is_null() {
        return Err(io::Error::last_os_error());
    }
    let named = Station(named);
    let named_name = super::object_name(named.0)?;
    let (process_user, process_info) = fixture_window_object_readback(process)?;
    let (named_user, named_info) = fixture_window_object_readback(named.0)?;
    let trailing_nuls = named_user
        .iter()
        .rev()
        .take_while(|unit| **unit == 0)
        .count();
    let candidate = fixture_sddl_roundtrip(&format!(
        "{}(A;;0x20123;;;{companion})",
        sddl_text(&named_user)?
    ))?;
    Ok(format!(
        "LocalSystem station readback: Process={process_name};Named={named_name};ProcessApisAgree={};NamedApisAgree={};HandlesAgree={};SddlTrailingNuls={trailing_nuls};InMemoryCandidateContainsCompanionAce={}",
        process_user == process_info,
        named_user == named_info,
        process_user == named_user,
        String::from_utf16_lossy(&candidate).contains(companion),
    ))
}

pub(super) fn sddl_text(units: &[u16]) -> io::Result<String> {
    // Windows can report multiple padding NULs. The first one ends the SDDL.
    String::from_utf16(units.split(|unit| *unit == 0).next().unwrap_or_default())
        .map_err(io::Error::other)
}

#[test]
fn sddl_text_excludes_windows_padding() {
    let sddl = "D:(A;;RC;;;SY)";
    let units = sddl.encode_utf16().chain([0; 36]).collect::<Vec<_>>();
    assert_eq!(sddl_text(&units).unwrap(), sddl);
}

struct Station(HWINSTA);

impl Drop for Station {
    fn drop(&mut self) {
        // SAFETY: the fixture owns this named-station handle.
        unsafe { CloseWindowStation(self.0) };
    }
}
