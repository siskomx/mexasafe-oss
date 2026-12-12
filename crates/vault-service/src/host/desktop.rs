//! Own the input desktops from a trusted helper in the operator's session.

use std::{io, os::windows::io::BorrowedHandle, ptr::null};

use windows_sys::Win32::{
    Foundation::{HANDLE, SetLastError},
    System::StationsAndDesktops::{
        CloseDesktop, CreateDesktopW, DESKTOP_CREATEMENU, DESKTOP_CREATEWINDOW,
        DESKTOP_HOOKCONTROL, DESKTOP_READ_CONTROL, DESKTOP_READOBJECTS, DESKTOP_SWITCHDESKTOP,
        DESKTOP_WRITEOBJECTS, GetProcessWindowStation, GetUserObjectInformationW, HDESK,
        OpenDesktopW, OpenInputDesktop, SetThreadDesktop, SwitchDesktop, UOI_NAME,
    },
};

use crate::windows_security::Descriptor;
use vault_protocol::windows::companion::{
    protected_desktop_name, valid_operator_sid, valid_package_sid,
};

mod agent;
mod frame;
mod station_access;
#[cfg(test)]
mod station_read_fixture;
pub(crate) use agent::DesktopAgent;
pub use agent::{run_helper, run_recovery};

#[cfg(test)]
pub(crate) fn report_fixture_preparation_error(error: &io::Error) {
    if let Some(root) = super::installed::folder_first_fixture_root() {
        let _ = std::fs::write(
            root.join("protected-desktop-runtime-error.txt"),
            format!("{error:?}"),
        );
    }
}

const DEFAULT: &str = "Default";
const SYSTEM_ACCESS: u32 = 0x000f_01ff;
const EDITOR_ACCESS: u32 = 0x0002_01ff;
const CREATE_ACCESS: u32 = DESKTOP_CREATEWINDOW
    | DESKTOP_READOBJECTS
    | DESKTOP_READ_CONTROL
    | DESKTOP_SWITCHDESKTOP
    | DESKTOP_WRITEOBJECTS;

pub(super) struct ProtectedDesktop {
    name: String,
    normal: DesktopHandle,
    protected: DesktopHandle,
}

impl ProtectedDesktop {
    /// The host starts the helper in the target interactive Windows session.
    /// The companion account is also the write-restricting SID in the app token.
    pub(super) fn create(
        ticket: [u8; 16],
        companion_sid: &str,
        package_sid: Option<&str>,
    ) -> io::Result<Self> {
        Self::create_with_descriptor(
            ticket,
            protected_desktop_name(ticket),
            companion_descriptor(companion_sid, package_sid)?,
        )
    }

    fn create_signed_in(ticket: [u8; 16]) -> io::Result<Self> {
        Self::create_with_descriptor(
            ticket,
            protected_desktop_name(ticket),
            signed_in_descriptor()?,
        )
    }

    fn create_signed_in_approval(ticket: [u8; 16]) -> io::Result<Self> {
        Self::create_with_descriptor(
            ticket,
            approval_desktop_name(ticket),
            signed_in_descriptor()?,
        )
    }

    fn create_with_descriptor(
        ticket: [u8; 16],
        name: String,
        descriptor: Descriptor,
    ) -> io::Result<Self> {
        if ticket == [0; 16] {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        // SAFETY: this query returns the borrowed window station of this process.
        let station = unsafe { GetProcessWindowStation() };
        if !object_name(station)?.eq_ignore_ascii_case("WinSta0") {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let normal = DesktopHandle::open(
            DEFAULT,
            DESKTOP_SWITCHDESKTOP | DESKTOP_READOBJECTS | DESKTOP_CREATEWINDOW,
        )?;
        let wide = wide(&name);
        let attributes = descriptor.attributes();
        // SAFETY: the name and descriptor are live and the reserved parameters are null.
        let protected = DesktopHandle::own(unsafe {
            CreateDesktopW(wide.as_ptr(), null(), null(), 0, CREATE_ACCESS, &attributes)
        })?;
        // A colliding name may refer to a desktop that was already created.
        // SAFETY: this borrows the live user object solely for the descriptor query.
        let actual = unsafe { BorrowedHandle::borrow_raw(protected.0) };
        match descriptor.matches_user_object(actual) {
            Ok(true) => Ok(Self {
                name,
                normal,
                protected,
            }),
            result => {
                // SAFETY: this helper has created no windows or hooks.
                unsafe { SetThreadDesktop(normal.0) };
                Err(result
                    .err()
                    .unwrap_or_else(|| io::ErrorKind::PermissionDenied.into()))
            }
        }
    }

    pub(super) fn show(&self) -> io::Result<()> {
        self.show_from(None)
    }

    fn show_from(&self, source: Option<&Self>) -> io::Result<()> {
        let _lock = station_access::StationLock::acquire()?;
        let input = input_name()?;
        if input.eq_ignore_ascii_case(&self.name) {
            return Ok(());
        }
        if !input.eq_ignore_ascii_case(DEFAULT)
            && !source.is_some_and(|desktop| input.eq_ignore_ascii_case(&desktop.name))
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        self.protected.switch()
    }

    pub(super) fn attach_frame_thread(&self) -> io::Result<()> {
        // SAFETY: the helper owns this desktop and the calling thread has no windows yet.
        if unsafe { SetThreadDesktop(self.protected.0) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    pub(super) fn return_to_normal(&self) -> io::Result<()> {
        restore_named_input(&self.name, None, || self.normal.switch()).map(|_| ())
    }

    fn restore_to(&self, destination: &Self) -> io::Result<bool> {
        restore_named_input(&self.name, None, || destination.protected.switch())
    }

    fn with_inheritable_app_handle<T>(
        &self,
        allow_hooks: bool,
        launch: impl FnOnce(BorrowedHandle<'_>) -> io::Result<T>,
    ) -> io::Result<T> {
        let name = wide(&self.name);
        let access =
            DESKTOP_READOBJECTS | DESKTOP_WRITEOBJECTS | DESKTOP_CREATEMENU | DESKTOP_CREATEWINDOW;
        let access = if allow_hooks {
            access | DESKTOP_HOOKCONTROL
        } else {
            access
        };
        // SAFETY: this helper owns the named desktop in this Windows session.
        let desktop = DesktopHandle::own(unsafe { OpenDesktopW(name.as_ptr(), 0, 1, access) })?;
        // SAFETY: the desktop handle stays owned until launch returns.
        launch(unsafe { BorrowedHandle::borrow_raw(desktop.0) })
    }
}

fn restore_named_input(
    name: &str,
    alternate: Option<&str>,
    switch: impl FnOnce() -> io::Result<()>,
) -> io::Result<bool> {
    let _lock = station_access::StationLock::acquire()?;
    let input = input_name()?;
    if input.eq_ignore_ascii_case(name)
        || alternate.is_some_and(|name| input.eq_ignore_ascii_case(name))
    {
        switch()?;
        return Ok(true);
    }
    Ok(false)
}

fn approval_desktop_name(ticket: [u8; 16]) -> String {
    format!("{}-approval", protected_desktop_name(ticket))
}

fn restore_input(ticket: [u8; 16], signed_in: bool) -> io::Result<bool> {
    let approval = signed_in.then(|| approval_desktop_name(ticket));
    restore_named_input(&protected_desktop_name(ticket), approval.as_deref(), || {
        DesktopHandle::open(DEFAULT, DESKTOP_SWITCHDESKTOP)?.switch()
    })
}

impl Drop for ProtectedDesktop {
    fn drop(&mut self) {
        let _ = self.return_to_normal();
        // SAFETY: the helper destroys its windows before dropping this owner.
        // Detaching the thread allows CloseDesktop to release the new desktop.
        unsafe { SetThreadDesktop(self.normal.0) };
    }
}

struct DesktopHandle(HDESK);

impl DesktopHandle {
    fn open(name: &str, access: u32) -> io::Result<Self> {
        let name = wide(name);
        // SAFETY: the name is terminated and Windows returns a new handle.
        Self::own(unsafe { OpenDesktopW(name.as_ptr(), 0, 0, access) })
    }

    fn own(handle: HDESK) -> io::Result<Self> {
        if handle.is_null() {
            Err(io::Error::last_os_error())
        } else {
            Ok(Self(handle))
        }
    }

    fn switch(&self) -> io::Result<()> {
        // SAFETY: the helper owns the desktop and has switch access.
        let switched = unsafe {
            SetLastError(0);
            SwitchDesktop(self.0)
        };
        if switched == 0 {
            let error = io::Error::last_os_error();
            return Err(if error.raw_os_error() == Some(0) {
                io::Error::other("SwitchDesktop failed without a Win32 status")
            } else {
                error
            });
        }
        Ok(())
    }
}

impl Drop for DesktopHandle {
    fn drop(&mut self) {
        // SAFETY: each owned handle came from an open or create call.
        unsafe { CloseDesktop(self.0) };
    }
}

fn input_name() -> io::Result<String> {
    // SAFETY: OpenInputDesktop returns a new noninheritable desktop handle.
    let input = DesktopHandle::own(unsafe { OpenInputDesktop(0, 0, DESKTOP_READOBJECTS) })?;
    object_name(input.0)
}

fn object_name(object: HANDLE) -> io::Result<String> {
    let mut name = [0_u16; 256];
    let mut bytes = 0;
    // SAFETY: the object and writable UTF-16 buffer stay live through the query.
    let ok = unsafe {
        GetUserObjectInformationW(
            object,
            UOI_NAME,
            name.as_mut_ptr().cast(),
            size_of_val(&name) as u32,
            &mut bytes,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    let name = name.split(|&unit| unit == 0).next().unwrap_or_default();
    if name.is_empty() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    String::from_utf16(name).map_err(|_| io::ErrorKind::InvalidData.into())
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

fn companion_descriptor(sid: &str, package: Option<&str>) -> io::Result<Descriptor> {
    if !valid_operator_sid(sid) || !package.is_none_or(valid_package_sid) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let package = package
        .map(|sid| format!("(A;;{EDITOR_ACCESS:#010x};;;{sid})"))
        .unwrap_or_default();
    Descriptor::parse(&format!(
        "O:SYD:P(A;;{SYSTEM_ACCESS:#010x};;;SY)(A;;{EDITOR_ACCESS:#010x};;;{sid}){package}S:(ML;;NW;;;LW)"
    ))
}

fn signed_in_descriptor() -> io::Result<Descriptor> {
    Descriptor::parse(&format!(
        "O:SYD:P(A;;{SYSTEM_ACCESS:#010x};;;SY)S:(ML;;NW;;;LW)"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signed_in_desktop_descriptor_grants_access_only_to_system() {
        use std::ptr::null_mut;
        use windows_sys::Win32::Security::{
            ACCESS_ALLOWED_ACE, GetAce, GetSecurityDescriptorDacl, GetSecurityDescriptorOwner,
            IsWellKnownSid, WinLocalSystemSid,
        };

        let descriptor = signed_in_descriptor().unwrap();
        let mut owner = null_mut();
        let mut present = 0;
        let mut acl = null_mut();
        let mut defaulted = 0;
        // SAFETY: the parsed descriptor and all writable outputs remain live.
        unsafe {
            assert_ne!(
                GetSecurityDescriptorOwner(descriptor.as_raw(), &mut owner, &mut defaulted),
                0
            );
            assert_ne!(IsWellKnownSid(owner, WinLocalSystemSid), 0);
            assert_ne!(
                GetSecurityDescriptorDacl(
                    descriptor.as_raw(),
                    &mut present,
                    &mut acl,
                    &mut defaulted
                ),
                0
            );
            assert_ne!(present, 0);
            assert!(!acl.is_null());
            assert_eq!((*acl).AceCount, 1);
            let mut ace = null_mut();
            assert_ne!(GetAce(acl, 0, &mut ace), 0);
            let ace = ace.cast::<ACCESS_ALLOWED_ACE>();
            assert_eq!((*ace).Header.AceType, 0);
            assert_eq!((*ace).Mask, SYSTEM_ACCESS);
            assert_ne!(
                IsWellKnownSid((&raw mut (*ace).SidStart).cast(), WinLocalSystemSid),
                0
            );
        }
    }

    #[test]
    fn desktop_descriptor_accepts_only_a_canonical_account_sid() {
        const PACKAGE: &str = "S-1-15-2-1-2-3-4-5-6-7";
        assert!(companion_descriptor("S-1-5-21-4-5-6-7", Some(PACKAGE)).is_ok());
        assert!(companion_descriptor("S-1-5-21-4-5-6-7", None).is_ok());
        assert!(companion_descriptor("S-1-5-21-4-5-6-7", Some("S-1-15-2-1")).is_err());
        for sid in [
            "SY",
            "BA",
            "AU",
            "S-1-5-5-0-5",
            "S-1-5-5-0-4294967296",
            "S-1-5-21-4-5-6-7)(A;;GA;;;AU)",
        ] {
            assert!(companion_descriptor(sid, Some(PACKAGE)).is_err());
        }
        assert_eq!(
            protected_desktop_name([1; 16]),
            "Mexasafe-01010101010101010101010101010101"
        );
    }
}
