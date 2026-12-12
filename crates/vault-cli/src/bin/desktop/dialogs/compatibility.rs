use std::{
    num::NonZeroU32,
    ptr::{null, null_mut},
};

use vault_protocol::windows::MIN_SECURITY_KEY_API_VERSION;
use windows_sys::{
    Wdk::System::SystemServices::RtlGetVersion,
    Win32::{
        Foundation::{ERROR_SUCCESS, HWND, LPARAM, WPARAM},
        System::{
            LibraryLoader::GetModuleHandleW,
            Registry::{HKEY_LOCAL_MACHINE, RRF_RT_REG_DWORD, RegGetValueW},
            SystemInformation::OSVERSIONINFOW,
            SystemServices::{SS_CENTER, SS_CENTERIMAGE, SS_OWNERDRAW},
        },
        UI::{Controls::DRAWITEMSTRUCT, WindowsAndMessaging::*},
    },
    core::w,
};

use super::super::appearance;
use super::{EntryDialogTemplate, build_controls, show_backup_recovery, task_dialog};

const DETAILS: i32 = 101;
const RECOVERY: i32 = 102;
const COMBINATIONS: i32 = 103;
const HEADING: i32 = 104;
const ICON: i32 = 105;
const WARNING: i32 = 106;
const COMBINATION_EVIDENCE: &str =
    include_str!("../../../../../../docs/windows-security-key-combinations.txt");

#[derive(Clone, Copy)]
struct WindowsBuild {
    base: NonZeroU32,
    revision: Option<u32>,
}

fn windows_build() -> Option<WindowsBuild> {
    let mut version = OSVERSIONINFOW {
        dwOSVersionInfoSize: size_of::<OSVERSIONINFOW>() as u32,
        ..Default::default()
    };
    // SAFETY: Windows receives a writable, correctly sized OS version structure.
    if unsafe { RtlGetVersion(&mut version) } != 0 {
        return None;
    }
    let base = NonZeroU32::new(version.dwBuildNumber)?;
    let mut value = 0u32;
    let mut length = size_of::<u32>() as u32;
    // SAFETY: The key and value names are terminated and the output fits one DWORD.
    let result = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            w!("SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion"),
            w!("UBR"),
            RRF_RT_REG_DWORD,
            null_mut(),
            (&raw mut value).cast(),
            &mut length,
        )
    };
    let revision =
        (result == ERROR_SUCCESS && length as usize == size_of::<u32>()).then_some(value);
    Some(WindowsBuild { base, revision })
}

fn compatibility_details(reported: u32, build: Option<WindowsBuild>) -> String {
    let build = match build {
        Some(WindowsBuild {
            base,
            revision: Some(revision),
        }) => format!("{base}.{revision}"),
        Some(WindowsBuild {
            base,
            revision: None,
        }) => base.to_string(),
        None => "Unavailable".to_owned(),
    };
    format!(
        "Windows build  {build}\nReported WebAuthn API  {reported}\nRequired WebAuthn API  {MIN_SECURITY_KEY_API_VERSION} or later\n\nThis check measures Windows API support. A security key that is set up still needs fresh verification on a compatible setup."
    )
}

pub(crate) fn show_key_compatibility(window: HWND, reported: u32) {
    let local_build = windows_build();
    loop {
        match show_compatibility_notice(window) {
            DETAILS => {
                let _ = task_dialog(
                    window,
                    w!("Mexasafe · Security-key compatibility"),
                    w!("Security-key compatibility"),
                    &compatibility_details(reported, local_build),
                    &[],
                    true,
                );
            }
            RECOVERY => show_backup_recovery(window),
            COMBINATIONS => {
                let _ = task_dialog(
                    window,
                    w!("Mexasafe · Windows and security-key combinations"),
                    w!("Windows and security-key combinations"),
                    COMBINATION_EVIDENCE,
                    &[],
                    true,
                );
            }
            _ => return,
        }
    }
}

fn show_compatibility_notice(window: HWND) -> i32 {
    let template = EntryDialogTemplate::new(374, 189);
    // SAFETY: The aligned template lives until the native dialog closes.
    unsafe {
        DialogBoxIndirectParamW(
            GetModuleHandleW(null()),
            &raw const template.dialog,
            window,
            Some(compatibility_dialog),
            0,
        ) as i32
    }
}

unsafe extern "system" fn compatibility_dialog(
    window: HWND,
    message: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> isize {
    // SAFETY: The controls belong to the modal dialog. Native drawing parameters are used
    // only during the synchronous callback that supplies them.
    unsafe {
        match message {
            WM_INITDIALOG => {
                SetWindowTextW(window, w!("Mexasafe · Security-key compatibility"));
                let controls = [
                    (w!("STATIC"), w!(""), SS_OWNERDRAW, ICON, [161, 9, 52, 40]),
                    (
                        w!("STATIC"),
                        w!("Windows security-key support unavailable"),
                        SS_CENTER,
                        HEADING,
                        [13, 55, 348, 25],
                    ),
                    (
                        w!("STATIC"),
                        w!("Required security-key support could not be verified."),
                        SS_CENTER | SS_CENTERIMAGE,
                        WARNING,
                        [13, 85, 348, 21],
                    ),
                    (
                        w!("STATIC"),
                        w!("Use a compatible Windows setup for fresh verification."),
                        SS_CENTER,
                        0,
                        [13, 111, 348, 15],
                    ),
                    (
                        w!("BUTTON"),
                        w!("View compatibility details"),
                        WS_TABSTOP | BS_OWNERDRAW as u32,
                        DETAILS,
                        [56, 133, 142, 19],
                    ),
                    (
                        w!("BUTTON"),
                        w!("Recovery options"),
                        WS_TABSTOP,
                        RECOVERY,
                        [207, 133, 111, 19],
                    ),
                    (
                        w!("BUTTON"),
                        w!("Windows and security-key combinations"),
                        WS_TABSTOP,
                        COMBINATIONS,
                        [56, 161, 178, 17],
                    ),
                    (
                        w!("BUTTON"),
                        w!("Close"),
                        WS_TABSTOP,
                        IDCANCEL,
                        [250, 161, 68, 17],
                    ),
                ];
                if !build_controls(window, &controls) {
                    EndDialog(window, -1);
                    return 1;
                }
                SendMessageW(
                    GetDlgItem(window, HEADING),
                    WM_SETFONT,
                    appearance::font(true, false) as WPARAM,
                    0,
                );
                SendMessageW(
                    GetDlgItem(window, WARNING),
                    WM_SETFONT,
                    appearance::font(false, false) as WPARAM,
                    0,
                );
                1
            }
            WM_CTLCOLORSTATIC if GetDlgCtrlID(lparam as HWND) == WARNING => {
                appearance::warning_control_color(wparam)
            }
            WM_CTLCOLORDLG | WM_CTLCOLORSTATIC => appearance::control_color(wparam),
            WM_DRAWITEM if wparam == ICON as usize => {
                let draw = &*(lparam as *const DRAWITEMSTRUCT);
                appearance::paint_warning_icon(draw.hDC, draw.rcItem);
                1
            }
            WM_DRAWITEM => appearance::draw_button(lparam),
            WM_CLOSE => {
                EndDialog(window, IDCANCEL as isize);
                1
            }
            WM_COMMAND => match wparam as u16 as i32 {
                action @ (DETAILS | RECOVERY | COMBINATIONS | IDCANCEL) => {
                    EndDialog(window, action as isize);
                    1
                }
                _ => 0,
            },
            _ => 0,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_probe_reports_the_local_build() {
        let build = windows_build().expect("Windows did not return its running build");
        let details = compatibility_details(MIN_SECURITY_KEY_API_VERSION - 1, Some(build));
        assert!(details.contains(&format!("Windows build  {}", build.base)));
        assert!(details.contains(&format!(
            "Required WebAuthn API  {MIN_SECURITY_KEY_API_VERSION}"
        )));
        assert!(compatibility_details(0, None).contains("Windows build  Unavailable"));
    }

    #[test]
    #[ignore = "interactive Windows compatibility fixture"]
    fn compatibility_actions_fixture() {
        appearance::initialize();
        show_key_compatibility(null_mut(), MIN_SECURITY_KEY_API_VERSION - 1);
        appearance::release();
    }
}
