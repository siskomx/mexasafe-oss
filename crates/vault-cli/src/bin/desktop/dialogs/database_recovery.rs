use std::ptr::null;

use vault_protocol::VaultId;
use windows_sys::{
    Win32::{
        Foundation::{HWND, LPARAM, WPARAM},
        System::{
            LibraryLoader::GetModuleHandleW,
            SystemServices::{SS_ETCHEDHORZ, SS_NOPREFIX},
        },
        UI::WindowsAndMessaging::*,
    },
    core::w,
};

use super::super::appearance;
use super::{EntryDialogTemplate, activity_time, build_controls, task_dialog};

const TITLE: i32 = 101;
const VERIFICATION: i32 = 102;
const REVIEW: i32 = 103;
const REFRESH: i32 = 104;

#[derive(Debug, Eq, PartialEq)]
pub(crate) enum DatabaseRecoveryAction {
    Close,
    Refresh,
}

struct RecoveryPage {
    vault: VaultId,
    verification: Result<Option<u64>, &'static str>,
}

pub(crate) fn show_database_recovery(
    owner: HWND,
    vault: VaultId,
    verification: Result<Option<u64>, &'static str>,
) -> Result<DatabaseRecoveryAction, &'static str> {
    let page = RecoveryPage {
        vault,
        verification,
    };
    let template = EntryDialogTemplate::new(384, 211);
    // SAFETY: The template and page remain live throughout the modal call.
    let result = unsafe {
        DialogBoxIndirectParamW(
            GetModuleHandleW(null()),
            &raw const template.dialog,
            owner,
            Some(dialog_proc),
            (&raw const page) as LPARAM,
        )
    } as i32;
    match result {
        REFRESH => Ok(DatabaseRecoveryAction::Refresh),
        IDCANCEL => Ok(DatabaseRecoveryAction::Close),
        _ => Err("Could not display database recovery."),
    }
}

fn build_page(window: HWND, page: &RecoveryPage) -> bool {
    let wide = |text: &str| text.encode_utf16().chain([0]).collect::<Vec<_>>();
    let vault = wide(&format!("{:032x}", u128::from_be_bytes(page.vault.0)));
    let verification = wide(&match page.verification {
        Ok(Some(seconds)) => activity_time(seconds)
            .map(|time| format!("Vault backup verified at {time} (UTC)."))
            .unwrap_or_else(|| "Vault backup verified. Verification time unavailable.".into()),
        Ok(None) => "No recent backup verification recorded for this account.".into(),
        Err(reason) => reason.into(),
    });
    let line = |text, x, y, width| (w!("STATIC"), text, SS_NOPREFIX, 0, [x, y, width, 13]);
    let divider = |y| (w!("STATIC"), w!(""), SS_ETCHEDHORZ, 0, [14, y, 356, 1]);
    build_controls(
        window,
        &[
            (
                w!("STATIC"),
                w!("Database recovery"),
                SS_NOPREFIX,
                TITLE,
                [14, 9, 356, 25],
            ),
            line(w!("Vault ID"), 14, 41, 90),
            line(vault.as_ptr(), 130, 41, 240),
            divider(56),
            line(w!("Recovery source"), 14, 62, 105),
            line(w!("Encrypted vault backup"), 130, 62, 240),
            divider(77),
            (
                w!("STATIC"),
                verification.as_ptr(),
                SS_NOPREFIX,
                VERIFICATION,
                [14, 85, 356, 23],
            ),
            line(
                w!("A separate recovery authorization is required."),
                14,
                116,
                356,
            ),
            (
                w!("STATIC"),
                w!(
                    "SQLite recovery restores a verified vault snapshot. Point-in-time recovery requires a supported server adapter."
                ),
                SS_NOPREFIX,
                0,
                [14, 138, 356, 29],
            ),
            (
                w!("BUTTON"),
                w!("Close"),
                WS_TABSTOP,
                IDCANCEL,
                [14, 176, 71, 19],
            ),
            (
                w!("BUTTON"),
                w!("Refresh"),
                WS_TABSTOP,
                REFRESH,
                [93, 176, 71, 19],
            ),
            (
                w!("BUTTON"),
                w!("Review recovery steps"),
                WS_TABSTOP | BS_OWNERDRAW as u32,
                REVIEW,
                [213, 174, 157, 23],
            ),
        ],
    )
}

unsafe extern "system" fn dialog_proc(
    window: HWND,
    message: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> isize {
    // SAFETY: Win32 supplies the live dialog and the message-specific arguments.
    unsafe {
        match message {
            WM_INITDIALOG => {
                let page = &*(lparam as *const RecoveryPage);
                SetWindowTextW(window, w!("Mexasafe · Database recovery"));
                if !build_page(window, page) {
                    EndDialog(window, -1);
                    return 1;
                }
                SetWindowLongPtrW(
                    window,
                    GWLP_USERDATA,
                    isize::from(matches!(page.verification, Ok(Some(_)))),
                );
                SendMessageW(
                    GetDlgItem(window, TITLE),
                    WM_SETFONT,
                    appearance::font(true, false) as WPARAM,
                    0,
                );
                SendMessageW(
                    GetDlgItem(window, VERIFICATION),
                    WM_SETFONT,
                    appearance::emphasis_font() as WPARAM,
                    0,
                );
                1
            }
            WM_CTLCOLORSTATIC if GetDlgCtrlID(lparam as HWND) == VERIFICATION => {
                if GetWindowLongPtrW(window, GWLP_USERDATA) != 0 {
                    appearance::highlight_control_color(wparam)
                } else {
                    appearance::warning_control_color(wparam)
                }
            }
            WM_CTLCOLORSTATIC | WM_CTLCOLORDLG => appearance::control_color(wparam),
            WM_DRAWITEM => appearance::draw_button(lparam),
            WM_CLOSE => {
                EndDialog(window, IDCANCEL as isize);
                1
            }
            WM_COMMAND => match wparam as u16 as i32 {
                action @ (IDCANCEL | REFRESH) => {
                    EndDialog(window, action as isize);
                    1
                }
                REVIEW => {
                    let _ = task_dialog(
                        window,
                        w!("Mexasafe · Database recovery"),
                        w!("Recover a SQLite vault snapshot"),
                        "An authorized recovery operator verifies the encrypted backup against the separately stored checkpoint and reviews access changes since it was made.\n\nUse installed vault maintenance on a clean PC to stage and verify the restore in a new location. Review recovery roles and grants before promoting the staged vault.\n\nReopen a database through Mexasafe with fresh hardware approval after recovery.",
                        &[],
                        true,
                    );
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
    use std::ptr::null_mut;

    #[test]
    #[ignore = "interactive Windows database recovery fixture"]
    fn database_recovery_fixture() {
        appearance::initialize();
        let vault = VaultId([1; 16]);
        assert_eq!(
            show_database_recovery(null_mut(), vault, Ok(Some(1_700_000_000))),
            Ok(DatabaseRecoveryAction::Refresh)
        );
        assert_eq!(
            show_database_recovery(null_mut(), vault, Ok(None)),
            Ok(DatabaseRecoveryAction::Close)
        );
        appearance::release();
    }
}
