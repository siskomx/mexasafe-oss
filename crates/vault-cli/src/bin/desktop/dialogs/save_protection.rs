use std::ptr::null;

use vault_protocol::broker::OpenState;
use windows_sys::{
    Win32::{
        Foundation::{HWND, LPARAM, WPARAM},
        System::{LibraryLoader::GetModuleHandleW, SystemServices::SS_NOPREFIX},
        UI::{Input::KeyboardAndMouse::EnableWindow, WindowsAndMessaging::*},
    },
    core::w,
};

use super::super::appearance;
use super::{EntryDialogTemplate, build_controls, copy_public_text};

const RETRY: i32 = 101;
const COPY_DIAGNOSTIC: i32 = 102;
const HEADING: i32 = 103;
const RETRY_STATUS: i32 = 104;
const COPY_STATUS: i32 = 105;
const PRESERVED: i32 = 106;
const REASON: i32 = 107;
const DIAGNOSTIC: &str = "MEX-SAVE-01";

struct Review<'a> {
    observe: &'a dyn Fn() -> Option<OpenState>,
    copy_public_id: bool,
}

pub(crate) fn show_save_protection(
    window: HWND,
    copy_public_id: bool,
    observe: impl Fn() -> Option<OpenState>,
) {
    let review = Review {
        observe: &observe,
        copy_public_id,
    };
    let template = EntryDialogTemplate::new(382, 171);
    // SAFETY: The template and callbacks remain live until the native dialog closes.
    unsafe {
        DialogBoxIndirectParamW(
            GetModuleHandleW(null()),
            &raw const template.dialog,
            window,
            Some(save_dialog),
            std::ptr::from_ref(&review).addr() as LPARAM,
        );
    }
}

unsafe extern "system" fn save_dialog(
    window: HWND,
    message: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> isize {
    // SAFETY: Win32 supplies the live dialog and its user data. The caller owns Review for
    // the full lifetime of the modal window.
    unsafe {
        match message {
            WM_INITDIALOG => {
                SetWindowLongPtrW(window, GWLP_USERDATA, lparam);
                let review = &*(lparam as *const Review<'_>);
                if !build(window, review.copy_public_id) {
                    EndDialog(window, -1);
                }
                1
            }
            WM_CTLCOLORDLG | WM_CTLCOLORSTATIC => appearance::control_color(wparam),
            WM_DRAWITEM => appearance::draw_button(lparam),
            WM_CLOSE => {
                EndDialog(window, IDCANCEL as isize);
                1
            }
            WM_COMMAND => {
                let review = GetWindowLongPtrW(window, GWLP_USERDATA) as *const Review<'_>;
                let Some(review) = review.as_ref() else {
                    return 0;
                };
                match wparam as u16 as i32 {
                    RETRY => {
                        let state = (review.observe)();
                        let result = retry_guidance(state);
                        let result: Vec<_> = result.encode_utf16().chain([0]).collect();
                        SetDlgItemTextW(window, RETRY_STATUS, result.as_ptr());
                        if state.is_some_and(retry_ended) {
                            EnableWindow(GetDlgItem(window, RETRY), 0);
                        }
                        1
                    }
                    COPY_DIAGNOSTIC if review.copy_public_id => {
                        let copied = copy_public_text(window, DIAGNOSTIC);
                        SetDlgItemTextW(
                            window,
                            COPY_STATUS,
                            if copied {
                                w!("Diagnostic ID copied.")
                            } else {
                                w!("Could not copy the diagnostic ID.")
                            },
                        );
                        1
                    }
                    IDCANCEL => {
                        EndDialog(window, IDCANCEL as isize);
                        1
                    }
                    _ => 0,
                }
            }
            _ => 0,
        }
    }
}

fn retry_guidance(state: Option<OpenState>) -> &'static str {
    match state {
        Some(OpenState::SaveBlockedByProtection) => {
            "The protected session is active. Once Windows security clears the block, use Save in the approved app."
        }
        Some(OpenState::Active | OpenState::SaveBusy) => {
            "The protected session is active. Use Save in the approved app when it is ready."
        }
        Some(OpenState::SavePaused) => {
            "Storage needs attention before you can save. Check the vault storage status."
        }
        Some(OpenState::Reverifying) => {
            "Complete security-key verification before retrying Save in the approved app."
        }
        Some(OpenState::SaveUnconfirmed) => {
            "The latest save is unconfirmed. Reopen the file to check the vault version."
        }
        Some(state) if retry_ended(state) => {
            "This session has ended. Reopen the file with fresh approval."
        }
        _ => "Save readiness is unconfirmed. Check the protected session status.",
    }
}

fn retry_ended(state: OpenState) -> bool {
    state.is_terminal() || state == OpenState::Revoking
}

fn build(window: HWND, copy_public_id: bool) -> bool {
    let diagnostic: Vec<_> = format!("Diagnostic ID {DIAGNOSTIC}")
        .encode_utf16()
        .chain([0])
        .collect();
    let controls = [
        (
            w!("STATIC"),
            w!("Endpoint protection paused this save"),
            0,
            HEADING,
            [15, 10, 352, 26],
        ),
        (
            w!("STATIC"),
            w!("The blocked save left the vault version unchanged."),
            0,
            PRESERVED,
            [15, 43, 352, 15],
        ),
        (
            w!("STATIC"),
            w!("Windows security blocked the write."),
            0,
            REASON,
            [15, 62, 352, 15],
        ),
        (
            w!("BUTTON"),
            w!("Retry in approved app"),
            WS_TABSTOP | BS_OWNERDRAW as u32,
            RETRY,
            [15, 84, 128, 22],
        ),
        (
            w!("BUTTON"),
            w!("Copy diagnostic ID"),
            WS_TABSTOP,
            COPY_DIAGNOSTIC,
            [151, 84, 110, 22],
        ),
        (
            w!("BUTTON"),
            w!("Close"),
            WS_TABSTOP,
            IDCANCEL,
            [297, 84, 70, 22],
        ),
        (
            w!("STATIC"),
            w!("Check whether the protected session can accept another save."),
            0,
            RETRY_STATUS,
            [15, 115, 352, 27],
        ),
        (
            w!("STATIC"),
            diagnostic.as_ptr(),
            SS_NOPREFIX,
            0,
            [15, 147, 144, 15],
        ),
        (w!("STATIC"), w!(""), 0, COPY_STATUS, [164, 147, 203, 15]),
    ];
    if !build_controls(window, &controls) {
        return false;
    }
    // SAFETY: These controls belong to the live native dialog.
    unsafe {
        SetWindowTextW(window, w!("Mexasafe · Save blocked"));
        SendMessageW(
            GetDlgItem(window, HEADING),
            WM_SETFONT,
            appearance::font(true, false) as WPARAM,
            0,
        );
        for id in [PRESERVED, REASON, RETRY_STATUS] {
            SendMessageW(
                GetDlgItem(window, id),
                WM_SETFONT,
                appearance::font(false, id == PRESERVED) as WPARAM,
                0,
            );
        }
        if !copy_public_id {
            ShowWindow(GetDlgItem(window, COPY_DIAGNOSTIC), SW_HIDE);
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use std::{cell::Cell, ptr::null_mut};

    use super::*;

    #[test]
    fn retry_guidance_follows_observed_authority() {
        assert!(
            retry_guidance(Some(OpenState::SaveBlockedByProtection)).contains("clears the block")
        );
        assert!(
            retry_guidance(Some(OpenState::Reverifying))
                .contains("Complete security-key verification")
        );
        assert!(retry_guidance(Some(OpenState::KeyRemoved)).contains("fresh approval"));
        assert!(retry_guidance(None).contains("unconfirmed"));
    }

    #[test]
    #[ignore = "interactive Windows save protection fixture"]
    fn save_options_fixture() {
        let checks = Cell::new(0);
        appearance::initialize();
        for (copy_id, state) in [
            (true, OpenState::SaveBlockedByProtection),
            (false, OpenState::KeyRemoved),
        ] {
            show_save_protection(null_mut(), copy_id, || {
                checks.set(checks.get() + 1);
                Some(state)
            });
        }
        appearance::release();
        assert_eq!(checks.get(), 2);
    }
}
