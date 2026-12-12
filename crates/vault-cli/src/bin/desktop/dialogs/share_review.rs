use std::ptr::null;

use vault_protocol::{
    RequestId,
    broker::{Mode, share::Invitation},
};
use windows_sys::{
    Win32::{
        Foundation::{HWND, LPARAM, WPARAM},
        System::{
            LibraryLoader::GetModuleHandleW,
            SystemServices::{SS_CENTER, SS_ETCHEDFRAME, SS_ETCHEDHORZ, SS_ICON, SS_NOPREFIX},
        },
        UI::{
            Controls::{BST_CHECKED, BST_UNCHECKED},
            WindowsAndMessaging::*,
        },
    },
    core::w,
};

use super::super::appearance;
use super::{EntryDialogTemplate, build_controls};

const HEADING: i32 = 101;
const VIEW: i32 = 102;
const EDIT: i32 = 103;
const CONFIRM: i32 = 104;
const GRANT_VIEW: i32 = 105;
const GRANT_EDIT: i32 = 106;
const REVOKE: i32 = 107;
const REVIEW_REVOKE: i32 = 110;
const REVOCATION_ICON: i32 = 111;
const REVOCATION_SUMMARY: i32 = 112;

#[derive(Clone, Copy)]
enum Review {
    Grant(Invitation),
    Revoke(Invitation),
    Shared(Invitation, RequestId),
    AccessRevoked { discarded: bool },
}

pub(crate) fn review_share_grant(
    owner: HWND,
    scope: Invitation,
) -> Result<Option<Mode>, &'static str> {
    Ok(match show_review(owner, Review::Grant(scope))? {
        GRANT_VIEW => Some(Mode::View),
        GRANT_EDIT => Some(Mode::Edit),
        _ => None,
    })
}

pub(crate) fn review_share_revocation(
    owner: HWND,
    scope: Invitation,
) -> Result<bool, &'static str> {
    Ok(show_review(owner, Review::Revoke(scope))? == REVOKE)
}

pub(crate) fn review_confirmed_share(
    owner: HWND,
    scope: Invitation,
    ticket: RequestId,
) -> Result<bool, &'static str> {
    Ok(show_review(owner, Review::Shared(scope, ticket))? == REVIEW_REVOKE)
}

pub(super) fn show_access_revoked(owner: HWND, discarded: bool) -> Result<(), &'static str> {
    show_review(owner, Review::AccessRevoked { discarded }).map(|_| ())
}

fn show_review(owner: HWND, review: Review) -> Result<i32, &'static str> {
    let template = EntryDialogTemplate::new(
        384,
        if matches!(review, Review::Grant(_)) {
            245
        } else {
            187
        },
    );
    // SAFETY: The aligned template and review stay live for the native dialog.
    let result = unsafe {
        DialogBoxIndirectParamW(
            GetModuleHandleW(null()),
            &raw const template.dialog,
            owner,
            Some(dialog_proc),
            (&raw const review) as LPARAM,
        )
    } as i32;
    if result == -1 {
        Err("Could not display the sharing review.")
    } else {
        Ok(result)
    }
}

fn build_review(window: HWND, review: Review) -> bool {
    let grant = matches!(review, Review::Grant(_));
    let (scope, heading) = match review {
        Review::Grant(scope) => (scope, w!("Grant access")),
        Review::Revoke(scope) => (scope, w!("Revoke access?")),
        Review::Shared(scope, _) => (scope, w!("Shared access")),
        Review::AccessRevoked { discarded } => {
            return build_access_revoked(window, discarded);
        }
    };
    let id_text = |id| {
        format!("{:032x}", u128::from_be_bytes(id))
            .encode_utf16()
            .chain([0])
            .collect::<Vec<_>>()
    };
    let recipient = id_text(scope.recipient);
    let vault = id_text(scope.vault.0);
    let file = id_text(scope.resource.0);
    let ticket = match review {
        Review::Shared(_, ticket) => id_text(ticket.0),
        _ => Vec::new(),
    };
    let label = |text, y| (w!("STATIC"), text, SS_NOPREFIX, 0, [14, y, 65, 12]);
    let value = |text, y| (w!("STATIC"), text, SS_NOPREFIX, 0, [87, y, 282, 12]);
    let divider = |y| (w!("STATIC"), w!(""), SS_ETCHEDHORZ, 0, [14, y, 356, 1]);
    let mut controls = vec![
        (
            w!("STATIC"),
            heading,
            SS_NOPREFIX,
            HEADING,
            [14, 9, 225, 25],
        ),
        (
            w!("STATIC"),
            w!("Local sharing"),
            SS_NOPREFIX,
            0,
            [245, 17, 126, 13],
        ),
        label(w!("Recipient ID"), 41),
        value(recipient.as_ptr(), 41),
        divider(54),
        label(w!("Vault ID"), 56),
        value(vault.as_ptr(), 56),
        divider(69),
        label(w!("File ID"), 71),
        value(file.as_ptr(), 71),
    ];
    if grant {
        controls.extend([
            (w!("STATIC"), w!("Access for this invitation"), SS_NOPREFIX, 0, [14, 91, 356, 13]),
            (w!("STATIC"), w!(""), SS_ETCHEDFRAME, 0, [14, 104, 356, 74]),
            (w!("BUTTON"), w!("View"), BS_AUTOCHECKBOX as u32 | WS_DISABLED, VIEW, [22, 108, 138, 16]),
            (w!("BUTTON"), w!("Edit"), BS_AUTOCHECKBOX as u32 | WS_TABSTOP, EDIT, [22, 125, 138, 16]),
            (w!("BUTTON"), w!("Export"), BS_AUTOCHECKBOX as u32 | WS_DISABLED, 108, [22, 142, 138, 16]),
            (w!("BUTTON"), w!("Delete"), BS_AUTOCHECKBOX as u32 | WS_DISABLED, 109, [22, 159, 138, 16]),
            (w!("STATIC"), w!("The recipient needs their own security key set up in Mexasafe. Both participants verify after the recipient joins."), SS_NOPREFIX, 0, [14, 186, 356, 17]),
            (w!("BUTTON"), w!("Cancel"), WS_TABSTOP, IDCANCEL, [14, 214, 72, 20]),
            (w!("BUTTON"), w!("Create invitation"), WS_TABSTOP | BS_OWNERDRAW as u32, CONFIRM, [234, 212, 136, 23]),
        ]);
    } else {
        let shared = matches!(review, Review::Shared(..));
        controls.extend([
            label(w!("Access"), 86),
            value(
                if scope.mode == Mode::Edit {
                    w!("View and edit")
                } else {
                    w!("View only")
                },
                86,
            ),
            (
                w!("STATIC"),
                if shared {
                    w!("Grant confirmed. The recipient can request a protected open.")
                } else {
                    w!("Ends sessions for this grant and blocks new access under it.")
                },
                SS_NOPREFIX,
                0,
                [14, 105, 356, 13],
            ),
            (
                w!("STATIC"),
                w!("Previously exported copies remain outside vault protection."),
                SS_NOPREFIX,
                0,
                [14, 133, 356, 13],
            ),
            (
                w!("BUTTON"),
                if shared { w!("Close") } else { w!("Cancel") },
                WS_TABSTOP,
                IDCANCEL,
                [14, 153, 72, 20],
            ),
            (
                w!("BUTTON"),
                if shared {
                    w!("Revoke access…")
                } else {
                    w!("Verify and revoke")
                },
                WS_TABSTOP | BS_OWNERDRAW as u32,
                if shared { REVIEW_REVOKE } else { CONFIRM },
                [234, 151, 136, 23],
            ),
        ]);
        if shared {
            controls.extend([label(w!("Sharing code"), 119), value(ticket.as_ptr(), 119)]);
        }
    }
    build_controls(window, &controls)
}

fn build_access_revoked(window: HWND, discarded: bool) -> bool {
    let outcome = if discarded {
        w!("This session ended. Unsaved changes were discarded.")
    } else {
        w!("This session ended.")
    };
    if !build_controls(
        window,
        &[
            (
                w!("STATIC"),
                w!("Access unavailable"),
                SS_NOPREFIX,
                HEADING,
                [14, 9, 356, 25],
            ),
            (w!("STATIC"), w!(""), SS_ETCHEDFRAME, 0, [14, 42, 356, 96]),
            (
                w!("STATIC"),
                w!(""),
                SS_ICON,
                REVOCATION_ICON,
                [184, 53, 16, 16],
            ),
            (
                w!("STATIC"),
                w!("The vault owner revoked access to this file."),
                SS_CENTER,
                REVOCATION_SUMMARY,
                [20, 89, 344, 17],
            ),
            (w!("STATIC"), outcome, SS_CENTER, 0, [20, 111, 344, 15]),
            (
                w!("STATIC"),
                w!("Contact the vault owner to request access again."),
                SS_NOPREFIX,
                0,
                [14, 155, 256, 13],
            ),
            (
                w!("BUTTON"),
                w!("Close"),
                WS_TABSTOP | BS_OWNERDRAW as u32,
                IDCANCEL,
                [274, 150, 96, 23],
            ),
        ],
    ) {
        return false;
    }
    // SAFETY: The controls belong to the live dialog. The system icon is shared.
    unsafe {
        SendMessageW(
            GetDlgItem(window, REVOCATION_ICON),
            STM_SETICON,
            LoadIconW(std::ptr::null_mut(), IDI_ERROR) as WPARAM,
            0,
        );
        SendMessageW(
            GetDlgItem(window, REVOCATION_SUMMARY),
            WM_SETFONT,
            appearance::emphasis_font() as WPARAM,
            0,
        );
    }
    true
}

unsafe extern "system" fn dialog_proc(
    window: HWND,
    message: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> isize {
    // SAFETY: Win32 supplies the live dialog and data for the current message.
    unsafe {
        match message {
            WM_INITDIALOG => {
                let review = *(lparam as *const Review);
                SetWindowTextW(
                    window,
                    if matches!(review, Review::AccessRevoked { .. }) {
                        w!("Mexasafe")
                    } else {
                        w!("Mexasafe · Local sharing")
                    },
                );
                let grant = matches!(review, Review::Grant(_));
                SetWindowLongPtrW(window, GWLP_USERDATA, isize::from(grant));
                if !build_review(window, review) {
                    EndDialog(window, -1);
                    return 1;
                }
                SendMessageW(
                    GetDlgItem(window, HEADING),
                    WM_SETFONT,
                    appearance::font(true, false) as WPARAM,
                    0,
                );
                if grant {
                    SendMessageW(
                        GetDlgItem(window, VIEW),
                        BM_SETCHECK,
                        BST_CHECKED as WPARAM,
                        0,
                    );
                    SendMessageW(
                        GetDlgItem(window, EDIT),
                        BM_SETCHECK,
                        BST_UNCHECKED as WPARAM,
                        0,
                    );
                }
                1
            }
            WM_CTLCOLORDLG | WM_CTLCOLORSTATIC => appearance::control_color(wparam),
            WM_DRAWITEM => appearance::draw_button(lparam),
            WM_CLOSE => {
                EndDialog(window, IDCANCEL as isize);
                1
            }
            WM_COMMAND => match wparam as u16 as i32 {
                action @ (IDCANCEL | REVIEW_REVOKE) => {
                    EndDialog(window, action as isize);
                    1
                }
                CONFIRM => {
                    let result = if GetWindowLongPtrW(window, GWLP_USERDATA) == 0 {
                        REVOKE
                    } else if SendMessageW(GetDlgItem(window, EDIT), BM_GETCHECK, 0, 0)
                        == BST_CHECKED as isize
                    {
                        GRANT_EDIT
                    } else {
                        GRANT_VIEW
                    };
                    EndDialog(window, result as isize);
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
    use vault_protocol::{ResourceId, VaultId};

    #[test]
    #[ignore = "interactive Windows local sharing review fixture"]
    fn share_review_fixture() {
        appearance::initialize();
        let scope = Invitation {
            vault: VaultId([1; 16]),
            resource: ResourceId([2; 16]),
            recipient: [3; 16],
            mode: Mode::View,
        };
        assert_eq!(review_share_grant(null_mut(), scope), Ok(Some(Mode::View)));
        assert_eq!(review_share_grant(null_mut(), scope), Ok(Some(Mode::Edit)));
        assert_eq!(
            review_confirmed_share(null_mut(), scope, RequestId([4; 16])),
            Ok(true)
        );
        assert_eq!(review_share_revocation(null_mut(), scope), Ok(false));
        assert_eq!(
            review_share_revocation(
                null_mut(),
                Invitation {
                    mode: Mode::Edit,
                    ..scope
                }
            ),
            Ok(true)
        );
        appearance::release();
    }
}
