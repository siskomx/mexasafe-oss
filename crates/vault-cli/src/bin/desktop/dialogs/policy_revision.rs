use std::{fmt::Write, ptr::null};

use vault_protocol::{VaultId, broker::domain_review::Revision};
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
use super::{EntryDialogTemplate, build_controls};

const TITLE: i32 = 101;
const ROLES: i32 = 102;

#[derive(Debug, Eq, PartialEq)]
pub(crate) enum PolicyRevisionAction {
    Close,
    Roles,
}

struct Page {
    vault: VaultId,
    revision: Result<Revision, &'static str>,
}

pub(crate) fn show_policy_revision(
    owner: HWND,
    vault: VaultId,
    revision: Result<Revision, &'static str>,
) -> Result<PolicyRevisionAction, &'static str> {
    let template = EntryDialogTemplate::new(408, 199);
    let page = Page { vault, revision };
    // SAFETY: The template and dialog data outlive the synchronous modal call.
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
        IDCANCEL => Ok(PolicyRevisionAction::Close),
        ROLES if revision.is_ok() => Ok(PolicyRevisionAction::Roles),
        _ => Err("Could not display the policy revision."),
    }
}

fn build_page(window: HWND, page: &Page) -> bool {
    let wide = |text: &str| text.encode_utf16().chain([0]).collect::<Vec<_>>();
    let vault = wide(&format!("{:032x}", u128::from_be_bytes(page.vault.0)));
    let mut controls = vec![
        (
            w!("STATIC"),
            w!("Policy revision"),
            SS_NOPREFIX,
            TITLE,
            [14, 9, 380, 25],
        ),
        (
            w!("STATIC"),
            w!("Vault ID"),
            SS_NOPREFIX,
            0,
            [14, 39, 74, 13],
        ),
        (
            w!("STATIC"),
            vault.as_ptr(),
            SS_NOPREFIX,
            0,
            [103, 39, 290, 13],
        ),
        (w!("STATIC"), w!(""), SS_ETCHEDHORZ, 0, [14, 55, 380, 1]),
        (
            w!("BUTTON"),
            w!("Close"),
            WS_TABSTOP,
            IDCANCEL,
            [14, 170, 66, 19],
        ),
    ];
    let Ok(revision) = page.revision else {
        let reason = wide(page.revision.unwrap_err());
        controls.push((
            w!("STATIC"),
            reason.as_ptr(),
            SS_NOPREFIX,
            0,
            [14, 66, 380, 23],
        ));
        return build_controls(window, &controls);
    };
    let mut digest = String::with_capacity(64);
    for byte in revision.digest {
        let _ = write!(digest, "{byte:02X}");
    }
    let digest = wide(&digest);
    let counts = wide(&format!(
        "{} assigned accounts · {} group and file rules",
        revision.principals, revision.group_rules
    ));
    controls.extend([
        (w!("STATIC"), w!("Managed access policy · SHA-256"), SS_NOPREFIX, 0, [14, 65, 380, 14]),
        (w!("STATIC"), digest.as_ptr(), SS_NOPREFIX, 0, [14, 85, 380, 13]),
        (w!("STATIC"), counts.as_ptr(), SS_NOPREFIX, 0, [14, 110, 380, 13]),
        (w!("STATIC"), w!("This ID identifies the role assignments and group grants currently reported by the Mexasafe service for this vault."), SS_NOPREFIX, 0, [14, 134, 380, 25]),
        (w!("BUTTON"), w!("Review domain access"), WS_TABSTOP | BS_OWNERDRAW as u32, ROLES, [229, 168, 165, 23]),
    ]);
    build_controls(window, &controls)
}

unsafe extern "system" fn dialog_proc(
    window: HWND,
    message: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> isize {
    // SAFETY: Win32 supplies a live dialog and its message-specific arguments.
    unsafe {
        match message {
            WM_INITDIALOG => {
                let page = &*(lparam as *const Page);
                SetWindowTextW(window, w!("Mexasafe · Policy revision"));
                if !build_page(window, page) {
                    EndDialog(window, -1);
                    return 1;
                }
                SendMessageW(
                    GetDlgItem(window, TITLE),
                    WM_SETFONT,
                    appearance::font(true, false) as WPARAM,
                    0,
                );
                1
            }
            WM_CTLCOLORDLG | WM_CTLCOLORSTATIC => appearance::control_color(wparam),
            WM_DRAWITEM => appearance::draw_button(lparam),
            WM_CLOSE => {
                EndDialog(window, IDCANCEL as isize);
                1
            }
            WM_COMMAND => match wparam as u16 as i32 {
                action @ (IDCANCEL | ROLES) => {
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
    use std::ptr::null_mut;

    #[test]
    #[ignore = "interactive Windows policy revision fixture"]
    fn policy_revision_fixture() {
        appearance::initialize();
        let vault = VaultId([1; 16]);
        let revision = Revision {
            digest: [0xA4; 32],
            principals: 2,
            group_rules: 3,
        };
        assert_eq!(
            show_policy_revision(null_mut(), vault, Ok(revision)),
            Ok(PolicyRevisionAction::Roles)
        );
        assert_eq!(
            show_policy_revision(
                null_mut(),
                vault,
                Err("Review requires policy management permission for this vault.")
            ),
            Ok(PolicyRevisionAction::Close)
        );
        appearance::release();
    }
}
