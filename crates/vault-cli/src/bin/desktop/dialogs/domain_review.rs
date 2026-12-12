use std::ptr::null;

use vault_protocol::broker::domain_review::{
    BROWSE, EDIT, Kind, MANAGE_POLICY, Page, RECOVER, Request, VIEW,
};
use windows_sys::{
    Win32::{
        Foundation::{HWND, LPARAM, WPARAM},
        System::{
            LibraryLoader::GetModuleHandleW,
            SystemServices::{SS_ETCHEDHORZ, SS_NOPREFIX},
        },
        UI::{
            Controls::{
                ICC_LISTVIEW_CLASSES, INITCOMMONCONTROLSEX, InitCommonControlsEx, LVS_NOSORTHEADER,
                LVS_REPORT, LVS_SINGLESEL, WC_LISTVIEWW,
            },
            WindowsAndMessaging::*,
        },
    },
    core::w,
};

use super::super::appearance;
use super::{EntryDialogTemplate, build_controls, fill_detail_table};

const TITLE: i32 = 101;
const TABLE: i32 = 102;
const SWITCH: i32 = 103;
const PREVIOUS: i32 = 104;
const NEXT: i32 = 105;

#[derive(Debug, Eq, PartialEq)]
pub(crate) enum DomainReviewAction {
    Close,
    Switch,
    Previous,
    Next,
}

struct Review<'a> {
    request: Request,
    page: Result<&'a Page, &'static str>,
}

pub(crate) fn show_domain_review(
    owner: HWND,
    request: Request,
    page: Result<&Page, &'static str>,
) -> Result<DomainReviewAction, &'static str> {
    let review = Review { request, page };
    let controls = INITCOMMONCONTROLSEX {
        dwSize: size_of::<INITCOMMONCONTROLSEX>() as u32,
        dwICC: ICC_LISTVIEW_CLASSES,
    };
    let template = EntryDialogTemplate::new(434, 234);
    // SAFETY: The review, template, and controls stay live through the modal dialog.
    let result = unsafe {
        if InitCommonControlsEx(&controls) == 0 {
            return Err("Could not initialize the domain access table.");
        }
        DialogBoxIndirectParamW(
            GetModuleHandleW(null()),
            &raw const template.dialog,
            owner,
            Some(dialog_proc),
            (&raw const review) as LPARAM,
        )
    } as i32;
    match result {
        SWITCH if page.is_ok() => Ok(DomainReviewAction::Switch),
        PREVIOUS if request.offset > 0 && page.is_ok() => Ok(DomainReviewAction::Previous),
        NEXT if page.is_ok_and(|page| page.more) => Ok(DomainReviewAction::Next),
        IDCANCEL => Ok(DomainReviewAction::Close),
        _ => Err("Could not display domain access and roles."),
    }
}

fn build_page(window: HWND, review: &Review<'_>) -> bool {
    let roles = review.request.kind == Kind::Roles;
    let heading = if roles {
        w!("Domain access and roles")
    } else {
        w!("Configured group grants")
    };
    let subtitle = if roles {
        w!("Domain administrator assignments are managed in Active Directory.")
    } else {
        w!("Folder access is evaluated across each file in the selected folder.")
    };
    let message = match review.page {
        Err(reason) => reason,
        Ok(page) if page.entries.is_empty() && roles => {
            "No administrative roles configured for this vault."
        }
        Ok(page) if page.entries.is_empty() => "No group grants configured for this vault.",
        Ok(_) if roles => "Administrative role assignments",
        Ok(_) => "Access is subject to verified group membership and hardware approval.",
    };
    let message: Vec<_> = message.encode_utf16().chain([0]).collect();
    let scope: Vec<_> = format!(
        "Vault ID  {:032x}",
        u128::from_be_bytes(review.request.vault.0)
    )
    .encode_utf16()
    .chain([0])
    .collect();
    let label = |text, y| (w!("STATIC"), text, SS_NOPREFIX, 0, [14, y, 406, 13]);
    let button = |text, command, bounds, enabled| {
        (
            w!("BUTTON"),
            text,
            WS_TABSTOP | if enabled { 0 } else { WS_DISABLED },
            command,
            bounds,
        )
    };
    if !build_controls(
        window,
        &[
            (w!("STATIC"), heading, SS_NOPREFIX, TITLE, [14, 9, 406, 25]),
            label(scope.as_ptr(), 39),
            label(subtitle, 56),
            (w!("STATIC"), w!(""), SS_ETCHEDHORZ, 0, [14, 72, 406, 1]),
            label(message.as_ptr(), 79),
            (
                WC_LISTVIEWW,
                w!(""),
                WS_TABSTOP | WS_BORDER | LVS_REPORT | LVS_SINGLESEL | LVS_NOSORTHEADER,
                TABLE,
                [14, 96, 406, 96],
            ),
            button(w!("Close"), IDCANCEL, [14, 204, 63, 19], true),
            button(
                w!("Previous"),
                PREVIOUS,
                [84, 204, 65, 19],
                review.request.offset > 0 && review.page.is_ok(),
            ),
            button(
                w!("Next"),
                NEXT,
                [156, 204, 57, 19],
                review.page.is_ok_and(|page| page.more),
            ),
            (
                w!("BUTTON"),
                if roles {
                    w!("Review group grants")
                } else {
                    w!("Review administrative roles")
                },
                WS_TABSTOP
                    | BS_OWNERDRAW as u32
                    | if review.page.is_ok() { 0 } else { WS_DISABLED },
                SWITCH,
                [247, 202, 173, 23],
            ),
        ],
    ) {
        return false;
    }

    let rows: Vec<_> = review
        .page
        .ok()
        .into_iter()
        .flat_map(|page| &page.entries)
        .flat_map(|entry| {
            if roles {
                [
                    (MANAGE_POLICY, "Vault policy administrator"),
                    (RECOVER, "Recovery authority"),
                ]
                .into_iter()
                .filter(|(flag, _)| entry.permissions & flag != 0)
                .map(|(_, role)| {
                    (
                        role.to_owned(),
                        entry.label.clone(),
                        format!("{:032x}", u128::from_be_bytes(entry.subject)),
                    )
                })
                .collect::<Vec<_>>()
            } else {
                let access = [(BROWSE, "Browse"), (VIEW, "View"), (EDIT, "Edit")]
                    .into_iter()
                    .filter(|(flag, _)| entry.permissions & flag != 0)
                    .map(|(_, label)| label)
                    .collect::<Vec<_>>()
                    .join(", ");
                vec![(
                    entry.label.clone(),
                    format!("{:032x}", u128::from_be_bytes(entry.subject)),
                    access,
                )]
            }
        })
        .collect();
    let columns = if roles {
        [
            (w!("Role"), 120),
            (w!("Assigned to"), 116),
            (w!("Principal ID"), 159),
        ]
    } else {
        [
            (w!("Group SID"), 142),
            (w!("File resource ID"), 150),
            (w!("Configured access"), 103),
        ]
    };
    fill_detail_table(
        window,
        TABLE,
        columns,
        rows.iter()
            .map(|(a, b, c)| [a.as_str(), b.as_str(), c.as_str()]),
    )
}

unsafe extern "system" fn dialog_proc(
    window: HWND,
    message: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> isize {
    // SAFETY: Win32 supplies the live dialog and its message parameters.
    unsafe {
        match message {
            WM_INITDIALOG => {
                let review = &*(lparam as *const Review<'_>);
                SetWindowTextW(window, w!("Mexasafe · Domain access"));
                if !build_page(window, review) {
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
            WM_CTLCOLORSTATIC | WM_CTLCOLORDLG => appearance::control_color(wparam),
            WM_DRAWITEM => appearance::draw_button(lparam),
            WM_CLOSE => {
                EndDialog(window, IDCANCEL as isize);
                1
            }
            WM_COMMAND => match wparam as u16 as i32 {
                action @ (IDCANCEL | SWITCH | PREVIOUS | NEXT) => {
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
    use vault_protocol::{VaultId, broker::domain_review::Entry};

    #[test]
    #[ignore = "interactive Windows domain policy review fixture"]
    fn domain_review_fixture() {
        appearance::initialize();
        let roles = Request {
            vault: VaultId([1; 16]),
            kind: Kind::Roles,
            offset: 0,
        };
        let page = Page {
            entries: vec![
                Entry {
                    subject: [2; 16],
                    label: "Vault Operations".into(),
                    permissions: MANAGE_POLICY,
                },
                Entry {
                    subject: [3; 16],
                    label: "Recovery Team".into(),
                    permissions: RECOVER,
                },
            ],
            more: false,
        };
        assert_eq!(
            show_domain_review(null_mut(), roles, Ok(&page)),
            Ok(DomainReviewAction::Switch)
        );
        let grants = Request {
            kind: Kind::GroupGrants,
            ..roles
        };
        let page = Page {
            entries: vec![Entry {
                subject: [4; 16],
                label: "S-1-5-21-120-331-300-101".into(),
                permissions: BROWSE | VIEW | EDIT,
            }],
            more: true,
        };
        assert_eq!(
            show_domain_review(null_mut(), grants, Ok(&page)),
            Ok(DomainReviewAction::Next)
        );
        assert_eq!(
            show_domain_review(
                null_mut(),
                Request {
                    offset: 8,
                    ..grants
                },
                Ok(&Page {
                    entries: Vec::new(),
                    more: false
                })
            ),
            Ok(DomainReviewAction::Previous)
        );
        assert_eq!(
            show_domain_review(
                null_mut(),
                roles,
                Err("Review requires policy management permission for this vault.")
            ),
            Ok(DomainReviewAction::Close)
        );
        appearance::release();
    }
}
