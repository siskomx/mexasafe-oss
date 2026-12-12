use std::ptr::null;

use vault_protocol::{ResourceId, database::Access};
use windows_sys::{
    Win32::{
        Foundation::{HWND, LPARAM, WPARAM},
        System::{
            LibraryLoader::GetModuleHandleW,
            SystemServices::{SS_ETCHEDHORZ, SS_NOPREFIX},
        },
        UI::{
            Controls::{CheckRadioButton, IsDlgButtonChecked},
            WindowsAndMessaging::*,
        },
    },
    core::w,
};

use super::super::appearance;
use super::{EntryDialogTemplate, build_controls};

const TITLE: i32 = 101;
const FIRST_SCOPE: i32 = 105;
const CONTINUE: i32 = 110;

pub(crate) struct DatabasePermissions {
    pub resource: ResourceId,
    pub requested: Access,
    pub available: [Option<bool>; 3],
}

impl DatabasePermissions {
    pub const SCOPES: [Access; 3] = [Access::Read, Access::Write, Access::ReadWrite];

    fn first_selection(&self) -> Option<usize> {
        let allowed = |index: usize| self.available[index] == Some(true);
        Self::SCOPES
            .iter()
            .enumerate()
            .find(|&(index, scope)| *scope == self.requested && allowed(index))
            .map(|(index, _)| index)
            .or_else(|| (0..Self::SCOPES.len()).find(|&index| allowed(index)))
    }
}

pub(crate) fn review_database_permissions(
    owner: HWND,
    database: &DatabasePermissions,
) -> Result<Option<Access>, &'static str> {
    let template = EntryDialogTemplate::new(384, 235);
    // SAFETY: The template and permission snapshot outlive the modal call.
    let result = unsafe {
        DialogBoxIndirectParamW(
            GetModuleHandleW(null()),
            &raw const template.dialog,
            owner,
            Some(dialog_proc),
            (database as *const DatabasePermissions) as LPARAM,
        )
    } as i32;
    if result == -1 {
        return Err("Could not open the database permissions screen.");
    }
    Ok(result
        .checked_sub(FIRST_SCOPE)
        .and_then(|index| usize::try_from(index).ok())
        .filter(|&index| database.available.get(index) == Some(&Some(true)))
        .map(|index| DatabasePermissions::SCOPES[index]))
}

fn build_page(window: HWND, database: &DatabasePermissions) -> bool {
    let resource: Vec<_> = format!("{:032x}", u128::from_be_bytes(database.resource.0))
        .encode_utf16()
        .chain([0])
        .collect();
    let label = |text, x, y, width| (w!("STATIC"), text, SS_NOPREFIX, 0, [x, y, width, 12]);
    let divider = |y| (w!("STATIC"), w!(""), SS_ETCHEDHORZ, 0, [14, y, 356, 1]);
    let mut controls = vec![
        (
            w!("STATIC"),
            w!("Database permissions"),
            SS_NOPREFIX,
            TITLE,
            [14, 9, 356, 25],
        ),
        label(w!("Database ID"), 14, 39, 70),
        label(resource.as_ptr(), 87, 39, 283),
        divider(54),
        label(w!("Operation"), 18, 59, 181),
        label(w!("Availability"), 222, 59, 146),
        divider(73),
    ];
    for (index, text) in [
        w!("Read records"),
        w!("Create or update records"),
        w!("Read and write in one session"),
    ]
    .into_iter()
    .enumerate()
    {
        let available = database.available[index];
        let y = 76 + index as i32 * 17;
        let style = BS_AUTORADIOBUTTON as u32
            | if index == 0 { WS_GROUP } else { 0 }
            | if available == Some(true) {
                WS_TABSTOP
            } else {
                WS_DISABLED
            };
        controls.push((
            w!("BUTTON"),
            text,
            style,
            FIRST_SCOPE + index as i32,
            [18, y, 195, 15],
        ));
        controls.push(label(
            match available {
                Some(true) => w!("Available with hardware approval"),
                Some(false) => w!("Unavailable for this database"),
                None => w!("Could not verify"),
            },
            222,
            y + 2,
            148,
        ));
    }
    controls.extend([
        divider(129),
        label(w!("Bulk delete"), 18, 136, 195),
        label(w!("Export records"), 18, 151, 195),
        label(w!("Change schema"), 18, 166, 195),
        label(w!("Manage backups and recovery"), 18, 181, 195),
        label(w!("Separate authorization"), 222, 136, 148),
        label(w!("Separate authorization"), 222, 151, 148),
        label(w!("Separate authorization"), 222, 166, 148),
        label(w!("Separate authorization"), 222, 181, 148),
        (
            w!("BUTTON"),
            w!("Close"),
            WS_GROUP | WS_TABSTOP,
            IDCANCEL,
            [14, 205, 69, 19],
        ),
        (
            w!("BUTTON"),
            w!("Request selected access"),
            WS_TABSTOP
                | BS_OWNERDRAW as u32
                | if database.first_selection().is_none() {
                    WS_DISABLED
                } else {
                    0
                },
            CONTINUE,
            [213, 203, 157, 23],
        ),
    ]);
    build_controls(window, &controls)
}

unsafe extern "system" fn dialog_proc(
    window: HWND,
    message: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> isize {
    // SAFETY: Win32 supplies the dialog and call-specific message arguments.
    unsafe {
        match message {
            WM_INITDIALOG => {
                let database = &*(lparam as *const DatabasePermissions);
                SetWindowTextW(window, w!("Mexasafe · Protected database"));
                if !build_page(window, database) {
                    EndDialog(window, -1);
                    return 1;
                }
                SendMessageW(
                    GetDlgItem(window, TITLE),
                    WM_SETFONT,
                    appearance::font(true, false) as WPARAM,
                    0,
                );
                if let Some(index) = database.first_selection() {
                    CheckRadioButton(
                        window,
                        FIRST_SCOPE,
                        FIRST_SCOPE + 2,
                        FIRST_SCOPE + index as i32,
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
                IDCANCEL => {
                    EndDialog(window, IDCANCEL as isize);
                    1
                }
                CONTINUE => {
                    if let Some(id) = (FIRST_SCOPE..=FIRST_SCOPE + 2)
                        .find(|id| IsDlgButtonChecked(window, *id) != 0)
                    {
                        EndDialog(window, id as isize);
                    }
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
    #[ignore = "interactive Windows database permissions fixture"]
    fn database_permissions_fixture() {
        appearance::initialize();
        let page = DatabasePermissions {
            resource: ResourceId([1; 16]),
            requested: Access::ReadWrite,
            available: [Some(true), Some(true), Some(false)],
        };
        assert_eq!(
            review_database_permissions(null_mut(), &page),
            Ok(Some(Access::Write))
        );
        let unavailable = DatabasePermissions {
            available: [None, Some(false), None],
            ..page
        };
        assert_eq!(
            review_database_permissions(null_mut(), &unavailable),
            Ok(None)
        );
        appearance::release();
    }
}
