use std::ptr::null;

use windows_sys::{
    Win32::{
        Foundation::{HWND, LPARAM, WPARAM},
        System::{
            LibraryLoader::GetModuleHandleW,
            SystemServices::{SS_CENTER, SS_NOPREFIX, SS_OWNERDRAW},
        },
        UI::{Controls::DRAWITEMSTRUCT, WindowsAndMessaging::*},
    },
    core::w,
};

use super::super::appearance;
use super::{EntryDialogTemplate, build_controls};

const HEADING: i32 = 101;
const STAGES: i32 = 102;
const WARNING_ICON: i32 = 103;
const WARNING_TEXT: i32 = 104;
const OPEN: i32 = 105;
const ORIGINALS: i32 = 106;
const SHORTCUT: i32 = 107;
const RETRY: i32 = 108;
const BROWSE_ORIGINALS: i32 = 110;
const ANOTHER_FOLDER: i32 = 111;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum MigrationResultAction {
    Close,
    Open,
    AnotherFolder,
    ReviewOriginals,
    BrowseOriginals,
    Shortcut,
    Retry,
}

struct ResultPage<'a> {
    view: Result<(), &'static str>,
    inventory: &'a str,
    browse_originals: bool,
}

pub(crate) fn show_migration_result(
    owner: HWND,
    view: Result<(), &'static str>,
    inventory: &str,
    browse_originals: bool,
) -> Result<MigrationResultAction, &'static str> {
    let page = ResultPage {
        view,
        inventory,
        browse_originals,
    };
    let height = if inventory.is_empty() { 200 } else { 252 };
    let template = EntryDialogTemplate::new(384, if view.is_ok() { height + 23 } else { height });
    // SAFETY: The template and borrowed page live for the synchronous native dialog.
    let action = unsafe {
        DialogBoxIndirectParamW(
            GetModuleHandleW(null()),
            &raw const template.dialog,
            owner,
            Some(dialog_proc),
            (&raw const page) as LPARAM,
        )
    };
    match action as i32 {
        -1 => Err(crate::window::home::tr(
            "Could not display the migration result.",
            "No se pudo mostrar el resultado de la migración.",
        )),
        OPEN if view.is_ok() => Ok(MigrationResultAction::Open),
        ANOTHER_FOLDER => Ok(MigrationResultAction::AnotherFolder),
        ORIGINALS => Ok(MigrationResultAction::ReviewOriginals),
        BROWSE_ORIGINALS if browse_originals => Ok(MigrationResultAction::BrowseOriginals),
        SHORTCUT if view.is_ok() => Ok(MigrationResultAction::Shortcut),
        RETRY if view.is_err() => Ok(MigrationResultAction::Retry),
        _ => Ok(MigrationResultAction::Close),
    }
}

unsafe extern "system" fn dialog_proc(
    window: HWND,
    message: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> isize {
    // SAFETY: Win32 supplies a live dialog and valid draw data during each callback.
    unsafe {
        match message {
            WM_INITDIALOG => {
                let page = &*(lparam as *const ResultPage<'_>);
                let ready = page.view.is_ok();
                SetWindowLongPtrW(window, GWLP_USERDATA, isize::from(ready));
                SetWindowTextW(
                    window,
                    localized_wide!(
                        "Mexasafe · Folder migration",
                        "Mexasafe · Migración de carpeta"
                    ),
                );
                let height = if page.inventory.is_empty() { 0 } else { 52 };
                let note: Vec<_> = page
                    .view
                    .as_ref()
                    .err()
                    .copied()
                    .unwrap_or(crate::window::home::tr("Opening the protected view requires hardware-key approval.", "Para abrir la vista protegida, confirma el acceso con tu llave de seguridad."))
                    .encode_utf16()
                    .chain([0])
                    .collect();
                let mut controls = vec![
                    (
                        w!("STATIC"),
                        localized_wide!("Import verified", "Importación verificada"),
                        SS_NOPREFIX,
                        HEADING,
                        [14, 10, 165, 26],
                    ),
                    (
                        w!("STATIC"),
                        localized_wide!("Folder migration", "Migración de carpeta"),
                        SS_NOPREFIX,
                        0,
                        [183, 18, 140, 13],
                    ),
                    (
                        w!("STATIC"),
                        w!(""),
                        SS_OWNERDRAW,
                        STAGES,
                        [14, 43, 356, 26],
                    ),
                    (
                        w!("STATIC"),
                        localized_wide!("Copied to\nencrypted vault", "Copia en\nbóveda cifrada"),
                        SS_CENTER,
                        0,
                        [14, 71, 118, 19],
                    ),
                    (
                        w!("STATIC"),
                        localized_wide!("Verified", "Verificado"),
                        SS_CENTER,
                        0,
                        [133, 71, 118, 19],
                    ),
                    (
                        w!("STATIC"),
                        if ready {
                            localized_wide!("Protected view ready", "Vista protegida lista")
                        } else {
                            localized_wide!("Protected view unconfirmed", "Vista sin confirmar")
                        },
                        SS_CENTER,
                        0,
                        [251, 71, 119, 19],
                    ),
                    (
                        w!("STATIC"),
                        note.as_ptr(),
                        SS_CENTER | SS_NOPREFIX,
                        0,
                        [15, 94, 354, 18],
                    ),
                    (
                        w!("STATIC"),
                        w!(""),
                        SS_OWNERDRAW,
                        WARNING_ICON,
                        [16, 117, 25, 24],
                    ),
                    (
                        w!("STATIC"),
                        localized_wide!(
                            "Originals remain outside protection",
                            "Los originales siguen sin protección"
                        ),
                        SS_NOPREFIX,
                        WARNING_TEXT,
                        [47, 118, 305, 14],
                    ),
                    (
                        w!("BUTTON"),
                        localized_wide!("Review remaining originals", "Revisar originales"),
                        WS_TABSTOP,
                        ORIGINALS,
                        [47, 136, 150, 18],
                    ),
                    (
                        w!("BUTTON"),
                        localized_wide!("Close", "Cerrar"),
                        WS_TABSTOP,
                        IDCANCEL,
                        [14, 171 + height, 63, 19],
                    ),
                    (
                        w!("BUTTON"),
                        localized_wide!("Protect another folder…", "Proteger otra carpeta…"),
                        WS_TABSTOP,
                        ANOTHER_FOLDER,
                        [87, 171 + height, 136, 19],
                    ),
                    (
                        w!("BUTTON"),
                        if ready {
                            localized_wide!("Open in File Explorer", "Abrir en el Explorador")
                        } else {
                            localized_wide!("Check access again", "Volver a validar acceso")
                        },
                        WS_TABSTOP | BS_OWNERDRAW as u32,
                        if ready { OPEN } else { RETRY },
                        [232, 169 + height, 138, 22],
                    ),
                ];
                if ready {
                    controls.push((
                        w!("BUTTON"),
                        localized_wide!("Create shortcut…", "Crear acceso directo…"),
                        WS_TABSTOP,
                        SHORTCUT,
                        [87, 194 + height, 120, 19],
                    ));
                }
                if page.browse_originals {
                    controls.push((
                        w!("BUTTON"),
                        localized_wide!("Browse source in Explorer", "Ver carpeta de origen"),
                        WS_TABSTOP,
                        BROWSE_ORIGINALS,
                        [210, 136, 160, 18],
                    ));
                }
                let inventory: Vec<_> = page
                    .inventory
                    .replace('\n', "\r\n")
                    .encode_utf16()
                    .chain([0])
                    .collect();
                if height != 0 {
                    controls.push((
                        w!("EDIT"),
                        inventory.as_ptr(),
                        WS_TABSTOP
                            | WS_BORDER
                            | WS_VSCROLL
                            | (ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL) as u32,
                        109,
                        [14, 161, 356, 48],
                    ));
                }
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
                    GetDlgItem(window, WARNING_TEXT),
                    WM_SETFONT,
                    appearance::emphasis_font() as WPARAM,
                    0,
                );
                1
            }
            WM_CTLCOLORSTATIC if GetDlgCtrlID(lparam as HWND) == WARNING_TEXT => {
                appearance::warning_control_color(wparam)
            }
            WM_CTLCOLORDLG | WM_CTLCOLORSTATIC => appearance::control_color(wparam),
            WM_DRAWITEM if wparam == STAGES as usize || wparam == WARNING_ICON as usize => {
                let draw = &*(lparam as *const DRAWITEMSTRUCT);
                if wparam == STAGES as usize {
                    appearance::paint_migration_stages(
                        draw.hDC,
                        draw.rcItem,
                        GetWindowLongPtrW(window, GWLP_USERDATA) != 0,
                    );
                } else {
                    appearance::paint_warning_icon(draw.hDC, draw.rcItem);
                }
                1
            }
            WM_DRAWITEM => appearance::draw_button(lparam),
            WM_CLOSE => {
                EndDialog(window, IDCANCEL as isize);
                1
            }
            WM_COMMAND => match wparam as u16 as i32 {
                action @ (OPEN | ANOTHER_FOLDER | ORIGINALS | BROWSE_ORIGINALS | SHORTCUT
                | RETRY | IDCANCEL) => {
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
    #[ignore = "interactive Windows folder migration result fixture"]
    fn migration_result_fixture() {
        appearance::initialize();
        let ready = show_migration_result(null_mut(), Ok(()), "", false);
        let pending = show_migration_result(
            null_mut(),
            Err("The service could not confirm protected view eligibility."),
            "Selected folder inventory\nC:\\Sample\\Field notes\n4 entries · 32768 bytes\nThis scan differs from the approved inventory.",
            false,
        );
        let open = show_migration_result(null_mut(), Ok(()), "", false);
        appearance::release();
        assert_eq!(ready, Ok(MigrationResultAction::ReviewOriginals));
        assert_eq!(pending, Ok(MigrationResultAction::Retry));
        assert_eq!(open, Ok(MigrationResultAction::Open));
    }
}
