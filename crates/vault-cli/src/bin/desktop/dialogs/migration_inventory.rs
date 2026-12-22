use std::ptr::null;

use vault_protocol::broker::inventory::Summary;
use windows_sys::{
    Win32::{
        Foundation::{HWND, LPARAM, WPARAM},
        System::{
            LibraryLoader::GetModuleHandleW,
            SystemServices::{SS_CENTERIMAGE, SS_NOPREFIX, SS_OWNERDRAW, SS_PATHELLIPSIS},
        },
        UI::{Controls::DRAWITEMSTRUCT, WindowsAndMessaging::*},
    },
    core::w,
};

use super::super::appearance;
use super::{EntryDialogTemplate, build_controls};

const HEADING: i32 = 101;
const SUMMARY: i32 = 102;
const WARNING_ICON: i32 = 103;
const BODY: i32 = 104;
const CHOOSE: i32 = 105;
const REVIEW: i32 = 106;
const CONTINUE: i32 = 107;
const RESCAN: i32 = 108;
const RETRY: i32 = 109;
const SOURCE: i32 = 110;

#[derive(Clone, Copy)]
pub(crate) enum InventoryPage<'a> {
    Choose,
    Scanned {
        source: &'a str,
        summary: Summary,
        permissions_reviewed: bool,
    },
    ScanBlocked {
        source: &'a str,
        reason: &'a str,
    },
    ReadinessBlocked {
        source: &'a str,
        reason: &'static str,
    },
}

impl InventoryPage<'_> {
    fn has_blocker_list(self) -> bool {
        matches!(self, Self::ScanBlocked { reason, .. } if reason.contains('\n'))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum InventoryAction {
    Close,
    Choose,
    Review,
    Continue,
    Rescan,
    Retry,
}

pub(crate) fn show_migration_inventory(
    owner: HWND,
    page: InventoryPage<'_>,
) -> Result<InventoryAction, &'static str> {
    let template = EntryDialogTemplate::new(384, if page.has_blocker_list() { 248 } else { 188 });
    // SAFETY: The template, source and page stay live for the synchronous dialog.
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
            "Could not display the folder inventory.",
            "No se pudo mostrar el inventario de la carpeta.",
        )),
        CHOOSE => Ok(InventoryAction::Choose),
        REVIEW if matches!(page, InventoryPage::Scanned { .. }) => Ok(InventoryAction::Review),
        CONTINUE if matches!(page, InventoryPage::Scanned { .. }) => Ok(InventoryAction::Continue),
        RESCAN if matches!(page, InventoryPage::ScanBlocked { .. }) => Ok(InventoryAction::Rescan),
        RETRY if matches!(page, InventoryPage::ReadinessBlocked { .. }) => {
            Ok(InventoryAction::Retry)
        }
        _ => Ok(InventoryAction::Close),
    }
}

fn build_inventory(window: HWND, page: InventoryPage<'_>) -> bool {
    let (source, summary, body, primary, secondary) = match page {
        InventoryPage::Choose => (
            crate::window::home::tr("No folder selected", "Sin carpeta seleccionada"),
            crate::window::home::tr("Scan before import", "Analizar antes de importar").into(),
            crate::window::home::tr(
                "Select a folder to check its contents and Windows permissions before copying it.",
                "Elige una carpeta para revisar su contenido y permisos de Windows antes de copiarla.",
            ),
            (
                CHOOSE,
                localized_wide!("Select source folder", "Elegir carpeta de origen"),
            ),
            None,
        ),
        InventoryPage::Scanned {
            source,
            summary,
            permissions_reviewed,
        } => {
            let count = summary.entries;
            let label = if count == 1 {
                crate::window::home::tr("1 entry", "1 elemento").to_owned()
            } else {
                format!(
                    "{count} {}",
                    crate::window::home::tr("entries", "elementos")
                )
            };
            let review = (REVIEW, localized_wide!("Review items", "Revisar elementos"));
            let proceed = (
                CONTINUE,
                localized_wide!("Continue migration", "Continuar migración"),
            );
            let body = if permissions_reviewed {
                crate::window::home::tr(
                    "Windows permissions reviewed.",
                    "Permisos de Windows revisados.",
                )
            } else {
                crate::window::home::tr(
                    "Review the selected folder's Windows permissions before import.",
                    "Revisa los permisos de Windows de la carpeta antes de importarla.",
                )
            };
            let (primary, secondary) = if permissions_reviewed {
                (proceed, review)
            } else {
                (review, proceed)
            };
            (
                source,
                if crate::window::home::spanish() {
                    format!("Análisis · {label} · {} bytes", summary.bytes)
                } else {
                    format!("{label} scanned · {} bytes", summary.bytes)
                },
                body,
                primary,
                Some(secondary),
            )
        }
        InventoryPage::ScanBlocked { source, reason } => (
            source,
            crate::window::home::tr(
                "Source folder needs attention",
                "Revisa la carpeta de origen",
            )
            .into(),
            reason,
            (RESCAN, localized_wide!("Scan again", "Analizar de nuevo")),
            None,
        ),
        InventoryPage::ReadinessBlocked { source, reason } => (
            source,
            crate::window::home::tr("Migration needs attention", "Revisa la migración").into(),
            reason,
            (RETRY, localized_wide!("Try again", "Reintentar")),
            None,
        ),
    };
    let blocked = matches!(
        page,
        InventoryPage::ScanBlocked { .. } | InventoryPage::ReadinessBlocked { .. }
    );
    let blocker_list = page.has_blocker_list();
    let bottom_offset = if blocker_list { 60 } else { 0 };
    let wide = |s: &str| s.encode_utf16().chain([0]).collect::<Vec<_>>();
    let source = wide(source);
    let summary = wide(&summary);
    let body = wide(body);
    let mut controls = vec![
        (
            w!("STATIC"),
            localized_wide!(
                "Protect an existing folder",
                "Proteger una carpeta existente"
            ),
            SS_NOPREFIX,
            HEADING,
            [14, 10, 220, 24],
        ),
        (
            w!("STATIC"),
            localized_wide!("Folder migration", "Migración de carpeta"),
            SS_NOPREFIX,
            0,
            [244, 18, 126, 13],
        ),
        (
            w!("STATIC"),
            source.as_ptr(),
            SS_CENTERIMAGE | SS_NOPREFIX | SS_PATHELLIPSIS | WS_BORDER,
            SOURCE,
            [14, 43, 249, 19],
        ),
        (
            w!("STATIC"),
            summary.as_ptr(),
            SS_NOPREFIX,
            SUMMARY,
            [14, 72, 356, 18],
        ),
        (
            if blocker_list {
                w!("EDIT")
            } else {
                w!("STATIC")
            },
            body.as_ptr(),
            if blocker_list {
                WS_TABSTOP
                    | WS_VSCROLL
                    | WS_BORDER
                    | (ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL) as u32
            } else {
                SS_NOPREFIX
            },
            BODY,
            [
                if blocked { 44 } else { 14 },
                96,
                if blocked { 326 } else { 356 },
                29 + bottom_offset,
            ],
        ),
        (
            w!("STATIC"),
            localized_wide!(
                "Originals remain outside vault protection.",
                "La bóveda no protege los originales."
            ),
            SS_NOPREFIX,
            0,
            [14, 134 + bottom_offset, 356, 13],
        ),
        (
            w!("BUTTON"),
            localized_wide!("Close", "Cerrar"),
            WS_TABSTOP,
            IDCANCEL,
            [14, 157 + bottom_offset, 63, 19],
        ),
        (
            w!("BUTTON"),
            primary.1,
            WS_TABSTOP | BS_OWNERDRAW as u32,
            primary.0,
            [237, 155 + bottom_offset, 133, 22],
        ),
    ];
    if matches!(page, InventoryPage::Scanned { .. }) {
        controls.extend([
            (
                w!("STATIC"),
                localized_wide!(
                    "Recovery package · Check before import",
                    "Revisar kit antes de importar"
                ),
                SS_NOPREFIX,
                0,
                [14, 115, 175, 13],
            ),
            (
                w!("STATIC"),
                localized_wide!(
                    "Vault space · Check before import",
                    "Revisar espacio antes de importar"
                ),
                SS_NOPREFIX,
                0,
                [196, 115, 174, 13],
            ),
        ]);
    }
    if !matches!(page, InventoryPage::Choose) {
        controls.push((
            w!("BUTTON"),
            localized_wide!("Choose another folder", "Elegir otra carpeta"),
            WS_TABSTOP,
            CHOOSE,
            [269, 43, 101, 19],
        ));
    }
    if let Some((id, label)) = secondary {
        controls.push((w!("BUTTON"), label, WS_TABSTOP, id, [104, 157, 119, 19]));
    }
    if blocked {
        controls.push((
            w!("STATIC"),
            w!(""),
            SS_OWNERDRAW,
            WARNING_ICON,
            [14, 96, 24, 22],
        ));
    }
    build_controls(window, &controls)
}

unsafe extern "system" fn dialog_proc(
    window: HWND,
    message: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> isize {
    // SAFETY: Win32 supplies the live dialog and call-specific drawing data.
    unsafe {
        match message {
            WM_INITDIALOG => {
                let page = *(lparam as *const InventoryPage<'_>);
                SetWindowTextW(
                    window,
                    localized_wide!(
                        "Mexasafe · Folder migration",
                        "Mexasafe · Migración de carpeta"
                    ),
                );
                if !build_inventory(window, page) {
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
                    GetDlgItem(window, SUMMARY),
                    WM_SETFONT,
                    appearance::emphasis_font() as WPARAM,
                    0,
                );
                SendMessageW(
                    GetDlgItem(window, SOURCE),
                    WM_SETFONT,
                    appearance::emphasis_font() as WPARAM,
                    0,
                );
                1
            }
            WM_CTLCOLORDLG | WM_CTLCOLORSTATIC => appearance::control_color(wparam),
            WM_DRAWITEM if wparam == WARNING_ICON as usize => {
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
                action @ (CHOOSE | REVIEW | CONTINUE | RESCAN | RETRY | IDCANCEL) => {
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
    #[ignore = "interactive Windows migration inventory fixture"]
    fn migration_inventory_fixture() {
        appearance::initialize();
        let source = r"C:\Sample\Field notes";
        let summary = Summary {
            fingerprint: [7; 32],
            entries: 42,
            bytes: 98_000,
        };
        for (page, expected) in [
            (InventoryPage::Choose, InventoryAction::Choose),
            (
                InventoryPage::Scanned {
                    source,
                    summary,
                    permissions_reviewed: false,
                },
                InventoryAction::Review,
            ),
            (
                InventoryPage::Scanned {
                    source,
                    summary,
                    permissions_reviewed: true,
                },
                InventoryAction::Continue,
            ),
            (
                InventoryPage::ScanBlocked {
                    source,
                    reason: "An item is open or locked by another process. Close the app using it and scan again.",
                },
                InventoryAction::Rescan,
            ),
            (
                InventoryPage::ReadinessBlocked {
                    source,
                    reason: "The vault lacks space for this migration.",
                },
                InventoryAction::Retry,
            ),
        ] {
            assert_eq!(show_migration_inventory(null_mut(), page), Ok(expected));
        }
        appearance::release();
    }
}
