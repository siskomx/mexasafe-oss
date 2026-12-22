use crate::window::home::tr;
use std::ptr::null;

use vault_protocol::{
    ProfileId,
    broker::{Mode, profiles},
};
use windows_sys::{
    Win32::{
        Foundation::{HWND, LPARAM, RECT, WPARAM},
        Graphics::Gdi::*,
        System::{
            LibraryLoader::GetModuleHandleW,
            SystemServices::{SS_CENTERIMAGE, SS_ENDELLIPSIS, SS_NOPREFIX},
        },
        UI::{
            Controls::{DRAWITEMSTRUCT, ODS_FOCUS, ODS_SELECTED},
            Input::KeyboardAndMouse::EnableWindow,
            WindowsAndMessaging::*,
        },
    },
    core::w,
};
use zeroize::Zeroizing;

use super::super::appearance;
use super::{AppChoice, EntryDialogTemplate, build_controls};

const APPS: i32 = 101;
const CONTINUE: i32 = 102;
const FIRST_PAGE: i32 = 103;
const NEXT_PAGE: i32 = 104;
const HEADING: i32 = 105;
const FILE_NAME: i32 = 106;
const POLICY_NOTE: i32 = 107;
const FIRST_APP: isize = 200;
const CHECK_SCOPE: usize = 1;
const ROW_HEIGHT: i32 = 29;

pub(crate) struct AppPickerScope<'a> {
    pub file_name: Option<&'a [u16]>,
    pub mode: Option<Mode>,
    pub selected: Option<ProfileId>,
    pub metadata: bool,
    pub resuming: bool,
    pub can_return: bool,
}

struct Picker<'a> {
    entries: Vec<&'a profiles::Entry>,
    scope: AppPickerScope<'a>,
    more: bool,
    active: &'a dyn Fn() -> bool,
}

impl Picker<'_> {
    fn access_label(&self, entry: &profiles::Entry) -> &'static str {
        if self.scope.metadata {
            tr("File details", "Detalles del archivo")
        } else if self.scope.resuming && entry.checkpoint_resume {
            tr(
                "Saved version or checkpoint",
                "Versión guardada o punto de control",
            )
        } else if self.scope.resuming {
            tr("Open saved version", "Abrir versión guardada")
        } else if entry.edit_granted {
            tr("View and edit", "Ver y editar")
        } else {
            tr("View only", "Solo lectura")
        }
    }

    fn list_height(&self) -> i32 {
        (self.entries.len().clamp(1, 4) as i32) * ROW_HEIGHT + 2
    }
}

pub(crate) fn choose_app(
    window: HWND,
    page: &profiles::Page,
    scope: AppPickerScope<'_>,
    active: impl Fn() -> bool,
) -> Result<Option<AppChoice>, &'static str> {
    let entries: Vec<_> = page
        .entries
        .iter()
        .filter(|entry| scope.mode != Some(Mode::Edit) || entry.edit_granted)
        .collect();
    if !active() || (entries.is_empty() && !page.more && !scope.can_return) {
        return Ok(None);
    }
    let picker = Picker {
        entries,
        scope,
        more: page.more,
        active: &active,
    };
    let template = EntryDialogTemplate::new(382, (picker.list_height() + 124) as i16);
    // SAFETY: The template, row labels, and scope callback live until the modal dialog closes.
    let result = unsafe {
        DialogBoxIndirectParamW(
            GetModuleHandleW(null()),
            &raw const template.dialog,
            window,
            Some(picker_dialog),
            std::ptr::from_ref(&picker).addr() as LPARAM,
        )
    };
    if !active() {
        return Ok(None);
    }
    match result as i32 {
        IDCANCEL => Ok(None),
        FIRST_PAGE if picker.scope.can_return => Ok(Some(AppChoice::FirstPage)),
        NEXT_PAGE if picker.more => Ok(Some(AppChoice::NextPage)),
        _ => result
            .checked_sub(FIRST_APP)
            .and_then(|index| usize::try_from(index).ok())
            .and_then(|index| picker.entries.get(index))
            .map(|entry| Some(AppChoice::Profile(entry.profile)))
            .ok_or(tr(
                "Could not display the approved apps.",
                "No se pudieron mostrar las aplicaciones autorizadas.",
            )),
    }
}

unsafe extern "system" fn picker_dialog(
    window: HWND,
    message: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> isize {
    // SAFETY: The picker state and controls belong to the live synchronous native dialog.
    unsafe {
        if message == WM_INITDIALOG {
            let picker = &*(lparam as *const Picker<'_>);
            SetWindowLongPtrW(window, GWLP_USERDATA, lparam);
            if !(picker.active)()
                || !build(window, picker)
                || SetTimer(window, CHECK_SCOPE, 150, None) == 0
            {
                SetDlgItemTextW(window, FILE_NAME, w!(""));
                EndDialog(window, -1);
            }
            return 1;
        }
        let Some(picker) = (GetWindowLongPtrW(window, GWLP_USERDATA) as *const Picker<'_>).as_ref()
        else {
            return 0;
        };
        let close = |action| {
            SetDlgItemTextW(window, FILE_NAME, w!(""));
            EndDialog(window, action);
            1
        };
        match message {
            WM_TIMER if wparam == CHECK_SCOPE && !(picker.active)() => close(IDCANCEL as isize),
            WM_CLOSE => close(IDCANCEL as isize),
            WM_NCDESTROY => {
                KillTimer(window, CHECK_SCOPE);
                SetWindowLongPtrW(window, GWLP_USERDATA, 0);
                0
            }
            WM_CTLCOLORSTATIC if GetDlgCtrlID(lparam as HWND) == POLICY_NOTE => {
                let dc = wparam as HDC;
                SetBkColor(dc, GetSysColor(COLOR_BTNFACE));
                SetTextColor(dc, GetSysColor(COLOR_BTNTEXT));
                GetSysColorBrush(COLOR_BTNFACE) as isize
            }
            WM_CTLCOLORDLG | WM_CTLCOLORSTATIC => appearance::control_color(wparam),
            WM_DRAWITEM if wparam == APPS as usize => {
                paint_app(&*(lparam as *const DRAWITEMSTRUCT), picker);
                1
            }
            WM_DRAWITEM => appearance::draw_button(lparam),
            WM_COMMAND if !(picker.active)() => close(IDCANCEL as isize),
            WM_COMMAND => match wparam as u16 as i32 {
                APPS if (wparam >> 16) as u32 == LBN_SELCHANGE => {
                    EnableWindow(
                        GetDlgItem(window, CONTINUE),
                        i32::from(selected_index(window, picker).is_some()),
                    );
                    1
                }
                APPS if (wparam >> 16) as u32 == LBN_DBLCLK => selected_index(window, picker)
                    .map_or(1, |index| close(FIRST_APP + index as isize)),
                CONTINUE => {
                    if let Some(index) = selected_index(window, picker) {
                        close(FIRST_APP + index as isize)
                    } else {
                        1
                    }
                }
                action @ (IDCANCEL | FIRST_PAGE | NEXT_PAGE) => close(action as isize),
                _ => 0,
            },
            _ => 0,
        }
    }
}

fn selected_index(window: HWND, picker: &Picker<'_>) -> Option<usize> {
    // SAFETY: The list belongs to this live dialog.
    let selected = unsafe { SendMessageW(GetDlgItem(window, APPS), LB_GETCURSEL, 0, 0) };
    usize::try_from(selected)
        .ok()
        .filter(|index| *index < picker.entries.len())
}

fn build(window: HWND, picker: &Picker<'_>) -> bool {
    let file = Zeroizing::new(
        picker
            .scope
            .file_name
            .unwrap_or(&[])
            .iter()
            .copied()
            .chain([0])
            .collect::<Vec<_>>(),
    );
    let label = if picker.scope.file_name.is_some() {
        file.as_ptr()
    } else {
        localized_wide!("Selected protected file", "Archivo protegido seleccionado")
    };
    let footer = picker.list_height() + 53;
    let access = match picker.scope.mode {
        Some(Mode::View) => localized_wide!(
            "This session requests view access.",
            "Esta sesión solicita acceso de lectura."
        ),
        Some(Mode::Edit) if picker.scope.resuming => {
            localized_wide!(
                "Resuming a draft requires an app with checkpoint support.",
                "Para continuar el borrador, elige una aplicación compatible con puntos de control."
            )
        }
        Some(Mode::Edit) => localized_wide!(
            "This session requests edit access.",
            "Esta sesión solicita permisos de edición."
        ),
        None => localized_wide!(
            "Only approved apps can open protected files.",
            "Solo las aplicaciones autorizadas pueden abrir archivos protegidos."
        ),
    };
    let mut controls = vec![
        (
            w!("STATIC"),
            localized_wide!("Choose protected app", "Elegir aplicación"),
            0,
            HEADING,
            [12, 9, 358, 24],
        ),
        (
            w!("STATIC"),
            label,
            SS_NOPREFIX | SS_ENDELLIPSIS,
            FILE_NAME,
            [12, 37, 358, 14],
        ),
        (
            w!("LISTBOX"),
            w!(""),
            WS_TABSTOP
                | WS_VSCROLL
                | WS_BORDER
                | LBS_OWNERDRAWFIXED as u32
                | LBS_HASSTRINGS as u32
                | LBS_NOTIFY as u32
                | LBS_NOINTEGRALHEIGHT as u32,
            APPS,
            [12, 53, 358, picker.list_height()],
        ),
        (
            w!("STATIC"),
            if picker.entries.is_empty() {
                localized_wide!(
                    "This page has no approved app for the requested access.",
                    "En esta página no hay aplicaciones autorizadas para el acceso solicitado."
                )
            } else {
                localized_wide!(
                    "Other apps are unavailable under vault policy.",
                    "La política de la bóveda no permite usar otras aplicaciones."
                )
            },
            SS_CENTERIMAGE,
            POLICY_NOTE,
            [12, footer + 7, 358, 16],
        ),
        (w!("STATIC"), access, 0, 0, [12, footer + 28, 358, 14]),
        (
            w!("BUTTON"),
            localized_wide!("Cancel", "Cancelar"),
            WS_TABSTOP | BS_DEFPUSHBUTTON as u32,
            IDCANCEL,
            [12, footer + 45, 69, 18],
        ),
        (
            w!("BUTTON"),
            localized_wide!("Continue", "Continuar"),
            WS_TABSTOP | WS_DISABLED | BS_OWNERDRAW as u32,
            CONTINUE,
            [280, footer + 45, 90, 18],
        ),
    ];
    if picker.scope.can_return {
        controls.push((
            w!("BUTTON"),
            localized_wide!("First page", "Primera página"),
            WS_TABSTOP,
            FIRST_PAGE,
            [89, footer + 45, 80, 18],
        ));
    }
    if picker.more {
        controls.push((
            w!("BUTTON"),
            localized_wide!("More apps…", "Más aplicaciones…"),
            WS_TABSTOP,
            NEXT_PAGE,
            [177, footer + 45, 94, 18],
        ));
    }
    if !build_controls(window, &controls) {
        return false;
    }
    // SAFETY: Win32 copies each terminated row label, and the controls own their fonts.
    unsafe {
        SetWindowTextW(
            window,
            localized_wide!("Mexasafe · Local vault", "Mexasafe · Bóveda local"),
        );
        for (id, font) in [
            (HEADING, appearance::font(true, false)),
            (FILE_NAME, appearance::font(false, true)),
            (POLICY_NOTE, appearance::font(false, false)),
        ] {
            SendMessageW(GetDlgItem(window, id), WM_SETFONT, font as WPARAM, 0);
        }
        let list = GetDlgItem(window, APPS);
        let mut size = RECT {
            bottom: ROW_HEIGHT,
            ..RECT::default()
        };
        if MapDialogRect(window, &mut size) == 0
            || SendMessageW(list, LB_SETITEMHEIGHT, 0, size.bottom as LPARAM) < 0
        {
            return false;
        }
        for (index, entry) in picker.entries.iter().enumerate() {
            let label: Vec<_> = format!("{} · {}", entry.label, picker.access_label(entry))
                .encode_utf16()
                .chain([0])
                .collect();
            if SendMessageW(list, LB_ADDSTRING, 0, label.as_ptr() as LPARAM) < 0 {
                return false;
            }
            if picker.scope.selected == Some(entry.profile) {
                SendMessageW(list, LB_SETCURSEL, index, 0);
                EnableWindow(GetDlgItem(window, CONTINUE), 1);
            }
        }
    }
    true
}

fn paint_app(draw: &DRAWITEMSTRUCT, picker: &Picker<'_>) {
    let Some(entry) = picker.entries.get(draw.itemID as usize) else {
        return;
    };
    // SAFETY: The draw structure supplies a valid device context for this one list item.
    unsafe {
        let saved = SaveDC(draw.hDC);
        if saved == 0 {
            return;
        }
        let area = draw.rcItem;
        let selected = draw.itemState & ODS_SELECTED != 0;
        let (background, ink) = if selected {
            appearance::selection_colors()
        } else {
            (GetSysColor(COLOR_WINDOW), GetSysColor(COLOR_WINDOWTEXT))
        };
        SetDCBrushColor(draw.hDC, background);
        FillRect(draw.hDC, &area, GetStockObject(DC_BRUSH));
        SetBkMode(draw.hDC, TRANSPARENT as i32);
        SetTextColor(draw.hDC, ink);
        let center = (area.top + area.bottom) / 2;
        let diameter = (area.bottom - area.top) / 3;
        let x = area.left + 12;
        let y = center - diameter / 2;
        let pen = CreatePen(PS_SOLID, 2, ink);
        if !pen.is_null() {
            SelectObject(draw.hDC, pen);
            SelectObject(draw.hDC, GetStockObject(NULL_BRUSH));
            Ellipse(draw.hDC, x, y, x + diameter, y + diameter);
            if selected {
                SetDCBrushColor(draw.hDC, ink);
                SelectObject(draw.hDC, GetStockObject(DC_BRUSH));
                let inset = (diameter / 4).max(1);
                Ellipse(
                    draw.hDC,
                    x + inset,
                    y + inset,
                    x + diameter - inset,
                    y + diameter - inset,
                );
            }
        }
        let text_x = x + diameter + 13;
        let text = |label: &str, top, bottom, font| {
            let utf16: Vec<_> = label.encode_utf16().collect();
            let mut bounds = RECT {
                left: text_x,
                top,
                right: area.right - 8,
                bottom,
            };
            SelectObject(draw.hDC, font);
            DrawTextW(
                draw.hDC,
                utf16.as_ptr(),
                utf16.len() as i32,
                &mut bounds,
                DT_SINGLELINE | DT_VCENTER | DT_END_ELLIPSIS | DT_NOPREFIX,
            );
        };
        text(
            &entry.label,
            area.top,
            center,
            appearance::font(false, true),
        );
        text(
            picker.access_label(entry),
            center,
            area.bottom,
            appearance::font(false, false),
        );
        appearance::paint_list_rule(draw.hDC, area.left, area.right, area.bottom - 1);
        if draw.itemState & ODS_FOCUS != 0 {
            DrawFocusRect(draw.hDC, &area);
        }
        RestoreDC(draw.hDC, saved);
        if !pen.is_null() {
            DeleteObject(pen);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{
        ptr::null_mut,
        time::{Duration, Instant},
    };

    use super::*;

    #[test]
    #[ignore = "interactive Windows approved-app picker fixture"]
    fn named_app_picker_fixture() {
        let viewer = ProfileId([1; 16]);
        let editor = ProfileId([2; 16]);
        let page = profiles::Page {
            entries: vec![
                profiles::Entry {
                    profile: viewer,
                    label: "Document Viewer".into(),
                    edit_granted: false,
                    checkpoint_resume: false,
                },
                profiles::Entry {
                    profile: editor,
                    label: "Approved document app".into(),
                    edit_granted: true,
                    checkpoint_resume: false,
                },
            ],
            more: false,
        };
        let name: Vec<_> = "Project notes & updates.txt".encode_utf16().collect();
        let scope = AppPickerScope {
            file_name: Some(&name),
            mode: Some(Mode::View),
            selected: Some(viewer),
            metadata: false,
            resuming: false,
            can_return: false,
        };
        appearance::initialize();
        assert!(matches!(
            choose_app(null_mut(), &page, scope, || true),
            Ok(Some(AppChoice::Profile(selected))) if selected == editor
        ));
        assert!(matches!(
            choose_app(null_mut(), &page, AppPickerScope {
                file_name: None,
                mode: Some(Mode::Edit),
                selected: None,
                metadata: false,
                resuming: false,
                can_return: false,
            }, || true),
            Ok(Some(AppChoice::Profile(selected))) if selected == editor
        ));
        let deadline = Instant::now() + Duration::from_millis(800);
        assert!(matches!(
            choose_app(
                null_mut(),
                &page,
                AppPickerScope {
                    file_name: Some(&name),
                    mode: None,
                    selected: Some(editor),
                    metadata: false,
                    resuming: false,
                    can_return: false,
                },
                || Instant::now() < deadline,
            ),
            Ok(None)
        ));
        assert!(Instant::now() >= deadline);
        appearance::release();
    }
}
