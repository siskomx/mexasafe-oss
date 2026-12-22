use std::{cell::RefCell, ptr::null_mut};

use windows_sys::{
    Win32::{
        Foundation::{HWND, LPARAM, LRESULT, POINT, RECT, WPARAM},
        Graphics::Gdi::*,
        System::{LibraryLoader::GetModuleHandleW, SystemServices::SS_OWNERDRAW},
        UI::{
            Accessibility::{HCF_HIGHCONTRASTON, HIGHCONTRASTW},
            Controls::{
                BCM_GETSPLITINFO, BCM_SETSPLITINFO, BCSIF_SIZE, BST_DROPDOWNPUSHED,
                BUTTON_SPLITINFO, CDDS_PREPAINT, CDIS_DISABLED, CDIS_FOCUS, CDIS_SELECTED,
                CDRF_DODEFAULT, CDRF_SKIPDEFAULT, DRAWITEMSTRUCT, NMCUSTOMDRAW, ODS_DISABLED,
                ODS_FOCUS, ODS_NOFOCUSRECT, ODS_SELECTED, ODT_BUTTON, ODT_LISTBOX,
            },
            WindowsAndMessaging::*,
        },
    },
    core::w,
};

use vault_protocol::broker::OpenState;

pub(super) const BACKGROUND: i32 = COLOR_WINDOW;
pub(super) const HOME_PROFILE_STATUS: &str = "Windows Home profile outside Mexasafe encryption";
const INK: u32 = 0x003a210d;
const TEAL: u32 = 0x00566101;
const PRESSED_TEAL: u32 = 0x00465000;
const SPLIT_DROP_WIDTH: i32 = 28;
pub(super) const REVOCATION_NOTICE: i32 = 1900;
pub(super) const REVOCATION_TIMER: usize = 1901;

#[derive(Clone, Copy)]
enum Revocation {
    Closing = 1,
    Discarded = 2,
}

impl Revocation {
    fn labels(self) -> (&'static str, &'static str) {
        use crate::window::home::tr;
        match self {
            Self::Closing => (
                tr(
                    "Locking protected session",
                    "Bloqueando la sesión protegida",
                ),
                tr(
                    "Access ended. Closing the approved app.",
                    "Acceso cerrado. Cerrando el programa autorizado.",
                ),
            ),
            Self::Discarded => (
                tr("Protected session ended", "Terminó la sesión protegida"),
                tr(
                    "Unsaved changes were discarded.",
                    "Se descartaron los cambios sin guardar.",
                ),
            ),
        }
    }
}

fn revocation(state: Option<OpenState>) -> Option<Revocation> {
    match state {
        Some(OpenState::Revoking) => Some(Revocation::Closing),
        Some(OpenState::UnsavedChangesDiscarded | OpenState::KeyRemovedWithUnsavedChanges) => {
            Some(Revocation::Discarded)
        }
        _ => None,
    }
}

pub(super) fn update_revocation(window: HWND, state: Option<OpenState>) {
    // SAFETY: The notice is owned by this UI thread and is destroyed with its parent.
    unsafe {
        let mut notice = GetDlgItem(window, REVOCATION_NOTICE);
        let Some(stage) = revocation(state) else {
            if !notice.is_null() {
                ShowWindow(notice, SW_HIDE);
            }
            KillTimer(window, REVOCATION_TIMER);
            return;
        };
        if notice.is_null() {
            notice = CreateWindowExW(
                0,
                w!("STATIC"),
                w!(""),
                WS_CHILD | WS_CLIPSIBLINGS | SS_OWNERDRAW,
                0,
                0,
                0,
                0,
                window,
                REVOCATION_NOTICE as usize as _,
                GetModuleHandleW(std::ptr::null()),
                std::ptr::null(),
            );
            if notice.is_null() {
                return;
            }
        }
        if IsWindowVisible(notice) != 0
            && GetWindowLongPtrW(notice, GWLP_USERDATA) == stage as isize
        {
            return;
        }
        let (title, detail) = stage.labels();
        let caption: Vec<_> = format!("{title}. {detail}")
            .encode_utf16()
            .chain([0])
            .collect();
        SetWindowLongPtrW(notice, GWLP_USERDATA, stage as isize);
        SetWindowTextW(notice, caption.as_ptr());
        position_revocation(window);
        SetWindowPos(
            notice,
            HWND_TOP,
            0,
            0,
            0,
            0,
            SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE | SWP_SHOWWINDOW,
        );
        InvalidateRect(notice, std::ptr::null(), 1);
        UpdateWindow(notice);
        // This control only contains a fixed outcome, never a document title.
        windows_sys::Win32::UI::Accessibility::NotifyWinEvent(
            EVENT_OBJECT_LIVEREGIONCHANGED,
            notice,
            OBJID_CLIENT,
            0,
        );
        KillTimer(window, REVOCATION_TIMER);
        if matches!(stage, Revocation::Discarded)
            && SetTimer(window, REVOCATION_TIMER, 4500, None) == 0
        {
            ShowWindow(notice, SW_HIDE);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn revocation_notice_requires_the_reported_outcome() {
        for (spanish, word) in [(false, "discarded"), (true, "descartaron")] {
            crate::window::home::in_language(spanish, || {
                assert!(Revocation::Discarded.labels().1.contains(word));
                assert!(!Revocation::Closing.labels().1.contains(word));
            });
        }
        for state in [
            None,
            Some(OpenState::Pending),
            Some(OpenState::Ended),
            Some(OpenState::SaveUnconfirmed),
            Some(OpenState::KeyRemoved),
        ] {
            assert!(revocation(state).is_none());
        }
        assert!(matches!(
            revocation(Some(OpenState::Revoking)),
            Some(Revocation::Closing)
        ));
        for state in [
            OpenState::UnsavedChangesDiscarded,
            OpenState::KeyRemovedWithUnsavedChanges,
        ] {
            assert!(matches!(
                revocation(Some(state)),
                Some(Revocation::Discarded)
            ));
        }
    }
}

pub(super) fn position_revocation(window: HWND) {
    // SAFETY: The notice and its parent are live HWNDs on the calling thread.
    unsafe {
        let notice = GetDlgItem(window, REVOCATION_NOTICE);
        let mut area = RECT::default();
        if notice.is_null() || GetClientRect(window, &mut area) == 0 {
            return;
        }
        let width = (area.right - 48).clamp(1, 486);
        let height = 165;
        SetWindowPos(
            notice,
            HWND_TOP,
            (area.right - width) / 2,
            125,
            width,
            height,
            SWP_NOACTIVATE,
        );
    }
}

pub(super) fn draw_revocation(lparam: LPARAM) -> LRESULT {
    // SAFETY: WM_DRAWITEM supplies the live notice, drawing context, and update rectangle.
    unsafe {
        let draw = &*(lparam as *const DRAWITEMSTRUCT);
        let closed =
            GetWindowLongPtrW(draw.hwndItem, GWLP_USERDATA) == Revocation::Discarded as isize;
        let dc = draw.hDC;
        let saved = SaveDC(dc);
        if saved == 0 {
            return 0;
        }
        let rect = draw.rcItem;
        let contrast = high_contrast();
        let ink = if contrast {
            GetSysColor(COLOR_WINDOWTEXT)
        } else {
            INK
        };
        let accent = if contrast { ink } else { TEAL };
        FillRect(dc, &rect, GetSysColorBrush(COLOR_WINDOW));
        let brush = GetStockObject(DC_BRUSH);
        SetDCBrushColor(dc, if contrast { ink } else { 0x00c8b9ad });
        FrameRect(dc, &rect, brush);
        SetBkMode(dc, TRANSPARENT as i32);
        SetTextColor(dc, ink);
        SelectObject(dc, font(false, true));
        let line = |text: &str, top, bottom| {
            let units: Vec<_> = text.encode_utf16().collect();
            let mut row = RECT {
                left: 16,
                right: rect.right - 16,
                top,
                bottom,
            };
            DrawTextW(
                dc,
                units.as_ptr(),
                units.len() as i32,
                &mut row,
                DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX,
            );
        };
        let stage = if closed {
            Revocation::Discarded
        } else {
            Revocation::Closing
        };
        let (title, detail) = stage.labels();
        line(title, 17, 46);
        SelectObject(dc, font(false, false));
        line(detail, 49, 76);
        let center = rect.right / 2;
        let pen = CreatePen(PS_SOLID, 3, accent);
        SelectObject(dc, pen);
        SelectObject(dc, GetStockObject(NULL_BRUSH));
        RoundRect(dc, center - 11, 92, center + 11, 123, 18, 18);
        SelectObject(dc, GetSysColorBrush(COLOR_WINDOW));
        RoundRect(dc, center - 18, 108, center + 18, 139, 7, 7);
        SetDCBrushColor(dc, accent);
        FillRect(
            dc,
            &RECT {
                left: center - 2,
                top: 118,
                right: center + 2,
                bottom: 130,
            },
            brush,
        );
        RestoreDC(dc, saved);
        DeleteObject(pen);
    }
    1
}

thread_local! {
    static FONTS: RefCell<Option<Fonts>> = const { RefCell::new(None) };
}

struct Fonts {
    body: HFONT,
    emphasis: HFONT,
    heading: HFONT,
    section: HFONT,
}

pub(super) fn initialize() {
    let create = |height, weight| {
        // SAFETY: The face name is terminated and the result is owned by this window.
        unsafe {
            CreateFontW(
                height,
                0,
                0,
                0,
                weight,
                0,
                0,
                0,
                1,
                0,
                0,
                0,
                0,
                w!("Segoe UI"),
            )
        }
    };
    FONTS.with(|fonts| {
        fonts.replace(Some(Fonts {
            body: create(-15, 400),
            emphasis: create(-15, 600),
            heading: create(-31, 700),
            section: create(-20, 700),
        }));
    });
}

pub(super) fn release() {
    if let Some(fonts) = FONTS.with(|fonts| fonts.take()) {
        for font in [fonts.body, fonts.emphasis, fonts.heading, fonts.section] {
            // SAFETY: Child controls have been destroyed and these handles were created here.
            unsafe { DeleteObject(font) };
        }
    }
}

pub(super) fn emphasis_font() -> HFONT {
    let emphasis =
        FONTS.with_borrow(|fonts| fonts.as_ref().map_or(null_mut(), |fonts| fonts.emphasis));
    if emphasis.is_null() {
        font(false, false)
    } else {
        emphasis
    }
}

pub(super) fn font(heading: bool, section: bool) -> HFONT {
    let selected = FONTS.with_borrow(|fonts| {
        fonts.as_ref().map_or(null_mut(), |fonts| {
            if heading {
                fonts.heading
            } else if section {
                fonts.section
            } else {
                fonts.body
            }
        })
    });
    if selected.is_null() {
        // SAFETY: The stock object is owned by Windows.
        unsafe { GetStockObject(DEFAULT_GUI_FONT) }
    } else {
        selected
    }
}

pub(super) fn control_color(wparam: WPARAM) -> LRESULT {
    // SAFETY: The control-color message supplies a valid drawing context.
    unsafe {
        let dc = wparam as HDC;
        SetTextColor(
            dc,
            if high_contrast() {
                GetSysColor(COLOR_WINDOWTEXT)
            } else {
                INK
            },
        );
        SetBkMode(dc, TRANSPARENT as i32);
        GetSysColorBrush(BACKGROUND) as LRESULT
    }
}

pub(super) fn warning_control_color(wparam: WPARAM) -> LRESULT {
    if high_contrast() {
        return control_color(wparam);
    }
    // SAFETY: WM_CTLCOLORSTATIC supplies the live control DC. Windows owns the stock brush.
    unsafe {
        let dc = wparam as HDC;
        let background = 0x00ddf0ff;
        SetBkColor(dc, background);
        SetDCBrushColor(dc, background);
        SetTextColor(dc, 0x00172d54);
        GetStockObject(DC_BRUSH) as LRESULT
    }
}

pub(super) fn highlight_control_color(wparam: WPARAM) -> LRESULT {
    let (background, foreground) = selection_colors();
    // SAFETY: WM_CTLCOLORSTATIC supplies a live device context.
    unsafe {
        let dc = wparam as HDC;
        SetBkColor(dc, background);
        SetDCBrushColor(dc, background);
        SetTextColor(dc, foreground);
        GetStockObject(DC_BRUSH) as LRESULT
    }
}

pub(super) fn paint_warning_icon(dc: HDC, rect: RECT) {
    let size = (rect.right - rect.left).min(rect.bottom - rect.top);
    let center = (rect.left + rect.right) / 2;
    let top = (rect.top + rect.bottom - size) / 2;
    let bottom = top + size * 7 / 8;
    let weight = (size / 20).max(1);
    // SAFETY: The caller provides the live paint context of the warning control.
    unsafe {
        let saved = SaveDC(dc);
        if saved == 0 {
            return;
        }
        FillRect(dc, &rect, GetSysColorBrush(BACKGROUND));
        let color = if high_contrast() {
            GetSysColor(COLOR_WINDOWTEXT)
        } else {
            0x000077b5
        };
        let pen = CreatePen(PS_SOLID, weight, color);
        if !pen.is_null() {
            SelectObject(dc, pen);
            let half = size * 2 / 5;
            let peak = POINT {
                x: center,
                y: top + size / 8,
            };
            let outline = [
                peak,
                POINT {
                    x: center - half,
                    y: bottom,
                },
                POINT {
                    x: center + half,
                    y: bottom,
                },
                peak,
            ];
            Polyline(dc, outline.as_ptr(), outline.len() as i32);
            SetDCBrushColor(dc, color);
            let brush = GetStockObject(DC_BRUSH);
            FillRect(
                dc,
                &RECT {
                    left: center - weight / 2,
                    top: top + size * 3 / 8,
                    right: center + weight,
                    bottom: top + size * 5 / 8,
                },
                brush,
            );
            SelectObject(dc, brush);
            Ellipse(
                dc,
                center - weight / 2,
                top + size * 11 / 16,
                center + weight,
                top + size * 11 / 16 + weight,
            );
        }
        RestoreDC(dc, saved);
        if !pen.is_null() {
            DeleteObject(pen);
        }
    }
}

pub(super) fn selection_colors() -> (u32, u32) {
    if high_contrast() {
        // SAFETY: Windows owns these system colors.
        unsafe {
            (
                GetSysColor(COLOR_HIGHLIGHT),
                GetSysColor(COLOR_HIGHLIGHTTEXT),
            )
        }
    } else {
        (0x00edf2e2, INK)
    }
}

pub(super) fn paint_file_icon(dc: HDC, left: i32, top: i32, color: u32) {
    paint_scaled_file_icon(dc, left, top, 1, color);
}

pub(super) fn paint_resume_file_icon(dc: HDC, area: RECT) {
    let scale = ((area.bottom - area.top) / 18).max(1);
    let left = area.left + (area.right - area.left - 15 * scale) / 2;
    let top = area.top + (area.bottom - area.top - 18 * scale) / 2;
    let color = if high_contrast() {
        // SAFETY: Windows owns the system color.
        unsafe { GetSysColor(COLOR_WINDOWTEXT) }
    } else {
        TEAL
    };
    paint_scaled_file_icon(dc, left, top, scale, color);
}

fn paint_scaled_file_icon(dc: HDC, left: i32, top: i32, scale: i32, color: u32) {
    // SAFETY: The caller passes its live paint DC. The stock brush belongs to Windows.
    unsafe {
        let previous = SetDCBrushColor(dc, color);
        let brush = GetStockObject(DC_BRUSH);
        for inset in 0..scale {
            FrameRect(
                dc,
                &RECT {
                    left: left + inset,
                    top: top + inset,
                    right: left + 15 * scale - inset,
                    bottom: top + 18 * scale - inset,
                },
                brush,
            );
        }
        for offset in [5, 9] {
            FillRect(
                dc,
                &RECT {
                    left: left + 4 * scale,
                    top: top + offset * scale,
                    right: left + 11 * scale,
                    bottom: top + (offset + 1) * scale,
                },
                brush,
            );
        }
        SetDCBrushColor(dc, previous);
    }
}

pub(super) fn paint_list_rule(dc: HDC, left: i32, right: i32, y: i32) {
    // SAFETY: The caller passes its live paint DC. The stock brush belongs to Windows.
    unsafe {
        let color = if high_contrast() {
            GetSysColor(COLOR_WINDOWTEXT)
        } else {
            0x00e9e3dc
        };
        let previous = SetDCBrushColor(dc, color);
        FillRect(
            dc,
            &RECT {
                left,
                top: y,
                right,
                bottom: y + 1,
            },
            GetStockObject(DC_BRUSH),
        );
        SetDCBrushColor(dc, previous);
    }
}

pub(super) fn paint_list_outline(dc: HDC, bounds: &RECT) {
    // SAFETY: The caller supplies the live paint DC and the stock brush belongs to Windows.
    unsafe {
        let color = if high_contrast() {
            GetSysColor(COLOR_WINDOWTEXT)
        } else {
            0x00ccc1b1
        };
        let previous = SetDCBrushColor(dc, color);
        FrameRect(dc, bounds, GetStockObject(DC_BRUSH));
        SetDCBrushColor(dc, previous);
    }
}

pub(super) fn paint_migration_stages(dc: HDC, bounds: RECT, ready: bool) {
    let width = bounds.right - bounds.left;
    let y = (bounds.top + bounds.bottom) / 2;
    let radius = 13.min((bounds.bottom - bounds.top) / 2);
    let centers = [1, 3, 5].map(|column| bounds.left + width * column / 6);
    // SAFETY: The caller supplies the live owner-draw DC. Windows owns the stock objects.
    unsafe {
        let saved = SaveDC(dc);
        if saved == 0 {
            return;
        }
        let contrast = high_contrast();
        let (done, pending, tick) = if contrast {
            (
                GetSysColor(COLOR_HIGHLIGHT),
                GetSysColor(COLOR_WINDOWTEXT),
                GetSysColor(COLOR_HIGHLIGHTTEXT),
            )
        } else {
            (TEAL, 0x00bcae9e, 0xffffff)
        };
        FillRect(dc, &bounds, GetSysColorBrush(COLOR_WINDOW));
        let brush = GetStockObject(DC_BRUSH);
        SelectObject(dc, brush);
        SelectObject(dc, GetStockObject(DC_PEN));
        for (index, pair) in centers.windows(2).enumerate() {
            SetDCBrushColor(dc, if index == 0 || ready { done } else { pending });
            FillRect(
                dc,
                &RECT {
                    left: pair[0] + radius + 3,
                    right: pair[1] - radius - 3,
                    top: y - 1,
                    bottom: y + 1,
                },
                brush,
            );
        }
        for (index, x) in centers.into_iter().enumerate() {
            let complete = index < 2 || ready;
            SetDCBrushColor(
                dc,
                if complete {
                    done
                } else {
                    GetSysColor(COLOR_WINDOW)
                },
            );
            SetDCPenColor(dc, if complete { done } else { pending });
            Ellipse(dc, x - radius, y - radius, x + radius, y + radius);
            if complete {
                let check = CreatePen(PS_SOLID, 2, tick);
                if !check.is_null() {
                    let previous = SelectObject(dc, check);
                    Polyline(
                        dc,
                        [
                            POINT { x: x - 5, y },
                            POINT { x: x - 1, y: y + 4 },
                            POINT { x: x + 6, y: y - 4 },
                        ]
                        .as_ptr(),
                        3,
                    );
                    SelectObject(dc, previous);
                    DeleteObject(check);
                }
            }
        }
        RestoreDC(dc, saved);
    }
}

pub(super) fn refresh_system_colors(window: HWND) {
    // Include child controls when a Windows contrast theme supersedes dark mode.
    // Queue the repaint so Windows can finish processing its settings change.
    unsafe {
        RedrawWindow(
            window,
            std::ptr::null(),
            null_mut(),
            RDW_INVALIDATE | RDW_ERASE | RDW_ALLCHILDREN | RDW_FRAME,
        );
    }
}

pub(super) fn invalidate(window: HWND) {
    // SAFETY: The caller supplies the live desktop window.
    unsafe { InvalidateRect(window, std::ptr::null(), 1) };
}

pub(super) fn paint_locked(window: HWND) -> LRESULT {
    // SAFETY: WM_PAINT owns the update region until EndPaint. The GDI objects are restored before deletion.
    unsafe {
        let mut paint = PAINTSTRUCT::default();
        let dc = BeginPaint(window, &mut paint);
        let saved = SaveDC(dc);
        if saved != 0 {
            let color = if high_contrast() {
                GetSysColor(COLOR_WINDOWTEXT)
            } else {
                TEAL
            };
            let pen = CreatePen(PS_SOLID, 4, color);
            let brush = CreateSolidBrush(color);
            SelectObject(dc, pen);
            SelectObject(dc, GetStockObject(NULL_BRUSH));
            RoundRect(dc, 335, 77, 371, 124, 28, 28);
            SelectObject(dc, GetSysColorBrush(BACKGROUND));
            RoundRect(dc, 324, 109, 382, 151, 10, 10);
            SelectObject(dc, brush);
            Ellipse(dc, 349, 122, 357, 130);
            FillRect(
                dc,
                &RECT {
                    left: 351,
                    top: 128,
                    right: 355,
                    bottom: 140,
                },
                brush,
            );
            RestoreDC(dc, saved);
            DeleteObject(pen);
            DeleteObject(brush);
        }
        EndPaint(window, &paint);
    }
    0
}

pub(super) fn paint_service(window: HWND) -> LRESULT {
    // SAFETY: WM_PAINT owns this update region for the duration of BeginPaint and EndPaint.
    unsafe {
        let mut paint = PAINTSTRUCT::default();
        let dc = BeginPaint(window, &mut paint);
        let contrast = high_contrast();
        let border = if contrast {
            GetSysColor(COLOR_WINDOWTEXT)
        } else {
            0x00c8b9ad
        };
        let brush = CreateSolidBrush(border);
        FrameRect(
            dc,
            &RECT {
                left: 28,
                top: 92,
                right: 678,
                bottom: 188,
            },
            brush,
        );
        DeleteObject(brush);

        let saved = SaveDC(dc);
        if saved != 0 {
            let lock = if contrast {
                GetSysColor(COLOR_WINDOWTEXT)
            } else {
                0x002c2cb9
            };
            let pen = CreatePen(PS_SOLID, 3, lock);
            SelectObject(dc, pen);
            SelectObject(dc, GetStockObject(NULL_BRUSH));
            RoundRect(dc, 57, 118, 77, 148, 16, 16);

            let brush = CreateSolidBrush(lock);
            SelectObject(dc, brush);
            RoundRect(dc, 51, 134, 83, 158, 5, 5);
            let hole = GetSysColorBrush(BACKGROUND);
            FillRect(
                dc,
                &RECT {
                    left: 65,
                    top: 141,
                    right: 69,
                    bottom: 151,
                },
                hole,
            );
            RestoreDC(dc, saved);
            DeleteObject(pen);
            DeleteObject(brush);
        }
        EndPaint(window, &paint);
    }
    0
}

pub(super) fn draw_file_row(lparam: LPARAM, show_access: bool, selected_inset: i32) -> LRESULT {
    // SAFETY: The list box supplies this drawing context and item ID synchronously.
    unsafe {
        let draw = &*(lparam as *const DRAWITEMSTRUCT);
        if draw.CtlType != ODT_LISTBOX || draw.itemID == u32::MAX {
            return 0;
        }
        let index = draw.itemID as usize;
        let length = SendMessageW(draw.hwndItem, LB_GETTEXTLEN, index, 0);
        if length <= 0 {
            return 0;
        }
        let mut label = vec![0u16; length as usize + 1];
        let length = SendMessageW(
            draw.hwndItem,
            LB_GETTEXT,
            index,
            label.as_mut_ptr() as LPARAM,
        );
        if length <= 0 {
            return 0;
        }
        let label = &label[..length as usize];
        let selected = draw.itemState & ODS_SELECTED != 0;
        let contrast = high_contrast();
        let (background, foreground, accent, divider) = if contrast {
            let background = GetSysColor(if selected {
                COLOR_HIGHLIGHT
            } else {
                COLOR_WINDOW
            });
            let ink = GetSysColor(if selected {
                COLOR_HIGHLIGHTTEXT
            } else {
                COLOR_WINDOWTEXT
            });
            (background, ink, ink, ink)
        } else if selected {
            (
                if show_access { 0x00eee8da } else { 0x00edf2e2 },
                INK,
                TEAL,
                0x00d8cabb,
            )
        } else {
            (0x00ffffff, INK, 0x0076614b, 0x00e9e3dc)
        };
        let saved = SaveDC(draw.hDC);
        if saved == 0 {
            return 0;
        }
        let row = draw.rcItem;
        SetDCBrushColor(draw.hDC, background);
        let brush = GetStockObject(DC_BRUSH);
        FillRect(draw.hDC, &row, brush);
        SetDCBrushColor(draw.hDC, divider);
        FillRect(
            draw.hDC,
            &RECT {
                top: row.bottom - 1,
                ..row
            },
            brush,
        );
        SetDCBrushColor(draw.hDC, accent);
        if selected {
            FillRect(
                draw.hDC,
                &RECT {
                    right: row.left + 3,
                    ..row
                },
                brush,
            );
        }
        paint_file_icon(draw.hDC, row.left + 15, row.top + 10, accent);
        SelectObject(draw.hDC, font(false, false));
        SetBkMode(draw.hDC, TRANSPARENT as i32);
        SetTextColor(draw.hDC, foreground);
        let format = DT_SINGLELINE | DT_VCENTER | DT_END_ELLIPSIS | DT_NOPREFIX;
        let access_x = row.left + 494;
        let split = if show_access {
            label.windows(3).position(|part| part == [32; 3])
        } else {
            None
        };
        let name = split.map_or(label, |index| &label[..index]);
        DrawTextW(
            draw.hDC,
            name.as_ptr(),
            name.len() as i32,
            &mut RECT {
                left: row.left + 42,
                right: if show_access {
                    access_x - 12
                } else {
                    row.right - 12 - if selected { selected_inset } else { 0 }
                },
                ..row
            },
            format,
        );
        if let Some(index) = split {
            let access = &label[index + 3..];
            DrawTextW(
                draw.hDC,
                access.as_ptr(),
                access.len() as i32,
                &mut RECT {
                    left: access_x,
                    right: row.right - 12,
                    ..row
                },
                format,
            );
        }
        if draw.itemState & ODS_FOCUS != 0 && draw.itemState & ODS_NOFOCUSRECT == 0 {
            let mut focus = row;
            InflateRect(&mut focus, -4, -3);
            DrawFocusRect(draw.hDC, &focus);
        }
        RestoreDC(draw.hDC, saved);
    }
    1
}

pub(super) fn draw_button(lparam: LPARAM) -> LRESULT {
    // SAFETY: WM_DRAWITEM supplies a valid DRAWITEMSTRUCT for this synchronous call.
    unsafe {
        let draw = &*(lparam as *const DRAWITEMSTRUCT);
        if draw.CtlType != ODT_BUTTON {
            return 0;
        }
        let disabled = draw.itemState & ODS_DISABLED != 0;
        let selected = draw.itemState & ODS_SELECTED != 0;
        let contrast = high_contrast();
        let custom = !disabled && !contrast;
        let brush = if custom {
            CreateSolidBrush(if selected { PRESSED_TEAL } else { TEAL })
        } else {
            GetSysColorBrush(if selected {
                COLOR_HIGHLIGHT
            } else {
                COLOR_BTNFACE
            })
        };
        if custom {
            let r = draw.rcItem;
            let region = CreateRoundRectRgn(r.left, r.top, r.right + 1, r.bottom + 1, 10, 10);
            if region.is_null() {
                FillRect(draw.hDC, &r, brush);
            } else {
                FillRect(draw.hDC, &r, GetSysColorBrush(COLOR_WINDOW));
                FillRgn(draw.hDC, region, brush);
                DeleteObject(region);
            }
            DeleteObject(brush);
        } else {
            FillRect(draw.hDC, &draw.rcItem, brush);
            if contrast {
                let edge = if disabled {
                    COLOR_GRAYTEXT
                } else {
                    COLOR_BTNTEXT
                };
                FrameRect(draw.hDC, &draw.rcItem, GetSysColorBrush(edge));
            }
        }
        let saved = SaveDC(draw.hDC);
        if saved != 0 {
            SelectObject(draw.hDC, font(false, false));
            SetBkMode(draw.hDC, TRANSPARENT as i32);
            SetTextColor(
                draw.hDC,
                if custom {
                    0xffffff
                } else if disabled {
                    GetSysColor(COLOR_GRAYTEXT)
                } else if selected {
                    GetSysColor(COLOR_HIGHLIGHTTEXT)
                } else {
                    GetSysColor(COLOR_BTNTEXT)
                },
            );
            let mut rect = draw.rcItem;
            let mut label = [0u16; 272];
            let length = GetWindowTextW(draw.hwndItem, label.as_mut_ptr(), label.len() as i32);
            rect.left += 6;
            rect.right -= 6;
            DrawTextW(
                draw.hDC,
                label.as_ptr(),
                length,
                &mut rect,
                DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX | DT_END_ELLIPSIS,
            );
            if draw.itemState & ODS_FOCUS != 0 && draw.itemState & ODS_NOFOCUSRECT == 0 {
                rect = draw.rcItem;
                InflateRect(&mut rect, -4, -4);
                DrawFocusRect(draw.hDC, &rect);
            }
            RestoreDC(draw.hDC, saved);
        }
    }
    1
}

pub(super) fn set_split_button_width(button: HWND) {
    let mut split = BUTTON_SPLITINFO {
        mask: BCSIF_SIZE,
        ..Default::default()
    };
    // SAFETY: Both messages complete synchronously and the control owns its glyph.
    unsafe {
        if SendMessageW(button, BCM_GETSPLITINFO, 0, (&raw mut split) as LPARAM) != 0 {
            split.size.cx = SPLIT_DROP_WIDTH;
            SendMessageW(button, BCM_SETSPLITINFO, 0, (&raw const split) as LPARAM);
        }
    }
}

pub(super) fn draw_split_button(draw: &NMCUSTOMDRAW) -> LRESULT {
    if draw.dwDrawStage != CDDS_PREPAINT || draw.uItemState & CDIS_DISABLED != 0 || high_contrast()
    {
        return CDRF_DODEFAULT as LRESULT;
    }

    let RECT {
        left,
        top,
        right,
        bottom,
    } = draw.rc;
    let mut split = BUTTON_SPLITINFO {
        mask: BCSIF_SIZE,
        ..Default::default()
    };
    // SAFETY: The notification holds a live DC and a split control on this UI thread.
    unsafe {
        if SendMessageW(
            draw.hdr.hwndFrom,
            BCM_GETSPLITINFO,
            0,
            (&raw mut split) as LPARAM,
        ) == 0
            || !(12..right - left - 32).contains(&split.size.cx)
        {
            return CDRF_DODEFAULT as LRESULT;
        }
        let saved = SaveDC(draw.hdc);
        if saved == 0 {
            return CDRF_DODEFAULT as LRESULT;
        }
        let divider = right - split.size.cx;
        let pressed = draw.uItemState & CDIS_SELECTED != 0
            || SendMessageW(draw.hdr.hwndFrom, BM_GETSTATE, 0, 0) as u32 & BST_DROPDOWNPUSHED != 0;
        SelectObject(draw.hdc, GetStockObject(NULL_PEN));
        SelectObject(draw.hdc, GetStockObject(DC_BRUSH));
        SetDCBrushColor(draw.hdc, if pressed { PRESSED_TEAL } else { TEAL });
        RoundRect(draw.hdc, left, top, right, bottom, 11, 11);

        let mut text = RECT {
            left: left + 6,
            right: divider - 6,
            ..draw.rc
        };
        let mut label = [0u16; 272];
        let length = GetWindowTextW(draw.hdr.hwndFrom, label.as_mut_ptr(), label.len() as i32);
        SelectObject(draw.hdc, emphasis_font());
        SetBkMode(draw.hdc, TRANSPARENT as i32);
        SetTextColor(draw.hdc, 0xffffff);
        DrawTextW(
            draw.hdc,
            label.as_ptr(),
            length,
            &mut text,
            DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX | DT_END_ELLIPSIS,
        );

        let x = (divider + right) / 2;
        let y = (top + bottom) / 2;
        SelectObject(draw.hdc, GetStockObject(DC_PEN));
        SetDCPenColor(draw.hdc, 0x00b0c5ab);
        MoveToEx(draw.hdc, divider, top + 2, null_mut());
        LineTo(draw.hdc, divider, bottom - 2);
        SetDCPenColor(draw.hdc, 0xffffff);
        Polyline(
            draw.hdc,
            [
                POINT { x: x - 4, y: y - 2 },
                POINT { x, y: y + 2 },
                POINT { x: x + 4, y: y - 2 },
            ]
            .as_ptr(),
            3,
        );

        if draw.uItemState & CDIS_FOCUS != 0
            && SendMessageW(draw.hdr.hwndFrom, WM_QUERYUISTATE, 0, 0) as u32 & UISF_HIDEFOCUS == 0
        {
            InflateRect(&mut text, -4, -4);
            DrawFocusRect(draw.hdc, &text);
        }
        RestoreDC(draw.hdc, saved);
    }
    CDRF_SKIPDEFAULT as LRESULT
}

pub(super) fn high_contrast() -> bool {
    let mut settings = HIGHCONTRASTW {
        cbSize: size_of::<HIGHCONTRASTW>() as u32,
        ..Default::default()
    };
    // SAFETY: Windows writes the high-contrast settings into the initialized structure.
    unsafe {
        SystemParametersInfoW(
            SPI_GETHIGHCONTRAST,
            settings.cbSize,
            (&raw mut settings).cast(),
            0,
        ) != 0
            && settings.dwFlags & HCF_HIGHCONTRASTON != 0
    }
}
