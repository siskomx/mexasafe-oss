use std::ptr::null;

use vault_protocol::broker::OpenState;
use windows_sys::{
    Win32::{
        Foundation::{HWND, LPARAM, WPARAM},
        Graphics::Gdi::*,
        System::{
            LibraryLoader::GetModuleHandleW,
            SystemServices::{SS_ENDELLIPSIS, SS_NOPREFIX, SS_OWNERDRAW},
        },
        UI::{Controls::DRAWITEMSTRUCT, WindowsAndMessaging::*},
    },
    core::w,
};
use zeroize::Zeroizing;

use super::super::appearance;
use super::{EntryDialogTemplate, build_controls};

const LOCK_NOW: i32 = 101;
const OPEN_VAULT: i32 = 102;
const HEADING: i32 = 103;
const SESSION_ICON: i32 = 104;
const FILE_NAME: i32 = 105;
const FILE_ICON: i32 = 106;
const AUTHORIZED: i32 = 107;
const KEY_STATUS: i32 = 108;
const CHECK_SESSION: usize = 1;

pub(crate) enum ActiveSessionAction {
    Lock,
    OpenVault,
}

pub(crate) fn active_session_state(state: OpenState) -> bool {
    matches!(
        state,
        OpenState::Active
            | OpenState::SaveBusy
            | OpenState::SavePaused
            | OpenState::SaveBlockedByProtection
    )
}

struct Overview<'a> {
    file: *const u16,
    active: &'a dyn Fn() -> bool,
}

pub(crate) fn show_active_session(
    window: HWND,
    file: Option<&[u16]>,
    active: impl Fn() -> bool,
) -> Option<ActiveSessionAction> {
    if !active() {
        return None;
    }
    let file = file.map(|name| Zeroizing::new(name.iter().copied().chain([0]).collect::<Vec<_>>()));
    let overview = Overview {
        file: file.as_ref().map_or(
            localized_wide!("Protected file", "Archivo protegido"),
            |name| name.as_ptr(),
        ),
        active: &active,
    };
    let template = EntryDialogTemplate::new(382, 152);
    // SAFETY: The aligned template and all scoped strings and callbacks outlive the modal dialog.
    let result = unsafe {
        DialogBoxIndirectParamW(
            GetModuleHandleW(null()),
            &raw const template.dialog,
            window,
            Some(active_session_dialog),
            std::ptr::from_ref(&overview).addr() as LPARAM,
        )
    };
    match result as i32 {
        LOCK_NOW if active() => Some(ActiveSessionAction::Lock),
        OPEN_VAULT if active() => Some(ActiveSessionAction::OpenVault),
        _ => None,
    }
}

unsafe extern "system" fn active_session_dialog(
    window: HWND,
    message: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> isize {
    // SAFETY: The dialog lifetime is bounded by the synchronous call and Win32 supplies native
    // drawing parameters only for the matching messages.
    unsafe {
        if message == WM_INITDIALOG {
            let overview = &*(lparam as *const Overview<'_>);
            SetWindowLongPtrW(window, GWLP_USERDATA, lparam);
            if !(overview.active)()
                || !build(window, overview.file)
                || SetTimer(window, CHECK_SESSION, 125, None) == 0
            {
                SetDlgItemTextW(window, FILE_NAME, w!(""));
                EndDialog(window, IDCANCEL as isize);
            }
            return 1;
        }
        let pointer = GetWindowLongPtrW(window, GWLP_USERDATA) as *const Overview<'_>;
        let Some(overview) = pointer.as_ref() else {
            return 0;
        };
        let close = |action| {
            SetDlgItemTextW(window, FILE_NAME, w!(""));
            EndDialog(window, action as isize);
            1
        };
        match message {
            WM_TIMER if wparam == CHECK_SESSION && !(overview.active)() => close(IDCANCEL),
            WM_CLOSE => close(IDCANCEL),
            WM_NCDESTROY => {
                KillTimer(window, CHECK_SESSION);
                SetWindowLongPtrW(window, GWLP_USERDATA, 0);
                0
            }
            WM_CTLCOLORSTATIC if GetDlgCtrlID(lparam as HWND) == AUTHORIZED => {
                let dc = wparam as HDC;
                let (background, ink) = appearance::selection_colors();
                SetBkColor(dc, background);
                SetTextColor(dc, ink);
                SetDCBrushColor(dc, background);
                GetStockObject(DC_BRUSH) as isize
            }
            WM_CTLCOLORDLG | WM_CTLCOLORSTATIC => appearance::control_color(wparam),
            WM_DRAWITEM if wparam == SESSION_ICON as usize => {
                let draw = &*(lparam as *const DRAWITEMSTRUCT);
                draw_lock_icon(draw);
                1
            }
            WM_DRAWITEM if wparam == FILE_ICON as usize => {
                let draw = &*(lparam as *const DRAWITEMSTRUCT);
                let color = GetSysColor(COLOR_WINDOWTEXT);
                FillRect(
                    draw.hDC,
                    &draw.rcItem,
                    GetSysColorBrush(appearance::BACKGROUND),
                );
                appearance::paint_file_icon(
                    draw.hDC,
                    draw.rcItem.left + 3,
                    draw.rcItem.top + 5,
                    color,
                );
                1
            }
            WM_DRAWITEM => appearance::draw_button(lparam),
            WM_COMMAND => match wparam as u16 as i32 {
                action @ (LOCK_NOW | OPEN_VAULT) if (overview.active)() => close(action),
                IDCANCEL | LOCK_NOW | OPEN_VAULT => close(IDCANCEL),
                _ => 0,
            },
            _ => 0,
        }
    }
}

fn build(window: HWND, file: *const u16) -> bool {
    use windows_sys::Win32::System::SystemServices::{SS_CENTER, SS_CENTERIMAGE, SS_ETCHEDFRAME};

    let controls = [
        (
            w!("STATIC"),
            w!(""),
            SS_OWNERDRAW,
            SESSION_ICON,
            [15, 14, 54, 35],
        ),
        (
            w!("STATIC"),
            localized_wide!("Protected session active", "Sesión protegida activa"),
            0,
            HEADING,
            [76, 20, 290, 27],
        ),
        (
            w!("STATIC"),
            localized_wide!(
                "✓ Security key verified for this session",
                "✓ Llave verificada para esta sesión"
            ),
            0,
            KEY_STATUS,
            [20, 55, 330, 18],
        ),
        (w!("STATIC"), w!(""), SS_ETCHEDFRAME, 0, [15, 77, 352, 33]),
        (
            w!("STATIC"),
            w!(""),
            SS_OWNERDRAW,
            FILE_ICON,
            [21, 85, 18, 16],
        ),
        (
            w!("STATIC"),
            file,
            SS_NOPREFIX | SS_ENDELLIPSIS,
            FILE_NAME,
            [46, 87, 246, 14],
        ),
        (
            w!("STATIC"),
            localized_wide!("Authorized", "Autorizado"),
            SS_CENTER | SS_CENTERIMAGE,
            AUTHORIZED,
            [295, 84, 65, 19],
        ),
        (
            w!("BUTTON"),
            localized_wide!("Lock now", "Bloquear ahora"),
            WS_TABSTOP | BS_OWNERDRAW as u32,
            LOCK_NOW,
            [15, 123, 112, 19],
        ),
        (
            w!("BUTTON"),
            localized_wide!("Open vault", "Abrir bóveda"),
            WS_TABSTOP,
            OPEN_VAULT,
            [139, 123, 94, 19],
        ),
        (
            w!("BUTTON"),
            localized_wide!("Close", "Cerrar"),
            WS_TABSTOP | BS_DEFPUSHBUTTON as u32,
            IDCANCEL,
            [298, 123, 69, 19],
        ),
    ];
    if !build_controls(window, &controls) {
        return false;
    }
    // SAFETY: The fonts and child controls belong to the dialog's live UI thread.
    unsafe {
        SetWindowTextW(
            window,
            localized_wide!(
                "Mexasafe · Protected session",
                "Mexasafe · Sesión protegida"
            ),
        );
        SendMessageW(
            GetDlgItem(window, HEADING),
            WM_SETFONT,
            appearance::font(true, false) as WPARAM,
            0,
        );
        SendMessageW(
            GetDlgItem(window, FILE_NAME),
            WM_SETFONT,
            appearance::font(false, true) as WPARAM,
            0,
        );
        SendMessageW(
            GetDlgItem(window, KEY_STATUS),
            WM_SETFONT,
            appearance::font(false, false) as WPARAM,
            0,
        );
    }
    true
}

pub(super) fn draw_lock_icon(draw: &DRAWITEMSTRUCT) {
    // SAFETY: The caller provides the current owner-draw device context.
    unsafe {
        let saved = SaveDC(draw.hDC);
        if saved == 0 {
            return;
        }
        let rect = draw.rcItem;
        let size = (rect.right - rect.left).min(rect.bottom - rect.top);
        let x = (rect.left + rect.right) / 2;
        let y = (rect.bottom + rect.top - size) / 2;
        let color = if GetSysColor(COLOR_WINDOW) == 0x00ffffff && GetSysColor(COLOR_WINDOWTEXT) == 0
        {
            0x00566101
        } else {
            GetSysColor(COLOR_WINDOWTEXT)
        };
        let pen = CreatePen(PS_SOLID, (size / 18).max(1), color);
        if !pen.is_null() {
            SelectObject(draw.hDC, pen);
            SelectObject(draw.hDC, GetStockObject(NULL_BRUSH));
            RoundRect(
                draw.hDC,
                x - size / 5,
                y + size / 8,
                x + size / 5,
                y + size * 2 / 3,
                size / 4,
                size / 4,
            );
            SelectObject(draw.hDC, GetSysColorBrush(appearance::BACKGROUND));
            RoundRect(
                draw.hDC,
                x - size / 3,
                y + size * 2 / 5,
                x + size / 3,
                y + size * 7 / 8,
                size / 10,
                size / 10,
            );
            SetDCBrushColor(draw.hDC, color);
            SelectObject(draw.hDC, GetStockObject(DC_BRUSH));
            Ellipse(
                draw.hDC,
                x - size / 18,
                y + size / 2 + size / 12,
                x + size / 18,
                y + size * 7 / 10,
            );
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
    fn overview_requires_observed_active_authority() {
        assert!(active_session_state(OpenState::Active));
        assert!(active_session_state(OpenState::SaveBlockedByProtection));
        assert!(!active_session_state(OpenState::Reverifying));
        assert!(!active_session_state(OpenState::Revoking));
        assert!(!active_session_state(OpenState::KeyRemoved));
    }

    #[test]
    #[ignore = "interactive Windows active-session fixture"]
    fn active_session_actions_fixture() {
        appearance::initialize();
        let file: Vec<_> = "Project notes & updates.txt".encode_utf16().collect();
        assert!(matches!(
            show_active_session(null_mut(), Some(&file), || true),
            Some(ActiveSessionAction::Lock)
        ));
        assert!(matches!(
            show_active_session(null_mut(), None, || true),
            Some(ActiveSessionAction::OpenVault)
        ));
        let deadline = Instant::now() + Duration::from_millis(800);
        assert!(
            show_active_session(null_mut(), Some(&file), || Instant::now() < deadline).is_none()
        );
        assert!(Instant::now() >= deadline);
        appearance::release();
    }
}
