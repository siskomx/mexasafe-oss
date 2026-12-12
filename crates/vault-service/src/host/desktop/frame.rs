//! Display the trusted session controls on the protected desktop.

use std::{
    cell::Cell,
    io,
    ptr::{null, null_mut},
};

use vault_protocol::windows::companion::DesktopLabels;
use windows_sys::{
    Win32::{
        Foundation::{HWND, LPARAM, LRESULT, WPARAM},
        Graphics::Gdi::{COLOR_WINDOW, DEFAULT_GUI_FONT, GetStockObject},
        System::LibraryLoader::GetModuleHandleW,
        System::SystemServices::{SS_ENDELLIPSIS, SS_NOPREFIX},
        UI::WindowsAndMessaging::{
            BS_DEFPUSHBUTTON, CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW,
            GetSystemMetrics, IDC_ARROW, IsDialogMessageW, LoadCursorW, MSG, PM_REMOVE,
            PeekMessageW, RegisterClassW, SM_CXSCREEN, SW_SHOWNORMAL, SendMessageW, ShowWindow,
            TranslateMessage, WM_CLOSE, WM_COMMAND, WM_QUIT, WM_SETFONT, WNDCLASSW, WS_CAPTION,
            WS_CHILD, WS_CLIPCHILDREN, WS_EX_CONTROLPARENT, WS_EX_TOPMOST, WS_SYSMENU, WS_TABSTOP,
            WS_VISIBLE,
        },
    },
    core::w,
};

const RETURN: u16 = 100;
const WIDTH: i32 = 384;
const HEIGHT: i32 = 178;
const LABEL: *const u16 = w!("Mexasafe protected desktop");
const CLASS: *const u16 = w!("MexasafeProtectedDesktopFrame");

thread_local! { static RETURN_REQUESTED: Cell<bool> = const { Cell::new(false) }; }

pub(super) struct Frame(HWND);

impl Frame {
    pub(super) fn create(labels: DesktopLabels<'_>, awaiting_approval: bool) -> io::Result<Self> {
        if !labels.valid() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let application = super::wide(&format!("App  {}", labels.application));
        let folder = super::wide(&format!("Protected folder  {}", labels.folder));
        let label_style = SS_NOPREFIX | SS_ENDELLIPSIS;
        // SAFETY: the caller has bound this thread to the protected desktop
        // and this process owns the class and all created windows.
        unsafe {
            let instance = GetModuleHandleW(null());
            let class = WNDCLASSW {
                lpfnWndProc: Some(window_proc),
                hInstance: instance,
                hCursor: LoadCursorW(null_mut(), IDC_ARROW),
                hbrBackground: (COLOR_WINDOW + 1) as _,
                lpszClassName: CLASS,
                ..Default::default()
            };
            if RegisterClassW(&class) == 0 {
                return Err(io::Error::last_os_error());
            }
            let frame = CreateWindowExW(
                WS_EX_TOPMOST | WS_EX_CONTROLPARENT,
                CLASS,
                LABEL,
                WS_CAPTION | WS_SYSMENU | WS_CLIPCHILDREN,
                (GetSystemMetrics(SM_CXSCREEN) - WIDTH - 20).max(0),
                20,
                WIDTH,
                HEIGHT,
                null_mut(),
                null_mut(),
                instance,
                null(),
            );
            if frame.is_null() {
                return Err(io::Error::last_os_error());
            }
            let owner = Self(frame);
            let controls = [
                (
                    w!("STATIC"),
                    if awaiting_approval {
                        w!("Hardware key approval required")
                    } else {
                        w!("Hardware key approval active")
                    },
                    label_style,
                    0,
                    [16, 16, 340, 22],
                ),
                (
                    w!("STATIC"),
                    application.as_ptr(),
                    label_style,
                    0,
                    [16, 41, 340, 20],
                ),
                (
                    w!("STATIC"),
                    folder.as_ptr(),
                    label_style,
                    0,
                    [16, 64, 340, 20],
                ),
                (
                    w!("BUTTON"),
                    w!("Return to Windows"),
                    WS_TABSTOP | BS_DEFPUSHBUTTON as u32,
                    RETURN,
                    [16, 98, 176, 32],
                ),
            ];
            let font = GetStockObject(DEFAULT_GUI_FONT);
            for (class, label, style, id, [x, y, width, height]) in controls {
                let control = CreateWindowExW(
                    0,
                    class,
                    label,
                    WS_CHILD | WS_VISIBLE | style,
                    x,
                    y,
                    width,
                    height,
                    frame,
                    usize::from(id) as _,
                    instance,
                    null(),
                );
                if control.is_null() {
                    return Err(io::Error::last_os_error());
                }
                SendMessageW(control, WM_SETFONT, font as usize, 1);
            }
            Ok(owner)
        }
    }

    pub(super) fn show(&self) {
        // SAFETY: this frame is owned by the current protected desktop thread.
        unsafe { ShowWindow(self.0, SW_SHOWNORMAL) };
    }

    pub(super) fn pump(&self) -> io::Result<bool> {
        for _ in 0..32 {
            let mut message = MSG::default();
            // SAFETY: the message is writable and Windows removes only the
            // current protected desktop thread's queued messages.
            if unsafe { PeekMessageW(&mut message, null_mut(), 0, 0, PM_REMOVE) } == 0 {
                break;
            }
            if message.message == WM_QUIT {
                return Err(io::ErrorKind::Interrupted.into());
            }
            // SAFETY: the owned frame and initialized message are live.
            unsafe {
                if IsDialogMessageW(self.0, &message) == 0 {
                    TranslateMessage(&message);
                    DispatchMessageW(&message);
                }
            }
        }
        Ok(RETURN_REQUESTED.with(|requested| requested.replace(false)))
    }
}

impl Drop for Frame {
    fn drop(&mut self) {
        // SAFETY: this runs on the window's owning thread before it leaves the desktop.
        unsafe { DestroyWindow(self.0) };
    }
}

unsafe extern "system" fn window_proc(
    window: HWND,
    message: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    if return_to_windows_requested(message, wparam) {
        RETURN_REQUESTED.with(|requested| requested.set(true));
        return 0;
    }
    // SAFETY: use the default handler for all other native window messages.
    unsafe { DefWindowProcW(window, message, wparam, lparam) }
}

fn return_to_windows_requested(message: u32, command: WPARAM) -> bool {
    message == WM_CLOSE || (message == WM_COMMAND && command == usize::from(RETURN))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_close_and_return_are_the_same_action() {
        assert!(return_to_windows_requested(WM_CLOSE, 0));
        assert!(return_to_windows_requested(WM_COMMAND, usize::from(RETURN)));
        assert!(!return_to_windows_requested(
            WM_COMMAND,
            usize::from(RETURN) + 1
        ));
        assert!(!return_to_windows_requested(WM_QUIT, 0));
    }
}
