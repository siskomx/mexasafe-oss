use std::ptr::{null, null_mut};

use vault_protocol::{
    ResourceId,
    broker::shared_browse::{PAGE_LIMIT, Page},
};
use windows_sys::{
    Win32::{
        Foundation::{HWND, LPARAM, RECT, WPARAM},
        Graphics::Gdi::MapWindowPoints,
        System::{LibraryLoader::GetModuleHandleW, SystemServices::SS_NOPREFIX},
        UI::{
            Controls::{BCN_DROPDOWN, BS_SPLITBUTTON, NM_CUSTOMDRAW, NMCUSTOMDRAW, NMHDR},
            Input::KeyboardAndMouse::EnableWindow,
            WindowsAndMessaging::*,
        },
    },
    core::w,
};

use super::super::appearance;
use super::{EntryDialogTemplate, build_controls};

const HEADING: i32 = 101;
const FILES: i32 = 102;
const OPEN: i32 = 103;
const NEXT: i32 = 104;
const DISCONNECT: i32 = 105;
const EXPIRED: i32 = 106;
const VERIFIED_BANNER: i32 = 107;
const ROW_FIRST: i32 = 120;
const APP_ROW_FIRST: i32 = ROW_FIRST + PAGE_LIMIT as i32;
const POSITION_OPEN: u32 = WM_APP + 1;
const INLINE_OPEN_WIDTH: i32 = 110;
const INLINE_OPEN_HEIGHT: i32 = 28;
const OPEN_FOOTER: [i32; 4] = [236, 153, 134, 23];
const CHECK_TIMER: usize = 1;
const FILE_DOUBLE_CLICK: u16 = LBN_DBLCLK as u16;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum SharedFileChoice {
    File(ResourceId),
    ChooseApp(ResourceId),
    NextPage,
    Disconnect,
    Expired,
    Close,
}

struct Review<'a> {
    page: &'a Page,
    current: &'a dyn Fn() -> bool,
}

pub(crate) fn choose_shared_file(
    owner: HWND,
    page: &Page,
    current: impl Fn() -> bool,
) -> Result<SharedFileChoice, &'static str> {
    if !current() {
        return Ok(SharedFileChoice::Expired);
    }
    let review = Review {
        page,
        current: &current,
    };
    let template = EntryDialogTemplate::new(384, 188);
    // SAFETY: The template and review stay live through the modal dialog.
    let choice = unsafe {
        DialogBoxIndirectParamW(
            GetModuleHandleW(null()),
            &raw const template.dialog,
            owner,
            Some(dialog_proc),
            (&raw const review) as LPARAM,
        )
    } as i32;
    match choice {
        -1 => Err("Could not display the shared file list."),
        NEXT if page.more => Ok(SharedFileChoice::NextPage),
        DISCONNECT => Ok(SharedFileChoice::Disconnect),
        EXPIRED => Ok(SharedFileChoice::Expired),
        choice if (APP_ROW_FIRST..APP_ROW_FIRST + PAGE_LIMIT as i32).contains(&choice) => page
            .entries
            .get((choice - APP_ROW_FIRST) as usize)
            .map(|entry| SharedFileChoice::ChooseApp(entry.resource))
            .ok_or("The selected shared file is unavailable."),
        choice if (ROW_FIRST..ROW_FIRST + PAGE_LIMIT as i32).contains(&choice) => page
            .entries
            .get((choice - ROW_FIRST) as usize)
            .map(|entry| SharedFileChoice::File(entry.resource))
            .ok_or("The selected shared file is unavailable."),
        _ => Ok(SharedFileChoice::Close),
    }
}

fn position_open(window: HWND) {
    // SAFETY: Both controls belong to this live dialog and share its UI thread.
    unsafe {
        let button = GetDlgItem(window, OPEN);
        let list = GetDlgItem(window, FILES);
        let selection = SendMessageW(list, LB_GETCURSEL, 0, 0);
        let mut item = RECT::default();
        let mut visible = RECT::default();
        let [x, y, width, height] = OPEN_FOOTER;
        let mut desired = RECT {
            left: x,
            top: y,
            right: x + width,
            bottom: y + height,
        };
        if MapDialogRect(window, &mut desired) == 0 {
            return;
        }
        if selection >= 0
            && SendMessageW(
                list,
                LB_GETITEMRECT,
                selection as WPARAM,
                (&raw mut item) as LPARAM,
            ) != LB_ERR as isize
            && GetClientRect(list, &mut visible) != 0
        {
            let top = item.top.max(visible.top);
            let bottom = item.bottom.min(visible.bottom);
            if bottom - top >= INLINE_OPEN_HEIGHT {
                let y = top + (bottom - top - INLINE_OPEN_HEIGHT) / 2;
                let right = visible.right - 8;
                desired = RECT {
                    left: right - INLINE_OPEN_WIDTH,
                    top: y,
                    right,
                    bottom: y + INLINE_OPEN_HEIGHT,
                };
                MapWindowPoints(list, window, (&raw mut desired).cast(), 2);
            }
        }
        let mut current = RECT::default();
        if GetWindowRect(button, &mut current) == 0 {
            return;
        }
        MapWindowPoints(null_mut(), window, (&raw mut current).cast(), 2);
        if (desired.left, desired.top, desired.right, desired.bottom)
            != (current.left, current.top, current.right, current.bottom)
        {
            MoveWindow(
                button,
                desired.left,
                desired.top,
                desired.right - desired.left,
                desired.bottom - desired.top,
                1,
            );
        }
    }
}

fn choose_app_menu(window: HWND, button: HWND) -> bool {
    // SAFETY: The owner is live on this thread and the menu is destroyed when tracking ends.
    unsafe {
        let mut bounds = RECT::default();
        if GetWindowRect(button, &mut bounds) == 0 {
            return false;
        }
        let menu = CreatePopupMenu();
        if menu.is_null() {
            return false;
        }
        let result = AppendMenuW(menu, MF_STRING, 1, w!("Choose protected app…")) != 0
            && TrackPopupMenu(
                menu,
                TPM_RIGHTALIGN | TPM_RETURNCMD | TPM_NONOTIFY,
                bounds.right,
                bounds.bottom,
                0,
                window,
                null(),
            ) == 1;
        DestroyMenu(menu);
        result
    }
}

fn open_selection(window: HWND, review: &Review<'_>, row_base: i32) {
    // SAFETY: The review and file list belong to this live dialog.
    unsafe {
        let selected = SendMessageW(GetDlgItem(window, FILES), LB_GETCURSEL, 0, 0);
        if selected >= 0 && review.page.entries.get(selected as usize).is_some() {
            let result = if (review.current)() {
                row_base as isize + selected
            } else {
                EXPIRED as isize
            };
            finish(window, result);
        }
    }
}

fn finish(window: HWND, result: isize) {
    // SAFETY: Called on the dialog's UI thread. Clear the context before ending a nested menu loop.
    unsafe {
        SetWindowLongPtrW(window, GWLP_USERDATA, 0);
        EndMenu();
        EndDialog(window, result);
    }
}

unsafe extern "system" fn dialog_proc(
    window: HWND,
    message: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> isize {
    // SAFETY: The dialog owns its controls, and its borrowed state lasts until the dialog closes.
    unsafe {
        match message {
            WM_INITDIALOG => {
                SetWindowLongPtrW(window, GWLP_USERDATA, lparam);
                let review = &*(lparam as *const Review<'_>);
                SetWindowTextW(window, w!("Mexasafe · Shared vault"));
                let controls = [
                    (
                        w!("STATIC"),
                        w!("Shared vault"),
                        SS_NOPREFIX,
                        HEADING,
                        [14, 10, 356, 25],
                    ),
                    (
                        w!("STATIC"),
                        w!("Host and security key verified for this file list."),
                        SS_NOPREFIX,
                        VERIFIED_BANNER,
                        [14, 41, 356, 15],
                    ),
                    (
                        w!("STATIC"),
                        if review.page.entries.is_empty() {
                            w!("No shared files are available to this account.")
                        } else {
                            w!("Shared files")
                        },
                        SS_NOPREFIX,
                        0,
                        [14, 64, 356, 13],
                    ),
                    (
                        w!("LISTBOX"),
                        w!(""),
                        WS_BORDER
                            | WS_CLIPSIBLINGS
                            | WS_TABSTOP
                            | WS_VSCROLL
                            | (LBS_NOTIFY
                                | LBS_OWNERDRAWFIXED
                                | LBS_HASSTRINGS
                                | LBS_NOINTEGRALHEIGHT) as u32,
                        FILES,
                        [14, 79, 356, 58],
                    ),
                    (
                        w!("BUTTON"),
                        w!("Disconnect"),
                        WS_TABSTOP,
                        DISCONNECT,
                        [14, 155, 87, 20],
                    ),
                    (
                        w!("BUTTON"),
                        w!("Next page"),
                        WS_TABSTOP,
                        NEXT,
                        [113, 155, 80, 20],
                    ),
                    (
                        w!("BUTTON"),
                        w!("Open"),
                        WS_TABSTOP | WS_CLIPSIBLINGS | BS_SPLITBUTTON as u32,
                        OPEN,
                        OPEN_FOOTER,
                    ),
                ];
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
                let list = GetDlgItem(window, FILES);
                let button = GetDlgItem(window, OPEN);
                appearance::set_split_button_width(button);
                SetWindowPos(
                    button,
                    HWND_TOP,
                    0,
                    0,
                    0,
                    0,
                    SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE,
                );
                SendMessageW(list, LB_SETITEMHEIGHT, 0, 38);
                SendMessageW(
                    list,
                    WM_SETFONT,
                    appearance::font(false, false) as WPARAM,
                    0,
                );
                for entry in &review.page.entries {
                    let label = entry.label.encode_utf16().chain([0]).collect::<Vec<_>>();
                    if SendMessageW(list, LB_ADDSTRING, 0, label.as_ptr() as LPARAM) < 0 {
                        EndDialog(window, -1);
                        return 1;
                    }
                }
                if review.page.entries.is_empty() {
                    ShowWindow(list, SW_HIDE);
                    EnableWindow(GetDlgItem(window, OPEN), 0);
                } else {
                    SendMessageW(list, LB_SETCURSEL, 0, 0);
                    position_open(window);
                }
                ShowWindow(
                    GetDlgItem(window, NEXT),
                    if review.page.more { SW_SHOWNA } else { SW_HIDE },
                );
                if SetTimer(window, CHECK_TIMER, 900, None) == 0 {
                    EndDialog(window, EXPIRED as isize);
                }
                1
            }
            WM_CTLCOLORSTATIC if GetDlgCtrlID(lparam as HWND) == VERIFIED_BANNER => {
                appearance::highlight_control_color(wparam)
            }
            WM_CTLCOLORDLG | WM_CTLCOLORSTATIC => appearance::control_color(wparam),
            WM_DRAWITEM if wparam == FILES as usize => {
                PostMessageW(window, POSITION_OPEN, 0, 0);
                appearance::draw_file_row(lparam, false, INLINE_OPEN_WIDTH + 16)
            }
            POSITION_OPEN => {
                position_open(window);
                1
            }
            WM_NOTIFY if wparam == OPEN as usize && lparam != 0 => {
                let event = &*(lparam as *const NMHDR);
                let button = GetDlgItem(window, OPEN);
                if event.hwndFrom != button {
                    return 0;
                }
                if event.code == NM_CUSTOMDRAW {
                    let result = appearance::draw_split_button(&*(lparam as *const NMCUSTOMDRAW));
                    SetWindowLongPtrW(window, DWLP_MSGRESULT as i32, result);
                    return 1;
                }
                let state = GetWindowLongPtrW(window, GWLP_USERDATA) as *const Review<'_>;
                if event.code == BCN_DROPDOWN
                    && !state.is_null()
                    && choose_app_menu(window, button)
                    && GetWindowLongPtrW(window, GWLP_USERDATA) == state as isize
                {
                    open_selection(window, &*state, APP_ROW_FIRST);
                }
                1
            }
            WM_DRAWITEM => appearance::draw_button(lparam),
            WM_CLOSE => {
                finish(window, DISCONNECT as isize);
                1
            }
            WM_DESTROY => {
                KillTimer(window, CHECK_TIMER);
                0
            }
            WM_TIMER if wparam == CHECK_TIMER => {
                let review =
                    (GetWindowLongPtrW(window, GWLP_USERDATA) as *const Review<'_>).as_ref();
                if review.is_some_and(|review| !(review.current)()) {
                    finish(window, EXPIRED as isize);
                }
                1
            }
            WM_COMMAND => {
                let Some(review) =
                    (GetWindowLongPtrW(window, GWLP_USERDATA) as *const Review<'_>).as_ref()
                else {
                    return 0;
                };
                let action = wparam as u16 as i32;
                match (action, (wparam >> 16) as u16) {
                    (DISCONNECT | IDCANCEL, 0) => finish(window, DISCONNECT as isize),
                    (OPEN, 0) | (FILES, FILE_DOUBLE_CLICK) => {
                        open_selection(window, review, ROW_FIRST)
                    }
                    (NEXT, 0) if review.page.more => finish(
                        window,
                        if (review.current)() { NEXT } else { EXPIRED } as isize,
                    ),
                    _ => return 0,
                };
                1
            }
            _ => 0,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        ptr::null_mut,
        time::{Duration, Instant},
    };
    use vault_protocol::broker::shared_browse::Entry;

    #[test]
    #[ignore = "interactive Windows shared browse fixture"]
    fn shared_files_fixture() {
        appearance::initialize();
        let resource = ResourceId([1; 16]);
        let page = Page {
            entries: vec![Entry {
                resource,
                label: "Site checklist.docx".into(),
            }],
            more: false,
        };
        assert_eq!(
            choose_shared_file(null_mut(), &page, || true),
            Ok(SharedFileChoice::File(resource))
        );
        assert_eq!(
            choose_shared_file(null_mut(), &page, || true),
            Ok(SharedFileChoice::ChooseApp(resource))
        );
        assert_eq!(
            choose_shared_file(null_mut(), &page, || true),
            Ok(SharedFileChoice::Disconnect)
        );
        let expires = Instant::now() + Duration::from_secs(12);
        assert_eq!(
            choose_shared_file(null_mut(), &page, || Instant::now() < expires),
            Ok(SharedFileChoice::Expired)
        );
        appearance::release();
    }
}
