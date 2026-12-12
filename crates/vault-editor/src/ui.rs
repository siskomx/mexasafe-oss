//! Native window with a private text model and a custom paint path.

use std::cell::RefCell;
use std::process::ExitCode;
use std::ptr::{null, null_mut};
use std::sync::mpsc::{Receiver, TryRecvError};

use vault_editor::{
    document::{Binary, Content},
    text::{Error, Text},
};
use vault_protocol::{VersionId, document::Failure};
use windows_sys::Win32::{
    Foundation::{HWND, LPARAM, LRESULT, RECT, WPARAM},
    Graphics::Gdi::{
        ANSI_FIXED_FONT, BeginPaint, EndPaint, FillRect, GetStockObject, InvalidateRect,
        PAINTSTRUCT, SelectObject, SetBkMode, SetTextColor, TRANSPARENT, TextOutW, WHITE_BRUSH,
    },
    System::LibraryLoader::GetModuleHandleW,
    UI::{
        Input::KeyboardAndMouse::{
            VK_DELETE, VK_DOWN, VK_END, VK_HOME, VK_LEFT, VK_NEXT, VK_PRIOR, VK_RIGHT, VK_UP,
        },
        WindowsAndMessaging::*,
    },
};
use zeroize::Zeroizing;

use crate::connection::{self, Control, Event, Save};

const REFRESH_TIMER: usize = 1;
const MARGIN: i32 = 20;
const TOP: i32 = 97;
const LINE: i32 = 19;
const CELL: i32 = 9;
const INK: u32 = 0x00342c1c;
const ACCENT: u32 = 0x00625417;

struct Window {
    control: Control,
    events: Receiver<Event>,
    name: Option<Zeroizing<String>>,
    text: Option<Text>,
    binary: Option<Binary>,
    committed_version: Option<VersionId>,
    editable: bool,
    saving: bool,
    closed: bool,
    high_surrogate: Option<u16>,
    status: &'static str,
    top_row: usize,
    left_column: usize,
    page_rows: usize,
}

impl Window {
    fn receive(&mut self) -> bool {
        let mut changed = false;
        loop {
            match self.events.try_recv() {
                Ok(Event::Closed(reason)) => {
                    self.closed = true;
                    self.clear(reason);
                    return true;
                }
                Ok(_) if self.control.is_locking() => continue,
                Ok(Event::Opened {
                    name,
                    content,
                    version,
                    editable,
                }) => {
                    self.name = Some(name);
                    self.committed_version = Some(version);
                    match content {
                        Content::Text(text) => {
                            self.text = Some(text);
                            self.editable = editable;
                            self.status = if editable {
                                "Ctrl+S to save"
                            } else {
                                "Read only"
                            };
                        }
                        Content::Binary(binary) => {
                            self.binary = Some(binary);
                            self.editable = false;
                            self.status =
                                "Read-only hex preview. Use arrow keys or Page Up and Page Down.";
                        }
                    }
                }
                Ok(Event::Saved(version)) => {
                    self.saving = false;
                    if let Some(text) = &mut self.text {
                        text.saved(version);
                        self.committed_version = Some(version);
                    }
                    self.status = "Saved";
                }
                Ok(Event::SaveFailed(failure)) => {
                    self.saving = false;
                    self.status = match failure {
                        Failure::StaleVersion => {
                            "The document changed. Reopen for the latest version."
                        }
                        Failure::TooLarge => "This editor supports files up to 1 MiB.",
                        Failure::SaveQuotaExhausted => {
                            "Save paused to preserve version history. The last saved version is still available."
                        }
                        Failure::SaveBlockedByProtection => {
                            "Endpoint protection blocked the save. Retry when the block is resolved."
                        }
                        Failure::SaveDiskFull => {
                            "Storage is full. The last saved version is still available."
                        }
                        Failure::SaveOutcomeUnknown => {
                            "The save could not be confirmed. Reopen to check the latest version."
                        }
                        Failure::SaveBusy => "The vault is busy. Try saving again.",
                        _ => "The service could not save this document.",
                    };
                    if matches!(failure, Failure::StaleVersion | Failure::SaveOutcomeUnknown) {
                        self.editable = false;
                        self.committed_version = None;
                    }
                }
                Err(TryRecvError::Empty) => return changed,
                Err(TryRecvError::Disconnected) => {
                    if !self.closed {
                        self.closed = true;
                        self.clear("The protected connection ended.");
                        return true;
                    }
                    return changed;
                }
            }
            changed = true;
        }
    }

    fn clear(&mut self, status: &'static str) {
        self.name = None;
        self.text = None;
        self.binary = None;
        self.committed_version = None;
        self.saving = false;
        self.editable = false;
        self.high_surrogate = None;
        self.status = status;
    }

    fn key(&mut self, key: u16) -> bool {
        if let Some(binary) = &self.binary {
            let last_page = binary.rows().saturating_sub(self.page_rows);
            match key {
                VK_UP => self.top_row = self.top_row.saturating_sub(1),
                VK_DOWN => self.top_row = (self.top_row + 1).min(last_page),
                VK_PRIOR => self.top_row = self.top_row.saturating_sub(self.page_rows),
                VK_NEXT => self.top_row = (self.top_row + self.page_rows).min(last_page),
                VK_HOME => self.top_row = 0,
                VK_END => self.top_row = last_page,
                VK_LEFT => self.left_column = self.left_column.saturating_sub(1),
                VK_RIGHT => self.left_column = self.left_column.saturating_add(1),
                _ => return false,
            }
            return true;
        }
        let Some(text) = self.text.as_mut() else {
            return false;
        };
        match key {
            VK_LEFT => text.left(),
            VK_RIGHT => text.right(),
            VK_UP => text.vertical(false),
            VK_DOWN => text.vertical(true),
            VK_HOME => text.home(),
            VK_END => text.end(),
            VK_DELETE if self.editable && !self.saving => text.delete(),
            _ => return false,
        }
        true
    }

    fn character(&mut self, code: u16) -> bool {
        if self.closed || self.control.is_locking() {
            return false;
        }
        if code == 12 {
            self.control.lock();
            self.clear(connection::LOCKING);
            return true;
        }
        let previous = self.high_surrogate.take();
        if (0xd800..=0xdbff).contains(&code) {
            self.high_surrogate = Some(code);
            return false;
        }
        let character = if (0xdc00..=0xdfff).contains(&code) {
            previous.and_then(|high| char::decode_utf16([high, code]).next().and_then(Result::ok))
        } else {
            char::from_u32(u32::from(code))
        };
        let Some(text) = self.text.as_mut() else {
            return false;
        };
        if !self.editable || self.saving {
            return false;
        }
        match character {
            Some('\u{13}') if text.dirty() => {
                let save = Save {
                    expected: text.version(),
                    bytes: text.encoded(),
                };
                if self.control.save(save) {
                    self.saving = true;
                    self.status = "Saving…";
                } else {
                    self.clear("The protected connection ended before the save was sent.");
                }
            }
            Some('\u{8}') => text.backspace(),
            Some(ch) if !ch.is_control() || matches!(ch, '\r' | '\t') => {
                let ch = if ch == '\r' { '\n' } else { ch };
                if text.insert(ch) == Err(Error::TooLarge) {
                    self.status = "This editor supports files up to 1 MiB.";
                } else {
                    self.status = "Ctrl+S to save";
                }
            }
            _ => return false,
        }
        true
    }

    // SAFETY: Called only for WM_PAINT with a live window and on its UI thread.
    unsafe fn paint(&mut self, hwnd: HWND) {
        unsafe {
            let mut paint = PAINTSTRUCT::default();
            let dc = BeginPaint(hwnd, &mut paint);
            if !dc.is_null() {
                let mut bounds = RECT::default();
                GetClientRect(hwnd, &mut bounds);
                FillRect(dc, &paint.rcPaint, GetStockObject(WHITE_BRUSH));
                let font = SelectObject(dc, GetStockObject(ANSI_FIXED_FONT));
                SetBkMode(dc, TRANSPARENT as i32);
                SetTextColor(dc, ACCENT);
                let heading = if self.closed || self.control.is_locking() {
                    "Mexasafe  |  Restricted viewer and editor"
                } else {
                    "Mexasafe  |  Restricted viewer and editor  |  Ctrl+L to lock"
                };
                draw(dc, MARGIN, 13, heading);
                draw(dc, MARGIN, 33, self.status);
                if let Some(name) = &self.name {
                    draw(dc, MARGIN, 53, name);
                }
                if !self.closed
                    && !self.control.is_locking()
                    && !self.saving
                    && let Some(version) = self.committed_version
                {
                    let label = Zeroizing::new(format!(
                        "Last confirmed version ID  {:032x}",
                        u128::from_be_bytes(version.0),
                    ));
                    draw(dc, MARGIN, 73, &label);
                }
                let rows = ((bounds.bottom - TOP) / LINE).max(1) as usize;
                let columns = ((bounds.right - 2 * MARGIN) / CELL).max(1) as usize;
                self.page_rows = rows;
                if let Some(text) = self.text.as_ref() {
                    let (row, column) = text.position();
                    self.top_row = self.top_row.clamp(row.saturating_sub(rows - 1), row);
                    self.left_column = self
                        .left_column
                        .clamp(column.saturating_sub(columns - 1), column);
                    SetTextColor(dc, INK);
                    for (index, line) in text
                        .content()
                        .split('\n')
                        .skip(self.top_row)
                        .take(rows)
                        .enumerate()
                    {
                        let y = TOP + index as i32 * LINE;
                        for (offset, ch) in line
                            .chars()
                            .skip(self.left_column)
                            .take(columns)
                            .enumerate()
                        {
                            if ch != '\t' {
                                let mut cell = Zeroizing::new([0u16; 2]);
                                let glyph = ch.encode_utf16(&mut *cell);
                                TextOutW(
                                    dc,
                                    MARGIN + offset as i32 * CELL,
                                    y,
                                    glyph.as_ptr(),
                                    glyph.len() as i32,
                                );
                            }
                        }
                    }
                    if GetFocus() == hwnd {
                        let x = MARGIN + (column - self.left_column) as i32 * CELL;
                        let y = TOP + (row - self.top_row) as i32 * LINE;
                        draw(dc, x, y + 4, "_");
                    }
                } else if let Some(binary) = self.binary.as_ref() {
                    self.top_row = self.top_row.min(binary.rows().saturating_sub(rows));
                    SetTextColor(dc, INK);
                    for (line, row) in (self.top_row..binary.rows()).take(rows).enumerate() {
                        let Some(glyphs) = binary.row(row) else { break };
                        self.left_column =
                            self.left_column.min(glyphs.len().saturating_sub(columns));
                        let last = (self.left_column + columns).min(glyphs.len());
                        let visible = &glyphs[self.left_column..last];
                        TextOutW(
                            dc,
                            MARGIN,
                            TOP + line as i32 * LINE,
                            visible.as_ptr(),
                            visible.len() as i32,
                        );
                    }
                }
                SelectObject(dc, font);
            }
            EndPaint(hwnd, &paint);
        }
    }
}

use windows_sys::Win32::{Graphics::Gdi::HDC, UI::Input::KeyboardAndMouse::GetFocus};

// SAFETY: dc must be a live paint context for this call.
unsafe fn draw(dc: HDC, x: i32, y: i32, label: &str) {
    let text = Zeroizing::new(label.encode_utf16().collect::<Vec<u16>>());
    unsafe { TextOutW(dc, x, y, text.as_ptr(), text.len() as i32) };
}

pub fn run() -> ExitCode {
    let Ok((control, events)) = connection::start() else {
        return ExitCode::FAILURE;
    };
    let app = RefCell::new(Window {
        control,
        events,
        name: None,
        text: None,
        binary: None,
        committed_version: None,
        editable: false,
        saving: false,
        closed: false,
        high_surrogate: None,
        status: "Waiting for protected access…",
        top_row: 0,
        left_column: 0,
        page_rows: 1,
    });
    let class_name: Vec<u16> = "MexasafeRestrictedText\0".encode_utf16().collect();
    let title: Vec<u16> = "Mexasafe Restricted Viewer and Editor\0"
        .encode_utf16()
        .collect();

    // SAFETY: All class fields and window creation arguments stay live through
    // their calls. The window borrows app, which lives through the message loop
    // and the final DestroyWindow call on this thread.
    unsafe {
        let module = GetModuleHandleW(null());
        let class = WNDCLASSW {
            lpfnWndProc: Some(window_proc),
            hInstance: module,
            hCursor: LoadCursorW(null_mut(), IDC_IBEAM),
            lpszClassName: class_name.as_ptr(),
            ..Default::default()
        };
        if RegisterClassW(&class) == 0 {
            return ExitCode::FAILURE;
        }
        let hwnd = CreateWindowExW(
            0,
            class_name.as_ptr(),
            title.as_ptr(),
            WS_OVERLAPPEDWINDOW,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            880,
            600,
            null_mut(),
            null_mut(),
            module,
            (&raw const app).cast(),
        );
        if hwnd.is_null() {
            return ExitCode::FAILURE;
        }
        if SetTimer(hwnd, REFRESH_TIMER, 100, None) == 0 {
            DestroyWindow(hwnd);
            return ExitCode::FAILURE;
        }
        ShowWindow(hwnd, SW_SHOW);
        let mut message = MSG::default();
        loop {
            match GetMessageW(&mut message, null_mut(), 0, 0) {
                -1 => {
                    DestroyWindow(hwnd);
                    return ExitCode::FAILURE;
                }
                0 => return ExitCode::SUCCESS,
                _ => {
                    TranslateMessage(&message);
                    DispatchMessageW(&message);
                }
            }
        }
    }
}

// SAFETY: Invoked on the UI thread by Win32. GWLP_USERDATA is set only
// during this window's creation and cleared before its lifetime ends.
unsafe extern "system" fn window_proc(hwnd: HWND, message: u32, w: WPARAM, l: LPARAM) -> LRESULT {
    unsafe {
        match message {
            WM_NCCREATE => {
                let args = &*(l as *const CREATESTRUCTW);
                SetWindowLongPtrW(hwnd, GWLP_USERDATA, args.lpCreateParams as isize);
                return 1;
            }
            WM_NCDESTROY => {
                SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
            }
            WM_DESTROY => {
                KillTimer(hwnd, REFRESH_TIMER);
                PostQuitMessage(0);
                return 0;
            }
            WM_COPY | WM_PASTE | WM_CUT | WM_CONTEXTMENU | WM_PRINT | WM_PRINTCLIENT
            | WM_DROPFILES | WM_GETOBJECT => return 0,
            _ => {}
        }
        let data = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *const RefCell<Window>;
        if let Some(app) = data.as_ref() {
            if message == WM_CLOSE {
                let unsaved = app
                    .try_borrow()
                    .is_ok_and(|state| state.text.as_ref().is_some_and(Text::dirty));
                if !unsaved || confirm_close(hwnd) {
                    DestroyWindow(hwnd);
                }
                return 0;
            }
            if let Ok(mut state) = app.try_borrow_mut() {
                let repaint = match message {
                    WM_TIMER if w == REFRESH_TIMER => state.receive(),
                    WM_CHAR => state.character(w as u16),
                    WM_KEYDOWN => state.key(w as u16),
                    WM_SIZE | WM_SETFOCUS | WM_KILLFOCUS => true,
                    WM_PAINT => {
                        state.paint(hwnd);
                        return 0;
                    }
                    _ => return DefWindowProcW(hwnd, message, w, l),
                };
                if repaint {
                    InvalidateRect(hwnd, null(), 0);
                }
                return 0;
            }
        }
        DefWindowProcW(hwnd, message, w, l)
    }
}

// SAFETY: hwnd must be the current, live UI window. The prompt only displays
// static text and no state borrow is held while it processes window messages.
unsafe fn confirm_close(hwnd: HWND) -> bool {
    let question: Vec<u16> = "Close this document? Unsaved changes may be lost.\0"
        .encode_utf16()
        .collect();
    let title: Vec<u16> = "Mexasafe Restricted Editor\0".encode_utf16().collect();
    unsafe {
        MessageBoxW(
            hwnd,
            question.as_ptr(),
            title.as_ptr(),
            MB_OKCANCEL | MB_ICONWARNING | MB_DEFBUTTON2,
        ) == IDOK
    }
}
