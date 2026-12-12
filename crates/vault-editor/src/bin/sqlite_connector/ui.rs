//! Private, custom-drawn fields with no system text control or export command.

use std::{
    cell::RefCell,
    process::ExitCode,
    ptr::{null, null_mut},
    sync::mpsc::{Receiver, SyncSender, TryRecvError},
};

use windows_sys::Win32::{
    Foundation::{HWND, LPARAM, LRESULT, RECT, WPARAM},
    Graphics::Gdi::{
        ANSI_FIXED_FONT, BeginPaint, CreateFontW, CreateSolidBrush, DEFAULT_GUI_FONT, DeleteObject,
        EndPaint, FillRect, FrameRect, GetStockObject, HDC, InvalidateRect, PAINTSTRUCT,
        SelectObject, SetBkMode, SetTextColor, TRANSPARENT, TextOutW,
    },
    System::LibraryLoader::GetModuleHandleW,
    UI::{
        Controls::{DRAWITEMSTRUCT, ODS_DISABLED, ODS_FOCUS, ODS_SELECTED},
        Input::KeyboardAndMouse::{
            EnableWindow, SetFocus, VK_DELETE, VK_DOWN, VK_END, VK_ESCAPE, VK_F5, VK_HOME, VK_LEFT,
            VK_RETURN, VK_RIGHT, VK_TAB, VK_UP,
        },
        WindowsAndMessaging::*,
    },
};
use windows_sys::core::w;
use zeroize::Zeroizing;

use super::{
    connection::{self, Event, Message, Scope},
    form::{Action, Form, LABELS, Write},
};

const TIMER: usize = 1;
const LEFT: i32 = 22;
const FIELD_TOP: i32 = 108;
const FIELD_HEIGHT: i32 = 56;
const CELL: i32 = 9;
const INK: u32 = 0x00342c1c;
const ACCENT: u32 = 0x005f5200;
const SURFACE: u32 = 0x00faf8f7;
const PANEL: u32 = 0x00ffffff;
const BORDER: u32 = 0x00d6cdc7;
const APPROVED: u32 = 0x00ecf2e0;
const REVIEW_CHANGE: i32 = 201;
const CONFIRM_CHANGE: i32 = 202;
const CANCEL_REVIEW: i32 = 203;
const READ_RECORD: i32 = 204;
const LOCK_SESSION: i32 = 205;

struct Window {
    form: Form,
    commands: SyncSender<Message>,
    events: Receiver<Event>,
    scope: Option<Scope>,
    high_surrogate: Option<u16>,
    review_line: usize,
    locking: bool,
    closed: bool,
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
                Ok(_) if self.locking => continue,
                Ok(Event::Ready(scope)) => {
                    self.form.access = Some(scope.access);
                    match scope.access {
                        vault_protocol::database::Access::Backup => {
                            self.form.focus = 1;
                            self.form.status = "Choose a full or transaction log backup.";
                        }
                        vault_protocol::database::Access::Restore => {
                            self.form.focus = 2;
                            self.form.status = "Enter the recovery time in UTC.";
                        }
                        _ => self.form.status = "Enter a record ID.",
                    }
                    self.scope = Some(scope);
                }
                Ok(Event::Loaded { revision, value }) => self.form.loaded(revision, &value),
                Ok(Event::Missing) => self.form.missing(),
                Ok(Event::Written(revision)) => self.form.written(revision),
                Ok(Event::Completed) => {
                    self.form.busy = false;
                    self.form.status = "SQL Server confirmed completion.";
                }
                Ok(Event::Failed(status, uncertain)) => self.form.failed(status, uncertain),
                Err(TryRecvError::Empty) => return changed,
                Err(TryRecvError::Disconnected) => {
                    if !self.closed {
                        self.closed = true;
                        self.clear("The protected database connection ended.");
                        return true;
                    }
                    return changed;
                }
            }
            changed = true;
        }
    }

    fn clear(&mut self, status: &'static str) {
        self.high_surrogate = None;
        self.review_line = 0;
        self.form.clear(status);
        self.scope = None;
    }

    fn request(&mut self, action: Result<Action, &'static str>, pending: &'static str) -> bool {
        if self.locking || self.closed {
            return false;
        }
        match action {
            Ok(action) => {
                if self.commands.try_send(Message::Operation(action)).is_ok() {
                    self.form.busy = true;
                    self.form.status = pending;
                } else {
                    self.clear("The protected database connection ended.");
                }
            }
            Err(status) => self.form.status = status,
        }
        true
    }

    fn lock(&mut self) -> bool {
        if self.locking || self.closed {
            return false;
        }
        self.locking = true;
        let pipe_occupied = self.form.busy || self.form.access.is_none();
        self.clear("Locking protected database session…");
        // A running engine call can occupy the pipe. Exiting lets the
        // service revoke from the pinned process independently of that call.
        pipe_occupied || self.commands.try_send(Message::Lock).is_err()
    }

    fn review_write(&mut self) -> bool {
        match self.form.review_write() {
            Ok(()) => self.review_line = 0,
            Err(reason) => self.form.status = reason,
        }
        true
    }

    fn confirm_write(&mut self) -> bool {
        let action = self.form.confirm_write();
        let pending = match &action {
            Ok(Action::Backup(_)) => "Waiting for SQL Server to confirm the backup…",
            Ok(Action::Restore { .. }) => "Waiting for SQL Server to confirm recovery…",
            _ => "Saving…",
        };
        self.request(action, pending)
    }

    fn key(&mut self, key: u16) -> bool {
        if self.form.pending_operation().is_some() {
            match key {
                VK_RETURN => return self.confirm_write(),
                VK_ESCAPE => self.form.cancel_review(),
                VK_UP => self.review_line = self.review_line.saturating_sub(1),
                VK_DOWN => self.review_line = self.review_line.saturating_add(1),
                _ => return false,
            }
            return true;
        }
        match key {
            VK_F5 => return self.request(self.form.read(), "Reading…"),
            VK_TAB if !self.form.busy => {
                let labels = self.form.labels();
                if let Some(index) = (1..=labels.len())
                    .map(|step| (self.form.focus + step) % labels.len())
                    .find(|&index| !labels[index].is_empty())
                {
                    self.form.focus = index;
                }
                self.high_surrogate = None;
                return true;
            }
            _ => {}
        }
        let editable = self.form.editable();
        let field = &mut self.form.fields[self.form.focus];
        let length = field.content().len();
        match key {
            VK_LEFT => field.left(),
            VK_RIGHT => field.right(),
            VK_HOME => field.home(),
            VK_END => field.end(),
            VK_DELETE if editable => field.delete(),
            _ => return false,
        }
        if field.content().len() != length {
            self.form.edited();
        }
        true
    }

    fn character(&mut self, code: u16) -> bool {
        let previous = self.high_surrogate.take();
        if self.form.pending_operation().is_some() {
            return false;
        }
        if (0xd800..=0xdbff).contains(&code) {
            self.high_surrogate = Some(code);
            return false;
        }
        let ch = if (0xdc00..=0xdfff).contains(&code) {
            previous.and_then(|high| char::decode_utf16([high, code]).next().and_then(Result::ok))
        } else {
            char::from_u32(u32::from(code))
        };
        match ch {
            Some('\u{13}') => self.review_write(),
            Some('\u{8}') if self.form.editable() => {
                let field = &mut self.form.fields[self.form.focus];
                let length = field.content().len();
                field.backspace();
                if field.content().len() != length {
                    self.form.edited();
                }
                true
            }
            Some(ch) => self.form.insert(ch),
            None => false,
        }
    }

    // SAFETY: Called for WM_PAINT with a live window on its UI thread.
    unsafe fn paint(&mut self, hwnd: HWND) {
        unsafe {
            let mut paint = PAINTSTRUCT::default();
            let dc = BeginPaint(hwnd, &mut paint);
            if !dc.is_null() {
                let mut bounds = RECT::default();
                GetClientRect(hwnd, &mut bounds);
                fill(dc, &paint.rcPaint, SURFACE);
                let font = SelectObject(dc, GetStockObject(ANSI_FIXED_FONT));
                SetBkMode(dc, TRANSPARENT as i32);
                SetTextColor(dc, ACCENT);
                if let (Some(write), Some(scope)) = (self.form.pending_write(), &self.scope) {
                    paint_review(
                        dc,
                        bounds,
                        scope,
                        write,
                        self.form.previous_value(write),
                        &mut self.review_line,
                    );
                    SelectObject(dc, font);
                    EndPaint(hwnd, &paint);
                    return;
                }
                if let (Some(action), Some(scope)) = (self.form.pending_operation(), &self.scope) {
                    heading(dc, "Review database operation");
                    SetTextColor(dc, INK);
                    draw(dc, LEFT, 78, scope.label.chars());
                    let summary = match action {
                        Action::Delete {
                            record,
                            expected_revision,
                        } => format!(
                            "Delete {:032x} at revision {expected_revision}",
                            u128::from_be_bytes(record.0),
                        ),
                        Action::Backup(vault_protocol::database::BackupKind::Full) => {
                            "Create a full SQL Server backup".to_owned()
                        }
                        Action::Backup(vault_protocol::database::BackupKind::Log) => {
                            "Create a SQL Server transaction log backup".to_owned()
                        }
                        Action::Restore { .. } => format!(
                            "Restore a separate database to {} UTC",
                            self.form.fields[2].content()
                        ),
                        Action::Read(_) | Action::Write(_) => String::new(),
                    };
                    draw(dc, LEFT, 104, summary.chars());
                    SelectObject(dc, font);
                    EndPaint(hwnd, &paint);
                    return;
                }
                heading(dc, "Protected database");
                let columns = ((bounds.right - 2 * LEFT) / CELL).max(1) as usize;
                if let Some(scope) = &self.scope {
                    SetTextColor(dc, INK);
                    draw(dc, LEFT, 54, scope.label.chars().take(columns));
                }
                let help = if let Some(access) = self.form.access.filter(|access| {
                    vault_protocol::database::Access::SCOPED_WRITE.contains(access)
                }) {
                    access.label()
                } else {
                    match (self.form.permits_read(), self.form.permits_write()) {
                        (true, true) => "Read and write records approved",
                        (true, false) => "Read records approved",
                        (false, true) => "Write records approved",
                        (false, false) => "",
                    }
                };
                if !help.is_empty() {
                    fill(dc, &area(LEFT, 75, bounds.right - LEFT, 101), APPROVED);
                    SetTextColor(dc, ACCENT);
                    draw(dc, LEFT + 10, 81, help.chars());
                }
                for (index, (label, field)) in
                    self.form.labels().iter().zip(&self.form.fields).enumerate()
                {
                    if label.is_empty() {
                        continue;
                    }
                    let y = FIELD_TOP + index as i32 * FIELD_HEIGHT;
                    let focused = self.form.focus == index && self.form.access.is_some();
                    SetTextColor(dc, if focused { ACCENT } else { INK });
                    draw(dc, LEFT, y, label.chars());
                    let input = area(LEFT, y + 17, bounds.right - LEFT, y + 45);
                    fill(dc, &input, PANEL);
                    frame(dc, &input, if focused { ACCENT } else { BORDER });
                    let columns = columns.saturating_sub(3).max(1);
                    let (_, column) = field.position();
                    let offset = if focused {
                        column.saturating_sub(columns - 1)
                    } else {
                        0
                    };
                    draw(
                        dc,
                        LEFT + 10,
                        y + 23,
                        field.content().chars().skip(offset).take(columns),
                    );
                    if focused {
                        draw(
                            dc,
                            LEFT + 10 + (column - offset) as i32 * CELL,
                            y + 27,
                            "_".chars(),
                        );
                    }
                }
                SetTextColor(dc, ACCENT);
                draw(
                    dc,
                    LEFT,
                    FIELD_TOP + 3 * FIELD_HEIGHT + 8,
                    self.form.status.chars(),
                );
                SelectObject(dc, font);
            }
            EndPaint(hwnd, &paint);
        }
    }
}

// SAFETY: dc is a live paint context with the connector font selected.
unsafe fn paint_review(
    dc: HDC,
    bounds: RECT,
    scope: &Scope,
    write: &Write,
    previous: Option<&str>,
    offset: &mut usize,
) {
    const VALUE_TOP: i32 = 209;
    const LINE_HEIGHT: i32 = 18;
    let columns = ((bounds.right - 2 * LEFT - 24) / CELL).max(1) as usize;
    let lines = ((bounds.bottom - VALUE_TOP - 34) / LINE_HEIGHT).max(1) as usize;
    let value = std::str::from_utf8(&write.value).expect("review captures a UTF-8 text field");
    let total_lines = value.chars().count().div_ceil(columns);
    *offset = (*offset).min(total_lines.saturating_sub(lines));
    let destination = format!("Database ID {:032x}", u128::from_be_bytes(scope.resource.0));
    let record = format!("Record ID {:032x}", u128::from_be_bytes(write.record.0));
    let operation = if write.expected_revision == 0 {
        "Create record".to_owned()
    } else {
        format!("Update record at revision {}", write.expected_revision)
    };
    unsafe {
        heading(dc, "Review database operation");
        let card = area(LEFT, 66, bounds.right - LEFT, bounds.bottom - 20);
        fill(dc, &card, PANEL);
        frame(dc, &card, BORDER);
        SetTextColor(dc, INK);
        let left = LEFT + 12;
        draw(dc, left, 79, operation.chars());
        draw(dc, left, 102, scope.label.chars().take(columns));
        draw(dc, left, 124, destination.chars());
        draw(dc, left, 146, record.chars());
        if let Some(previous) = previous {
            let prefix = "Loaded value  ";
            let available = columns.saturating_sub(prefix.len() + 1);
            let trail = (previous.chars().count() > available).then_some('…');
            draw(
                dc,
                left,
                168,
                prefix
                    .chars()
                    .chain(previous.chars().take(available))
                    .chain(trail),
            );
        }
        let label = if total_lines > lines {
            "New value   Up/Down scrolls"
        } else {
            "New value"
        };
        draw(dc, left, 189, label.chars());
        let mut chars = value.chars().skip(*offset * columns);
        for line in 0..lines.min(total_lines - *offset) {
            draw(
                dc,
                left,
                VALUE_TOP + line as i32 * LINE_HEIGHT,
                chars.by_ref().take(columns),
            );
        }
    }
}

fn area(left: i32, top: i32, right: i32, bottom: i32) -> RECT {
    RECT {
        left,
        top,
        right,
        bottom,
    }
}

// SAFETY: dc is a live paint context and rect belongs to the caller.
unsafe fn fill(dc: HDC, rect: &RECT, color: u32) {
    unsafe {
        let brush = CreateSolidBrush(color);
        if !brush.is_null() {
            FillRect(dc, rect, brush);
            DeleteObject(brush);
        }
    }
}

// SAFETY: dc is a live paint context and rect belongs to the caller.
unsafe fn frame(dc: HDC, rect: &RECT, color: u32) {
    unsafe {
        let brush = CreateSolidBrush(color);
        if !brush.is_null() {
            FrameRect(dc, rect, brush);
            DeleteObject(brush);
        }
    }
}

// SAFETY: dc is a live paint context.
unsafe fn heading(dc: HDC, title: &str) {
    unsafe {
        let font = CreateFontW(-27, 0, 0, 0, 700, 0, 0, 0, 1, 0, 0, 0, 0, w!("Segoe UI"));
        SetTextColor(dc, INK);
        if font.is_null() {
            draw(dc, LEFT, 17, title.chars());
        } else {
            let previous = SelectObject(dc, font);
            draw(dc, LEFT, 17, title.chars());
            SelectObject(dc, previous);
            DeleteObject(font);
        }
    }
}

// SAFETY: dc is a live paint context.
unsafe fn draw(dc: HDC, x: i32, y: i32, content: impl Iterator<Item = char>) {
    let mut wide = Zeroizing::new(Vec::with_capacity(
        vault_protocol::database::MAX_VALUE_BYTES * 2,
    ));
    for ch in content {
        let mut glyph = Zeroizing::new([0u16; 2]);
        wide.extend_from_slice(ch.encode_utf16(&mut *glyph));
    }
    if !wide.is_empty() {
        unsafe { TextOutW(dc, x, y, wide.as_ptr(), wide.len() as i32) };
    }
}

pub fn run() -> ExitCode {
    let Ok((commands, events)) = connection::start() else {
        return ExitCode::FAILURE;
    };
    run_window(Form::new(), commands, events)
}

fn run_window(form: Form, commands: SyncSender<Message>, events: Receiver<Event>) -> ExitCode {
    let app = RefCell::new(Window {
        form,
        commands,
        events,
        scope: None,
        high_surrogate: None,
        review_line: 0,
        locking: false,
        closed: false,
    });
    let class: Vec<u16> = "MexasafeRestrictedSqlite\0".encode_utf16().collect();
    let title: Vec<u16> = "Mexasafe Database Connector\0".encode_utf16().collect();

    // SAFETY: the callback borrows app on this thread for the window lifetime.
    unsafe {
        let module = GetModuleHandleW(null());
        let descriptor = WNDCLASSW {
            lpfnWndProc: Some(window_proc),
            hInstance: module,
            hCursor: LoadCursorW(null_mut(), IDC_IBEAM),
            lpszClassName: class.as_ptr(),
            ..Default::default()
        };
        if RegisterClassW(&descriptor) == 0 {
            return ExitCode::FAILURE;
        }
        let hwnd = CreateWindowExW(
            0,
            class.as_ptr(),
            title.as_ptr(),
            WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            920,
            445,
            null_mut(),
            null_mut(),
            module,
            (&raw const app).cast(),
        );
        if hwnd.is_null() {
            return ExitCode::FAILURE;
        }
        if !create_actions(hwnd, module) || SetTimer(hwnd, TIMER, 100, None) == 0 {
            DestroyWindow(hwnd);
            return ExitCode::FAILURE;
        }
        layout_actions(hwnd);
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
                    // Native buttons can retain focus after an abandoned mouse
                    // click. Keyboard input still drives the protected form.
                    if matches!(message.message, WM_KEYDOWN | WM_KEYUP | WM_CHAR)
                        && message.hwnd != hwnd
                        && GetParent(message.hwnd) == hwnd
                    {
                        SetFocus(hwnd);
                        message.hwnd = hwnd;
                    }
                    TranslateMessage(&message);
                    DispatchMessageW(&message);
                }
            }
        }
    }
}

// SAFETY: hwnd is the live parent; all child labels are static.
unsafe fn create_actions(hwnd: HWND, module: windows_sys::Win32::Foundation::HINSTANCE) -> bool {
    for (id, label) in [
        (REVIEW_CHANGE, w!("Review change")),
        (CONFIRM_CHANGE, w!("Confirm change")),
        (CANCEL_REVIEW, w!("Cancel")),
        (READ_RECORD, w!("Read record")),
        (LOCK_SESSION, w!("Lock session")),
    ] {
        let button = unsafe {
            CreateWindowExW(
                0,
                w!("BUTTON"),
                label,
                WS_CHILD
                    | if matches!(id, REVIEW_CHANGE | CONFIRM_CHANGE) {
                        BS_OWNERDRAW as u32
                    } else {
                        0
                    },
                0,
                0,
                0,
                0,
                hwnd,
                id as usize as _,
                module,
                null(),
            )
        };
        if button.is_null() {
            return false;
        }
        unsafe {
            SendMessageW(
                button,
                WM_SETFONT,
                GetStockObject(DEFAULT_GUI_FONT) as usize,
                1,
            )
        };
    }
    true
}

// SAFETY: hwnd is live. These IDs refer to the action children when created.
unsafe fn layout_actions(hwnd: HWND) {
    let mut bounds = RECT::default();
    unsafe {
        GetClientRect(hwnd, &mut bounds);
        let right = bounds.right - LEFT;
        for (id, x, y, width) in [
            (REVIEW_CHANGE, right - 130, bounds.bottom - 49, 130),
            (CONFIRM_CHANGE, right - 130, 17, 130),
            (CANCEL_REVIEW, right - 230, 17, 90),
            (READ_RECORD, right - 250, bounds.bottom - 49, 110),
            (LOCK_SESSION, LEFT, bounds.bottom - 49, 105),
        ] {
            let button = GetDlgItem(hwnd, id);
            if !button.is_null() {
                MoveWindow(button, x, y, width, 30, 1);
            }
        }
    }
}

// SAFETY: hwnd and its action children belong to the current UI thread.
unsafe fn refresh_actions(hwnd: HWND, form: &Form) {
    let reviewing = form.pending_operation().is_some();
    let writable = form.permits_write();
    unsafe {
        for (id, visible, enabled) in [
            (
                REVIEW_CHANGE,
                writable && !reviewing,
                form.can_review_write(),
            ),
            (CONFIRM_CHANGE, reviewing, reviewing),
            (CANCEL_REVIEW, reviewing, reviewing),
            (READ_RECORD, form.permits_read() && !reviewing, !form.busy),
            (LOCK_SESSION, form.access.is_some() && !reviewing, true),
        ] {
            let control = GetDlgItem(hwnd, id);
            if !control.is_null() {
                EnableWindow(control, i32::from(enabled));
                ShowWindow(control, if visible { SW_SHOWNA } else { SW_HIDE });
            }
        }
    }
}

// SAFETY: WM_DRAWITEM supplies the live action draw structure.
unsafe fn draw_primary(lparam: LPARAM) -> LRESULT {
    unsafe {
        let item = &*(lparam as *const DRAWITEMSTRUCT);
        let label = match item.CtlID as i32 {
            REVIEW_CHANGE => w!("Review change"),
            CONFIRM_CHANGE => w!("Confirm change"),
            _ => return 0,
        };
        let disabled = item.itemState & ODS_DISABLED != 0;
        let color = if disabled {
            BORDER
        } else if item.itemState & ODS_SELECTED != 0 {
            0x00423700
        } else {
            ACCENT
        };
        fill(item.hDC, &item.rcItem, color);
        if item.itemState & ODS_FOCUS != 0 {
            frame(item.hDC, &item.rcItem, INK);
        }
        let font = SelectObject(item.hDC, GetStockObject(DEFAULT_GUI_FONT));
        SetBkMode(item.hDC, TRANSPARENT as i32);
        SetTextColor(item.hDC, if disabled { INK } else { PANEL });
        let mut rect = item.rcItem;
        windows_sys::Win32::Graphics::Gdi::DrawTextW(
            item.hDC,
            label,
            -1,
            &mut rect,
            windows_sys::Win32::Graphics::Gdi::DT_CENTER
                | windows_sys::Win32::Graphics::Gdi::DT_VCENTER
                | windows_sys::Win32::Graphics::Gdi::DT_SINGLELINE,
        );
        SelectObject(item.hDC, font);
        1
    }
}

// SAFETY: Win32 invokes the callback on the owning thread with HWND live.
unsafe extern "system" fn window_proc(hwnd: HWND, message: u32, w: WPARAM, l: LPARAM) -> LRESULT {
    unsafe {
        match message {
            WM_NCCREATE => {
                let args = &*(l as *const CREATESTRUCTW);
                SetWindowLongPtrW(hwnd, GWLP_USERDATA, args.lpCreateParams as isize);
                return DefWindowProcW(hwnd, message, w, l);
            }
            WM_NCDESTROY => {
                SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
            }
            WM_DESTROY => {
                KillTimer(hwnd, TIMER);
                PostQuitMessage(0);
                return 0;
            }
            WM_GETMINMAXINFO => {
                let info = &mut *(l as *mut MINMAXINFO);
                info.ptMinTrackSize.x = info.ptMinTrackSize.x.max(640);
                info.ptMinTrackSize.y = info.ptMinTrackSize.y.max(435);
                return 0;
            }
            WM_DRAWITEM => return draw_primary(l),
            WM_COPY | WM_PASTE | WM_CUT | WM_CONTEXTMENU | WM_PRINT | WM_PRINTCLIENT
            | WM_DROPFILES | WM_GETOBJECT => return 0,
            _ => {}
        }
        let data = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *const RefCell<Window>;
        if let Some(app) = data.as_ref()
            && let Ok(mut state) = app.try_borrow_mut()
        {
            let repaint = match message {
                WM_TIMER if w == TIMER => state.receive(),
                WM_CHAR if w == 12 => {
                    if state.lock() {
                        drop(state);
                        DestroyWindow(hwnd);
                        return 0;
                    }
                    true
                }
                WM_CHAR => state.character(w as u16),
                WM_KEYDOWN if w == usize::from(VK_RETURN) && l & (1 << 30) != 0 => false,
                WM_KEYDOWN => state.key(w as u16),
                WM_LBUTTONDOWN
                    if state.form.pending_operation().is_none() && state.form.access.is_some() =>
                {
                    let y = i32::from((l >> 16) as i16);
                    if let Some(index) = (0..LABELS.len()).find(|index| {
                        if state.form.labels()[*index].is_empty() {
                            return false;
                        }
                        let top = FIELD_TOP + *index as i32 * FIELD_HEIGHT;
                        (top..top + 45).contains(&y)
                    }) {
                        SetFocus(hwnd);
                        state.form.focus = index;
                        state.high_surrogate = None;
                        true
                    } else {
                        false
                    }
                }
                WM_COMMAND if (w >> 16) as u16 == BN_CLICKED as u16 => {
                    let id = i32::from(w as u16);
                    if l == 0 || l != GetDlgItem(hwnd, id) as isize {
                        return 0;
                    }
                    SetFocus(hwnd);
                    match id {
                        REVIEW_CHANGE if state.form.pending_operation().is_none() => {
                            state.review_write()
                        }
                        CONFIRM_CHANGE if state.form.pending_operation().is_some() => {
                            state.confirm_write()
                        }
                        CANCEL_REVIEW if state.form.pending_operation().is_some() => {
                            state.form.cancel_review();
                            true
                        }
                        READ_RECORD => {
                            let action = state.form.read();
                            state.request(action, "Reading…")
                        }
                        LOCK_SESSION => {
                            if state.lock() {
                                drop(state);
                                DestroyWindow(hwnd);
                                return 0;
                            }
                            true
                        }
                        _ => false,
                    }
                }
                WM_SIZE => {
                    layout_actions(hwnd);
                    true
                }
                WM_SETFOCUS | WM_KILLFOCUS => true,
                WM_PAINT => {
                    state.paint(hwnd);
                    return 0;
                }
                _ => return DefWindowProcW(hwnd, message, w, l),
            };
            if repaint {
                refresh_actions(hwnd, &state.form);
                InvalidateRect(hwnd, null(), 0);
            }
            return 0;
        }
        DefWindowProcW(hwnd, message, w, l)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{sync::mpsc::sync_channel, thread, time::Duration};
    use vault_protocol::{
        ResourceId,
        database::{Access, RecordId},
    };

    #[test]
    #[ignore = "interactive Windows database connector fixture"]
    fn protected_database_review_fixture() {
        let (commands, input) = sync_channel(1);
        let (output, events) = sync_channel(2);
        let broker = thread::spawn(move || {
            let next = || input.recv_timeout(Duration::from_secs(120)).unwrap();
            let record = RecordId([1; 16]);
            output
                .send(Event::Ready(Scope {
                    access: Access::ReadWrite,
                    resource: ResourceId([2; 16]),
                    label: Zeroizing::new("Inventory database".into()),
                }))
                .unwrap();
            assert!(matches!(next(), Message::Operation(Action::Read(id)) if id == record));
            output
                .send(Event::Loaded {
                    revision: 3,
                    value: Zeroizing::new(b"24".to_vec()),
                })
                .unwrap();
            let Message::Operation(Action::Write(write)) = next() else {
                panic!("expected an explicitly confirmed write")
            };
            assert_eq!(write.record, record);
            assert_eq!(write.expected_revision, 3);
            assert_eq!(write.value.as_slice(), b"28");
            output.send(Event::Written(4)).unwrap();
            assert!(matches!(next(), Message::Lock));
            output
                .send(Event::Closed(
                    "Database access revoked. Reopen through Mexasafe.",
                ))
                .unwrap();
        });
        let mut form = Form::new();
        form.fields[0] = vault_editor::text::Text::open(
            vault_protocol::VersionId([0; 16]),
            b"01010101010101010101010101010101",
        )
        .unwrap();
        assert_eq!(run_window(form, commands, events), ExitCode::SUCCESS);
        broker.join().unwrap();
    }
}
