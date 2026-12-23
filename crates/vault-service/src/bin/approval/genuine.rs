//! Keep other programs from answering or hiding an approval (ADR 0824).
//!
//! This window runs as the signed-in user, so any of the user's programs can
//! post messages to it, inject input and draw over it. An approval therefore
//! counts only when Windows reports a real input device behind it, and a
//! change to what is protected also needs the window to be in plain view.

use std::{
    cell::{Cell, RefCell},
    ptr::null_mut,
    time::{Duration, Instant},
};

use windows_sys::Win32::{
    Foundation::{CloseHandle, FALSE, HWND, LPARAM, LRESULT, POINT, RECT, TRUE, WPARAM},
    Graphics::{
        Dwm::{DWMWA_CLOAKED, DwmGetWindowAttribute},
        Gdi::{IntersectRect, MONITOR_DEFAULTTONULL, MonitorFromPoint},
    },
    System::Threading::{
        GetCurrentProcessId, GetCurrentThreadId, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
        QueryFullProcessImageNameW,
    },
    UI::{
        Input::{
            GetCurrentInputMessageSource, IMO_HARDWARE, IMO_SYSTEM, INPUT_MESSAGE_SOURCE,
            KeyboardAndMouse::{
                GetFocus, VK_DOWN, VK_LEFT, VK_RETURN, VK_RIGHT, VK_SHIFT, VK_SPACE, VK_TAB, VK_UP,
            },
        },
        WindowsAndMessaging::{
            CallNextHookEx, EnumChildWindows, EnumWindows, GA_ROOT, GWL_EXSTYLE, GetAncestor,
            GetForegroundWindow, GetWindowLongW, GetWindowRect, GetWindowTextW,
            GetWindowThreadProcessId, HC_ACTION, HHOOK, IsIconic, IsWindowVisible, MSG, PM_REMOVE,
            SWP_NOACTIVATE, SWP_NOMOVE, SWP_NOSIZE, SetWindowPos, SetWindowTextW,
            SetWindowsHookExW, WH_GETMESSAGE, WM_KEYDOWN, WM_KEYUP, WM_LBUTTONUP, WM_POINTERUP,
            WS_EX_LAYERED,
        },
    },
};
use windows_sys::core::{BOOL, w};

/// Whether the message being handled came from a mouse, keyboard, pen or
/// touch, or from an assistive program that Windows trusts. A posted message
/// has no source, and input from an ordinary program is marked as injected.
fn real_input() -> bool {
    let mut source = INPUT_MESSAGE_SOURCE::default();
    // SAFETY: the output is a live local.
    let known = unsafe { GetCurrentInputMessageSource(&mut source) } != 0;
    #[cfg(test)]
    tests::ORIGIN.store(
        if known { source.originId } else { -1 },
        std::sync::atomic::Ordering::SeqCst,
    );
    known && matches!(source.originId, IMO_HARDWARE | IMO_SYSTEM)
}

/// A task dialog reports a click only after its input message is gone, so real
/// input for the approve button is noted as it leaves the message queue. The
/// report follows at once.
const REPORT: Duration = Duration::from_millis(500);

thread_local! {
    static BUTTON: Cell<HWND> = const { Cell::new(null_mut()) };
    static HOOK: Cell<HHOOK> = const { Cell::new(null_mut()) };
    static PRESSED: Cell<Option<Instant>> = const { Cell::new(None) };
    /// The key that real input holds down on the button.
    static HELD: Cell<u16> = const { Cell::new(0) };
    /// When real input last moved the focus.
    static MOVED: Cell<Option<Instant>> = const { Cell::new(None) };
    /// Since when a key press on the button can be meant for it.
    static FOCUSED: Cell<Option<Instant>> = const { Cell::new(None) };
}

/// Note real input for the button of `dialog` that reads `label`. Call when
/// the dialog is created. Without a match, nothing can be approved.
pub(super) fn watch(dialog: HWND, label: &str) {
    unsafe extern "system" fn visit(child: HWND, label: LPARAM) -> BOOL {
        let mut text = [0u16; 256];
        // SAFETY: `watch` keeps the label alive during this enumeration.
        unsafe {
            let label = &*(label as *const &str);
            let length = GetWindowTextW(child, text.as_mut_ptr(), text.len() as i32);
            if !label.is_empty()
                && String::from_utf16_lossy(&text[..length.max(0) as usize]) == *label
            {
                BUTTON.set(child);
            }
        }
        TRUE
    }
    PRESSED.set(None);
    HELD.set(0);
    MOVED.set(None);
    FOCUSED.set(None);
    BUTTON.set(null_mut());
    // SAFETY: the dialog is live, and the synchronous call borrows the label.
    // The hook covers only this thread, and Windows removes it with the thread.
    unsafe {
        EnumChildWindows(dialog, Some(visit), (&raw const label) as LPARAM);
        if HOOK.get().is_null() {
            HOOK.set(SetWindowsHookExW(
                WH_GETMESSAGE,
                Some(note_input),
                null_mut(),
                GetCurrentThreadId(),
            ));
        }
    }
}

/// Runs for each message taken from the queue. A message that another thread
/// sends skips the queue, so it cannot borrow input that arrives meanwhile.
unsafe extern "system" fn note_input(code: i32, remove: WPARAM, message: LPARAM) -> LRESULT {
    if code == HC_ACTION as i32 && remove == PM_REMOVE as usize {
        // SAFETY: Windows supplies a live message for this action.
        let message = unsafe { &*(message as *const MSG) };
        follow_focus();
        let on_button = message.hwnd == BUTTON.get();
        let pressed = match message.message {
            WM_LBUTTONUP | WM_POINTERUP => on_button && real_input(),
            WM_KEYDOWN => key_down(message, on_button),
            WM_KEYUP => on_button && HELD.replace(0) == message.wParam as u16 && real_input(),
            _ => false,
        };
        if pressed {
            PRESSED.set(Some(Instant::now()));
        }
    }
    // SAFETY: Windows supplied these arguments. The first one is ignored.
    unsafe { CallNextHookEx(null_mut(), code, remove, message) }
}

/// Another program can move the focus to the button while the person types. A
/// key counts only once the button has had the focus for a while without other
/// typing, or when the person moved the focus there. Timers keep this current.
fn follow_focus() {
    let button = BUTTON.get();
    // SAFETY: these calls only read window state.
    let focused = unsafe {
        !button.is_null()
            && GetFocus() == button
            && GetForegroundWindow() == GetAncestor(button, GA_ROOT)
    };
    if !focused {
        FOCUSED.set(None);
        HELD.set(0);
    } else if FOCUSED.get().is_none() {
        let now = Instant::now();
        let moved = MOVED.take().is_some_and(|time| time.elapsed() < REPORT);
        FOCUSED.set(if moved {
            now.checked_sub(IN_VIEW)
        } else {
            Some(now)
        });
    }
}

fn key_down(message: &MSG, on_button: bool) -> bool {
    const REPEATED: LPARAM = 1 << 30;
    let key = message.wParam as u16;
    if message.lParam & REPEATED != 0 || !real_input() {
        return false;
    }
    match key {
        VK_TAB | VK_LEFT | VK_RIGHT | VK_UP | VK_DOWN => {
            MOVED.set(Some(Instant::now()));
            return false;
        }
        VK_SHIFT => return false,
        _ => {}
    }
    let settled = FOCUSED
        .get()
        .is_some_and(|since| since.elapsed() >= IN_VIEW);
    if on_button && settled && (key == VK_SPACE || key == VK_RETURN) {
        HELD.set(key);
        return true;
    }
    // The person is typing, so the wait starts again.
    HELD.set(0);
    if FOCUSED.get().is_some() {
        FOCUSED.set(Some(Instant::now()));
    }
    false
}

/// Whether real input just pressed the approve button. Each press counts once.
/// A refusal shows in the title, for people who use remote-control programs.
pub(super) fn pressed(dialog: HWND) -> bool {
    let pressed = PRESSED.take().is_some_and(|time| time.elapsed() < REPORT);
    if !pressed {
        // SAFETY: the dialog is live and the text is static and terminated.
        unsafe { SetWindowTextW(dialog, w!("Use this PC's own mouse or keyboard to approve")) };
    }
    pressed
}

/// How long the window must stay in plain view before it can be approved.
const IN_VIEW: Duration = Duration::from_secs(1);

pub(super) struct View {
    covered: Cell<Instant>,
    place: Cell<[i32; 4]>,
    notice: RefCell<String>,
}

impl View {
    pub(super) fn new() -> Self {
        Self {
            covered: Cell::new(Instant::now()),
            place: Cell::default(),
            notice: RefCell::default(),
        }
    }

    /// What keeps `window` from being read, if anything. Call often.
    pub(super) fn check(&self, window: HWND) -> Option<String> {
        let bounds = shown(window);
        let notice = match bounds {
            None => Some("Move this window fully onto the screen to continue.".to_owned()),
            Some(_) => covering(window, false).map(|program| {
                format!("{program} covers this window. Move or close it to continue.")
            }),
        };
        let place = bounds.map_or([0; 4], |r| [r.left, r.top, r.right, r.bottom]);
        if self.place.replace(place) != place || notice.is_some() {
            self.covered.set(Instant::now());
        }
        notice
    }

    /// Whether `notice` differs from the one shown last.
    pub(super) fn changed(&self, notice: &str) -> bool {
        self.notice.replace(notice.to_owned()) != notice
    }

    pub(super) fn clear(&self, window: HWND) -> bool {
        self.check(window).is_none() && self.covered.get().elapsed() >= IN_VIEW
    }
}

/// Move `window` above or below ordinary windows.
pub(super) fn place(window: HWND, position: HWND) {
    // SAFETY: called only on the live dialog's thread.
    unsafe {
        SetWindowPos(
            window,
            position,
            0,
            0,
            0,
            0,
            SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE,
        );
    }
}

fn cloaked(window: HWND) -> bool {
    let mut cloaked = 0u32;
    // SAFETY: the output is a live local of the stated size.
    let read = unsafe {
        DwmGetWindowAttribute(
            window,
            DWMWA_CLOAKED as u32,
            (&raw mut cloaked).cast(),
            size_of::<u32>() as u32,
        )
    };
    read >= 0 && cloaked != 0
}

/// Where `window` is, if all of it is on screen and none of it see-through.
fn shown(window: HWND) -> Option<RECT> {
    /// The bounds include an invisible border.
    const BORDER: i32 = 16;
    let mut bounds = RECT::default();
    // SAFETY: `window` is the caller's live dialog and the output is a local.
    unsafe {
        if IsWindowVisible(window) == 0
            || IsIconic(window) != 0
            || cloaked(window)
            || GetWindowLongW(window, GWL_EXSTYLE) as u32 & WS_EX_LAYERED != 0
            || GetWindowRect(window, &mut bounds) == 0
        {
            return None;
        }
        for x in [bounds.left + BORDER, bounds.right - BORDER] {
            for y in [bounds.top + BORDER, bounds.bottom - BORDER] {
                if MonitorFromPoint(POINT { x, y }, MONITOR_DEFAULTTONULL).is_null() {
                    return None;
                }
            }
        }
    }
    Some(bounds)
}

/// The program that owns a visible window over any part of `window`.
// ponytail: a transparent or shaped window counts as covering; the notice
// names the program so the user can close it.
fn covering(window: HWND, include_own: bool) -> Option<String> {
    struct Search {
        window: HWND,
        bounds: RECT,
        include_own: bool,
        reached: bool,
        program: Option<String>,
    }
    unsafe extern "system" fn visit(above: HWND, search: LPARAM) -> BOOL {
        let (mut process, mut bounds, mut common) = (0, RECT::default(), RECT::default());
        // SAFETY: `covering` keeps the search alive during this enumeration.
        // A window can close meanwhile; the calls then only fail.
        unsafe {
            let search = &mut *(search as *mut Search);
            if above == search.window {
                search.reached = true;
                return FALSE;
            }
            GetWindowThreadProcessId(above, &mut process);
            if IsWindowVisible(above) != 0
                && IsIconic(above) == 0
                && GetWindowRect(above, &mut bounds) != 0
                && IntersectRect(&mut common, &search.bounds, &bounds) != 0
                && (search.include_own || process != GetCurrentProcessId())
                && !cloaked(above)
            {
                search.program = program(process);
                return FALSE;
            }
        }
        TRUE
    }
    let mut search = Search {
        window,
        bounds: RECT::default(),
        include_own,
        reached: false,
        program: None,
    };
    // SAFETY: the synchronous enumeration borrows the live search. It lists a
    // snapshot from the top down, so another program cannot cut it short.
    unsafe {
        if GetWindowRect(window, &mut search.bounds) != 0 {
            EnumWindows(Some(visit), (&raw mut search) as LPARAM);
        }
    }
    // Without the dialog in the list, nothing is known about what covers it.
    (!search.reached).then(|| {
        search
            .program
            .unwrap_or_else(|| "Another program".to_owned())
    })
}

fn program(process: u32) -> Option<String> {
    let mut path = [0u16; 1024];
    let mut length = path.len() as u32;
    // SAFETY: the handle is closed once and the buffer holds `length` units.
    let named = unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, process);
        if handle.is_null() {
            return None;
        }
        let named = QueryFullProcessImageNameW(handle, 0, path.as_mut_ptr(), &mut length);
        CloseHandle(handle);
        named
    };
    let path = (named != 0).then(|| String::from_utf16_lossy(&path[..length as usize]))?;
    path.rsplit('\\').next().map(str::to_owned)
}

/// The fixture covers the dialog from its own process.
#[cfg(test)]
pub(super) fn covering_any(window: HWND) -> Option<String> {
    covering(window, true)
}

#[cfg(test)]
pub(super) mod tests {
    use std::sync::atomic::{AtomicBool, AtomicI32, Ordering::SeqCst};

    use windows_sys::Win32::System::Threading::AttachThreadInput;
    use windows_sys::Win32::UI::{
        Input::KeyboardAndMouse::{
            INPUT, INPUT_0, INPUT_MOUSE, MOUSEEVENTF_LEFTDOWN, MOUSEEVENTF_LEFTUP, MOUSEINPUT,
            SendInput, SetFocus,
        },
        WindowsAndMessaging::{
            BM_CLICK, FindWindowW, PostMessageW, SMTO_ABORTIFHUNG, SendMessageTimeoutW,
            SetCursorPos,
        },
    };

    use super::*;

    /// The input source that the last check saw.
    pub(super) static ORIGIN: AtomicI32 = AtomicI32::new(-2);

    pub(in super::super) fn log(text: String) {
        println!("{text}");
        if let Some(path) = std::env::var_os("MEXASAFE_FIXTURE_LOG") {
            use std::io::Write;
            let file = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(path);
            writeln!(file.unwrap(), "{text}").unwrap();
        }
    }

    /// Apply the limits that the service puts on the approval process.
    pub(in super::super) fn restrict() {
        use windows_sys::Win32::System::Threading::{
            ProcessDynamicCodePolicy, ProcessExtensionPointDisablePolicy,
            SetProcessMitigationPolicy,
        };
        for policy in [ProcessDynamicCodePolicy, ProcessExtensionPointDisablePolicy] {
            let enabled = 1u32;
            // SAFETY: both policies are one flags word, and bit 0 enables them.
            let set = unsafe {
                SetProcessMitigationPolicy(policy, (&raw const enabled).cast(), size_of::<u32>())
            };
            assert_ne!(set, 0);
        }
    }

    pub(in super::super) fn dialog() -> HWND {
        // SAFETY: both arguments are static or null.
        let window = unsafe { FindWindowW(w!("#32770"), std::ptr::null()) };
        assert!(!window.is_null());
        window
    }

    /// Try to approve the open dialog as another program could.
    pub(in super::super) fn attack(label: &str, (message, id): (u32, usize), done: &AtomicBool) {
        let dialog = dialog();
        let button = button(dialog, label);
        let mut bounds = RECT::default();
        // SAFETY: the dialog outlives these calls on its own thread.
        unsafe { GetWindowRect(button, &mut bounds) };
        let (x, y) = (
            (bounds.left + bounds.right) / 2,
            (bounds.top + bounds.bottom) / 2,
        );
        let report = |name| {
            std::thread::sleep(Duration::from_secs(1));
            let origin = ORIGIN.swap(-2, SeqCst);
            log(format!(
                "{name}: origin {origin}, approved {}",
                done.load(SeqCst)
            ));
            assert!(!done.load(SeqCst), "{name} approved the dialog");
        };
        let mouse = |flags| INPUT {
            r#type: INPUT_MOUSE,
            Anonymous: INPUT_0 {
                mi: MOUSEINPUT {
                    dwFlags: flags,
                    ..Default::default()
                },
            },
        };
        // SAFETY: as above, and the inputs are live during the call.
        unsafe {
            PostMessageW(dialog, message, id, 0);
            PostMessageW(button, BM_CLICK, 0, 0);
            report("posted");
            let click = [mouse(MOUSEEVENTF_LEFTDOWN), mouse(MOUSEEVENTF_LEFTUP)];
            SetCursorPos(x, y);
            SendInput(
                click.len() as u32,
                click.as_ptr(),
                size_of::<INPUT>() as i32,
            );
            report("injected");
            // The person can move the mouse meanwhile.
            let until = Instant::now() + Duration::from_secs(3);
            log(format!("button {x} {y}"));
            while Instant::now() < until {
                for (window, message, id) in [
                    (button, WM_LBUTTONUP, 0),
                    (button, BM_CLICK, 0),
                    (dialog, message, id),
                ] {
                    SendMessageTimeoutW(
                        window,
                        message,
                        id,
                        0,
                        SMTO_ABORTIFHUNG,
                        200,
                        std::ptr::null_mut(),
                    );
                }
                std::thread::sleep(Duration::from_millis(1));
            }
        }
        report("sent during input");
        if std::env::var_os("MEXASAFE_STEAL_FOCUS").is_some() {
            // Keep giving the button the focus while the person types spaces.
            // SAFETY: as above. Attaching shares the focus with this thread.
            unsafe {
                let owner = GetWindowThreadProcessId(dialog, std::ptr::null_mut());
                assert_ne!(AttachThreadInput(GetCurrentThreadId(), owner, 1), 0);
                SetFocus(null_mut());
                std::thread::sleep(Duration::from_millis(1500));
                log("typing".to_owned());
                for _ in 0..8 {
                    SetFocus(null_mut());
                    std::thread::sleep(Duration::from_millis(30));
                    SetFocus(button);
                    std::thread::sleep(Duration::from_millis(600));
                }
                AttachThreadInput(GetCurrentThreadId(), owner, 0);
            }
            report("typed into a stolen focus");
        }
        log("ready".to_owned());
    }

    fn button(dialog: HWND, label: &str) -> HWND {
        struct Search<'a>(&'a str, HWND);
        unsafe extern "system" fn visit(child: HWND, search: LPARAM) -> BOOL {
            let mut text = [0u16; 64];
            // SAFETY: `button` keeps the search alive during this enumeration.
            unsafe {
                let search = &mut *(search as *mut Search<'_>);
                let length = GetWindowTextW(child, text.as_mut_ptr(), text.len() as i32);
                if String::from_utf16_lossy(&text[..length.max(0) as usize]) == search.0 {
                    search.1 = child;
                }
            }
            TRUE
        }
        let mut search = Search(label, std::ptr::null_mut());
        // SAFETY: the synchronous enumeration borrows the live search.
        unsafe { EnumChildWindows(dialog, Some(visit), (&raw mut search) as LPARAM) };
        assert!(!search.1.is_null());
        search.1
    }
}
