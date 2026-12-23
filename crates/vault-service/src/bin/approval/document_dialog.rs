//! Windows presentation for service-approved document access and export.

use std::{
    cell::Cell,
    num::NonZeroUsize,
    ptr::{null, null_mut},
};

use vault_protocol::{VersionId, prompt::Scope};
use windows_sys::{
    Win32::{
        Foundation::{HWND, LPARAM, RECT, WPARAM},
        Graphics::Gdi::*,
        System::{
            LibraryLoader::GetModuleHandleW,
            SystemServices::{
                SS_CENTER, SS_CENTERIMAGE, SS_ETCHEDFRAME, SS_ETCHEDHORZ, SS_NOPREFIX,
            },
        },
        UI::{
            Controls::{DRAWITEMSTRUCT, ODS_DISABLED, ODS_FOCUS, ODS_SELECTED},
            Input::KeyboardAndMouse::{EnableWindow, GetFocus, SetFocus},
            WindowsAndMessaging::*,
        },
    },
    core::{PCWSTR, w},
};
use zeroize::Zeroizing;

use super::genuine::View;

const VERIFY: i32 = 100;
const REQUEST_IDS: i32 = 101;
const DETAILS: i32 = 102;
const KEY_NOTICE: i32 = 103;
const EXPORT_WARNING: i32 = 104;
const CHANGE_APP: i32 = 105;
const EXPORT_DETAILS_HEIGHT: i32 = 38;
const CHECK: usize = 1;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Purpose {
    Open,
    Renew,
    Export { verify_for_ms: u32 },
    ReceiveShare,
}

#[repr(C, align(4))]
struct Template {
    dialog: DLGTEMPLATE,
    menu: u16,
    class: u16,
    title: u16,
}

struct Review<'a> {
    purpose: Purpose,
    view: Option<View>,
    heading: &'a str,
    button: &'a str,
    rows: Vec<(&'static str, Zeroizing<String>)>,
    details: Zeroizing<String>,
    ended: &'a dyn Fn() -> bool,
    verify: &'a dyn Fn(NonZeroUsize),
    busy: Cell<bool>,
    ids_visible: Cell<bool>,
    heading_font: Cell<HFONT>,
    body_font: Cell<HFONT>,
}

pub(super) fn show(
    scope: Scope<'_>,
    version: Option<VersionId>,
    purpose: Purpose,
    heading: &str,
    button: &str,
    ended: &dyn Fn() -> bool,
    verify: &dyn Fn(NonZeroUsize),
) -> Result<bool, ()> {
    let mut rows = vec![
        ("User", Zeroizing::new(scope.user_label.to_owned())),
        ("File", Zeroizing::new(scope.resource_label.to_owned())),
        ("App", Zeroizing::new(scope.application_label.to_owned())),
        (
            "Access",
            Zeroizing::new(format!(
                "{} on this PC · Up to {}",
                super::document_access(scope.mode),
                super::access_duration(scope.access_for_ms)
            )),
        ),
    ];
    if let Some(name) = scope.workspace_name {
        rows.push(("Workspace name", Zeroizing::new(name.to_owned())));
    }
    if let Some(version) = version {
        rows.push((
            "Version",
            Zeroizing::new(format!("{:032x}", u128::from_be_bytes(version.0))),
        ));
    }
    show_review(
        purpose,
        heading,
        button,
        rows,
        Zeroizing::new(super::document_identifiers(scope)),
        ended,
        verify,
    )
}

pub(super) fn show_export(
    scope: vault_protocol::prompt::export::Scope<'_>,
    ended: &dyn Fn() -> bool,
    verify: &dyn Fn(NonZeroUsize),
) -> Result<(), ()> {
    show_review(
        Purpose::Export {
            verify_for_ms: scope.verify_for_ms,
        },
        "Approve export",
        "Verify and export",
        vec![
            ("File", Zeroizing::new(scope.document_label.to_owned())),
            (
                "Requested by",
                Zeroizing::new(format!(
                    "{} · {}",
                    scope.user_label, scope.application_label
                )),
            ),
            (
                "Destination",
                Zeroizing::new(scope.destination_label.to_owned()),
            ),
            ("Permission", Zeroizing::new("Export once".to_owned())),
        ],
        Zeroizing::new(super::export_identifiers(scope)),
        ended,
        verify,
    )
    .map(|_| ())
}

pub(super) fn show_share_recipient(
    scope: vault_protocol::prompt::share::Scope<'_>,
    ended: &dyn Fn() -> bool,
    verify: &dyn Fn(NonZeroUsize),
) -> Result<(), ()> {
    let rows = [
        ("Protected file", scope.resource_label),
        ("Vault", scope.vault_label),
        ("Invited by", scope.other_label),
        ("Windows user", scope.actor_label),
        ("Access", super::document_access(scope.mode)),
    ]
    .into_iter()
    .map(|(label, value)| (label, Zeroizing::new(value.to_owned())))
    .collect();
    show_review(
        Purpose::ReceiveShare,
        "Accept vault access",
        "Verify and accept",
        rows,
        Zeroizing::new(String::new()),
        ended,
        verify,
    )
    .map(|_| ())
}

fn show_review(
    purpose: Purpose,
    heading: &str,
    button: &str,
    rows: Vec<(&'static str, Zeroizing<String>)>,
    details: Zeroizing<String>,
    ended: &dyn Fn() -> bool,
    verify: &dyn Fn(NonZeroUsize),
) -> Result<bool, ()> {
    let extra_height = match purpose {
        Purpose::Open => 0,
        Purpose::Renew => 35,
        Purpose::Export { .. } => -33,
        Purpose::ReceiveShare => -37,
    };
    let height = 149 + rows.len() as i16 * 23 + extra_height;
    let review = Review {
        purpose,
        // Opening a document is routine. Export and sharing are not.
        view: matches!(purpose, Purpose::Export { .. } | Purpose::ReceiveShare).then(View::new),
        heading,
        button,
        rows,
        details,
        ended,
        verify,
        busy: Cell::new(false),
        ids_visible: Cell::new(false),
        heading_font: Cell::new(null_mut()),
        body_font: Cell::new(null_mut()),
    };
    let template = Template {
        dialog: DLGTEMPLATE {
            style: WS_POPUP | WS_CAPTION | WS_SYSMENU | DS_MODALFRAME as u32 | DS_CENTER as u32,
            cx: 345,
            cy: height,
            ..Default::default()
        },
        menu: 0,
        class: 0,
        title: 0,
    };
    // SAFETY: The aligned template and review state outlive the synchronous dialog.
    let result = unsafe {
        DialogBoxIndirectParamW(
            GetModuleHandleW(null()),
            &raw const template.dialog,
            null_mut(),
            Some(review_proc),
            std::ptr::from_ref(&review).addr() as LPARAM,
        )
    };
    (result >= 0)
        .then_some(result == CHANGE_APP as isize)
        .ok_or(())
}

unsafe extern "system" fn review_proc(
    window: HWND,
    message: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> isize {
    // SAFETY: show supplies a live Review. The synchronous dialog keeps it live through WM_NCDESTROY.
    unsafe {
        if message == WM_INITDIALOG {
            let review = &*(lparam as *const Review<'_>);
            SetWindowLongPtrW(window, GWLP_USERDATA, lparam);
            if (review.ended)() {
                EndDialog(window, IDCANCEL as isize);
            } else if !build(window, review) || SetTimer(window, CHECK, 125, None) == 0 {
                EndDialog(window, -1);
            } else {
                super::genuine::watch(window, review.button);
                if review.view.is_some() {
                    super::genuine::place(window, HWND_TOPMOST);
                }
                SetFocus(GetDlgItem(window, IDCANCEL));
                return 0;
            }
            return 1;
        }
        let Some(review) = (GetWindowLongPtrW(window, GWLP_USERDATA) as *const Review<'_>).as_ref()
        else {
            return 0;
        };
        match message {
            WM_CTLCOLORDLG | WM_CTLCOLORSTATIC => {
                let dc = wparam as HDC;
                if message == WM_CTLCOLORSTATIC
                    && GetDlgCtrlID(lparam as HWND) == EXPORT_WARNING
                    && GetSysColor(COLOR_WINDOW) == 0x00ffffff
                    && GetSysColor(COLOR_WINDOWTEXT) == 0
                {
                    SetBkColor(dc, 0x00ddf0ff);
                    SetTextColor(dc, 0x00172d54);
                    SetDCBrushColor(dc, 0x00ddf0ff);
                    GetStockObject(DC_BRUSH) as isize
                } else {
                    SetBkColor(dc, GetSysColor(COLOR_WINDOW));
                    SetTextColor(dc, GetSysColor(COLOR_WINDOWTEXT));
                    GetSysColorBrush(COLOR_WINDOW) as isize
                }
            }
            // An owner-drawn button is never the default one, so Enter on it
            // would press another button or none.
            DM_GETDEFID if GetFocus() == GetDlgItem(window, VERIFY) => {
                SetWindowLongPtrW(
                    window,
                    DWLP_MSGRESULT as i32,
                    ((DC_HASDEFID << 16) | VERIFY as u32) as isize,
                );
                1
            }
            WM_DRAWITEM if wparam == VERIFY as usize => {
                draw_primary(&*(lparam as *const DRAWITEMSTRUCT), review.button)
            }
            WM_TIMER if wparam == CHECK && !review.busy.get() && (review.ended)() => {
                EndDialog(window, IDCANCEL as isize);
                1
            }
            WM_TIMER if wparam == CHECK && !review.busy.get() => {
                if let Some(view) = &review.view {
                    let notice = view.check(window).unwrap_or_default();
                    if view.changed(&notice) {
                        if notice.is_empty() {
                            SetWindowTextW(window, title(review.purpose));
                        } else {
                            let notice: Vec<u16> = notice.encode_utf16().chain([0]).collect();
                            SetWindowTextW(window, notice.as_ptr());
                        }
                    }
                }
                1
            }
            WM_COMMAND if !review.busy.get() => match wparam as u16 as i32 {
                CHANGE_APP if review.purpose == Purpose::Open && !(review.ended)() => {
                    EndDialog(window, CHANGE_APP as isize);
                    1
                }
                IDCANCEL => {
                    EndDialog(window, IDCANCEL as isize);
                    1
                }
                REQUEST_IDS => {
                    let show = !review.ids_visible.get();
                    if matches!(review.purpose, Purpose::Export { .. }) {
                        let mut units = RECT {
                            bottom: EXPORT_DETAILS_HEIGHT,
                            ..Default::default()
                        };
                        let mut bounds = RECT::default();
                        if MapDialogRect(window, &mut units) == 0
                            || GetWindowRect(window, &mut bounds) == 0
                            || SetWindowPos(
                                window,
                                null_mut(),
                                0,
                                0,
                                bounds.right - bounds.left,
                                bounds.bottom - bounds.top
                                    + if show { units.bottom } else { -units.bottom },
                                SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE,
                            ) == 0
                        {
                            return 1;
                        }
                    }
                    review.ids_visible.set(show);
                    ShowWindow(
                        GetDlgItem(window, DETAILS),
                        if show { SW_SHOWNA } else { SW_HIDE },
                    );
                    SetDlgItemTextW(
                        window,
                        REQUEST_IDS,
                        if show {
                            w!("Hide request IDs")
                        } else {
                            w!("Show request IDs")
                        },
                    );
                    1
                }
                VERIFY
                    if !(review.ended)()
                        && review.view.as_ref().is_none_or(|view| view.clear(window))
                        && super::genuine::pressed(window) =>
                {
                    if review.view.is_some() {
                        // The Windows Security prompt must be able to appear in front.
                        super::genuine::place(window, HWND_NOTOPMOST);
                    }
                    if let Some(owner) = NonZeroUsize::new(window.addr()) {
                        review.busy.set(true);
                        for id in [VERIFY, IDCANCEL, REQUEST_IDS, CHANGE_APP] {
                            EnableWindow(GetDlgItem(window, id), 0);
                        }
                        SetDlgItemTextW(
                            window,
                            KEY_NOTICE,
                            w!("Waiting for verification. Follow Windows Security."),
                        );
                        (review.verify)(owner);
                        review.busy.set(false);
                    }
                    EndDialog(window, VERIFY as isize);
                    1
                }
                _ => 0,
            },
            WM_CLOSE => {
                if !review.busy.get() {
                    EndDialog(window, IDCANCEL as isize);
                }
                1
            }
            WM_NCDESTROY => {
                KillTimer(window, CHECK);
                SetWindowLongPtrW(window, GWLP_USERDATA, 0);
                for font in [&review.heading_font, &review.body_font] {
                    let font = font.replace(null_mut());
                    if !font.is_null() {
                        DeleteObject(font);
                    }
                }
                0
            }
            _ => 0,
        }
    }
}

fn title(purpose: Purpose) -> PCWSTR {
    match purpose {
        Purpose::Open => w!("Mexasafe · Confirm access"),
        Purpose::Renew => w!("Mexasafe · Verify session"),
        Purpose::Export { .. } => w!("Mexasafe · File export"),
        Purpose::ReceiveShare => w!("Mexasafe · Accept vault access"),
    }
}

fn build(window: HWND, review: &Review<'_>) -> bool {
    // SAFETY: The dialog owns the created child controls. Window creation copies each terminated label.
    unsafe {
        let renewing = review.purpose == Purpose::Renew;
        let exporting = matches!(review.purpose, Purpose::Export { .. });
        let receiving = review.purpose == Purpose::ReceiveShare;
        SetWindowTextW(window, title(review.purpose));
        let mut unit = RECT {
            bottom: 16,
            ..Default::default()
        };
        if MapDialogRect(window, &mut unit) == 0 {
            return false;
        }
        let heading = CreateFontW(
            -unit.bottom,
            0,
            0,
            0,
            700,
            0,
            0,
            0,
            1,
            0,
            0,
            0,
            0,
            w!("Segoe UI"),
        );
        review.heading_font.set(heading);
        let body = CreateFontW(
            -(unit.bottom / 2),
            0,
            0,
            0,
            400,
            0,
            0,
            0,
            1,
            0,
            0,
            0,
            0,
            w!("Segoe UI"),
        );
        review.body_font.set(body);
        let font = if body.is_null() {
            GetStockObject(DEFAULT_GUI_FONT)
        } else {
            body
        };
        let add = |class, text: &str, id: i32, style, [x, y, width, height]: [i32; 4]| {
            let text = Zeroizing::new(text.encode_utf16().chain([0]).collect::<Vec<_>>());
            let mut rect = RECT {
                left: x,
                top: y,
                right: x + width,
                bottom: y + height,
            };
            if MapDialogRect(window, &mut rect) == 0 {
                return null_mut();
            }
            let control = CreateWindowExW(
                0,
                class,
                text.as_ptr(),
                WS_CHILD | style,
                rect.left,
                rect.top,
                rect.right - rect.left,
                rect.bottom - rect.top,
                window,
                id as usize as _,
                GetModuleHandleW(null()),
                null(),
            );
            if !control.is_null() {
                SendMessageW(control, WM_SETFONT, font as WPARAM, 0);
            }
            control
        };
        let title = add(
            w!("STATIC"),
            review.heading,
            0,
            WS_VISIBLE,
            [12, 10, 321, 27],
        );
        if title.is_null() {
            return false;
        }
        if !heading.is_null() {
            SendMessageW(title, WM_SETFONT, heading as WPARAM, 0);
        }
        if renewing && add(w!("STATIC"),
            "Use your security key to keep this file open.\r\nThe session locks if verification fails, is canceled, or times out.",
            0, WS_VISIBLE, [12, 43, 321, 31]).is_null() {
            return false;
        }
        let rows_start = if renewing { 79 } else { 44 };
        if receiving
            && add(
                w!("STATIC"),
                "",
                0,
                WS_VISIBLE | SS_ETCHEDFRAME,
                [12, rows_start, 321, review.rows.len() as i32 * 23],
            )
            .is_null()
        {
            return false;
        }
        for (index, (label, value)) in review.rows.iter().enumerate() {
            let y = rows_start + index as i32 * 23;
            let change = review.purpose == Purpose::Open && *label == "App";
            let width = if change { 176 } else { 240 };
            if !value_fits(window, font, value, width)
                || add(w!("STATIC"), label, 0, WS_VISIBLE, [14, y + 4, 72, 18]).is_null()
                || add(
                    w!("STATIC"),
                    value,
                    0,
                    WS_VISIBLE | SS_NOPREFIX,
                    [90, y + 4, width, 18],
                )
                .is_null()
                || (change
                    && add(
                        w!("BUTTON"),
                        "Change",
                        CHANGE_APP,
                        WS_VISIBLE | WS_TABSTOP,
                        [274, y + 2, 59, 18],
                    )
                    .is_null())
                || add(
                    w!("STATIC"),
                    "",
                    0,
                    WS_VISIBLE | SS_ETCHEDHORZ,
                    [12, y + 22, 321, 1],
                )
                .is_null()
            {
                return false;
            }
        }
        let y = rows_start + review.rows.len() as i32 * 23;
        if exporting
            && add(
                w!("STATIC"),
                "This copy will be outside vault protection.",
                EXPORT_WARNING,
                WS_VISIBLE | SS_CENTER | SS_CENTERIMAGE,
                [12, y + 8, 321, 20],
            )
            .is_null()
        {
            return false;
        }
        let y = y + if exporting { 17 } else { 0 };
        let notice = match review.purpose {
            Purpose::Export { verify_for_ms } => format!(
                "Approval expires in {}. Use your security key to confirm.",
                super::access_duration(verify_for_ms)
            ),
            Purpose::ReceiveShare => {
                "Use your enrolled security key to accept this invitation.".to_owned()
            }
            _ => "Keep your security key connected while using the app.".to_owned(),
        };
        let actions_y = y + if exporting || receiving { 30 } else { 81 };
        [
            add(
                w!("STATIC"),
                &notice,
                KEY_NOTICE,
                WS_VISIBLE,
                [12, y + 10, 320, 14],
            ),
            add(
                w!("BUTTON"),
                "Show request IDs",
                REQUEST_IDS,
                if receiving {
                    0
                } else {
                    WS_VISIBLE | WS_TABSTOP
                },
                [12, if exporting { actions_y } else { y + 28 }, 96, 18],
            ),
            add(
                w!("STATIC"),
                &review.details,
                DETAILS,
                0,
                [12, y + if exporting { 55 } else { 46 }, 321, 33],
            ),
            add(
                w!("BUTTON"),
                if renewing {
                    "Lock now"
                } else if receiving {
                    "Decline"
                } else {
                    "Cancel"
                },
                IDCANCEL,
                WS_VISIBLE | WS_TABSTOP | BS_DEFPUSHBUTTON as u32,
                [if exporting { 151 } else { 12 }, actions_y, 65, 18],
            ),
            add(
                w!("BUTTON"),
                review.button,
                VERIFY,
                WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW as u32,
                [223, actions_y, 110, 18],
            ),
        ]
        .into_iter()
        .all(|control| !control.is_null())
    }
}

fn value_fits(window: HWND, font: HFONT, value: &str, width: i32) -> bool {
    let text = Zeroizing::new(value.encode_utf16().collect::<Vec<_>>());
    // SAFETY: The text and rect are live, and the borrowed dialog DC is restored and released.
    unsafe {
        let mut rect = RECT {
            right: width,
            bottom: 18,
            ..Default::default()
        };
        if MapDialogRect(window, &mut rect) == 0 {
            return false;
        }
        let dc = GetDC(window);
        if dc.is_null() {
            return false;
        }
        let previous = SelectObject(dc, font);
        let available = rect.bottom;
        let width = rect.right;
        let height = DrawTextW(
            dc,
            text.as_ptr(),
            text.len() as i32,
            &mut rect,
            DT_NOPREFIX | DT_WORDBREAK | DT_CALCRECT,
        );
        SelectObject(dc, previous);
        ReleaseDC(window, dc);
        height > 0 && height <= available && rect.right <= width
    }
}

fn draw_primary(draw: &DRAWITEMSTRUCT, label: &str) -> isize {
    // SAFETY: WM_DRAWITEM supplies a live device context for the duration of this call.
    unsafe {
        let disabled = draw.itemState & ODS_DISABLED != 0;
        let mut brush = GetSysColorBrush(COLOR_BTNFACE);
        let custom = !disabled
            && GetSysColor(COLOR_WINDOW) == 0x00ffffff
            && GetSysColor(COLOR_WINDOWTEXT) == 0;
        if custom {
            brush = CreateSolidBrush(if draw.itemState & ODS_SELECTED != 0 {
                0x00465000
            } else {
                0x00566101
            });
        }
        FillRect(draw.hDC, &draw.rcItem, brush);
        if custom {
            DeleteObject(brush);
        }
        let dc = SaveDC(draw.hDC);
        if dc != 0 {
            SelectObject(
                draw.hDC,
                SendMessageW(draw.hwndItem, WM_GETFONT, 0, 0) as HFONT,
            );
            SetBkMode(draw.hDC, TRANSPARENT as i32);
            SetTextColor(
                draw.hDC,
                if custom {
                    0xffffff
                } else {
                    GetSysColor(if disabled {
                        COLOR_GRAYTEXT
                    } else {
                        COLOR_BTNTEXT
                    })
                },
            );
            let mut rect = draw.rcItem;
            let text: Vec<_> = label.encode_utf16().collect();
            DrawTextW(
                draw.hDC,
                text.as_ptr(),
                text.len() as i32,
                &mut rect,
                DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX,
            );
            if draw.itemState & ODS_FOCUS != 0 {
                InflateRect(&mut rect, -3, -3);
                DrawFocusRect(draw.hDC, &rect);
            }
            RestoreDC(draw.hDC, dc);
        }
    }
    1
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use vault_protocol::{ProfileId, ResourceId, VaultId, broker::Mode};

    use super::*;

    #[test]
    #[ignore = "interactive Windows change-application fixture"]
    fn change_application_fixture() {
        let deadline = Instant::now() + Duration::from_secs(120);
        assert!(
            show(
                sample_scope(),
                Some(VersionId([4; 16])),
                Purpose::Open,
                "Start protected session",
                "Verify and edit",
                &|| Instant::now() >= deadline,
                &|_| panic!("changing the application must not request a hardware assertion"),
            )
            .unwrap()
        );
    }

    fn sample_scope() -> Scope<'static> {
        Scope {
            user_label: "Jamie Chen",
            resource_label: "Project notes.txt",
            application_label: "Sample document app",
            workspace_name: Some("Working copy.txt"),
            vault: VaultId([1; 16]),
            resource: ResourceId([2; 16]),
            profile: ProfileId([3; 16]),
            mode: Mode::Edit,
            verify_for_ms: 120_000,
            access_for_ms: 1_800_000,
        }
    }

    #[test]
    #[ignore = "interactive Windows sharing recipient fixture"]
    fn sharing_recipient_review_fixture() {
        use vault_protocol::{
            ResourceId, VaultId,
            broker::Mode,
            prompt::share::{Role, Scope},
        };

        let deadline = Instant::now() + Duration::from_secs(120);
        let calls = Cell::new(0);
        let scope = Scope {
            vault: VaultId([1; 16]),
            resource: ResourceId([2; 16]),
            role: Role::Recipient,
            mode: Mode::Edit,
            verify_for_ms: 120_000,
            actor_label: "Alex Rivera",
            other_label: "Jamie Chen",
            vault_label: "Local vault",
            resource_label: "Field notes.txt",
        };
        show_share_recipient(scope, &|| Instant::now() >= deadline, &|_| {
            calls.set(calls.get() + 1);
        })
        .unwrap();
        assert_eq!(calls.get(), 1);
        show_share_recipient(
            Scope {
                mode: Mode::View,
                ..scope
            },
            &|| Instant::now() >= deadline,
            &|_| {
                panic!("declining must not start hardware verification");
            },
        )
        .unwrap();
    }

    #[test]
    #[ignore = "interactive Windows export review fixture"]
    fn export_review_fixture() {
        let mut scope = vault_protocol::prompt::export::Scope {
            vault: VaultId([1; 16]),
            resource: ResourceId([2; 16]),
            version: VersionId([3; 16]),
            profile: ProfileId([4; 16]),
            destination: [5; 16],
            user_label: "Jamie Chen",
            application_label: "Approved document app",
            document_label: "Project notes.txt",
            destination_label: r"C:\Users\Sample\Downloads\Project notes.txt",
            verify_for_ms: 120_000,
        };
        let long_destination = format!(r"C:\Downloads\{}", r"nested\".repeat(90));
        let original_destination = scope.destination_label;
        scope.destination_label = &long_destination;
        assert!(
            show_export(scope, &|| false, &|_| panic!(
                "overflow must use the fallback"
            ))
            .is_err()
        );
        scope.destination_label = original_destination;

        let deadline = Instant::now() + Duration::from_secs(120);
        let verified = Cell::new(0);
        let ended = || Instant::now() >= deadline;
        let verify = |_| verified.set(verified.get() + 1);
        show_export(scope, &ended, &verify).unwrap();
        assert_eq!(verified.get(), 1);
        show_export(scope, &ended, &verify).unwrap();
        assert!(!ended(), "the fixture expired before Cancel was selected");
        assert_eq!(
            verified.get(),
            1,
            "cancel must not invoke credential capture"
        );
    }

    #[test]
    #[ignore = "interactive Windows review fixture"]
    fn review_fixture() {
        let deadline = Instant::now() + Duration::from_secs(120);
        let verified = Cell::new(0);
        show(
            sample_scope(),
            Some(VersionId([4; 16])),
            Purpose::Open,
            "Start protected session",
            "Confirm sample review",
            &|| Instant::now() >= deadline,
            &|_| verified.set(verified.get() + 1),
        )
        .unwrap();
        assert_eq!(verified.get(), 1);
    }

    /// The same trial as `other_programs_cannot_approve_or_cover`.
    #[test]
    #[ignore = "interactive; takes over the desktop"]
    fn other_programs_cannot_start_a_session() {
        use super::super::genuine::tests::{attack, log, restrict};
        use std::sync::atomic::{AtomicBool, Ordering::SeqCst};

        restrict();
        let verified = AtomicBool::new(false);
        let real = std::env::var_os("MEXASAFE_REAL_CLICK").is_some();
        let deadline = Instant::now() + Duration::from_secs(if real { 60 } else { 14 });
        std::thread::scope(|scope| {
            scope.spawn(|| {
                std::thread::sleep(Duration::from_secs(3));
                attack(
                    "Confirm sample review",
                    (WM_COMMAND, VERIFY as usize),
                    &verified,
                );
            });
            let result = show(
                sample_scope(),
                Some(VersionId([4; 16])),
                if std::env::var_os("MEXASAFE_EXPORT").is_some() {
                    Purpose::Export {
                        verify_for_ms: 60_000,
                    }
                } else {
                    Purpose::Open
                },
                "Start protected session",
                "Confirm sample review",
                &|| Instant::now() >= deadline,
                &|_| verified.store(true, SeqCst),
            );
            log(format!("result {}", result.is_ok()));
        });
        assert_eq!(verified.load(SeqCst), real);
    }

    #[test]
    #[ignore = "interactive Windows renewal fixture"]
    fn renewal_lock_fixture() {
        let deadline = Instant::now() + Duration::from_secs(120);
        let verified = Cell::new(false);
        show(
            sample_scope(),
            None,
            Purpose::Renew,
            "Verify to continue editing",
            "Verify and continue",
            &|| Instant::now() >= deadline,
            &|_| verified.set(true),
        )
        .unwrap();
        assert!(
            Instant::now() < deadline,
            "the fixture expired before Lock now was selected"
        );
        assert!(
            !verified.get(),
            "locking must not invoke credential capture"
        );
    }

    #[test]
    #[ignore = "requires the Windows dialog message loop"]
    fn renewal_expiry_fixture() {
        let deadline = Instant::now() + Duration::from_millis(600);
        let verified = Cell::new(false);
        show(
            sample_scope(),
            None,
            Purpose::Renew,
            "Verify to continue editing",
            "Verify and continue",
            &|| Instant::now() >= deadline,
            &|_| verified.set(true),
        )
        .unwrap();
        assert!(Instant::now() >= deadline);
        assert!(!verified.get(), "expiry must not invoke credential capture");
    }
}
