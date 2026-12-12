use std::ptr::null;

use vault_protocol::broker::activity::{DeliveryStatus, Entry};
use windows_sys::{
    Win32::{
        Foundation::{HWND, LPARAM, WPARAM},
        System::{
            LibraryLoader::GetModuleHandleW,
            SystemServices::{SS_ETCHEDHORZ, SS_NOPREFIX},
        },
        UI::{
            Controls::{
                ICC_LISTVIEW_CLASSES, INITCOMMONCONTROLSEX, InitCommonControlsEx, LVS_NOSORTHEADER,
                LVS_REPORT, LVS_SINGLESEL, WC_LISTVIEWW,
            },
            WindowsAndMessaging::*,
        },
    },
    core::w,
};

use super::super::appearance;
use super::{
    EntryDialogTemplate, activity::event_display, activity_time, build_controls, fill_detail_table,
};

const TITLE: i32 = 101;
const TABLE: i32 = 102;
const DELIVERY: i32 = 103;
const REFRESH: i32 = 104;
const REVIEW_POLICY: i32 = 105;

#[derive(Debug, Eq, PartialEq)]
pub(crate) enum ManagedAuditAction {
    Close,
    Refresh,
    ReviewPolicy,
}

struct Page<'a> {
    delivery: Result<DeliveryStatus, &'static str>,
    entries: Result<&'a [Entry], &'static str>,
}

pub(crate) fn show_managed_audit(
    owner: HWND,
    delivery: Result<DeliveryStatus, &'static str>,
    entries: Result<&[Entry], &'static str>,
) -> Result<ManagedAuditAction, &'static str> {
    let page = Page { delivery, entries };
    let template = EntryDialogTemplate::new(404, 225);
    let controls = INITCOMMONCONTROLSEX {
        dwSize: size_of::<INITCOMMONCONTROLSEX>() as u32,
        dwICC: ICC_LISTVIEW_CLASSES,
    };
    // SAFETY: All input is live for the synchronous dialog. Common controls belong to this thread.
    let result = unsafe {
        if InitCommonControlsEx(&controls) == 0 {
            return Err("Could not initialize the managed audit table.");
        }
        DialogBoxIndirectParamW(
            GetModuleHandleW(null()),
            &raw const template.dialog,
            owner,
            Some(dialog_proc),
            (&raw const page) as LPARAM,
        )
    } as i32;
    match result {
        IDCANCEL => Ok(ManagedAuditAction::Close),
        REFRESH => Ok(ManagedAuditAction::Refresh),
        REVIEW_POLICY if delivery.is_ok() => Ok(ManagedAuditAction::ReviewPolicy),
        _ => Err("Could not display managed audit delivery."),
    }
}

fn build_page(window: HWND, page: &Page<'_>) -> bool {
    use DeliveryStatus::*;
    let wide = |text: &str| text.encode_utf16().chain([0]).collect::<Vec<_>>();
    let (destination, status) = match page.delivery {
        Ok(NotConfigured) => (
            w!("No destination configured"),
            "Managed audit delivery is inactive.",
        ),
        Ok(status) => (
            w!("Configured audit receiver"),
            match status {
                Delivered => "Remote delivery confirmed on the latest check.",
                Idle => "No batch waiting to be sent on the latest check.",
                Unconfirmed => "Waiting for a current delivery observation.",
                Degraded => "The latest check could not confirm delivery.",
                NotConfigured => unreachable!("handled above"),
            },
        ),
        Err(reason) => (w!("Unavailable"), reason),
    };
    let status = wide(status);
    let activity = wide(match page.entries {
        Ok([]) => "No recent activity recorded for your account.",
        Ok(_) => "Recent activity for your account",
        Err(_) => "Recent activity unavailable",
    });
    let label = |text, x, y, width| (w!("STATIC"), text, SS_NOPREFIX, 0, [x, y, width, 13]);
    if !build_controls(
        window,
        &[
            (
                w!("STATIC"),
                w!("Managed audit delivery"),
                SS_NOPREFIX,
                TITLE,
                [14, 9, 376, 25],
            ),
            label(w!("Remote audit destination"), 14, 41, 137),
            label(destination, 155, 41, 235),
            (w!("STATIC"), w!(""), SS_ETCHEDHORZ, 0, [14, 58, 376, 1]),
            label(w!("Delivery status"), 14, 65, 137),
            (
                w!("STATIC"),
                status.as_ptr(),
                SS_NOPREFIX,
                DELIVERY,
                [155, 64, 235, 29],
            ),
            label(activity.as_ptr(), 14, 99, 376),
            (
                WC_LISTVIEWW,
                w!(""),
                WS_TABSTOP | WS_BORDER | LVS_REPORT | LVS_SINGLESEL | LVS_NOSORTHEADER,
                TABLE,
                [14, 114, 376, 69],
            ),
            (
                w!("BUTTON"),
                w!("Close"),
                WS_TABSTOP,
                IDCANCEL,
                [14, 194, 71, 19],
            ),
            (
                w!("BUTTON"),
                w!("View policy revision"),
                WS_TABSTOP
                    | if page.delivery.is_ok() {
                        0
                    } else {
                        WS_DISABLED
                    },
                REVIEW_POLICY,
                [94, 194, 130, 19],
            ),
            (
                w!("BUTTON"),
                w!("Refresh delivery"),
                WS_TABSTOP | BS_OWNERDRAW as u32,
                REFRESH,
                [233, 192, 157, 23],
            ),
        ],
    ) {
        return false;
    }
    let rows: Vec<_> = page
        .entries
        .unwrap_or_default()
        .iter()
        .map(|entry| {
            let (event, result) = event_display(entry.event);
            (
                event,
                activity_time(entry.unix_seconds).unwrap_or_else(|| "Time unavailable".into()),
                result,
            )
        })
        .collect();
    fill_detail_table(
        window,
        TABLE,
        [
            (w!("Event"), 184),
            (w!("Time (UTC)"), 109),
            (w!("Result"), 74),
        ],
        rows.iter()
            .map(|(event, time, result)| [*event, time.as_str(), *result]),
    )
}

unsafe extern "system" fn dialog_proc(
    window: HWND,
    message: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> isize {
    // SAFETY: Win32 supplies the live dialog and its message parameters.
    unsafe {
        match message {
            WM_INITDIALOG => {
                let page = &*(lparam as *const Page<'_>);
                SetWindowTextW(window, w!("Mexasafe · Managed audit delivery"));
                if !build_page(window, page) {
                    EndDialog(window, -1);
                    return 1;
                }
                SetWindowLongPtrW(
                    window,
                    GWLP_USERDATA,
                    match page.delivery {
                        Ok(DeliveryStatus::Delivered) => 1,
                        Ok(DeliveryStatus::Degraded) | Err(_) => 2,
                        _ => 0,
                    },
                );
                SendMessageW(
                    GetDlgItem(window, TITLE),
                    WM_SETFONT,
                    appearance::font(true, false) as WPARAM,
                    0,
                );
                1
            }
            WM_CTLCOLORSTATIC if GetDlgCtrlID(lparam as HWND) == DELIVERY => {
                match GetWindowLongPtrW(window, GWLP_USERDATA) {
                    1 => appearance::highlight_control_color(wparam),
                    2 => appearance::warning_control_color(wparam),
                    _ => appearance::control_color(wparam),
                }
            }
            WM_CTLCOLORSTATIC | WM_CTLCOLORDLG => appearance::control_color(wparam),
            WM_DRAWITEM => appearance::draw_button(lparam),
            WM_CLOSE => {
                EndDialog(window, IDCANCEL as isize);
                1
            }
            WM_COMMAND => match wparam as u16 as i32 {
                action @ (REFRESH | REVIEW_POLICY | IDCANCEL) => {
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
    use vault_protocol::broker::activity::Event;

    #[test]
    #[ignore = "interactive Windows managed audit fixture"]
    fn managed_audit_fixture() {
        appearance::initialize();
        let entries = [Entry {
            unix_seconds: 1_700_000_000,
            event: Event::KeyRemoved,
        }];
        assert_eq!(
            show_managed_audit(null_mut(), Ok(DeliveryStatus::Delivered), Ok(&entries)),
            Ok(ManagedAuditAction::ReviewPolicy)
        );
        assert_eq!(
            show_managed_audit(null_mut(), Ok(DeliveryStatus::Idle), Ok(&[])),
            Ok(ManagedAuditAction::Refresh)
        );
        assert_eq!(
            show_managed_audit(
                null_mut(),
                Err("Review requires policy management permission for this vault."),
                Err("Access denied")
            ),
            Ok(ManagedAuditAction::Close)
        );
        appearance::release();
    }
}
