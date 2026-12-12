use std::ptr::null;

use vault_protocol::{
    broker::activity::{Entry, Event},
    windows::UpdateReview,
};
use windows_sys::{
    Win32::{
        Foundation::{HWND, LPARAM, WPARAM},
        System::LibraryLoader::GetModuleHandleW,
        UI::{
            Controls::{
                ICC_LISTVIEW_CLASSES, INITCOMMONCONTROLSEX, InitCommonControlsEx, LVS_NOSORTHEADER,
                LVS_REPORT, LVS_SINGLESEL, WC_LISTVIEWW,
            },
            WindowsAndMessaging::*,
        },
    },
    core::w as wide_static,
};

use super::super::appearance;
use super::{EntryDialogTemplate, activity_time, build_controls, fill_detail_table};

const REFRESH: i32 = 101;
const UPDATE_DETAILS: i32 = 102;
const REVIEW_RECOVERY: i32 = 103;
const INSTALL_UPDATE: i32 = 104;
const TABLE: i32 = 105;
const HEADING: i32 = 106;
const UPDATE_HEADING: i32 = 107;
const UPDATE_STATUS: i32 = 108;

pub(crate) enum ActivityAction {
    Refresh,
    UpdateDetails,
    ReviewUpdate,
    ReviewRecovery(u64),
    Close,
}

struct Activity<'a> {
    entries: &'a [Entry],
    update: Option<&'a UpdateReview>,
    can_install: bool,
    recovery: Option<u64>,
}

pub(crate) fn show_vault_activity(
    window: HWND,
    entries: &[Entry],
    update: Option<&UpdateReview>,
) -> Result<ActivityAction, &'static str> {
    let activity = Activity {
        entries,
        update,
        can_install: matches!(update, Some(UpdateReview::Available(review)) if review.desktop_task_id.is_some()),
        recovery: entries
            .iter()
            .find(|entry| entry.event == Event::RestoredVaultVerified)
            .map(|entry| entry.unix_seconds),
    };
    let controls = INITCOMMONCONTROLSEX {
        dwSize: size_of::<INITCOMMONCONTROLSEX>() as u32,
        dwICC: ICC_LISTVIEW_CLASSES,
    };
    let template = EntryDialogTemplate::new(476, 209);
    // SAFETY: The aligned template and activity data remain live throughout the native dialog.
    let result = unsafe {
        if InitCommonControlsEx(&controls) == 0 {
            return Err("Could not initialize the vault activity table.");
        }
        DialogBoxIndirectParamW(
            GetModuleHandleW(null()),
            &raw const template.dialog,
            window,
            Some(activity_dialog),
            std::ptr::from_ref(&activity).addr() as LPARAM,
        )
    };
    match result as i32 {
        REFRESH => Ok(ActivityAction::Refresh),
        UPDATE_DETAILS => Ok(ActivityAction::UpdateDetails),
        INSTALL_UPDATE if activity.can_install => Ok(ActivityAction::ReviewUpdate),
        REVIEW_RECOVERY if activity.recovery.is_some() => {
            Ok(ActivityAction::ReviewRecovery(activity.recovery.unwrap()))
        }
        IDCANCEL => Ok(ActivityAction::Close),
        _ => Err("Could not display vault activity."),
    }
}

unsafe extern "system" fn activity_dialog(
    window: HWND,
    message: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> isize {
    // SAFETY: The creation context is borrowed only during initialization. The controls belong
    // to the modal dialog and are live during native callbacks.
    unsafe {
        match message {
            WM_INITDIALOG => {
                let activity = &*(lparam as *const Activity<'_>);
                if !build(window, activity) {
                    EndDialog(window, -1);
                }
                1
            }
            WM_DRAWITEM => appearance::draw_button(lparam),
            WM_CTLCOLORDLG | WM_CTLCOLORSTATIC => appearance::control_color(wparam),
            WM_CLOSE => {
                EndDialog(window, IDCANCEL as isize);
                1
            }
            WM_COMMAND => match wparam as u16 as i32 {
                action @ (REFRESH | UPDATE_DETAILS | REVIEW_RECOVERY | INSTALL_UPDATE
                | IDCANCEL) => {
                    EndDialog(window, action as isize);
                    1
                }
                _ => 0,
            },
            _ => 0,
        }
    }
}

fn build(window: HWND, activity: &Activity<'_>) -> bool {
    let (heading, status) = match activity.update {
        Some(UpdateReview::Available(update)) => {
            let action = if activity.can_install {
                ""
            } else {
                "\r\nAdministrator installation required."
            };
            (
                wide_static!("Update available"),
                format!(
                    "Publisher verified during review.\r\nRelease {}{action}",
                    update.candidate_version
                ),
            )
        }
        Some(UpdateReview::NoneAvailable) => (
            wide_static!("No reviewed update"),
            "Your administrator can review a signed release.".to_owned(),
        ),
        Some(UpdateReview::InProgress { candidate_version }) => (
            wide_static!("Update in progress"),
            format!("An administrator must resume maintenance for release {candidate_version}."),
        ),
        None => (
            wide_static!("Status unavailable"),
            "Open Update details to check again.".to_owned(),
        ),
    };
    let status: Vec<_> = status.encode_utf16().chain([0]).collect();
    let controls = [
        (
            wide_static!("STATIC"),
            wide_static!("Vault activity"),
            0,
            HEADING,
            [12, 9, 300, 22],
        ),
        (
            wide_static!("STATIC"),
            if activity.entries.is_empty() {
                wide_static!("No recent activity for your account in this vault.")
            } else {
                wide_static!("Recent events for your account in this vault.")
            },
            0,
            0,
            [12, 38, 311, 13],
        ),
        (
            wide_static!("BUTTON"),
            wide_static!("Update details"),
            WS_TABSTOP,
            UPDATE_DETAILS,
            [368, 10, 96, 18],
        ),
        (
            WC_LISTVIEWW,
            wide_static!(""),
            WS_TABSTOP | WS_BORDER | LVS_REPORT | LVS_SINGLESEL | LVS_NOSORTHEADER,
            TABLE,
            [12, 55, 310, 119],
        ),
        (
            wide_static!("BUTTON"),
            wide_static!("Release update"),
            BS_GROUPBOX as u32,
            0,
            [332, 52, 132, 122],
        ),
        (
            wide_static!("STATIC"),
            heading,
            0,
            UPDATE_HEADING,
            [341, 70, 114, 24],
        ),
        (
            wide_static!("STATIC"),
            status.as_ptr(),
            0,
            UPDATE_STATUS,
            [341, 97, 114, 40],
        ),
        (
            wide_static!("BUTTON"),
            wide_static!("Install update"),
            WS_TABSTOP | BS_OWNERDRAW as u32,
            INSTALL_UPDATE,
            [341, 144, 114, 21],
        ),
        (
            wide_static!("BUTTON"),
            wide_static!("Refresh"),
            WS_TABSTOP,
            REFRESH,
            [12, 183, 68, 17],
        ),
        (
            wide_static!("BUTTON"),
            wide_static!("Review vault recovery"),
            WS_TABSTOP,
            REVIEW_RECOVERY,
            [89, 183, 116, 17],
        ),
        (
            wide_static!("BUTTON"),
            wide_static!("Close"),
            WS_TABSTOP | BS_DEFPUSHBUTTON as u32,
            IDCANCEL,
            [394, 183, 70, 17],
        ),
    ];
    if !build_controls(window, &controls) {
        return false;
    }
    // SAFETY: These child controls and fonts belong to the dialog's UI thread.
    unsafe {
        SetWindowTextW(window, wide_static!("Mexasafe · Vault activity"));
        SendMessageW(
            GetDlgItem(window, HEADING),
            WM_SETFONT,
            appearance::font(true, false) as WPARAM,
            0,
        );
        SendMessageW(
            GetDlgItem(window, UPDATE_HEADING),
            WM_SETFONT,
            appearance::font(false, true) as WPARAM,
            0,
        );
        if !activity.can_install {
            ShowWindow(GetDlgItem(window, INSTALL_UPDATE), SW_HIDE);
        }
        if activity.recovery.is_none() {
            ShowWindow(GetDlgItem(window, REVIEW_RECOVERY), SW_HIDE);
        }
    }
    let rows: Vec<_> = activity
        .entries
        .iter()
        .map(|entry| {
            let (label, outcome) = event_display(entry.event);
            let date =
                activity_time(entry.unix_seconds).unwrap_or_else(|| "Time unavailable".to_owned());
            (label, date, outcome)
        })
        .collect();
    fill_detail_table(
        window,
        TABLE,
        [
            (wide_static!("Event"), 152),
            (wide_static!("Time (UTC)"), 92),
            (wide_static!("Result"), 60),
        ],
        rows.iter()
            .map(|(label, date, outcome)| [*label, date.as_str(), *outcome]),
    )
}

pub(super) fn event_display(event: Event) -> (&'static str, &'static str) {
    match event {
        Event::KeyEnrolled => ("Security key set up", "Completed"),
        Event::KeyReplaced => ("Security key replaced", "Completed"),
        Event::KeyRevoked => ("Security key blocked", "Completed"),
        Event::RecoveryLocked => ("Recovery locked the lost key", "Recorded"),
        Event::ExportApproved => ("Export approved", "Approved"),
        Event::ExportPublished => ("Export completed", "Completed"),
        Event::ExportFailed => ("Export failed", "Failed"),
        Event::ExportUnconfirmed => ("Export outcome unconfirmed", "Unconfirmed"),
        Event::FileRestored => ("File restore completed", "Completed"),
        Event::RestoreFailed => ("File restore failed", "Failed"),
        Event::RestoreUnconfirmed => ("File restore outcome unconfirmed", "Unconfirmed"),
        Event::FileRemoved => ("File removed from vault", "Completed"),
        Event::RemoveFailed => ("File removal failed", "Failed"),
        Event::RemoveUnconfirmed => ("File removal outcome unconfirmed", "Unconfirmed"),
        Event::SharedAccessRevoked => ("Hosted access revoked", "Completed"),
        Event::SharedAccessReinstated => ("Hosted access reinstated", "Completed"),
        Event::SessionStarted => ("Protected session started", "Started"),
        Event::KeyRemoved => ("Security key removed", "Recorded"),
        Event::BackupVerified => ("Backup verified", "Verified"),
        Event::RestoredVaultVerified => ("Restored encrypted vault verified", "Verified"),
        Event::SharedViewDelivered => ("Shared file delivered for viewing", "Delivered"),
        Event::SharedEditDelivered => ("Shared file delivered for editing", "Delivered"),
        Event::SharedSaveCommitted => ("Shared file save confirmed", "Completed"),
        Event::SharedSaveUnconfirmed => ("Shared file save outcome unconfirmed", "Unconfirmed"),
        Event::RetentionChangeApproved => ("Retention change approved", "Approved"),
        Event::RetentionChanged => ("Folder retention changed", "Completed"),
        Event::RetentionChangeFailed => ("Retention change did not complete", "Failed"),
        Event::RetentionChangeUnconfirmed => {
            ("Retention change outcome unconfirmed", "Unconfirmed")
        }
        Event::HistoryPurgeApproved => ("History purge approved", "Approved"),
        Event::HistoryPurged => ("Folder history purged", "Completed"),
        Event::HistoryPurgeFailed => ("History purge did not complete", "Failed"),
        Event::HistoryPurgeUnconfirmed => ("History purge outcome unconfirmed", "Unconfirmed"),
        Event::CollectionRestoreApproved => ("Folder restore approved", "Approved"),
        Event::CollectionRestored => ("Folder restored", "Completed"),
        Event::CollectionRestoreFailed => ("Folder restore did not complete", "Failed"),
        Event::CollectionRestoreUnconfirmed => {
            ("Folder restore outcome unconfirmed", "Unconfirmed")
        }
    }
}

#[cfg(test)]
#[test]
#[ignore = "interactive Windows activity fixture"]
fn activity_review_fixture() {
    use std::ptr::null_mut;
    use vault_protocol::windows::ReviewedUpdate;

    let entries = [
        Entry {
            unix_seconds: 1_738_017_720,
            event: Event::SessionStarted,
        },
        Entry {
            unix_seconds: 1_738_018_620,
            event: Event::ExportApproved,
        },
        Entry {
            unix_seconds: 1_738_018_740,
            event: Event::ExportUnconfirmed,
        },
        Entry {
            unix_seconds: 1_738_018_800,
            event: Event::KeyRemoved,
        },
    ];
    let review = UpdateReview::Available(ReviewedUpdate {
        installed_version: "0.1.0".into(),
        candidate_version: "0.2.0".into(),
        architecture: "x64".into(),
        candidate_signer: "0".repeat(64),
        desktop_task_id: Some("synthetic".into()),
    });
    appearance::initialize();
    assert!(matches!(
        show_vault_activity(null_mut(), &entries, Some(&review)),
        Ok(ActivityAction::ReviewUpdate)
    ));
    assert!(matches!(
        show_vault_activity(null_mut(), &[], None),
        Ok(ActivityAction::UpdateDetails)
    ));
    appearance::release();
}
