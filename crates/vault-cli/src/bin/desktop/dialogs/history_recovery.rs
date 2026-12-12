use std::ptr::null;

use vault_cli::recovery_requests::Scope;
use vault_protocol::document::HistoryMaintenance;
use windows_sys::{
    Win32::{
        Foundation::{HWND, LPARAM, WPARAM},
        System::{
            LibraryLoader::GetModuleHandleW,
            SystemServices::{SS_ETCHEDFRAME, SS_NOPREFIX, SS_OWNERDRAW},
        },
        UI::{Controls::DRAWITEMSTRUCT, WindowsAndMessaging::*},
    },
    core::w,
};

use super::super::appearance;
use super::{EntryDialogTemplate, activity_time, build_controls};

const TITLE: i32 = 101;
const CHANGE: i32 = 102;
const PURGE: i32 = 103;
const HISTORY: i32 = 104;
const VERIFY: i32 = 105;
const REPLACE: i32 = 106;
const VERIFIED: i32 = 107;
const KEY_ENROLLED: i32 = 108;
const KEY_REVOKED: i32 = 109;
const VAULT_LOCKED: i32 = 110;
const LOCK_ICON: i32 = 111;
const OLD_KEY: i32 = 112;
const NEW_KEY: i32 = 113;
const RESTORE_COLLECTION: i32 = 114;

#[derive(Debug, Eq, PartialEq)]
pub(crate) enum HistoryMaintenanceAction {
    Change,
    Purge,
    RestoreCollection,
    VersionHistory,
    Close,
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) enum RestoredVaultAction {
    Verify,
    ReplaceKey,
    Close,
}

enum Page {
    History(HistoryMaintenance, Option<(u64, u64)>),
    Restored(u64),
    Replacement,
    RecoveryIssue(RecoveryIssue),
    StartRecovery,
    ReviewReplacement(Scope, bool),
}

pub(crate) enum RecoveryIssue {
    PackageRejected(Option<&'static str>),
    ReplacementInterrupted,
}

pub(crate) fn show_history_maintenance(
    owner: HWND,
    history: HistoryMaintenance,
    purge: Option<(u64, u64)>,
) -> Result<HistoryMaintenanceAction, &'static str> {
    Ok(match show(owner, Page::History(history, purge))? {
        CHANGE if history.permissions.change_retention => HistoryMaintenanceAction::Change,
        PURGE if history.permissions.purge_history && purge.is_some() => {
            HistoryMaintenanceAction::Purge
        }
        RESTORE_COLLECTION if can_restore_collection(&history) => {
            HistoryMaintenanceAction::RestoreCollection
        }
        HISTORY => HistoryMaintenanceAction::VersionHistory,
        _ => HistoryMaintenanceAction::Close,
    })
}

fn can_restore_collection(history: &HistoryMaintenance) -> bool {
    history.permissions.restore_collection
        && history.oldest < history.current
        && history.current < i64::MAX as u64
}

pub(crate) fn show_restored_vault(
    owner: HWND,
    unix_seconds: u64,
) -> Result<RestoredVaultAction, &'static str> {
    Ok(match show(owner, Page::Restored(unix_seconds))? {
        VERIFY => RestoredVaultAction::Verify,
        REPLACE => RestoredVaultAction::ReplaceKey,
        _ => RestoredVaultAction::Close,
    })
}

pub(crate) fn show_key_replacement(owner: HWND) -> Result<bool, &'static str> {
    Ok(show(owner, Page::Replacement)? == VERIFY)
}

pub(crate) fn show_recovery_issue(owner: HWND, issue: RecoveryIssue) -> Result<bool, &'static str> {
    Ok(show(owner, Page::RecoveryIssue(issue))? == REPLACE)
}

pub(crate) fn show_recovery_start(owner: HWND) -> Result<bool, &'static str> {
    Ok(show(owner, Page::StartRecovery)? == REPLACE)
}

pub(crate) fn show_replacement_review(
    owner: HWND,
    scope: Scope,
    already_locked: bool,
) -> Result<bool, &'static str> {
    Ok(show(owner, Page::ReviewReplacement(scope, already_locked))? == REPLACE)
}

fn show(owner: HWND, page: Page) -> Result<i32, &'static str> {
    let template = EntryDialogTemplate::new(384, 207);
    // SAFETY: The page and native template outlive the synchronous modal dialog.
    let result = unsafe {
        DialogBoxIndirectParamW(
            GetModuleHandleW(null()),
            &raw const template.dialog,
            owner,
            Some(dialog_proc),
            (&raw const page) as LPARAM,
        )
    } as i32;
    if result == -1 {
        Err("Could not display the vault history or recovery screen.")
    } else {
        Ok(result)
    }
}

fn build_page(window: HWND, page: &Page) -> bool {
    let label = |text, x, y, width| (w!("STATIC"), text, SS_NOPREFIX, 0, [x, y, width, 13]);
    let card = |y, height| {
        (
            w!("STATIC"),
            w!(""),
            SS_ETCHEDFRAME,
            0,
            [14, y, 356, height],
        )
    };
    let button = |text, action, bounds, enabled: bool| {
        (
            w!("BUTTON"),
            text,
            WS_TABSTOP | if enabled { 0 } else { WS_DISABLED },
            action,
            bounds,
        )
    };
    let primary = |text, action| {
        (
            w!("BUTTON"),
            text,
            WS_TABSTOP | BS_OWNERDRAW as u32,
            action,
            [210, 174, 160, 23],
        )
    };
    let close = button(w!("Close"), IDCANCEL, [14, 176, 73, 19], true);
    let locked_icon = |y| {
        (
            w!("STATIC"),
            w!(""),
            SS_OWNERDRAW,
            LOCK_ICON,
            [22, y, 14, 18],
        )
    };
    let locked_label = |y| {
        (
            w!("STATIC"),
            w!("Vault locked"),
            SS_NOPREFIX,
            VAULT_LOCKED,
            [43, y, 313, 17],
        )
    };
    match page {
        Page::History(history, purge) => {
            let rule = wide_text(&match history.minimum_revisions {
                Some(minimum) => format!("Keep at least {minimum} folder revisions"),
                None => "Keep all retained history".into(),
            });
            let range = wide_text(&format!(
                "Retained folder revisions  {}–{}",
                history.oldest, history.current
            ));
            let can_purge = history.permissions.purge_history && purge.is_some();
            let can_restore = can_restore_collection(history);
            let purge_note = match (history.permissions.purge_history, purge) {
                (false, _) => w!("Purge permission required"),
                (true, None) => w!("The current rule keeps this range"),
                (true, Some(_)) => w!("Hardware approval required"),
            };
            let restore_note = if can_restore {
                w!("Hardware approval required")
            } else if history.permissions.restore_collection {
                w!("Restore unavailable for this range")
            } else {
                w!("Folder restore permission required")
            };
            build_controls(
                window,
                &[
                    (
                        w!("STATIC"),
                        w!("History and retention"),
                        SS_NOPREFIX,
                        TITLE,
                        [14, 9, 356, 25],
                    ),
                    label(rule.as_ptr(), 14, 40, 356),
                    label(range.as_ptr(), 14, 56, 356),
                    card(74, 88),
                    button(
                        w!("Change retention"),
                        CHANGE,
                        [21, 81, 142, 20],
                        history.permissions.change_retention,
                    ),
                    label(
                        if history.permissions.change_retention {
                            w!("Hardware approval required")
                        } else {
                            w!("Retention permission required")
                        },
                        174,
                        85,
                        185,
                    ),
                    button(
                        w!("Request history purge"),
                        PURGE,
                        [21, 111, 142, 20],
                        can_purge,
                    ),
                    label(purge_note, 174, 115, 185),
                    button(
                        w!("Restore folder"),
                        RESTORE_COLLECTION,
                        [21, 137, 142, 20],
                        can_restore,
                    ),
                    label(restore_note, 174, 141, 185),
                    close,
                    primary(w!("Open version history"), HISTORY),
                ],
            )
        }
        Page::Restored(seconds) => {
            let time = wide_text(
                &activity_time(*seconds)
                    .map(|time| format!("Recorded in vault activity at {time} (UTC)."))
                    .unwrap_or_else(|| "Recorded in vault activity.".into()),
            );
            build_controls(
                window,
                &[
                    (
                        w!("STATIC"),
                        w!("Recovery complete"),
                        SS_NOPREFIX,
                        TITLE,
                        [14, 9, 356, 25],
                    ),
                    card(45, 47),
                    (
                        w!("STATIC"),
                        w!("Encrypted vault restored"),
                        SS_NOPREFIX,
                        VERIFIED,
                        [23, 50, 337, 17],
                    ),
                    label(time.as_ptr(), 23, 73, 337),
                    card(100, 46),
                    label(w!("Protected access requires verification"), 23, 107, 337),
                    label(
                        w!("Use a current security key to unlock file names."),
                        23,
                        125,
                        337,
                    ),
                    close,
                    button(w!("Replace a lost key"), REPLACE, [93, 176, 110, 19], true),
                    primary(w!("Verify to unlock"), VERIFY),
                ],
            )
        }
        Page::Replacement => build_controls(
            window,
            &[
                (
                    w!("STATIC"),
                    w!("Replacement complete"),
                    SS_NOPREFIX,
                    TITLE,
                    [14, 9, 356, 25],
                ),
                card(43, 26),
                (
                    w!("STATIC"),
                    w!("✓   New key set up"),
                    SS_NOPREFIX,
                    KEY_ENROLLED,
                    [24, 48, 332, 17],
                ),
                card(74, 26),
                (
                    w!("STATIC"),
                    w!("✓   Lost key blocked"),
                    SS_NOPREFIX,
                    KEY_REVOKED,
                    [24, 79, 332, 17],
                ),
                card(105, 26),
                locked_icon(108),
                locked_label(110),
                label(w!("Verify again with the new key to unlock."), 14, 140, 356),
                label(
                    w!("Use the affected Windows account to continue."),
                    14,
                    154,
                    356,
                ),
                primary(w!("Verify with new key"), VERIFY),
            ],
        ),
        Page::RecoveryIssue(issue) => {
            let (heading, guidance, detail, action, cancel) = match issue {
                RecoveryIssue::PackageRejected(reason) => (
                    w!("Recovery package could not be verified"),
                    w!("Choose a matching package and its separate unlock key."),
                    reason.map(wide_text),
                    w!("Choose another package"),
                    button(w!("Cancel"), IDCANCEL, [14, 176, 73, 19], true),
                ),
                RecoveryIssue::ReplacementInterrupted => (
                    w!("Key replacement interrupted"),
                    w!("Resume recovery before opening the vault."),
                    None,
                    w!("Resume recovery"),
                    close,
                ),
            };
            let mut controls = vec![
                (w!("STATIC"), heading, SS_NOPREFIX, TITLE, [14, 9, 356, 25]),
                card(49, 35),
                locked_icon(57),
                locked_label(59),
                label(guidance, 14, 97, 356),
                cancel,
                primary(action, REPLACE),
            ];
            if let Some(detail) = &detail {
                controls.push(label(detail.as_ptr(), 14, 116, 356));
            }
            build_controls(window, &controls)
        }
        Page::StartRecovery => build_controls(
            window,
            &[
                (
                    w!("STATIC"),
                    w!("Lost your only security key?"),
                    SS_NOPREFIX,
                    TITLE,
                    [14, 9, 356, 25],
                ),
                label(
                    w!("Start with the offline recovery package and its separate unlock key."),
                    14,
                    43,
                    356,
                ),
                card(63, 35),
                locked_icon(71),
                locked_label(73),
                button(w!("Cancel"), IDCANCEL, [14, 176, 73, 19], true),
                primary(w!("Choose recovery package"), REPLACE),
            ],
        ),
        Page::ReviewReplacement(scope, already_locked) => {
            let vault = wide_text(&format!(
                "Vault  {:032x}",
                u128::from_be_bytes(scope.vault.0)
            ));
            let lost = wide_text(&format!("Key ID  {:032x}", u128::from_be_bytes(scope.lost)));
            build_controls(
                window,
                &[
                    (
                        w!("STATIC"),
                        if *already_locked {
                            w!("Resume key replacement")
                        } else {
                            w!("Replace lost security key")
                        },
                        SS_NOPREFIX,
                        TITLE,
                        [14, 9, 356, 25],
                    ),
                    label(vault.as_ptr(), 14, 39, 356),
                    card(58, 39),
                    (
                        w!("STATIC"),
                        if *already_locked {
                            w!("Lost key already blocked")
                        } else {
                            w!("Lost key · Block")
                        },
                        SS_NOPREFIX,
                        OLD_KEY,
                        [23, 62, 337, 17],
                    ),
                    label(lost.as_ptr(), 23, 80, 337),
                    card(102, 27),
                    (
                        w!("STATIC"),
                        w!("New security key · Set up"),
                        SS_NOPREFIX,
                        NEW_KEY,
                        [23, 107, 337, 17],
                    ),
                    label(
                        if *already_locked {
                            w!("The lost key stays blocked during recovery.")
                        } else {
                            w!(
                                "After the recovery package is checked, the lost key is blocked even if the new key setup stops."
                            )
                        },
                        14,
                        139,
                        356,
                    ),
                    label(
                        w!("File access requires fresh verification with the new key."),
                        14,
                        154,
                        356,
                    ),
                    button(w!("Cancel"), IDCANCEL, [14, 176, 73, 19], true),
                    primary(
                        if *already_locked {
                            w!("Verify package and continue")
                        } else {
                            w!("Verify and block lost key")
                        },
                        REPLACE,
                    ),
                ],
            )
        }
    }
}

fn wide_text(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

unsafe extern "system" fn dialog_proc(
    window: HWND,
    message: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> isize {
    // SAFETY: The modal dialog is live and Win32 supplies the message-specific data.
    unsafe {
        match message {
            WM_INITDIALOG => {
                let page = &*(lparam as *const Page);
                SetWindowTextW(
                    window,
                    match page {
                        Page::History(..) => w!("Mexasafe · History and retention"),
                        Page::Restored(_) => w!("Mexasafe · Recovery complete"),
                        Page::Replacement
                        | Page::RecoveryIssue(_)
                        | Page::StartRecovery
                        | Page::ReviewReplacement(..) => {
                            w!("Mexasafe · Lost-key recovery")
                        }
                    },
                );
                if !build_page(window, page) {
                    EndDialog(window, -1);
                    return 1;
                }
                SendMessageW(
                    GetDlgItem(window, TITLE),
                    WM_SETFONT,
                    appearance::font(true, false) as WPARAM,
                    0,
                );
                let emphasized: &[i32] = match page {
                    Page::Restored(_) => &[VERIFIED],
                    Page::Replacement => &[KEY_ENROLLED, KEY_REVOKED, VAULT_LOCKED],
                    Page::RecoveryIssue(_) | Page::StartRecovery => &[VAULT_LOCKED],
                    Page::ReviewReplacement(..) => &[OLD_KEY, NEW_KEY],
                    Page::History(..) => &[],
                };
                for &label in emphasized {
                    SendMessageW(
                        GetDlgItem(window, label),
                        WM_SETFONT,
                        appearance::emphasis_font() as WPARAM,
                        0,
                    );
                }
                1
            }
            WM_CTLCOLORSTATIC if GetDlgCtrlID(lparam as HWND) == VERIFIED => {
                appearance::highlight_control_color(wparam)
            }
            WM_CTLCOLORSTATIC | WM_CTLCOLORDLG => appearance::control_color(wparam),
            WM_DRAWITEM if wparam == LOCK_ICON as usize => {
                super::active_session::draw_lock_icon(&*(lparam as *const DRAWITEMSTRUCT));
                1
            }
            WM_DRAWITEM => appearance::draw_button(lparam),
            WM_CLOSE => {
                EndDialog(window, IDCANCEL as isize);
                1
            }
            WM_COMMAND => match wparam as u16 as i32 {
                action @ (IDCANCEL | CHANGE | PURGE | RESTORE_COLLECTION | HISTORY | VERIFY
                | REPLACE) => {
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
    use std::{num::NonZeroU64, ptr::null_mut};
    use vault_protocol::document::HistoryPermissions;

    #[test]
    fn collection_restore_requires_its_own_grant_and_an_earlier_revision() {
        let mut history = HistoryMaintenance {
            oldest: 10,
            current: 20,
            rule_revision: 7,
            minimum_revisions: NonZeroU64::new(4),
            permissions: HistoryPermissions {
                change_retention: true,
                purge_history: true,
                restore_collection: false,
            },
        };
        assert!(!can_restore_collection(&history));
        history.permissions.restore_collection = true;
        assert!(can_restore_collection(&history));
        let selection = super::super::EntryPrompt::RestoreRevision {
            first: 10,
            last: 19,
        };
        assert!(selection.accepts("10"));
        assert!(selection.accepts("19"));
        for invalid in ["", "0", "9", "20", " 12", "12.0"] {
            assert!(!selection.accepts(invalid));
        }
        history.oldest = history.current;
        assert!(!can_restore_collection(&history));
    }

    #[test]
    #[ignore = "interactive Windows history and recovery fixture"]
    fn history_and_recovery_fixture() {
        appearance::initialize();
        let history = HistoryMaintenance {
            oldest: 10,
            current: 20,
            rule_revision: 7,
            minimum_revisions: NonZeroU64::new(4),
            permissions: HistoryPermissions {
                change_retention: true,
                purge_history: false,
                restore_collection: false,
            },
        };
        assert_eq!(
            show_history_maintenance(null_mut(), history, None),
            Ok(HistoryMaintenanceAction::VersionHistory)
        );
        assert_eq!(
            show_history_maintenance(null_mut(), history, None),
            Ok(HistoryMaintenanceAction::Change)
        );
        let history = HistoryMaintenance {
            permissions: HistoryPermissions {
                change_retention: false,
                purge_history: true,
                restore_collection: false,
            },
            ..history
        };
        assert_eq!(
            show_history_maintenance(null_mut(), history, Some((11, 17))),
            Ok(HistoryMaintenanceAction::Purge)
        );
        assert_eq!(
            show_restored_vault(null_mut(), 1_700_000_000),
            Ok(RestoredVaultAction::Verify)
        );
        assert_eq!(
            show_restored_vault(null_mut(), 1_700_000_000),
            Ok(RestoredVaultAction::ReplaceKey)
        );
        appearance::release();
    }
}
