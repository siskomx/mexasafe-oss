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
        Err(crate::window::home::tr(
            "Could not display the vault history or recovery screen.",
            "No se pudo mostrar el historial o la pantalla de recuperación.",
        ))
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
    let close = button(
        localized_wide!("Close", "Cerrar"),
        IDCANCEL,
        [14, 176, 73, 19],
        true,
    );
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
            localized_wide!("Vault locked", "Bóveda bloqueada"),
            SS_NOPREFIX,
            VAULT_LOCKED,
            [43, y, 313, 17],
        )
    };
    match page {
        Page::History(history, purge) => {
            let rule = wide_text(&match history.minimum_revisions {
                Some(minimum) if crate::window::home::spanish() => {
                    format!("Conservar al menos {minimum} versiones de la carpeta")
                }
                Some(minimum) => format!("Keep at least {minimum} folder revisions"),
                None => crate::window::home::tr(
                    "Keep all retained history",
                    "Conservar todo el historial",
                )
                .into(),
            });
            let range = wide_text(&format!(
                "{}  {}–{}",
                crate::window::home::tr("Retained folder revisions", "Versiones conservadas"),
                history.oldest,
                history.current
            ));
            let can_purge = history.permissions.purge_history && purge.is_some();
            let can_restore = can_restore_collection(history);
            let purge_note = match (history.permissions.purge_history, purge) {
                (false, _) => localized_wide!(
                    "Purge permission required",
                    "Se requiere permiso para borrar"
                ),
                (true, None) => localized_wide!(
                    "The current rule keeps this range",
                    "La regla conserva este intervalo"
                ),
                (true, Some(_)) => localized_wide!(
                    "Hardware approval required",
                    "Requiere aprobación con llave"
                ),
            };
            let restore_note = if can_restore {
                localized_wide!(
                    "Hardware approval required",
                    "Requiere aprobación con llave"
                )
            } else if history.permissions.restore_collection {
                localized_wide!(
                    "Restore unavailable for this range",
                    "Intervalo no recuperable"
                )
            } else {
                localized_wide!(
                    "Ask your admin for folder restore access",
                    "Pide permiso para restaurar al admin."
                )
            };
            build_controls(
                window,
                &[
                    (
                        w!("STATIC"),
                        localized_wide!("History and retention", "Historial y conservación"),
                        SS_NOPREFIX,
                        TITLE,
                        [14, 9, 356, 25],
                    ),
                    label(rule.as_ptr(), 14, 40, 356),
                    label(range.as_ptr(), 14, 56, 356),
                    card(74, 88),
                    button(
                        localized_wide!("Change retention", "Cambiar conservación"),
                        CHANGE,
                        [21, 81, 142, 20],
                        history.permissions.change_retention,
                    ),
                    label(
                        if history.permissions.change_retention {
                            localized_wide!(
                                "Hardware approval required",
                                "Requiere aprobación con llave"
                            )
                        } else {
                            localized_wide!(
                                "Retention permission required",
                                "Se requiere permiso para cambiar"
                            )
                        },
                        174,
                        85,
                        185,
                    ),
                    button(
                        localized_wide!("Request history purge", "Solicitar borrado de historial"),
                        PURGE,
                        [21, 111, 142, 20],
                        can_purge,
                    ),
                    label(purge_note, 174, 115, 185),
                    button(
                        localized_wide!("Restore folder", "Restaurar carpeta"),
                        RESTORE_COLLECTION,
                        [21, 137, 142, 20],
                        can_restore,
                    ),
                    label(restore_note, 174, 141, 185),
                    close,
                    primary(
                        localized_wide!("Open version history", "Ver versiones"),
                        HISTORY,
                    ),
                ],
            )
        }
        Page::Restored(seconds) => {
            let time = wide_text(
                &activity_time(*seconds)
                    .map(|time| {
                        format!(
                            "{} {time} (UTC).",
                            crate::window::home::tr(
                                "Recorded in vault activity at",
                                "Registro de actividad de la bóveda"
                            )
                        )
                    })
                    .unwrap_or_else(|| {
                        crate::window::home::tr(
                            "Recorded in vault activity.",
                            "Se registró en la actividad de la bóveda.",
                        )
                        .into()
                    }),
            );
            build_controls(
                window,
                &[
                    (
                        w!("STATIC"),
                        localized_wide!("Recovery complete", "Recuperación completa"),
                        SS_NOPREFIX,
                        TITLE,
                        [14, 9, 356, 25],
                    ),
                    card(45, 47),
                    (
                        w!("STATIC"),
                        localized_wide!("Encrypted vault restored", "Bóveda cifrada restaurada"),
                        SS_NOPREFIX,
                        VERIFIED,
                        [23, 50, 337, 17],
                    ),
                    label(time.as_ptr(), 23, 73, 337),
                    card(100, 46),
                    label(
                        localized_wide!(
                            "Protected access requires verification",
                            "El acceso protegido requiere verificación"
                        ),
                        23,
                        107,
                        337,
                    ),
                    label(
                        localized_wide!(
                            "Use a current security key to unlock file names.",
                            "Usa una llave vigente para desbloquear los nombres de los archivos."
                        ),
                        23,
                        125,
                        337,
                    ),
                    close,
                    button(
                        localized_wide!("Replace a lost key", "Reemplazar llave"),
                        REPLACE,
                        [93, 176, 110, 19],
                        true,
                    ),
                    primary(
                        localized_wide!("Verify to unlock", "Verificar para desbloquear"),
                        VERIFY,
                    ),
                ],
            )
        }
        Page::Replacement => build_controls(
            window,
            &[
                (
                    w!("STATIC"),
                    localized_wide!("Replacement complete", "Reemplazo completo"),
                    SS_NOPREFIX,
                    TITLE,
                    [14, 9, 356, 25],
                ),
                card(43, 26),
                (
                    w!("STATIC"),
                    localized_wide!("✓   New key set up", "✓   Llave nueva registrada"),
                    SS_NOPREFIX,
                    KEY_ENROLLED,
                    [24, 48, 332, 17],
                ),
                card(74, 26),
                (
                    w!("STATIC"),
                    localized_wide!("✓   Lost key blocked", "✓   Llave perdida bloqueada"),
                    SS_NOPREFIX,
                    KEY_REVOKED,
                    [24, 79, 332, 17],
                ),
                card(105, 26),
                locked_icon(108),
                locked_label(110),
                label(
                    localized_wide!(
                        "Verify again with the new key to unlock.",
                        "Verifica con la nueva llave para desbloquear."
                    ),
                    14,
                    140,
                    356,
                ),
                label(
                    localized_wide!(
                        "Use the affected Windows account to continue.",
                        "Continúa con la cuenta de Windows afectada."
                    ),
                    14,
                    154,
                    356,
                ),
                primary(
                    localized_wide!("Verify with new key", "Verificar con la nueva llave"),
                    VERIFY,
                ),
            ],
        ),
        Page::RecoveryIssue(issue) => {
            let (heading, guidance, detail, action, cancel) = match issue {
                RecoveryIssue::PackageRejected(reason) => (
                    localized_wide!(
                        "Recovery package could not be verified",
                        "No se pudo verificar el paquete de recuperación"
                    ),
                    localized_wide!(
                        "Choose a matching package and its separate unlock key.",
                        "Elige el paquete correspondiente y su clave de desbloqueo."
                    ),
                    reason.map(wide_text),
                    localized_wide!("Choose another package", "Elegir otro paquete"),
                    button(
                        localized_wide!("Cancel", "Cancelar"),
                        IDCANCEL,
                        [14, 176, 73, 19],
                        true,
                    ),
                ),
                RecoveryIssue::ReplacementInterrupted => (
                    localized_wide!(
                        "Key replacement interrupted",
                        "Reemplazo de llave interrumpido"
                    ),
                    localized_wide!(
                        "Resume recovery before opening the vault.",
                        "Reanuda la recuperación antes de abrir la bóveda."
                    ),
                    None,
                    localized_wide!("Resume recovery", "Reanudar recuperación"),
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
                    localized_wide!("Lost your only security key?", "¿Perdiste tu única llave?"),
                    SS_NOPREFIX,
                    TITLE,
                    [14, 9, 356, 25],
                ),
                label(
                    localized_wide!(
                        "Start with the offline recovery package and its separate unlock key.",
                        "Usa el paquete de recuperación sin conexión y la clave separada."
                    ),
                    14,
                    43,
                    356,
                ),
                card(63, 35),
                locked_icon(71),
                locked_label(73),
                button(
                    localized_wide!("Cancel", "Cancelar"),
                    IDCANCEL,
                    [14, 176, 73, 19],
                    true,
                ),
                primary(
                    localized_wide!("Choose recovery package", "Elegir paquete de recuperación"),
                    REPLACE,
                ),
            ],
        ),
        Page::ReviewReplacement(scope, already_locked) => {
            let vault = wide_text(&localized_format!(
                "Vault  {:032x}",
                "Bóveda  {:032x}",
                u128::from_be_bytes(scope.vault.0)
            ));
            let lost = wide_text(&localized_format!(
                "Key ID  {:032x}",
                "ID de llave  {:032x}",
                u128::from_be_bytes(scope.lost)
            ));
            build_controls(
                window,
                &[
                    (
                        w!("STATIC"),
                        if *already_locked {
                            localized_wide!("Resume key replacement", "Reanudar reemplazo de llave")
                        } else {
                            localized_wide!("Replace lost security key", "Reemplazar llave perdida")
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
                            localized_wide!(
                                "Lost key already blocked",
                                "Llave perdida ya bloqueada"
                            )
                        } else {
                            localized_wide!("Lost key · Block", "Llave perdida · Bloquear")
                        },
                        SS_NOPREFIX,
                        OLD_KEY,
                        [23, 62, 337, 17],
                    ),
                    label(lost.as_ptr(), 23, 80, 337),
                    card(102, 27),
                    (
                        w!("STATIC"),
                        localized_wide!("New security key · Set up", "Llave nueva · Registrar"),
                        SS_NOPREFIX,
                        NEW_KEY,
                        [23, 107, 337, 17],
                    ),
                    label(
                        if *already_locked {
                            localized_wide!(
                                "The lost key stays blocked during recovery.",
                                "La llave perdida sigue bloqueada durante la recuperación."
                            )
                        } else {
                            localized_wide!(
                                "After the recovery package is checked, the lost key is blocked even if the new key setup stops.",
                                "Al validar el paquete se bloquea la llave perdida, aunque el registro se interrumpa."
                            )
                        },
                        14,
                        139,
                        356,
                    ),
                    label(
                        localized_wide!(
                            "File access requires fresh verification with the new key.",
                            "Para abrir archivos debes verificar de nuevo con la nueva llave."
                        ),
                        14,
                        154,
                        356,
                    ),
                    button(
                        localized_wide!("Cancel", "Cancelar"),
                        IDCANCEL,
                        [14, 176, 73, 19],
                        true,
                    ),
                    primary(
                        if *already_locked {
                            localized_wide!(
                                "Verify package and continue",
                                "Verificar paquete y continuar"
                            )
                        } else {
                            localized_wide!(
                                "Verify and block lost key",
                                "Verificar y bloquear llave"
                            )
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
                        Page::History(..) => localized_wide!(
                            "Mexasafe · History and retention",
                            "Mexasafe · Historial y conservación"
                        ),
                        Page::Restored(_) => localized_wide!(
                            "Mexasafe · Recovery complete",
                            "Mexasafe · Recuperación completa"
                        ),
                        Page::Replacement
                        | Page::RecoveryIssue(_)
                        | Page::StartRecovery
                        | Page::ReviewReplacement(..) => {
                            localized_wide!(
                                "Mexasafe · Lost-key recovery",
                                "Mexasafe · Recuperar llave perdida"
                            )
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
