use crate::window::home::tr;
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
            return Err(tr(
                "Could not initialize the vault activity table.",
                "No se pudo iniciar la tabla de actividad de la bóveda.",
            ));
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
        _ => Err(tr(
            "Could not display vault activity.",
            "No se pudo mostrar la actividad de la bóveda.",
        )),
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
                tr(
                    "\r\nAdministrator installation required.",
                    "\r\nSe necesita un administrador para instalar.",
                )
            };
            (
                localized_wide!("Update available", "Actualización disponible"),
                localized_format!(
                    "Publisher verified during review.\r\nRelease {}{action}",
                    "Editor verificado en la revisión.\r\nVersión {}{action}",
                    update.candidate_version
                ),
            )
        }
        Some(UpdateReview::NoneAvailable) => (
            localized_wide!("No reviewed update", "Sin actualización revisada"),
            tr(
                "Your administrator can review a signed release.",
                "El administrador puede revisar una versión firmada.",
            )
            .to_owned(),
        ),
        Some(UpdateReview::InProgress { candidate_version }) => (
            localized_wide!("Update in progress", "Actualizando"),
            localized_format!(
                "An administrator must resume maintenance for release {candidate_version}.",
                "Un administrador debe reanudar el mantenimiento de la versión {candidate_version}."
            ),
        ),
        None => (
            localized_wide!("Status unavailable", "Estado no disponible"),
            tr(
                "Open Update details to check again.",
                "Abre Detalles para volver a consultar.",
            )
            .to_owned(),
        ),
    };
    let status: Vec<_> = status.encode_utf16().chain([0]).collect();
    let controls = [
        (
            wide_static!("STATIC"),
            localized_wide!("Vault activity", "Actividad de la bóveda"),
            0,
            HEADING,
            [12, 9, 300, 22],
        ),
        (
            wide_static!("STATIC"),
            if activity.entries.is_empty() {
                localized_wide!(
                    "No recent activity for your account in this vault.",
                    "No hay actividad reciente de tu cuenta en esta bóveda."
                )
            } else {
                localized_wide!(
                    "Recent events for your account in this vault.",
                    "Eventos recientes de tu cuenta en esta bóveda."
                )
            },
            0,
            0,
            [12, 38, 311, 13],
        ),
        (
            wide_static!("BUTTON"),
            localized_wide!("Update details", "Detalles"),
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
            localized_wide!("Release update", "Actualización"),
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
            localized_wide!("Install update", "Instalar"),
            WS_TABSTOP | BS_OWNERDRAW as u32,
            INSTALL_UPDATE,
            [341, 144, 114, 21],
        ),
        (
            wide_static!("BUTTON"),
            localized_wide!("Refresh", "Actualizar"),
            WS_TABSTOP,
            REFRESH,
            [12, 183, 68, 17],
        ),
        (
            wide_static!("BUTTON"),
            localized_wide!("Review vault recovery", "Revisar recuperación"),
            WS_TABSTOP,
            REVIEW_RECOVERY,
            [89, 183, 116, 17],
        ),
        (
            wide_static!("BUTTON"),
            localized_wide!("Close", "Cerrar"),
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
        SetWindowTextW(
            window,
            localized_wide!(
                "Mexasafe · Vault activity",
                "Mexasafe · Actividad de la bóveda"
            ),
        );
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
            let date = activity_time(entry.unix_seconds)
                .unwrap_or_else(|| tr("Time unavailable", "Sin fecha").to_owned());
            (label, date, outcome)
        })
        .collect();
    fill_detail_table(
        window,
        TABLE,
        [
            (localized_wide!("Event", "Evento"), 152),
            (localized_wide!("Time (UTC)", "Hora (UTC)"), 92),
            (localized_wide!("Result", "Resultado"), 60),
        ],
        rows.iter()
            .map(|(label, date, outcome)| [*label, date.as_str(), *outcome]),
    )
}

pub(super) fn event_display(event: Event) -> (&'static str, &'static str) {
    match event {
        Event::KeyEnrolled => (
            tr("Security key set up", "Llave configurada"),
            tr("Completed", "Completado"),
        ),
        Event::KeyReplaced => (
            tr("Security key replaced", "Llave reemplazada"),
            tr("Completed", "Completado"),
        ),
        Event::KeyRevoked => (
            tr("Security key blocked", "Llave bloqueada"),
            tr("Completed", "Completado"),
        ),
        Event::RecoveryLocked => (
            tr(
                "Recovery locked the lost key",
                "Recuperación bloqueó la llave perdida",
            ),
            tr("Recorded", "Registrado"),
        ),
        Event::ExportApproved => (
            tr("Export approved", "Exportación autorizada"),
            tr("Approved", "Autorizado"),
        ),
        Event::ExportPublished => (
            tr("Export completed", "Exportación completada"),
            tr("Completed", "Completado"),
        ),
        Event::ExportFailed => (
            tr("Export failed", "Error de exportación"),
            tr("Failed", "Falló"),
        ),
        Event::ExportUnconfirmed => (
            tr("Export outcome unconfirmed", "Exportación sin confirmar"),
            tr("Unconfirmed", "Sin confirmar"),
        ),
        Event::FileRestored => (
            tr("File restore completed", "Archivo restaurado"),
            tr("Completed", "Completado"),
        ),
        Event::RestoreFailed => (
            tr("File restore failed", "Error al restaurar archivo"),
            tr("Failed", "Falló"),
        ),
        Event::RestoreUnconfirmed => (
            tr(
                "File restore outcome unconfirmed",
                "Restauración sin confirmar",
            ),
            tr("Unconfirmed", "Sin confirmar"),
        ),
        Event::FileRemoved => (
            tr("File removed from vault", "Archivo eliminado de la bóveda"),
            tr("Completed", "Completado"),
        ),
        Event::RemoveFailed => (
            tr("File removal failed", "Error al eliminar archivo"),
            tr("Failed", "Falló"),
        ),
        Event::RemoveUnconfirmed => (
            tr(
                "File removal outcome unconfirmed",
                "Eliminación sin confirmar",
            ),
            tr("Unconfirmed", "Sin confirmar"),
        ),
        Event::SharedAccessRevoked => (
            tr("Hosted access revoked", "Acceso compartido revocado"),
            tr("Completed", "Completado"),
        ),
        Event::SharedAccessReinstated => (
            tr("Hosted access reinstated", "Acceso compartido restablecido"),
            tr("Completed", "Completado"),
        ),
        Event::SessionStarted => (
            tr("Protected session started", "Sesión protegida iniciada"),
            tr("Started", "Iniciado"),
        ),
        Event::KeyRemoved => (
            tr("Security key removed", "Llave desconectada"),
            tr("Recorded", "Registrado"),
        ),
        Event::BackupVerified => (
            tr("Backup verified", "Respaldo verificado"),
            tr("Verified", "Verificado"),
        ),
        Event::RestoredVaultVerified => (
            tr(
                "Restored encrypted vault verified",
                "Bóveda cifrada restaurada y verificada",
            ),
            tr("Verified", "Verificado"),
        ),
        Event::SharedViewDelivered => (
            tr(
                "Shared file delivered for viewing",
                "Archivo compartido para lectura",
            ),
            tr("Delivered", "Entregado"),
        ),
        Event::SharedEditDelivered => (
            tr(
                "Shared file delivered for editing",
                "Archivo compartido para edición",
            ),
            tr("Delivered", "Entregado"),
        ),
        Event::SharedSaveCommitted => (
            tr(
                "Shared file save confirmed",
                "Guardado compartido confirmado",
            ),
            tr("Completed", "Completado"),
        ),
        Event::SharedSaveUnconfirmed => (
            tr(
                "Shared file save outcome unconfirmed",
                "Guardado compartido sin confirmar",
            ),
            tr("Unconfirmed", "Sin confirmar"),
        ),
        Event::RetentionChangeApproved => (
            tr(
                "Retention change approved",
                "Cambio de retención autorizado",
            ),
            tr("Approved", "Autorizado"),
        ),
        Event::RetentionChanged => (
            tr(
                "Folder retention changed",
                "Retención de carpeta modificada",
            ),
            tr("Completed", "Completado"),
        ),
        Event::RetentionChangeFailed => (
            tr(
                "Retention change did not complete",
                "Error al cambiar la retención",
            ),
            tr("Failed", "Falló"),
        ),
        Event::RetentionChangeUnconfirmed => (
            tr(
                "Retention change outcome unconfirmed",
                "Cambio de retención sin confirmar",
            ),
            tr("Unconfirmed", "Sin confirmar"),
        ),
        Event::HistoryPurgeApproved => (
            tr("History purge approved", "Borrado del historial autorizado"),
            tr("Approved", "Autorizado"),
        ),
        Event::HistoryPurged => (
            tr("Folder history purged", "Historial de carpeta borrado"),
            tr("Completed", "Completado"),
        ),
        Event::HistoryPurgeFailed => (
            tr(
                "History purge did not complete",
                "Error al borrar el historial",
            ),
            tr("Failed", "Falló"),
        ),
        Event::HistoryPurgeUnconfirmed => (
            tr(
                "History purge outcome unconfirmed",
                "Borrado del historial sin confirmar",
            ),
            tr("Unconfirmed", "Sin confirmar"),
        ),
        Event::CollectionRestoreApproved => (
            tr(
                "Folder restore approved",
                "Restauración de carpeta autorizada",
            ),
            tr("Approved", "Autorizado"),
        ),
        Event::CollectionRestored => (
            tr("Folder restored", "Carpeta restaurada"),
            tr("Completed", "Completado"),
        ),
        Event::CollectionRestoreFailed => (
            tr(
                "Folder restore did not complete",
                "Error al restaurar la carpeta",
            ),
            tr("Failed", "Falló"),
        ),
        Event::CollectionRestoreUnconfirmed => (
            tr(
                "Folder restore outcome unconfirmed",
                "Restauración de carpeta sin confirmar",
            ),
            tr("Unconfirmed", "Sin confirmar"),
        ),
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
