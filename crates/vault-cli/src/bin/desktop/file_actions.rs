//! Confirmation and receipt dialogs for installed file operations.

use crate::window::home::tr;
use vault_cli::restore_requests::{self, Receipt};
use vault_protocol::{
    RequestId, ResourceId, VaultId, VersionId,
    broker::{delete, restore},
};
use windows_sys::Win32::Foundation::HWND;

use super::dialogs::{self, IdentifierPrompt};

const CHECK_STATUS: i32 = 1324;
const CONFIRM_DELETE: i32 = 1325;
const RESTORE_REMOVED: i32 = 1326;
const CHOOSE_EARLIER: i32 = 1327;

#[derive(Clone, Copy)]
pub(super) enum Kind {
    Restore,
    Delete,
}

#[derive(Clone, Copy)]
pub(super) enum Request {
    RestoreStatus(restore::Request),
    RestoreDeleted(restore::DeletedStart),
    Delete(delete::Request),
}

impl Request {
    pub(super) fn exchange(self) -> Result<(Kind, Receipt), &'static str> {
        match self {
            Self::RestoreStatus(request) => {
                restore_requests::exchange(request).map(|receipt| (Kind::Restore, receipt))
            }
            Self::RestoreDeleted(scope) => {
                restore_requests::exchange(restore::Request::StartDeleted(scope))
                    .map(|receipt| (Kind::Restore, receipt))
            }
            Self::Delete(request) => {
                restore_requests::exchange_delete(request).map(|receipt| (Kind::Delete, receipt))
            }
        }
    }

    pub(super) fn vault(self) -> Option<VaultId> {
        match self {
            Self::RestoreDeleted(scope) => Some(scope.vault),
            Self::RestoreStatus(restore::Request::VaultStatus { vault, .. })
            | Self::Delete(delete::Request::VaultStatus { vault, .. }) => Some(vault),
            Self::Delete(delete::Request::Start(scope)) => Some(scope.vault),
            _ => None,
        }
    }
}

impl Kind {
    fn status(self, ticket: RequestId, vault: Option<VaultId>) -> Request {
        match self {
            Self::Restore => {
                Request::RestoreStatus(vault.map_or(restore::Request::Status(ticket), |vault| {
                    restore::Request::VaultStatus { vault, ticket }
                }))
            }
            Self::Delete => {
                Request::Delete(vault.map_or(delete::Request::Status(ticket), |vault| {
                    delete::Request::VaultStatus { vault, ticket }
                }))
            }
        }
    }
}

pub(super) fn enter_ticket(
    window: HWND,
    kind: Kind,
    vault: Option<VaultId>,
) -> Result<Option<Request>, &'static str> {
    let prompt = match kind {
        Kind::Restore => IdentifierPrompt::RestoreReceipt,
        Kind::Delete => IdentifierPrompt::DeletionReceipt,
    };
    Ok(dialogs::enter_identifier(window, prompt)?
        .map(|ticket| kind.status(RequestId(ticket), vault)))
}

pub(super) fn confirm_delete(window: HWND, scope: delete::Start) -> Result<bool, &'static str> {
    let content = localized_format!(
        "Vault ID {:032x}\nResource ID {:032x}\nCurrent version {:032x}\n\nThis removes the current file. Protected history is retained.",
        "Bóveda {:032x}\nRecurso {:032x}\nVersión actual {:032x}\n\nSe eliminará el archivo actual. Se conservará el historial protegido.",
        u128::from_be_bytes(scope.vault.0),
        u128::from_be_bytes(scope.resource.0),
        u128::from_be_bytes(scope.current.0),
    );
    dialogs::task_dialog(
        window,
        localized_wide!("Mexasafe · File deletion", "Mexasafe · Eliminar archivo"),
        localized_wide!("Delete from vault?", "¿Eliminar de la bóveda?"),
        &content,
        &[dialogs::task_button(
            CONFIRM_DELETE,
            localized_wide!(
                "Request hardware approval",
                "Solicitar autorización con la llave"
            ),
        )],
        false,
    )
    .map(|choice| choice == CONFIRM_DELETE)
}

pub(super) fn prepare_deleted_restore(
    window: HWND,
    vault: VaultId,
    resource: ResourceId,
) -> Result<Option<Request>, &'static str> {
    let Some(removed) = dialogs::enter_identifier(window, IdentifierPrompt::LastRemovedVersion)?
    else {
        return Ok(None);
    };
    let content = localized_format!(
        "Vault ID {:032x}\nResource ID {:032x}\nLast removed version {:032x}\n\nRecovery creates a new current version.",
        "Bóveda {:032x}\nRecurso {:032x}\nÚltima versión eliminada {:032x}\n\nLa recuperación creará una nueva versión actual.",
        u128::from_be_bytes(vault.0),
        u128::from_be_bytes(resource.0),
        u128::from_be_bytes(removed),
    );
    let choice = dialogs::task_dialog(
        window,
        localized_wide!(
            "Mexasafe · Restore deleted file",
            "Mexasafe · Recuperar archivo eliminado"
        ),
        localized_wide!("Restore deleted file?", "¿Recuperar el archivo eliminado?"),
        &content,
        &[
            dialogs::task_button(
                RESTORE_REMOVED,
                localized_wide!(
                    "Restore last removed version",
                    "Recuperar la última versión eliminada"
                ),
            ),
            dialogs::task_button(
                CHOOSE_EARLIER,
                localized_wide!("Choose an earlier version…", "Elegir una versión anterior…"),
            ),
        ],
        false,
    )?;
    let retained = match choice {
        RESTORE_REMOVED => Some(removed),
        CHOOSE_EARLIER => dialogs::enter_identifier(window, IdentifierPrompt::RetainedVersion)?,
        _ => None,
    };
    Ok(retained.map(|retained| {
        Request::RestoreDeleted(restore::DeletedStart {
            vault,
            resource,
            removed: VersionId(removed),
            retained: VersionId(retained),
        })
    }))
}

pub(super) fn show_receipt(
    window: HWND,
    kind: Kind,
    receipt: &Receipt,
    vault: Option<VaultId>,
) -> Result<Option<Request>, &'static str> {
    use restore::State;
    let title = match kind {
        Kind::Restore => localized_wide!(
            "Mexasafe · Restore status",
            "Mexasafe · Estado de restauración"
        ),
        Kind::Delete => localized_wide!(
            "Mexasafe · Deletion status",
            "Mexasafe · Estado de eliminación"
        ),
    };
    let ticket = u128::from_be_bytes(receipt.ticket.0);
    let (heading, content) = match (kind, receipt.state) {
        (Kind::Restore, State::Pending(_)) => (
            localized_wide!("Restore pending", "Restauración pendiente"),
            localized_format!(
                "Review the hardware approval prompt.\n\nRestore receipt {ticket:032x}",
                "Revisa la solicitud de autorización con la llave.\n\nComprobante de restauración {ticket:032x}"
            ),
        ),
        (Kind::Delete, State::Pending(_)) => (
            localized_wide!("Deletion pending", "Eliminación pendiente"),
            localized_format!(
                "Review the hardware approval prompt.\n\nDeletion receipt {ticket:032x}",
                "Revisa la solicitud de autorización con la llave.\n\nComprobante de eliminación {ticket:032x}"
            ),
        ),
        (Kind::Restore, State::Committed(version)) => (
            localized_wide!("Restore committed", "Restauración confirmada"),
            localized_format!(
                "New version {:032x}",
                "Nueva versión {:032x}",
                u128::from_be_bytes(version.0)
            ),
        ),
        (Kind::Delete, State::Committed(version)) => (
            localized_wide!("File deleted", "Archivo eliminado"),
            localized_format!(
                "Removed version {:032x}\nProtected history is retained.",
                "Versión eliminada {:032x}\nSe conserva el historial protegido.",
                u128::from_be_bytes(version.0)
            ),
        ),
        (Kind::Restore, State::Declined) => (
            localized_wide!("Restore declined", "Restauración rechazada"),
            String::new(),
        ),
        (Kind::Delete, State::Declined) => (
            localized_wide!("Deletion declined", "Eliminación rechazada"),
            String::new(),
        ),
        (Kind::Restore, State::Failed) => (
            localized_wide!("Restore unsuccessful", "No se pudo restaurar"),
            tr(
                "The service could not restore this version.",
                "El servicio no pudo restaurar esta versión.",
            )
            .into(),
        ),
        (Kind::Delete, State::Failed) => (
            localized_wide!("Deletion unsuccessful", "No se pudo eliminar"),
            tr(
                "The service could not delete this version.",
                "El servicio no pudo eliminar esta versión.",
            )
            .into(),
        ),
        (Kind::Restore, State::Unconfirmed) => (
            localized_wide!("Restore result unconfirmed", "Restauración sin confirmar"),
            localized_format!(
                "Check the current file version before requesting another restore.\n\nRestore receipt {ticket:032x}",
                "Comprueba la versión actual del archivo antes de volver a restaurar.\n\nComprobante de restauración {ticket:032x}"
            ),
        ),
        (Kind::Delete, State::Unconfirmed) => (
            localized_wide!("Deletion result unconfirmed", "Eliminación sin confirmar"),
            localized_format!(
                "Check the current file before making another deletion request.\n\nDeletion receipt {ticket:032x}",
                "Revisa el archivo actual antes de volver a solicitar la eliminación.\n\nComprobante de eliminación {ticket:032x}"
            ),
        ),
    };
    let can_check = matches!(receipt.state, State::Pending(_) | State::Unconfirmed);
    let check = [dialogs::task_button(
        CHECK_STATUS,
        localized_wide!("Check again", "Volver a consultar"),
    )];
    let shown = dialogs::task_dialog(
        window,
        title,
        heading,
        &content,
        if can_check { &check } else { &[] },
        true,
    )?;
    Ok((shown == CHECK_STATUS).then(|| kind.status(receipt.ticket, vault)))
}
