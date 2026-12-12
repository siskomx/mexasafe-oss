//! Confirmation and receipt dialogs for installed file operations.

use vault_cli::restore_requests::{self, Receipt};
use vault_protocol::{
    RequestId, ResourceId, VaultId, VersionId,
    broker::{delete, restore},
};
use windows_sys::{Win32::Foundation::HWND, core::w};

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
    let content = format!(
        "Vault ID {:032x}\nResource ID {:032x}\nCurrent version {:032x}\n\nThis removes the current file. Protected history is retained.",
        u128::from_be_bytes(scope.vault.0),
        u128::from_be_bytes(scope.resource.0),
        u128::from_be_bytes(scope.current.0),
    );
    dialogs::task_dialog(
        window,
        w!("Mexasafe · File deletion"),
        w!("Delete from vault?"),
        &content,
        &[dialogs::task_button(
            CONFIRM_DELETE,
            w!("Request hardware approval"),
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
    let content = format!(
        "Vault ID {:032x}\nResource ID {:032x}\nLast removed version {:032x}\n\nRecovery creates a new current version.",
        u128::from_be_bytes(vault.0),
        u128::from_be_bytes(resource.0),
        u128::from_be_bytes(removed),
    );
    let choice = dialogs::task_dialog(
        window,
        w!("Mexasafe · Restore deleted file"),
        w!("Restore deleted file?"),
        &content,
        &[
            dialogs::task_button(RESTORE_REMOVED, w!("Restore last removed version")),
            dialogs::task_button(CHOOSE_EARLIER, w!("Choose an earlier version…")),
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
        Kind::Restore => w!("Mexasafe · Restore status"),
        Kind::Delete => w!("Mexasafe · Deletion status"),
    };
    let ticket = u128::from_be_bytes(receipt.ticket.0);
    let (heading, content) = match (kind, receipt.state) {
        (Kind::Restore, State::Pending(_)) => (
            w!("Restore pending"),
            format!("Review the hardware approval prompt.\n\nRestore receipt {ticket:032x}"),
        ),
        (Kind::Delete, State::Pending(_)) => (
            w!("Deletion pending"),
            format!("Review the hardware approval prompt.\n\nDeletion receipt {ticket:032x}"),
        ),
        (Kind::Restore, State::Committed(version)) => (
            w!("Restore committed"),
            format!("New version {:032x}", u128::from_be_bytes(version.0)),
        ),
        (Kind::Delete, State::Committed(version)) => (
            w!("File deleted"),
            format!(
                "Removed version {:032x}\nProtected history is retained.",
                u128::from_be_bytes(version.0)
            ),
        ),
        (Kind::Restore, State::Declined) => (w!("Restore declined"), String::new()),
        (Kind::Delete, State::Declined) => (w!("Deletion declined"), String::new()),
        (Kind::Restore, State::Failed) => (
            w!("Restore unsuccessful"),
            "The service could not restore this version.".into(),
        ),
        (Kind::Delete, State::Failed) => (
            w!("Deletion unsuccessful"),
            "The service could not delete this version.".into(),
        ),
        (Kind::Restore, State::Unconfirmed) => (
            w!("Restore result unconfirmed"),
            format!(
                "Check the current file version before requesting another restore.\n\nRestore receipt {ticket:032x}"
            ),
        ),
        (Kind::Delete, State::Unconfirmed) => (
            w!("Deletion result unconfirmed"),
            format!(
                "Check the current file before making another deletion request.\n\nDeletion receipt {ticket:032x}"
            ),
        ),
    };
    let can_check = matches!(receipt.state, State::Pending(_) | State::Unconfirmed);
    let check = [dialogs::task_button(CHECK_STATUS, w!("Check again"))];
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
