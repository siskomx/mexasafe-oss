//! Review requests and receipts for a configured local share.

#[path = "protected_hosting.rs"]
mod protected_hosting;
#[path = "sharing_recipients.rs"]
mod recipients;

use vault_cli::sharing_requests::Receipt;
use vault_protocol::{
    RequestId, ResourceId, VaultId,
    broker::{
        Mode, OpenState, profiles,
        share::{Invitation, Request, State},
    },
};
use windows_sys::{
    Win32::{Foundation::HWND, UI::Controls::TASKDIALOG_BUTTON},
    core::w,
};

use super::dialogs::{
    IdentifierPrompt, enter_identifier, review_confirmed_share, review_share_grant,
    review_share_revocation, task_button as button, task_dialog,
};

const INVITE: i32 = 1300;
const ACCEPT: i32 = 1301;
const REVOKE: i32 = 1302;
const CHECK: i32 = 1303;
const VIEW: i32 = 1304;
const EDIT: i32 = 1305;
const REVOKE_HOSTED: i32 = 1308;
const REINSTATE_HOSTED: i32 = 1309;
const LIVE_HOSTING: i32 = 1310;
const VAULT_HOSTING: i32 = 1311;
const OFFER_PROTECTED: i32 = 1312;
const REVOKE_PROTECTED: i32 = 1313;

pub(super) fn choose_access(
    window: HWND,
    entry: &profiles::Entry,
) -> Result<Option<Mode>, &'static str> {
    use vault_protocol::sharing::protected_folder_evidence::PROTECTED_SHARE_PROFILE;
    if entry.profile != PROTECTED_SHARE_PROFILE {
        return super::dialogs::choose_shared_access(window, entry);
    }
    let buttons = [
        button(VIEW, w!("Mount for viewing")),
        button(EDIT, w!("Mount for editing")),
    ];
    let text = format!(
        "{}\n\nAfter approval on this PC and with the main PC, open the file at this path using an allowed program.",
        entry.label
    );
    task_dialog(
        window,
        w!("Mexasafe · Shared protected folder"),
        w!("Choose access for this file"),
        &text,
        &buttons[..if entry.edit_granted { 2 } else { 1 }],
        false,
    )
    .map(|choice| match choice {
        VIEW => Some(Mode::View),
        EDIT if entry.edit_granted => Some(Mode::Edit),
        _ => None,
    })
}

#[derive(Clone, Copy)]
pub(super) enum HostingAction {
    Status,
    Start(Mode),
    Stop,
    ManageSharing,
}

pub(super) fn hosting_status(state: OpenState) -> &'static str {
    match state {
        OpenState::Pending | OpenState::CheckingDirectory => "Waiting for hardware-key approval.",
        OpenState::ConnectingApplication => "Waiting for the approved app to connect.",
        OpenState::DeliveringDocument => "Preparing the approved file.",
        OpenState::DeliveryTimedOut => "Delivery of the approved file timed out.",
        OpenState::DeliveryOverProfileLimit => {
            "This file exceeds the approved app's file size limit."
        }
        OpenState::VersionChanged => "The selected file version changed.",
        OpenState::WorkspaceStorageFull => "There is not enough disk space to open this file.",
        OpenState::WorkspaceUnavailable => {
            "Mexasafe could not prepare this file to open. Try again shortly."
        }
        OpenState::ApplicationLaunchFailed => {
            "The approved app could not start in a protected session."
        }
        OpenState::ApplicationModuleUnavailable => {
            "The service could not verify a required app component."
        }
        OpenState::ApplicationDidNotConnect => {
            "The approved app did not establish a protected connection."
        }
        OpenState::Active => "Protected hosting is active.",
        OpenState::Revoking => "Hosting is stopping.",
        OpenState::Ended
        | OpenState::ApprovalCanceled
        | OpenState::ApprovalExpired
        | OpenState::HandoffSourceUnavailable => "Hosting is inactive in this sign-in.",
        OpenState::KeyMonitoringNeeded => super::enrollment::association_needed(),
        OpenState::CheckpointUnavailable => "The protected checkpoint is unavailable.",
        state @ (OpenState::KeyRemoved | OpenState::KeyRemovedWithUnsavedChanges) => {
            super::enrollment::key_removed_message(state)
        }
        OpenState::IntegrityFailed => "The file integrity check failed.",
        OpenState::SharedHostUnavailable => "Shared access ended.",
        OpenState::SaveBlockedByProtection => "Endpoint protection paused this save.",
        OpenState::SavePaused => "Save paused because storage is full or has reached its limit.",
        OpenState::SaveUnconfirmed
        | OpenState::UnsavedChangesDiscarded
        | OpenState::ApplicationChangeRequested
        | OpenState::FolderImportRequested
        | OpenState::FolderAppReviewRequested
        | OpenState::FolderManagementRequested
        | OpenState::ShareAccessRevoked
        | OpenState::ShareAccessRevokedWithUnsavedChanges => "Hosting is inactive in this sign-in.",
        OpenState::SaveBusy => "The vault is busy.",
        OpenState::Reverifying => "Verify with your security key to continue.",
        OpenState::ReverificationEnded => "Verification ended. Hosting is stopping.",
    }
}

pub(super) fn show_hosting(
    window: HWND,
    vault: VaultId,
    file: ResourceId,
    state: OpenState,
) -> Result<Option<HostingAction>, &'static str> {
    use super::dialogs::{HostChoice, HostPage, show_host_page};
    let can_stop = matches!(
        state,
        OpenState::Active
            | OpenState::Pending
            | OpenState::CheckingDirectory
            | OpenState::ConnectingApplication
            | OpenState::SavePaused
            | OpenState::SaveBlockedByProtection
            | OpenState::SaveBusy
            | OpenState::Reverifying
    );
    Ok(
        match show_host_page(
            window,
            HostPage {
                vault,
                file,
                status: hosting_status(state),
                can_start: state == OpenState::Ended,
                can_stop,
                active: state == OpenState::Active,
            },
        )? {
            HostChoice::View => Some(HostingAction::Start(Mode::View)),
            HostChoice::Edit => Some(HostingAction::Start(Mode::Edit)),
            HostChoice::Stop => Some(HostingAction::Stop),
            HostChoice::Refresh => Some(HostingAction::Status),
            HostChoice::Sharing => Some(HostingAction::ManageSharing),
            HostChoice::Close => None,
        },
    )
}

pub(super) enum Selection {
    Share(Request),
    UnlockHostingFolder {
        vault: VaultId,
        collection: [u8; 16],
    },
}

/// Returned when a sharing action needs the file selected in More options.
pub(super) const NEEDS_FILE: &str = "Select a file in More options first.";

pub(super) fn prepare_request(
    window: HWND,
    scope: Option<(VaultId, ResourceId)>,
    show_named_recipients: bool,
    selected_vault: Option<VaultId>,
) -> Result<Option<Selection>, &'static str> {
    let mut actions = vec![
        button(INVITE, w!("Invite recipient")),
        button(ACCEPT, w!("Accept invitation")),
        button(REVOKE, w!("Revoke local access")),
        button(REVOKE_HOSTED, w!("Revoke hosted access")),
        button(REINSTATE_HOSTED, w!("Restore hosted eligibility")),
        button(CHECK, w!("Check status")),
    ];
    if show_named_recipients {
        actions.extend([
            button(OFFER_PROTECTED, w!("Offer protected file access")),
            button(REVOKE_PROTECTED, w!("Revoke protected file access")),
            button(VAULT_HOSTING, w!("Host protected folders in this vault")),
            button(LIVE_HOSTING, w!("Live hosting sessions")),
        ]);
    }
    let action = super::dialogs::action_cards(
        window,
        w!("Mexasafe · Sharing"),
        w!("Sharing"),
        "Most actions apply to the file selected in More options.",
        &actions,
    )?;
    match action {
        VAULT_HOSTING => {
            let vault = selected_vault.ok_or("Select a vault before managing hosting.")?;
            Ok(protected_hosting::show(window, vault)?
                .map(|collection| Selection::UnlockHostingFolder { vault, collection }))
        }
        LIVE_HOSTING => {
            let (vault, resource) = scope.ok_or(NEEDS_FILE)?;
            recipients::show_hosted_connections(window, vault, resource)?;
            Ok(None)
        }
        INVITE | REVOKE | REVOKE_HOSTED | REINSTATE_HOSTED | OFFER_PROTECTED | REVOKE_PROTECTED => {
            let (vault, resource) = scope.ok_or(NEEDS_FILE)?;
            request_for_file(window, vault, resource, action, show_named_recipients)
                .map(|request| request.map(Selection::Share))
        }
        ACCEPT | CHECK => {
            let prompt = if action == ACCEPT {
                IdentifierPrompt::ShareInvitation
            } else {
                IdentifierPrompt::ShareReceipt
            };
            Ok(enter_identifier(window, prompt)?.map(|id| {
                Selection::Share(if action == ACCEPT {
                    Request::Join(RequestId(id))
                } else {
                    Request::Status(RequestId(id))
                })
            }))
        }
        _ => Ok(None),
    }
}

fn request_for_file(
    window: HWND,
    vault: VaultId,
    resource: ResourceId,
    action: i32,
    show_named_recipients: bool,
) -> Result<Option<Request>, &'static str> {
    let protected = matches!(action, OFFER_PROTECTED | REVOKE_PROTECTED);
    let hosted = protected || matches!(action, REVOKE_HOSTED | REINSTATE_HOSTED);
    let recipient = if show_named_recipients {
        recipients::choose(window, vault, resource, hosted)?
    } else {
        enter_identifier(window, IdentifierPrompt::ShareRecipient)?
    };
    let Some(recipient) = recipient else {
        return Ok(None);
    };
    if protected {
        let scope = Invitation {
            vault,
            resource,
            recipient,
            mode: Mode::View,
        };
        if action == OFFER_PROTECTED {
            return Ok(review_share_grant(window, scope)?
                .map(|mode| Request::OfferProtected(Invitation { mode, ..scope })));
        }
        let mode = match show(
            window,
            w!("Revoke protected file access"),
            "Choose the access granted to this recipient.",
            &[
                button(VIEW, w!("Revoke viewing")),
                button(EDIT, w!("Revoke editing")),
            ],
            false,
        )? {
            VIEW => Mode::View,
            EDIT => Mode::Edit,
            _ => return Ok(None),
        };
        let scope = Invitation { mode, ..scope };
        return Ok(
            review_share_revocation(window, scope)?.then_some(Request::RevokeProtected(scope))
        );
    }
    if hosted {
        let scope = Invitation {
            vault,
            resource,
            recipient,
            mode: Mode::View,
        };
        return Ok(Some(if action == REVOKE_HOSTED {
            Request::RemoveHosted(scope)
        } else {
            Request::ReinstateHosted(scope)
        }));
    }
    let scope = Invitation {
        vault,
        resource,
        recipient,
        mode: Mode::View,
    };
    if action == INVITE {
        return Ok(review_share_grant(window, scope)?
            .map(|mode| Request::Start(Invitation { mode, ..scope })));
    }
    let content = format!(
        "Vault {:032x}\nFile {:032x}\nRecipient {:032x}\n\nChoose the current access to revoke. Review the recipient and file again in the hardware-key prompt.",
        u128::from_be_bytes(vault.0),
        u128::from_be_bytes(resource.0),
        u128::from_be_bytes(recipient),
    );
    let mode = match show(
        window,
        w!("Review access to revoke"),
        &content,
        &[
            button(VIEW, w!("Revoke view")),
            button(EDIT, w!("Revoke view and edit")),
        ],
        false,
    )? {
        VIEW => Mode::View,
        EDIT => Mode::Edit,
        _ => return Ok(None),
    };
    confirm_removal(window, Invitation { mode, ..scope })
}

fn confirm_removal(window: HWND, scope: Invitation) -> Result<Option<Request>, &'static str> {
    Ok(review_share_revocation(window, scope)?.then_some(Request::Remove(scope)))
}

pub(super) fn show_receipt(
    window: HWND,
    receipt: &Receipt,
    owner_scope: Option<Invitation>,
) -> Result<Option<Request>, &'static str> {
    if let Some(scope) = owner_scope.filter(|_| receipt.state == State::Shared) {
        return if review_confirmed_share(window, scope, receipt.ticket)? {
            confirm_removal(window, scope)
        } else {
            Ok(None)
        };
    }
    let (heading, message, can_check) = match receipt.state {
        State::Invited(_) => (
            w!("Waiting for recipient"),
            "Give this code to the configured recipient. The invitation expires 60 seconds after creation.",
            true,
        ),
        State::Pending(_) => (
            w!("Waiting for hardware approval"),
            "Follow the hardware-key prompt, then check the original request's status.",
            true,
        ),
        State::Shared => (
            w!("Access granted"),
            "The recipient can now request a separate protected open.",
            false,
        ),
        State::Offered => (
            w!("Protected access offered"),
            "The recipient can accept this offer with their security key set up in Mexasafe.",
            false,
        ),
        State::Reinstated => (
            w!("Hosted eligibility restored"),
            "The recipient can request a new view under their current grants.",
            false,
        ),
        State::Removed => (
            w!("Access revoked"),
            "The service confirmed revocation for this file. Previously exported copies remain outside vault protection.",
            false,
        ),
        State::Declined => (
            w!("Sharing request declined"),
            "The service ended the approval without changing access.",
            false,
        ),
        State::Failed => (
            w!("Sharing request failed"),
            "The invitation expired or the service could not complete the request.",
            false,
        ),
        State::Unconfirmed => (
            w!("Sharing result unconfirmed"),
            "Check the original request before trying again.",
            true,
        ),
    };
    let content = format!(
        "{message}\n\nSharing code {:032x}",
        u128::from_be_bytes(receipt.ticket.0)
    );
    let mut actions = Vec::with_capacity(1);
    if can_check {
        actions.push(button(CHECK, w!("Check status")));
    }
    match show(window, heading, &content, &actions, true)? {
        CHECK if can_check => Ok(Some(Request::Status(receipt.ticket))),
        _ => Ok(None),
    }
}

fn show(
    window: HWND,
    heading: *const u16,
    content: &str,
    buttons: &[TASKDIALOG_BUTTON],
    is_receipt: bool,
) -> Result<i32, &'static str> {
    task_dialog(
        window,
        w!("Mexasafe · Local sharing"),
        heading,
        content,
        buttons,
        is_receipt,
    )
}
