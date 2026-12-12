//! Scope review and inputs for policy-configured first-file import.

use vault_protocol::{VaultId, broker::import::State};
use windows_sys::{Win32::Foundation::HWND, core::w};

use super::dialogs::{
    OfflineFiles, enter_import_source, finish_collection_setup, select_import_source,
    select_offline, task_button, task_dialog,
};

const TITLE: *const u16 = w!("Mexasafe · File import");
const IMPORT: i32 = 1340;
const CHECK: i32 = 1341;
const BROWSE_SOURCE: i32 = 1342;
const ENTER_SOURCE: i32 = 1343;
const CHOOSE_PACKAGE: i32 = 1345;
const OPEN_EXPLORER: i32 = 1346;
const LEGACY_IMPORT: i32 = 1347;

#[cfg(test)]
mod tests {
    use super::super::{appearance, dialogs, enrollment};
    use super::*;

    #[test]
    #[ignore = "interactive Windows recovery setup fixture"]
    fn recovery_setup_handoff_fixture() {
        appearance::initialize();
        let vault = vault_protocol::VaultId([1; 16]);
        let receipt = vault_cli::enrollment_requests::Receipt {
            ticket: vault_protocol::RequestId([2; 16]),
            state: vault_protocol::broker::enrollment::State::ReadyToAssociate([3; 16]),
        };
        assert!(matches!(
            enrollment::show_receipt(std::ptr::null_mut(), &receipt, Some(vault)),
            Ok(Some(enrollment::Action::SelectDevice { vault: selected, assisted: true })) if selected == vault
        ));
        assert_eq!(
            dialogs::offer_recovery_setup(std::ptr::null_mut()),
            Ok(true)
        );
        assert_eq!(
            dialogs::offer_recovery_setup(std::ptr::null_mut()),
            Ok(false)
        );
    }

    #[test]
    #[ignore = "interactive Windows first-import outcome fixture"]
    fn first_import_outcomes_fixture() {
        appearance::initialize();
        let window = std::ptr::null_mut();
        assert!(matches!(
            show_result(window, State::RetryRequired),
            Ok(Action::Import)
        ));
        assert!(matches!(
            show_result(window, State::Committed([5; 16])),
            Ok(Action::OpenExplorer)
        ));
        assert!(matches!(
            show_result(window, State::Committed([5; 16])),
            Ok(Action::Close)
        ));
    }
}

#[derive(Clone, Copy)]
pub(super) struct Scope {
    pub vault: VaultId,
    pub collection: [u8; 16],
}

pub(super) struct Inputs {
    pub source: String,
    pub offline: OfflineFiles,
}

pub(super) enum Action {
    Import,
    Check,
    OpenExplorer,
    ChoosePackage,
    Close,
}

pub(super) enum DedicatedAction {
    Create,
    Check,
    OpenExplorer,
    ImportFirstFile,
    Close,
}

pub(super) fn show_dedicated_result(
    window: HWND,
    state: State,
) -> Result<DedicatedAction, &'static str> {
    let (heading, content, buttons) = match state {
        State::NoSetupRecord => (
            w!("Create the Mexasafe folder"),
            "Create an empty protected folder in File Explorer. Use the matching offline recovery package and unlock key to set it up.",
            vec![
                task_button(CHOOSE_PACKAGE, w!("Choose recovery package")),
                task_button(LEGACY_IMPORT, w!("Import the assigned first file instead")),
            ],
        ),
        State::RetryRequired => (
            w!("Resume Mexasafe folder setup"),
            "Choose the same offline recovery package and unlock key to finish setup.",
            vec![task_button(CHOOSE_PACKAGE, w!("Choose recovery package"))],
        ),
        State::Committed(_) => (
            w!("Mexasafe folder is ready"),
            "Open Mexasafe in File Explorer. Unlock the folder to add files.",
            vec![task_button(OPEN_EXPLORER, w!("Open in File Explorer"))],
        ),
        State::RecoveryMaterialRejected => (
            w!("Recovery package could not be verified"),
            "Choose the matching offline recovery package and its separate unlock key.",
            vec![task_button(CHOOSE_PACKAGE, w!("Choose another package"))],
        ),
        State::FolderCapacityBlocked(reason) => (
            w!("Mexasafe folder setup needs storage"),
            vault_cli::setup_requests::folder_capacity_message(reason),
            vec![task_button(CHECK, w!("Check setup status"))],
        ),
        State::Declined => (w!("Mexasafe folder setup was declined"), "", Vec::new()),
        _ => (
            w!("Mexasafe folder setup is unconfirmed"),
            "Check the setup status before retrying.",
            vec![task_button(CHECK, w!("Check setup status"))],
        ),
    };
    let choice = task_dialog(
        window,
        w!("Mexasafe · Folder setup"),
        heading,
        content,
        &buttons,
        true,
    )?;
    Ok(match choice {
        CHOOSE_PACKAGE => DedicatedAction::Create,
        CHECK => DedicatedAction::Check,
        OPEN_EXPLORER => DedicatedAction::OpenExplorer,
        LEGACY_IMPORT => DedicatedAction::ImportFirstFile,
        _ => DedicatedAction::Close,
    })
}

pub(super) fn prepare(window: HWND, scope: Scope) -> Result<Option<Inputs>, &'static str> {
    let selected = task_dialog(
        window,
        TITLE,
        w!("Import an existing file"),
        "Select the original file approved for this folder. The original stays outside vault protection.",
        &[
            task_button(BROWSE_SOURCE, w!("Browse files")),
            task_button(ENTER_SOURCE, w!("Enter file path")),
        ],
        false,
    )?;
    let source = match selected {
        BROWSE_SOURCE => select_import_source(window)?,
        ENTER_SOURCE => enter_import_source(window)?,
        _ => None,
    };
    let Some(source) = source else {
        return Ok(None);
    };
    let content = format!(
        "Source file\n{source}\n\nVault {:032x}\nCollection {:032x}\n\nThe encrypted import leaves the original file in place.",
        u128::from_be_bytes(scope.vault.0),
        u128::from_be_bytes(scope.collection)
    );
    let result = task_dialog(
        window,
        TITLE,
        w!("Review file import"),
        &content,
        &[task_button(IMPORT, w!("Choose recovery package"))],
        false,
    )?;
    if result != IMPORT {
        return Ok(None);
    }
    choose_package(window, source)
}

pub(super) fn choose_package(window: HWND, source: String) -> Result<Option<Inputs>, &'static str> {
    Ok(select_offline(window)?.map(|offline| Inputs { source, offline }))
}

pub(super) fn show_result(window: HWND, state: State) -> Result<Action, &'static str> {
    if let State::Committed(version) = state {
        return finish_collection_setup(window, version).map(|open| {
            if open {
                Action::OpenExplorer
            } else {
                Action::Close
            }
        });
    }
    let (heading, content, button) = match state {
        State::NoSetupRecord => (
            w!("Import the folder's first file"),
            "Select the original file configured for this folder. The service checks it against the approved import policy.",
            Some(task_button(IMPORT, w!("Select source file"))),
        ),
        State::RetryRequired => (
            w!("Import needs to resume"),
            "The service found an incomplete import. Use the same source file and offline material.",
            Some(task_button(IMPORT, w!("Resume import"))),
        ),
        State::Declined => (
            w!("File import declined"),
            "The original file remains in place.",
            None,
        ),
        State::RecoveryMaterialRejected => (
            w!("Recovery package could not be verified"),
            "Choose the matching offline package and its separate unlock key. This attempt stopped before file import.",
            Some(task_button(CHOOSE_PACKAGE, w!("Choose another package"))),
        ),
        State::Failed => (
            w!("File import failed"),
            "The original file remains in place. Check the folder status before retrying.",
            Some(task_button(CHECK, w!("Check status"))),
        ),
        _ => (
            w!("File import result unconfirmed"),
            "Check the folder status before retrying.",
            Some(task_button(CHECK, w!("Check status"))),
        ),
    };
    let chosen = task_dialog(window, TITLE, heading, content, button.as_slice(), true)?;
    Ok(match chosen {
        IMPORT => Action::Import,
        CHECK => Action::Check,
        CHOOSE_PACKAGE => Action::ChoosePackage,
        _ => Action::Close,
    })
}
