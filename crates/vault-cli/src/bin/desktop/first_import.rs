//! Scope review and inputs for policy-configured first-file import.

use crate::window::home::tr;
use vault_protocol::{VaultId, broker::import::State};
use windows_sys::Win32::Foundation::HWND;

use super::dialogs::{
    OfflineFiles, enter_import_source, finish_collection_setup, select_import_source,
    select_offline, task_button, task_dialog,
};

fn title() -> *const u16 {
    localized_wide!("Mexasafe · File import", "Mexasafe · Importar archivo")
}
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
            localized_wide!("Create the Mexasafe folder", "Crear la carpeta de Mexasafe"),
            crate::window::home::tr(
                "Create an empty protected folder in File Explorer. Use the matching offline recovery package and unlock key to set it up.",
                "Crea una carpeta protegida vacía en el Explorador. Usa el paquete de recuperación sin conexión y la clave correspondiente.",
            ),
            vec![
                task_button(
                    CHOOSE_PACKAGE,
                    localized_wide!("Choose recovery package", "Elegir paquete de recuperación"),
                ),
                task_button(
                    LEGACY_IMPORT,
                    localized_wide!(
                        "Import the assigned first file instead",
                        "Importar el primer archivo asignado"
                    ),
                ),
            ],
        ),
        State::RetryRequired => (
            localized_wide!(
                "Resume Mexasafe folder setup",
                "Reanudar la configuración de la carpeta"
            ),
            crate::window::home::tr(
                "Choose the same offline recovery package and unlock key to finish setup.",
                "Elige el mismo paquete de recuperación y su clave para terminar.",
            ),
            vec![task_button(
                CHOOSE_PACKAGE,
                localized_wide!("Choose recovery package", "Elegir paquete de recuperación"),
            )],
        ),
        State::Committed(_) => (
            localized_wide!(
                "Mexasafe folder is ready",
                "La carpeta de Mexasafe está lista"
            ),
            crate::window::home::tr(
                "Open Mexasafe in File Explorer. Unlock the folder to add files.",
                "Abre Mexasafe en el Explorador y desbloquea la carpeta para agregar archivos.",
            ),
            vec![task_button(
                OPEN_EXPLORER,
                localized_wide!("Open in File Explorer", "Abrir en el Explorador"),
            )],
        ),
        State::RecoveryMaterialRejected => (
            localized_wide!(
                "Recovery package could not be verified",
                "No se pudo verificar el paquete de recuperación"
            ),
            crate::window::home::tr(
                "Choose the matching offline recovery package and its separate unlock key.",
                "Elige el paquete de recuperación correspondiente y la clave por separado.",
            ),
            vec![task_button(
                CHOOSE_PACKAGE,
                localized_wide!("Choose another package", "Elegir otro paquete"),
            )],
        ),
        State::FolderCapacityBlocked(reason) => (
            localized_wide!(
                "Mexasafe folder setup needs storage",
                "Falta espacio para configurar la carpeta"
            ),
            vault_cli::setup_requests::folder_capacity_message(reason),
            vec![task_button(
                CHECK,
                localized_wide!("Check setup status", "Consultar configuración"),
            )],
        ),
        State::Declined => (
            localized_wide!(
                "Mexasafe folder setup was declined",
                "Se rechazó la configuración de la carpeta"
            ),
            "",
            Vec::new(),
        ),
        _ => (
            localized_wide!(
                "Mexasafe folder setup is unconfirmed",
                "Configuración de carpeta sin confirmar"
            ),
            crate::window::home::tr(
                "Check the setup status before retrying.",
                "Consulta el estado de la configuración antes de reintentar.",
            ),
            vec![task_button(
                CHECK,
                localized_wide!("Check setup status", "Consultar configuración"),
            )],
        ),
    };
    let choice = task_dialog(
        window,
        localized_wide!("Mexasafe · Folder setup", "Mexasafe · Configurar carpeta"),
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
        title(),
        localized_wide!("Import an existing file", "Importar un archivo existente"),
        tr(
            "Select the original file approved for this folder. The original stays outside vault protection.",
            "Elige el archivo original autorizado para esta carpeta. El original queda fuera de la protección de la bóveda.",
        ),
        &[
            task_button(
                BROWSE_SOURCE,
                localized_wide!("Browse files", "Buscar archivos"),
            ),
            task_button(
                ENTER_SOURCE,
                localized_wide!("Enter file path", "Escribir ruta"),
            ),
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
    let content = localized_format!(
        "Source file\n{source}\n\nVault {:032x}\nCollection {:032x}\n\nThe encrypted import leaves the original file in place.",
        "Archivo de origen\n{source}\n\nBóveda {:032x}\nColección {:032x}\n\nLa importación cifrada deja el archivo original en su lugar.",
        u128::from_be_bytes(scope.vault.0),
        u128::from_be_bytes(scope.collection)
    );
    let result = task_dialog(
        window,
        title(),
        localized_wide!("Review file import", "Revisar importación"),
        &content,
        &[task_button(
            IMPORT,
            localized_wide!("Choose recovery package", "Elegir paquete de recuperación"),
        )],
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
            localized_wide!(
                "Import the folder's first file",
                "Importar el primer archivo de la carpeta"
            ),
            tr(
                "Select the original file configured for this folder. The service checks it against the approved import policy.",
                "Elige el archivo original configurado para esta carpeta. El servicio comprobará si la política autoriza su importación.",
            ),
            Some(task_button(
                IMPORT,
                localized_wide!("Select source file", "Seleccionar original"),
            )),
        ),
        State::RetryRequired => (
            localized_wide!("Import needs to resume", "Importación incompleta"),
            tr(
                "The service found an incomplete import. Use the same source file and offline material.",
                "Se encontró una importación incompleta. Usa el mismo archivo de origen y los mismos materiales de recuperación.",
            ),
            Some(task_button(
                IMPORT,
                localized_wide!("Resume import", "Reanudar importación"),
            )),
        ),
        State::Declined => (
            localized_wide!("File import declined", "Importación rechazada"),
            tr(
                "The original file remains in place.",
                "El archivo original sigue en su lugar.",
            ),
            None,
        ),
        State::RecoveryMaterialRejected => (
            localized_wide!(
                "Recovery package could not be verified",
                "No se pudo verificar el paquete de recuperación"
            ),
            tr(
                "Choose the matching offline package and its separate unlock key. This attempt stopped before file import.",
                "Elige el paquete correspondiente y la clave de desbloqueo guardada por separado. El proceso se detuvo antes de importar el archivo.",
            ),
            Some(task_button(
                CHOOSE_PACKAGE,
                localized_wide!("Choose another package", "Elegir otro paquete"),
            )),
        ),
        State::Failed => (
            localized_wide!("File import failed", "Error de importación"),
            tr(
                "The original file remains in place. Check the folder status before retrying.",
                "El original sigue en su lugar. Revisa el estado de la carpeta antes de reintentar.",
            ),
            Some(task_button(
                CHECK,
                localized_wide!("Check status", "Consultar estado"),
            )),
        ),
        _ => (
            localized_wide!(
                "File import result unconfirmed",
                "Importación sin confirmar"
            ),
            tr(
                "Check the folder status before retrying.",
                "Revisa el estado de la carpeta antes de reintentar.",
            ),
            Some(task_button(
                CHECK,
                localized_wide!("Check status", "Consultar estado"),
            )),
        ),
    };
    let chosen = task_dialog(window, title(), heading, content, button.as_slice(), true)?;
    Ok(match chosen {
        IMPORT => Action::Import,
        CHECK => Action::Check,
        CHOOSE_PACKAGE => Action::ChoosePackage,
        _ => Action::Close,
    })
}
