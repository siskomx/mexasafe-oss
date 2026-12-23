//! Initial hardware-key enrollment controls for the ordinary desktop.

use crate::window::home::tr;
use std::{
    cell::Cell,
    mem::size_of,
    ptr::null_mut,
    sync::mpsc::{self, Receiver, RecvTimeoutError},
    thread,
    time::Duration,
};

use vault_cli::{association_requests, enrollment_requests::Receipt};
use vault_protocol::{
    RequestId, VaultId,
    broker::{OpenState, enrollment::State},
};
use windows_sys::Win32::{
    Foundation::{HWND, LPARAM, WPARAM},
    UI::{
        Controls::{
            TASKDIALOG_BUTTON, TASKDIALOGCONFIG, TDCBF_CANCEL_BUTTON, TDE_CONTENT,
            TDF_ALLOW_DIALOG_CANCELLATION, TDF_CALLBACK_TIMER, TDF_POSITION_RELATIVE_TO_WINDOW,
            TDF_USE_COMMAND_LINKS, TDM_SET_ELEMENT_TEXT, TDN_TIMER, TaskDialogIndirect,
        },
        WindowsAndMessaging::{IDCANCEL, SendMessageW},
    },
};

use super::dialogs::{
    IdentifierPrompt, action_cards, choose_option, enter_identifier, enter_key_instance,
    task_button, task_dialog,
};
use super::recovery;

#[path = "enrollment/devices.rs"]
mod devices;
pub(super) use devices::ConnectedKey;

pub(super) fn association_needed() -> &'static str {
    tr(
        "Plug in your security key, choose Use the connected key in Security keys, then try again.",
        "Conecta la llave, elige Usar la llave conectada en Llaves de seguridad y vuelve a intentarlo.",
    )
}

pub(super) fn key_removed_message(state: OpenState) -> &'static str {
    if state == OpenState::KeyRemovedWithUnsavedChanges {
        tr(
            "Security key removed. Edits after the last save or checkpoint were discarded. Reconnect and verify to continue.",
            "Llave retirada. Se descartaron los cambios posteriores al último guardado o punto de control. Vuelve a conectar la llave y verifica tu identidad para continuar.",
        )
    } else {
        tr(
            "Security key removed. Reconnect and verify to request access again.",
            "Llave retirada. Vuelve a conectarla y verifica tu identidad para solicitar acceso de nuevo.",
        )
    }
}

#[cfg(test)]
#[test]
fn removed_key_distinguishes_lost_edits_in_both_languages() {
    for (spanish, warning) in [(false, "discarded"), (true, "descartaron")] {
        crate::window::home::in_language(spanish, || {
            assert!(key_removed_message(OpenState::KeyRemovedWithUnsavedChanges).contains(warning));
            assert!(!key_removed_message(OpenState::KeyRemoved).contains(warning));
            assert_eq!(association_needed().contains("Conecta"), spanish);
        });
    }
}

pub(super) enum Reconnect {
    Direct,
    Assisted,
}

pub(super) fn reconnect_for_access(
    window: HWND,
    state: OpenState,
) -> Result<Option<Reconnect>, &'static str> {
    const RECONNECT: i32 = 1325;
    let (heading, content) = match state {
        OpenState::KeyMonitoringNeeded => (
            localized_wide!(
                "Reconnect your security key",
                "Vuelve a conectar tu llave de seguridad"
            ),
            tr(
                "Plug in your security key and choose Use the connected key in Security keys to keep opening this folder.",
                "Conecta la llave y elige Usar la llave conectada en Llaves de seguridad para volver a abrir esta carpeta.",
            ),
        ),
        OpenState::KeyRemovedWithUnsavedChanges => (
            localized_wide!("Security key removed", "Llave de seguridad retirada"),
            tr(
                "The session ended. Edits after the last save or checkpoint were discarded. Reconnect your security key before continuing.",
                "La sesión terminó. Se descartaron los cambios posteriores al último guardado o punto de control. Vuelve a conectar la llave para continuar.",
            ),
        ),
        _ => (
            localized_wide!("Security key removed", "Llave de seguridad retirada"),
            tr(
                "The session ended. Reconnect your security key to request access again.",
                "La sesión terminó. Vuelve a conectar la llave para solicitar acceso de nuevo.",
            ),
        ),
    };
    action_cards(
        window,
        title(),
        heading,
        content,
        &[
            task_button(RECONNECT, localized_wide!("Reconnect and verify\nChoose your security key.", "Volver a conectar y verificar\nElige tu llave de seguridad.")),
            task_button(ASSOCIATE_ASSISTED, localized_wide!("Reconnect with administrator assistance\nLet the installed USB helper connect your security key.", "Volver a conectar con ayuda del administrador\nPermite que el asistente USB instalado conecte tu llave.")),
        ],
    )
    .map(|choice| match choice {
        RECONNECT => Some(Reconnect::Direct),
        ASSOCIATE_ASSISTED => Some(Reconnect::Assisted),
        _ => None,
    })
}

fn title() -> *const u16 {
    localized_wide!("Mexasafe · Security keys", "Mexasafe · Llaves de seguridad")
}
const CHOOSE_VAULT: i32 = 1319;
const ENROLL: i32 = 1320;
const CHECK: i32 = 1321;
const RECOVER: i32 = 1322;
const CHECK_RECOVERY: i32 = 1323;
const ASSOCIATE: i32 = 1324;
const ASSOCIATE_ASSISTED: i32 = 1326;

pub(super) enum Action {
    ChooseVault,
    Enroll(VaultId),
    SelectDevice {
        vault: VaultId,
        assisted: bool,
    },
    Check {
        ticket: RequestId,
        vault: Option<VaultId>,
    },
    Recovery(recovery::Action),
}

pub(super) fn choose(
    window: HWND,
    vault: Option<VaultId>,
    monitoring: Option<Result<bool, &'static str>>,
) -> Result<Option<Action>, &'static str> {
    let check_setup = || {
        task_button(
            CHECK,
            localized_wide!(
                "Check key setup status\nEnter the request number from an earlier setup.",
                "Consultar el registro de la llave\nIngresa el número de una solicitud anterior."
            ),
        )
    };
    let buttons = [
        task_button(
            ENROLL,
            localized_wide!(
                "Set up a security key\nRegister a key for this vault.",
                "Configurar una llave de seguridad\nRegistra una llave para esta bóveda."
            ),
        ),
        task_button(
            ASSOCIATE_ASSISTED,
            localized_wide!(
                "Use the connected key\nLet Mexasafe lock the vault when this key is removed. Windows asks for administrator approval.",
                "Usar la llave conectada\nPermite que Mexasafe bloquee la bóveda al retirar esta llave. Windows pide aprobación de administrador."
            ),
        ),
        task_button(
            ASSOCIATE,
            localized_wide!(
                "Use the connected key without administrator approval\nOnly for keys that Windows lets Mexasafe open directly.",
                "Usar la llave sin aprobación de administrador\nSolo para llaves que Windows permite abrir directamente."
            ),
        ),
        check_setup(),
        task_button(
            RECOVER,
            localized_wide!(
                "Replace a lost security key\nUse your recovery package to set up a new key.",
                "Reemplazar una llave perdida\nUsa tu paquete de recuperación para registrar una llave nueva."
            ),
        ),
        task_button(
            CHECK_RECOVERY,
            localized_wide!(
                "Check key replacement status\nSee how a key replacement is going, or continue one that stopped.",
                "Consultar el reemplazo de llave\nRevisa el avance o continúa un reemplazo interrumpido."
            ),
        ),
    ];
    let selection = match vault {
        Some(vault) => choose_with_monitoring(window, vault, monitoring, &buttons)?,
        // Only a receipt lookup is independent of the vault. Route other
        // operations through the service's assigned-vault chooser first.
        None => action_cards(
            window,
            title(),
            localized_wide!("My security keys", "Mis llaves de seguridad"),
            tr(
                "Select a vault to manage your keys, or check an earlier request.",
                "Elige una bóveda para administrar tus llaves o consulta una solicitud anterior.",
            ),
            &[
                task_button(
                    CHOOSE_VAULT,
                    localized_wide!(
                        "Choose vault\nSet up, connect or replace a security key.",
                        "Elegir bóveda\nConfigura, conecta o reemplaza una llave de seguridad."
                    ),
                ),
                check_setup(),
            ],
        )?,
    };
    match selection {
        CHOOSE_VAULT if vault.is_none() => Ok(Some(Action::ChooseVault)),
        ENROLL => {
            let vault = vault.ok_or(crate::window::home::tr(
                "Choose a vault before setting up a key.",
                "Elige una bóveda antes de registrar una llave.",
            ))?;
            Ok(Some(Action::Enroll(vault)))
        }
        ASSOCIATE | ASSOCIATE_ASSISTED => {
            let vault = vault.ok_or(crate::window::home::tr(
                "Choose a vault before associating your key.",
                "Elige una bóveda antes de vincular tu llave.",
            ))?;
            Ok(Some(Action::SelectDevice {
                vault,
                assisted: selection == ASSOCIATE_ASSISTED,
            }))
        }
        CHECK => Ok(
            enter_identifier(window, IdentifierPrompt::EnrollmentReceipt)?.map(|ticket| {
                Action::Check {
                    ticket: RequestId(ticket),
                    vault: None,
                }
            }),
        ),
        RECOVER | CHECK_RECOVERY => {
            Ok(recovery::prepare(window, vault, selection == RECOVER)?.map(Action::Recovery))
        }
        _ => Ok(None),
    }
}

#[cfg(test)]
#[test]
#[ignore = "interactive Windows Spanish security-key chooser before selecting a vault"]
fn unselected_key_chooser_fixture() {
    crate::window::home::in_language(true, || {
        assert!(matches!(
            choose(null_mut(), None, None),
            Ok(Some(Action::ChooseVault))
        ));
    });
}

fn monitoring_text(monitoring: Result<bool, &'static str>) -> &'static str {
    match monitoring {
        Ok(true) => crate::window::home::tr(
            "Your security key is connected. Removing it locks the vault.",
            "Tu llave está conectada. Retirarla bloquea la bóveda.",
        ),
        Ok(false) => crate::window::home::tr(
            "Your security key is not connected. Plug it in and choose Use the connected key.",
            "Conecta tu llave y elige Usar la llave conectada.",
        ),
        Err(reason) => reason,
    }
}

struct MonitoringDialog {
    updates: Receiver<Result<bool, &'static str>>,
    displayed: Cell<&'static str>,
}

fn choose_with_monitoring(
    window: HWND,
    vault: VaultId,
    monitoring: Option<Result<bool, &'static str>>,
    buttons: &[TASKDIALOG_BUTTON],
) -> Result<i32, &'static str> {
    let (stop, stopped) = mpsc::channel::<()>();
    let (send, updates) = mpsc::sync_channel(1);
    let initial = monitoring.map_or(
        crate::window::home::tr("Checking your security key…", "Verificando tu llave…"),
        monitoring_text,
    );
    if thread::Builder::new()
        .name("mexasafe-key-monitor-view".into())
        .spawn(move || {
            while stopped.recv_timeout(Duration::from_secs(1)) == Err(RecvTimeoutError::Timeout) {
                let _ = send.try_send(association_requests::monitoring(vault));
            }
        })
        .is_err()
    {
        return action_cards(
            window,
            title(),
            localized_wide!("My security keys", "Mis llaves de seguridad"),
            initial,
            buttons,
        );
    }
    let state = MonitoringDialog {
        updates,
        displayed: Cell::new(initial),
    };
    let content: Vec<_> = initial.encode_utf16().chain([0]).collect();
    let dialog = TASKDIALOGCONFIG {
        cbSize: size_of::<TASKDIALOGCONFIG>() as u32,
        hwndParent: window,
        dwFlags: TDF_ALLOW_DIALOG_CANCELLATION
            | TDF_CALLBACK_TIMER
            | TDF_USE_COMMAND_LINKS
            | TDF_POSITION_RELATIVE_TO_WINDOW,
        dwCommonButtons: TDCBF_CANCEL_BUTTON,
        pszWindowTitle: title(),
        pszMainInstruction: localized_wide!("My security keys", "Mis llaves de seguridad"),
        pszContent: content.as_ptr(),
        cButtons: buttons.len() as u32,
        pButtons: buttons.as_ptr(),
        nDefaultButton: IDCANCEL,
        cxWidth: 300,
        pfCallback: Some(monitoring_callback),
        lpCallbackData: std::ptr::from_ref(&state) as isize,
        ..Default::default()
    };
    let mut choice = 0;
    // SAFETY: The synchronous dialog borrows live stack state and UTF-16 buffers.
    let result = unsafe { TaskDialogIndirect(&dialog, &mut choice, null_mut(), null_mut()) };
    drop(stop);
    if result < 0 {
        return Err(tr(
            "Could not display the security keys dialog.",
            "No se pudo abrir la ventana de llaves de seguridad.",
        ));
    }
    Ok(choice)
}

unsafe extern "system" fn monitoring_callback(
    window: HWND,
    message: u32,
    _: WPARAM,
    _: LPARAM,
    context: isize,
) -> windows_sys::core::HRESULT {
    if message as i32 != TDN_TIMER {
        return 0;
    }
    // SAFETY: The context points to the state borrowed by the synchronous modal call.
    let state = unsafe { &*(context as *const MonitoringDialog) };
    if let Ok(result) = state.updates.try_recv() {
        let text = monitoring_text(result);
        if state.displayed.replace(text) != text {
            let text: Vec<_> = text.encode_utf16().chain([0]).collect();
            // SAFETY: The live dialog copies the terminated text during the synchronous message.
            unsafe {
                SendMessageW(
                    window,
                    TDM_SET_ELEMENT_TEXT as u32,
                    TDE_CONTENT as usize,
                    text.as_ptr() as isize,
                )
            };
        }
    }
    0
}

pub(super) fn list_devices(assisted: bool) -> Result<Vec<ConnectedKey>, &'static str> {
    devices::list(assisted)
}

pub(super) enum DeviceChoice {
    Rescan,
    Associate(String),
}

pub(super) fn choose_device(
    window: HWND,
    devices: Result<Vec<ConnectedKey>, &'static str>,
) -> Result<Option<DeviceChoice>, &'static str> {
    const PAGE: usize = 8;
    const MANUAL: i32 = 1325;
    const RESCAN: i32 = 1326;
    let message = match &devices {
        Ok(devices) if devices.is_empty() => Some(crate::window::home::tr(
            "Connect your external security key and scan again.",
            "Conecta tu llave externa y busca de nuevo.",
        )),
        Err(reason) => Some(match *reason {
            devices::UNAVAILABLE => tr(reason, "Windows no pudo mostrar las llaves conectadas."),
            devices::TOO_MANY => tr(
                reason,
                "Hay demasiadas llaves conectadas. Desconecta las que no uses y vuelve a intentarlo.",
            ),
            _ => *reason,
        }),
        _ => None,
    };
    if let Some(message) = message {
        return match task_dialog(
            window,
            title(),
            localized_wide!(
                "Choose a connected security key",
                "Elige una llave de seguridad conectada"
            ),
            message,
            &[
                task_button(RESCAN, localized_wide!("Scan again", "Buscar de nuevo")),
                task_button(
                    MANUAL,
                    localized_wide!("Enter device path", "Ingresar ruta del dispositivo"),
                ),
            ],
            true,
        )? {
            RESCAN => Ok(Some(DeviceChoice::Rescan)),
            MANUAL => Ok(enter_key_instance(window)?.map(DeviceChoice::Associate)),
            _ => Ok(None),
        };
    }
    let devices = devices?;
    let mut offset = 0;
    loop {
        let page = &devices[offset..(offset + PAGE).min(devices.len())];
        let mut captions: Vec<_> = page
            .iter()
            .map(|key| {
                let suffix = key.instance.rsplit('\\').next().unwrap_or(&key.instance);
                let tail = suffix
                    .char_indices()
                    .rev()
                    .nth(11)
                    .map_or(suffix, |(offset, _)| &suffix[offset..]);
                format!("{} · {}", key.label, tail)
            })
            .collect();
        let has_more = offset + page.len() < devices.len();
        if has_more {
            captions.push(
                crate::window::home::tr("More connected keys", "Más llaves conectadas").into(),
            );
        }
        captions.push(tr("Scan again", "Buscar de nuevo").into());
        captions.push(tr("Enter device path", "Ingresar ruta del dispositivo").into());
        let Some(selected) = choose_option(
            window,
            localized_wide!(
                "Choose a connected security key",
                "Elige una llave de seguridad conectada"
            ),
            localized_wide!(
                "Select your security key. If unsure, unplug other keys and scan again.",
                "Elige tu llave. Si tienes dudas, desconecta las demás y busca de nuevo."
            ),
            &captions,
            None,
        )?
        else {
            return Ok(None);
        };
        if let Some(key) = page.get(selected) {
            return Ok(Some(DeviceChoice::Associate(key.instance.clone())));
        }
        if has_more && selected == page.len() {
            offset += PAGE;
        } else if selected == page.len() + usize::from(has_more) {
            return Ok(Some(DeviceChoice::Rescan));
        } else {
            return Ok(enter_key_instance(window)?.map(DeviceChoice::Associate));
        }
    }
}

pub(super) fn show_receipt(
    window: HWND,
    receipt: &Receipt,
    vault: Option<VaultId>,
) -> Result<Option<Action>, &'static str> {
    let ticket = u128::from_be_bytes(receipt.ticket.0);
    let (heading, content, buttons) = match receipt.state {
        State::ReadyToAssociate(_) if vault.is_some() => (
            localized_wide!("Security key set up", "Llave de seguridad registrada"),
            crate::window::home::tr("Keep the same key plugged in and choose Use the connected key, so Mexasafe can lock the vault when the key is removed.", "Deja esta llave conectada y elige Usar la llave conectada para que Mexasafe bloquee la bóveda al retirarla.").to_owned(),
            vec![
                task_button(ASSOCIATE_ASSISTED, localized_wide!("Use the connected key", "Usar la llave conectada")),
                task_button(ASSOCIATE, localized_wide!("Use it without administrator approval", "Usarla sin aprobación de administrador")),
            ],
        ),
        State::ReadyToAssociate(record) => (
            localized_wide!("Security key set up", "Llave de seguridad registrada"),
            localized_format!(
                "Choose the vault for this key, then choose Use the connected key under Security keys.\n\nKey ID {:032x}",
                "Elige la bóveda para esta llave y luego Usar la llave conectada en Llaves de seguridad.\n\nID de llave {:032x}",
                u128::from_be_bytes(record),
            ),
            vec![],
        ),
        State::Committed(record) => (
            localized_wide!("Security key set up", "Llave de seguridad registrada"),
            localized_format!(
                "Ask your vault administrator to approve this key before you use it to open protected files.\n\nKey ID {:032x}",
                "Pide al administrador de la bóveda que apruebe esta llave antes de abrir archivos protegidos.\n\nID de llave {:032x}",
                u128::from_be_bytes(record),
            ),
            vec![],
        ),
        State::Failed => (
            localized_wide!("Key setup ended", "Finalizó el registro de la llave"),
            crate::window::home::tr("Key setup failed or was canceled. Try again when ready.\n\nIf it keeps failing, check your key model. Mexasafe's guided setup works only with the Security Key NFC by Yubico.", "El registro falló o se canceló. Vuelve a intentarlo.\n\nSi sigue fallando, revisa el modelo de tu llave. La configuración guiada solo funciona con la Security Key NFC de Yubico.").into(),
            vec![],
        ),
        State::Pending(_) => (
            localized_wide!("Waiting for hardware verification", "Esperando verificación de la llave"),
            localized_format!(
                "Follow the Windows prompts.\n\nSetup request number {ticket:032x}",
                "Sigue las instrucciones de Windows.\n\nNúmero de solicitud de registro {ticket:032x}"),
            vec![task_button(CHECK, localized_wide!("Check status", "Consultar estado"))],
        ),
        State::Unconfirmed => (
            localized_wide!("Key setup result unconfirmed", "Registro de llave sin confirmar"),
            localized_format!(
                "Check the original request before trying again.\n\nSetup request number {ticket:032x}",
                "Consulta la solicitud original antes de volver a intentarlo.\n\nNúmero de solicitud de registro {ticket:032x}"),
            vec![task_button(CHECK, localized_wide!("Check status", "Consultar estado"))],
        ),
    };
    let selection = task_dialog(window, title(), heading, &content, &buttons, true)?;
    Ok(match selection {
        ASSOCIATE | ASSOCIATE_ASSISTED => vault.map(|vault| Action::SelectDevice {
            vault,
            assisted: selection == ASSOCIATE_ASSISTED,
        }),
        CHECK => Some(Action::Check {
            ticket: receipt.ticket,
            vault,
        }),
        _ => None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "interactive Windows reconnect fixture"]
    fn reconnect_assisted_fixture() {
        assert!(matches!(
            reconnect_for_access(std::ptr::null_mut(), OpenState::KeyRemoved).unwrap(),
            Some(Reconnect::Assisted)
        ));
    }
}
