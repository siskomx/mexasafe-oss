//! Initial hardware-key enrollment controls for the ordinary desktop.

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
use windows_sys::{
    Win32::{
        Foundation::{HWND, LPARAM, WPARAM},
        UI::{
            Controls::{
                TASKDIALOG_BUTTON, TASKDIALOGCONFIG, TDCBF_CANCEL_BUTTON, TDE_CONTENT,
                TDF_ALLOW_DIALOG_CANCELLATION, TDF_CALLBACK_TIMER, TDF_POSITION_RELATIVE_TO_WINDOW,
                TDF_USE_COMMAND_LINKS, TDM_SET_ELEMENT_TEXT, TDN_TIMER, TaskDialogIndirect,
            },
            WindowsAndMessaging::{IDCANCEL, SendMessageW},
        },
    },
    core::w,
};

use super::dialogs::{
    IdentifierPrompt, action_cards, choose_option, enter_identifier, enter_key_instance,
    task_button, task_dialog,
};
use super::recovery;

#[path = "enrollment/devices.rs"]
mod devices;
pub(super) use devices::ConnectedKey;

pub(super) const ASSOCIATION_NEEDED: &str =
    "Plug in your security key, choose Use the connected key in Security keys, then try again.";

pub(super) fn key_removed_message(state: OpenState) -> &'static str {
    if state == OpenState::KeyRemovedWithUnsavedChanges {
        "Security key removed. Edits after the last save or checkpoint were discarded. Reconnect and verify to continue."
    } else {
        "Security key removed. Reconnect and verify to request access again."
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
            w!("Reconnect your security key"),
            "Plug in your security key and choose Use the connected key in Security keys to keep opening this folder.",
        ),
        OpenState::KeyRemovedWithUnsavedChanges => (
            w!("Security key removed"),
            "The session ended. Edits after the last save or checkpoint were discarded. Reconnect your security key before continuing.",
        ),
        _ => (
            w!("Security key removed"),
            "The session ended. Reconnect your security key to request access again.",
        ),
    };
    action_cards(
        window,
        TITLE,
        heading,
        content,
        &[
            task_button(RECONNECT, w!("Reconnect and verify\nChoose your security key.")),
            task_button(ASSOCIATE_ASSISTED, w!("Reconnect with administrator assistance\nLet the installed USB helper connect your security key.")),
        ],
    )
    .map(|choice| match choice {
        RECONNECT => Some(Reconnect::Direct),
        ASSOCIATE_ASSISTED => Some(Reconnect::Assisted),
        _ => None,
    })
}

const TITLE: *const u16 = w!("Mexasafe · Security keys");
const ENROLL: i32 = 1320;
const CHECK: i32 = 1321;
const RECOVER: i32 = 1322;
const CHECK_RECOVERY: i32 = 1323;
const ASSOCIATE: i32 = 1324;
const ASSOCIATE_ASSISTED: i32 = 1326;

pub(super) enum Action {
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
    let buttons = [
        task_button(
            ENROLL,
            w!("Set up a security key\nRegister a key for this vault."),
        ),
        task_button(
            ASSOCIATE,
            w!("Use the connected key\nLet Mexasafe lock the vault when this key is removed."),
        ),
        task_button(
            ASSOCIATE_ASSISTED,
            w!(
                "Use the connected key with administrator help\nFor keys that need an administrator's approval."
            ),
        ),
        task_button(
            CHECK,
            w!("Check key setup status\nEnter the request number from an earlier setup."),
        ),
        task_button(
            RECOVER,
            w!("Replace a lost security key\nUse your recovery package to set up a new key."),
        ),
        task_button(
            CHECK_RECOVERY,
            w!(
                "Check key replacement status\nSee how a key replacement is going, or continue one that stopped."
            ),
        ),
    ];
    let selection = match vault {
        Some(vault) => choose_with_monitoring(window, vault, monitoring, &buttons)?,
        None => task_dialog(
            window,
            TITLE,
            w!("My security keys"),
            "Choose a vault to see the status of your security key.",
            &buttons,
            false,
        )?,
    };
    match selection {
        ENROLL => {
            let vault = vault.ok_or("Choose a vault before setting up a key.")?;
            Ok(Some(Action::Enroll(vault)))
        }
        ASSOCIATE | ASSOCIATE_ASSISTED => {
            let vault = vault.ok_or("Choose a vault before associating your key.")?;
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

fn monitoring_text(monitoring: Result<bool, &'static str>) -> &'static str {
    match monitoring {
        Ok(true) => "Your security key is connected. Removing it locks the vault.",
        Ok(false) => {
            "Your security key is not connected. Plug it in and choose Use the connected key."
        }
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
    let initial = monitoring.map_or("Checking your security key…", monitoring_text);
    if thread::Builder::new()
        .name("mexasafe-key-monitor-view".into())
        .spawn(move || {
            while stopped.recv_timeout(Duration::from_secs(1)) == Err(RecvTimeoutError::Timeout) {
                let _ = send.try_send(association_requests::monitoring(vault));
            }
        })
        .is_err()
    {
        return task_dialog(
            window,
            TITLE,
            w!("My security keys"),
            initial,
            buttons,
            false,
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
        pszWindowTitle: TITLE,
        pszMainInstruction: w!("My security keys"),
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
        return Err("Could not display the security keys dialog.");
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
        Ok(devices) if devices.is_empty() => {
            Some("Connect your external security key and scan again.")
        }
        Err(reason) => Some(*reason),
        _ => None,
    };
    if let Some(message) = message {
        return match task_dialog(
            window,
            TITLE,
            w!("Choose a connected security key"),
            message,
            &[
                task_button(RESCAN, w!("Scan again")),
                task_button(MANUAL, w!("Enter device path")),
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
            captions.push("More connected keys".into());
        }
        captions.push("Scan again".into());
        captions.push("Enter device path".into());
        let Some(selected) = choose_option(
            window,
            w!("Choose a connected security key"),
            w!("Select your security key. If unsure, unplug other keys and scan again."),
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
            w!("Security key set up"),
            "Keep the same key plugged in and choose Use the connected key, so Mexasafe can lock the vault when the key is removed.".to_owned(),
            vec![
                task_button(ASSOCIATE, w!("Use the connected key")),
                task_button(ASSOCIATE_ASSISTED, w!("Use the connected key with administrator help")),
            ],
        ),
        State::ReadyToAssociate(record) => (
            w!("Security key set up"),
            format!(
                "Choose the vault for this key, then choose Use the connected key under Security keys.

Key ID {:032x}",
                u128::from_be_bytes(record),
            ),
            vec![],
        ),
        State::Committed(record) => (
            w!("Security key set up"),
            format!(
                "Ask your vault administrator to approve this key before you use it to open protected files.

Key ID {:032x}",
                u128::from_be_bytes(record),
            ),
            vec![],
        ),
        State::Failed => (
            w!("Key setup ended"),
            "Key setup failed or was canceled. Check the hardware prompt and try again when ready.".into(),
            vec![],
        ),
        State::Pending(_) => (
            w!("Waiting for hardware verification"),
            format!("Follow the Windows prompts.

Setup request number {ticket:032x}"),
            vec![task_button(CHECK, w!("Check status"))],
        ),
        State::Unconfirmed => (
            w!("Key setup result unconfirmed"),
            format!("Check the original request before trying again.

Setup request number {ticket:032x}"),
            vec![task_button(CHECK, w!("Check status"))],
        ),
    };
    let selection = task_dialog(window, TITLE, heading, &content, &buttons, true)?;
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
