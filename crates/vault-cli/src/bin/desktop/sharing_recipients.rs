//! Account selection for More → Sharing.

use std::{
    cell::RefCell,
    ptr::null_mut,
    sync::mpsc::{self, Receiver},
    thread,
    time::{Duration, Instant},
};

use vault_protocol::{
    RequestId, ResourceId, VaultId,
    broker::{
        Refusal,
        catalog::Page,
        share_recipients::{HostedConnections, Kind, Request},
    },
    windows::{request_machine_hosted_connections, request_machine_share_recipients},
};
use windows_sys::{
    Win32::{
        Foundation::{HWND, LPARAM, WPARAM},
        UI::{
            Controls::{
                TASKDIALOGCONFIG, TDCBF_CANCEL_BUTTON, TDF_CALLBACK_TIMER, TDM_CLICK_BUTTON,
                TDN_TIMER, TaskDialogIndirect,
            },
            WindowsAndMessaging::{IDCANCEL, SendMessageW},
        },
    },
    core::{HRESULT, w},
};

use super::super::dialogs::{choose_option, task_button, task_dialog};

pub(super) fn choose(
    window: HWND,
    vault: VaultId,
    resource: ResourceId,
    hosted: bool,
) -> Result<Option<[u8; 16]>, &'static str> {
    let mut request = Request {
        vault,
        resource,
        kind: if hosted { Kind::Hosted } else { Kind::Local },
        after: None,
    };
    loop {
        let Some(page) =
            wait_for_lookup(window, w!("Checking recipient accounts…"), move |cancel| {
                request_page(request, cancel)
            })?
        else {
            return Ok(None);
        };
        if page.entries.is_empty() {
            return Err(
                "No recipient with a security key set up could be confirmed for this file.",
            );
        }
        let mut captions: Vec<_> = page
            .entries
            .iter()
            .map(|entry| entry.label.clone())
            .collect();
        if page.more {
            captions.push("Show more recipients…".into());
        }
        match choose_option(
            window,
            w!("Select the recipient"),
            w!("Accounts with a security key set up for this vault."),
            &captions,
            None,
        )? {
            Some(index) if index == page.entries.len() && page.more => {
                request.after = page.entries.last().map(|entry| entry.id);
            }
            Some(index) => return Ok(page.entries.get(index).map(|entry| entry.id)),
            None => return Ok(None),
        }
    }
}

pub(super) fn show_hosted_connections(
    window: HWND,
    vault: VaultId,
    resource: ResourceId,
) -> Result<(), &'static str> {
    const REFRESH: i32 = 3000;
    loop {
        let Some(counts) = wait_for_lookup(window, w!("Checking live hosting…"), move |_| {
            let request = HostedConnections { vault, resource };
            match request_machine_hosted_connections(
                request_id()?,
                request,
                Instant::now() + Duration::from_secs(2),
            ) {
                Ok(Ok(counts)) => Ok(counts),
                Ok(Err(Refusal::Denied)) => Err("The service denied hosting status for this file."),
                _ => Err("The service could not confirm live hosting status."),
            }
        })?
        else {
            return Ok(());
        };
        let counts = format!("Viewing · {}\nEditing · {}", counts.viewing, counts.editing);
        let action = task_dialog(
            window,
            w!("Mexasafe · Sharing"),
            w!("Live hosting sessions for the selected file"),
            &counts,
            &[task_button(REFRESH, w!("Refresh"))],
            false,
        )?;
        if action != REFRESH {
            return Ok(());
        }
    }
}

pub(super) type LookupResult<T> = Result<T, &'static str>;

struct LookupDialog<T> {
    receive: Receiver<LookupResult<T>>,
    result: RefCell<Option<LookupResult<T>>>,
}

pub(super) fn wait_for_lookup<T: Send + 'static>(
    window: HWND,
    heading: *const u16,
    read: impl FnOnce(Receiver<()>) -> LookupResult<T> + Send + 'static,
) -> LookupResult<Option<T>> {
    let (send, receive) = mpsc::sync_channel(1);
    let (cancel, canceled) = mpsc::channel::<()>();
    thread::Builder::new()
        .name("mexasafe-sharing-lookup".into())
        .spawn(move || {
            let _ = send.send(read(canceled));
        })
        .map_err(|_| "Could not start the sharing lookup.")?;
    let lookup = LookupDialog {
        receive,
        result: RefCell::new(None),
    };
    let dialog = TASKDIALOGCONFIG {
        cbSize: size_of::<TASKDIALOGCONFIG>() as u32,
        hwndParent: window,
        dwFlags: TDF_CALLBACK_TIMER,
        dwCommonButtons: TDCBF_CANCEL_BUTTON,
        pszWindowTitle: w!("Mexasafe · Sharing"),
        pszMainInstruction: heading,
        pfCallback: Some(lookup_callback::<T>),
        lpCallbackData: std::ptr::from_ref(&lookup) as isize,
        ..Default::default()
    };
    // SAFETY: The synchronous dialog borrows lookup until it closes.
    let result = unsafe { TaskDialogIndirect(&dialog, null_mut(), null_mut(), null_mut()) };
    drop(cancel);
    if result < 0 {
        return Err("Could not display the sharing lookup.");
    }
    lookup.result.into_inner().transpose()
}

fn request_page(request: Request, canceled: Receiver<()>) -> LookupResult<Page> {
    let deadline = Instant::now() + Duration::from_secs(6);
    loop {
        match request_machine_share_recipients(
            request_id()?,
            request,
            deadline.min(Instant::now() + Duration::from_secs(1)),
        ) {
            Ok(Ok(page)) => return Ok(page),
            Ok(Err(Refusal::Denied)) => {
                return Err("The service denied recipient discovery for this file.");
            }
            Ok(Err(Refusal::Unavailable)) => {}
            Err(_) => {
                return Err("Could not confirm the recipient list with the installed service.");
            }
        }
        let interval = Duration::from_millis(200);
        if Instant::now() + interval >= deadline
            || canceled.recv_timeout(interval) != Err(mpsc::RecvTimeoutError::Timeout)
        {
            return Err("The service could not confirm recipient accounts.");
        }
    }
}

pub(super) fn request_id() -> Result<RequestId, &'static str> {
    let mut id = [0; 16];
    getrandom::fill(&mut id).map_err(|_| "Could not create the sharing request.")?;
    Ok(RequestId(id))
}

unsafe extern "system" fn lookup_callback<T>(
    window: HWND,
    notification: u32,
    _: WPARAM,
    _: LPARAM,
    data: isize,
) -> HRESULT {
    if notification as i32 == TDN_TIMER {
        // SAFETY: data is the live state borrowed by TaskDialogIndirect.
        let lookup = unsafe { &*(data as *const LookupDialog<T>) };
        if let Ok(result) = lookup.receive.try_recv() {
            lookup.result.replace(Some(result));
            // SAFETY: window is the active task dialog with an enabled Cancel button.
            unsafe { SendMessageW(window, TDM_CLICK_BUTTON as u32, IDCANCEL as usize, 0) };
        }
    }
    0
}
