//! Control hosting for all sharing-enabled protected folders in the selected vault.

use std::{
    sync::mpsc::TryRecvError,
    time::{Duration, Instant},
};

use vault_protocol::{
    VaultId,
    broker::{
        Refusal,
        protected_hosting::{Action, Request, Status},
        protected_policy,
    },
    windows::{request_machine_protected_hosting, request_machine_protected_policy},
};
use windows_sys::{Win32::Foundation::HWND, core::w};

use super::{
    super::dialogs::{choose_option, task_button, task_dialog},
    recipients::{request_id, wait_for_lookup},
};

const START: i32 = 3001;
const STOP: i32 = 3002;
const REFRESH: i32 = 3003;
const UNLOCK_FOLDER: i32 = 3004;

pub(super) fn show(window: HWND, vault: VaultId) -> Result<Option<[u8; 16]>, &'static str> {
    let mut action = Action::Status;
    loop {
        let Some(state) = wait_for_lookup(
            window,
            w!("Checking protected folder hosting…"),
            move |_| {
                let request = Request { vault, action };
                match request_machine_protected_hosting(
                    request_id()?,
                    request,
                    Instant::now() + Duration::from_secs(2),
                ) {
                    Ok(Ok(state)) => Ok(state),
                    Ok(Err(Refusal::Denied)) => {
                        Err("The service denied protected folder hosting for this vault.")
                    }
                    Ok(Err(Refusal::Unavailable)) if action == Action::Start => Err(
                        "Hosting could not start. Unlock a sharing-enabled protected folder and try again.",
                    ),
                    _ => Err("The service could not confirm protected folder hosting."),
                }
            },
        )?
        else {
            return Ok(None);
        };
        let (message, button) = match state {
            Status::Stopped => (
                "Hosting is stopped.".to_owned(),
                task_button(START, w!("Start hosting unlocked protected folders")),
            ),
            Status::Serving { folders: 1 } => (
                "Hosting 1 protected folder in this sign-in.".into(),
                task_button(STOP, w!("Stop hosting")),
            ),
            Status::Serving { folders } => (
                format!("Hosting {folders} protected folders in this sign-in."),
                task_button(STOP, w!("Stop hosting")),
            ),
        };
        action = match task_dialog(
            window,
            w!("Mexasafe · Sharing"),
            w!("Protected folder hosting"),
            &message,
            &[
                button,
                task_button(UNLOCK_FOLDER, w!("Unlock a protected folder…")),
                task_button(REFRESH, w!("Refresh")),
            ],
            false,
        )? {
            START => Action::Start,
            STOP => Action::Stop,
            REFRESH => Action::Status,
            UNLOCK_FOLDER => match choose_folder(window, vault)? {
                Some(collection) => return Ok(Some(collection)),
                None => Action::Status,
            },
            _ => return Ok(None),
        };
    }
}

fn choose_folder(window: HWND, vault: VaultId) -> Result<Option<[u8; 16]>, &'static str> {
    let Some(folders) = wait_for_lookup(
        window,
        w!("Reading your protected folders…"),
        move |cancel| {
            let deadline = Instant::now() + Duration::from_secs(8);
            list_folders(|index| {
                if matches!(cancel.try_recv(), Err(TryRecvError::Disconnected)) {
                    return Ok(None);
                }
                match request_machine_protected_policy(
                    request_id()?,
                    protected_policy::Request { vault, index },
                    deadline,
                ) {
                    Ok(Ok(row)) => Ok(row),
                    Ok(Err(Refusal::Denied)) => {
                        Err("The service denied access to this folder list.")
                    }
                    _ => Err("The service could not confirm your protected folders."),
                }
            })
        },
    )?
    else {
        return Ok(None);
    };
    if folders.is_empty() {
        return Err("The service returned no protected folders for this vault.");
    }
    let labels: Vec<_> = folders.iter().map(|(_, path)| path.clone()).collect();
    let choice = choose_option(
        window,
        w!("Unlock a protected folder"),
        w!("Choose an assigned folder. Hosting uses folders configured for sharing."),
        &labels,
        None,
    )?;
    Ok(choice.and_then(|index| folders.get(index).map(|(collection, _)| *collection)))
}

fn list_folders(
    mut read: impl FnMut(u32) -> Result<Option<protected_policy::Row>, &'static str>,
) -> Result<Vec<([u8; 16], String)>, &'static str> {
    let mut folders = Vec::new();
    for index in 0..=u32::MAX {
        match read(index)? {
            Some(protected_policy::Row::Folder { collection, path }) => {
                folders.push((collection, path));
            }
            Some(protected_policy::Row::Program { .. } | protected_policy::Row::Features(_)) => {}
            None => return Ok(folders),
        }
    }
    Err("The service returned an incomplete folder list.")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn folder_choices_keep_the_collection_for_each_displayed_path() {
        let rows = [
            protected_policy::Row::Folder {
                collection: [1; 16],
                path: "First".into(),
            },
            protected_policy::Row::Program {
                path: "Editor".into(),
                signer: [3; 32],
            },
            protected_policy::Row::Folder {
                collection: [2; 16],
                path: "Second".into(),
            },
        ];
        let mut rows = rows.into_iter();
        assert_eq!(
            list_folders(|_| Ok(rows.next())).unwrap(),
            vec![([1; 16], "First".into()), ([2; 16], "Second".into())]
        );
    }

    #[test]
    fn an_interrupted_policy_read_discards_partial_choices() {
        assert_eq!(
            list_folders(|index| {
                if index == 0 {
                    Ok(Some(protected_policy::Row::Folder {
                        collection: [1; 16],
                        path: "First".into(),
                    }))
                } else {
                    Err("The service denied access to this folder list.")
                }
            }),
            Err("The service denied access to this folder list.")
        );
    }
}
