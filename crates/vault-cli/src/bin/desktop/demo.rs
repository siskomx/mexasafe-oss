//! In-memory sample files for the debug desktop walkthrough.

use super::*;

pub(super) const REVOCATION_DEMO_TIMER: usize = 1902;

struct Sample {
    name: String,
    text: String,
}

struct Demo {
    unlocked: bool,
    files: Vec<Sample>,
    saves: usize,
}

thread_local! {
    static DEMO: RefCell<Option<Demo>> = const { RefCell::new(None) };
}

pub(super) fn prepare() {
    DEMO.replace(Some(Demo {
        unlocked: true,
        files: vec![
            Sample {
                name: "Project notes.txt".into(),
                text: "Project notes\r\n\r\nReview the draft before Friday.".into(),
            },
            Sample {
                name: "Site checklist.txt".into(),
                text: "Site checklist\r\n\r\nConfirm the room and test the connection.".into(),
            },
        ],
        saves: 0,
    }));
}

pub(super) fn active() -> bool {
    DEMO.with_borrow(Option::is_some)
}

pub(super) fn initialize(window: HWND) {
    // SAFETY: These are the live demo window and its existing controls.
    unsafe {
        SetWindowTextW(window, w!("Mexasafe · Test drive"));
        for id in VAULT_OPTION_CONTROLS {
            EnableWindow(GetDlgItem(window, i32::from(id)), 0);
        }
        for id in [NEXT_BUTTON, CANCEL_BUTTON] {
            ShowWindow(GetDlgItem(window, i32::from(id)), SW_HIDE);
        }
    }
    set_label(
        window,
        VAULT_SUBTITLE,
        "Sample files only. Changes reset on exit.",
    );
    set_label(window, IMPORT_FILES, "Add sample");
    set_label(window, CHOOSE_VAULT, "Open demo vault");
    set_label(window, FILE_COLUMN, "Name");
    set_label(window, MANAGE_VAULT, "Approved apps…");
    show_files(window, Some(0));
    status(window, "Open a sample file to try viewing or editing.");
}

pub(super) fn command(window: HWND, id: u16, notification: u16) {
    if id == RESOURCE_LIST && notification == LBN_SELCHANGE as u16 {
        update_actions(window);
        return;
    }
    if notification != 0 {
        return;
    }
    match id {
        CHOOSE_VAULT => {
            // SAFETY: The transition timer belongs to the demo window.
            unsafe {
                KillTimer(window, REVOCATION_DEMO_TIMER);
            }
            appearance::update_revocation(window, None);
            DEMO.with_borrow_mut(|demo| demo.as_mut().unwrap().unlocked = true);
            show_files(window, Some(0));
            status(window, "Demo vault opened.");
        }
        BROWSE_BUTTON => show_files(window, selected(window)),
        VIEW_BUTTON | EDIT_BUTTON => open_file(window, id == EDIT_BUTTON),
        IMPORT_FILES => {
            let index = DEMO.with_borrow_mut(|demo| {
                let demo = demo.as_mut().unwrap();
                let index = demo.files.len();
                demo.files.push(Sample {
                    name: format!("Sample note {}.txt", index - 1),
                    text: "This sample was added in the Mexasafe test drive.".into(),
                });
                index
            });
            show_files(window, Some(index));
            status(window, "Sample added to the demo vault.");
        }
        LOCK_BUTTON => {
            DEMO.with_borrow_mut(|demo| demo.as_mut().unwrap().unlocked = false);
            show_files(window, None);
            status(
                window,
                "Demo vault locked. Choose Open demo vault to continue.",
            );
            appearance::update_revocation(window, Some(OpenState::Revoking));
            // SAFETY: This sample uses a timer to show both visual states without a broker.
            if unsafe { SetTimer(window, REVOCATION_DEMO_TIMER, 2500, None) } == 0 {
                finish_lock(window);
            }
        }
        VAULT_ACTIVITY_BUTTON => {
            let saves = DEMO.with_borrow(|demo| demo.as_ref().unwrap().saves);
            let _ = dialogs::task_dialog(
                window,
                w!("Mexasafe · Test drive"),
                w!("Demo vault activity"),
                &format!("Saved sample edits this run: {saves}."),
                &[],
                true,
            );
        }
        MANAGE_VAULT => show_sample_app_policy(window),
        _ => (),
    }
}

pub(super) fn finish_lock(window: HWND) {
    // SAFETY: The demo window owns its local transition timer.
    unsafe {
        KillTimer(window, REVOCATION_DEMO_TIMER);
    }
    appearance::update_revocation(window, Some(OpenState::UnsavedChangesDiscarded));
}

fn show_sample_app_policy(window: HWND) {
    use vault_protocol::document::app_policy::{Entry, Page, VerificationIssue};

    let page = Page {
        entries: vec![
            Entry {
                profile: ProfileId([1; 16]),
                label: "Sample editor".into(),
                editable: true,
                verified: true,
                issue: None,
                integration: None,
            },
            Entry {
                profile: ProfileId([2; 16]),
                label: "Sample viewer".into(),
                editable: false,
                verified: true,
                issue: None,
                integration: None,
            },
            Entry {
                profile: ProfileId([3; 16]),
                label: "Sample offline application".into(),
                editable: false,
                verified: false,
                issue: Some(VerificationIssue::ImageMissing),
                integration: None,
            },
        ],
        more: false,
    };
    if let Ok(Some(dialogs::SharedAppChoice::Profile(profile))) =
        dialogs::choose_review_app(window, &page)
        && let Some(entry) = page.entries.iter().find(|entry| entry.profile == profile)
    {
        status(
            window,
            &format!("Selected sample profile · {}", entry.label),
        );
    }
}

fn show_files(window: HWND, selection: Option<usize>) {
    // SAFETY: Only the demo's own listbox and synthetic names are passed to Win32.
    unsafe {
        let list = GetDlgItem(window, i32::from(RESOURCE_LIST));
        SendMessageW(list, LB_RESETCONTENT, 0, 0);
        DEMO.with_borrow(|demo| {
            let demo = demo.as_ref().unwrap();
            if demo.unlocked {
                for file in &demo.files {
                    let name: Vec<_> = format!("{}   View and edit", file.name)
                        .encode_utf16()
                        .chain([0])
                        .collect();
                    SendMessageW(list, LB_ADDSTRING, 0, name.as_ptr() as LPARAM);
                }
                if let Some(index) = selection {
                    SendMessageW(list, LB_SETCURSEL, index, 0);
                }
            }
        });
    }
    update_actions(window);
}

fn selected(window: HWND) -> Option<usize> {
    // SAFETY: The list belongs to the current demo window.
    usize::try_from(unsafe {
        SendMessageW(
            GetDlgItem(window, i32::from(RESOURCE_LIST)),
            LB_GETCURSEL,
            0,
            0,
        )
    })
    .ok()
}

fn update_actions(window: HWND) {
    let unlocked = DEMO.with_borrow(|demo| demo.as_ref().unwrap().unlocked);
    let selected = unlocked && selected(window).is_some();
    // SAFETY: These IDs are controls on the live demo window.
    unsafe {
        for id in [IMPORT_FILES, LOCK_BUTTON, BROWSE_BUTTON] {
            EnableWindow(GetDlgItem(window, i32::from(id)), i32::from(unlocked));
        }
        for id in [VIEW_BUTTON, EDIT_BUTTON] {
            EnableWindow(GetDlgItem(window, i32::from(id)), i32::from(selected));
        }
    }
}

fn open_file(window: HWND, edit: bool) {
    let Some(index) = selected(window) else {
        return;
    };
    let Some((name, text)) = DEMO.with_borrow(|demo| {
        let demo = demo.as_ref().unwrap();
        let file = demo.files.get(index).filter(|_| demo.unlocked)?;
        Some((file.name.clone(), file.text.clone()))
    }) else {
        return;
    };
    if !edit {
        let page = profiles::Page {
            entries: vec![
                profiles::Entry {
                    profile: ProfileId([1; 16]),
                    label: "Sample viewer".into(),
                    edit_granted: false,
                    checkpoint_resume: false,
                },
                profiles::Entry {
                    profile: ProfileId([2; 16]),
                    label: "Sample editor".into(),
                    edit_granted: true,
                    checkpoint_resume: false,
                },
            ],
            more: false,
        };
        let file_name: Vec<_> = name.encode_utf16().collect();
        if !matches!(
            dialogs::choose_app(
                window,
                &page,
                dialogs::AppPickerScope {
                    file_name: Some(&file_name),
                    mode: Some(Mode::View),
                    selected: None,
                    metadata: false,
                    resuming: false,
                    can_return: false,
                },
                || DEMO.with_borrow(|state| state.as_ref().is_some_and(|demo| demo.unlocked)),
            ),
            Ok(Some(dialogs::AppChoice::Profile(_)))
        ) {
            return;
        }
    }
    if let Some(text) = dialogs::demo_text(window, &name, &text, edit) {
        DEMO.with_borrow_mut(|demo| {
            let demo = demo.as_mut().unwrap();
            demo.files[index].text = text;
            demo.saves += 1;
        });
        status(window, "Sample edit saved for this run.");
    }
}
