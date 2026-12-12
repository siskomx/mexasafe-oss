//! Native desktop dialogs for typed IDs, migration inputs, and inventory review.

use std::{
    cell::RefCell,
    collections::BTreeMap,
    ffi::{OsStr, OsString},
    fmt::Write,
    os::windows::ffi::{OsStrExt, OsStringExt},
    path::{Path, PathBuf},
    ptr::{null, null_mut},
};

#[path = "dialogs/installed_apps.rs"]
mod installed_apps;
#[path = "dialogs/program_signer.rs"]
mod program_signer;

use vault_cli::{
    ServiceStatusError,
    offline_material::{OfflineMaterial, read_package, read_unlock_file},
};
use vault_protocol::{
    ProfileId, ResourceId,
    broker::{
        MAX_DEVICE_INSTANCE_UNITS, Mode, import::valid_source_path, profiles, resources,
        valid_instance_id,
    },
    document,
};
use windows::{
    Win32::{
        Foundation::{ERROR_CANCELLED, HWND as Window},
        System::Com::{
            CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, CoCreateInstance, CoInitializeEx,
            CoTaskMemFree, CoUninitialize,
        },
        UI::Shell::{
            Common::COMDLG_FILTERSPEC, FOS_ALLOWMULTISELECT, FOS_DONTADDTORECENT,
            FOS_FILEMUSTEXIST, FOS_FORCEFILESYSTEM, FOS_NOCHANGEDIR, FOS_NODEREFERENCELINKS,
            FOS_NOVALIDATE, FOS_PATHMUSTEXIST, FOS_PICKFOLDERS, FOS_STRICTFILETYPES,
            FileOpenDialog, IFileOpenDialog, IShellItem, SHCreateItemFromParsingName,
            SIGDN_FILESYSPATH,
        },
    },
    core::{GUID, HRESULT, PCWSTR, w},
};
use windows_sys::{
    Win32::{
        Foundation::{GlobalFree, HWND, LPARAM, RECT, WPARAM},
        Graphics::Gdi::{DEFAULT_GUI_FONT, GetStockObject},
        System::{
            DataExchange::{CloseClipboard, EmptyClipboard, OpenClipboard, SetClipboardData},
            LibraryLoader::GetModuleHandleW,
            Memory::{GMEM_MOVEABLE, GlobalAlloc, GlobalLock, GlobalUnlock},
            Ole::CF_UNICODETEXT,
        },
        UI::{
            Controls::{
                EM_EMPTYUNDOBUFFER, EM_SETLIMITTEXT, TASKDIALOG_BUTTON, TASKDIALOGCONFIG,
                TASKDIALOGCONFIG_0, TD_ERROR_ICON, TD_WARNING_ICON, TDCBF_CANCEL_BUTTON,
                TDCBF_CLOSE_BUTTON, TDF_ALLOW_DIALOG_CANCELLATION, TDF_NO_DEFAULT_RADIO_BUTTON,
                TDF_USE_COMMAND_LINKS, TDM_ENABLE_BUTTON, TDN_CREATED, TDN_RADIO_BUTTON_CLICKED,
                TaskDialogIndirect,
            },
            WindowsAndMessaging::*,
        },
    },
    core::w as wide_static,
};
use zeroize::Zeroizing;

use super::appearance;

const ENTRY_FIELD: i32 = 101;
const ENTRY_STATUS: i32 = 102;
const MAX_PATH_UNITS: usize = 4096;

#[cfg(all(debug_assertions, feature = "desktop-demo"))]
#[path = "demo_text.rs"]
mod demo_text;

#[cfg(all(debug_assertions, feature = "desktop-demo"))]
pub(super) use demo_text::demo_text;

pub(super) struct OfflineFiles {
    package: PathBuf,
    unlock: PathBuf,
}

impl OfflineFiles {
    pub(super) fn read(&self) -> Result<OfflineMaterial, &'static str> {
        Ok(OfflineMaterial {
            package: read_package(&self.package)?,
            unlock_key: read_unlock_file(&self.unlock)?,
        })
    }
}

pub(super) fn select_source(window: HWND) -> Result<Option<String>, &'static str> {
    select_folder(window, w!("Select the original source folder"))
}

pub(super) fn select_folder_to_protect(window: HWND) -> Result<Option<String>, &'static str> {
    select_folder(window, w!("Choose the folder to protect"))
}

fn select_folder(window: HWND, title: PCWSTR) -> Result<Option<String>, &'static str> {
    match pick(window, title, true)? {
        Some(path) if drive_root(&path) => Err("Choose a folder, not a whole drive."),
        path => Ok(path),
    }
}

pub(super) fn enter_protected_file(window: HWND) -> Result<Option<String>, &'static str> {
    enter_text(window, EntryPrompt::ProtectedFile)
}

const APPS_AND_INSTALLERS: COMDLG_FILTERSPEC = COMDLG_FILTERSPEC {
    pszName: w!("Windows apps and installers (*.exe; *.msi)"),
    pszSpec: w!("*.exe;*.msi"),
};
const PROGRAMS: COMDLG_FILTERSPEC = COMDLG_FILTERSPEC {
    pszName: w!("Programs (*.exe)"),
    pszSpec: w!("*.exe"),
};

pub(super) fn select_allowed_program(window: HWND) -> Result<Option<(String, [u8; 32])>, &'static str> {
    const INSTALLED: i32 = 1615;
    const BROWSE: i32 = 1616;
    let choice = action_cards(
        window,
        wide_static!("Mexasafe · Allowed programs"),
        wide_static!("Which program?"),
        "",
        &[
            task_button(INSTALLED, wide_static!("Choose an installed app")),
            task_button(BROWSE, wide_static!("Browse for the program (.exe)")),
        ],
    )?;
    let path = match choice {
        INSTALLED => installed_apps::choose(window)?,
        BROWSE => pick_paths(
            window,
            w!("Choose the program"),
            false,
            false,
            Some(PROGRAMS),
            None,
        )?
        .and_then(|paths| paths.into_iter().next()),
        _ => None,
    };
    let Some(path) = path else {
        return Ok(None);
    };
    // The service admits only programs with a trusted embedded signature.
    let signer = program_signer::embedded_signer(Path::new(&path))
        .ok_or("This program has no trusted digital signature, so Mexasafe cannot allow it.")?;
    Ok(Some((path, signer)))
}

pub(super) fn select_protected_file(window: HWND, folder: &Path) -> Result<Option<String>, &'static str> {
    // The protected folder admits only allowed programs, so the picker must
    // not open the selection to validate it.
    let Some(selected) = pick_paths(
        window,
        w!("Choose a file in the protected folder"),
        false,
        false,
        None,
        Some((folder, true)),
    )?
    .and_then(|paths| paths.into_iter().next()) else {
        return Ok(None);
    };
    let relative = Path::new(&selected)
        .strip_prefix(folder)
        .ok()
        .and_then(Path::to_str)
        .filter(|path| EntryPrompt::ProtectedFile.accepts(path))
        .ok_or("Choose a file within the unlocked protected folder.")?;
    Ok(Some(relative.to_owned()))
}

pub(super) fn enter_import_source(window: HWND) -> Result<Option<String>, &'static str> {
    enter_text(window, EntryPrompt::ImportSource)
}

pub(super) fn enter_new_file_name(window: HWND) -> Result<Option<Zeroizing<String>>, &'static str> {
    enter_text(window, EntryPrompt::NewFileName).map(|name| name.map(Zeroizing::new))
}

pub(super) fn select_import_source(window: HWND) -> Result<Option<String>, &'static str> {
    pick(window, w!("Select the original file"), false)
}

pub(super) fn choose_app_for_review(window: HWND) -> Result<Option<(Mode, String)>, &'static str> {
    const VIEW: i32 = 1610;
    const EDIT: i32 = 1611;
    let choice = task_dialog(
        window,
        wide_static!("Mexasafe · Approved apps"),
        wide_static!("Prepare an app approval request"),
        "Choose the access to request, then select the app.",
        &[
            task_button(VIEW, wide_static!("View only")),
            task_button(EDIT, wide_static!("View and edit")),
        ],
        false,
    )?;
    let mode = match choice {
        VIEW => Mode::View,
        EDIT => Mode::Edit,
        _ => return Ok(None),
    };
    const INSTALLED: i32 = 1613;
    const BROWSE: i32 = 1614;
    let choice = action_cards(
        window,
        wide_static!("Mexasafe · Approved apps"),
        wide_static!("Where is the app?"),
        "",
        &[
            task_button(INSTALLED, wide_static!("Choose an installed app")),
            task_button(BROWSE, wide_static!("Browse for an .exe or .msi")),
        ],
    )?;
    let path = match choice {
        INSTALLED => installed_apps::choose(window)?,
        BROWSE => pick_paths(
            window,
            w!("Select a Windows app or installer"),
            false,
            false,
            Some(APPS_AND_INSTALLERS),
            None,
        )?
        .and_then(|paths| paths.into_iter().next()),
        _ => None,
    };
    Ok(path.map(|path| (mode, path)))
}

pub(super) fn review_app_draft(window: HWND, draft: &str) -> Result<bool, &'static str> {
    const COPY: i32 = 1612;
    let content = format!(
        "{draft}\n\nGive this draft to your vault administrator. The administrator verifies the installed app, checks compatibility and isolation, and assigns the protected folder scope before enabling access."
    );
    action_cards(
        window,
        wide_static!("Mexasafe · Approved apps"),
        wide_static!("Review approval request"),
        &content,
        &[task_button(COPY, wide_static!("Copy request"))],
    )
    .map(|choice| choice == COPY)
}

pub(super) fn confirm_folder_app_review(
    window: HWND,
    candidate: &vault_protocol::broker::app_review::Candidate<String>,
    folder_label: Option<&str>,
) -> Result<bool, &'static str> {
    use vault_protocol::broker::app_review::Kind;
    const SUBMIT: i32 = 1620;
    let access = match candidate.mode {
        Mode::View => "View only",
        Mode::Edit => "View and edit",
    };
    let digest: String = candidate
        .digest
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let material = match candidate.kind {
        Kind::Executable => {
            "The administrator verifies the installed executable and any required helpers."
        }
        Kind::Installer => {
            "The installer is submitted for review. The administrator verifies the resulting installed executable and any required helpers."
        }
    };
    let folder = match folder_label {
        Some(label) => format!("Protected folder: {label}"),
        None => format!(
            "Folder ID: {:032x}",
            u128::from_be_bytes(candidate.collection)
        ),
    };
    let detail = format!(
        "{}\nRequested access: {access}\n{folder}\nSHA-256: {digest}\n\n{material}",
        candidate.name,
    );
    action_cards(
        window,
        wide_static!("Mexasafe · Approved apps"),
        wide_static!("Review app approval request"),
        &detail,
        &[task_button(
            SUBMIT,
            wide_static!("Send for administrator review"),
        )],
    )
    .map(|choice| choice == SUBMIT)
}

pub(super) enum AppReviewListAction {
    Refresh,
    More(vault_protocol::RequestId),
    CopyDetails,
    Close,
}

pub(super) fn show_folder_app_reviews(
    window: HWND,
    vault: vault_protocol::VaultId,
    entries: &[vault_protocol::broker::app_review::Entry],
    labels: &BTreeMap<[u8; 16], String>,
    collection: Option<[u8; 16]>,
    next: Option<vault_protocol::RequestId>,
) -> Result<AppReviewListAction, &'static str> {
    use vault_protocol::broker::app_review::State;
    const REFRESH: i32 = 1621;
    const MORE: i32 = 1622;
    const COPY: i32 = 1623;
    let mut rows = String::new();
    for entry in entries {
        let access = match entry.candidate.mode {
            Mode::View => "View only",
            Mode::Edit => "View and edit",
        };
        let state = match entry.state {
            State::Pending => "Awaiting administrator review",
            State::Declined => "Declined",
            State::Approved => "Approved. Publication unconfirmed.",
            State::Published => "Published",
        };
        let _ = writeln!(rows, "{} · {access}\n{state}", entry.candidate.name);
        if let Some(label) = labels.get(&entry.candidate.collection) {
            let _ = writeln!(rows, "Protected folder: {label}");
        }
        let _ = writeln!(
            rows,
            "Folder ID: {:032x}\nTicket: {:032x}\n",
            u128::from_be_bytes(entry.candidate.collection),
            u128::from_be_bytes(entry.ticket.0),
        );
    }
    if rows.is_empty() {
        rows.push_str(if collection.is_some() {
            "There are no approval requests for this protected folder on this page."
        } else {
            "There are no approval requests on this page."
        });
    }
    let mut actions = vec![task_button(REFRESH, wide_static!("Refresh requests"))];
    if !entries.is_empty() {
        actions.push(task_button(COPY, wide_static!("Copy request details")));
    }
    if next.is_some() {
        actions.push(task_button(MORE, wide_static!("More requests…")));
    }
    match action_cards(
        window,
        wide_static!("Mexasafe · Approved apps"),
        wide_static!("App approval requests"),
        rows.trim_end(),
        &actions,
    )? {
        REFRESH => Ok(AppReviewListAction::Refresh),
        COPY if !entries.is_empty() => {
            let entry = if entries.len() == 1 {
                &entries[0]
            } else {
                let captions: Vec<_> = entries
                    .iter()
                    .map(|entry| {
                        format!(
                            "{} · {:032x}",
                            entry.candidate.name,
                            u128::from_be_bytes(entry.ticket.0)
                        )
                    })
                    .collect();
                let Some(index) = choose_option(
                    window,
                    wide_static!("Choose the request to copy"),
                    wide_static!(
                        "Your administrator can paste these details into the review window."
                    ),
                    &captions,
                    None,
                )?
                else {
                    return Ok(AppReviewListAction::Refresh);
                };
                &entries[index]
            };
            let digest: String = entry
                .candidate
                .digest
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect();
            let access = match entry.candidate.mode {
                Mode::View => "View only",
                Mode::Edit => "View and edit",
            };
            let material = match entry.candidate.kind {
                vault_protocol::broker::app_review::Kind::Executable => "Executable",
                vault_protocol::broker::app_review::Kind::Installer => "Installer",
            };
            let details = format!(
                "Vault ID: {:032x}\nTicket: {:032x}\nFolder ID: {:032x}\nAccess: {access}\nApp: {}\nMaterial: {material}\nSHA-256: {digest}\n",
                u128::from_be_bytes(vault.0),
                u128::from_be_bytes(entry.ticket.0),
                u128::from_be_bytes(entry.candidate.collection),
                entry.candidate.name,
            );
            if !copy_public_text(window, &details) {
                return Err("Could not copy the approval request details.");
            }
            Ok(AppReviewListAction::CopyDetails)
        }
        MORE => Ok(next.map_or(AppReviewListAction::Close, AppReviewListAction::More)),
        _ => Ok(AppReviewListAction::Close),
    }
}

pub(super) fn select_export_destination(window: HWND) -> Result<Option<String>, &'static str> {
    let Some(folder) = pick(window, w!("Choose the export folder"), true)? else {
        return Ok(None);
    };
    let Some(name) = enter_text(window, EntryPrompt::ExportFileName)? else {
        return Ok(None);
    };
    let path = format!("{folder}\\{name}");
    if vault_protocol::broker::export::destination_name(&path).is_none() {
        return Err("This path cannot be used for export. Choose a different folder or filename.");
    }
    Ok(Some(path))
}

pub(super) fn enter_export_destination(
    window: HWND,
) -> Result<Option<Zeroizing<String>>, &'static str> {
    enter_text(window, EntryPrompt::ExportPath).map(|path| path.map(Zeroizing::new))
}

pub(super) fn select_import_copies(
    window: HWND,
) -> Result<Option<Vec<Zeroizing<String>>>, &'static str> {
    pick_paths(
        window,
        w!("Select files to copy into the vault"),
        false,
        true,
        None,
        None,
    )
    .map(|paths| paths.map(|paths| paths.into_iter().map(Zeroizing::new).collect()))
}

/// The folder holding `name` on the first local drive that has it, where
/// recovery setup saved its files.
fn drive_with(name: &str) -> Option<PathBuf> {
    use windows_sys::Win32::{
        Storage::FileSystem::{GetDriveTypeW, GetLogicalDrives},
        System::WindowsProgramming::{DRIVE_FIXED, DRIVE_REMOVABLE},
    };
    // SAFETY: GetLogicalDrives takes no arguments and returns a drive bit mask.
    let drives = unsafe { GetLogicalDrives() };
    (0..26u8)
        .filter(|bit| drives & (1 << bit) != 0)
        .find_map(|bit| {
            let root = format!("{}:\\", char::from(b'A' + bit));
            let wide: Vec<u16> = root.encode_utf16().chain([0]).collect();
            // SAFETY: wide is a terminated drive root.
            let kind = unsafe { GetDriveTypeW(wide.as_ptr()) };
            // Network and optical drives are skipped: probing them can stall.
            matches!(kind, DRIVE_FIXED | DRIVE_REMOVABLE)
                .then(|| folder_with(Path::new(&root), name))
                .flatten()
        })
}

/// Breadth-first search below `root` for the folder that holds `name`.
// ponytail: depth 3 and 400 folders per drive keep the picker prompt quick on
// a large system drive; a file nested deeper is not found and the picker opens
// where Windows last left it.
fn folder_with(root: &Path, name: &str) -> Option<PathBuf> {
    use std::os::windows::fs::MetadataExt;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_HIDDEN, FILE_ATTRIBUTE_REPARSE_POINT, FILE_ATTRIBUTE_SYSTEM,
    };
    const DEPTH: usize = 3;
    const BUDGET: usize = 400;
    let mut queue = std::collections::VecDeque::from([(root.to_path_buf(), 0)]);
    let mut visited = 0;
    while let Some((folder, depth)) = queue.pop_front() {
        visited += 1;
        if folder.join(name).is_file() {
            return Some(folder);
        }
        if depth == DEPTH {
            continue;
        }
        let Ok(entries) = std::fs::read_dir(&folder) else {
            continue;
        };
        for entry in entries.flatten() {
            let Ok(metadata) = entry.metadata() else {
                continue;
            };
            // Links, hidden and system folders (Windows, recycle bins) are skipped.
            let skip = FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM;
            if metadata.is_dir()
                && metadata.file_attributes() & skip == 0
                && visited + queue.len() < BUDGET
            {
                queue.push_back((entry.path(), depth + 1));
            }
        }
    }
    None
}

#[cfg(test)]
#[test]
fn folder_with_finds_a_nested_recovery_file() {
    let root = tempfile::tempdir().unwrap();
    let nested = root.path().join("Backups").join("Mexasafe");
    std::fs::create_dir_all(&nested).unwrap();
    assert_eq!(
        folder_with(root.path(), "Mexasafe-recovery-unlock.key"),
        None
    );
    std::fs::write(nested.join("Mexasafe-recovery-unlock.key"), [0; 32]).unwrap();
    assert_eq!(
        folder_with(root.path(), "Mexasafe-recovery-unlock.key"),
        Some(nested)
    );
    std::fs::write(root.path().join("Mexasafe-recovery-unlock.key"), [0; 32]).unwrap();
    assert_eq!(
        folder_with(root.path(), "Mexasafe-recovery-unlock.key"),
        Some(root.path().to_path_buf())
    );
}

pub(super) fn select_offline(window: HWND) -> Result<Option<OfflineFiles>, &'static str> {
    // Open each picker on the folder that holds the file, or on its partner's folder.
    let package_drive = drive_with(super::recovery::PACKAGE_FILE);
    let unlock_drive = drive_with(super::recovery::UNLOCK_KEY_FILE);
    let Some(package) = pick_paths(
        window,
        w!("Choose your recovery package (Mexasafe-recovery-package.bin)"),
        false,
        false,
        None,
        package_drive
            .as_deref()
            .or(unlock_drive.as_deref())
            .map(|root| (root, false)),
    )?
    .and_then(|paths| paths.into_iter().next()) else {
        return Ok(None);
    };
    let Some(unlock) = pick_paths(
        window,
        w!("Choose your recovery unlock key (Mexasafe-recovery-unlock.key)"),
        false,
        false,
        None,
        unlock_drive
            .as_deref()
            .or(package_drive.as_deref())
            .map(|root| (root, false)),
    )?
    .and_then(|paths| paths.into_iter().next()) else {
        return Ok(None);
    };
    Ok(Some(OfflineFiles {
        package: package.into(),
        unlock: unlock.into(),
    }))
}

/// Setup program, unlock key folder and recovery package folder, in that order.
pub(super) fn select_recovery_setup(
    window: HWND,
) -> Result<Option<(String, String, String)>, &'static str> {
    let Some(setup) = pick_paths(
        window,
        w!("Select mexasafe-setup.exe from the release you installed"),
        false,
        false,
        Some(APPS_AND_INSTALLERS),
        None,
    )?
    .and_then(|paths| paths.into_iter().next()) else {
        return Ok(None);
    };
    let Some(key) = pick(
        window,
        w!("Choose a drive or folder for the recovery unlock key"),
        true,
    )?
    else {
        return Ok(None);
    };
    let Some(package) = pick(
        window,
        w!("Choose a folder on a different drive for the recovery package"),
        true,
    )?
    else {
        return Ok(None);
    };
    Ok(Some((setup, key, package)))
}

/// Runs a program with administrator approval and waits for its exit code.
/// Call from a worker thread: setup can take minutes.
pub(super) fn run_elevated(program: &str, parameters: &str) -> Result<u32, &'static str> {
    use std::os::windows::io::{FromRawHandle, OwnedHandle};
    use windows_sys::Win32::{
        Foundation::{ERROR_CANCELLED, WAIT_OBJECT_0},
        System::Threading::{GetExitCodeProcess, INFINITE, WaitForSingleObject},
        UI::{
            Shell::{
                SEE_MASK_FLAG_NO_UI, SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW,
                ShellExecuteExW,
            },
            WindowsAndMessaging::SW_SHOWNORMAL,
        },
    };
    let wide = |text: &str| text.encode_utf16().chain([0]).collect::<Vec<_>>();
    let (program, parameters) = (wide(program), wide(parameters));
    // SAFETY: This worker thread owns the apartment until `_apartment` drops.
    unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED).ok() }
        .map_err(|_| "Could not prepare administrator approval.")?;
    let _apartment = Apartment;
    let mut request = SHELLEXECUTEINFOW {
        cbSize: size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_FLAG_NO_UI | SEE_MASK_NOASYNC | SEE_MASK_NOCLOSEPROCESS,
        lpVerb: wide_static!("runas"),
        lpFile: program.as_ptr(),
        lpParameters: parameters.as_ptr(),
        nShow: SW_SHOWNORMAL,
        ..Default::default()
    };
    // SAFETY: The request and its terminated strings stay live for the call.
    let started = unsafe { ShellExecuteExW(&mut request) } != 0;
    let error = std::io::Error::last_os_error().raw_os_error();
    if !started {
        return Err(if error == Some(ERROR_CANCELLED as i32) {
            "Administrator approval was canceled."
        } else {
            "Windows could not start the setup program."
        });
    }
    if request.hProcess.is_null() {
        return Err("Windows did not report the setup program's result.");
    }
    // SAFETY: The successful call transferred ownership of the returned handle.
    let _process = unsafe { OwnedHandle::from_raw_handle(request.hProcess) };
    let mut exit = 0;
    // SAFETY: The process handle is live, and the exit status slot is writable.
    if unsafe { WaitForSingleObject(request.hProcess, INFINITE) } != WAIT_OBJECT_0
        || unsafe { GetExitCodeProcess(request.hProcess, &mut exit) } == 0
    {
        return Err("Windows did not report the setup program's result.");
    }
    Ok(exit)
}

#[derive(Clone, Copy)]
pub(super) enum IdentifierPrompt {
    ShareRecipient,
    ShareInvitation,
    ShareReceipt,
    SharedVault,
    EnrollmentReceipt,
    RestoreReceipt,
    DeletionReceipt,
    FileCopyReceipt,
    LastRemovedVersion,
    RetainedVersion,
    LostCredential,
    DatabaseResource,
}

pub(super) fn enter_identifier(
    window: HWND,
    prompt: IdentifierPrompt,
) -> Result<Option<[u8; 16]>, &'static str> {
    enter_text(window, EntryPrompt::Identifier(prompt))?
        .map(|text| nonzero_id(&text).ok_or("Invalid ID."))
        .transpose()
}

pub(super) fn enter_key_instance(window: HWND) -> Result<Option<String>, &'static str> {
    enter_text(window, EntryPrompt::KeyInstance)
}

pub(super) fn select_shortcut_path(window: HWND) -> Result<Option<PathBuf>, &'static str> {
    let Some(folder) = pick(
        window,
        w!("Choose where to put the protected shortcut"),
        true,
    )?
    else {
        return Ok(None);
    };
    let Some(name) = enter_text(window, EntryPrompt::ShortcutName)? else {
        return Ok(None);
    };
    let name = vault_cli::migration_link::shortcut_file_name(&name)
        .ok_or("Choose a valid Windows shortcut name.")?;
    let path = PathBuf::from(folder).join(name);
    if !path
        .to_str()
        .is_some_and(vault_cli::migration_link::valid_shortcut_path)
    {
        return Err("Choose a shorter local path for the shortcut.");
    }
    Ok(Some(path))
}

pub(super) fn select_mexasafe_folder_location(
    window: HWND,
) -> Result<Option<PathBuf>, &'static str> {
    pick(
        window,
        w!("Choose where to put the Mexasafe folder shortcut"),
        true,
    )
    .map(|folder| folder.map(|path| PathBuf::from(path).join("Mexasafe.lnk")))
}

fn nonzero_id(text: &str) -> Option<[u8; 16]> {
    vault_cli::identifier(OsStr::new(text)).filter(|id| *id != [0; 16])
}

#[derive(Clone, Copy)]
enum EntryPrompt {
    ProtectedFile,
    ImportSource,
    NewFileName,
    ExportFileName,
    ExportPath,
    Identifier(IdentifierPrompt),
    ShortcutName,
    KeyInstance,
    RetentionMinimum,
    PurgeBoundary { first: u64, last: u64 },
    RestoreRevision { first: u64, last: u64 },
}

const PROTECTED_FILE_PATH_BYTES: usize = 4096;

impl EntryPrompt {
    fn labels(self) -> (*const u16, *const u16, *const u16) {
        match self {
            Self::ProtectedFile => (
                wide_static!("Mexasafe · Restore an earlier version"),
                wide_static!("Enter the file’s path within the protected folder."),
                wide_static!("Use a relative path, such as Invoices\\March.xlsx."),
            ),
            Self::ImportSource => (
                wide_static!("Mexasafe · File import"),
                wide_static!("Enter the path to the original file."),
                wide_static!("Enter an absolute file path on a local drive."),
            ),
            Self::NewFileName => (
                wide_static!("Mexasafe · Create new file"),
                wide_static!("Enter the name for the empty protected file."),
                wide_static!("Use a file name without a folder path."),
            ),
            Self::ExportFileName => (
                wide_static!("Mexasafe · Export destination"),
                wide_static!("Enter the name for the exported copy."),
                wide_static!("Use a file name without a folder path. The extension is optional."),
            ),
            Self::ExportPath => (
                wide_static!("Mexasafe · Export a copy"),
                wide_static!(
                    "Enter the local destination for the copy. Approval releases it outside vault protection."
                ),
                wide_static!(
                    "Enter a full local file path with a new filename. The extension is optional."
                ),
            ),
            Self::Identifier(prompt) => {
                let (title, description) = match prompt {
                    IdentifierPrompt::ShareRecipient => (
                        wide_static!("Mexasafe · Local sharing"),
                        wide_static!("Enter the recipient principal ID from the vault policy."),
                    ),
                    IdentifierPrompt::ShareInvitation => (
                        wide_static!("Mexasafe · Local sharing"),
                        wide_static!("Enter the invitation code from the file owner."),
                    ),
                    IdentifierPrompt::ShareReceipt => (
                        wide_static!("Mexasafe · Local sharing"),
                        wide_static!("Enter the code from the sharing receipt."),
                    ),
                    IdentifierPrompt::SharedVault => (
                        wide_static!("Mexasafe · Shared vault"),
                        wide_static!(
                            "Enter the shared vault ID provided by your vault administrator."
                        ),
                    ),
                    IdentifierPrompt::EnrollmentReceipt => (
                        wide_static!("Mexasafe · Security keys"),
                        wide_static!("Enter the request number from an earlier key setup."),
                    ),
                    IdentifierPrompt::RestoreReceipt => (
                        wide_static!("Mexasafe · Check restore status"),
                        wide_static!("Enter the restore receipt shown when you restored the file."),
                    ),
                    IdentifierPrompt::DeletionReceipt => (
                        wide_static!("Mexasafe · Check deletion status"),
                        wide_static!("Enter the deletion receipt shown when you deleted the file."),
                    ),
                    IdentifierPrompt::FileCopyReceipt => (
                        wide_static!("Mexasafe · Check import status"),
                        wide_static!("Enter the import receipt shown when you imported the files."),
                    ),
                    IdentifierPrompt::LastRemovedVersion => (
                        wide_static!("Mexasafe · Restore deleted file"),
                        wide_static!("Enter the removed version shown when the file was deleted."),
                    ),
                    IdentifierPrompt::RetainedVersion => (
                        wide_static!("Mexasafe · Choose an earlier version"),
                        wide_static!("Enter the version number to restore."),
                    ),
                    IdentifierPrompt::LostCredential => (
                        wide_static!("Mexasafe · Lost-key recovery"),
                        wide_static!(
                            "Enter the key ID of the lost security key. Mexasafe showed it when the key was set up."
                        ),
                    ),
                    IdentifierPrompt::DatabaseResource => (
                        wide_static!("Mexasafe · Protected database"),
                        wide_static!("Enter the protected database resource ID."),
                    ),
                };
                (
                    title,
                    description,
                    wide_static!(
                        "Enter all 32 characters exactly as shown: digits 0–9 and letters a–f."
                    ),
                )
            }
            Self::KeyInstance => (
                wide_static!("Mexasafe · Associate a security key"),
                wide_static!(
                    "Paste the key's Device instance path from Device Manager. Keep the key connected."
                ),
                wide_static!("Enter the exact device instance path."),
            ),
            Self::RetentionMinimum => (
                wide_static!("Mexasafe · Change retention"),
                wide_static!(
                    "Enter the minimum number of folder revisions to retain. Enter 0 to keep all."
                ),
                wide_static!("Enter a whole number within the supported range."),
            ),
            Self::PurgeBoundary { .. } => (
                wide_static!("Mexasafe · Request history purge"),
                wide_static!("Enter the first folder revision to keep."),
                wide_static!("Choose a revision within the range shown in the review."),
            ),
            Self::RestoreRevision { .. } => (
                wide_static!("Mexasafe · Restore folder"),
                wide_static!("Choose an earlier retained folder revision."),
                wide_static!("Enter a revision within the displayed range."),
            ),
            Self::ShortcutName => (
                wide_static!("Mexasafe · Explorer shortcut"),
                wide_static!("Name the shortcut to the protected view."),
                wide_static!("Use a name without a folder path."),
            ),
        }
    }

    fn input_limit(self) -> usize {
        match self {
            Self::ProtectedFile => PROTECTED_FILE_PATH_BYTES,
            Self::ImportSource => MAX_PATH_UNITS,
            Self::Identifier(_) => 32,
            Self::RetentionMinimum | Self::PurgeBoundary { .. } | Self::RestoreRevision { .. } => {
                19
            }
            Self::NewFileName | Self::ExportFileName | Self::ShortcutName => 255,
            Self::ExportPath => vault_protocol::prompt::export::MAX_DESTINATION_BYTES,
            Self::KeyInstance => MAX_DEVICE_INSTANCE_UNITS,
        }
    }

    fn accepts(self, text: &str) -> bool {
        match self {
            Self::ProtectedFile => {
                text.len() <= PROTECTED_FILE_PATH_BYTES
                    && text
                        .split('\\')
                        .all(vault_protocol::broker::export::valid_windows_file_name)
            }
            Self::ImportSource => valid_source_path(text),
            Self::NewFileName | Self::ExportFileName => {
                vault_protocol::broker::export::valid_windows_file_name(text)
            }
            Self::ExportPath => vault_protocol::broker::export::destination_name(text).is_some(),
            Self::Identifier(_) => nonzero_id(text).is_some(),
            Self::ShortcutName => vault_cli::migration_link::shortcut_file_name(text).is_some(),
            Self::KeyInstance => valid_instance_id(text),
            Self::RetentionMinimum => {
                !text.is_empty()
                    && text.bytes().all(|byte| byte.is_ascii_digit())
                    && text.parse::<i64>().is_ok()
            }
            Self::PurgeBoundary { first, last } | Self::RestoreRevision { first, last } => {
                text.bytes().all(|byte| byte.is_ascii_digit())
                    && text
                        .parse::<u64>()
                        .is_ok_and(|revision| (first..=last).contains(&revision))
            }
        }
    }
}

pub(super) fn task_button(id: i32, label: *const u16) -> TASKDIALOG_BUTTON {
    TASKDIALOG_BUTTON {
        nButtonID: id,
        pszButtonText: label,
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum AppRequirementsAction {
    Close,
    NextPage,
    Draft,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum AppRequirementsContext {
    ReadOnly,
    ProtectedFolder,
    Launcher,
}

pub(super) fn show_app_requirements(
    window: HWND,
    result: Option<&profiles::Page>,
    context: AppRequirementsContext,
) -> AppRequirementsAction {
    use std::fmt::Write;
    const REVIEW: i32 = 1613;

    if let Some(page) = result
        .filter(|page| context == AppRequirementsContext::Launcher && !page.entries.is_empty())
    {
        return review_discovered_apps(window, page);
    }

    let (heading, content, icon) = match result {
        Some(page) if !page.entries.is_empty() => {
            let mut content = String::from(
                "The service matched these approved app profiles and operations to your access for this file.",
            );
            for entry in &page.entries {
                let access = if entry.edit_granted {
                    "View and edit"
                } else {
                    "View only"
                };
                let _ = write!(content, "\n\n{} · {access}", entry.label);
            }
            if page.more {
                content.push_str("\n\nUse the app controls to see additional matches.");
            }
            content.push_str("\n\nOpening the file requires hardware-key approval.");
            (wide_static!("Approved apps for this file"), content, null())
        }
        Some(_) => (
            wide_static!("No approved app can open this file"),
            String::from(
                "Your file remains in the vault. The vault administrator approves the exact app build and the files and operations it can access. Ask your administrator to review this file's app profiles and your access.",
            ),
            TD_WARNING_ICON,
        ),
        None => (
            wide_static!("App availability is unconfirmed"),
            String::from("Check the approved apps for this file again before requesting access."),
            TD_WARNING_ICON,
        ),
    };
    let actions = [task_button(REVIEW, wide_static!("Review approval request"))];
    let buttons = if context != AppRequirementsContext::ReadOnly && result.is_some() {
        actions.as_slice()
    } else {
        &[]
    };
    let choice = task_dialog_with_icon(
        window,
        wide_static!("Mexasafe · Approved apps"),
        heading,
        &content,
        buttons,
        true,
        icon,
    );
    if choice == Ok(REVIEW) {
        AppRequirementsAction::Draft
    } else {
        AppRequirementsAction::Close
    }
}

#[path = "dialogs/compatibility.rs"]
mod compatibility;

pub(super) use compatibility::show_key_compatibility;

#[path = "dialogs/migration_result.rs"]
mod migration_result;

pub(super) use migration_result::{MigrationResultAction, show_migration_result};

#[path = "dialogs/migration_inventory.rs"]
mod migration_inventory;

pub(super) use migration_inventory::{InventoryAction, InventoryPage, show_migration_inventory};

#[path = "dialogs/share_review.rs"]
mod share_review;

pub(super) use share_review::{
    review_confirmed_share, review_share_grant, review_share_revocation,
};

#[path = "dialogs/activity.rs"]
mod activity;

#[path = "dialogs/shared_connection.rs"]
mod shared_connection;

pub(super) use shared_connection::{
    ConnectionChoice, HostChoice, HostPage, connect_shared_vault, show_host_page,
};

#[path = "dialogs/database_permissions.rs"]
mod database_permissions;

pub(super) use database_permissions::{DatabasePermissions, review_database_permissions};

#[path = "dialogs/database_recovery.rs"]
mod database_recovery;

pub(super) use database_recovery::{DatabaseRecoveryAction, show_database_recovery};

pub(super) use activity::{ActivityAction, show_vault_activity};

#[path = "dialogs/managed_audit.rs"]
mod managed_audit;

pub(super) use managed_audit::{ManagedAuditAction, show_managed_audit};

#[path = "dialogs/domain_review.rs"]
mod domain_review;

pub(super) use domain_review::{DomainReviewAction, show_domain_review};

#[path = "dialogs/policy_revision.rs"]
mod policy_revision;

pub(super) use policy_revision::{PolicyRevisionAction, show_policy_revision};

#[path = "dialogs/active_session.rs"]
mod active_session;

pub(super) use active_session::{ActiveSessionAction, active_session_state, show_active_session};

#[path = "dialogs/history_recovery.rs"]
mod history_recovery;

pub(super) use history_recovery::{
    RecoveryIssue, show_key_replacement, show_recovery_issue, show_recovery_start,
    show_replacement_review,
};

pub(super) use history_recovery::{
    HistoryMaintenanceAction, RestoredVaultAction, show_history_maintenance, show_restored_vault,
};

pub(super) fn show_update_details(
    window: HWND,
    review: &vault_protocol::windows::UpdateReview,
) -> bool {
    use vault_protocol::windows::UpdateReview;

    const INSTALL: i32 = 101;
    let (heading, content) = match review {
        UpdateReview::NoneAvailable => (
            wide_static!("Release update details"),
            String::from(
                "Your administrator can verify a signed release and make it available here.",
            ),
        ),
        UpdateReview::InProgress { candidate_version } => (
            wide_static!("Update in progress"),
            format!(
                "An administrator must finish or resume maintenance for release {candidate_version}."
            ),
        ),
        UpdateReview::Available(update) => {
            let next = if update.desktop_task_id.is_some() {
                "Save your work and close other Mexasafe windows. Windows will ask for administrator approval. The updater stops the service and ends protected sessions."
            } else {
                "An administrator can install these exact release files through signed Mexasafe maintenance."
            };
            (
                wide_static!("Verified update available"),
                format!(
                    "Installed version {}\nReviewed version {}\nArchitecture {}\n\nPublisher verified during review\nSigner SHA-256 {}\n\n{next}",
                    update.installed_version,
                    update.candidate_version,
                    update.architecture,
                    update.candidate_signer,
                ),
            )
        }
    };
    let install = [task_button(INSTALL, wide_static!("Install update"))];
    let choices = match review {
        UpdateReview::Available(update) if update.desktop_task_id.is_some() => &install[..],
        _ => &[],
    };
    matches!(
        task_dialog(
            window,
            wide_static!("Mexasafe · Release update details"),
            heading,
            &content,
            choices,
            true
        ),
        Ok(INSTALL)
    )
}

pub(super) fn start_reviewed_update(
    window: HWND,
    expected: &vault_protocol::windows::ReviewedUpdate,
) -> Result<(), &'static str> {
    use std::os::windows::io::{FromRawHandle, OwnedHandle};
    use vault_protocol::windows::{UpdateReview, reviewed_update};
    use windows_sys::Win32::{
        Foundation::{ERROR_CANCELLED, WAIT_OBJECT_0},
        System::{
            SystemInformation::GetSystemDirectoryW,
            Threading::{GetExitCodeProcess, WaitForSingleObject},
        },
        UI::{
            Shell::{
                SEE_MASK_FLAG_NO_UI, SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW,
                ShellExecuteExW,
            },
            WindowsAndMessaging::SW_HIDE,
        },
    };

    let Ok(UpdateReview::Available(current)) = reviewed_update() else {
        return Err("The reviewed update changed. Open Update details again.");
    };
    if &current != expected {
        return Err("The reviewed update changed. Open Update details again.");
    }
    let id = current
        .desktop_task_id
        .ok_or("Desktop installation is unavailable for this update.")?;
    let parameters: Vec<_> = format!(r"/Run /TN \MexasafeReviewedUpdate-{id}")
        .encode_utf16()
        .chain([0])
        .collect();

    let mut directory = [0u16; 1024];
    // SAFETY: The system API receives the capacity of this writable UTF-16 buffer.
    let length =
        unsafe { GetSystemDirectoryW(directory.as_mut_ptr(), directory.len() as u32) } as usize;
    if length == 0 || length >= directory.len() {
        return Err("Could not locate the Windows task launcher.");
    }
    let mut executable = directory[..length].to_vec();
    executable.extend(r"\schtasks.exe".encode_utf16());
    executable.push(0);

    // SAFETY: This runs on the UI thread. Apartment balances initialization.
    unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED).ok() }
        .map_err(|_| "Could not prepare administrator approval.")?;
    let _apartment = Apartment;
    let mut request = SHELLEXECUTEINFOW {
        cbSize: size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_FLAG_NO_UI | SEE_MASK_NOASYNC | SEE_MASK_NOCLOSEPROCESS,
        hwnd: window,
        lpVerb: wide_static!("runas"),
        lpFile: executable.as_ptr(),
        lpParameters: parameters.as_ptr(),
        lpDirectory: directory.as_ptr(),
        nShow: SW_HIDE,
        ..Default::default()
    };
    // SAFETY: The request and its terminated strings stay live for the call.
    if unsafe { ShellExecuteExW(&mut request) } == 0 {
        return Err(
            if std::io::Error::last_os_error().raw_os_error() == Some(ERROR_CANCELLED as i32) {
                "Update installation was canceled."
            } else {
                "Windows could not start the approved update task."
            },
        );
    }
    if request.hProcess.is_null() {
        return Err("The update request could not be confirmed.");
    }
    // SAFETY: The successful call transferred ownership of the returned handle.
    let _process = unsafe { OwnedHandle::from_raw_handle(request.hProcess) };
    let mut exit = 0;
    // SAFETY: The process handle is live, and the exit status slot is writable.
    if unsafe { WaitForSingleObject(request.hProcess, 3000) } != WAIT_OBJECT_0
        || unsafe { GetExitCodeProcess(request.hProcess, &mut exit) } == 0
    {
        return Err("The update request could not be confirmed.");
    }
    if exit != 0 {
        return Err("Windows refused the approved update task.");
    }
    Ok(())
}

pub(super) fn activity_time(unix_seconds: u64) -> Option<String> {
    use windows_sys::Win32::{
        Foundation::{FILETIME, SYSTEMTIME},
        System::Time::FileTimeToSystemTime,
    };

    let time = unix_seconds
        .checked_add(11_644_473_600)?
        .checked_mul(10_000_000)?;
    let native = FILETIME {
        dwLowDateTime: time as u32,
        dwHighDateTime: (time >> 32) as u32,
    };
    let mut utc = SYSTEMTIME::default();
    // SAFETY: both pointers refer to valid structures for the call.
    if unsafe { FileTimeToSystemTime(&native, &mut utc) } == 0 {
        return None;
    }
    Some(format!(
        "{:04}-{:02}-{:02} {:02}:{:02}",
        utc.wYear, utc.wMonth, utc.wDay, utc.wHour, utc.wMinute,
    ))
}

pub(super) enum BackupChoice {
    BackUp,
    ChooseFolders,
    Check,
    Cancel,
}

/// Show where the encrypted archive goes before the backup starts.
pub(super) fn confirm_vault_backup(
    window: HWND,
    destination: &str,
    targets: &crate::window::backup_copies::Targets,
) -> Result<BackupChoice, &'static str> {
    const BACK_UP: i32 = 101;
    const CHOOSE: i32 = 102;
    const CHECK: i32 = 103;
    let folder = |path: &Option<String>| path.clone().unwrap_or_else(|| "not chosen".into());
    let content = format!(
        "Mexasafe makes the encrypted backup in {destination}, then copies it to:
Cloud folder: {}
USB drive folder: {} (when plugged in)

Mexasafe also backs up once a day on its own, and when you lock the vault if a day has passed. Your recovery drive is not needed, except to check a backup about once a month. Mexasafe keeps the 10 newest backups in each folder. The vault stays locked until the backup finishes.",
        folder(&targets.cloud),
        folder(&targets.drive),
    );
    task_dialog(
        window,
        wide_static!("Mexasafe · Back up vault"),
        wide_static!("Back up vault"),
        &content,
        &[
            task_button(BACK_UP, wide_static!("Back up now")),
            task_button(CHOOSE, wide_static!("Choose backup folders…")),
            task_button(CHECK, wide_static!("Check newest backup…")),
        ],
        false,
    )
    .map(|choice| match choice {
        BACK_UP => BackupChoice::BackUp,
        CHOOSE => BackupChoice::ChooseFolders,
        CHECK => BackupChoice::Check,
        _ => BackupChoice::Cancel,
    })
}

/// Ask for the cloud sync folder and the USB drive folder. Cancel keeps the
/// current choice.
pub(super) fn choose_backup_folders(
    window: HWND,
    targets: &mut crate::window::backup_copies::Targets,
) -> Result<(), &'static str> {
    if let Some(path) = pick(
        window,
        w!("Choose your OneDrive, Google Drive or Dropbox folder (its top level)"),
        true,
    )? {
        targets.cloud = Some(path);
    }
    if let Some(path) = pick(window, w!("Choose a folder on your USB backup drive"), true)? {
        targets.drive = Some(path);
    }
    Ok(())
}

pub(super) fn show_vault_backup(window: HWND, message: &str) {
    const RECOVERY_INSTRUCTIONS: i32 = 101;
    let content = format!(
        "{message}\n\nKeep the independent checkpoint and the archive available for recovery on another PC."
    );
    if task_dialog(
        window,
        wide_static!("Mexasafe · Back up vault"),
        wide_static!("Back up vault"),
        &content,
        &[task_button(
            RECOVERY_INSTRUCTIONS,
            wide_static!("View recovery instructions"),
        )],
        true,
    ) == Ok(RECOVERY_INSTRUCTIONS)
    {
        show_backup_recovery(window);
    }
}

#[derive(Clone, Copy)]
pub(super) enum IntegrityFailure {
    File,
    SharedFile,
    RetainedVersion,
    FolderFile,
    Folder,
}

pub(super) fn show_integrity_failure(window: HWND, failure: IntegrityFailure) -> bool {
    const HISTORY: i32 = 1710;
    const RECOVERY: i32 = 1711;
    let folder = matches!(failure, IntegrityFailure::Folder);
    let heading = if folder {
        wide_static!("Folder integrity check failed")
    } else {
        wide_static!("File integrity check failed")
    };
    let content = match failure {
        IntegrityFailure::File => {
            "The service could not verify this version and closed the protected session. Review retained versions or recover from a verified vault backup."
        }
        IntegrityFailure::SharedFile => {
            "The main PC could not verify this file version. Ask the vault owner to review its retained versions or verify a backup on the main PC."
        }
        IntegrityFailure::RetainedVersion => {
            "This retained version could not be verified and the preview ended. Return to version history to choose another version, or review backup recovery."
        }
        IntegrityFailure::FolderFile => {
            "The service could not verify this file version. Review earlier versions from the file's details or recover from a verified vault backup."
        }
        IntegrityFailure::Folder => {
            "The requested folder could not be verified. Review recovery from a verified vault backup with your vault administrator."
        }
    };
    let buttons = [
        task_button(RECOVERY, wide_static!("Recovery options")),
        task_button(HISTORY, wide_static!("View version history")),
    ];
    let buttons = match failure {
        IntegrityFailure::File => &buttons[..],
        IntegrityFailure::SharedFile => &[],
        _ => &buttons[..1],
    };
    match task_dialog_with_icon(
        window,
        wide_static!("Mexasafe · File check"),
        heading,
        content,
        buttons,
        true,
        TD_ERROR_ICON,
    ) {
        Ok(HISTORY) => true,
        Ok(RECOVERY) => {
            // SAFETY: IsWindow checks only the handle value. The restricted window may have closed.
            if unsafe { IsWindow(window) } != 0 {
                show_backup_recovery(window);
            }
            false
        }
        _ => false,
    }
}

pub(super) fn show_backup_recovery(window: HWND) {
    let _ = task_dialog(
        window,
        wide_static!("Mexasafe · Recover from a vault backup"),
        wide_static!("Recover from a vault backup"),
        "Ask your vault administrator to verify a separately stored backup and restore it on a clean PC. Keep the current vault available for review.\n\nSecurity keys from the backup stay locked. Once the service starts, open Recovery options and choose Replace a lost security key with the authorized offline recovery materials. Use a current security key for fresh approval when you open a protected file.",
        &[],
        true,
    );
}

pub(super) fn show_service_problem(window: HWND, problem: ServiceStatusError) -> bool {
    const CHECK_AGAIN: i32 = 101;
    const COPY_DIAGNOSTIC: i32 = 102;
    let buttons = [
        task_button(CHECK_AGAIN, wide_static!("Check again")),
        task_button(COPY_DIAGNOSTIC, wide_static!("Copy diagnostic ID")),
    ];
    let mut copy_result = "";
    let (heading, next) = match problem {
        ServiceStatusError::UnverifiedRelease => (
            wide_static!("Vault service could not be verified"),
            "Protected access is unavailable from this window. Ask your administrator to verify the signed release and repair the installation.",
        ),
        ServiceStatusError::ServiceInactive => (
            wide_static!("Vault service unavailable"),
            "Protected access is unavailable from this window. Check again after the Windows service starts.",
        ),
        _ => (
            wide_static!("Vault service unavailable"),
            "Protected access unavailable from this window. Request fresh approval when the service responds.",
        ),
    };
    loop {
        let text: Vec<u16> = format!(
            "{next}\n\n{}\nDiagnostic ID {}{copy_result}",
            problem.message(),
            problem.diagnostic_id(),
        )
        .encode_utf16()
        .chain([0])
        .collect();
        let config = TASKDIALOGCONFIG {
            cbSize: size_of::<TASKDIALOGCONFIG>() as u32,
            hwndParent: window,
            dwFlags: TDF_ALLOW_DIALOG_CANCELLATION,
            dwCommonButtons: TDCBF_CLOSE_BUTTON,
            pszWindowTitle: wide_static!("Mexasafe"),
            Anonymous1: TASKDIALOGCONFIG_0 {
                pszMainIcon: TD_ERROR_ICON,
            },
            pszMainInstruction: heading,
            pszContent: text.as_ptr(),
            cButtons: buttons.len() as u32,
            pButtons: buttons.as_ptr(),
            nDefaultButton: CHECK_AGAIN,
            ..Default::default()
        };
        let mut selected = 0;
        // SAFETY: the parent and all dialog buffers are live for the modal call.
        if unsafe { TaskDialogIndirect(&config, &mut selected, null_mut(), null_mut()) } < 0 {
            return false;
        }
        match selected {
            CHECK_AGAIN => return true,
            COPY_DIAGNOSTIC => {
                copy_result = if copy_public_text(window, problem.diagnostic_id()) {
                    "\nDiagnostic ID copied."
                } else {
                    "\nCould not copy the diagnostic ID."
                };
            }
            _ => return false,
        }
    }
}

#[path = "dialogs/save_protection.rs"]
mod save_protection;

pub(super) use save_protection::show_save_protection;

pub(super) fn copy_public_text(window: HWND, text: &str) -> bool {
    let code: Vec<u16> = text.encode_utf16().chain([0]).collect();
    // SAFETY: allocate exactly the terminated public text, lock while writing,
    // and free unless SetClipboardData transfers ownership to the system.
    unsafe {
        let memory = GlobalAlloc(GMEM_MOVEABLE, size_of_val(code.as_slice()));
        if memory.is_null() {
            return false;
        }
        let buffer = GlobalLock(memory).cast::<u16>();
        let mut copied = false;
        if !buffer.is_null() {
            buffer.copy_from_nonoverlapping(code.as_ptr(), code.len());
            GlobalUnlock(memory);
            if OpenClipboard(window) != 0 {
                copied = EmptyClipboard() != 0
                    && !SetClipboardData(u32::from(CF_UNICODETEXT), memory).is_null();
                CloseClipboard();
            }
        }
        if !copied {
            GlobalFree(memory);
        }
        copied
    }
}

const CONTINUE_CHOICE: i32 = 1200;
const FIRST_CHOICE: i32 = 1300;

pub(super) enum EditSource {
    Saved,
    Checkpoint,
}

const OPEN_SAVED_VERSION: i32 = 1301;
const RESUME_CHECKPOINT: i32 = 1302;
const RESUME_HEADING: i32 = 1303;
const RESUME_FILE: i32 = 1304;
const RESUME_ICON: i32 = 1305;

pub(super) fn choose_edit_source(
    window: HWND,
    app: &profiles::Entry,
    file_name: Option<&[u16]>,
) -> Result<Option<EditSource>, &'static str> {
    let file = Zeroizing::new(
        "File: "
            .encode_utf16()
            .chain(file_name.unwrap_or(&[]).iter().copied())
            .chain([0])
            .collect::<Vec<_>>(),
    );
    let app_label: Vec<_> = "Approved app: "
        .encode_utf16()
        .chain(app.label.encode_utf16())
        .chain([0])
        .collect();
    let labels = ResumeLabels {
        file: if file_name.is_some() {
            file.as_ptr()
        } else {
            wide_static!("File: Selected protected file")
        },
        app: app_label.as_ptr(),
        checkpoint: app.checkpoint_resume,
    };
    let template = EntryDialogTemplate::new(298, 156);
    // SAFETY: The aligned template and terminated labels live through the modal call.
    let result = unsafe {
        DialogBoxIndirectParamW(
            GetModuleHandleW(null()),
            &raw const template.dialog,
            window,
            Some(resume_dialog),
            std::ptr::from_ref(&labels).addr() as LPARAM,
        )
    };
    match result as i32 {
        OPEN_SAVED_VERSION => Ok(Some(EditSource::Saved)),
        RESUME_CHECKPOINT if app.checkpoint_resume => Ok(Some(EditSource::Checkpoint)),
        IDCANCEL => Ok(None),
        _ => Err("Could not display the saved version and checkpoint choices."),
    }
}

struct ResumeLabels {
    file: *const u16,
    app: *const u16,
    checkpoint: bool,
}

#[cfg(test)]
#[test]
#[ignore = "requires a Windows desktop and manual dialog input"]
fn resume_editing_fixture() {
    super::appearance::initialize();
    let mut app = profiles::Entry {
        profile: ProfileId([1; 16]),
        label: "Approved document app".to_owned(),
        edit_granted: true,
        checkpoint_resume: true,
    };
    let file_name: Vec<_> = "Project notes & updates.txt".encode_utf16().collect();
    assert!(matches!(
        choose_edit_source(null_mut(), &app, Some(&file_name)),
        Ok(Some(EditSource::Checkpoint))
    ));
    app.checkpoint_resume = false;
    assert!(matches!(
        choose_edit_source(null_mut(), &app, None),
        Ok(Some(EditSource::Saved))
    ));
    super::appearance::release();
}

unsafe extern "system" fn resume_dialog(
    window: HWND,
    message: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> isize {
    use super::appearance;
    use windows_sys::Win32::Graphics::Gdi::{COLOR_WINDOW, FillRect, GetSysColorBrush};
    use windows_sys::Win32::{
        System::SystemServices::{SS_CENTER, SS_ENDELLIPSIS, SS_NOPREFIX, SS_OWNERDRAW},
        UI::Controls::DRAWITEMSTRUCT,
    };

    // SAFETY: Win32 sends the creation context and drawing structures synchronously.
    // The dialog owns the controls during callbacks.
    unsafe {
        match message {
            WM_INITDIALOG => {
                let labels = &*(lparam as *const ResumeLabels);
                SetWindowTextW(window, wide_static!("Mexasafe · Resume editing"));
                let status = if labels.checkpoint {
                    wide_static!(
                        "Mexasafe checks for a protected checkpoint after hardware-key approval."
                    )
                } else {
                    wide_static!("This approved app opens the saved version.")
                };
                let controls = [
                    (
                        wide_static!("STATIC"),
                        wide_static!("Resume editing"),
                        SS_CENTER,
                        RESUME_HEADING,
                        [14, 55, 270, 21],
                    ),
                    (
                        wide_static!("STATIC"),
                        wide_static!(""),
                        SS_OWNERDRAW,
                        RESUME_ICON,
                        [124, 13, 50, 37],
                    ),
                    (
                        wide_static!("STATIC"),
                        labels.file,
                        SS_CENTER | SS_NOPREFIX | SS_ENDELLIPSIS,
                        RESUME_FILE,
                        [14, 79, 270, 15],
                    ),
                    (
                        wide_static!("STATIC"),
                        labels.app,
                        SS_CENTER | SS_NOPREFIX | SS_ENDELLIPSIS,
                        0,
                        [14, 96, 270, 14],
                    ),
                    (
                        wide_static!("STATIC"),
                        status,
                        SS_CENTER,
                        0,
                        [14, 113, 270, 16],
                    ),
                    (
                        wide_static!("BUTTON"),
                        wide_static!("Open saved version"),
                        WS_TABSTOP,
                        OPEN_SAVED_VERSION,
                        [42, 132, 103, 18],
                    ),
                    (
                        wide_static!("BUTTON"),
                        wide_static!("Resume checkpoint"),
                        WS_TABSTOP
                            | BS_OWNERDRAW as u32
                            | if labels.checkpoint { 0 } else { WS_DISABLED },
                        RESUME_CHECKPOINT,
                        [153, 132, 103, 18],
                    ),
                ];
                if !build_controls(window, &controls) {
                    EndDialog(window, -1);
                    return 1;
                }
                SendMessageW(
                    GetDlgItem(window, RESUME_HEADING),
                    WM_SETFONT,
                    appearance::font(true, false) as WPARAM,
                    1,
                );
                SendMessageW(
                    GetDlgItem(window, RESUME_FILE),
                    WM_SETFONT,
                    appearance::font(false, true) as WPARAM,
                    1,
                );
                1
            }
            WM_CTLCOLORDLG | WM_CTLCOLORSTATIC => GetSysColorBrush(COLOR_WINDOW) as isize,
            WM_DRAWITEM if wparam == RESUME_ICON as usize => {
                let draw = &*(lparam as *const DRAWITEMSTRUCT);
                FillRect(draw.hDC, &draw.rcItem, GetSysColorBrush(COLOR_WINDOW));
                appearance::paint_resume_file_icon(draw.hDC, draw.rcItem);
                1
            }
            WM_DRAWITEM => appearance::draw_button(lparam),
            WM_CLOSE => {
                SetDlgItemTextW(window, RESUME_FILE, wide_static!(""));
                EndDialog(window, IDCANCEL as isize);
                1
            }
            WM_COMMAND => match wparam as u16 as i32 {
                result @ (OPEN_SAVED_VERSION | RESUME_CHECKPOINT | IDCANCEL) => {
                    SetDlgItemTextW(window, RESUME_FILE, wide_static!(""));
                    EndDialog(window, result as isize);
                    1
                }
                _ => 0,
            },
            _ => 0,
        }
    }
}

pub(super) enum AppChoice {
    Profile(ProfileId),
    NextPage,
    FirstPage,
}

#[path = "dialogs/app_picker.rs"]
mod app_picker;

pub(super) use app_picker::{AppPickerScope, choose_app};

pub(super) enum WorkspaceHandoffChoice {
    Open(ProfileId, Mode),
    NextPage,
}

pub(super) fn choose_workspace_handoff(
    window: HWND,
    page: &profiles::WorkspaceHandoffPage,
) -> Result<Option<WorkspaceHandoffChoice>, &'static str> {
    let mut options = Vec::new();
    let mut captions = Vec::new();
    for entry in &page.apps.entries {
        let label = entry.label.replace('&', "&&");
        options.push(WorkspaceHandoffChoice::Open(entry.profile, Mode::View));
        captions.push(format!("{label} · View"));
        if entry.edit_granted {
            options.push(WorkspaceHandoffChoice::Open(entry.profile, Mode::Edit));
            captions.push(format!("{label} · View and edit"));
        }
    }
    if page.apps.more {
        options.push(WorkspaceHandoffChoice::NextPage);
        captions.push("Next page".into());
    }
    let review: Vec<u16> = format!(
        "The next app opens this version after separate hardware-key approval.\n\nVersion {:032x}",
        u128::from_be_bytes(page.version.0),
    )
    .encode_utf16()
    .chain([0])
    .collect();
    let choice = choose_option(
        window,
        wide_static!("Choose protected app"),
        review.as_ptr(),
        &captions,
        None,
    )?;
    Ok(choice.and_then(|index| options.into_iter().nth(index)))
}

#[cfg(test)]
#[test]
#[ignore = "requires the disposable Windows software-key broker and console runner"]
fn live_workspace_handoff_picker_fixture() {
    use vault_protocol::{RequestId, SessionId, VersionId, broker::OpenReceipt};

    let path = std::env::var_os("MEXASAFE_PICKER_FIXTURE_SOURCE").expect("fixture receipt path");
    let receipt = std::fs::read_to_string(path).expect("fixture receipt");
    let fields = receipt.split_whitespace().collect::<Vec<_>>();
    let [request, session] = fields.as_slice() else {
        panic!("expected an open receipt");
    };
    let id = |text: &str| {
        u128::from_str_radix(text, 16)
            .expect("receipt ID")
            .to_be_bytes()
    };
    let source = OpenReceipt {
        request: RequestId(id(request)),
        session: SessionId(id(session)),
    };
    let page = vault_cli::workspace_handoff_profiles(source, None, None).expect("handoff profiles");
    let [entry] = page.apps.entries.as_slice() else {
        panic!("expected one eligible helper");
    };
    assert!(entry.edit_granted);
    assert_eq!(entry.label, "Approved helper fixture");
    assert!(
        vault_cli::workspace_handoff_profiles(source, None, Some(VersionId([11; 16]))).is_err()
    );
    assert!(
        vault_cli::submit_versioned_workspace_handoff(
            source,
            page.version,
            ProfileId([18; 16]),
            Mode::Edit,
        )
        .is_err()
    );
    assert!(
        choose_workspace_handoff(null_mut(), &page)
            .expect("cancel picker")
            .is_none()
    );
    let Some(WorkspaceHandoffChoice::Open(profile, Mode::Edit)) =
        choose_workspace_handoff(null_mut(), &page).expect("choose helper")
    else {
        panic!("expected the edit choice");
    };
    assert_eq!(profile, entry.profile);
    let recipient =
        vault_cli::submit_versioned_workspace_handoff(source, page.version, profile, Mode::Edit)
            .expect("accept configured helper");
    assert_ne!(recipient.session, source.session);
}

pub(super) enum SharedAppChoice {
    Profile(ProfileId),
    NextPage,
}

pub(super) fn choose_shared_app(
    window: HWND,
    page: &profiles::Page,
) -> Result<Option<SharedAppChoice>, &'static str> {
    choose_read_only_app(
        window,
        page,
        wide_static!("Choose an approved app, then verify with your security key."),
    )
}

pub(super) fn choose_shared_access(
    window: HWND,
    entry: &profiles::Entry,
) -> Result<Option<Mode>, &'static str> {
    if !entry.edit_granted {
        return Ok(Some(Mode::View));
    }
    const VIEW: i32 = 101;
    const EDIT: i32 = 102;
    let buttons = [
        task_button(VIEW, wide_static!("Open for viewing")),
        task_button(EDIT, wide_static!("Request editing")),
    ];
    let text = format!(
        "{}\n\nEditing requires approval from the main PC.",
        entry.label
    );
    task_dialog(
        window,
        wide_static!("Mexasafe · Shared file"),
        wide_static!("Choose access for this file"),
        &text,
        &buttons,
        false,
    )
    .map(|choice| match choice {
        VIEW => Some(Mode::View),
        EDIT => Some(Mode::Edit),
        _ => None,
    })
}

pub(super) fn choose_preview_app(
    window: HWND,
    page: &profiles::Page,
) -> Result<Option<SharedAppChoice>, &'static str> {
    choose_read_only_app(
        window,
        page,
        wide_static!("Continue to hardware approval for read-only preview."),
    )
}

pub(super) fn choose_review_app(
    window: HWND,
    page: &document::app_policy::Page,
) -> Result<Option<SharedAppChoice>, &'static str> {
    let rows = page
        .entries
        .iter()
        .map(|entry| {
            let access = if !entry.verified {
                "None"
            } else if entry.editable {
                "View and edit"
            } else {
                "View only"
            };
            let status = if entry.verified {
                "Verified at startup"
            } else {
                "Unavailable"
            };
            [entry.label.as_str(), access, status]
        })
        .collect();
    match show_app_table(
        window,
        &AppTable {
            rows,
            more: page.more,
            review_request: false,
        },
    )? {
        value if value == IDCANCEL as isize => Ok(None),
        value if value == APP_TABLE_MORE as isize && page.more => {
            Ok(Some(SharedAppChoice::NextPage))
        }
        value => value
            .checked_sub(FIRST_CHOICE as isize)
            .and_then(|index| usize::try_from(index).ok())
            .and_then(|index| page.entries.get(index))
            .map(|entry| Some(SharedAppChoice::Profile(entry.profile)))
            .ok_or("Could not display the approved apps table."),
    }
}

fn review_discovered_apps(window: HWND, page: &profiles::Page) -> AppRequirementsAction {
    let access = |entry: &profiles::Entry| {
        if entry.edit_granted {
            "View and edit"
        } else {
            "View only"
        }
    };
    let table = AppTable {
        rows: page
            .entries
            .iter()
            .map(|entry| [entry.label.as_str(), access(entry), "Configured"])
            .collect(),
        more: page.more,
        review_request: true,
    };
    loop {
        // SAFETY: The modal table and details dialog can process owner closure.
        if !window.is_null() && unsafe { IsWindow(window) } == 0 {
            return AppRequirementsAction::Close;
        }
        let choice = match show_app_table(window, &table) {
            Ok(choice) => choice,
            Err(reason) => {
                let _ = task_dialog(
                    window,
                    wide_static!("Mexasafe · Approved apps"),
                    wide_static!("Approved apps"),
                    reason,
                    &[],
                    true,
                );
                return AppRequirementsAction::Close;
            }
        };
        match choice {
            choice if choice == IDCANCEL as isize => return AppRequirementsAction::Close,
            choice if choice == APP_TABLE_MORE as isize => return AppRequirementsAction::NextPage,
            choice if choice == APP_TABLE_REQUEST as isize => return AppRequirementsAction::Draft,
            choice => {
                let Some(entry) = choice
                    .checked_sub(FIRST_CHOICE as isize)
                    .and_then(|index| usize::try_from(index).ok())
                    .and_then(|index| page.entries.get(index))
                else {
                    return AppRequirementsAction::Close;
                };
                let content = format!(
                    "App: {}\nAllowed access: {}\nProfile ID: {:032x}\n\nMexasafe checks the program and asks for your security key when the file opens.",
                    entry.label,
                    access(entry),
                    u128::from_be_bytes(entry.profile.0),
                );
                // SAFETY: The modal table can process messages that close its owner.
                if unsafe { IsWindow(window) } == 0 && !window.is_null() {
                    return AppRequirementsAction::Close;
                }
                let _ = task_dialog(
                    window,
                    wide_static!("Mexasafe · Approved apps"),
                    wide_static!("App details"),
                    &content,
                    &[],
                    true,
                );
            }
        }
    }
}

struct AppTable<'a> {
    rows: Vec<[&'a str; 3]>,
    more: bool,
    review_request: bool,
}

fn show_app_table(window: HWND, table: &AppTable<'_>) -> Result<isize, &'static str> {
    use windows_sys::Win32::UI::Controls::{
        ICC_LISTVIEW_CLASSES, INITCOMMONCONTROLSEX, InitCommonControlsEx,
    };
    let controls = INITCOMMONCONTROLSEX {
        dwSize: size_of::<INITCOMMONCONTROLSEX>() as u32,
        dwICC: ICC_LISTVIEW_CLASSES,
    };
    let template = EntryDialogTemplate::new(392, 212);
    // SAFETY: The aligned template and table live until the modal call returns.
    let choice = unsafe {
        if InitCommonControlsEx(&controls) == 0 {
            return Err("Could not initialize the approved apps table.");
        }
        DialogBoxIndirectParamW(
            GetModuleHandleW(null()),
            &raw const template.dialog,
            window,
            Some(review_app_table),
            std::ptr::from_ref(table).addr() as LPARAM,
        )
    };
    (choice >= 0)
        .then_some(choice)
        .ok_or("Could not display the approved apps table.")
}

const APP_TABLE_LIST: i32 = 1203;
const APP_TABLE_MORE: i32 = 1204;
const APP_TABLE_HEADING: i32 = 1205;
const APP_TABLE_SUBTITLE: i32 = 1206;
const APP_TABLE_REQUEST: i32 = 1207;

unsafe extern "system" fn review_app_table(
    window: HWND,
    message: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> isize {
    use windows_sys::Win32::UI::{
        Controls::{
            LVM_GETNEXTITEM, LVN_ITEMCHANGED, LVNI_SELECTED, LVS_NOSORTHEADER, LVS_REPORT,
            LVS_SHOWSELALWAYS, LVS_SINGLESEL, NMHDR, WC_LISTVIEWW,
        },
        Input::KeyboardAndMouse::EnableWindow,
    };
    // SAFETY: The dialog and all controls live on this thread. The input page is borrowed during initialization only.
    unsafe {
        let selected = || {
            SendMessageW(
                GetDlgItem(window, APP_TABLE_LIST),
                LVM_GETNEXTITEM,
                usize::MAX,
                LVNI_SELECTED as LPARAM,
            )
        };
        match message {
            WM_INITDIALOG => {
                let table = &*(lparam as *const AppTable<'_>);
                let controls = [
                    (
                        wide_static!("STATIC"),
                        wide_static!("Approved apps"),
                        0,
                        APP_TABLE_HEADING,
                        [12, 8, 280, 24],
                    ),
                    (
                        wide_static!("STATIC"),
                        wide_static!("Vault settings · Selected file"),
                        0,
                        APP_TABLE_SUBTITLE,
                        [12, 36, 310, 12],
                    ),
                    (
                        WC_LISTVIEWW,
                        wide_static!(""),
                        WS_TABSTOP
                            | WS_BORDER
                            | LVS_REPORT
                            | LVS_SINGLESEL
                            | LVS_SHOWSELALWAYS
                            | LVS_NOSORTHEADER,
                        APP_TABLE_LIST,
                        [12, 54, 368, 104],
                    ),
                    (
                        wide_static!("BUTTON"),
                        wide_static!("View app details"),
                        WS_TABSTOP | WS_DISABLED,
                        IDOK,
                        [12, 181, 91, 20],
                    ),
                    (
                        wide_static!("BUTTON"),
                        wide_static!("More apps…"),
                        WS_TABSTOP,
                        APP_TABLE_MORE,
                        [109, 181, 72, 20],
                    ),
                    (
                        wide_static!("BUTTON"),
                        wide_static!("Review approval request"),
                        WS_TABSTOP | BS_OWNERDRAW as u32,
                        APP_TABLE_REQUEST,
                        [256, 179, 124, 24],
                    ),
                    (
                        wide_static!("BUTTON"),
                        wide_static!("Close"),
                        WS_TABSTOP | BS_DEFPUSHBUTTON as u32,
                        IDCANCEL,
                        [187, 181, 63, 20],
                    ),
                    (
                        wide_static!("STATIC"),
                        if table.review_request {
                            wide_static!(
                                "Mexasafe checks the program and your security key each time a protected file opens."
                            )
                        } else {
                            wide_static!("")
                        },
                        0,
                        0,
                        [12, 164, 368, 13],
                    ),
                ];
                SetWindowTextW(window, wide_static!("Mexasafe · Approved apps"));
                if !build_controls(window, &controls)
                    || !fill_detail_table(
                        window,
                        APP_TABLE_LIST,
                        [
                            (wide_static!("App"), 172),
                            (wide_static!("Allowed access"), 91),
                            (wide_static!("Status"), 89),
                        ],
                        table.rows.iter().copied(),
                    )
                {
                    EndDialog(window, -1);
                } else {
                    let mut owner = RECT::default();
                    let mut bounds = RECT::default();
                    if GetWindowRect(GetWindow(window, GW_OWNER), &mut owner) != 0
                        && GetWindowRect(window, &mut bounds) != 0
                    {
                        let x = owner.left
                            + (owner.right - owner.left - (bounds.right - bounds.left)) / 2;
                        let y = owner.top
                            + (owner.bottom - owner.top - (bounds.bottom - bounds.top)) / 2;
                        SetWindowPos(
                            window,
                            null_mut(),
                            x,
                            y,
                            0,
                            0,
                            SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE,
                        );
                    }
                    SendMessageW(
                        GetDlgItem(window, APP_TABLE_HEADING),
                        WM_SETFONT,
                        super::appearance::font(true, false) as WPARAM,
                        1,
                    );
                    for id in [
                        APP_TABLE_SUBTITLE,
                        APP_TABLE_LIST,
                        IDOK,
                        IDCANCEL,
                        APP_TABLE_MORE,
                    ] {
                        SendMessageW(
                            GetDlgItem(window, id),
                            WM_SETFONT,
                            super::appearance::font(false, false) as WPARAM,
                            1,
                        );
                    }
                    if !table.more {
                        ShowWindow(GetDlgItem(window, APP_TABLE_MORE), SW_HIDE);
                    }
                    if !table.review_request {
                        ShowWindow(GetDlgItem(window, APP_TABLE_REQUEST), SW_HIDE);
                    }
                }
                1
            }
            WM_CTLCOLORSTATIC | WM_CTLCOLORDLG => super::appearance::control_color(wparam),
            WM_DRAWITEM => super::appearance::draw_button(lparam),
            WM_NOTIFY
                if wparam == APP_TABLE_LIST as usize
                    && (*(lparam as *const NMHDR)).code == LVN_ITEMCHANGED =>
            {
                EnableWindow(GetDlgItem(window, IDOK), i32::from(selected() >= 0));
                1
            }
            WM_COMMAND if wparam as u16 as i32 == IDOK => {
                let index = selected();
                if index >= 0 {
                    EndDialog(window, FIRST_CHOICE as isize + index);
                }
                1
            }
            WM_COMMAND
                if [IDCANCEL, APP_TABLE_MORE, APP_TABLE_REQUEST]
                    .contains(&(wparam as u16 as i32)) =>
            {
                EndDialog(window, wparam as u16 as isize);
                1
            }
            WM_CLOSE => {
                EndDialog(window, IDCANCEL as isize);
                1
            }
            _ => 0,
        }
    }
}

fn fill_detail_table<'a>(
    window: HWND,
    control: i32,
    columns: [(*const u16, i32); 3],
    rows: impl IntoIterator<Item = [&'a str; 3]>,
) -> bool {
    use windows_sys::Win32::UI::Controls::{
        LVCF_TEXT, LVCF_WIDTH, LVCOLUMNW, LVIF_TEXT, LVITEMW, LVM_INSERTCOLUMNW, LVM_INSERTITEMW,
        LVM_SETEXTENDEDLISTVIEWSTYLE, LVM_SETITEMTEXTW, LVS_EX_FULLROWSELECT, LVS_EX_GRIDLINES,
    };
    // SAFETY: The live list view copies the labels synchronously. Dialog and list dimensions use the native font scale.
    unsafe {
        let list = GetDlgItem(window, control);
        SendMessageW(
            list,
            LVM_SETEXTENDEDLISTVIEWSTYLE,
            0,
            (LVS_EX_FULLROWSELECT | LVS_EX_GRIDLINES) as LPARAM,
        );
        for (index, (label, width)) in columns.into_iter().enumerate() {
            let mut size = RECT {
                right: width,
                ..Default::default()
            };
            if MapDialogRect(window, &mut size) == 0 {
                return false;
            }
            let column = LVCOLUMNW {
                mask: LVCF_TEXT | LVCF_WIDTH,
                cx: size.right,
                pszText: label.cast_mut(),
                ..Default::default()
            };
            if SendMessageW(
                list,
                LVM_INSERTCOLUMNW,
                index,
                std::ptr::from_ref(&column).addr() as LPARAM,
            ) < 0
            {
                return false;
            }
        }
        for (index, labels) in rows.into_iter().enumerate() {
            for (subitem, label) in labels.into_iter().enumerate() {
                let mut text: Vec<_> = label.encode_utf16().chain([0]).collect();
                let item = LVITEMW {
                    mask: LVIF_TEXT,
                    iItem: index as i32,
                    iSubItem: subitem as i32,
                    pszText: text.as_mut_ptr(),
                    ..Default::default()
                };
                let ptr = std::ptr::from_ref(&item).addr() as LPARAM;
                if subitem == 0 {
                    if SendMessageW(list, LVM_INSERTITEMW, 0, ptr) < 0 {
                        return false;
                    }
                } else if SendMessageW(list, LVM_SETITEMTEXTW, index, ptr) == 0 {
                    return false;
                }
            }
        }
    }
    true
}

fn choose_read_only_app(
    window: HWND,
    page: &profiles::Page,
    instruction: *const u16,
) -> Result<Option<SharedAppChoice>, &'static str> {
    let mut captions: Vec<_> = page
        .entries
        .iter()
        .map(|entry| entry.label.replace('&', "&&"))
        .collect();
    if page.more {
        captions.push("Next page".into());
    }
    let choice = choose_option(
        window,
        wide_static!("Choose protected app"),
        instruction,
        &captions,
        None,
    )?;
    Ok(choice.map(|index| {
        page.entries
            .get(index)
            .map_or(SharedAppChoice::NextPage, |entry| {
                SharedAppChoice::Profile(entry.profile)
            })
    }))
}

pub(super) enum DatabaseChoice {
    Resource(ResourceId),
    NextPage,
}

#[path = "dialogs/shared_files.rs"]
mod shared_files;

pub(super) use shared_files::{SharedFileChoice, choose_shared_file};

pub(super) fn choose_database(
    window: HWND,
    page: &resources::Page,
) -> Result<Option<DatabaseChoice>, &'static str> {
    let mut captions: Vec<_> = page
        .entries
        .iter()
        .map(|entry| format!("{:032x}", u128::from_be_bytes(entry.resource.0)))
        .collect();
    if page.more {
        captions.push("Next page".into());
    }
    let selected = choose_option(
        window,
        wide_static!("Choose a protected database"),
        wide_static!(
            "Choose a database to review its permissions. Hardware approval is required to open it."
        ),
        &captions,
        None,
    )?;
    Ok(selected.map(|index| {
        page.entries
            .get(index)
            .map_or(DatabaseChoice::NextPage, |entry| {
                DatabaseChoice::Resource(entry.resource)
            })
    }))
}

pub(super) fn choose_imported_file(
    window: HWND,
    captions: &[String],
) -> Result<Option<usize>, &'static str> {
    choose_option(
        window,
        wide_static!("Select a protected copy"),
        wide_static!("Choose a file to check its app access."),
        captions,
        None,
    )
}

pub(super) fn choose_option(
    window: HWND,
    heading: *const u16,
    description: *const u16,
    captions: &[String],
    selected: Option<usize>,
) -> Result<Option<usize>, &'static str> {
    let captions: Vec<Vec<u16>> = captions
        .iter()
        .map(|caption| caption.encode_utf16().chain([0]).collect())
        .collect();
    let options: Vec<_> = captions
        .iter()
        .enumerate()
        .map(|(index, caption)| task_button(FIRST_CHOICE + index as i32, caption.as_ptr()))
        .collect();
    let current = selected.map(|index| FIRST_CHOICE + index as i32);
    let next = task_button(CONTINUE_CHOICE, wide_static!("Continue"));
    // Title the window like the other Mexasafe dialogs: "Mexasafe · <heading>".
    let title: Vec<u16> = "Mexasafe · "
        .encode_utf16()
        // SAFETY: callers pass a NUL-terminated heading that outlives this call.
        .chain(
            (0..)
                .map(|i| unsafe { *heading.add(i) })
                .take_while(|&c| c != 0),
        )
        .chain([0])
        .collect();
    let dialog = TASKDIALOGCONFIG {
        cbSize: size_of::<TASKDIALOGCONFIG>() as u32,
        hwndParent: window,
        dwFlags: TDF_ALLOW_DIALOG_CANCELLATION
            | if current.is_none() {
                TDF_NO_DEFAULT_RADIO_BUTTON
            } else {
                0
            },
        dwCommonButtons: TDCBF_CANCEL_BUTTON,
        pszWindowTitle: title.as_ptr(),
        pszMainInstruction: heading,
        pszContent: description,
        pButtons: &next,
        cButtons: 1,
        nDefaultButton: CONTINUE_CHOICE,
        pRadioButtons: options.as_ptr(),
        cRadioButtons: options.len() as u32,
        nDefaultRadioButton: current.unwrap_or_default(),
        pfCallback: Some(choice_callback),
        lpCallbackData: isize::from(current.is_some()),
        ..Default::default()
    };
    let mut button = 0;
    let mut radio = 0;
    // SAFETY: the dialog borrows captions, options and output buffers only for this call.
    if unsafe { TaskDialogIndirect(&dialog, &mut button, &mut radio, null_mut()) } < 0 {
        return Err("Could not display the choices.");
    }
    if button != CONTINUE_CHOICE {
        return Ok(None);
    }
    let index = radio
        .checked_sub(FIRST_CHOICE)
        .and_then(|index| usize::try_from(index).ok())
        .filter(|&index| index < options.len())
        .ok_or("Select an option to continue.")?;
    Ok(Some(index))
}

unsafe extern "system" fn choice_callback(
    window: HWND,
    message: u32,
    _: WPARAM,
    _: LPARAM,
    has_selection: isize,
) -> windows_sys::core::HRESULT {
    let enabled = match message as i32 {
        TDN_CREATED => has_selection,
        TDN_RADIO_BUTTON_CLICKED => 1,
        _ => return 0,
    };
    // SAFETY: the callback receives the live task dialog handle.
    unsafe {
        SendMessageW(
            window,
            TDM_ENABLE_BUTTON as u32,
            CONTINUE_CHOICE as usize,
            enabled,
        )
    };
    0
}

pub(super) fn show_share_access_revoked(window: HWND, discarded: bool) {
    if share_review::show_access_revoked(window, discarded).is_ok() {
        return;
    }
    let content = if discarded {
        "The vault owner revoked access to this file. This session ended and unsaved changes were discarded.\n\nContact the vault owner to request access again."
    } else {
        "The vault owner revoked access to this file. This session ended.\n\nContact the vault owner to request access again."
    };
    let _ = task_dialog_with_icon(
        window,
        wide_static!("Mexasafe · Access unavailable"),
        wide_static!("Access unavailable"),
        content,
        &[],
        true,
        TD_ERROR_ICON,
    );
}

pub(super) fn task_dialog(
    window: HWND,
    title: *const u16,
    heading: *const u16,
    content: &str,
    buttons: &[TASKDIALOG_BUTTON],
    is_receipt: bool,
) -> Result<i32, &'static str> {
    task_dialog_with_icon(window, title, heading, content, buttons, is_receipt, null())
}

pub(super) fn offer_recovery_setup(window: HWND) -> Result<bool, &'static str> {
    show_collection_setup(window, None)
}

pub(super) fn finish_collection_setup(
    window: HWND,
    version: [u8; 16],
) -> Result<bool, &'static str> {
    show_collection_setup(window, Some(version))
}

fn show_collection_setup(window: HWND, version: Option<[u8; 16]>) -> Result<bool, &'static str> {
    let template = EntryDialogTemplate::new(384, 200);
    // SAFETY: The aligned template and version remain live throughout the modal call.
    let result = unsafe {
        DialogBoxIndirectParamW(
            GetModuleHandleW(null()),
            &raw const template.dialog,
            window,
            Some(collection_setup_proc),
            (&raw const version) as LPARAM,
        )
    };
    (result >= 0)
        .then_some(result == IDOK as isize)
        .ok_or("Could not display folder setup.")
}

unsafe extern "system" fn collection_setup_proc(
    window: HWND,
    message: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> isize {
    use windows_sys::Win32::System::SystemServices::{
        SS_CENTER, SS_ETCHEDFRAME, SS_ETCHEDHORZ, SS_NOPREFIX,
    };

    const HEADING: i32 = 110;
    const CURRENT_STEP: i32 = 111;
    const OPTION_HEADING: i32 = 112;
    const OFFLINE_HELP: i32 = 113;
    let label = wide_static!("STATIC");
    let button = wide_static!("BUTTON");
    // SAFETY: Win32 supplies the live dialog and the message's native parameters.
    unsafe {
        match message {
            WM_INITDIALOG => {
                let version = *(lparam as *const Option<[u8; 16]>);
                let finished = version.is_some();
                let details = version.map(|version| {
                    format!("Committed version {:032x}", u128::from_be_bytes(version))
                        .encode_utf16()
                        .chain([0])
                        .collect::<Vec<_>>()
                });
                SetWindowTextW(window, wide_static!("Mexasafe · Vault setup"));
                let mut controls = vec![
                    (
                        label,
                        wide_static!("✓  Create vault"),
                        SS_CENTER,
                        0,
                        [14, 12, 115, 16],
                    ),
                    (
                        label,
                        if finished {
                            wide_static!("✓  Set up recovery")
                        } else {
                            wide_static!("2  Set up recovery")
                        },
                        SS_CENTER,
                        if finished { 0 } else { CURRENT_STEP },
                        [134, 12, 116, 16],
                    ),
                    (
                        label,
                        wide_static!("3  Finish"),
                        SS_CENTER,
                        if finished { CURRENT_STEP } else { 0 },
                        [255, 12, 115, 16],
                    ),
                    (label, wide_static!(""), SS_ETCHEDHORZ, 0, [14, 30, 356, 1]),
                    (
                        label,
                        if finished {
                            wide_static!("Folder setup complete")
                        } else {
                            wide_static!("Set up recovery")
                        },
                        SS_NOPREFIX,
                        HEADING,
                        [14, 41, 356, 27],
                    ),
                    (
                        label,
                        if finished {
                            wide_static!("✓  Offline recovery verified. First file protected.")
                        } else {
                            wide_static!("✓  Security key set up. Removing it locks the vault.")
                        },
                        SS_NOPREFIX,
                        0,
                        [14, 77, 356, 16],
                    ),
                    (
                        label,
                        wide_static!(""),
                        SS_ETCHEDFRAME,
                        0,
                        [14, 101, 356, 55],
                    ),
                    (
                        label,
                        if finished {
                            wide_static!("The original file stays outside vault protection")
                        } else {
                            wide_static!("Offline recovery package")
                        },
                        SS_NOPREFIX,
                        OPTION_HEADING,
                        [23, 108, 330, 15],
                    ),
                    (
                        label,
                        if let Some(details) = &details {
                            details.as_ptr()
                        } else {
                            wide_static!(
                                "Use your prepared package and separate unlock key to set up the Mexasafe folder."
                            )
                        },
                        SS_NOPREFIX,
                        0,
                        [23, 128, 334, 25],
                    ),
                    (
                        button,
                        if finished {
                            wide_static!("Close")
                        } else {
                            wide_static!("Back")
                        },
                        WS_TABSTOP,
                        IDCANCEL,
                        [14, 171, 76, 20],
                    ),
                    (
                        button,
                        if finished {
                            wide_static!("Open in File Explorer")
                        } else {
                            wide_static!("Use recovery package")
                        },
                        WS_TABSTOP | BS_OWNERDRAW as u32,
                        IDOK,
                        [230, 168, 140, 23],
                    ),
                ];
                if !finished {
                    controls.push((
                        button,
                        wide_static!("Prepare on custody PC"),
                        WS_TABSTOP,
                        OFFLINE_HELP,
                        [99, 171, 122, 20],
                    ));
                }
                if !build_controls(window, &controls) {
                    EndDialog(window, -1);
                    return 1;
                }
                for (id, font) in [
                    (HEADING, appearance::font(true, false)),
                    (CURRENT_STEP, appearance::emphasis_font()),
                    (OPTION_HEADING, appearance::emphasis_font()),
                ] {
                    SendMessageW(GetDlgItem(window, id), WM_SETFONT, font as WPARAM, 0);
                }
                1
            }
            WM_CTLCOLORDLG | WM_CTLCOLORSTATIC => appearance::control_color(wparam),
            WM_DRAWITEM => appearance::draw_button(lparam),
            WM_CLOSE => EndDialog(window, IDCANCEL as isize) as isize,
            WM_COMMAND if wparam as u16 as i32 == OFFLINE_HELP => {
                let _ = task_dialog(
                    window,
                    wide_static!("Mexasafe · Vault setup"),
                    wide_static!("Prepare recovery media offline"),
                    "On the custody PC, run the trusted Mexasafe utility with:\n\nvault-service.exe offline-recovery-ui\n\nUse the vault, custodian, recovery record, and key generation IDs from your deployment policy. Store the encrypted package and its binary unlock key on separate custody volumes. Return here to set up the Mexasafe folder.",
                    &[],
                    true,
                );
                1
            }
            WM_COMMAND if matches!(wparam as u16 as i32, IDOK | IDCANCEL) => {
                EndDialog(window, wparam as u16 as isize) as isize
            }
            _ => 0,
        }
    }
}

pub(super) fn action_cards(
    window: HWND,
    title: *const u16,
    heading: *const u16,
    content: &str,
    buttons: &[TASKDIALOG_BUTTON],
) -> Result<i32, &'static str> {
    use windows_sys::Win32::UI::Controls::TDF_POSITION_RELATIVE_TO_WINDOW;
    let content: Vec<_> = content.encode_utf16().chain([0]).collect();
    let dialog = TASKDIALOGCONFIG {
        cbSize: size_of::<TASKDIALOGCONFIG>() as u32,
        hwndParent: window,
        dwFlags: TDF_ALLOW_DIALOG_CANCELLATION
            | TDF_USE_COMMAND_LINKS
            | TDF_POSITION_RELATIVE_TO_WINDOW,
        dwCommonButtons: TDCBF_CANCEL_BUTTON,
        pszWindowTitle: title,
        pszMainInstruction: heading,
        pszContent: content.as_ptr(),
        pButtons: buttons.as_ptr(),
        cButtons: buttons.len() as u32,
        nDefaultButton: IDCANCEL,
        cxWidth: 300,
        ..Default::default()
    };
    let mut action = 0;
    // SAFETY: All native strings and buttons remain live during the modal call.
    if unsafe { TaskDialogIndirect(&dialog, &mut action, null_mut(), null_mut()) } < 0 {
        return Err("Could not display the available actions.");
    }
    Ok(action)
}

fn task_dialog_with_icon(
    window: HWND,
    title: *const u16,
    heading: *const u16,
    content: &str,
    buttons: &[TASKDIALOG_BUTTON],
    is_receipt: bool,
    icon: *const u16,
) -> Result<i32, &'static str> {
    let content: Vec<_> = content.encode_utf16().chain([0]).collect();
    let dialog = TASKDIALOGCONFIG {
        cbSize: size_of::<TASKDIALOGCONFIG>() as u32,
        hwndParent: window,
        dwFlags: TDF_ALLOW_DIALOG_CANCELLATION,
        dwCommonButtons: if is_receipt {
            TDCBF_CLOSE_BUTTON
        } else {
            TDCBF_CANCEL_BUTTON
        },
        pszWindowTitle: title,
        Anonymous1: TASKDIALOGCONFIG_0 { pszMainIcon: icon },
        pszMainInstruction: heading,
        pszContent: content.as_ptr(),
        cButtons: buttons.len() as u32,
        pButtons: if buttons.is_empty() {
            null()
        } else {
            buttons.as_ptr()
        },
        nDefaultButton: if is_receipt { IDCLOSE } else { IDCANCEL },
        ..Default::default()
    };
    let mut choice = 0;
    // SAFETY: The caller keeps button labels live through the synchronous modal call.
    // The content and button buffers remain live here.
    let result = unsafe { TaskDialogIndirect(&dialog, &mut choice, null_mut(), null_mut()) };
    if result < 0 {
        return Err("Could not display the dialog.");
    }
    Ok(choice)
}

struct EntryState {
    prompt: EntryPrompt,
    text: Option<String>,
}

thread_local! {
    static ENTRY: RefCell<Option<EntryState>> = const { RefCell::new(None) };
}

#[repr(C, align(4))]
struct EntryDialogTemplate {
    dialog: DLGTEMPLATE,
    menu: u16,
    class: u16,
    title: u16,
}

impl EntryDialogTemplate {
    fn new(width: i16, height: i16) -> Self {
        Self {
            dialog: DLGTEMPLATE {
                style: WS_POPUP | WS_CAPTION | WS_SYSMENU | DS_MODALFRAME as u32 | DS_CENTER as u32,
                dwExtendedStyle: 0,
                cdit: 0,
                x: 0,
                y: 0,
                cx: width,
                cy: height,
            },
            menu: 0,
            class: 0,
            title: 0,
        }
    }
}

pub(super) fn show_permission_report(window: HWND, report: &str) -> Result<(), &'static str> {
    let template = EntryDialogTemplate::new(360, 200);
    let text: Vec<u16> = report
        .split_inclusive('\n')
        .flat_map(|line| {
            let (line, ending) = line
                .strip_suffix('\n')
                .map_or((line, ""), |line| (line, "\r\n"));
            line.encode_utf16().chain(ending.encode_utf16())
        })
        .chain([0])
        .collect();
    // SAFETY: The aligned template and terminated report live until the
    // synchronous modal call returns. Windows passes the pointer on initialization.
    let result = unsafe {
        DialogBoxIndirectParamW(
            GetModuleHandleW(null()),
            &raw const template.dialog,
            window,
            Some(permission_dialog_proc),
            text.as_ptr() as LPARAM,
        )
    };
    if result != IDCANCEL as isize {
        return Err("Could not display the migration permission report.");
    }
    Ok(())
}

unsafe extern "system" fn permission_dialog_proc(
    window: HWND,
    message: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> isize {
    // SAFETY: The dialog and its controls are owned by this thread. At
    // initialization lparam is the live, terminated report supplied by the caller.
    unsafe {
        match message {
            WM_INITDIALOG => {
                let controls = [
                    (
                        wide_static!("STATIC"),
                        wide_static!("Path · Item type · Windows security descriptor"),
                        0,
                        0,
                        [8, 8, 344, 16],
                    ),
                    (
                        wide_static!("EDIT"),
                        wide_static!(""),
                        WS_BORDER
                            | WS_TABSTOP
                            | WS_VSCROLL
                            | WS_HSCROLL
                            | (ES_MULTILINE | ES_READONLY | ES_AUTOHSCROLL) as u32,
                        ENTRY_FIELD,
                        [8, 28, 344, 136],
                    ),
                    (
                        wide_static!("BUTTON"),
                        wide_static!("Back"),
                        WS_TABSTOP | BS_DEFPUSHBUTTON as u32,
                        IDCANCEL,
                        [290, 176, 62, 16],
                    ),
                ];
                SetWindowTextW(window, wide_static!("Mexasafe · Review source permissions"));
                if !build_controls(window, &controls)
                    || SetDlgItemTextW(window, ENTRY_FIELD, lparam as *const u16) == 0
                {
                    EndDialog(window, -1);
                } else {
                    SendMessageW(window, DM_SETDEFID, IDCANCEL as WPARAM, 0);
                }
                1
            }
            WM_COMMAND if wparam as u16 == IDCANCEL as u16 => {
                EndDialog(window, IDCANCEL as isize);
                1
            }
            WM_CLOSE => {
                EndDialog(window, IDCANCEL as isize);
                1
            }
            _ => 0,
        }
    }
}

pub(super) fn enter_retention_minimum(window: HWND) -> Result<Option<u64>, &'static str> {
    enter_text(window, EntryPrompt::RetentionMinimum)?
        .map(|text| {
            text.parse()
                .map_err(|_| "Could not read the retention minimum.")
        })
        .transpose()
}

pub(super) fn enter_purge_boundary(
    window: HWND,
    first: u64,
    last: u64,
) -> Result<Option<u64>, &'static str> {
    enter_text(window, EntryPrompt::PurgeBoundary { first, last })?
        .map(|text| {
            text.parse()
                .map_err(|_| "Could not read the revision to keep.")
        })
        .transpose()
}

pub(super) fn enter_collection_restore_revision(
    window: HWND,
    first: u64,
    last: u64,
) -> Result<Option<u64>, &'static str> {
    enter_text(window, EntryPrompt::RestoreRevision { first, last })?
        .map(|text| {
            text.parse()
                .map_err(|_| "Could not read the revision to restore.")
        })
        .transpose()
}

fn enter_text(window: HWND, prompt: EntryPrompt) -> Result<Option<String>, &'static str> {
    let template = EntryDialogTemplate::new(300, 102);
    if ENTRY.with(|entry| entry.borrow().is_some()) {
        return Err("An input dialog is already open.");
    }
    ENTRY.with(|entry| entry.replace(Some(EntryState { prompt, text: None })));
    // SAFETY: The template is DWORD aligned. The three zero words denote the
    // default menu, class, and title. Windows uses the template synchronously.
    let result = unsafe {
        DialogBoxIndirectParamW(
            GetModuleHandleW(null()),
            &raw const template.dialog,
            window,
            Some(entry_dialog_proc),
            0,
        )
    };
    let text = ENTRY.with(|entry| entry.take().and_then(|state| state.text));
    match result {
        result if result == IDOK as isize => {
            text.map(Some).ok_or("Could not read the dialog input.")
        }
        result if result == IDCANCEL as isize => Ok(None),
        _ => Err("Could not display the input dialog."),
    }
}

unsafe extern "system" fn entry_dialog_proc(
    window: HWND,
    message: u32,
    wparam: WPARAM,
    _lparam: LPARAM,
) -> isize {
    ENTRY.with(|entry| {
        let Ok(mut entry) = entry.try_borrow_mut() else {
            return 0;
        };
        let Some(state) = entry.as_mut() else {
            return 0;
        };
        // SAFETY: Windows invokes this procedure on the modal dialog's thread.
        unsafe {
            match message {
                WM_INITDIALOG => {
                    if !build_entry_controls(window, state.prompt) {
                        EndDialog(window, -1);
                    }
                    1
                }
                WM_COMMAND if wparam as u16 == IDOK as u16 => {
                    let mut input = Zeroizing::new(vec![0u16; state.prompt.input_limit() + 2]);
                    let length = GetDlgItemTextW(
                        window,
                        ENTRY_FIELD,
                        input.as_mut_ptr(),
                        input.len() as i32,
                    ) as usize;
                    let input = String::from_utf16(&input[..length])
                        .ok()
                        .map(Zeroizing::new);
                    if let Some(input) = input.filter(|text| state.prompt.accepts(text)) {
                        state.text = Some(input.to_string());
                        close_entry_dialog(window, IDOK);
                        return 1;
                    }
                    SetDlgItemTextW(window, ENTRY_STATUS, state.prompt.labels().2);
                    1
                }
                WM_COMMAND if wparam as u16 == IDCANCEL as u16 => {
                    close_entry_dialog(window, IDCANCEL);
                    1
                }
                WM_CLOSE => {
                    close_entry_dialog(window, IDCANCEL);
                    1
                }
                _ => 0,
            }
        }
    })
}

fn build_entry_controls(window: HWND, prompt: EntryPrompt) -> bool {
    let (title, description, _) = prompt.labels();
    let range = if let EntryPrompt::RestoreRevision { first, last } = prompt {
        Some(
            format!("Enter a retained revision from {first} through {last}.")
                .encode_utf16()
                .chain([0])
                .collect::<Vec<_>>(),
        )
    } else {
        None
    };
    let description = range.as_ref().map_or(description, |range| range.as_ptr());
    let controls = [
        (wide_static!("STATIC"), description, 0, 0, [8, 8, 284, 18]),
        (
            wide_static!("EDIT"),
            wide_static!(""),
            WS_BORDER | WS_TABSTOP | ES_AUTOHSCROLL as u32,
            ENTRY_FIELD,
            [8, 30, 284, 14],
        ),
        (
            wide_static!("STATIC"),
            wide_static!(""),
            0,
            ENTRY_STATUS,
            [8, 52, 284, 16],
        ),
        (
            wide_static!("BUTTON"),
            wide_static!("Continue"),
            WS_TABSTOP | BS_DEFPUSHBUTTON as u32,
            IDOK,
            [162, 76, 62, 16],
        ),
        (
            wide_static!("BUTTON"),
            wide_static!("Cancel"),
            WS_TABSTOP,
            IDCANCEL,
            [230, 76, 62, 16],
        ),
    ];
    if !build_controls(window, &controls) {
        return false;
    }
    // SAFETY: The controls belong to this live dialog and labels are terminated.
    unsafe {
        SetWindowTextW(window, title);
        SendMessageW(
            GetDlgItem(window, ENTRY_FIELD),
            EM_SETLIMITTEXT,
            prompt.input_limit() + 1,
            0,
        );
        SendMessageW(window, DM_SETDEFID, IDOK as WPARAM, 0);
    }
    true
}

type DialogControl = (*const u16, *const u16, u32, i32, [i32; 4]);

fn build_controls(window: HWND, controls: &[DialogControl]) -> bool {
    // SAFETY: All labels are terminated, and the live dialog owns its child controls.
    unsafe {
        let instance = GetModuleHandleW(null());
        let font = GetStockObject(DEFAULT_GUI_FONT);
        for &(class, label, style, id, [x, y, width, height]) in controls {
            let mut area = RECT {
                left: x,
                top: y,
                right: x + width,
                bottom: y + height,
            };
            if MapDialogRect(window, &mut area) == 0 {
                return false;
            }
            let child = CreateWindowExW(
                0,
                class,
                label,
                WS_CHILD | WS_VISIBLE | style,
                area.left,
                area.top,
                area.right - area.left,
                area.bottom - area.top,
                window,
                id as usize as _,
                instance,
                null_mut(),
            );
            if child.is_null() {
                return false;
            }
            SendMessageW(child, WM_SETFONT, font as WPARAM, 1);
        }
    }
    true
}

fn close_entry_dialog(window: HWND, result: i32) {
    // SAFETY: The controls belong to the live modal dialog and the strings are static.
    unsafe {
        SetDlgItemTextW(window, ENTRY_FIELD, wide_static!(""));
        SendMessageW(GetDlgItem(window, ENTRY_FIELD), EM_EMPTYUNDOBUFFER, 0, 0);
        EndDialog(window, result as isize);
    }
}

struct Apartment;

impl Drop for Apartment {
    fn drop(&mut self) {
        // SAFETY: Balances the successful initialization in select on this thread.
        unsafe { CoUninitialize() }
    }
}

fn pick(window: HWND, title: PCWSTR, folder: bool) -> Result<Option<String>, &'static str> {
    pick_paths(window, title, folder, false, None, None)
        .map(|paths| paths.and_then(|paths| paths.into_iter().next()))
}

fn pick_paths(
    window: HWND,
    title: PCWSTR,
    folder: bool,
    multiple: bool,
    executable: Option<COMDLG_FILTERSPEC>,
    // The folder to open in; `true` also skips validating the selection.
    start: Option<(&Path, bool)>,
) -> Result<Option<Vec<String>>, &'static str> {
    // SAFETY: The dialog runs on the UI thread. Apartment balances successful
    // initialization after the shell objects have been released.
    unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED).ok() }
        .map_err(|_| "Could not prepare the Windows file selection.")?;
    let _apartment = Apartment;
    // SAFETY: The COM apartment is active and window belongs to this caller.
    // The dialog supplies a terminated filesystem path allocated by COM.
    unsafe {
        let dialog: IFileOpenDialog = CoCreateInstance(&FileOpenDialog, None, CLSCTX_INPROC_SERVER)
            .map_err(|_| "Could not open the Windows file selection.")?;
        let options = FOS_FORCEFILESYSTEM
            | FOS_PATHMUSTEXIST
            | FOS_DONTADDTORECENT
            | FOS_NODEREFERENCELINKS
            | FOS_NOCHANGEDIR
            | if folder {
                FOS_PICKFOLDERS
            } else {
                FOS_FILEMUSTEXIST
            };
        let mut options = if multiple {
            options | FOS_ALLOWMULTISELECT
        } else {
            options
        };
        if let Some(filter) = executable {
            options |= FOS_STRICTFILETYPES;
            let client = GUID::from_u128(0x8be2316f_36ed_458e_97cf_f204ea71b6f9);
            dialog
                .SetClientGuid(&client)
                .and_then(|()| {
                    dialog.SetFileTypes(&[filter])
                })
                .map_err(|_| "Could not configure the executable picker.")?;
        }
        if let Some((folder, protected)) = start {
            if protected {
                options |= FOS_NOVALIDATE;
            }
            let folder: Vec<u16> = folder.as_os_str().encode_wide().chain([0]).collect();
            let item: IShellItem = SHCreateItemFromParsingName(PCWSTR(folder.as_ptr()), None)
                .map_err(|_| "Could not open the protected folder.")?;
            dialog
                .SetFolder(&item)
                .map_err(|_| "Could not open the protected folder.")?;
        }
        dialog
            .SetOptions(options)
            .and_then(|()| dialog.SetTitle(title))
            .map_err(|_| "Could not configure the Windows file selection.")?;
        // A second picker in a row opens behind other windows once the first
        // has returned focus elsewhere; reclaim it for the owner first.
        SetForegroundWindow(window);
        let selected = dialog.Show(Some(Window(window)));
        if selected
            .as_ref()
            .is_err_and(|error| error.code() == HRESULT::from_win32(ERROR_CANCELLED.0))
        {
            return Ok(None);
        }
        selected.map_err(|_| "Could not read the selected local path.")?;
        let mut paths = Vec::new();
        if multiple {
            let items = dialog
                .GetResults()
                .map_err(|_| "Could not read the selected files.")?;
            let count = items
                .GetCount()
                .map_err(|_| "Could not read the selected files.")?;
            if !(1..=8).contains(&count) {
                return Err("Select up to eight files for one import.");
            }
            paths
                .try_reserve_exact(count as usize)
                .map_err(|_| "Could not prepare the selection.")?;
            for index in 0..count {
                let item = items
                    .GetItemAt(index)
                    .map_err(|_| "Could not read a selected file.")?;
                paths.push(selected_path(&item, false)?);
            }
        } else {
            let item = dialog
                .GetResult()
                .map_err(|_| "Could not read the selected local path.")?;
            paths.push(selected_path(&item, folder)?);
        }
        Ok(Some(paths))
    }
}

/// The caller holds the COM apartment and a live shell item. Folder picks may
/// return a drive root such as a USB key; callers that cannot use one refuse
/// it later through their own path checks.
fn selected_path(
    item: &windows::Win32::UI::Shell::IShellItem,
    folder: bool,
) -> Result<String, &'static str> {
    // SAFETY: the display path is a terminated string allocated by COM.
    let result = unsafe {
        let path = item
            .GetDisplayName(SIGDN_FILESYSPATH)
            .map_err(|_| "Could not read the selected local path.")?;
        let text = OsString::from_wide(path.as_wide()).into_string();
        CoTaskMemFree(Some(path.as_ptr().cast()));
        text
    };
    result
        .ok()
        .filter(|path| valid_source_path(path) || (folder && drive_root(path)))
        .ok_or("Choose a path on a local drive.")
}

fn drive_root(path: &str) -> bool {
    matches!(path.as_bytes(), [drive, b':', b'\\'] if drive.is_ascii_alphabetic())
}
