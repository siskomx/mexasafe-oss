use crate::window::home::tr;
use std::{collections::BTreeMap, path::Path, ptr::null_mut};

use vault_protocol::broker::import::valid_source_path;
use windows_sys::{
    Win32::{
        Foundation::{ERROR_NO_MORE_ITEMS, ERROR_SUCCESS, HWND, LPARAM, WPARAM},
        System::{
            LibraryLoader::GetModuleHandleW,
            Registry::{
                HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_32KEY, KEY_WOW64_64KEY,
                RRF_RT_REG_EXPAND_SZ, RRF_RT_REG_SZ, RegCloseKey, RegEnumKeyExW, RegGetValueW,
                RegOpenKeyExW,
            },
            SystemServices::SS_NOPREFIX,
        },
        UI::{
            Controls::EM_SETLIMITTEXT,
            Input::KeyboardAndMouse::{EnableWindow, SetFocus},
            WindowsAndMessaging::*,
        },
    },
    core::w,
};

use super::{EntryDialogTemplate, build_controls};

const APPS: i32 = 101;
const SEARCH: i32 = 102;
const FIRST_APP: isize = 200;

pub(super) fn choose(window: HWND) -> Result<Option<String>, &'static str> {
    let apps = registered_apps();
    if apps.is_empty() {
        return Err(tr(
            "No available Windows-registered desktop apps found. Browse for an .exe or .msi.",
            "No hay aplicaciones de escritorio disponibles registradas en Windows. Busca un archivo .exe o .msi.",
        ));
    }
    let mut labels = Vec::with_capacity(apps.len());
    for (index, (name, path)) in apps.iter().enumerate() {
        let duplicate = index
            .checked_sub(1)
            .and_then(|index| apps.get(index))
            .into_iter()
            .chain(apps.get(index + 1))
            .any(|(other, _)| name.eq_ignore_ascii_case(other));
        let label = if duplicate {
            format!("{name} — {path}")
        } else {
            name.clone()
        };
        labels.push(label.encode_utf16().chain([0]).collect::<Vec<_>>());
    }
    let template = EntryDialogTemplate::new(328, 214);
    // SAFETY: the aligned template and labels outlive the modal dialog.
    let result = unsafe {
        DialogBoxIndirectParamW(
            GetModuleHandleW(std::ptr::null()),
            &raw const template.dialog,
            window,
            Some(dialog_proc),
            std::ptr::from_ref(&labels).addr() as LPARAM,
        )
    };
    if result == IDCANCEL as isize {
        return Ok(None);
    }
    result
        .checked_sub(FIRST_APP)
        .and_then(|index| usize::try_from(index).ok())
        .and_then(|index| apps.get(index))
        .map(|(_, path)| Some(path.clone()))
        .ok_or(tr(
            "Could not display the installed apps.",
            "No se pudieron mostrar las aplicaciones instaladas.",
        ))
}

unsafe extern "system" fn dialog_proc(
    window: HWND,
    message: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> isize {
    // SAFETY: the pointers and controls belong to this synchronous dialog.
    unsafe {
        if message == WM_INITDIALOG {
            let labels = &*(lparam as *const Vec<Vec<u16>>);
            SetWindowTextW(
                window,
                localized_wide!(
                    "Mexasafe · Choose an installed app",
                    "Mexasafe · Elegir una aplicación instalada"
                ),
            );
            if !build_controls(
                window,
                &[
                    (
                        w!("STATIC"),
                        localized_wide!(
                            "Find by executable name",
                            "Buscar por nombre del archivo ejecutable"
                        ),
                        SS_NOPREFIX,
                        0,
                        [12, 12, 304, 14],
                    ),
                    (
                        w!("EDIT"),
                        w!(""),
                        WS_TABSTOP | WS_BORDER | ES_AUTOHSCROLL as u32,
                        SEARCH,
                        [12, 27, 304, 18],
                    ),
                    (
                        w!("LISTBOX"),
                        w!(""),
                        WS_TABSTOP | WS_BORDER | WS_VSCROLL | LBS_NOTIFY as u32,
                        APPS,
                        [12, 52, 304, 127],
                    ),
                    (
                        w!("BUTTON"),
                        localized_wide!("Continue", "Continuar"),
                        WS_TABSTOP | WS_DISABLED | BS_DEFPUSHBUTTON as u32,
                        IDOK,
                        [162, 187, 74, 18],
                    ),
                    (
                        w!("BUTTON"),
                        localized_wide!("Cancel", "Cancelar"),
                        WS_TABSTOP,
                        IDCANCEL,
                        [242, 187, 74, 18],
                    ),
                ],
            ) {
                EndDialog(window, -1);
                return 1;
            }
            let list = GetDlgItem(window, APPS);
            for label in labels {
                if SendMessageW(list, LB_ADDSTRING, 0, label.as_ptr() as LPARAM) < 0 {
                    EndDialog(window, -1);
                    return 1;
                }
            }
            SendMessageW(window, DM_SETDEFID, IDOK as WPARAM, 0);
            let search = GetDlgItem(window, SEARCH);
            SendMessageW(search, EM_SETLIMITTEXT, 255, 0);
            SetFocus(search);
            return 0;
        }
        if message == WM_CLOSE || (message == WM_COMMAND && wparam as u16 == IDCANCEL as u16) {
            EndDialog(window, IDCANCEL as isize);
            return 1;
        }
        if message == WM_COMMAND {
            let id = i32::from(wparam as u16);
            let notification = (wparam >> 16) as u32;
            let list = GetDlgItem(window, APPS);
            let selected = SendMessageW(list, LB_GETCURSEL, 0, 0);
            if id == SEARCH && notification == EN_CHANGE {
                let mut prefix = [0u16; 256];
                let count =
                    GetDlgItemTextW(window, SEARCH, prefix.as_mut_ptr(), prefix.len() as i32);
                let matched = if count > 0 {
                    SendMessageW(list, LB_FINDSTRING, usize::MAX, prefix.as_ptr() as LPARAM)
                } else {
                    -1
                };
                SendMessageW(list, LB_SETCURSEL, matched as WPARAM, 0);
                EnableWindow(GetDlgItem(window, IDOK), i32::from(matched >= 0));
            } else if id == APPS && notification == LBN_SELCHANGE {
                EnableWindow(GetDlgItem(window, IDOK), i32::from(selected >= 0));
            } else if selected >= 0 && (id == IDOK || (id == APPS && notification == LBN_DBLCLK)) {
                EndDialog(window, FIRST_APP + selected);
            }
            return 1;
        }
        0
    }
}

fn registered_apps() -> Vec<(String, String)> {
    let mut apps = BTreeMap::new();
    for hive in [HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE] {
        for view in [KEY_WOW64_64KEY, KEY_WOW64_32KEY] {
            let mut key = null_mut();
            // SAFETY: Registry keys are opened read-only and all string and output buffers
            // remain live for each synchronous call.
            unsafe {
                if RegOpenKeyExW(
                    hive,
                    w!("SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\App Paths"),
                    0,
                    KEY_READ | view,
                    &mut key,
                ) != ERROR_SUCCESS
                {
                    continue;
                }
                for index in 0..4096 {
                    let mut name = [0u16; 256];
                    let mut name_len = name.len() as u32;
                    match RegEnumKeyExW(
                        key,
                        index,
                        name.as_mut_ptr(),
                        &mut name_len,
                        null_mut(),
                        null_mut(),
                        null_mut(),
                        null_mut(),
                    ) {
                        ERROR_NO_MORE_ITEMS => break,
                        ERROR_SUCCESS => {}
                        _ => continue,
                    }
                    let mut path = [0u16; 4097];
                    let mut bytes = size_of_val(&path) as u32;
                    if RegGetValueW(
                        key,
                        name.as_ptr(),
                        null_mut(),
                        RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ,
                        null_mut(),
                        path.as_mut_ptr().cast(),
                        &mut bytes,
                    ) != ERROR_SUCCESS
                    {
                        continue;
                    }
                    let Some(end) = path.iter().position(|unit| *unit == 0) else {
                        continue;
                    };
                    let Ok(path) = String::from_utf16(&path[..end]) else {
                        continue;
                    };
                    let path = path.trim().trim_matches('"');
                    if valid_source_path(path)
                        && let Some(file) =
                            Path::new(path).file_name().and_then(|file| file.to_str())
                        && file
                            .rsplit_once('.')
                            .is_some_and(|(_, ext)| ext.eq_ignore_ascii_case("exe"))
                        && !path.chars().any(char::is_control)
                    {
                        apps.entry((file.to_lowercase(), path.to_lowercase()))
                            .or_insert_with(|| (file.to_owned(), path.to_owned()));
                    }
                }
                RegCloseKey(key);
            }
        }
    }
    apps.into_values()
        .filter(|(_, path)| vault_cli::app_review::registered_executable_is_available(path))
        .collect()
}
