//! Custody workstation UI for the existing offline recovery-media commands.

use std::{
    ffi::OsStr,
    process::ExitCode,
    ptr::{null, null_mut},
};

use vault_core::{
    policy::PrincipalId,
    storage::envelope::{RecipientIdentity, RecipientKind},
};
use vault_protocol::VaultId;
use vault_service::auth::recovery_media;
use windows_sys::{
    Win32::{
        Foundation::{HWND, LPARAM, RECT, WPARAM},
        Graphics::Gdi::{DEFAULT_GUI_FONT, GetStockObject},
        System::{LibraryLoader::GetModuleHandleW, SystemServices::SS_NOPREFIX},
        UI::{Controls::EM_SETLIMITTEXT, WindowsAndMessaging::*},
    },
    core::w,
};

const VAULT: i32 = 101;
const CUSTODIAN: i32 = 102;
const RECOVERY_RECORD: i32 = 103;
const KEY_GENERATION: i32 = 104;
const UNLOCK_PATH: i32 = 105;
const PACKAGE_PATH: i32 = 106;
const GENERATE: i32 = 107;
const PREPARE: i32 = 108;
const VERIFY: i32 = 109;
const STATUS: i32 = 110;
const MAX_PATH_UNITS: usize = 4096;

#[repr(C, align(4))]
struct Template {
    dialog: DLGTEMPLATE,
    menu: u16,
    class: u16,
    title: u16,
}

pub(super) fn run() -> ExitCode {
    let template = Template {
        dialog: DLGTEMPLATE {
            style: WS_POPUP | WS_CAPTION | WS_SYSMENU | DS_MODALFRAME as u32 | DS_CENTER as u32,
            cx: 386,
            cy: 228,
            ..Default::default()
        },
        menu: 0,
        class: 0,
        title: 0,
    };
    // SAFETY: The aligned template and static dialog procedure live through the modal call.
    let result = unsafe {
        DialogBoxIndirectParamW(
            GetModuleHandleW(null()),
            &raw const template.dialog,
            null_mut(),
            Some(dialog_proc),
            0,
        )
    };
    if result < 0 {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

unsafe extern "system" fn dialog_proc(
    window: HWND,
    message: u32,
    wparam: WPARAM,
    _: LPARAM,
) -> isize {
    // SAFETY: The window manager supplies the live HWND and message values.
    unsafe {
        match message {
            WM_INITDIALOG => {
                if !build(window) {
                    EndDialog(window, -1);
                }
                1
            }
            WM_COMMAND => match wparam as u16 as i32 {
                action @ (GENERATE | PREPARE | VERIFY) => {
                    let message = perform(window, action).unwrap_or_else(|reason| reason);
                    let message: Vec<u16> = message.encode_utf16().chain([0]).collect();
                    SetDlgItemTextW(window, STATUS, message.as_ptr());
                    1
                }
                IDCANCEL => EndDialog(window, 0) as isize,
                _ => 0,
            },
            WM_CLOSE => EndDialog(window, 0) as isize,
            _ => 0,
        }
    }
}

fn build(window: HWND) -> bool {
    // SAFETY: The window owns these controls and Windows copies the terminated labels.
    unsafe {
        SetWindowTextW(window, w!("Mexasafe · Offline recovery media"));
        let instance = GetModuleHandleW(null());
        let font = GetStockObject(DEFAULT_GUI_FONT);
        let add = |class, text, id: i32, style, [x, y, width, height]: [i32; 4]| {
            let mut rect = RECT {
                left: x,
                top: y,
                right: x + width,
                bottom: y + height,
            };
            if MapDialogRect(window, &mut rect) == 0 {
                return false;
            }
            let control = CreateWindowExW(
                0,
                class,
                text,
                WS_CHILD | WS_VISIBLE | style,
                rect.left,
                rect.top,
                rect.right - rect.left,
                rect.bottom - rect.top,
                window,
                id as usize as HMENU,
                instance,
                null(),
            );
            if control.is_null() {
                return false;
            }
            SendMessageW(control, WM_SETFONT, font as WPARAM, 1);
            true
        };
        let label = w!("STATIC");
        if !add(
            label,
            w!(
                "Prepare recovery media on your offline custody PC. Keep the package and binary unlock key on separate volumes."
            ),
            0,
            SS_NOPREFIX,
            [14, 12, 358, 24],
        ) {
            return false;
        }
        let fields = [
            (w!("Vault ID"), VAULT, 33),
            (w!("Custodian ID"), CUSTODIAN, 33),
            (w!("Recovery record ID"), RECOVERY_RECORD, 33),
            (w!("Key generation ID"), KEY_GENERATION, 33),
            (
                w!("Binary unlock key path"),
                UNLOCK_PATH,
                MAX_PATH_UNITS + 1,
            ),
            (
                w!("Encrypted package path"),
                PACKAGE_PATH,
                MAX_PATH_UNITS + 1,
            ),
        ];
        for (row, (name, id, limit)) in fields.into_iter().enumerate() {
            let y = 43 + row as i32 * 19;
            if !add(label, name, 0, SS_NOPREFIX, [14, y + 2, 106, 14])
                || !add(
                    w!("EDIT"),
                    w!(""),
                    id,
                    WS_TABSTOP | WS_BORDER | ES_AUTOHSCROLL as u32,
                    [123, y, 249, 16],
                )
            {
                return false;
            }
            SendMessageW(GetDlgItem(window, id), EM_SETLIMITTEXT, limit, 0);
        }
        [
            add(
                w!("BUTTON"),
                w!("Generate unlock key"),
                GENERATE,
                WS_TABSTOP,
                [14, 165, 93, 19],
            ),
            add(
                w!("BUTTON"),
                w!("Prepare package"),
                PREPARE,
                WS_TABSTOP,
                [113, 165, 86, 19],
            ),
            add(
                w!("BUTTON"),
                w!("Verify package"),
                VERIFY,
                WS_TABSTOP,
                [205, 165, 84, 19],
            ),
            add(
                w!("BUTTON"),
                w!("Close"),
                IDCANCEL,
                WS_TABSTOP,
                [295, 165, 77, 19],
            ),
            add(
                label,
                w!("Use the configured identity and a full path on each custody volume."),
                STATUS,
                SS_NOPREFIX,
                [14, 193, 358, 25],
            ),
        ]
        .into_iter()
        .all(|created| created)
    }
}

fn field(window: HWND, id: i32) -> Result<String, &'static str> {
    let mut text = vec![0; MAX_PATH_UNITS + 2];
    // SAFETY: The buffer is writable for the declared capacity.
    let length =
        unsafe { GetDlgItemTextW(window, id, text.as_mut_ptr(), text.len() as i32) } as usize;
    if length > MAX_PATH_UNITS {
        return Err("Use a shorter destination path.");
    }
    String::from_utf16(&text[..length]).map_err(|_| "A field contains invalid characters.")
}

fn perform(window: HWND, action: i32) -> Result<&'static str, &'static str> {
    let unlock = field(window, UNLOCK_PATH)?;
    if unlock.is_empty() {
        return Err("Enter a full path for the binary unlock key.");
    }
    if action == GENERATE {
        recovery_media::generate_offline_unlock_key(&unlock)
            .map_err(|error| super::recovery_error(&error))?;
        return Ok("Unlock key written and verified. Keep it under separate offline custody.");
    }
    let package = field(window, PACKAGE_PATH)?;
    if package.is_empty() {
        return Err("Enter a full path for the encrypted recovery package.");
    }
    let id = |control| {
        super::parse_id(OsStr::new(&field(window, control)?))
            .ok_or("Enter the four configured identities as 32 hexadecimal characters each.")
    };
    let recipient = RecipientIdentity {
        vault: VaultId(id(VAULT)?),
        principal: PrincipalId(id(CUSTODIAN)?),
        record_id: id(RECOVERY_RECORD)?,
        key_id: id(KEY_GENERATION)?,
        kind: RecipientKind::Recovery,
    };
    if action == PREPARE {
        recovery_media::prepare_offline_package(&package, &unlock, recipient)
    } else {
        recovery_media::verify_offline_package(&package, &unlock, recipient)
    }
    .map_err(|error| super::recovery_error(&error))?;
    Ok("Recovery package verified for the supplied identity.")
}
