use std::ptr::null;

use vault_protocol::{ResourceId, VaultId};
use windows_sys::{
    Win32::{
        Foundation::{HWND, LPARAM, WPARAM},
        System::{
            LibraryLoader::GetModuleHandleW,
            SystemServices::{SS_ETCHEDHORZ, SS_NOPREFIX},
            WindowsProgramming::GetComputerNameW,
        },
        UI::WindowsAndMessaging::*,
    },
    core::w,
};

use super::super::appearance;
use super::{EntryDialogTemplate, build_controls};

const TITLE: i32 = 101;
const STATUS: i32 = 102;
const VIEW: i32 = 103;
const EDIT: i32 = 104;
const STOP: i32 = 105;
const REFRESH: i32 = 106;
const VERIFY: i32 = 107;
const CHANGE: i32 = 108;
const SHARING: i32 = 109;
const ENROLL: i32 = 110;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum HostChoice {
    Close,
    View,
    Edit,
    Stop,
    Refresh,
    Sharing,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ConnectionChoice {
    Close,
    Verify,
    Change,
    Enroll,
}

#[derive(Clone, Copy)]
pub(crate) struct HostPage {
    pub vault: VaultId,
    pub file: ResourceId,
    pub status: &'static str,
    pub can_start: bool,
    pub can_stop: bool,
    pub active: bool,
}

enum Page {
    Host(HostPage),
    Connect(VaultId),
}

pub(crate) fn show_host_page(owner: HWND, host: HostPage) -> Result<HostChoice, &'static str> {
    Ok(match show(owner, Page::Host(host))? {
        VIEW if host.can_start => HostChoice::View,
        EDIT if host.can_start => HostChoice::Edit,
        STOP if host.can_stop => HostChoice::Stop,
        REFRESH => HostChoice::Refresh,
        SHARING => HostChoice::Sharing,
        _ => HostChoice::Close,
    })
}

pub(crate) fn connect_shared_vault(
    owner: HWND,
    vault: VaultId,
) -> Result<ConnectionChoice, &'static str> {
    Ok(match show(owner, Page::Connect(vault))? {
        VERIFY => ConnectionChoice::Verify,
        CHANGE => ConnectionChoice::Change,
        ENROLL => ConnectionChoice::Enroll,
        _ => ConnectionChoice::Close,
    })
}

fn show(owner: HWND, page: Page) -> Result<i32, &'static str> {
    let template = EntryDialogTemplate::new(384, 176);
    // SAFETY: The template and page outlive the synchronous modal dialog.
    let result = unsafe {
        DialogBoxIndirectParamW(
            GetModuleHandleW(null()),
            &raw const template.dialog,
            owner,
            Some(dialog_proc),
            (&raw const page) as LPARAM,
        )
    } as i32;
    if result == -1 {
        Err("Could not display the shared vault screen.")
    } else {
        Ok(result)
    }
}

fn computer_name() -> Vec<u16> {
    let mut name = [0; 256];
    let mut count = name.len() as u32;
    // SAFETY: The buffer has room for the advertised count and lives through the call.
    if unsafe { GetComputerNameW(name.as_mut_ptr(), &mut count) } == 0 {
        return "This PC".encode_utf16().chain([0]).collect();
    }
    name[..count as usize].iter().copied().chain([0]).collect()
}

fn build_page(window: HWND, page: &Page) -> bool {
    let wide = |value: &str| value.encode_utf16().chain([0]).collect::<Vec<_>>();
    let id = |bytes| wide(&format!("{:032x}", u128::from_be_bytes(bytes)));
    let vault = id(match page {
        Page::Host(host) => host.vault.0,
        Page::Connect(vault) => vault.0,
    });
    let label = |text, y| (w!("STATIC"), text, SS_NOPREFIX, 0, [14, y, 75, 12]);
    let value = |text, y| (w!("STATIC"), text, SS_NOPREFIX, 0, [93, y, 277, 12]);
    let divider = |y| (w!("STATIC"), w!(""), SS_ETCHEDHORZ, 0, [14, y, 356, 1]);
    let primary = |text, action| {
        (
            w!("BUTTON"),
            text,
            WS_TABSTOP | BS_OWNERDRAW as u32,
            action,
            [231, 142, 139, 23],
        )
    };
    let host_page = matches!(page, Page::Host(_));
    let mut controls = vec![
        (
            w!("STATIC"),
            if host_page {
                w!("Host this file")
            } else {
                w!("Connect to a shared vault")
            },
            SS_NOPREFIX,
            TITLE,
            [14, 10, 356, 25],
        ),
        (
            w!("STATIC"),
            if host_page {
                w!("Main PC · Vault settings")
            } else {
                w!("Recipient PC")
            },
            SS_NOPREFIX,
            0,
            [14, 40, 356, 13],
        ),
        label(w!("Vault ID"), 62),
        value(vault.as_ptr(), 62),
        divider(76),
        (
            w!("BUTTON"),
            w!("Close"),
            WS_TABSTOP,
            IDCANCEL,
            [14, 144, 64, 19],
        ),
    ];
    match page {
        Page::Host(host) => {
            let device = computer_name();
            let file = id(host.file.0);
            let status = wide(host.status);
            controls.extend([
                label(w!("File ID"), 80),
                value(file.as_ptr(), 80),
                divider(94),
                label(w!("This PC"), 98),
                value(device.as_ptr(), 98),
                divider(112),
                (
                    w!("STATIC"),
                    status.as_ptr(),
                    SS_NOPREFIX,
                    STATUS,
                    [14, 117, 356, 22],
                ),
                (
                    w!("BUTTON"),
                    w!("Refresh"),
                    WS_TABSTOP,
                    REFRESH,
                    [85, 144, 60, 19],
                ),
            ]);
            if host.can_start {
                controls.push((
                    w!("BUTTON"),
                    w!("Host with editing"),
                    WS_TABSTOP,
                    EDIT,
                    [150, 144, 76, 19],
                ));
                controls.push(primary(w!("Host for viewing"), VIEW));
            } else if host.can_stop {
                controls.push((
                    w!("BUTTON"),
                    w!("Sharing"),
                    WS_TABSTOP,
                    SHARING,
                    [150, 144, 76, 19],
                ));
                controls.push(primary(w!("Stop hosting"), STOP));
            } else {
                controls.push(primary(w!("Manage sharing"), SHARING));
            }
            build_controls(window, &controls)
        }
        Page::Connect(_) => {
            controls.extend([
                label(w!("Host"), 80),
                value(w!("Host configured by the vault administrator"), 80),
                divider(94),
                (
                    w!("STATIC"),
                    w!("Host identity verification is required."),
                    SS_NOPREFIX,
                    STATUS,
                    [14, 99, 356, 15],
                ),
                (
                    w!("STATIC"),
                    w!("The Mexasafe service verifies the configured host and requests your security key."),
                    SS_NOPREFIX,
                    0,
                    [14, 119, 356, 13],
                ),
                (
                    w!("BUTTON"),
                    w!("Change vault ID"),
                    WS_TABSTOP,
                    CHANGE,
                    [246, 58, 124, 16],
                ),
                (
                    w!("BUTTON"),
                    w!("Verify and set up key"),
                    WS_TABSTOP,
                    ENROLL,
                    [85, 144, 139, 19],
                ),
                primary(w!("Verify and connect"), VERIFY),
            ]);
            build_controls(window, &controls)
        }
    }
}

unsafe extern "system" fn dialog_proc(
    window: HWND,
    message: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> isize {
    // SAFETY: Win32 supplies the live dialog and call-specific message data.
    unsafe {
        match message {
            WM_INITDIALOG => {
                let page = &*(lparam as *const Page);
                SetWindowTextW(window, w!("Mexasafe · Shared vault"));
                let status_color = match page {
                    Page::Connect(_) => 1,
                    Page::Host(host) if host.active => 2,
                    _ => 0,
                };
                SetWindowLongPtrW(window, GWLP_USERDATA, status_color);
                if !build_page(window, page) {
                    EndDialog(window, -1);
                    return 1;
                }
                SendMessageW(
                    GetDlgItem(window, TITLE),
                    WM_SETFONT,
                    appearance::font(true, false) as WPARAM,
                    0,
                );
                SendMessageW(
                    GetDlgItem(window, STATUS),
                    WM_SETFONT,
                    appearance::emphasis_font() as WPARAM,
                    0,
                );
                1
            }
            WM_CTLCOLORSTATIC if GetDlgCtrlID(lparam as HWND) == STATUS => {
                match GetWindowLongPtrW(window, GWLP_USERDATA) {
                    1 => appearance::warning_control_color(wparam),
                    2 => appearance::highlight_control_color(wparam),
                    _ => appearance::control_color(wparam),
                }
            }
            WM_CTLCOLORDLG | WM_CTLCOLORSTATIC => appearance::control_color(wparam),
            WM_DRAWITEM => appearance::draw_button(lparam),
            WM_CLOSE => {
                EndDialog(window, IDCANCEL as isize);
                1
            }
            WM_COMMAND => match wparam as u16 as i32 {
                action @ (VIEW | EDIT | STOP | REFRESH | VERIFY | CHANGE | SHARING | ENROLL
                | IDCANCEL) => {
                    EndDialog(window, action as isize);
                    1
                }
                _ => 0,
            },
            _ => 0,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ptr::null_mut;

    #[test]
    #[ignore = "interactive Windows shared vault setup fixture"]
    fn shared_connection_fixture() {
        appearance::initialize();
        let host = HostPage {
            vault: VaultId([1; 16]),
            file: ResourceId([2; 16]),
            status: "Hosting is inactive in this sign-in.",
            can_start: true,
            can_stop: false,
            active: false,
        };
        assert_eq!(show_host_page(null_mut(), host), Ok(HostChoice::View));
        assert_eq!(
            show_host_page(
                null_mut(),
                HostPage {
                    status: "Protected hosting is active.",
                    can_start: false,
                    can_stop: true,
                    active: true,
                    ..host
                }
            ),
            Ok(HostChoice::Stop)
        );
        assert_eq!(
            connect_shared_vault(null_mut(), host.vault),
            Ok(ConnectionChoice::Change)
        );
        assert_eq!(
            connect_shared_vault(null_mut(), host.vault),
            Ok(ConnectionChoice::Enroll)
        );
        assert_eq!(
            connect_shared_vault(null_mut(), host.vault),
            Ok(ConnectionChoice::Verify)
        );
        appearance::release();
    }
}
