use super::*;

const SAMPLE_TEXT_LIMIT: usize = 4096;

struct SampleDialog {
    title: Vec<u16>,
    text: Vec<u16>,
    edit: bool,
    saved: Option<String>,
}

pub(crate) fn demo_text(window: HWND, name: &str, text: &str, edit: bool) -> Option<String> {
    let template = EntryDialogTemplate::new(370, 194);
    let mut data = SampleDialog {
        title: format!("{name} · Mexasafe Test drive")
            .encode_utf16()
            .chain([0])
            .collect(),
        text: text.encode_utf16().chain([0]).collect(),
        edit,
        saved: None,
    };
    // SAFETY: The template and demo text remain live throughout the synchronous dialog.
    unsafe {
        DialogBoxIndirectParamW(
            GetModuleHandleW(null()),
            &raw const template.dialog,
            window,
            Some(sample_dialog_proc),
            (&raw mut data) as LPARAM,
        );
    }
    data.saved
}

unsafe extern "system" fn sample_dialog_proc(
    window: HWND,
    message: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> isize {
    // SAFETY: The modal caller keeps SampleDialog live. Windows invokes this callback on its thread.
    unsafe {
        match message {
            WM_INITDIALOG => {
                let data = &*(lparam as *const SampleDialog);
                SetWindowLongPtrW(window, GWLP_USERDATA, lparam);
                SetWindowTextW(window, data.title.as_ptr());
                let mut controls = vec![
                    (
                        wide_static!("STATIC"),
                        wide_static!("Sample text · Changes last until you close the test drive"),
                        0,
                        0,
                        [10, 9, 350, 16],
                    ),
                    (
                        wide_static!("EDIT"),
                        data.text.as_ptr(),
                        WS_BORDER
                            | WS_TABSTOP
                            | WS_VSCROLL
                            | (ES_MULTILINE | ES_AUTOVSCROLL | ES_WANTRETURN) as u32
                            | if data.edit { 0 } else { ES_READONLY as u32 },
                        ENTRY_FIELD,
                        [10, 28, 350, 130],
                    ),
                    (
                        wide_static!("BUTTON"),
                        if data.edit {
                            wide_static!("Cancel")
                        } else {
                            wide_static!("Close")
                        },
                        WS_TABSTOP,
                        IDCANCEL,
                        [10, 166, 78, 19],
                    ),
                ];
                if data.edit {
                    controls.push((
                        wide_static!("BUTTON"),
                        wide_static!("Save"),
                        WS_TABSTOP | BS_DEFPUSHBUTTON as u32,
                        IDOK,
                        [282, 166, 78, 19],
                    ));
                }
                if !build_controls(window, &controls) {
                    EndDialog(window, -1);
                    return 1;
                }
                SendMessageW(
                    GetDlgItem(window, ENTRY_FIELD),
                    EM_SETLIMITTEXT,
                    SAMPLE_TEXT_LIMIT,
                    0,
                );
                1
            }
            WM_COMMAND if wparam as u16 == IDOK as u16 => {
                let data = GetWindowLongPtrW(window, GWLP_USERDATA) as *mut SampleDialog;
                if let Some(data) = data.as_mut().filter(|data| data.edit) {
                    let mut text = vec![0; SAMPLE_TEXT_LIMIT + 1];
                    let length =
                        GetDlgItemTextW(window, ENTRY_FIELD, text.as_mut_ptr(), text.len() as i32);
                    data.saved = String::from_utf16(&text[..length as usize]).ok();
                    EndDialog(window, IDOK as isize);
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
