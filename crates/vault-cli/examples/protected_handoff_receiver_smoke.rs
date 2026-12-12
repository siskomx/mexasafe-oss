//! Disposable view-only recipient for the protected write-back smoke fixture.

#![cfg_attr(windows, windows_subsystem = "windows")]

#[cfg(windows)]
#[path = "support/handle_smoke.rs"]
mod handle_smoke;

#[cfg(windows)]
fn main() -> std::process::ExitCode {
    use std::process::ExitCode;

    use handle_smoke::{LENGTH, deadline, dialog, payload, read_opened_fixture, version_text};
    use vault_protocol::windows::{Client, local_document::LocalDocument};
    use windows_sys::Win32::UI::WindowsAndMessaging::{MB_ICONERROR, MB_ICONINFORMATION, MB_OK};

    let Ok((mut client, session)) = Client::connect_from_launch_workspace(deadline()) else {
        dialog(
            "Start the receiver through the installed broker's handoff.",
            MB_OK | MB_ICONERROR,
        );
        return ExitCode::FAILURE;
    };
    let opened = LocalDocument::open(&mut client, session, LENGTH as u32, deadline())
        .map_err(|_| "Could not open the protected source handle.")
        .and_then(|(document, mut source)| {
            if document.can_save() || source.access != Some(vault_protocol::broker::Mode::View) {
                return Err("The receiver did not get read-only session access.");
            }
            read_opened_fixture(&mut source)
        });
    match opened {
        Ok((version, bytes)) if bytes.as_slice() == payload(0x96) => {
            dialog(
                &format!(
                    "The receiver verified the final synthetic payload through a read-only handle. Version {}.",
                    version_text(version)
                ),
                MB_OK | MB_ICONINFORMATION,
            );
            ExitCode::SUCCESS
        }
        Ok(_) => {
            dialog(
                "The receiver did not get the exact bytes of the second synthetic save.",
                MB_OK | MB_ICONERROR,
            );
            ExitCode::FAILURE
        }
        Err(message) => {
            dialog(message, MB_OK | MB_ICONERROR);
            ExitCode::FAILURE
        }
    }
}

#[cfg(not(windows))]
fn main() -> std::process::ExitCode {
    eprintln!("This fixture requires the installed Mexasafe broker on Windows.");
    std::process::ExitCode::FAILURE
}
