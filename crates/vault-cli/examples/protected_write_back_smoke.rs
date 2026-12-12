//! Disposable Windows fixture for the installed protected handle and save path.

#![cfg_attr(windows, windows_subsystem = "windows")]

#[cfg(windows)]
#[path = "support/handle_smoke.rs"]
mod handle_smoke;

#[cfg(windows)]
fn main() -> std::process::ExitCode {
    native::run()
}

#[cfg(not(windows))]
fn main() -> std::process::ExitCode {
    eprintln!("This fixture requires the installed Mexasafe broker on Windows.");
    std::process::ExitCode::FAILURE
}

#[cfg(windows)]
mod native {
    use std::{
        io::{self, Read, Seek, SeekFrom, Write},
        process::ExitCode,
    };

    use super::handle_smoke::{
        LENGTH, deadline, dialog, payload, read_opened_fixture, version_text,
    };
    use vault_cli::protected_com_stream::EditOutput;
    use vault_protocol::{
        ProfileId, SessionId, VersionId,
        broker::Mode,
        document::{Failure, Handoff, MAX_CONTENT_BYTES, edit_buffer::EditBuffer, transfer},
        windows::{Client, local_document::LocalDocument},
    };
    use windows::Win32::{
        Foundation::{S_OK, STG_E_MEDIUMFULL, STG_E_REVERTED},
        System::Com::{IStream, STREAM_SEEK_CUR, STREAM_SEEK_SET},
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        IDOK, MB_ICONERROR, MB_ICONINFORMATION, MB_OK, MB_OKCANCEL,
    };

    const INITIAL: &[u8] = b"MXSMOKE\0\xff\x80\n";
    const HANDOFF_RECIPIENT: ProfileId = ProfileId([0x96; 16]);

    pub(super) fn run() -> ExitCode {
        let Ok((mut client, session)) = Client::connect_from_launch_workspace(deadline()) else {
            dialog(
                "Open this fixture from the installed protected app picker.",
                MB_OK | MB_ICONERROR,
            );
            return ExitCode::FAILURE;
        };
        match serve(&mut client, session) {
            Ok(message) => {
                dialog(message, MB_OK | MB_ICONINFORMATION);
                ExitCode::SUCCESS
            }
            Err(message) => {
                dialog(message, MB_OK | MB_ICONERROR);
                ExitCode::FAILURE
            }
        }
    }

    fn serve(client: &mut Client, session: SessionId) -> Result<&'static str, &'static str> {
        let (mut document, mut source) =
            LocalDocument::open(client, session, LENGTH as u32, deadline())
                .map_err(|_| "Could not open the protected source handle.")?;
        if !document.can_save() {
            return Err("Open this fixture with an approved edit session to verify write-back.");
        }
        let (opened, bytes) = read_opened_fixture(&mut source)?;
        let first = payload(0x51);
        let second = payload(0x96);
        if ![INITIAL, first.as_slice(), second.as_slice()].contains(&bytes.as_slice()) {
            return Err("This fixture only accepts its exact synthetic test data.");
        }

        if bytes.as_slice() == second {
            return Ok(
                "A fresh protected open returned the exact bytes of the second saved version.",
            );
        }
        if !confirm("Press OK to run the synthetic writes. Cancel closes the fixture.") {
            return Ok(if bytes.as_slice() == INITIAL {
                "The original synthetic bytes were verified."
            } else {
                "The exact bytes of the first saved version were verified."
            });
        }

        let (base, workspace) = if bytes.as_slice() == INITIAL {
            let in_place = std::env::args_os().skip(1).any(|arg| arg == "--in-place");
            let primary_name = source.name.clone();
            let mut workspace = document
                .working_copy(source, LENGTH as u64, (2 * LENGTH) as u64)
                .map_err(|_| "Could not prepare the private edit workspace.")?;
            let output = if in_place {
                workspace.primary_mut()
            } else {
                workspace.create_temporary("candidate", LENGTH as u64)
            }
            .map_err(|_| "Could not open the designated working copy.")?;
            let middle = first.len() / 2;
            output
                .seek(SeekFrom::Start(middle as u64))
                .and_then(|_| output.write_all(&first[middle..]))
                .and_then(|()| output.rewind())
                .and_then(|()| output.write_all(&first[..middle]))
                .map_err(|_| "Could not prepare the synthetic edit.")?;
            if !in_place {
                workspace
                    .rename_temporary("candidate", "ready-to-save", false)
                    .and_then(|()| workspace.rename_temporary("ready-to-save", &primary_name, true))
                    .map_err(|_| "Could not promote the temporary replacement.")?;
            }
            let saved = document
                .save_working_copy(&mut workspace, deadline, || Ok(()))
                .map_err(save_error)?;
            if workspace.binding() != (session, saved) {
                return Err("The working copy version differs from the confirmed save.");
            }
            (require_new_version(opened, saved)?, workspace)
        } else {
            let workspace = document
                .working_copy(source, LENGTH as u64, LENGTH as u64)
                .map_err(|_| "Could not seed the COM edit from the protected file.")?;
            (opened, workspace)
        };
        let primary = workspace
            .into_primary()
            .map_err(|_| "The confirmed working copy is missing.")?;
        let output = write_com_output(primary, &first, &second)?;
        let mut reader = PausedUpload {
            bytes: output.reader(),
            received: 0,
            confirmed: false,
            cancelled: false,
        };
        match document.save(base, LENGTH as u32, &mut reader, deadline, || Ok(())) {
            Ok(saved) => {
                require_new_version(base, saved)?;
                if confirm(
                    "The broker confirmed the second save. Press OK to test handoff or Cancel to finish the write-back test.",
                ) {
                    let mut transfer = transfer::Transfer::new(client, session, deadline);
                    handoff(&mut transfer, base, saved)?;
                    return Ok(
                        "The handoff checks finished. Record the recipient result separately.",
                    );
                }
                Ok(
                    "The broker confirmed the second save. Reopen the file to verify the stored bytes.",
                )
            }
            Err(transfer::Error::Local(_)) if reader.cancelled => {
                Ok("The second upload was cancelled. Reopen to check the first saved version.")
            }
            Err(error) => Err(save_error(error)),
        }
    }

    #[allow(unsafe_code)]
    fn write_com_output(
        primary: EditBuffer,
        original: &[u8],
        bytes: &[u8],
    ) -> Result<EditBuffer, &'static str> {
        let output = EditOutput::from_buffer(primary);
        let stream = output.stream();
        // SAFETY: these streams are live objects owned within this process.
        let clone = unsafe { stream.Clone() }.map_err(|_| "Could not clone the COM stream.")?;
        let mut seed = zeroize::Zeroizing::new(vec![0u8; original.len()]);
        let mut read = 0;
        // SAFETY: the seed and count output are writable for the whole call.
        let result =
            unsafe { stream.Read(seed.as_mut_ptr().cast(), seed.len() as u32, Some(&mut read)) };
        if result != S_OK || read as usize != original.len() || seed.as_slice() != original {
            return Err("The COM stream did not return the confirmed working copy.");
        }
        let mut clone_position = 0;
        // SAFETY: the output slots are live and this moves only the selected cursor.
        unsafe { clone.Seek(0, STREAM_SEEK_CUR, Some(&mut clone_position)) }
            .map_err(|_| "Could not inspect the cloned cursor.")?;
        if clone_position != 0 {
            return Err("Reading through one COM cursor moved the other cursor.");
        }
        // SAFETY: move the output cursor back to the beginning for the edit.
        unsafe { stream.Seek(0, STREAM_SEEK_SET, None) }
            .map_err(|_| "Could not rewind the COM working copy.")?;
        let middle = bytes.len() / 2;
        write_stream(&stream, &bytes[..middle])?;
        // SAFETY: this call moves the clone's own cursor within its capacity.
        unsafe { clone.Seek(middle as i64, STREAM_SEEK_SET, None) }
            .map_err(|_| "Could not position the COM output cursor.")?;
        write_stream(&clone, &bytes[middle..])?;
        // SAFETY: SetSize passes a scalar length to the live clone.
        if !matches!(unsafe { clone.SetSize(bytes.len() as u64 + 1) }, Err(error) if error.code() == STG_E_MEDIUMFULL)
        {
            return Err("The COM stream did not enforce its output limit.");
        }
        let frozen = output
            .finish()
            .map_err(|_| "Could not freeze the COM output.")?;
        // SAFETY: the zero-byte probe carries no readable source buffer.
        if unsafe { clone.Write(std::ptr::null(), 0, None) } != STG_E_REVERTED {
            return Err("A finished output stream still allowed a write.");
        }
        Ok(frozen)
    }

    #[allow(unsafe_code)]
    fn write_stream(stream: &IStream, data: &[u8]) -> Result<(), &'static str> {
        let mut written = 0;
        // SAFETY: the bytes and the writable count slot stay live for the call.
        unsafe { stream.Write(data.as_ptr().cast(), data.len() as u32, Some(&mut written)) }
            .ok()
            .map_err(|_| "The COM output write failed.")?;
        if written as usize != data.len() {
            return Err("The COM output write was incomplete.");
        }
        Ok(())
    }

    fn handoff<D: Fn() -> std::time::Instant>(
        transfer: &mut transfer::Transfer<'_, Client, D>,
        previous: VersionId,
        saved: VersionId,
    ) -> Result<(), &'static str> {
        let allowed = Handoff {
            version: saved,
            recipient: HANDOFF_RECIPIENT,
            mode: Mode::View,
        };
        for denied in [
            Handoff {
                version: previous,
                ..allowed
            },
            Handoff {
                mode: Mode::Edit,
                ..allowed
            },
        ] {
            if !matches!(
                transfer.handoff(denied),
                Err(transfer::Error::Refused(Failure::AccessDenied))
            ) {
                return Err("The broker did not explicitly deny the earlier version or edit mode.");
            }
        }
        transfer.handoff(allowed).map_err(|error| match error {
            transfer::Error::HandoffUnconfirmed(_) => "Handoff intake is unconfirmed. Check for a pending recipient approval before attempting it again.",
            _ => "The broker refused the view handoff. Check the configured route.",
        })?;
        dialog(
            &format!(
                "The broker queued version {} for the recipient. Keep this window open until you see the recipient result or finish the key-removal check.",
                version_text(saved)
            ),
            MB_OK | MB_ICONINFORMATION,
        );
        Ok(())
    }

    fn require_new_version(base: VersionId, version: VersionId) -> Result<VersionId, &'static str> {
        if version == base || version.0 == [0; 16] {
            return Err("The broker returned an invalid saved version.");
        }
        Ok(version)
    }

    fn save_error<E>(error: transfer::Error<E>) -> &'static str {
        match error {
            transfer::Error::CommitUnconfirmed(_) => {
                "The save result is unconfirmed. Reopen the file to check the stored version."
            }
            transfer::Error::Refused(vault_protocol::document::Failure::SaveQuotaExhausted) => {
                "Save paused to preserve version history. The last saved version is still available."
            }
            _ => "The broker did not confirm the save. Check the edit session and key.",
        }
    }

    struct PausedUpload<R> {
        bytes: R,
        received: usize,
        confirmed: bool,
        cancelled: bool,
    }

    impl<R: Read> Read for PausedUpload<R> {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            if !self.confirmed && self.received >= MAX_CONTENT_BYTES {
                if !confirm(
                    "The first chunk of the second write was accepted. Press OK to complete the save or Cancel to discard it. To test key removal, unplug the key now.",
                ) {
                    self.cancelled = true;
                    return Err(io::ErrorKind::PermissionDenied.into());
                }
                self.confirmed = true;
            }
            let count = self.bytes.read(buffer)?;
            self.received += count;
            Ok(count)
        }
    }

    fn confirm(message: &str) -> bool {
        dialog(message, MB_OKCANCEL | MB_ICONINFORMATION) == IDOK
    }
}
