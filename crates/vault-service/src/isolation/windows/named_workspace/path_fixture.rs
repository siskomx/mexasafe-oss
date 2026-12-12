//! Diagnose open status without changing the mounted provider's admission policy.

use std::{
    fmt::Write,
    fs::{OpenOptions, write},
    os::windows::{fs::OpenOptionsExt, io::AsHandle},
    path::{Path, PathBuf},
};

use windows_sys::Win32::Storage::FileSystem::{
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_READ,
    FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
};

use super::{AttachedWorkspace, RestrictedProcess, VolumeLease};
use crate::ipc::windows::{fixture_duplicate_process_token, with_impersonation};

pub(super) fn candidate(volume: &VolumeLease) -> Option<(PathBuf, PathBuf)> {
    let mount = Path::new(volume.workspace_root());
    let mounts = mount.parent()?;
    let root = mounts.parent()?;
    let fixture_base =
        PathBuf::from(std::env::var_os("ProgramData")?).join("MexasafeFolderFirstLab");
    let run = root.file_name()?.to_str()?;
    if !mount
        .file_name()?
        .to_str()?
        .eq_ignore_ascii_case("Document")
        || !mounts.file_name()?.to_str()?.eq_ignore_ascii_case("Mounts")
        || !root
            .parent()?
            .to_str()?
            .eq_ignore_ascii_case(fixture_base.to_str()?)
        || run.len() != 32
        || !run.bytes().all(|byte| byte.is_ascii_hexdigit())
        || !root.join("fixture-probe-mounted-path").is_file()
    {
        return None;
    }
    Some((mount.to_owned(), root.join("mounted-path-probe.txt")))
}

pub(super) fn record(
    process: &RestrictedProcess,
    provider: &AttachedWorkspace,
    mount: &Path,
    report: &Path,
) {
    let Some(companion) = &process.companion else {
        return;
    };
    let mut output = String::new();
    probe("broker", provider, mount, &mut output);
    match with_impersonation(companion.token.as_handle(), || {
        probe("companion", provider, mount, &mut output);
        fixture_duplicate_process_token(process.process.as_handle())
    }) {
        Ok(Ok(token)) => {
            if let Err(error) = with_impersonation(token.as_handle(), || {
                probe("app-token", provider, mount, &mut output);
            }) {
                let _ = writeln!(output, "app-token impersonation: {error:?}");
            }
        }
        Ok(Err(error)) => {
            let _ = writeln!(output, "app-token query: {error:?}");
        }
        Err(error) => {
            let _ = writeln!(output, "companion impersonation: {error:?}");
        }
    }
    let _ = write(report, output);
}

fn probe(role: &str, provider: &AttachedWorkspace, mount: &Path, output: &mut String) {
    let file = mount.join("Protected sample.wav");
    for (operation, path, access, flags) in [
        (
            "mount reparse entry",
            mount,
            FILE_READ_ATTRIBUTES,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        ),
        (
            "mounted directory",
            mount,
            FILE_READ_ATTRIBUTES,
            FILE_FLAG_BACKUP_SEMANTICS,
        ),
        ("mounted file", file.as_path(), FILE_GENERIC_READ, 0),
    ] {
        let before = provider.fixture_delivery_counts();
        let result = OpenOptions::new()
            .access_mode(access)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
            .custom_flags(flags)
            .open(path);
        let status = match result {
            Ok(_) => String::from("open succeeded"),
            Err(error) => error.to_string(),
        };
        if let Some(((lookups_before, opens_before), (lookups, opens))) =
            before.zip(provider.fixture_delivery_counts())
        {
            let _ = writeln!(
                output,
                "{role} {operation}: {status}; WinFsp lookups={} opens={}",
                lookups.saturating_sub(lookups_before),
                opens.saturating_sub(opens_before),
            );
        } else {
            let _ = writeln!(
                output,
                "{role} {operation}: {status}; WinFsp counts unavailable"
            );
        }
    }
}
