//! Copy each finished backup to the user's own folders (ADR 0816).
//!
//! The service keeps the archive in its own backup root and lets the signed-in
//! user read it. This copies it, as the user, into a cloud sync folder and a
//! USB drive folder. `vault-service pull-vault-backup` checks the copy against
//! the run's checkpoint and only shows it once complete.
//!
//! Setup's daily task runs `vault-desktop --scheduled-backup` (ADR 0817),
//! which backs up once a day without the recovery drive.

use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, ExitCode},
    thread,
    time::{Duration, Instant},
};

use vault_protocol::{
    RequestId, VaultId, VersionId,
    broker::{protected_backup::Request, restore::State},
    windows::BrokerOpenError,
};

/// A backup is due once the last one is about a day old. Twenty hours keeps
/// the daily task from skipping a day over small shifts in its start time.
const DUE_AFTER: Duration = Duration::from_secs(20 * 60 * 60);

/// Copies kept in each of the user's folders.
const KEPT: usize = 10;
const PREFIX: &str = "Mexasafe backup ";

#[derive(Clone, Default, Debug, PartialEq)]
pub(crate) struct Targets {
    pub cloud: Option<String>,
    pub drive: Option<String>,
}

fn settings_path() -> Option<PathBuf> {
    Some(PathBuf::from(std::env::var_os("LOCALAPPDATA")?).join(r"Mexasafe\backup-copies.txt"))
}

pub(super) fn load() -> Targets {
    settings_path()
        .and_then(|path| fs::read_to_string(path).ok())
        .map(|text| parse(&text))
        .unwrap_or_default()
}

pub(super) fn save(targets: &Targets) -> Result<(), &'static str> {
    let path = settings_path().ok_or("Could not find this account's app data folder.")?;
    let mut text = String::new();
    for (name, value) in [("cloud", &targets.cloud), ("drive", &targets.drive)] {
        if let Some(value) = value {
            text.push_str(&format!("{name}\t{value}\n"));
        }
    }
    fs::create_dir_all(path.parent().ok_or("Could not save the backup folders.")?)
        .and_then(|()| fs::write(path, text))
        .map_err(|_| "Could not save the backup folders.")
}

fn stamp_path() -> Option<PathBuf> {
    Some(settings_path()?.with_file_name("last-backup"))
}

/// Whether the last finished backup is about a day old, or there is none.
pub(super) fn due() -> bool {
    stamp_path()
        .and_then(|path| fs::metadata(path).ok())
        .and_then(|metadata| metadata.modified().ok())
        .and_then(|time| time.elapsed().ok())
        .is_none_or(|age| age >= DUE_AFTER)
}

/// The user checks a backup with the recovery drive about once a month.
const CHECK_DUE_AFTER: Duration = Duration::from_secs(30 * 24 * 60 * 60);
const CHECK_FILE: &str = "Mexasafe-backup-check.txt";

fn age(name: &str) -> Option<Duration> {
    fs::metadata(settings_path()?.with_file_name(name))
        .ok()?
        .modified()
        .ok()?
        .elapsed()
        .ok()
}

/// A backup exists and none was checked in the last month.
pub(super) fn check_due() -> bool {
    age("last-backup").is_some() && age("last-check").is_none_or(|age| age >= CHECK_DUE_AFTER)
}

/// Setup puts the check file at the top of the recovery drive.
fn find_check_file() -> Option<PathBuf> {
    (b'D'..=b'Z')
        .map(|letter| PathBuf::from(format!("{}:\\{CHECK_FILE}", char::from(letter))))
        .find(|path| path.is_file())
}

/// The newest copy in the user's folders and its checkpoint.
fn newest_copy(targets: &Targets) -> Option<(PathBuf, String, String)> {
    [&targets.cloud, &targets.drive]
        .into_iter()
        .flatten()
        .flat_map(|folder| {
            fs::read_dir(folder)
                .into_iter()
                .flatten()
                .flatten()
                .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_dir()))
                .filter_map(|entry| entry.file_name().into_string().ok())
                .filter(|name| name.starts_with(PREFIX))
                .filter_map(|name| {
                    let checkpoint =
                        read_checkpoint(&Path::new(folder).join(format!("{name}.sha256")))?;
                    Some((Path::new(folder).join(&name), name, checkpoint))
                })
                .collect::<Vec<_>>()
        })
        .max_by(|left, right| left.1.cmp(&right.1))
}

/// Restore the newest copy into a temporary folder with the recovery drive.
pub(super) fn check_newest(targets: &Targets) -> Result<String, &'static str> {
    let check = find_check_file().ok_or("Plug in your recovery drive, then try again.")?;
    let (copy, name, checkpoint) =
        newest_copy(targets).ok_or("No backup copy was found in your backup folders.")?;
    let tool = std::env::current_exe()
        .map_err(|_| "Could not find the Mexasafe service program.")?
        .with_file_name("vault-service.exe");
    let passed = Command::new(tool)
        .arg("check-backup-copy")
        .arg(&check)
        .arg(&copy)
        .arg(&checkpoint)
        .output()
        .is_ok_and(|output| output.status.success());
    if !passed {
        return Err(
            "The newest backup did not pass the check. Keep the recovery drive plugged in, make a new backup, and check it again.",
        );
    }
    if let Some(path) = settings_path().map(|path| path.with_file_name("last-check")) {
        let _ = fs::write(path, b"");
    }
    Ok(format!(
        "The newest backup, {name}, restored completely with your recovery drive. You can unplug the drive."
    ))
}

fn record_run() {
    if let Some(path) = stamp_path() {
        let _ = path.parent().map(fs::create_dir_all);
        let _ = fs::write(path, b"");
    }
}

/// The daily task. A refused request means the vault is open or busy; the
/// next Lock now catches up.
pub(crate) fn scheduled(vault: VaultId) -> ExitCode {
    if !due() {
        return ExitCode::SUCCESS;
    }
    let result = make_backup(vault)
        .and_then(|run| Ok((run, destination(vault)?)))
        .and_then(|(run, root)| copy_run(vault, &root, run, &load()));
    if result.is_ok() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

fn request_id() -> Result<RequestId, &'static str> {
    let mut id = [0; 16];
    getrandom::fill(&mut id).map_err(|_| "Could not create a request ID.")?;
    Ok(RequestId(id))
}

fn make_backup(vault: VaultId) -> Result<[u8; 16], &'static str> {
    let deadline = Instant::now() + Duration::from_secs(2 * 60 * 60);
    let mut ticket = None;
    while Instant::now() < deadline {
        let id = request_id()?;
        let request = Request {
            vault,
            status: ticket,
        };
        let reply = vault_protocol::windows::request_machine_protected_backup(
            id,
            request,
            Instant::now() + Duration::from_secs(5),
        );
        ticket = Some(match reply {
            Ok(Ok(State::Committed(VersionId(run)))) => return Ok(run),
            Ok(Ok(State::Pending(next))) => next,
            Err(BrokerOpenError::Unconfirmed(_)) => ticket.unwrap_or(id),
            _ => return Err("The backup did not complete."),
        });
        thread::sleep(Duration::from_secs(3));
    }
    Err("The backup did not finish in time.")
}

fn destination(vault: VaultId) -> Result<String, &'static str> {
    match vault_protocol::windows::request_machine_backup_destination(
        request_id()?,
        vault,
        Instant::now() + Duration::from_secs(5),
    ) {
        Ok(Ok(Some(root))) => Ok(root),
        _ => Err("The backup was made, but its location could not be read."),
    }
}

fn parse(text: &str) -> Targets {
    let mut targets = Targets::default();
    for line in text.lines() {
        match line.split_once('\t') {
            Some(("cloud", path)) if !path.is_empty() => targets.cloud = Some(path.to_owned()),
            Some(("drive", path)) if !path.is_empty() => targets.drive = Some(path.to_owned()),
            _ => {}
        }
    }
    targets
}

/// A sortable folder name for one copy, from local time.
fn copy_name(time: [u16; 6]) -> String {
    let [year, month, day, hour, minute, second] = time;
    format!("{PREFIX}{year:04}-{month:02}-{day:02} {hour:02}{minute:02}{second:02}")
}

fn local_time() -> [u16; 6] {
    use windows_sys::Win32::System::SystemInformation::GetLocalTime;
    // SAFETY: GetLocalTime only writes the returned structure.
    let now = unsafe {
        let mut now = std::mem::zeroed();
        GetLocalTime(&mut now);
        now
    };
    [
        now.wYear,
        now.wMonth,
        now.wDay,
        now.wHour,
        now.wMinute,
        now.wSecond,
    ]
}

/// The run's checkpoint, as the service wrote it beside the archive.
fn read_checkpoint(receipt: &Path) -> Option<String> {
    let bytes = fs::read(receipt).ok()?;
    let (digits, end) = bytes.split_at_checked(64)?;
    (end == b"\n" && digits.iter().all(u8::is_ascii_hexdigit))
        .then(|| String::from_utf8_lossy(digits).into_owned())
}

/// Copy names older than the newest `KEPT`, oldest first.
fn excess(mut names: Vec<String>) -> Vec<String> {
    names.retain(|name| name.starts_with(PREFIX));
    names.sort();
    let extra = names.len().saturating_sub(KEPT);
    names.truncate(extra);
    names
}

fn prune(folder: &Path) {
    let names = fs::read_dir(folder)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_dir()))
        .filter_map(|entry| entry.file_name().into_string().ok())
        .collect();
    for name in excess(names) {
        // ponytail: a failed delete keeps an extra copy; the next run retries.
        let _ = fs::remove_dir_all(folder.join(&name));
        let _ = fs::remove_file(folder.join(format!("{name}.sha256")));
    }
}

/// What happened to one of the user's folders.
pub(super) enum Outcome {
    Copied(String),
    Skipped(String),
    Failed(String),
}

/// Copy one finished run from the service root into every available folder.
pub(super) fn copy_run(
    vault: VaultId,
    root: &str,
    run: [u8; 16],
    targets: &Targets,
) -> Result<Vec<Outcome>, &'static str> {
    record_run();
    let archive = Path::new(root).join(format!("archive-{:032x}", u128::from_be_bytes(run)));
    let checkpoint = read_checkpoint(&archive.with_extension("sha256"))
        .ok_or("The backup was made, but its checkpoint could not be read.")?;
    let tool = std::env::current_exe()
        .map_err(|_| "Could not find the Mexasafe service program.")?
        .with_file_name("vault-service.exe");
    let vault = format!("{:032x}", u128::from_be_bytes(vault.0));
    let name = copy_name(local_time());
    let mut outcomes = Vec::new();
    for folder in [&targets.cloud, &targets.drive].into_iter().flatten() {
        if !Path::new(folder).is_dir() {
            outcomes.push(Outcome::Skipped(folder.clone()));
            continue;
        }
        let copied = Command::new(&tool)
            .args(["pull-vault-backup", &vault, &checkpoint])
            .arg(&archive)
            .arg(Path::new(folder).join(&name))
            .output()
            .is_ok_and(|output| output.status.success())
            // Restore needs the checkpoint; keep it beside the copy.
            && fs::write(
                Path::new(folder).join(format!("{name}.sha256")),
                format!("{checkpoint}\n"),
            )
            .is_ok();
        if copied {
            prune(Path::new(folder));
            outcomes.push(Outcome::Copied(folder.clone()));
        } else {
            outcomes.push(Outcome::Failed(folder.clone()));
        }
    }
    Ok(outcomes)
}

pub(super) fn summary(outcomes: &[Outcome]) -> String {
    if outcomes.is_empty() {
        return "The encrypted backup was made on this PC. Choose Back up vault… → Choose backup folders… to copy backups to a cloud folder or USB drive.".into();
    }
    let mut text = String::from("The encrypted backup was made.");
    for outcome in outcomes {
        text.push_str(&match outcome {
            Outcome::Copied(folder) => format!("\nCopied to {folder}"),
            Outcome::Skipped(folder) => format!("\nNot copied to {folder}: the drive or folder is not available."),
            Outcome::Failed(folder) => format!("\nCould not copy to {folder}. Use a folder on a local or USB drive, such as the top of your OneDrive, Google Drive or Dropbox folder."),
        });
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_round_trip_and_ignore_unknown_lines() {
        let targets = parse("cloud\tC:\\Users\\me\\OneDrive\nother\tx\ndrive\tE:\\Backups\n");
        assert_eq!(targets.cloud.as_deref(), Some("C:\\Users\\me\\OneDrive"));
        assert_eq!(targets.drive.as_deref(), Some("E:\\Backups"));
        assert_eq!(parse("cloud\t\n"), Targets::default());
    }

    #[test]
    fn copies_sort_by_time_and_keep_the_newest_ten() {
        assert_eq!(
            copy_name([2026, 1, 2, 3, 4, 5]),
            "Mexasafe backup 2026-01-02 030405"
        );
        let mut names: Vec<_> = (0..12u16)
            .map(|hour| copy_name([2026, 12, 11, hour, 0, 0]))
            .collect();
        names.push("Taxes".into());
        names.reverse();
        assert_eq!(
            excess(names),
            [
                copy_name([2026, 12, 11, 0, 0, 0]),
                copy_name([2026, 12, 11, 1, 0, 0])
            ]
        );
    }

    #[test]
    fn checkpoint_must_be_64_hex_digits_and_a_newline() {
        let dir = std::env::temp_dir().join(format!("mexasafe-receipt-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let receipt = dir.join("archive.sha256");
        fs::write(&receipt, format!("{}\n", "ab".repeat(32))).unwrap();
        assert_eq!(read_checkpoint(&receipt), Some("ab".repeat(32)));
        fs::write(&receipt, "ab".repeat(32)).unwrap();
        assert_eq!(read_checkpoint(&receipt), None);
        fs::remove_dir_all(dir).unwrap();
    }
}
