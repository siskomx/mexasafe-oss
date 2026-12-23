//! Copy each finished backup to the user's own folders (ADR 0816).
//!
//! The service keeps the archive in its own backup root and lets the signed-in
//! user read it. This copies it, as the user, into a cloud sync folder and a
//! USB drive folder. `vault-service pull-vault-backup` checks the copy against
//! the run's checkpoint and only shows it once complete.
//!
//! Setup's daily task runs `vault-desktop --scheduled-backup` (ADR 0817),
//! which backs up once a day without the recovery drive.

use super::home::tr;
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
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

pub(super) fn load(vault: VaultId) -> Targets {
    stamp(vault, "targets")
        .and_then(|path| match path.try_exists() {
            Ok(false) => settings_path(),
            _ => Some(path),
        })
        .and_then(|path| fs::read_to_string(path).ok())
        .map(|text| parse(&text))
        .unwrap_or_default()
}

pub(super) fn save(vault: VaultId, targets: &Targets) -> Result<(), &'static str> {
    if let (Some(cloud), Some(drive)) = (&targets.cloud, &targets.drive)
        && cloud
            .trim_end_matches('\\')
            .eq_ignore_ascii_case(drive.trim_end_matches('\\'))
    {
        return Err(tr(
            "Choose separate locations for the sync folder and USB backup.",
            "Elige rutas distintas para la carpeta sincronizada y la unidad USB.",
        ));
    }
    let path = stamp(vault, "targets").ok_or(tr(
        "Could not find this account's app data folder.",
        "No se encontró la carpeta de datos de esta cuenta.",
    ))?;
    let mut text = String::new();
    for (name, value) in [("cloud", &targets.cloud), ("drive", &targets.drive)] {
        if let Some(value) = value {
            text.push_str(&format!("{name}\t{value}\n"));
        }
    }
    fs::create_dir_all(path.parent().ok_or(tr(
        "Could not save the backup folders.",
        "No se guardaron las carpetas de respaldo. Comprueba los permisos.",
    ))?)
    .and_then(|()| fs::write(path, text))
    .map_err(|_| {
        tr(
            "Could not save the backup folders.",
            "No se guardaron las carpetas de respaldo. Comprueba los permisos.",
        )
    })
}

fn stamp(vault: VaultId, kind: &str) -> Option<PathBuf> {
    let vault = u128::from_be_bytes(vault.0);
    Some(settings_path()?.with_file_name(format!("{vault:032x}-{kind}")))
}

fn age(vault: VaultId, kind: &str) -> Option<Duration> {
    fs::metadata(stamp(vault, kind)?)
        .ok()?
        .modified()
        .ok()?
        .elapsed()
        .ok()
}

fn record(vault: VaultId, kind: &str, value: &str) -> Result<(), &'static str> {
    let path = stamp(vault, kind).ok_or(tr(
        "Could not locate backup status.",
        "No se encontró el estado de los respaldos.",
    ))?;
    fs::create_dir_all(
        path.parent()
            .ok_or(tr("Missing status folder.", "Falta la carpeta de estado."))?,
    )
    .and_then(|()| fs::write(path, value))
    .map_err(|_| {
        tr(
            "Could not save backup status. Check free disk space.",
            "No se guardó el estado del respaldo. Revisa el espacio disponible.",
        )
    })
}

fn destinations(targets: &Targets) -> [(&'static str, &'static str, Option<&str>); 2] {
    [
        (
            "cloud",
            tr("Sync folder", "Carpeta sincronizada"),
            targets.cloud.as_deref(),
        ),
        (
            "drive",
            tr("USB drive", "Unidad USB"),
            targets.drive.as_deref(),
        ),
    ]
}

fn recorded(vault: VaultId, kind: &str) -> Option<String> {
    let text = fs::read_to_string(stamp(vault, kind)?).ok()?;
    if kind == "local" {
        let (run, hash) = text.split_once('\n')?;
        if run.len() != 32
            || hash.len() != 64
            || !run
                .bytes()
                .chain(hash.bytes())
                .all(|c| c.is_ascii_hexdigit())
        {
            return None;
        }
    }
    Some(text)
}

fn copy_current(vault: VaultId, kind: &str, folder: &str, run: &str) -> bool {
    let Some(text) = recorded(vault, kind) else {
        return false;
    };
    let Some((source, name)) = text.rsplit_once('\n') else {
        return false;
    };
    source == format!("{run}\n{folder}")
        && run.split_once('\n').is_some_and(|(_, digest)| {
            copy_digest(vault, Path::new(folder), name).as_deref() == Some(digest)
        })
}

pub(super) fn due(vault: VaultId) -> bool {
    if age(vault, "local").is_none_or(|age| age >= DUE_AFTER) {
        return true;
    }
    let Some(run) = recorded(vault, "local") else {
        return true;
    };
    destinations(&load(vault))
        .iter()
        .any(|(kind, _, folder)| folder.is_some_and(|path| !copy_current(vault, kind, path, &run)))
}

/// Whether a backup was ever copied to a folder of the user's own.
pub(super) fn has_copy(vault: VaultId) -> bool {
    ["cloud", "drive"]
        .iter()
        .any(|kind| recorded(vault, kind).is_some())
}

pub(super) fn health(vault: VaultId) -> String {
    let targets = load(vault);
    let run = recorded(vault, "local").unwrap_or_default();
    let local = if run.is_empty() {
        None
    } else {
        age(vault, "local")
    };
    let label = if local.is_none_or(|age| age >= Duration::from_secs(24 * 60 * 60)) {
        tr("Backup due", "Respaldo pendiente")
    } else {
        tr("This PC", "Este equipo")
    };
    let mut lines = vec![format!("{label}    {}", elapsed_label(local))];
    let checked = recorded(vault, "checked");
    let mut checked_current = false;
    let mut current_copy = false;
    for (kind, name, folder) in destinations(&targets) {
        let state = match folder {
            None => tr("Choose a folder", "Elige una carpeta").to_owned(),
            Some(path) if !run.is_empty() && copy_current(vault, kind, path, &run) => {
                current_copy = true;
                if let Some(receipt) = recorded(vault, kind)
                    && let Some((_, name)) = receipt.rsplit_once('\n')
                    && let Some((_, digest)) = run.split_once('\n')
                {
                    let location = Path::new(path).join(name);
                    checked_current |= checked.as_deref()
                        == Some(format!("{name}\n{digest}\n{}", location.display()).as_str());
                }
                format!(
                    "{} {}",
                    tr("Copied", "Copia"),
                    elapsed_label(age(vault, kind))
                )
            }
            Some(path) if !Path::new(path).is_dir() => {
                tr("Folder unavailable", "Carpeta no disponible").to_owned()
            }
            Some(_) => tr("Latest copy pending", "Copia pendiente").to_owned(),
        };
        lines.push(format!("{name}    {state}"));
    }
    if let Some(space) = available_space() {
        lines.push(space);
    }
    let recovery = if targets.cloud.is_none() && targets.drive.is_none() {
        tr(
            "Only this PC selected. Add an independent backup.",
            "Solo este equipo. Agrega un respaldo independiente.",
        )
    } else if !current_copy {
        tr(
            "No current copy visible. Connect your backup drive or check the sync folder.",
            "Sin copia actual visible. Conecta la unidad o revisa la carpeta sincronizada.",
        )
    } else if !checked_current || check_due(vault) {
        tr(
            "Verify the latest copy with your recovery drive.",
            "Comprueba la última copia con tu unidad de recuperación.",
        )
    } else {
        tr(
            "Restore checked. Keep a separate offline copy.",
            "Restauración comprobada. Guarda una copia sin conexión.",
        )
    };
    lines.push(recovery.into());
    lines.join("\r\n")
}

fn available_space() -> Option<String> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;
    let folder = std::env::var_os("ProgramData")?;
    let wide: Vec<_> = folder.encode_wide().chain([0]).collect();
    let (mut free, mut total) = (0u64, 0u64);
    // SAFETY: the Windows setup data folder is terminated, both outputs are writable.
    if unsafe { GetDiskFreeSpaceExW(wide.as_ptr(), &mut free, &mut total, std::ptr::null_mut()) }
        == 0
    {
        return None;
    }
    let label = if free < total / 10 || free < 2 * 1024 * 1024 * 1024 {
        tr(
            "Low disk space. Free up space before saving",
            "Poco espacio. Libera espacio antes de guardar",
        )
    } else {
        tr(
            "Free space on the data drive",
            "Espacio libre en la unidad de datos",
        )
    };
    Some(format!(
        "{label}    {:.1} GiB",
        free as f64 / 1_073_741_824.0
    ))
}

fn elapsed_label(age: Option<Duration>) -> String {
    match age.map(|value| value.as_secs()) {
        None => tr("No recorded backup", "Sin respaldo registrado").to_owned(),
        Some(0..=59) => tr("just now", "ahora").to_owned(),
        Some(seconds @ 60..=3599) => format!("{} min", seconds / 60),
        Some(seconds @ 3600..=86399) => format!("{} h", seconds / 3600),
        Some(seconds) => format!("{} {}", seconds / 86400, tr("days ago", "días")),
    }
}

const CHECK_DUE_AFTER: Duration = Duration::from_secs(30 * 24 * 60 * 60);
const CHECK_FILE: &str = "Mexasafe-backup-check.txt";

pub(super) fn check_due(vault: VaultId) -> bool {
    age(vault, "local").is_some() && age(vault, "checked").is_none_or(|age| age >= CHECK_DUE_AFTER)
}

/// Setup puts the check file at the top of the recovery drive.
fn find_check_file() -> Option<PathBuf> {
    let mut found = (b'D'..=b'Z')
        .map(|letter| PathBuf::from(format!("{}:\\{CHECK_FILE}", char::from(letter))))
        .filter(|path| path.is_file());
    let path = found.next()?;
    found.next().is_none().then_some(path)
}

/// The newest copy in the user's folders and its checkpoint.
pub(super) struct CopyInfo {
    folder: PathBuf,
    name: String,
    checkpoint: String,
}

impl CopyInfo {
    pub(super) fn label(&self, vault: VaultId) -> String {
        let path = self.folder.join(&self.name);
        let verified = recorded(vault, "checked").is_some_and(|value| {
            value == format!("{}\n{}\n{}", self.name, self.checkpoint, path.display())
        });
        let note = if verified {
            tr(" · Last checked", " · Última verificación")
        } else {
            ""
        };
        format!("{} · {}{note}", self.name, self.folder.display())
    }

    pub(super) fn check(self, vault: VaultId) -> Result<String, &'static str> {
        let Self {
            folder,
            name,
            checkpoint,
        } = self;
        let check = find_check_file().ok_or(tr(
            "Connect exactly one recovery drive, then try again.",
            "Conecta solo una unidad de recuperación y vuelve a intentarlo.",
        ))?;
        if copy_digest(vault, &folder, &name).as_deref() != Some(checkpoint.as_str()) {
            return Err(tr(
                "The copy changed. Review backup history again.",
                "La copia cambió. Vuelve a revisar el historial.",
            ));
        }
        let copy = folder.join(&name);
        let tool = std::env::current_exe()
            .map_err(|_| {
                tr(
                    "Could not find the Mexasafe service program.",
                    "No se encontró el servicio de Mexasafe. Repara la instalación.",
                )
            })?
            .with_file_name("vault-service.exe");
        let passed = Command::new(tool)
            .arg("check-backup-copy")
            .arg(&check)
            .arg(&copy)
            .arg(&checkpoint)
            .arg(format!("{:032x}", u128::from_be_bytes(vault.0)))
            .output()
            .is_ok_and(|output| output.status.success());
        if !passed {
            return Err(tr(
                "Could not verify this copy. Check the recovery drive and selected vault before trying again.",
                "No se pudo verificar la copia. Revisa la unidad de recuperación y la bóveda seleccionada.",
            ));
        }
        record(
            vault,
            "checked",
            &format!("{name}\n{checkpoint}\n{}", copy.display()),
        )?;
        Ok(format!(
            "{name}\n{}",
            tr(
                "This copy restored completely. You can unplug the recovery drive.",
                "La copia se restauró por completo. Puedes desconectar la unidad de recuperación."
            )
        ))
    }
}

pub(super) fn history(vault: VaultId, targets: &Targets) -> Vec<CopyInfo> {
    let mut copies = Vec::new();
    for folder in [&targets.cloud, &targets.drive].into_iter().flatten() {
        let folder = Path::new(folder);
        let Ok(entries) = fs::read_dir(folder) else {
            continue;
        };
        for entry in entries.flatten() {
            let Ok(name) = entry.file_name().into_string() else {
                continue;
            };
            if let Some(checkpoint) = copy_digest(vault, folder, &name) {
                copies.push(CopyInfo {
                    folder: folder.to_owned(),
                    name,
                    checkpoint,
                });
            }
        }
    }
    copies.sort_by(|a, b| b.name.cmp(&a.name));
    copies
}

pub(super) fn check_newest(vault: VaultId, targets: &Targets) -> Result<String, &'static str> {
    let local = recorded(vault, "local");
    let (_, expected) = local
        .as_deref()
        .and_then(|receipt| receipt.split_once('\n'))
        .ok_or(tr(
            "Make a new backup or select a specific copy in Backup history.",
            "Crea un respaldo o elige una copia en el historial.",
        ))?;
    history(vault, targets).into_iter()
        .find(|copy| expected == copy.checkpoint)
        .ok_or(tr("No copy of the latest backup is available. Check the drives or choose Backup history.",
                  "La última copia no está disponible. Revisa las unidades o elige Historial de respaldos."))?
        .check(vault)
}

/// The daily task. A refused request means the vault is open or busy; the
/// next Lock now catches up.
pub(crate) fn scheduled(vault: VaultId) -> ExitCode {
    if !due(vault) {
        return ExitCode::SUCCESS;
    }
    let result = catch_up(vault);
    if result.is_ok_and(|outcomes| copies_complete(&outcomes)) {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

/// Reuse a recent archive on a missed copy. Only a numeric run ID from
/// local UI state is used; the service still supplies the authorized root.
pub(super) fn catch_up(vault: VaultId) -> Result<Vec<Outcome>, &'static str> {
    let root = destination(vault)?;
    let targets = load(vault);
    if age(vault, "local").is_some_and(|age| age < DUE_AFTER)
        && let Some(receipt) = recorded(vault, "local")
        && let Some((id, digest)) = receipt.split_once('\n')
        && let Ok(id) = u128::from_str_radix(id, 16)
        && read_checkpoint(&Path::new(&root).join(format!("archive-{id:032x}.sha256"))).as_deref()
            == Some(digest)
    {
        return copy_run(vault, &root, id.to_be_bytes(), &targets);
    }
    copy_run(vault, &root, make_backup(vault)?, &targets)
}

fn request_id() -> Result<RequestId, &'static str> {
    let mut id = [0; 16];
    getrandom::fill(&mut id).map_err(|_| {
        tr(
            "Could not create a request ID.",
            "No se pudo identificar la solicitud. Vuelve a intentarlo.",
        )
    })?;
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
            Ok(Err(vault_protocol::broker::Refusal::Unavailable)) => {
                return Err(tr(
                    "Mexasafe cannot back up right now. Lock your folders, wait a few minutes, and try again.",
                    "Mexasafe no puede respaldar en este momento. Bloquea tus carpetas, espera unos minutos y vuelve a intentarlo.",
                ));
            }
            _ => {
                return Err(tr(
                    "The backup did not complete.",
                    "El respaldo no se completó.",
                ));
            }
        });
        thread::sleep(Duration::from_secs(3));
    }
    Err(tr(
        "The backup did not finish in time.",
        "El respaldo no terminó a tiempo.",
    ))
}

fn destination(vault: VaultId) -> Result<String, &'static str> {
    match vault_protocol::windows::request_machine_backup_destination(
        request_id()?,
        vault,
        Instant::now() + Duration::from_secs(5),
    ) {
        Ok(Ok(Some(root))) => Ok(root),
        _ => Err(tr(
            "The vault's backup location could not be read. Try again.",
            "No se pudo leer la ubicación de los respaldos de la bóveda. Inténtalo de nuevo.",
        )),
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
    let mut bytes = Vec::new();
    fs::File::open(receipt)
        .ok()?
        .take(66)
        .read_to_end(&mut bytes)
        .ok()?;
    let (digits, end) = bytes.split_at_checked(64)?;
    (end == b"\n" && digits.iter().all(u8::is_ascii_hexdigit))
        .then(|| String::from_utf8_lossy(digits).into_owned())
}

fn copy_name_valid(name: &str) -> bool {
    name.strip_prefix(PREFIX).is_some_and(|stamp| {
        stamp.len() == 17
            && stamp.bytes().enumerate().all(|(index, byte)| match index {
                4 | 7 => byte == b'-',
                10 => byte == b' ',
                _ => byte.is_ascii_digit(),
            })
    })
}

fn manifest_digest(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut hex = String::with_capacity(64);
    for byte in Sha256::digest(bytes).iter() {
        write!(&mut hex, "{byte:02x}").expect("writing to a String");
    }
    hex
}

// The sealed v3 layout is emitted by vault_backup::manifest::encode_sealed.
// Inventory checks detect missing or truncated files without downloading
// every cloud payload. Full cryptographic verification belongs to restore.
fn copy_metadata(path: &Path) -> Option<fs::Metadata> {
    use std::os::windows::{
        fs::{MetadataExt, OpenOptionsExt},
        io::AsRawHandle,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_ATTRIBUTE_TAG_INFO, FILE_FLAG_BACKUP_SEMANTICS,
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, FileAttributeTagInfo,
        GetFileInformationByHandleEx,
    };
    let meta = path.symlink_metadata().ok()?;
    if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0 {
        return Some(meta);
    }
    // Cloud placeholders are reparse points too. Inspect the tag without
    // following a redirect and allow only IO_REPARSE_TAG_CLOUD and CLOUD_1..F.
    let file = fs::OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)
        .ok()?;
    let mut info = FILE_ATTRIBUTE_TAG_INFO::default();
    // SAFETY: the live file owns the handle and info has the requested layout.
    let ok = unsafe {
        GetFileInformationByHandleEx(
            file.as_raw_handle(),
            FileAttributeTagInfo,
            (&raw mut info).cast(),
            size_of::<FILE_ATTRIBUTE_TAG_INFO>() as u32,
        )
    };
    (ok != 0 && info.ReparseTag & !0xf000 == 0x9000_001a).then_some(meta)
}

fn regular_size(path: &Path) -> Option<u64> {
    let meta = copy_metadata(path)?;
    meta.is_file().then_some(meta.len())
}

fn exact_directory(path: &Path, count: usize) -> bool {
    copy_metadata(path).is_some_and(|meta| meta.is_dir())
        && fs::read_dir(path).is_ok_and(|items| {
            let mut seen = 0;
            for item in items.take(count + 1) {
                if item.is_err() {
                    return false;
                }
                seen += 1;
            }
            seen == count
        })
}

fn sealed_inventory(archive: &Path, bytes: &[u8]) -> Option<Vec<PathBuf>> {
    const PREFIX: usize = 72;
    const TAG: usize = 40;
    const ENTRY: usize = 72;
    let rows = bytes.get(PREFIX..bytes.len().checked_sub(TAG)?)?;
    if !rows.len().is_multiple_of(ENTRY)
        || rows.len() / ENTRY > 4096
        || !exact_directory(archive, rows.len() / ENTRY + 2)
    {
        return None;
    }
    let ledger = archive.join("ledger");
    if !exact_directory(&ledger, 2)
        || regular_size(&ledger.join("enrollment.db"))? == 0
        || regular_size(&ledger.join("ledger.manifest"))? == 0
    {
        return None;
    }
    let mut folders = Vec::new();
    let mut last = None;
    for row in rows.chunks_exact(ENTRY) {
        if last.is_some_and(|previous: &[u8]| previous >= &row[..32]) {
            return None;
        }
        last = Some(&row[..32]);
        let folder = archive.join(format!(
            "collection-{:032x}-{:032x}",
            u128::from_be_bytes(row[..16].try_into().ok()?),
            u128::from_be_bytes(row[16..32].try_into().ok()?)
        ));
        let size = u64::from_le_bytes(row[32..40].try_into().ok()?);
        if size == 0
            || !exact_directory(&folder, 1)
            || regular_size(&folder.join("vault.db"))? != size
        {
            return None;
        }
        folders.push(folder);
    }
    Some(folders)
}

// Only associate an archive with this vault after checking its manifest
// and detached receipt. The full recovery check still verifies the contents.
fn copy_digest(vault: VaultId, folder: &Path, name: &str) -> Option<String> {
    if !copy_name_valid(name) {
        return None;
    }
    let archive = folder.join(name);
    if !copy_metadata(&archive)?.is_dir() {
        return None;
    }
    let receipt = folder.join(format!("{name}.sha256"));
    if regular_size(&receipt)? != 65 || regular_size(&archive.join("vault.manifest"))? == 0 {
        return None;
    }
    let digest = read_checkpoint(&receipt)?;
    let mut bytes = Vec::new();
    const LIMIT: u64 = 4 * 1024 * 1024;
    fs::File::open(archive.join("vault.manifest"))
        .ok()?
        .take(LIMIT + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    (bytes.len() >= 72
        && bytes.len() <= LIMIT as usize
        && bytes.starts_with(b"MXVBK\0")
        && matches!(bytes[6], 1..=3)
        && bytes[7] == 0
        && bytes[8..24] == vault.0
        && manifest_digest(&bytes).eq_ignore_ascii_case(&digest)
        && (bytes[6] != 3 || sealed_inventory(&archive, &bytes).is_some()))
    .then_some(digest)
}

/// The copies to delete. `keep` names the newest one and the last one that
/// passed a restore check: later copies can carry damage that no one has seen.
fn excess(mut names: Vec<String>, keep: &[&str]) -> Vec<String> {
    names.retain(|name| copy_name_valid(name));
    names.sort();
    let extra = names.len().saturating_sub(KEPT);
    names.truncate(extra);
    names.retain(|name| !keep.contains(&name.as_str()));
    names
}

// Only remove known sealed backup components. A file added after the
// inventory was read will keep its directory and the detached receipt.
fn remove_sealed_copy(vault: VaultId, folder: &Path, name: &str) -> Option<()> {
    if !folder.is_absolute()
        || !folder
            .ancestors()
            .all(|ancestor| copy_metadata(ancestor).is_some_and(|meta| meta.is_dir()))
    {
        return None;
    }
    let expected = copy_digest(vault, folder, name)?;
    let archive = folder.join(name);
    let mut bytes = Vec::new();
    fs::File::open(archive.join("vault.manifest"))
        .ok()?
        .take(4 * 1024 * 1024 + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.get(6) != Some(&3) || !manifest_digest(&bytes).eq_ignore_ascii_case(&expected) {
        return None;
    }
    for child in sealed_inventory(&archive, &bytes)? {
        fs::remove_file(child.join("vault.db")).ok()?;
        fs::remove_dir(child).ok()?;
    }
    let ledger = archive.join("ledger");
    fs::remove_file(ledger.join("enrollment.db")).ok()?;
    fs::remove_file(ledger.join("ledger.manifest")).ok()?;
    fs::remove_dir(ledger).ok()?;
    fs::remove_file(archive.join("vault.manifest")).ok()?;
    fs::remove_dir(archive).ok()?;
    Some(())
}

fn prune(vault: VaultId, folder: &Path, latest: &str) {
    let names = fs::read_dir(folder)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_dir()))
        .filter_map(|entry| entry.file_name().into_string().ok())
        .filter(|name| copy_digest(vault, folder, name).is_some())
        .collect();
    let checked = recorded(vault, "checked").unwrap_or_default();
    let checked = checked.lines().next().unwrap_or_default();
    for name in excess(names, &[latest, checked]) {
        // ponytail: a failed delete keeps an extra copy; the next run retries.
        if remove_sealed_copy(vault, folder, &name).is_some() {
            let _ = fs::remove_file(folder.join(format!("{name}.sha256")));
        }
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
    let archive = Path::new(root).join(format!("archive-{:032x}", u128::from_be_bytes(run)));
    let checkpoint = read_checkpoint(&archive.with_extension("sha256")).ok_or(tr(
        "The backup was made, but its checkpoint could not be read.",
        "Se creó el respaldo, pero no se pudo leer el punto de control.",
    ))?;
    let tool = std::env::current_exe()
        .map_err(|_| {
            tr(
                "Could not find the Mexasafe service program.",
                "No se encontró el servicio de Mexasafe. Repara la instalación.",
            )
        })?
        .with_file_name("vault-service.exe");
    let vault_id = format!("{:032x}", u128::from_be_bytes(vault.0));
    let receipt = format!("{:032x}\n{checkpoint}", u128::from_be_bytes(run));
    if recorded(vault, "local").as_ref() != Some(&receipt) {
        record(vault, "local", &receipt)?;
    }
    let name = copy_name(local_time());
    let mut outcomes = Vec::new();
    for (kind, _, folder) in destinations(targets) {
        let Some(folder) = folder else { continue };
        if copy_current(vault, kind, folder, &receipt) {
            outcomes.push(Outcome::Copied(folder.to_owned()));
            continue;
        }
        if !Path::new(folder).is_dir() {
            outcomes.push(Outcome::Skipped(folder.to_owned()));
            continue;
        }
        let copied = Command::new(&tool)
            .args(["pull-vault-backup", &vault_id, &checkpoint])
            .arg(&archive)
            .arg(Path::new(folder).join(&name))
            .output()
            .is_ok_and(|output| output.status.success())
            // Restore needs the checkpoint; keep it beside the copy.
            && fs::File::create_new(Path::new(folder).join(format!("{name}.sha256")))
                .and_then(|mut file| writeln!(file, "{checkpoint}"))
                .is_ok();
        if copied
            && copy_digest(vault, Path::new(folder), &name).as_deref() == Some(&checkpoint)
            && record(vault, kind, &format!("{receipt}\n{folder}\n{name}")).is_ok()
        {
            prune(vault, Path::new(folder), &name);
            outcomes.push(Outcome::Copied(folder.to_owned()));
        } else {
            outcomes.push(Outcome::Failed(folder.to_owned()));
        }
    }
    Ok(outcomes)
}

fn copies_complete(outcomes: &[Outcome]) -> bool {
    outcomes
        .iter()
        .all(|item| matches!(item, Outcome::Copied(_)))
}

pub(super) fn summary(outcomes: &[Outcome]) -> String {
    if outcomes.is_empty() {
        return tr("Saved on this PC only. Choose Backup options, then Choose backup folders to add a sync folder or USB drive.", "Solo se guardó en este equipo. Elige carpetas de respaldo para agregar una carpeta sincronizada o unidad USB.").into();
    }
    let mut text = if copies_complete(outcomes) {
        String::from(tr(
            "Backup saved on this PC and copied to all selected folders.",
            "Respaldo guardado en este equipo y en todas las carpetas seleccionadas.",
        ))
    } else {
        String::from(tr(
            "Backup saved on this PC. Some copies still need attention. Reconnect the drive or check the folder, then choose Back up now.",
            "Respaldo guardado en este equipo. Algunas copias fallaron. Vuelve a conectar la unidad o revisa la carpeta y elige Respaldar ahora.",
        ))
    };
    for outcome in outcomes {
        text.push_str(&match outcome {
            Outcome::Copied(folder) => format!("\n{} {folder}", tr("Copied to", "Copia en")),
            Outcome::Skipped(folder) => format!(
                "\n{} {folder}",
                tr("Unavailable destination", "Destino no disponible")
            ),
            Outcome::Failed(folder) => {
                format!("\n{} {folder}", tr("Copy failed for", "Error al copiar en"))
            }
        });
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn copies_belong_to_one_vault_and_require_a_live_receipt() {
        let path = std::env::temp_dir().join(format!("mexasafe-copies-{}", std::process::id()));
        fs::create_dir(&path).unwrap();
        let vault = VaultId([1; 16]);
        let other = VaultId([2; 16]);
        let make = |day, owner: VaultId| {
            let name = copy_name([2026, 1, day, 0, 0, 0]);
            let folder = path.join(&name);
            fs::create_dir(&folder).unwrap();
            fs::create_dir(folder.join("ledger")).unwrap();
            fs::write(folder.join("ledger/enrollment.db"), b"ledger").unwrap();
            fs::write(folder.join("ledger/ledger.manifest"), b"receipt").unwrap();
            let child = folder.join(format!("collection-{:032x}-{:032x}", 1, 2));
            fs::create_dir(&child).unwrap();
            fs::write(child.join("vault.db"), b"data").unwrap();
            let mut bytes = vec![0; 72 + 72 + 40];
            bytes[87] = 1;
            bytes[103] = 2;
            bytes[104..112].copy_from_slice(&4u64.to_le_bytes());
            bytes[..8].copy_from_slice(b"MXVBK\0\x03\0");
            bytes[8..24].copy_from_slice(&owner.0);
            fs::write(folder.join("vault.manifest"), &bytes).unwrap();
            fs::write(
                folder.with_extension("sha256"),
                format!("{}\n", manifest_digest(&bytes)),
            )
            .unwrap();
            name
        };
        let independent = make(1, other);
        let first = make(2, vault);
        for day in 3..=11 {
            make(day, vault);
        }
        let latest = make(12, vault);
        prune(vault, &path, &latest);
        assert!(!path.join(first).exists());
        assert!(copy_digest(other, &path, &independent).is_some());
        assert!(copy_digest(vault, &path, &independent).is_none());
        assert!(copy_digest(vault, &path, &latest).is_some());
        let unexpected = path.join(&latest).join("notes.txt");
        fs::write(&unexpected, b"keep").unwrap();
        assert!(remove_sealed_copy(vault, &path, &latest).is_none());
        assert!(unexpected.exists());
        fs::remove_file(unexpected).unwrap();
        let db = path
            .join(&latest)
            .join(format!("collection-{:032x}-{:032x}/vault.db", 1, 2));
        fs::write(&db, b"x").unwrap();
        assert!(copy_digest(vault, &path, &latest).is_none());
        fs::write(&db, b"data").unwrap();
        fs::remove_file(path.join(&latest).with_extension("sha256")).unwrap();
        assert!(copy_digest(vault, &path, &latest).is_none());
        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn scheduled_copies_report_partial_and_total_failure() {
        assert!(copies_complete(&[]));
        assert!(copies_complete(&[Outcome::Copied("sync".into())]));
        assert!(!copies_complete(&[Outcome::Skipped("USB".into())]));
        assert!(!copies_complete(&[Outcome::Failed("sync".into())]));
        assert!(!copies_complete(&[
            Outcome::Copied("sync".into()),
            Outcome::Failed("USB".into())
        ]));
    }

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
        let old = [
            copy_name([2026, 12, 11, 0, 0, 0]),
            copy_name([2026, 12, 11, 1, 0, 0]),
        ];
        assert_eq!(excess(names.clone(), &[""]), old);
        // The last copy proven to restore outlives ten newer ones.
        assert_eq!(excess(names, &["", &old[0]]), old[1..]);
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
