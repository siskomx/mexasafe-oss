//! The native Home view reads access state from the broker. Preferences only
//! change presentation or request an earlier lock.
use super::*;
use windows_sys::Win32::{
    Foundation::RECT,
    Graphics::Gdi::{
        DC_BRUSH, FillRect, GetStockObject, HDC, SetBkColor, SetDCBrushColor, SetTextColor,
    },
    System::SystemInformation::GetTickCount,
    UI::{
        Input::KeyboardAndMouse::{GetLastInputInfo, LASTINPUTINFO},
        Shell::{
            NIF_ICON, NIF_INFO, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE, NIM_MODIFY,
            NOTIFYICONDATAW, Shell_NotifyIconW,
        },
    },
};

pub(super) const HOME: u16 = 310;
pub(super) const FOLDERS: u16 = 311;
pub(super) const RECOVERY: u16 = 312;
pub(super) const BACKUPS: u16 = 313;
pub(super) const SETTINGS: u16 = 314;
pub(super) const HEALTH: u16 = 315;
pub(super) const HELP: u16 = 316;
pub(super) const LANGUAGE: u16 = 317;
pub(super) const THEME: u16 = 318;
pub(super) const IDLE: u16 = 319;
pub(super) const KEYS: u16 = 320;
pub(super) const BUSINESS: u16 = 321;
pub(super) const SETUP: u16 = 322;
pub(super) const SPIKE: u16 = 323;
pub(super) const TRAY: u32 = WM_APP + 45;

#[derive(Default, Clone, Copy)]
struct Options {
    spanish: bool,
    dark: bool,
    business: bool,
    idle: u32,
    spike: bool,
}

fn preferences() -> Option<std::path::PathBuf> {
    Some(
        std::path::PathBuf::from(std::env::var_os("LOCALAPPDATA")?)
            .join(r"Mexasafe\desktop-options"),
    )
}

/// Windows does not tell the service about input at the physical console, so
/// this check is what enforces the limit there. Managed vaults get 5 minutes.
fn idle_limit(chosen: u32, features: protected_policy::Features) -> u32 {
    if features.directory || features.audit {
        chosen.min(5)
    } else {
        chosen
    }
}

impl Options {
    fn load() -> Self {
        let data = preferences()
            .and_then(|path| std::fs::read(path).ok())
            .unwrap_or_default();
        Self::decode(&data)
    }

    fn decode(data: &[u8]) -> Self {
        match data {
            [
                1,
                language,
                theme,
                business,
                minutes @ (0 | 5 | 15 | 30),
                rest @ ..,
            ] => Self {
                spike: rest == [1],
                spanish: *language == 1,
                dark: *theme == 1,
                business: *business == 1,
                // Legacy Off and 30-minute preferences cannot extend service policy.
                idle: if *minutes == 5 { 5 } else { 15 },
            },
            _ => Self {
                idle: 15,
                ..Self::default()
            },
        }
    }

    fn save(self) -> std::io::Result<()> {
        let path = preferences().ok_or(std::io::ErrorKind::NotFound)?;
        std::fs::create_dir_all(path.parent().ok_or(std::io::ErrorKind::InvalidInput)?)?;
        std::fs::write(
            path,
            [
                1,
                self.spanish as u8,
                self.dark as u8,
                self.business as u8,
                self.idle as u8,
                self.spike as u8,
            ],
        )
    }
}

thread_local! {
    static BOUNDS: RefCell<Vec<(u16, [i32; 4])>> = const { RefCell::new(Vec::new()) };
    static SELECTED_VAULT: Cell<Option<VaultId>> = const { Cell::new(None) };
    static FEATURES: Cell<protected_policy::Features> = Cell::new(protected_policy::Features::default());
    static OPTIONS: Cell<Options> = Cell::new(Options::load());
    static PAGE: Cell<u16> = const { Cell::new(HOME) };
    static HEALTH_JOB: std::cell::RefCell<Option<(VaultId, bool, std::sync::mpsc::Receiver<String>)>> = const { std::cell::RefCell::new(None) };
    static HEALTH_DIRTY: Cell<bool> = const { Cell::new(false) };
    static REFRESHED: Cell<Option<Instant>> = const { Cell::new(None) };
    static TRAY_STATE: Cell<Option<vault_protocol::broker::protected_session::State>> = const { Cell::new(None) };
    static TRAY_ACTIVE: Cell<bool> = const { Cell::new(false) };
    static RESTORING: Cell<bool> = const { Cell::new(false) };
    static NEXT: RefCell<Option<Step>> = const { RefCell::new(None) };
    static FOLDER_STATE: Cell<Option<(Option<vault_protocol::broker::protected_session::State>, bool)>> = const { Cell::new(None) };
    static CAPACITY_ALERT: Cell<Option<Instant>> = const { Cell::new(None) };
    static ALERTED: Cell<bool> = const { Cell::new(false) };
    static FOUND_ALERT: RefCell<Option<String>> = const { RefCell::new(None) };
    static BLOCKED_SHOWN: RefCell<Vec<(vault_protocol::broker::protected_session::ProgramName, bool)>> = const { RefCell::new(Vec::new()) };
    static UNSAVED_ALERT: Cell<bool> = const { Cell::new(false) };
    static PREVIOUS: Cell<Option<bool>> = const { Cell::new(None) };
}

pub(super) fn use_worker_language(spanish: bool) {
    OPTIONS.set(Options {
        spanish,
        ..Options::default()
    });
}

#[cfg(test)]
pub(crate) fn in_language(spanish: bool, check: impl FnOnce()) {
    let original = OPTIONS.get();
    use_worker_language(spanish);
    check();
    OPTIONS.set(original);
}

pub(crate) fn spanish() -> bool {
    OPTIONS.get().spanish
}

pub(crate) fn tr<'a>(english: &'a str, spanish: &'a str) -> &'a str {
    if OPTIONS.get().spanish {
        spanish
    } else {
        english
    }
}

pub(super) fn translate(id: u16, text: &str) -> &str {
    match (id, text) {
        (DASHBOARD_LOCK_STATE, "Vault locked") => tr("Folders locked", "Carpetas bloqueadas"),
        (DASHBOARD_LOCK_STATE, "Vault locked: key removed") => {
            tr("Key removed · Locked", "Llave retirada · Bloqueado")
        }
        (DASHBOARD_LOCK_STATE, "Vault unlocked") => tr("Folder unlocked", "Carpeta desbloqueada"),
        (DASHBOARD_LOCK_STATE, "Waiting for protected access") => {
            tr("Check your key", "Verifica tu llave")
        }
        (DASHBOARD_LOCK_STATE, "Locking vault access…") => tr("Locking…", "Bloqueando…"),
        (DASHBOARD_LOCK_STATE, "Checking vault state…") => {
            tr("Checking access…", "Verificando acceso…")
        }
        (DASHBOARD_LOCK_STATE, "Security key not set up") => {
            tr("Set up your key", "Configura tu llave")
        }
        (STATUS_LABEL | DASHBOARD_STATUS, LOCK_CLOSED) => tr(
            "Your folders are locked. Use your security key to unlock.",
            "Tus carpetas están bloqueadas. Usa tu llave para abrirlas.",
        ),
        (STATUS_LABEL | DASHBOARD_STATUS, BACKUP_NOT_SET_UP) => tr(
            text,
            "Los respaldos aún no están configurados. Pide al administrador que complete la instalación.",
        ),
        (STATUS_LABEL | DASHBOARD_STATUS, FOLDER_NOT_INITIALIZED) => tr(
            text,
            "Elige Administrar carpetas y luego Terminar de configurar una carpeta.",
        ),
        (STATUS_LABEL | DASHBOARD_STATUS, FOLDER_RETURNING) => tr(
            text,
            "Devolviendo los archivos a la carpeta original. Elige Dejar de proteger una carpeta para consultar el avance.",
        ),
        (STATUS_LABEL | DASHBOARD_STATUS, FOLDER_RETURNED) => tr(
            "Files returned to the original folder. Previous versions are retained.",
            "Los archivos se devolvieron a la carpeta original. Se conservan las versiones anteriores.",
        ),
        (STATUS_LABEL | DASHBOARD_STATUS, "Could not reach the installed Mexasafe service.") => tr(
            "Service unavailable. Choose Manage vault → Service status, then try again.",
            "Servicio no disponible. Elige Administrar bóveda → Estado del servicio e inténtalo de nuevo.",
        ),
        (
            STATUS_LABEL | DASHBOARD_STATUS,
            "No local vault is assigned to this Windows account. On a new installation, use Recovery options to set up recovery.",
        ) => tr(
            text,
            "Esta cuenta no tiene una bóveda local. Abre Recuperación para configurar el acceso.",
        ),
        (
            STATUS_LABEL | DASHBOARD_STATUS,
            "Choose a vault from More to see its protected folders.",
        ) => tr(
            "Choose a vault in Advanced options to see its folders.",
            "Elige una bóveda en Opciones avanzadas para ver sus carpetas.",
        ),
        (
            STATUS_LABEL | DASHBOARD_STATUS,
            "The service could not provide protected folder policy.",
        ) => tr(
            text,
            "El servicio no pudo consultar las carpetas. Revisa el estado del servicio.",
        ),
        (
            STATUS_LABEL | DASHBOARD_STATUS,
            "The backup destination could not be read. Ask your administrator to check the backup configuration.",
        ) => tr(
            text,
            "No se pudo leer el destino. Pide al administrador que revise la configuración del respaldo.",
        ),
        (DASHBOARD_UNLOCK, "Unlock") => tr(text, "Desbloquear"),
        (DASHBOARD_UNLOCK, "Open folder") => tr(text, "Abrir carpeta"),
        _ => text,
    }
}

pub(super) fn dark() -> bool {
    dashboard_visible()
        && OPTIONS.get().dark
        && !appearance::high_contrast()
        && !SERVICE_PAGE.with_borrow(Option::is_some)
}

const SURFACE: u32 = 0x002b2420;

pub(super) fn color(dc: WPARAM) -> LRESULT {
    // SAFETY: the synchronous control-color message supplies a live device context.
    unsafe {
        let dc = dc as HDC;
        SetTextColor(dc, 0x00fafafa);
        SetBkColor(dc, SURFACE);
        SetDCBrushColor(dc, SURFACE);
        GetStockObject(DC_BRUSH) as LRESULT
    }
}

pub(super) fn background(window: HWND, dc: WPARAM) -> LRESULT {
    // SAFETY: the erase message owns this DC and Windows owns its stock brush.
    unsafe {
        let mut rect = RECT::default();
        GetClientRect(window, &mut rect);
        SetDCBrushColor(dc as HDC, SURFACE);
        FillRect(dc as HDC, &rect, GetStockObject(DC_BRUSH));
    }
    1
}

pub(super) fn show_compatibility_status(window: HWND) {
    status(
        window,
        tr(
            "Windows cannot verify a key here. Use Recovery for help or retry on a compatible Windows PC.",
            "Windows no puede verificar la llave. Consulta Recuperación o usa un equipo compatible.",
        ),
    );
}

pub(super) fn preference(window: HWND, id: u16) {
    let mut options = OPTIONS.get();
    match id {
        LANGUAGE => options.spanish = !options.spanish,
        THEME => options.dark = !options.dark,
        SPIKE => {
            if !options.spike {
                let warning: Vec<_> = tr(
                    "Request a lock when 50 files change in 30 seconds while the app runs? Normal bulk work can trigger this and interrupt unsaved work.",
                    "¿Solicitar bloqueo al cambiar 50 archivos en 30 segundos con la aplicación abierta? También puede interrumpir trabajo normal sin guardar."
                ).encode_utf16().chain([0]).collect();
                if unsafe {
                    MessageBoxW(
                        window,
                        warning.as_ptr(),
                        w!("Mexasafe"),
                        MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2,
                    )
                } != IDYES
                {
                    return;
                }
            }
            options.spike = !options.spike;
        }
        BUSINESS => options.business = !options.business,
        IDLE => {
            options.idle = if options.idle == 5 { 15 } else { 5 };
        }
        _ => return,
    }
    OPTIONS.set(options);
    if options.save().is_err() {
        status(
            window,
            tr(
                "Settings apply until you close Mexasafe.",
                "Los ajustes se aplican hasta cerrar Mexasafe.",
            ),
        );
    }
    if id == LANGUAGE {
        refresh_fixed_labels(window);
        if read_id(window, VAULT_FIELD).is_none() {
            set_label(
                window,
                VAULT_SUBTITLE,
                tr(
                    "Single files, imports and other vaults.",
                    "Archivos, importaciones y otras bóvedas.",
                ),
            );
        }
        if KEY_API_UNAVAILABLE.get() && !REQUEST.with_borrow(Option::is_some) {
            show_compatibility_status(window);
        }
        tray(window, NIM_MODIFY, None);
    }
    if matches!(id, BUSINESS | LANGUAGE) {
        refresh_menu(window);
    }
    navigate(window, SETTINGS);
}

// Refresh only fixed captions. The active file, session actions and
// request status are owned by their respective state transitions.
pub(super) fn refresh_fixed_labels(window: HWND) {
    for (id, english, spanish) in [
        (VAULT_HEADING, "More options", "Más opciones"),
        (IMPORT_FILES, "Import files…", "Importar archivos…"),
        (CHOOSE_VAULT, "Choose vault…", "Elegir bóveda…"),
        (UNLOCK_NAMES, "Unlock files…", "Abrir archivos…"),
        (VAULT_ID_LABEL, "Vault ID", "ID de bóveda"),
        (RESOURCE_ID_LABEL, "Resource ID", "ID de recurso"),
        (METADATA_MODE, "Metadata only", "Solo metadatos"),
        (BROWSE_BUTTON, "List granted files", "Ver archivos"),
        (NEXT_BUTTON, "Next page", "Siguiente"),
        (ACCESS_COLUMN, "Access", "Acceso"),
        (FILE_COLUMN, "File", "Archivo"),
        (
            FOLDER_BUTTON,
            "Unlock selected names…",
            "Desbloquear nombres…",
        ),
        (SESSION_DETAILS, "Session details…", "Ver sesión…"),
        (LOCK_BUTTON, "Lock now", "Bloquear"),
        (
            VERSION_ID_LABEL,
            "Current version ID",
            "ID de versión actual",
        ),
        (
            DESTINATION_LABEL,
            "Export destination",
            "Destino de exportación",
        ),
        (EXPORT_DESTINATION_BUTTON, "Browse…", "Examinar…"),
        (VAULT_ACTIVITY_BUTTON, "Vault activity", "Actividad"),
        (EXPORT_BUTTON, "Request export", "Solicitar exportación"),
        (EXPORT_STATUS_BUTTON, "Check export status", "Ver estado"),
        (EXPORT_HEADING, "Export a copy", "Exportar una copia"),
        (MANAGE_VAULT, "Folders, programs…", "Carpetas y programas…"),
        (
            SERVICE_LOCKED,
            "Protected access unavailable",
            "Acceso protegido no disponible",
        ),
        (SERVICE_RETRY, "Check again", "Volver a revisar"),
        (SERVICE_COPY, "Copy diagnostic ID", "Copiar código"),
        (SERVICE_RECOVERY, "Recovery options…", "Recuperación…"),
        (LOCKED_RECOVERY, "Recovery options…", "Recuperación…"),
        (LOCKED_HEADING, "Vault locked", "Bóveda bloqueada"),
        (
            LOCKED_GUIDANCE,
            "Connect your security key.",
            "Conecta tu llave de seguridad.",
        ),
        (LOCKED_UNLOCK, "Unlock vault", "Desbloquear bóveda"),
        (
            LOCKED_FOLDER_SETUP,
            "Manage folders and programs…",
            "Carpetas y programas…",
        ),
        (
            OPEN_EXPLORER,
            "Open in File Explorer",
            "Abrir en el Explorador",
        ),
    ] {
        set_label(window, id, tr(english, spanish));
    }
}

fn refresh_menu(window: HWND) {
    // SAFETY: detach the previous menu only after attaching its replacement.
    unsafe {
        let old = GetMenu(window);
        if !old.is_null() && attach_menu(window) {
            DestroyMenu(old);
            DrawMenuBar(window);
        }
    }
}

pub(super) fn selection_changed(window: HWND) {
    let vault = read_id(window, VAULT_FIELD).map(VaultId);
    let old = FEATURES.get();
    if !select_vault(vault) {
        return;
    }
    if old != FEATURES.get() && OPTIONS.get().business {
        refresh_menu(window);
    }
    for id in [
        DASHBOARD_FOLDERS,
        DASHBOARD_PROGRAMS,
        HEALTH,
        DASHBOARD_STATUS,
    ] {
        set_label(window, id, "");
    }
}

fn select_vault(vault: Option<VaultId>) -> bool {
    let previous = SELECTED_VAULT.replace(vault);
    if previous == vault {
        return false;
    }
    // Initial discovery binds the guide. A different selection cancels
    // remaining UI actions without attempting to cancel a service commit.
    if previous.is_some() {
        RESTORING.set(false);
        RESTORE_BATCH.with_borrow_mut(Option::take);
        FOLDER_TO_SET_UP.with_borrow_mut(Option::take);
    }
    FEATURES.set(protected_policy::Features::default());
    KEY_REMOVED.set(false);
    LOCK_CLOSING.set(false);
    PREVIOUS.set(None);
    FOLDER_STATE.set(None);
    CAPACITY_ALERT.set(None);
    ALERTED.set(false);
    BACKUP_UNCONFIGURED.set(false);
    RECOVERY_SHOWN.set(false);
    ENROLLMENT_NEEDED.set(false);
    SETUP_STATE.with_borrow_mut(|setup| *setup = Default::default());
    NEXT.with_borrow_mut(Option::take);
    DASHBOARD_POLICY.with_borrow_mut(Vec::clear);
    DASHBOARD_SESSION.with_borrow_mut(|session| *session = Default::default());
    REFRESHED.set(None);
    true
}

#[test]
fn legacy_preferences_cannot_extend_service_idle_policy() {
    for (stored, expected) in [(0, 15), (5, 5), (15, 15), (30, 15)] {
        let options = Options::decode(&[1, 1, 0, 1, stored, 1]);
        assert_eq!(options.idle, expected);
        assert!(options.spanish && options.business && options.spike);
    }
    assert_eq!(Options::decode(&[]).idle, 15);
    let managed = protected_policy::Features {
        audit: true,
        ..Default::default()
    };
    assert_eq!(idle_limit(15, managed), 5);
    assert_eq!(idle_limit(15, protected_policy::Features::default()), 15);
}

#[test]
fn switching_vault_clears_old_guidance_and_capabilities() {
    let first = VaultId([1; 16]);
    let second = VaultId([2; 16]);
    OPTIONS.set(Options {
        business: true,
        spanish: true,
        ..Options::default()
    });
    RESTORING.set(true);
    assert!(select_vault(Some(first)));
    assert!(restoring());
    FEATURES.set(protected_policy::Features {
        sharing: true,
        ..Default::default()
    });
    BACKUP_UNCONFIGURED.set(true);
    KEY_REMOVED.set(true);
    assert!(!select_vault(Some(first)));
    assert!(business_action(SHARING_MENU));
    assert!(!business_action(SQL_SERVER_MENU));
    assert!(select_vault(Some(second)));
    assert!(!restoring());
    assert!(!business_action(SHARING_MENU));
    assert!(!BACKUP_UNCONFIGURED.get() && !KEY_REMOVED.get());
    assert!(translate(DASHBOARD_STATUS, LOCK_CLOSED).contains("bloqueadas"));
    assert!(OPTIONS.get().business);
}

pub(super) fn set_features(window: HWND, features: protected_policy::Features) {
    if FEATURES.replace(features) != features && OPTIONS.get().business {
        refresh_menu(window);
    }
}

pub(super) fn business_action(command: u16) -> bool {
    let features = FEATURES.get();
    let configured = match command {
        SHARING_RECIPIENTS_MENU
        | SHARING_MENU
        | HOST_FILE_MENU
        | OPEN_SHARED_MENU
        | BROWSE_SHARED_MENU => features.sharing,
        DATABASE_MENU => features.database,
        SQL_SERVER_MENU => features.sql_server,
        DOMAIN_REVIEW | MANAGED_REVIEW_MENU => features.directory,
        MANAGED_AUDIT => features.audit,
        _ => return true,
    };
    OPTIONS.get().business && configured
}

/// What the installed service says about an unfinished setup.
#[derive(Default)]
pub(super) struct SetupState {
    /// Folders whose vault copy does not exist yet.
    pub(super) uncreated: Vec<[u8; 16]>,
    /// The key is registered, but nothing watches it for removal.
    pub(super) key_unwatched: bool,
}

/// The one thing to do next. It follows from the state of the vault, so that
/// closing a dialog or restarting the app never loses the place.
#[derive(Clone, Debug, PartialEq)]
enum Step {
    AddKey,
    ConnectKey,
    /// Create the vault copy of a folder with the recovery files.
    Prepare([u8; 16], String),
    /// Encrypt what is still an ordinary folder.
    Protect([u8; 16], String),
    Backup,
}

/// `plain` tells whether an ordinary folder is at a path. Its files are not
/// protected. An open protected folder is a mount point there instead.
fn next_step(
    key_needed: bool,
    setup: &SetupState,
    folders: &[([u8; 16], String)],
    locked: bool,
    plain: impl Fn(&str) -> bool,
    backed_up: bool,
) -> Option<Step> {
    if key_needed {
        return Some(Step::AddKey);
    }
    if folders.is_empty() {
        return None;
    }
    folders
        .iter()
        .find(|(id, _)| setup.uncreated.contains(id))
        .map(|(id, path)| Step::Prepare(*id, path.clone()))
        .or_else(|| {
            folders
                .iter()
                .find(|(_, path)| plain(path))
                .map(|(id, path)| Step::Protect(*id, path.clone()))
        })
        .map(|step| {
            if setup.key_unwatched && locked {
                Step::ConnectKey
            } else {
                step
            }
        })
        .or((!backed_up).then_some(Step::Backup))
}

#[test]
fn the_next_step_follows_from_the_state_of_the_vault() {
    let folders = [([1; 16], "C:\\A".to_owned()), ([2; 16], "C:\\B".to_owned())];
    let step = |needed, uncreated: &[[u8; 16]], unwatched, locked, plain: &[&str], backed_up| {
        let setup = SetupState {
            uncreated: uncreated.to_vec(),
            key_unwatched: unwatched,
        };
        let plain = |path: &str| plain.contains(&path);
        next_step(needed, &setup, &folders, locked, plain, backed_up)
    };
    let (a, b) = ([1; 16], [2; 16]);
    assert_eq!(
        step(true, &[a], true, false, &[], false),
        Some(Step::AddKey)
    );
    assert_eq!(
        step(false, &[a], true, true, &["C:\\A"], false),
        Some(Step::ConnectKey)
    );
    assert_eq!(
        step(false, &[a], false, true, &["C:\\A"], false),
        Some(Step::Prepare(a, "C:\\A".into()))
    );
    assert_eq!(
        step(false, &[], false, true, &["C:\\B"], true),
        Some(Step::Protect(b, "C:\\B".into()))
    );
    // It stays the next step while another folder is open.
    assert_eq!(
        step(false, &[], false, false, &["C:\\B"], false),
        Some(Step::Protect(b, "C:\\B".into()))
    );
    assert_eq!(
        step(false, &[], false, false, &[], false),
        Some(Step::Backup)
    );
    // An unplugged key is normal once everything is protected.
    assert_eq!(step(false, &[], true, true, &[], true), None);
}

impl Step {
    fn title(&self) -> &'static str {
        match self {
            Self::AddKey => tr(
                "Set up your security key",
                "Configura tu llave de seguridad",
            ),
            Self::ConnectKey => tr("Connect your security key", "Conecta tu llave de seguridad"),
            Self::Prepare(..) | Self::Protect(..) => tr("Not protected yet", "Aún sin proteger"),
            Self::Backup => tr("Make your first backup", "Crea tu primer respaldo"),
        }
    }

    fn button(&self, open: bool) -> &'static str {
        match self {
            Self::Prepare(..) | Self::Protect(..) if open => {
                tr("Lock the open folder", "Bloquear la carpeta")
            }
            Self::AddKey => tr("Set up my key…", "Configurar mi llave…"),
            Self::ConnectKey => tr("Connect my key…", "Conectar mi llave…"),
            Self::Prepare(..) => tr("Use my recovery files…", "Usar mis archivos…"),
            Self::Protect(..) => tr("Protect this folder", "Proteger esta carpeta"),
            Self::Backup if open => tr("Lock, then back up", "Bloquear y respaldar"),
            Self::Backup => tr("Back up now…", "Respaldar ahora…"),
        }
    }

    fn text(&self, open: bool, backed_up: bool, programs: &str) -> String {
        let number = match self {
            Self::AddKey | Self::ConnectKey => 1,
            Self::Prepare(..) => 2,
            Self::Protect(..) => 3,
            Self::Backup => 4,
        };
        // A folder added later is not part of the first setup.
        let place = if backed_up {
            String::new()
        } else if spanish() {
            format!("Paso {number} de 4 · ")
        } else {
            format!("Step {number} of 4 · ")
        };
        let body = match self {
            Self::AddKey => tr(
                "Plug in your security key. Windows asks for its PIN and a touch, then for administrator approval so that Mexasafe can lock your folders when you unplug it.\r\nDid you restore a backup? Choose Recovery instead.",
                "Conecta tu llave. Windows pide su PIN y un toque, y luego aprobación de administrador para que Mexasafe bloquee tus carpetas al retirarla.\r\n¿Restauraste un respaldo? Elige Recuperación.",
            )
            .to_owned(),
            Self::ConnectKey => tr(
                "Your key is registered. Plug it in and approve the Windows administrator prompt, so that Mexasafe can lock your folders when you unplug it.",
                "Tu llave está registrada. Conéctala y aprueba el aviso de administrador de Windows para que Mexasafe bloquee tus carpetas al retirarla.",
            )
            .to_owned(),
            Self::Prepare(..) => tr(
                "Plug in your recovery USB drive. Mexasafe checks that your two recovery files can open this vault before it encrypts anything.",
                "Conecta tu USB de recuperación. Mexasafe comprueba que tus dos archivos de recuperación abren esta bóveda antes de cifrar.",
            )
            .to_owned(),
            Self::Protect(..) => format!(
                "{}\r\n{} {programs}.\r\n{}",
                tr(
                    "These files are still readable. Mexasafe encrypts each one, checks it, then deletes the original.",
                    "Estos archivos aún se pueden leer. Mexasafe cifra y comprueba cada uno, y luego borra el original.",
                ),
                tr("Programs that can open them:", "Programas que pueden abrirlos:"),
                tr(
                    "Need another one? Add it first in Folders → Manage programs.",
                    "¿Necesitas otro? Agrégalo antes en Carpetas → Administrar programas.",
                )
            ),
            Self::Backup if open => tr(
                "Your folder is protected. Open a few files to check them. Then lock the folder and copy a backup to a USB drive or sync folder.",
                "Tu carpeta está protegida. Abre algunos archivos para comprobarlos. Luego bloquéala y copia un respaldo a una USB o carpeta sincronizada.",
            )
            .to_owned(),
            Self::Backup => tr(
                "Your files are encrypted, but the only copy is on this PC. Choose a USB drive or sync folder for your backups.",
                "Tus archivos están cifrados, pero la única copia está en este equipo. Elige una USB o carpeta sincronizada para tus respaldos.",
            )
            .to_owned(),
        };
        let subject = match self {
            Self::Prepare(_, path) | Self::Protect(_, path) => path,
            _ => self.title(),
        };
        format!("{place}{subject}\r\n{body}")
    }
}

fn plain_folder(path: &str) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|found| found.is_dir())
}

fn folders() -> Vec<([u8; 16], String)> {
    DASHBOARD_POLICY.with_borrow(|rows| {
        rows.iter()
            .filter_map(|row| match row {
                protected_policy::Row::Folder { collection, path } => {
                    Some((*collection, path.clone()))
                }
                _ => None,
            })
            .collect()
    })
}

fn backed_up(window: HWND) -> bool {
    BACKUP_UNCONFIGURED.get()
        || read_id(window, VAULT_FIELD)
            .map(VaultId)
            .is_none_or(backup_copies::has_copy)
}

/// Work out the next step again and show it on Home.
pub(super) fn update_step(window: HWND, locked: bool, open: bool) {
    let step = if KEY_API_UNAVAILABLE.get() || RESTORING.get() {
        None
    } else if ENROLLMENT_NEEDED.get() || locked || open {
        SETUP_STATE.with_borrow(|setup| {
            next_step(
                ENROLLMENT_NEEDED.get(),
                setup,
                &folders(),
                locked,
                plain_folder,
                backed_up(window),
            )
        })
    } else {
        // Between states, such as while unlocking, the last step stays.
        return;
    };
    if NEXT.with_borrow(|next| *next != step) {
        NEXT.set(step);
        refresh(window);
    }
    if let Some((text, button)) = step_text(window, open) {
        set_label(window, SETUP, button);
        if PAGE.get() == HOME {
            set_label(window, HEALTH, &text);
        }
    }
}

fn step_text(window: HWND, open: bool) -> Option<(String, &'static str)> {
    NEXT.with_borrow(|next| {
        let step = next.as_ref()?;
        let programs = DASHBOARD_POLICY.with_borrow(|rows| {
            rows.iter()
                .filter_map(|row| match row {
                    protected_policy::Row::Program { path, .. } => Some(short_program_name(path)),
                    _ => None,
                })
                .collect::<Vec<_>>()
                .join(", ")
        });
        Some((
            step.text(open, backed_up(window), &programs),
            step.button(open),
        ))
    })
}

/// The heading while something still keeps files unprotected.
pub(super) fn step_heading() -> Option<&'static str> {
    NEXT.with_borrow(|next| match next.as_ref()? {
        Step::Backup => None,
        step => Some(step.title()),
    })
}

pub(super) fn backup_is_next() -> bool {
    NEXT.with_borrow(|next| *next == Some(Step::Backup))
}

pub(super) fn run_step(window: HWND) {
    let Some(vault) = read_id(window, VAULT_FIELD).map(VaultId) else {
        return;
    };
    match NEXT.with_borrow(Clone::clone) {
        Some(Step::Prepare(..) | Step::Protect(..) | Step::Backup)
            if dashboard_unlocked(window) =>
        {
            start_lock(window)
        }
        Some(Step::AddKey) => {
            submit_security_key_action(window, enrollment::Action::Enroll(vault));
        }
        Some(Step::ConnectKey) => select_connected_key(window, KeyAssociationScope::setup(vault)),
        Some(Step::Prepare(collection, _)) => {
            check_dedicated_setup(window, first_import::Scope { vault, collection }, true);
        }
        Some(Step::Protect(collection, _)) => unlock_dashboard_folder(window, Some(collection)),
        Some(Step::Backup) => open_vault_backup(window),
        None => {}
    }
}

pub(super) fn begin_guide(spanish: bool, restore: bool) {
    let mut options = OPTIONS.get();
    options.spanish = spanish;
    OPTIONS.set(options);
    let _ = options.save();
    RESTORING.set(restore);
}

pub(super) fn restoring() -> bool {
    RESTORING.get()
}

/// After a restore the vault waits for a new key, which Recovery sets up.
pub(super) fn offer_replacement(window: HWND) {
    if !RESTORING.replace(false) {
        return;
    }
    RECOVERY_SHOWN.set(true);
    navigate(window, RECOVERY);
    let text: Vec<u16> = tr(
        "Your backup is back. Next, replace the locked security key. Then unlock and check your restored files.",
        "Tu respaldo está de vuelta. Ahora reemplaza la llave bloqueada. Luego desbloquea y verifica tus archivos.",
    )
    .encode_utf16()
    .chain([0])
    .collect();
    // SAFETY: the dialog borrows the live owner. Queue the same UI command
    // after the current service callback has re-enabled its controls.
    unsafe {
        if MessageBoxW(
            window,
            text.as_ptr(),
            w!("Mexasafe"),
            MB_OKCANCEL | MB_ICONINFORMATION,
        ) == IDOK
            && IsWindow(window) != 0
        {
            PostMessageW(window, WM_COMMAND, DASHBOARD_RECOVERY as usize, 0);
        }
    }
}

pub(super) fn folder_states(
    window: HWND,
    state: Option<vault_protocol::broker::protected_session::State>,
) {
    use vault_protocol::broker::protected_session::State;
    let unavailable = KEY_API_UNAVAILABLE.get() || DASHBOARD_SESSION.with_borrow(|s| s.unavailable);
    let display = Some((state, unavailable));
    if FOLDER_STATE.replace(display) == display {
        return;
    }
    let lines = DASHBOARD_POLICY.with_borrow(|rows| {
        rows.iter()
            .filter_map(|row| {
                let protected_policy::Row::Folder { collection, path } = row else {
                    return None;
                };
                let uncreated =
                    SETUP_STATE.with_borrow(|setup| setup.uncreated.contains(collection));
                let elsewhere = !matches!(
                    state,
                    Some(State::Unlocked { collection: active }) if active == *collection
                );
                let label = match state {
                    Some(State::Locked | State::Unlocked { .. })
                        if elsewhere && (uncreated || plain_folder(path)) =>
                    {
                        tr("NOT protected yet", "Aún SIN proteger")
                    }
                    Some(State::Locked) => tr("Locked", "Bloqueada"),
                    Some(State::Unlocked { collection: active }) if active == *collection => {
                        tr("Open", "Abierta")
                    }
                    // The service names one open folder; another open one is mounted.
                    Some(State::Unlocked { .. }) if std::fs::symlink_metadata(path).is_ok() => {
                        tr("Open", "Abierta")
                    }
                    Some(State::Unlocked { .. }) => tr("Locked", "Bloqueada"),
                    None if unavailable => tr("Status unavailable", "Estado no disponible"),
                    _ => tr("Checking", "Verificando"),
                };
                Some(format!("📁  {path}   ·   {label}"))
            })
            .collect::<Vec<_>>()
    });
    if !lines.is_empty() {
        set_list(window, DASHBOARD_FOLDERS, &lines.join("\r\n"));
    }
}

pub(super) fn start(window: HWND) {
    if !TRAY_ACTIVE.get() {
        TRAY_ACTIVE.set(tray(window, NIM_ADD, None));
    }
    resize(window);
    navigate(window, HOME);
}

pub(super) fn remember(id: u16, bounds: [i32; 4]) {
    BOUNDS.with_borrow_mut(|controls| controls.push((id, bounds)));
}

pub(super) fn resize(window: HWND) {
    // SAFETY: reposition only children of this launcher, preserving tab order.
    unsafe {
        let mut client = RECT::default();
        if GetClientRect(window, &mut client) == 0 {
            return;
        }
        let dx = (client.right - 702).max(0);
        let dy = (client.bottom - 510).max(0);
        BOUNDS.with_borrow(|controls| {
            for &(id, [x, y, width, height]) in controls {
                let left = x + (x - 28) * dx / 656;
                let right = x + width + (x + width - 28) * dx / 656;
                let (shift, grow) = match id {
                    DASHBOARD_FOLDERS => (0, dy / 2),
                    DASHBOARD_PROGRAMS | HEALTH => (dy / 2, dy / 2),
                    DASHBOARD_EDIT_PROGRAMS | DASHBOARD_PROGRAMS_LABEL => (dy / 2, 0),
                    _ if y >= 382 => (dy, 0),
                    _ => (0, 0),
                };
                SetWindowPos(
                    GetDlgItem(window, i32::from(id)),
                    null_mut(),
                    left,
                    y + shift,
                    right - left,
                    height + grow,
                    SWP_NOZORDER | SWP_NOACTIVATE,
                );
            }
        });
    }
}

pub(super) fn navigate(window: HWND, page: u16) {
    PAGE.set(page);
    refresh(window);
    update_dashboard_controls(window);
    appearance::invalidate(window);
}

pub(super) fn refresh(window: HWND) {
    if !dashboard_visible() {
        return;
    }
    let options = OPTIONS.get();
    let page = PAGE.get();
    FOLDER_STATE.set(None);
    for (id, english, spanish) in [
        (HOME, "Home", "Inicio"),
        (FOLDERS, "Folders", "Carpetas"),
        (RECOVERY, "Recovery", "Recuperación"),
        (BACKUPS, "Backups", "Respaldos"),
        (SETTINGS, "Settings", "Ajustes"),
        (DASHBOARD_LOCK, "Lock now", "Bloquear"),
        (
            DASHBOARD_FOLDERS_LABEL,
            "Protected folders",
            "Carpetas protegidas",
        ),
        (
            DASHBOARD_PROGRAMS_LABEL,
            "Allowed programs",
            "Programas permitidos",
        ),
        (
            DASHBOARD_EDIT_PROGRAMS,
            "Manage programs…",
            "Administrar programas…",
        ),
        (
            DASHBOARD_EDIT_FOLDERS,
            "Manage folders…",
            "Administrar carpetas…",
        ),
        (
            DASHBOARD_STOP,
            "Stop protecting a folder…",
            "Dejar de proteger una carpeta…",
        ),
        (
            PROTECTED_RESTORE,
            "Restore files or folder…",
            "Restaurar archivos o carpeta…",
        ),
        (DASHBOARD_BACKUP, "Backup options…", "Opciones de respaldo…"),
        (
            DASHBOARD_RECOVERY,
            "Lost key or recovery…",
            "Recuperar acceso…",
        ),
        (DASHBOARD_MORE, "Advanced options…", "Opciones avanzadas…"),
        (LANGUAGE, "Español (México)", "English"),
        if options.spike {
            (SPIKE, "Rapid change lock · On", "Bloqueo por cambios · Sí")
        } else {
            (SPIKE, "Rapid change lock · Off", "Bloqueo por cambios · No")
        },
        (KEYS, "Security keys…", "Llaves de seguridad…"),
    ] {
        let label = tr(english, spanish);
        if page == id {
            set_label(window, id, &format!("• {label}"));
        } else {
            set_label(window, id, label);
        }
    }
    set_label(
        window,
        BUSINESS,
        if options.business {
            tr("Hide business tools", "Ocultar herramientas")
        } else {
            tr("Show business tools", "Mostrar herramientas")
        },
    );
    set_label(
        window,
        THEME,
        if options.dark {
            tr("Use light mode", "Usar modo claro")
        } else {
            tr("Use dark mode", "Usar modo oscuro")
        },
    );
    set_label(
        window,
        IDLE,
        if options.idle == 5 {
            tr("Earlier lock · 5 min", "Bloqueo rápido · 5 min")
        } else {
            tr(
                "Idle lock · Service default",
                "Inactividad · Según servicio",
            )
        },
    );
    set_label(
        window,
        HELP,
        match page {
            RECOVERY => tr(
                "Unlock a folder to recover files or return the whole folder to a previous checkpoint.\r\n\r\nLost your security key? Lock first and choose recovery below.",
                "Desbloquea una carpeta para recuperar archivos o restaurarla completa.\r\n\r\nSi perdiste tu llave, bloquea primero y elige recuperar acceso.",
            ),
            BACKUPS => tr(
                "Lock your folders to back up or check a copy with your recovery drive. A local copy in a sync folder still needs your cloud app to finish uploading. Disconnect the backup drive after copying.",
                "Bloquea tus carpetas para crear o verificar un respaldo. Tu aplicación de nube debe terminar de sincronizar la copia. Desconecta la unidad después de copiar.",
            ),
            SETTINGS => tr(
                "Local folders lock after 15 minutes without input, or 5 for managed vaults. Keep Mexasafe open: it checks for input on this PC and sends rapid-change alerts.",
                "Las carpetas locales se bloquean tras 15 minutos sin actividad o 5 en bóvedas administradas. Deja Mexasafe abierto: detecta la actividad en este equipo y envía las alertas.",
            ),
            _ => "",
        },
    );
    if let Some(vault) = read_id(window, VAULT_FIELD).map(VaultId) {
        if HEALTH_JOB.with_borrow(Option::is_some) {
            HEALTH_DIRTY.set(true);
        } else {
            let (sender, receiver) = std::sync::mpsc::channel();
            let spanish = options.spanish;
            std::thread::spawn(move || {
                use_worker_language(spanish);
                let _ = sender.send(backup_copies::health(vault));
            });
            HEALTH_JOB.with_borrow_mut(|job| *job = Some((vault, spanish, receiver)));
        }
        set_label(
            window,
            HEALTH,
            tr("Reading backup status…", "Consultando respaldos…"),
        );
    } else {
        set_label(
            window,
            HEALTH,
            if KEY_API_UNAVAILABLE.get() {
                tr(
                    "This version of Windows is too old to check security keys.\r\nInstall all Windows updates, then open Mexasafe again. Recovery has more help.",
                    "Esta versión de Windows es demasiado antigua para verificar llaves.\r\nInstala todas las actualizaciones y abre Mexasafe otra vez. Recuperación tiene más ayuda.",
                )
            } else {
                tr("Waiting for vault details…", "Esperando datos…")
            },
        );
    }
    if let Some((text, button)) = step_text(window, dashboard_unlocked(window)) {
        set_label(window, SETUP, button);
        if page == HOME {
            set_label(window, HEALTH, &text);
        }
    }
    REFRESHED.set(Some(Instant::now()));
}

pub(super) fn layout(window: HWND, unlocked: bool, busy: bool) {
    let page = PAGE.get();
    let settings = page == SETTINGS;
    let manage = page == FOLDERS;
    let step = NEXT.with_borrow(Option::is_some);
    for (id, visible) in [
        (DASHBOARD_LOCK, unlocked),
        (DASHBOARD_FOLDERS, manage || page == HOME),
        (DASHBOARD_FOLDERS_LABEL, manage || page == HOME),
        (
            DASHBOARD_EDIT_FOLDERS,
            manage || page == HOME && !KEY_API_UNAVAILABLE.get(),
        ),
        (DASHBOARD_PROGRAMS_LABEL, manage),
        (DASHBOARD_PROGRAMS, manage),
        (DASHBOARD_EDIT_PROGRAMS, manage),
        (DASHBOARD_STOP, manage),
        (HEALTH, page == HOME || page == BACKUPS),
        (HELP, settings || page == RECOVERY || page == BACKUPS),
        (
            DASHBOARD_BACKUP,
            page == BACKUPS || page == HOME && !unlocked && !step && !KEY_API_UNAVAILABLE.get(),
        ),
        (
            DASHBOARD_RECOVERY,
            page == RECOVERY || page == HOME && KEY_API_UNAVAILABLE.get(),
        ),
        (
            PROTECTED_RESTORE,
            page == RECOVERY || page == HOME && unlocked && !step,
        ),
        (LANGUAGE, settings),
        (THEME, settings),
        (IDLE, settings),
        (KEYS, settings),
        (
            BUSINESS,
            settings && FEATURES.get() != protected_policy::Features::default(),
        ),
        (SPIKE, settings),
        (DASHBOARD_MORE, settings),
        (SETUP, step && (settings || page == HOME)),
    ] {
        // SAFETY: IDs refer to children created by the desktop on this thread.
        unsafe {
            let child = GetDlgItem(window, i32::from(id));
            ShowWindow(child, if visible { SW_SHOWNA } else { SW_HIDE });
            if matches!(id, SETUP | KEYS | BUSINESS | SPIKE) {
                EnableWindow(child, i32::from(!busy));
            }
        }
    }
}

pub(super) fn tick(window: HWND) {
    let session = dashboard_session_state(window);
    if TRAY_STATE.replace(session) != session {
        tray(window, NIM_MODIFY, None);
    }
    // The window was closed while a folder was open, and the folder is locked now.
    // SAFETY: the window belongs to this thread.
    if session == Some(vault_protocol::broker::protected_session::State::Locked)
        && !dashboard_unlocked(window)
        && unsafe { IsWindowVisible(window) } == 0
    {
        // SAFETY: as above; WM_DESTROY ends the message loop.
        unsafe { DestroyWindow(window) };
        return;
    }
    let minutes = idle_limit(OPTIONS.get().idle, FEATURES.get());
    let unlocked = dashboard_unlocked(window);
    if minutes != 0 && unlocked && !LOCK_REQUEST.with_borrow(Option::is_some) {
        let mut input = LASTINPUTINFO {
            cbSize: size_of::<LASTINPUTINFO>() as u32,
            dwTime: 0,
        };
        // SAFETY: Windows fills the caller-sized structure for this logon session.
        unsafe {
            if GetLastInputInfo(&mut input) != 0
                && GetTickCount().wrapping_sub(input.dwTime) >= minutes * 60_000
            {
                start_lock(window);
            }
        }
    }
    // The path can load after the state, so remember only a path that was checked.
    let open = match dashboard_session_state(window) {
        Some(vault_protocol::broker::protected_session::State::Unlocked { collection }) => {
            folder_path(collection)
        }
        _ => None,
    };
    let found: Vec<_> = match &open {
        Some(path) if FOUND_ALERT.with_borrow(|last| *last != open) => {
            vault_protocol::broker::protected_session::found_while_locked(path)
                .filter(|found| std::fs::symlink_metadata(found).is_ok())
                .collect()
        }
        _ => Vec::new(),
    };
    FOUND_ALERT.set(open);
    if !found.is_empty() {
        let warning = tr(
            "Files found at your folder's location were moved beside it. They are NOT protected. Check them, then move or delete them:",
            "Los archivos hallados en la ubicación de tu carpeta se movieron a un lado. NO están protegidos. Revísalos y muévelos o bórralos:",
        );
        let warning = format!("{warning} ({}) {}", found.len(), found.join("; "));
        status(window, &warning);
        tray(window, NIM_MODIFY, Some(&warning));
    }
    if session == Some(vault_protocol::broker::protected_session::State::Locked) {
        BLOCKED_SHOWN.with_borrow_mut(Vec::clear);
    }
    // Once per program and unlock: some programs keep trying.
    if let Some(blocked) = DASHBOARD_SESSION.with_borrow(|session| session.blocked)
        && BLOCKED_SHOWN.with_borrow_mut(|shown| {
            let new = !shown.contains(&blocked);
            if new {
                shown.push(blocked);
            }
            new
        })
    {
        let warning = blocked_text(blocked.0.as_str(), blocked.1);
        status(window, &warning);
        tray(window, NIM_MODIFY, Some(&warning));
    }
    let unsaved = DASHBOARD_SESSION.with_borrow(|session| session.unsaved);
    if !UNSAVED_ALERT.replace(unsaved) && unsaved {
        let warning = tr(
            "Some changes are not saved yet. Do not lock the vault. Free up space on this PC and Mexasafe will retry.",
            "Hay cambios sin guardar. No bloquees la bóveda. Libera espacio en este equipo y Mexasafe lo intentará de nuevo.",
        );
        status(window, warning);
        tray(window, NIM_MODIFY, Some(warning));
    }
    if DASHBOARD_SESSION.with_borrow(|session| session.low_capacity)
        && CAPACITY_ALERT
            .get()
            .is_none_or(|last| last.elapsed() >= Duration::from_secs(3600))
    {
        CAPACITY_ALERT.set(Some(Instant::now()));
        let warning = tr(
            "Protected storage is at least 90% full. Mexasafe already deletes old versions it may remove. Move files out of the folder to make room.",
            "El almacenamiento protegido llegó al 90 %. Mexasafe ya borra las versiones antiguas permitidas. Saca archivos de la carpeta para hacer espacio.",
        );
        status(window, warning);
        tray(window, NIM_MODIFY, Some(warning));
    }
    let burst = DASHBOARD_SESSION.with_borrow(|session| session.burst);
    if !ALERTED.replace(burst) && burst {
        let warning = tr(
            "Many files changed quickly. If unexpected, choose Lock now and review earlier versions.",
            "Muchos cambios en poco tiempo. Si no los esperabas, bloquea y revisa las versiones anteriores.",
        );
        if OPTIONS.get().spike && unlocked && !LOCK_REQUEST.with_borrow(Option::is_some) {
            start_lock(window);
        }
        status(window, warning);
        tray(window, NIM_MODIFY, Some(warning));
    }
    if !dashboard_visible() {
        return;
    }
    let ready = HEALTH_JOB.with_borrow_mut(|job| {
        let (vault, spanish, receiver) = job.as_ref()?;
        let message = match receiver.try_recv() {
            Ok(text) => text,
            Err(std::sync::mpsc::TryRecvError::Empty) => return None,
            Err(_) => tr(
                "Backup status unavailable",
                "Estado de respaldo no disponible",
            )
            .to_owned(),
        };
        let result = (*vault, *spanish, message);
        *job = None;
        Some(result)
    });
    if let Some((vault, spanish, message)) = ready {
        if HEALTH_DIRTY.replace(false)
            || OPTIONS.get().spanish != spanish
            || read_id(window, VAULT_FIELD) != Some(vault.0)
        {
            refresh(window);
        } else if PAGE.get() != HOME || NEXT.with_borrow(Option::is_none) {
            set_label(window, HEALTH, &message);
        }
    }
    if HEALTH_JOB.with_borrow(Option::is_none)
        && REFRESHED
            .get()
            .is_none_or(|last| last.elapsed() >= Duration::from_secs(60))
    {
        refresh(window);
    }
    if let Some(
        vault_protocol::broker::protected_session::State::Locked
        | vault_protocol::broker::protected_session::State::Unlocked { .. },
    ) = dashboard_session_state(window)
        && PREVIOUS.replace(Some(unlocked)) == Some(true)
        && !unlocked
    {
        tray(
            window,
            NIM_MODIFY,
            Some(tr("Folders locked", "Carpetas bloqueadas")),
        );
    }
}

fn blocked_text(program: &str, updated: bool) -> String {
    let reason = if updated {
        tr(
            "Mexasafe blocked it because its signature changed, usually after an update. If you updated it, lock the folder and add it again in Folders → Manage programs.",
            "Mexasafe lo bloqueó porque cambió su firma, normalmente tras una actualización. Si lo actualizaste, bloquea la carpeta y agrégalo de nuevo en Carpetas → Administrar programas.",
        )
    } else {
        tr(
            "Mexasafe blocked it from your folder. If you trust it, lock the folder and add it in Folders → Manage programs. If not, leave it blocked.",
            "Mexasafe le impidió abrir tu carpeta. Si confías en él, bloquea la carpeta y agrégalo en Carpetas → Administrar programas. Si no, déjalo bloqueado.",
        )
    };
    format!("{program}: {reason}")
}

/// Closing the window while a folder is open keeps the timed lock and the
/// warnings running from the notification area.
pub(super) fn keep_running(window: HWND) -> bool {
    if !TRAY_ACTIVE.get() || !dashboard_unlocked(window) {
        return false;
    }
    tray(
        window,
        NIM_MODIFY,
        Some(tr(
            "Your folder is still open. Mexasafe keeps running here so it can lock it. Right-click this icon to lock now.",
            "Tu carpeta sigue abierta. Mexasafe sigue aquí para poder bloquearla. Haz clic derecho en este icono para bloquear ahora.",
        )),
    );
    // SAFETY: the window belongs to this thread.
    unsafe { ShowWindow(window, SW_HIDE) };
    true
}

fn tray(window: HWND, command: u32, message: Option<&str>) -> bool {
    let mut icon = NOTIFYICONDATAW {
        cbSize: size_of::<NOTIFYICONDATAW>() as u32,
        hWnd: window,
        uID: 1,
        uFlags: NIF_MESSAGE | NIF_ICON | NIF_TIP,
        uCallbackMessage: TRAY,
        ..Default::default()
    };
    for (slot, ch) in icon.szTip.iter_mut().zip(
        match TRAY_STATE.get() {
            Some(vault_protocol::broker::protected_session::State::Locked) => tr(
                "Mexasafe · Folders locked",
                "Mexasafe · Carpetas bloqueadas",
            ),
            Some(vault_protocol::broker::protected_session::State::Unlocked { .. }) => tr(
                "Mexasafe · Open · Right-click to lock",
                "Mexasafe · Abierta · Clic derecho para bloquear",
            ),
            _ => tr(
                "Mexasafe · Checking access",
                "Mexasafe · Verificando acceso",
            ),
        }
        .encode_utf16(),
    ) {
        *slot = ch;
    }
    if let Some(text) = message {
        icon.uFlags |= NIF_INFO;
        // Longer text is cut; the last unit stays zero.
        for (slot, ch) in icon.szInfo.iter_mut().zip(text.encode_utf16().take(255)) {
            *slot = ch;
        }
        for (slot, ch) in icon.szInfoTitle.iter_mut().zip("Mexasafe".encode_utf16()) {
            *slot = ch;
        }
    }
    // SAFETY: the shell copies this initialized structure and owns the shared icon.
    unsafe {
        icon.hIcon = LoadIconW(null_mut(), IDI_SHIELD);
        Shell_NotifyIconW(command, &icon) != 0
    }
}

pub(super) fn remove_tray(window: HWND) {
    if TRAY_ACTIVE.replace(false) {
        tray(window, NIM_DELETE, None);
    }
}

pub(super) fn tray_action(window: HWND, event: u32) {
    match event {
        WM_LBUTTONUP => unsafe {
            // SAFETY: the notification belongs to this launcher.
            ShowWindow(window, SW_RESTORE);
            SetForegroundWindow(window);
        },
        WM_RBUTTONUP if dashboard_unlocked(window) => start_lock(window),
        _ => {}
    }
}
